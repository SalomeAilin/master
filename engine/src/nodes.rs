use crate::{logs::Metrics, lru::Lru, net::Interface};
use anyhow::{Result, anyhow};
use std::{
    cell::RefCell,
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    rc::Rc,
    time::{Duration, Instant},
};
use tokio::{net::TcpStream, time::timeout_at};

const TTL: Duration = Duration::from_secs(300);
const BUDGET: Duration = Duration::from_secs(10);
const ATTEMPT: Duration = Duration::from_secs(3);
const RETEST: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Sample {
    measured: Option<Instant>,
    started: Option<Instant>,
    tcp_us: u32,
    jitter_us: u32,
    reply_us: u32,
    reply_jitter_us: u32,
    slow_tcp: bool,
    slow_reply: bool,
    failures: u8,
}
type Ticket = Rc<RefCell<Sample>>;
type Ranking = smallvec::SmallVec<[Candidate; 2]>;

impl Sample {
    fn score_us(&self) -> Option<u32> {
        (self.tcp_us != 0)
            .then_some(self.tcp_us + self.jitter_us + self.reply_us + self.reply_jitter_us)
    }

    fn limit(&self) -> u32 {
        (self.tcp_us / 4).max(1000)
    }

    fn observe(&mut self, start: Instant, end: Instant, ok: bool) {
        if self.started.is_some_and(|prev| start < prev) {
            return;
        }
        let previous = self.measured.replace(end);
        self.started = Some(start);
        if ok {
            let us = (end - start).min(BUDGET).as_micros().max(1) as u32;
            if self.tcp_us == 0 {
                self.tcp_us = us;
            } else {
                let prev = self.tcp_us;
                let limit = self.limit();
                let repeated = self.slow_tcp && us > prev;
                if us + limit < prev
                    && (self.slow_tcp
                        || previous.is_some_and(|at| start.saturating_duration_since(at) >= RETEST))
                {
                    self.tcp_us = us + (prev - us).min((us / 4).max(1000)) / 4;
                    self.jitter_us /= 2;
                } else {
                    let cap = if repeated { prev.max(1000) } else { limit };
                    let step = us.min(prev + cap);
                    let error = prev.abs_diff(step).min(limit);
                    self.jitter_us = (6 * self.jitter_us + error) / 8;
                    self.tcp_us = if repeated {
                        (prev + step) / 2
                    } else {
                        (3 * prev + step) / 4
                    };
                }
                self.slow_tcp = repeated || us > prev + limit;
            }
            self.failures = 0;
        } else {
            self.tcp_us = 0;
            self.jitter_us = 0;
            self.reply_us = 0;
            self.reply_jitter_us = 0;
            self.slow_tcp = false;
            self.slow_reply = false;
            self.failures = (self.failures + 1).min(3);
        }
    }
    fn delayed(&self, now: Instant) -> bool {
        self.failures != 0
            && self.measured.is_some_and(|at| {
                now.saturating_duration_since(at) < Duration::from_secs(30 << (self.failures - 1))
            })
    }
}

pub struct Feedback {
    ticket: Ticket,
    start: Instant,
}

impl Feedback {
    pub fn first_reply(self, elapsed: Duration) {
        let mut sample = self.ticket.borrow_mut();
        if sample.started != Some(self.start)
            || sample.failures != 0
            || self.start.elapsed() >= BUDGET
            || elapsed >= BUDGET
        {
            return;
        }
        let Some(connected) = sample.measured else {
            return;
        };
        let dial = connected
            .saturating_duration_since(self.start)
            .min(BUDGET)
            .as_micros() as u32;
        let excess = (elapsed.as_micros() as u32).saturating_sub(dial.max(sample.tcp_us));
        let limit = sample.limit();
        let slow = excess > limit;
        let repeated = slow && sample.slow_reply;
        let cap = if repeated {
            sample.tcp_us.max(1000)
        } else {
            limit
        };
        let step = excess.min(sample.reply_us + cap);
        sample.reply_jitter_us = if sample.slow_reply && !slow {
            0
        } else {
            (6 * sample.reply_jitter_us + step.abs_diff(sample.reply_us).min(limit)) / 8
        };
        sample.reply_us = if sample.slow_reply && !slow && step < sample.reply_us {
            step + (sample.reply_us - step).min(limit) / 4
        } else if repeated || step < sample.reply_us {
            (sample.reply_us + step) / 2
        } else {
            (3 * sample.reply_us + step) / 4
        };
        sample.slow_reply = slow;
    }
}

pub struct Connected {
    pub stream: TcpStream,
    pub source: SocketAddrV4,
    pub destination: SocketAddrV4,
    pub ip: Ipv4Addr,
    pub link: Rc<Interface>,
    pub feedback: Option<Feedback>,
}

struct History {
    used: Instant,
    requests: u64,
    preferred: Option<Ipv4Addr>,
    samples: smallvec::SmallVec<[(Ipv4Addr, Ticket); 2]>,
}

struct Candidate {
    ip: Ipv4Addr,
    sample: Ticket,
    rank: (bool, u32),
}

impl History {
    fn reconcile(&mut self, ips: &[Ipv4Addr], now: Instant) {
        let cutoff = now.checked_sub(TTL);
        let fresh = |s: &Ticket| s.borrow().measured.is_none_or(|t| Some(t) > cutoff);
        if let [a, b] = *ips {
            if let [(x, first), (y, second)] = &self.samples[..]
                && *x == a
                && *y == b
                && fresh(first)
                && fresh(second)
            {
                return;
            }
            let find = |addr| {
                self.samples
                    .iter()
                    .find(|(ip, ticket)| *ip == addr && fresh(ticket))
                    .map(|(_, ticket)| ticket.clone())
                    .unwrap_or_default()
            };
            let first = find(a);
            let second = if a == b { first.clone() } else { find(b) };
            self.samples = smallvec::SmallVec::from_buf([(a, first), (b, second)]);
            return;
        }
        if self.samples.len() == ips.len() {
            let matches = |entries: &[(Ipv4Addr, Ticket)], addresses: &[Ipv4Addr]| {
                entries
                    .iter()
                    .zip(addresses)
                    .all(|((ip, ticket), new)| ip == new && fresh(ticket))
            };
            if matches(&self.samples, ips) {
                return;
            }
            if let Some(first) = ips.first()
                && let Some(offset) = self.samples.iter().position(|(ip, _)| ip == first)
                && offset != 0
                && matches(&self.samples[offset..], &ips[..ips.len() - offset])
                && matches(&self.samples[..offset], &ips[ips.len() - offset..])
            {
                self.samples.rotate_left(offset);
                return;
            }
        }
        let mut by_ip: HashMap<_, _> = self.samples.drain(..).filter(|(_, t)| fresh(t)).collect();
        self.samples.reserve(ips.len());
        for &ip in ips {
            self.samples
                .push((ip, by_ip.entry(ip).or_default().clone()));
        }
    }

    fn order(&mut self, ips: &[Ipv4Addr], now: Instant) -> (&'static str, Ranking) {
        self.used = now;
        self.requests += 1;
        self.reconcile(ips, now);
        let mut best_rank = (true, u32::MAX);
        let mut best = 0;
        let mut preferred = None;
        let mut saw_delay = false;
        let mut reason = "dns_order";
        let mut candidate = |i: usize, (ip, ticket): &(Ipv4Addr, Ticket)| {
            let sample = ticket.borrow();
            let delayed = sample.delayed(now);
            if !delayed && saw_delay {
                reason = "failure_backoff";
            }
            saw_delay |= delayed;
            let rank = (delayed, sample.score_us().unwrap_or(u32::MAX));
            if rank < best_rank {
                best = i;
                best_rank = rank;
            }
            if Some(*ip) == self.preferred {
                preferred = Some(i);
            }
            Candidate {
                ip: *ip,
                sample: ticket.clone(),
                rank,
            }
        };
        let mut ranked = match self.samples.as_slice() {
            [a, b] => Ranking::from_buf([candidate(0, a), candidate(1, b)]),
            many => Ranking::from_vec(
                many.iter()
                    .enumerate()
                    .map(|(i, entry)| candidate(i, entry))
                    .collect(),
            ),
        };
        let (delayed, fastest) = best_rank;
        if !delayed && fastest != u32::MAX {
            reason = "latency";
            if let Some(i) = preferred {
                let (delayed, prev) = ranked[i].rank;
                if !delayed && prev != u32::MAX && prev - fastest <= (prev / 10).max(1000) {
                    best = i;
                }
            }
            self.preferred = Some(ranked[best].ip);
        }
        ranked[..=best].rotate_right(1);
        if self.requests.is_multiple_of(8)
            && let Some((i, _)) = ranked
                .iter()
                .enumerate()
                .skip(1)
                .filter_map(|(i, c)| {
                    if c.rank.0 {
                        return None;
                    }
                    let s = c.sample.borrow();
                    let gap = c.rank.1.saturating_sub(fastest);
                    (gap <= (fastest / 10).max(1000)
                        || (!s.slow_tcp && !s.slow_reply && gap <= (fastest / 4).max(20_000))
                        || s.measured
                            .is_none_or(|at| now.saturating_duration_since(at) >= RETEST))
                    .then_some((i, (s.measured, c.rank)))
                })
                .min_by_key(|&(_, key)| key)
        {
            ranked[..=i].rotate_right(1);
            reason = "explore";
        }
        (reason, ranked)
    }
}

#[derive(Default)]
pub struct Nodes {
    link: Option<Rc<Interface>>,
    hosts: Lru<[u8], History>,
}

impl Nodes {
    pub fn current_link(&self, link: &Rc<Interface>) -> bool {
        self.link
            .as_ref()
            .is_some_and(|current| Rc::ptr_eq(current, link))
    }

    fn select(
        &mut self,
        host: &str,
        port: u16,
        ips: &[Ipv4Addr],
        now: Instant,
    ) -> (&'static str, Ranking) {
        for _ in 0..4 {
            if !self
                .hosts
                .expire_oldest(|h| now.duration_since(h.used) >= TTL)
            {
                break;
            }
        }
        let mut temp = [0; 2 + crate::config::MAX_HOST_LEN];
        let Some(key) = temp.get_mut(..2 + host.len()) else {
            return ("dns_order", Ranking::new());
        };
        key[..2].copy_from_slice(&port.to_be_bytes());
        key[2..].copy_from_slice(host.as_bytes());
        let key: &[u8] = key;
        if !(2..=64).contains(&ips.len()) {
            self.hosts.remove(key);
            return ("dns_order", Ranking::new());
        }
        if let Some(history) = self.hosts.get_mut(key) {
            if now.duration_since(history.used) >= TTL {
                history.requests = 0;
                history.preferred = None;
                history.samples.clear();
            }
            return history.order(ips, now);
        }
        if self.hosts.len() >= 1024
            && let Some(old) = self.hosts.oldest().cloned()
        {
            self.hosts.remove(&old);
        }
        let history = self.hosts.insert_new(
            Rc::from(key),
            History {
                used: now,
                requests: 0,
                preferred: None,
                samples: smallvec::SmallVec::new(),
            },
        );
        history.order(ips, now)
    }
}

fn order_retries(selection: &str, candidates: &mut [Candidate]) {
    let start = if selection == "explore" { 2 } else { 1 };
    if candidates.len() > start + 1 {
        candidates[start..].sort_by_key(|c| c.rank);
    }
}

pub async fn connect(
    nodes: &RefCell<Nodes>,
    iface: &str,
    host: &str,
    port: u16,
    #[cfg(test)] echo: Option<SocketAddrV4>,
    ips: &[Ipv4Addr],
) -> Result<(Connected, Metrics)> {
    #[cfg(test)]
    let iface = if let Some(addr) = echo {
        anyhow::ensure!(addr.ip().is_loopback(), "expected loopback");
        "lo0"
    } else {
        iface
    };
    let begin = Instant::now();
    let (link, mut prepared, selection, mut samples) = {
        let mut n = nodes.borrow_mut();
        let link = Interface::prepare(iface, n.link.as_deref());
        if link.as_ref().ok().map(|(link, _)| link) != n.link.as_deref() {
            *n = Nodes::default();
        }
        let (new, prepared) = link?;
        let link = n.link.get_or_insert_with(|| Rc::new(new)).clone();
        let (selection, samples) = n.select(host, port, ips, Instant::now());
        (link, prepared, selection, samples)
    };
    let first_start = if prepared.is_some() {
        begin
    } else {
        Instant::now()
    };
    let deadline = first_start + BUDGET;
    let mut last = None;
    for (i, &original) in ips.iter().enumerate() {
        let ip = samples.get(i).map_or(original, |c| c.ip);
        let now = Instant::now();
        let start = if i == 0 { first_start } else { now };
        if now >= deadline {
            break;
        }
        let until = if i + 1 == ips.len() {
            deadline
        } else {
            deadline.min(start + ATTEMPT)
        };
        let to = SocketAddrV4::new(ip, port);
        #[cfg(test)]
        let to = echo.unwrap_or(to);
        let socket = prepared.take();
        let result = timeout_at(until.into(), async {
            if now >= until {
                return Err(anyhow!("dial attempt timed out"));
            }
            match socket {
                Some(socket) => socket.connect(to).await,
                None => link.connect(iface, to).await,
            }
        })
        .await
        .map_err(anyhow::Error::from)
        .and_then(|x| x);
        let end = Instant::now();
        if end < deadline
            && let Some(sample) = samples.get(i)
        {
            sample
                .sample
                .borrow_mut()
                .observe(start, end, result.is_ok());
        }
        match result {
            Ok(stream) => {
                let (SocketAddr::V4(source), SocketAddr::V4(destination)) =
                    (stream.local_addr()?, stream.peer_addr()?)
                else {
                    return Err(anyhow!("unexpected non-IPv4 connection"));
                };
                return Ok((
                    Connected {
                        source,
                        destination,
                        stream,
                        link,
                        ip,
                        feedback: (port == 443 && i < samples.len()).then(|| Feedback {
                            ticket: samples.swap_remove(i).sample,
                            start,
                        }),
                    },
                    Metrics {
                        tcp_connect_ms: (end - start).as_secs_f64() * 1000.,
                        dial_total_ms: (end - begin).as_secs_f64() * 1000.,
                        dial_attempts: i + 1,
                        node_selection: selection,
                    },
                ));
            }
            Err(err) => {
                last = Some(err);
                if i == 0 {
                    order_retries(selection, &mut samples);
                }
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("dial budget exhausted")))
}

#[cfg(test)]
mod tests {
    use super::*;
    const PAIR: [Ipv4Addr; 2] = [Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(1, 1, 1, 1)];

    #[test]
    fn warm_leader_avoids_repeated_visits_to_a_consistently_slow_node() {
        let mut n = Nodes::default();
        let t = Instant::now();
        let ms = Duration::from_millis;
        let mut slow = 0;
        let mut at = t;
        for _ in 0..64 {
            let (_, choice) = n.select("steady.test", 443, &PAIR, at);
            let delay = if choice[0].ip == PAIR[1] {
                slow += 1;
                ms(620)
            } else {
                ms(300)
            };
            choice[0].sample.borrow_mut().observe(at, at + delay, true);
            at += delay;
        }
        assert_eq!(slow, 1);
        assert_eq!(at - t, ms(19_520));
        for i in 0..8 {
            let at = t + ms(34_000 + i * 400);
            let (_, choice) = n.select("steady.test", 443, &PAIR, at);
            if choice[0].ip == PAIR[1] {
                choice[0]
                    .sample
                    .borrow_mut()
                    .observe(at, at + ms(210), true);
                assert_eq!(
                    n.select("steady.test", 443, &PAIR, at + ms(400)).1[0].ip,
                    PAIR[1]
                );
                return;
            }
        }
        panic!("recovered node was not retried");
    }

    #[test]
    fn reply_jitter_can_tip_a_close_race_and_clears_on_failure() {
        let mut n = Nodes::default();
        let t = Instant::now();
        let ms = Duration::from_millis;
        let pick = |n: &mut Nodes, at| n.select("jitter.test", 443, &PAIR, at).1;
        let first = pick(&mut n, t);
        let a = &first[0].sample;
        let b = &first[1].sample;
        a.borrow_mut().observe(t, t + ms(300), true);
        b.borrow_mut().observe(t, t + ms(310), true);
        assert_eq!(pick(&mut n, t + ms(500))[0].ip, PAIR[0]);
        for i in 1..=15 {
            let start = t + ms(i * 1000);
            a.borrow_mut().observe(start, start + ms(300), true);
            Feedback {
                ticket: a.clone(),
                start,
            }
            .first_reply(ms(if i % 2 == 0 { 300 } else { 372 }));
        }
        assert_eq!(pick(&mut n, t + ms(16000))[0].ip, PAIR[1]);
        a.borrow_mut().observe(t + ms(17000), t + ms(17100), false);
        assert_eq!(a.borrow().reply_jitter_us, 0);
    }

    #[test]
    fn transient_tcp_spike_is_bounded_and_sustained_jitter_changes_the_leader() {
        let mut n = Nodes::default();
        let t = Instant::now();
        let choose = |n: &mut Nodes, i| {
            n.select("speed.test", 443, &PAIR, t + Duration::from_secs(i))
                .1
        };
        let list = choose(&mut n, 0);
        let fast = &list[0].sample;
        let stable = &list[1].sample;
        let ms = Duration::from_millis;
        fast.borrow_mut().observe(t, t + ms(260), true);
        stable.borrow_mut().observe(t, t + ms(270), true);
        assert_eq!(choose(&mut n, 1)[0].ip, PAIR[0]);
        let start = t + ms(1000);
        fast.borrow_mut().observe(start, start + ms(1300), true);
        assert_eq!(choose(&mut n, 3)[0].ip, PAIR[0]);
        let next = t + ms(3000);
        fast.borrow_mut().observe(next, next + ms(980), true);
        assert_eq!(choose(&mut n, 4)[0].ip, PAIR[1]);
        for i in 5..21 {
            let start = t + Duration::from_secs(i);
            fast.borrow_mut().observe(start, start + ms(210), true);
        }
        assert_eq!(choose(&mut n, 22)[0].ip, PAIR[0]);
    }

    #[test]
    fn slow_alternative_can_still_fail_over_and_is_retested_after_thirty_seconds() {
        let mut n = Nodes::default();
        let start = Instant::now();
        let select = |n: &mut Nodes, at| n.select("retry.test", 443, &PAIR, at);
        let (_, first) = select(&mut n, start);
        let a = &first[0].sample;
        let b = &first[1].sample;
        let ms = Duration::from_millis;
        a.borrow_mut().observe(start, start + ms(200), true);
        b.borrow_mut().observe(start, start + ms(250), true);
        let later = start + ms(1000);
        b.borrow_mut().observe(later, later + ms(510), true);
        let until = later + ms(510) + Duration::from_secs(30);
        for _ in 2..16 {
            let (why, sorted) = select(&mut n, until - Duration::from_nanos(1));
            assert_eq!(why, "latency");
            assert_eq!(sorted[0].ip, PAIR[0]);
            assert_eq!(sorted[1].ip, PAIR[1]);
        }
        let (why, sorted) = select(&mut n, until);
        assert_eq!(why, "explore");
        assert_eq!(sorted[0].ip, PAIR[1]);
        a.borrow_mut().observe(until, until, false);
        assert_eq!(select(&mut n, until).1[0].ip, PAIR[1]);
    }

    #[test]
    fn two_slow_replies_shift_traffic_and_a_clean_retest_restores_the_leader() {
        let mut nodes = Nodes::default();
        let t = Instant::now();
        let ms = Duration::from_millis;
        let select = |n: &mut Nodes, at| n.select("quality.test", 443, &PAIR, t + ms(at));
        let (_, candidates) = select(&mut nodes, 0);
        let a = &candidates[0].sample;
        let b = &candidates[1].sample;
        let record = |at, reply| {
            let start = t + ms(at);
            a.borrow_mut().observe(start, start + ms(240), true);
            Feedback {
                ticket: a.clone(),
                start,
            }
            .first_reply(ms(reply));
        };
        record(0, 240);
        b.borrow_mut().observe(t, t + ms(285), true);
        assert_eq!(select(&mut nodes, 1000).1[0].ip, PAIR[0]);
        record(1000, 950);
        assert_eq!(select(&mut nodes, 3000).1[0].ip, PAIR[0]);
        record(3000, 950);
        for _ in 4..8 {
            assert_eq!(select(&mut nodes, 5000).1[0].ip, PAIR[1]);
        }
        let (why, attempt) = select(&mut nodes, 34000);
        assert_eq!(why, "explore");
        assert_eq!(attempt[0].ip, PAIR[0]);
        record(34000, 240);
        assert_eq!(select(&mut nodes, 35000).1[0].ip, PAIR[0]);
    }

    #[test]
    fn sustained_tcp_delay_stays_deprioritized_until_a_faster_retest() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        let mut n = Nodes::default();
        let choose = |n: &mut Nodes, at| n.select("busy.test", 443, &PAIR, t + ms(at));
        let (_, first) = choose(&mut n, 0);
        let a = &first[0].sample;
        first[1].sample.borrow_mut().observe(t, t + ms(285), true);
        let record = |at, delay| {
            let start = t + ms(at);
            a.borrow_mut().observe(start, start + ms(delay), true);
            Feedback {
                ticket: a.clone(),
                start,
            }
            .first_reply(ms(delay));
        };
        record(0, 240);
        assert_eq!(choose(&mut n, 1000).1[0].ip, PAIR[0]);
        record(1000, 440);
        assert_eq!(choose(&mut n, 2000).1[0].ip, PAIR[0]);
        record(2000, 440);
        for i in 4..=88 {
            let at = i * 2000;
            let (why, order) = choose(&mut n, at);
            if i % 16 == 8 && i >= 24 {
                assert_eq!(why, "explore");
                assert_eq!(order[0].ip, PAIR[0]);
                record(at, if i < 88 { 440 } else { 240 });
            } else {
                assert_eq!(order[0].ip, PAIR[1]);
            }
        }
        assert!(!a.borrow().slow_tcp);
        assert_eq!(a.borrow().reply_us, 0);
    }

    #[test]
    fn one_tcp_spike_is_not_charged_again_as_a_slow_reply() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        let ticket = Ticket::default();
        ticket.borrow_mut().observe(t, t + ms(240), true);
        let start = t + ms(1000);
        ticket.borrow_mut().observe(start, start + ms(920), true);
        let tcp_score = ticket.borrow().score_us();
        Feedback {
            ticket: ticket.clone(),
            start,
        }
        .first_reply(ms(920));
        assert_eq!(ticket.borrow().score_us(), tcp_score);
        assert!(!ticket.borrow().slow_reply);
    }

    #[test]
    fn first_reply_changes_rank_without_overwriting_later_samples() {
        let mut n = Nodes::default();
        let t = Instant::now();
        let choose = |n: &mut Nodes, i| {
            n.select("tls.test", 443, &PAIR, t + Duration::from_secs(i))
                .1
        };
        let list = choose(&mut n, 0);
        let a = list[0].sample.clone();
        let b = &list[1].sample;
        let ms = Duration::from_millis;
        b.borrow_mut().observe(t, t + ms(275), true);
        let record = |start| {
            a.borrow_mut().observe(start, start + ms(260), true);
            Feedback {
                ticket: a.clone(),
                start,
            }
        };
        record(t).first_reply(ms(260));
        assert_eq!(choose(&mut n, 1)[0].ip, PAIR[0]);
        record(t + ms(1000)).first_reply(ms(1100));
        assert_eq!(choose(&mut n, 3)[0].ip, PAIR[0]);
        for i in [3, 5, 7] {
            record(t + Duration::from_secs(i)).first_reply(ms(900));
        }
        assert_eq!(choose(&mut n, 8)[0].ip, PAIR[1]);
        let old = record(t + ms(8000));
        let fresh = record(t + ms(8400));
        let score = a.borrow().score_us();
        old.first_reply(ms(5000));
        assert_eq!(a.borrow().score_us(), score);
        fresh.first_reply(ms(200));
        assert!(a.borrow().score_us() < score);
        let late = record(t + ms(9000));
        a.borrow_mut().observe(t + ms(9500), t + ms(9600), false);
        late.first_reply(ms(1));
        assert!(a.borrow().score_us().is_none());
        assert_eq!(a.borrow().reply_us, 0);
        assert!(a.borrow().delayed(t + ms(9999)));
    }

    #[tokio::test]
    async fn one_reply_per_live_multi_address_tunnel() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;
        tokio::time::timeout(Duration::from_secs(3), async {
            let accept = TcpListener::bind("127.0.0.1:0").await?;
            let SocketAddr::V4(addr) = accept.local_addr()? else {
                unreachable!()
            };
            let n = RefCell::new(Nodes::default());
            let (conn, _) = connect(&n, "lo0", "tls.test", 443, Some(addr), &PAIR).await?;
            let ticket = conn.feedback.as_ref().unwrap().ticket.clone();
            let (mut server, _) = accept.accept().await?;
            let mut client = TcpStream::connect(addr).await?;
            let (proxy, _) = accept.accept().await?;
            let run = async {
                client.write_all(b"abc").await?;
                let mut buf = [0; 3];
                server.read_exact(&mut buf).await?;
                assert_eq!(&buf, b"abc");
                tokio::time::sleep(Duration::from_millis(25)).await;
                server.write_all(b"s").await?;
                assert_eq!(client.read_u8().await?, b's');
                let update = ticket.borrow().reply_us;
                assert!(update > 0);
                client.write_all(b"z").await?;
                assert_eq!(server.read_u8().await?, b'z');
                server.write_all(b"b").await?;
                assert_eq!(client.read_u8().await?, b'b');
                assert_eq!(ticket.borrow().reply_us, update);
                client.shutdown().await?;
                server.shutdown().await?;
                Ok::<_, std::io::Error>(())
            };
            tokio::try_join!(
                crate::relay::tunnel(BufReader::new(proxy), conn.stream, conn.feedback),
                run
            )?;
            for (port, ips) in [(80, &PAIR[..]), (443, &PAIR[..1])] {
                let (conn, _) = connect(&n, "lo0", "tls.test", port, Some(addr), ips).await?;
                assert!(conn.feedback.is_none());
            }
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    #[test]
    fn backoff_ends_at_the_original_deadline_and_resets_on_success() {
        let mut sample = Sample::default();
        let mut now = Instant::now();
        assert!(!sample.delayed(now));
        for seconds in [30, 60, 120, 120] {
            sample.observe(now, now, false);
            let end = now + Duration::from_secs(seconds);
            assert!(sample.delayed(end - Duration::from_nanos(1)));
            assert!(!sample.delayed(end));
            now = end;
        }
        sample.observe(now, now, false);
        sample.observe(now, now, true);
        assert!(!sample.delayed(now));
        sample.observe(now, now, false);
        assert!(!sample.delayed(now + Duration::from_secs(30)));
    }
    #[test]
    fn expired_bursts_release_samples_without_evicting_active_nodes() {
        let mut nodes = Nodes::default();
        let start = Instant::now();
        let ips = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)];
        for port in 1..=1024 {
            nodes.select("burst", port, &ips, start);
        }
        let (_, active) = nodes.select("burst", 1, &ips, start + TTL / 2);
        let (_, stale) = nodes.select("burst", 2, &ips, start + TTL / 2);
        let later = start + TTL;
        nodes.select("other", 80, &ips[..1], later);
        assert_eq!(nodes.hosts.len(), 1020);
        for _ in 0..256 {
            nodes.select("other", 80, &ips[..1], later);
        }
        assert_eq!(nodes.hosts.len(), 2);
        assert!(nodes.hosts.capacity() < 512);
        let (_, fresh) = nodes.select("burst", 1, &ips, later);
        assert!(Rc::ptr_eq(&fresh[0].sample, &active[0].sample));
        nodes.select("other", 80, &ips[..1], later + TTL);
        assert_eq!(nodes.hosts.capacity(), 0);
        assert_eq!(Rc::strong_count(&stale[0].sample), 1);
    }

    #[test]
    fn ordering_tracks_latency_backoff_exploration_and_dns_changes() {
        let mut nodes = Nodes::default();
        let a = Ipv4Addr::new(1, 1, 1, 1);
        let b = Ipv4Addr::new(1, 0, 0, 1);
        let now = Instant::now();
        let ips = [a, b];
        let (_, ranked) = nodes.select("host", 443, &ips, now);
        let tickets: Vec<_> = ranked.iter().map(|c| c.sample.clone()).collect();
        tickets[0]
            .borrow_mut()
            .observe(now, now + Duration::from_millis(20), true);
        tickets[1]
            .borrow_mut()
            .observe(now, now + Duration::from_millis(5), true);
        let at = now + Duration::from_secs(1);
        for _ in 2..8 {
            let (reason, sorted) = nodes.select("host", 443, &ips, at);
            assert_eq!(reason, "latency");
            assert_eq!(sorted[0].ip, b);
        }
        let (reason, sorted) = nodes.select("host", 443, &ips, at);
        assert_eq!(reason, "explore");
        assert_eq!(sorted[0].ip, a);
        tickets[1].borrow_mut().observe(at, at, false);
        tickets[1].borrow_mut().observe(now, at, true);
        assert!(tickets[1].borrow().delayed(at));
        assert_eq!(nodes.select("host", 443, &ips, at).1[0].ip, a);
        nodes.select("host", 443, &[a, Ipv4Addr::new(8, 8, 8, 8)], at);
        let (_, after) = nodes.select("host", 443, &ips, at);
        assert!(!Rc::ptr_eq(&tickets[1], &after[1].sample));
        assert_eq!(nodes.select("host", 443, &ips, at + TTL).0, "dns_order");
        assert!(nodes.select("host", 443, &[b], at + TTL).1.is_empty());
        assert_eq!(nodes.hosts.len(), 0);
    }

    #[test]
    fn two_answers_share_duplicates_and_discard_stale_tickets() {
        let [a, b, c] = [1, 2, 3].map(|n| Ipv4Addr::new(1, 1, 1, n));
        let start = Instant::now();
        let mut history = History {
            used: start,
            requests: 0,
            preferred: None,
            samples: smallvec::SmallVec::new(),
        };
        history.reconcile(&[a, b, c], start);
        let old = history.samples.clone();
        history.reconcile(&[c, a], start);
        assert!(!history.samples.spilled());
        assert!(Rc::ptr_eq(&history.samples[0].1, &old[2].1));
        assert!(Rc::ptr_eq(&history.samples[1].1, &old[0].1));
        history.reconcile(&[a, a], start);
        for (_, ticket) in &history.samples {
            assert!(Rc::ptr_eq(ticket, &old[0].1));
        }
        old[0].1.borrow_mut().observe(start, start, true);
        history.reconcile(&[a, a], start + TTL);
        assert!(!Rc::ptr_eq(&history.samples[0].1, &old[0].1));
        assert!(Rc::ptr_eq(&history.samples[0].1, &history.samples[1].1));
        history.reconcile(&[c, a, b], start + TTL);
        assert!(!Rc::ptr_eq(&history.samples[0].1, &old[2].1));
        assert!(!Rc::ptr_eq(&history.samples[2].1, &old[1].1));
    }

    #[test]
    fn rotated_answers_keep_only_live_tickets_for_the_same_address() {
        let mut nodes = Nodes::default();
        let start = Instant::now();
        let [a, b, c, d] = [1, 2, 3, 4].map(|n| Ipv4Addr::new(1, 1, 1, n));
        let name = "round-robin.test";
        let (_, old) = nodes.select(name, 443, &[a, b, c], start);
        let (_, shifted) = nodes.select(name, 443, &[c, a, b], start + TTL / 2);
        for (i, j) in [(0, 2), (1, 0), (2, 1)] {
            assert!(Rc::ptr_eq(&shifted[i].sample, &old[j].sample));
        }
        old[0].sample.borrow_mut().observe(start, start, false);
        let (_, expired) = nodes.select(name, 443, &[b, c, a], start + TTL);
        assert!(!Rc::ptr_eq(&expired[2].sample, &old[0].sample));
        assert!(Rc::ptr_eq(&expired[0].sample, &old[1].sample));
        nodes.select(name, 443, &[c, d, b], start + TTL);
        let (_, returned) = nodes.select(name, 443, &[a, b, c], start + TTL);
        assert!(!Rc::ptr_eq(&returned[0].sample, &expired[2].sample));
        assert!(Rc::ptr_eq(&returned[1].sample, &old[1].sample));
        assert!(Rc::ptr_eq(&returned[2].sample, &old[2].sample));
    }

    #[test]
    fn first_choice_and_all_retries_match_a_full_stable_sort() {
        let mut nodes = Nodes::default();
        let start = Instant::now();
        let now = start + Duration::from_secs(1);
        for len in [2, 3, 4, 8, 17, 31, 64] {
            let mut ips: Vec<_> = (1..=len).map(|i| Ipv4Addr::new(1, 1, 1, i)).collect();
            let name = format!("test-{len}");
            let (_, initial) = nodes.select(&name, 443, &ips, now);
            let mut preferred = None;
            for round in 2..=65 {
                ips.rotate_left(1);
                let mut records = Vec::new();
                for (i, ip) in ips.iter().enumerate() {
                    let ticket = &initial[ip.octets()[3] as usize - 1].sample;
                    let mut sample = ticket.borrow_mut();
                    let latency = ((round * 5 + i * 3) % 11) as u64;
                    let delayed = (round + i) % 5 == 0;
                    let score =
                        (latency != 0 && !delayed).then_some(Duration::from_millis(20 + latency));
                    sample.tcp_us = score.map_or(0, |t| t.as_micros() as u32);
                    sample.failures = u8::from(delayed);
                    sample.measured = if delayed {
                        Some(now)
                    } else {
                        score.map(|_| start + Duration::from_millis((i % 4) as u64))
                    };
                    records.push((
                        *ip,
                        delayed,
                        score.unwrap_or(Duration::MAX),
                        sample.measured,
                    ));
                }
                records.sort_by_key(|x| (x.1, x.2));
                let best = records[0].2;
                if best != Duration::MAX {
                    if let Some(i) = records.iter().position(|x| {
                        Some(x.0) == preferred
                            && !x.1
                            && x.2 != Duration::MAX
                            && x.2 - best <= (x.2 / 10).max(Duration::from_millis(1))
                    }) {
                        records[..=i].rotate_right(1);
                    }
                    preferred = Some(records[0].0);
                }
                if round % 8 == 0
                    && let Some((index, _)) = records
                        .iter()
                        .enumerate()
                        .skip(1)
                        .filter(|(_, x)| !x.1)
                        .min_by_key(|(_, x)| x.3)
                {
                    records[..=index].rotate_right(1);
                }
                let (reason, mut chosen) = nodes.select(&name, 443, &ips, now);
                assert_eq!(records[0].0, chosen[0].ip);
                for c in &chosen {
                    c.sample.borrow_mut().tcp_us = 0;
                }
                order_retries(reason, &mut chosen);
                assert!(
                    records.iter().map(|x| x.0).eq(chosen.iter().map(|c| c.ip)),
                    "len={len}, round={round}"
                );
            }
        }
    }

    #[test]
    fn hits_keep_the_right_port_and_evict_the_oldest_history() {
        let mut nodes = Nodes::default();
        let now = Instant::now();
        let ips = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)];
        let host = "a".repeat(crate::config::MAX_HOST_LEN);
        let (_, first) = nodes.select(&host, 443, &ips, now);
        let (_, other_port) = nodes.select(&host, 80, &ips, now);
        assert!(!Rc::ptr_eq(&first[0].sample, &other_port[0].sample));
        for n in 2..1024 {
            nodes.select(&format!("host-{n}"), 443, &ips, now);
        }
        for _ in 0..3 {
            let (_, hot) = nodes.select(&host, 443, &ips, now);
            assert!(Rc::ptr_eq(&first[0].sample, &hot[0].sample));
            assert!(!hot.spilled());
        }
        nodes.select("new", 443, &ips, now);
        let (_, kept) = nodes.select(&host, 443, &ips, now);
        let (_, replaced) = nodes.select(&host, 80, &ips, now);
        assert!(Rc::ptr_eq(&first[0].sample, &kept[0].sample));
        assert!(!Rc::ptr_eq(&other_port[0].sample, &replaced[0].sample));
        other_port[0].sample.borrow_mut().observe(now, now, true);
        assert!(replaced[0].sample.borrow().score_us().is_none());
        assert_eq!((nodes.hosts.len(), nodes.hosts.indexed()), (1024, 1024));
        nodes.select(&host, 443, &ips[..1], now);
        assert_eq!((nodes.hosts.len(), nodes.hosts.indexed()), (1023, 1023));
    }

    #[test]
    fn idle_history_forgets_inflight_results_and_exploration_counter() {
        let mut nodes = Nodes::default();
        let now = Instant::now();
        let ips = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)];
        let (_, old) = nodes.select("late", 443, &ips, now);
        for _ in 1..7 {
            nodes.select("late", 443, &ips, now);
        }
        let (why, new) = nodes.select("late", 443, &ips, now + TTL);
        assert_eq!(why, "dns_order");
        old[0].sample.borrow_mut().observe(now, now + TTL, true);
        assert!(new[0].sample.borrow().score_us().is_none());
        assert_eq!(nodes.hosts.indexed(), 1);
        let larger = [ips[1], ips[0], Ipv4Addr::new(8, 8, 8, 8)];
        let (_, expanded) = nodes.select("late", 443, &larger, now + TTL);
        assert!(expanded.spilled());
        assert!(Rc::ptr_eq(&new[0].sample, &expanded[1].sample));
    }

    #[test]
    fn expired_samples_and_late_results_cannot_repopulate_history() {
        let mut nodes = Nodes::default();
        let ips = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 1, 1, 2)];
        let start = Instant::now();
        let (_, old) = nodes.select("expire", 443, &ips, start);
        old[0].sample.borrow_mut().observe(start, start, true);
        nodes.select("expire", 443, &ips, start + TTL / 2);
        let (_, fresh) = nodes.select("expire", 443, &ips, start + TTL);
        old[0]
            .sample
            .borrow_mut()
            .observe(start + TTL, start + TTL, true);
        assert!(fresh[0].sample.borrow().score_us().is_none());
        assert!(!Rc::ptr_eq(&old[0].sample, &fresh[0].sample));
        assert!(Rc::ptr_eq(&old[1].sample, &fresh[1].sample));
    }
}

#[cfg(test)]
#[test]
#[ignore = "explicit selector benchmark"]
fn select_batch() {
    use std::hint::black_box;
    let mut nodes = Nodes::default();
    let now = Instant::now();
    let source: [Ipv4Addr; 64] = std::array::from_fn(|i| Ipv4Addr::new(1, 1, 1, (i + 1) as u8));
    for count in [2, 8, 64] {
        let ips = &source[..count];
        let (_, initial) = nodes.select("fixed.test", 443, ips, now);
        for (i, candidate) in initial.iter().enumerate() {
            candidate.sample.borrow_mut().observe(
                now,
                now + Duration::from_millis((count - i) as u64),
                true,
            );
        }
        let started = Instant::now();
        for _ in 0..50_000 {
            black_box(nodes.select(black_box("fixed.test"), 443, black_box(ips), now));
        }
        println!(
            "nodes={count} ns={:.2}",
            started.elapsed().as_nanos() as f64 / 50_000.
        );
    }
}

#[cfg(test)]
#[test]
#[ignore = "explicit rotating-host selector benchmark"]
fn rotating_hosts() {
    use std::hint::black_box;
    let now = Instant::now();
    let ips = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)];
    for count in [1, 128, 1024] {
        let mut nodes = Nodes::default();
        let hosts: Vec<_> = (0..count)
            .map(|i| format!("edge-{i}.example.test"))
            .collect();
        for name in &hosts {
            let (_, ranking) = nodes.select(name, 443, &ips, now);
            for candidate in ranking {
                candidate
                    .sample
                    .borrow_mut()
                    .observe(now, now + Duration::from_millis(5), true);
            }
        }
        let start = Instant::now();
        for name in hosts.iter().cycle().take(65536) {
            black_box(nodes.select(black_box(name), 443, black_box(&ips), now));
        }
        println!(
            "selector_hosts={count} ns={:.2}",
            start.elapsed().as_nanos() as f64 / 65536.0
        );
    }
}

#[cfg(test)]
#[test]
#[ignore = "explicit DNS rotation and node selection benchmark"]
fn rotating_answers() {
    use std::hint::black_box;
    let now = Instant::now();
    for count in [2u8, 8, 64] {
        let mut ips: Vec<_> = (1..=count).map(|i| Ipv4Addr::new(1, 1, 1, i)).collect();
        let mut nodes = Nodes::default();
        let (_, initial) = nodes.select("round-robin.example.test", 443, &ips, now);
        for candidate in initial {
            candidate
                .sample
                .borrow_mut()
                .observe(now, now + Duration::from_millis(5), true);
        }
        let start = Instant::now();
        for _ in 0..16_384 {
            ips.rotate_left(1);
            black_box(nodes.select("round-robin.example.test", 443, black_box(&ips), now));
        }
        println!(
            "rotating_ips={count} ns={:.2}",
            start.elapsed().as_nanos() as f64 / 16384.0
        );
    }
}
