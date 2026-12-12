use crate::{logs::Metrics, net::Interface};
use anyhow::{Result, anyhow};
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap},
    net::{Ipv4Addr, SocketAddrV4},
    rc::Rc,
    time::{Duration, Instant},
};
use tokio::{net::TcpStream, time::timeout};

const TTL: Duration = Duration::from_secs(300);
const BUDGET: Duration = Duration::from_secs(10);
const ATTEMPT: Duration = Duration::from_secs(3);

#[derive(Default)]
struct Sample {
    measured: Option<Instant>,
    started: Option<Instant>,
    rtt: Option<Duration>,
    retry: Option<Instant>,
    failures: u8,
}
type Ticket = Rc<RefCell<Sample>>;
type Key = (Rc<str>, u16);

impl Sample {
    fn observe(&mut self, start: Instant, end: Instant, ok: bool) {
        if self.started.is_some_and(|prev| start < prev) {
            return;
        }
        self.measured = Some(end);
        self.started = Some(start);
        if ok {
            let t = (end - start).max(Duration::from_nanos(1));
            self.rtt = Some(self.rtt.map_or(t, |last| {
                if last < t {
                    last + (t - last) / 4
                } else {
                    last - (last - t) / 4
                }
            }));
            self.retry = None;
            self.failures = 0;
        } else {
            self.rtt = None;
            self.failures = (self.failures + 1).min(3);
            self.retry = Some(end + Duration::from_secs(30 << (self.failures - 1)));
        }
    }
    fn delayed(&self, now: Instant) -> bool {
        self.retry.is_some_and(|until| until > now)
    }
}

struct History {
    used: Instant,
    stamp: u64,
    requests: u64,
    preferred: Option<Ipv4Addr>,
    samples: Vec<(Ipv4Addr, Ticket)>,
}

// Freeze the rank before awaiting the first dial. A concurrent connection
// may update the same ticket, but must not reorder this request's retries.
struct Candidate {
    ip: Ipv4Addr,
    sample: Ticket,
    rank: (bool, Duration),
}

impl History {
    fn reconcile(&mut self, ips: &[Ipv4Addr], now: Instant) {
        let fresh = |s: &Ticket| {
            s.borrow()
                .measured
                .is_none_or(|t| now.duration_since(t) < TTL)
        };
        if self.samples.len() == ips.len()
            && self
                .samples
                .iter()
                .zip(ips)
                .all(|((ip, ticket), new)| ip == new && fresh(ticket))
        {
            return;
        }
        // DNS changes are infrequent. Only carry over tickets for addresses
        // still present, even when a removed address quickly returns.
        let mut by_ip: HashMap<_, _> = self.samples.drain(..).filter(|(_, t)| fresh(t)).collect();
        self.samples.reserve(ips.len());
        for &ip in ips {
            self.samples
                .push((ip, by_ip.entry(ip).or_default().clone()));
        }
    }

    fn order(&mut self, ips: &[Ipv4Addr], now: Instant) -> (&'static str, Vec<Candidate>) {
        self.used = now;
        self.requests += 1;
        self.reconcile(ips, now);
        let mut ranked = Vec::with_capacity(ips.len());
        let mut best = 0;
        let mut preferred = None;
        let mut saw_delay = false;
        let mut reason = "dns_order";
        for (i, (ip, ticket)) in self.samples.iter_mut().enumerate() {
            let sample = ticket.borrow();
            let delayed = sample.delayed(now);
            if !delayed && saw_delay {
                reason = "failure_backoff";
            }
            saw_delay |= delayed;
            let rank = (delayed, sample.rtt.unwrap_or(Duration::MAX));
            ranked.push(Candidate {
                ip: *ip,
                sample: ticket.clone(),
                rank,
            });
            if rank < ranked[best].rank {
                best = i;
            }
            if Some(*ip) == self.preferred {
                preferred = Some(i);
            }
        }
        let (delayed, fastest) = ranked[best].rank;
        if !delayed && fastest != Duration::MAX {
            reason = "latency";
            if let Some(i) = preferred {
                let (delayed, prev) = ranked[i].rank;
                if !delayed
                    && prev != Duration::MAX
                    && prev - fastest <= (prev / 10).max(Duration::from_millis(1))
                {
                    best = i;
                }
            }
            self.preferred = Some(ranked[best].ip);
        }
        // Rotate, don't swap: DNS order still breaks ties on fallback.
        ranked[..=best].rotate_right(1);
        if self.requests.is_multiple_of(8)
            && let Some((i, _)) = ranked
                .iter()
                .enumerate()
                .skip(1)
                .filter(|(_, c)| !c.rank.0)
                .min_by_key(|(_, c)| (c.sample.borrow().measured, c.rank))
        {
            ranked[..=i].rotate_right(1);
            reason = "explore";
        }
        (reason, ranked)
    }
}

// One selector per egress. A network change invalidates all samples for that line.
#[derive(Default)]
pub struct Nodes {
    link: Option<Rc<Interface>>,
    hosts: HashMap<Key, History>,
    lru: BTreeMap<u64, Key>,
    clock: u64,
}

impl Nodes {
    fn select(
        &mut self,
        host: &str,
        port: u16,
        ips: &[Ipv4Addr],
        now: Instant,
    ) -> (&'static str, Vec<Candidate>) {
        let key = (Rc::from(host), port);
        if let Some(old) = self.hosts.get(&key) {
            self.lru.remove(&old.stamp);
            if now.duration_since(old.used) >= TTL {
                self.hosts.remove(&key);
            }
        }
        if !(2..=64).contains(&ips.len()) {
            self.hosts.remove(&key);
            return ("dns_order", Vec::new());
        }
        if self.lru.len() >= 1024
            && let Some((_, old)) = self.lru.pop_first()
        {
            self.hosts.remove(&old);
        }
        self.clock += 1;
        self.lru.insert(self.clock, key.clone());
        let history = self.hosts.entry(key).or_insert_with(|| History {
            used: now,
            stamp: 0,
            requests: 0,
            preferred: None,
            samples: Vec::new(),
        });
        history.stamp = self.clock;
        history.order(ips, now)
    }
}

fn order_retries(selection: &str, candidates: &mut [Candidate]) {
    // Exploration reserves the second attempt for the regular winner,
    // including when hysteresis kept it ahead of a slightly faster address.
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
    ips: Vec<Ipv4Addr>,
) -> Result<(TcpStream, Metrics)> {
    #[cfg(test)]
    let iface = if let Some(addr) = echo {
        anyhow::ensure!(addr.ip().is_loopback(), "expected loopback");
        "lo0"
    } else {
        iface
    };
    let begin = Instant::now();
    let (link, selection, mut samples) = {
        let mut n = nodes.borrow_mut();
        let link = Interface::refresh(iface, n.link.as_deref());
        if link.as_ref().ok() != n.link.as_deref() {
            *n = Nodes::default();
        }
        let new = link?;
        let link = n.link.get_or_insert_with(|| Rc::new(new)).clone();
        let (selection, samples) = n.select(host, port, &ips, Instant::now());
        (link, selection, samples)
    };
    let deadline = Instant::now() + BUDGET;
    let mut last = None;
    for (i, &original) in ips.iter().enumerate() {
        let ip = samples.get(i).map_or(original, |c| c.ip);
        let start = Instant::now();
        if start >= deadline {
            break;
        }
        let remaining = deadline - start;
        let limit = if i + 1 == ips.len() {
            remaining
        } else {
            remaining.min(ATTEMPT)
        };
        let to = SocketAddrV4::new(ip, port);
        #[cfg(test)]
        let to = echo.unwrap_or(to);
        let result = timeout(limit, link.connect(iface, to))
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
                return Ok((
                    stream,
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
        assert!(nodes.hosts.is_empty());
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
                    sample.rtt = (latency != 0).then_some(Duration::from_millis(20 + latency));
                    sample.measured = sample
                        .rtt
                        .map(|_| start + Duration::from_millis((i % 4) as u64));
                    let delayed = (round + i) % 5 == 0;
                    if delayed {
                        sample.rtt = None;
                    }
                    sample.retry = delayed.then_some(now + Duration::from_secs(1));
                    records.push((
                        *ip,
                        delayed,
                        sample.rtt.unwrap_or(Duration::MAX),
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
                // Simulate another socket completing while our first dial is in flight.
                for c in &chosen {
                    c.sample.borrow_mut().rtt = None;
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
        assert!(fresh[0].sample.borrow().rtt.is_none());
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
