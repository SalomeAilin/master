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
    samples: HashMap<Ipv4Addr, Ticket>,
}

impl History {
    fn order(&mut self, ips: &mut [Ipv4Addr], now: Instant) -> &'static str {
        self.used = now;
        self.requests += 1;
        // Only retained answers share their samples with pending attempts.
        let mut next = HashMap::with_capacity(ips.len());
        for ip in ips.iter() {
            next.entry(*ip).or_insert_with(|| {
                self.samples
                    .remove(ip)
                    .filter(|s| {
                        s.borrow()
                            .measured
                            .is_none_or(|t| now.duration_since(t) < TTL)
                    })
                    .unwrap_or_default()
            });
        }
        self.samples = next;
        let mut reason = "dns_order";
        let key = |ip: &Ipv4Addr| {
            let s = self.samples[ip].borrow();
            (s.delayed(now), s.rtt.unwrap_or(Duration::MAX))
        };
        if !ips.is_sorted_by_key(key) {
            ips.sort_by_key(key);
            reason = "failure_backoff";
        }
        let best = key(&ips[0]);
        if !best.0 && best.1 != Duration::MAX {
            reason = "latency";
            if let Some(i) = ips.iter().position(|ip| Some(*ip) == self.preferred) {
                let (delayed, prev) = key(&ips[i]);
                if !delayed
                    && prev != Duration::MAX
                    && prev - best.1 <= (prev / 10).max(Duration::from_millis(1))
                {
                    ips[..=i].rotate_right(1);
                }
            }
            self.preferred = Some(ips[0]);
        }
        if self.requests.is_multiple_of(8)
            && let Some((i, _)) = ips
                .iter()
                .enumerate()
                .skip(1)
                .filter(|(_, ip)| !self.samples[ip].borrow().delayed(now))
                .min_by_key(|(_, ip)| self.samples[ip].borrow().measured)
        {
            ips[..=i].rotate_right(1);
            reason = "explore";
        }
        reason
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
        ips: &mut [Ipv4Addr],
        now: Instant,
    ) -> (&'static str, Vec<Ticket>) {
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
            samples: HashMap::new(),
        });
        history.stamp = self.clock;
        let selection = history.order(ips, now);
        (
            selection,
            ips.iter().map(|ip| history.samples[ip].clone()).collect(),
        )
    }
}

pub async fn connect(
    nodes: &RefCell<Nodes>,
    iface: &str,
    host: &str,
    port: u16,
    #[cfg(test)] echo: Option<SocketAddrV4>,
    mut ips: Vec<Ipv4Addr>,
) -> Result<(TcpStream, Metrics)> {
    #[cfg(test)]
    let iface = if let Some(addr) = echo {
        anyhow::ensure!(addr.ip().is_loopback(), "expected loopback");
        "lo0"
    } else {
        iface
    };
    let begin = Instant::now();
    let (link, selection, samples) = {
        let mut n = nodes.borrow_mut();
        let link = Interface::refresh(iface, n.link.as_deref());
        if link.as_ref().ok() != n.link.as_deref() {
            *n = Nodes::default();
        }
        let link = Rc::new(link?);
        n.link = Some(link.clone());
        let (selection, samples) = n.select(host, port, &mut ips, Instant::now());
        (link, selection, samples)
    };
    let deadline = Instant::now() + BUDGET;
    let mut last = anyhow!("dial budget exhausted");
    for (i, &ip) in ips.iter().enumerate() {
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
            sample.borrow_mut().observe(start, end, result.is_ok());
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
            Err(err) => last = err,
        }
    }
    Err(last)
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
        let mut ips = [a, b];
        let (_, tickets) = nodes.select("host", 443, &mut ips, now);
        tickets[0]
            .borrow_mut()
            .observe(now, now + Duration::from_millis(20), true);
        tickets[1]
            .borrow_mut()
            .observe(now, now + Duration::from_millis(5), true);
        let at = now + Duration::from_secs(1);
        for _ in 2..8 {
            assert_eq!(nodes.select("host", 443, &mut ips, at).0, "latency");
            assert_eq!(ips[0], b);
        }
        assert_eq!(nodes.select("host", 443, &mut ips, at).0, "explore");
        assert_eq!(ips[0], a);
        tickets[1].borrow_mut().observe(at, at, false);
        tickets[1].borrow_mut().observe(now, at, true);
        assert!(tickets[1].borrow().delayed(at));
        nodes.select("host", 443, &mut ips, at);
        assert_eq!(ips[0], a);
        nodes.select("host", 443, &mut [a, Ipv4Addr::new(8, 8, 8, 8)], at);
        let (_, after) = nodes.select("host", 443, &mut ips, at);
        assert!(!Rc::ptr_eq(&tickets[1], &after[1]));
        assert_eq!(nodes.select("host", 443, &mut ips, at + TTL).0, "dns_order");
        assert!(nodes.select("host", 443, &mut [b], at + TTL).1.is_empty());
        assert!(nodes.hosts.is_empty());
    }
}
