//! System DNS role. Only launchd can supply the listening sockets.
mod activation;
mod cache;
mod journal;
mod server;
#[cfg(test)]
mod tests;
mod wire;

use super::Policy;
use crate::{dns::decode, flights::Flights, net::Interface};
use anyhow::{Context, Result, bail, ensure};
use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query, ResponseCode, ResponseCode::*},
    rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::{A, PTR},
    },
};
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet},
    fs::File,
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    path::PathBuf,
    rc::Rc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Notify,
    task::JoinSet,
    time::timeout,
};
use wire::{Packet, reply};

const ATTEMPT: Duration = Duration::from_millis(1500);
const FORWARD: Duration = Duration::from_secs(5);

fn safe_label(label: &[u8]) -> bool {
    label
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_'))
}

#[derive(Default)]
struct Hosts {
    names: HashMap<Name, Vec<Ipv4Addr>>,
    reverse: HashMap<Name, Name>,
}

impl Hosts {
    fn read(file: impl Read) -> Result<Self> {
        let mut data = Vec::new();
        file.take((1 << 20) + 1).read_to_end(&mut data)?;
        ensure!(data.len() <= 1 << 20, "hosts file exceeds limit");
        let mut hosts = Self::default();
        for line in String::from_utf8_lossy(&data).lines() {
            let mut words = line
                .split('#')
                .next()
                .unwrap_or_default()
                .split_whitespace();
            let Some(ip) = words.next().and_then(|w| w.parse::<IpAddr>().ok()) else {
                continue;
            };
            for word in words {
                if super::domain(word).is_err() {
                    continue;
                }
                let Ok(mut name) = Name::from_ascii(word.to_ascii_lowercase()) else {
                    continue;
                };
                name.set_fqdn(true);
                hosts
                    .reverse
                    .entry(ip.into())
                    .or_insert_with(|| name.clone());
                let entries = hosts.names.entry(name).or_default();
                if let IpAddr::V4(v4) = ip
                    && !entries.contains(&v4)
                {
                    entries.push(v4);
                }
            }
        }
        Ok(hosts)
    }

    fn local(&self, q: &Message) -> Option<Message> {
        let question = &q.queries()[0];
        let name = question.name();
        let kind = question.query_type();
        if let Some(ips) = self.names.get(name) {
            let mut m = reply(q, NoError);
            m.set_authoritative(true);
            if matches!(kind, RecordType::A | RecordType::ANY) {
                m.add_answers(
                    ips.iter()
                        .map(|ip| Record::from_rdata(name.clone(), 0, RData::A(A(*ip)))),
                );
            }
            return Some(m);
        }
        if kind == RecordType::PTR
            && let Some(host) = self.reverse.get(name)
        {
            let mut m = reply(q, NoError);
            m.set_authoritative(true).add_answer(Record::from_rdata(
                name.clone(),
                0,
                RData::PTR(PTR(host.clone())),
            ));
            return Some(m);
        }
        if (matches!(kind, RecordType::A | RecordType::AAAA) && name.iter().len() < 2)
            || private_reverse(name)
        {
            return Some(reply(q, NXDomain));
        }
        None
    }
}

fn private_reverse(name: &Name) -> bool {
    let mut labels = name.iter().rev();
    if !labels
        .next()
        .is_some_and(|s| s.eq_ignore_ascii_case(b"arpa"))
    {
        return false;
    }
    let Some(zone) = labels.next() else {
        return false;
    };
    let mut parts = labels.take(3);
    let (a, b, c) = (parts.next(), parts.next(), parts.next());
    if zone.eq_ignore_ascii_case(b"in-addr") {
        if matches!(a, Some(b"10" | b"127" | b"0"))
            || matches!(
                (a, b),
                (Some(b"192"), Some(b"168")) | (Some(b"169"), Some(b"254"))
            )
            || (a == Some(b"172")
                && b.and_then(|s| std::str::from_utf8(s).ok()?.parse::<u8>().ok())
                    .is_some_and(|n| (16..32).contains(&n)))
        {
            return true;
        }
    } else if zone.eq_ignore_ascii_case(b"ip6") {
        if a.is_some_and(|s| s.eq_ignore_ascii_case(b"f"))
            && (matches!(b, Some(b"d" | b"D" | b"c" | b"C"))
                || (b.is_some_and(|s| s.eq_ignore_ascii_case(b"e"))
                    && matches!(c, Some(b"8" | b"9" | b"a" | b"A" | b"b" | b"B"))))
        {
            return true;
        }
    } else {
        return false;
    }
    name.parse_arpa_name()
        .is_ok_and(|ip| ip.prefix_len() == ip.max_prefix_len() && !wire::public(ip.addr()))
}

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
struct Upstream {
    wired: bool,
    ip: Ipv4Addr,
}

struct Answer {
    packet: Rc<Packet>,
    age: u32,
    cached: bool,
}

impl Answer {
    fn fresh(packet: Rc<Packet>) -> Self {
        Self {
            packet,
            age: 0,
            cached: false,
        }
    }
    fn local(m: &Message) -> Result<Self> {
        Ok(Self::fresh(Rc::new(Packet::new(m)?)))
    }
}

struct Resolver {
    policy: Policy,
    interfaces: [String; 2],
    hosts: Hosts,
    cache: RefCell<cache::Cache>,
    expiry_changed: Notify,
    flights: Flights<Rc<Packet>>,
    preferred: [Cell<Option<Ipv4Addr>>; 2],
    probes: RefCell<HashMap<Name, Upstream>>,
    blocked: RefCell<HashSet<Upstream>>,
    #[cfg(test)]
    fixtures: HashMap<Upstream, SocketAddrV4>,
}

impl Resolver {
    fn new(policy: Policy, wired: String, wifi: String, hosts: Hosts) -> Result<Self> {
        ensure!(
            !wired.is_empty() && !wifi.is_empty() && wired != wifi,
            "DNS interfaces must differ"
        );
        Ok(Self {
            policy,
            interfaces: [wifi, wired],
            hosts,
            cache: RefCell::default(),
            expiry_changed: Notify::new(),
            flights: Flights::default(),
            preferred: Default::default(),
            probes: RefCell::default(),
            blocked: RefCell::default(),
            #[cfg(test)]
            fixtures: HashMap::new(),
        })
    }

    fn select(&self, name: &Name) -> (&[Ipv4Addr], bool) {
        // An escaped dot inside a label is never a routing boundary. Only
        // complete labels on its right can still match a configured suffix.
        let mut suffix = String::with_capacity(name.len());
        for label in name.iter() {
            if !safe_label(label) {
                suffix.clear();
                continue;
            }
            if !suffix.is_empty() {
                suffix.push('.');
            }
            if let Ok(label) = std::str::from_utf8(label) {
                suffix.push_str(label);
            }
        }
        suffix.make_ascii_lowercase();
        self.policy.lookup(&suffix)
    }

    fn endpoint(&self, server: Upstream) -> (&str, SocketAddrV4) {
        #[cfg(test)]
        if let Some(addr) = self.fixtures.get(&server) {
            assert!(addr.ip().is_loopback());
            return ("lo0", *addr);
        }
        (
            &self.interfaces[server.wired as usize],
            SocketAddrV4::new(server.ip, 53),
        )
    }

    async fn exchange(&self, server: Upstream, request: &[u8], tcp: bool) -> Result<Message> {
        let (iface, to) = self.endpoint(server);
        let interface = Interface::read(iface)?;
        if tcp {
            let mut conn = interface.connect(iface, to).await?;
            send_frame(&mut conn, request).await?;
            return decode(&read_frame(&mut conn).await?);
        }
        let socket = interface.datagram(iface, to).await?;
        ensure!(
            socket.send(request).await? == request.len(),
            "short UDP send"
        );
        let mut data = [0; 4097];
        let len = socket.recv(&mut data).await?;
        ensure!(len < data.len(), "oversized UDP answer");
        decode(&data[..len])
    }

    async fn request(&self, server: Upstream, q: &Message) -> Result<Message> {
        let mut q = q.clone();
        q.set_id(getrandom::u32().context("DNS request ID")? as u16);
        if let Some(opt) = q.extensions_mut() {
            opt.set_max_payload(1232);
        }
        let data = q.to_vec()?;
        let mut m = timeout(ATTEMPT, self.exchange(server, &data, false)).await??;
        if m.truncated() {
            wire::validate(&q, &m)?;
            m = timeout(ATTEMPT, self.exchange(server, &data, true)).await??;
        }
        wire::clean(&q, m, self.policy.max_ttl)
    }

    async fn forward(&self, q: &Message) -> Result<Rc<Packet>> {
        let (servers, wired) = self.select(q.queries()[0].name());
        let preferred = &self.preferred[wired as usize];
        let start = servers
            .iter()
            .position(|ip| Some(*ip) == preferred.get())
            .unwrap_or(0);
        let mut last = None;
        // Retry only within this suffix's chosen group, even when its
        // preferred interface disappears during an exchange.
        for &ip in servers[start..].iter().chain(&servers[..start]) {
            let server = Upstream { ip, wired };
            if self.blocked.borrow().contains(&server) {
                continue;
            }
            match self.request(server, q).await.and_then(|m| Packet::new(&m)) {
                Ok(packet) if !self.blocked.borrow().contains(&server) => {
                    preferred.set(Some(ip));
                    return Ok(Rc::new(packet));
                }
                Err(error) => last = Some(error),
                _ => {}
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("no usable DNS upstream")))
    }

    async fn resolve(&self, q: &Message) -> Result<Answer> {
        let question = &q.queries()[0];
        if question.query_class() != DNSClass::IN
            || matches!(u16::from(question.query_type()), 250..=252)
        {
            return Answer::local(&reply(q, Refused));
        }
        if let Some(&server) = self.probes.borrow().get(question.name()) {
            self.blocked.borrow_mut().insert(server);
            bail!("DNS forwarding loop detected");
        }
        if let Some(local) = self.hosts.local(q) {
            return Answer::local(&local);
        }
        if !q.recursion_desired() {
            return Answer::local(&reply(q, Refused));
        }
        let lookup = self.cache.borrow_mut().lookup(q, Instant::now());
        let key = match lookup {
            cache::Lookup::Hit(answer) => return Ok(answer),
            cache::Lookup::Bypass => {
                return Ok(Answer::fresh(timeout(FORWARD, self.forward(q)).await??));
            }
            cache::Lookup::Miss(key) => key,
        };
        let value = self
            .flights
            .lookup(&key, async {
                let value = timeout(FORWARD, self.forward(q)).await??;
                let mut cache = self.cache.borrow_mut();
                let next = cache.next_expiry();
                cache.insert(&key, value.clone(), &self.policy, Instant::now());
                if cache.next_expiry() != next {
                    self.expiry_changed.notify_one();
                }
                Ok(value)
            })
            .await?;
        Ok(Answer::fresh(value))
    }

    async fn reclaim(&self) {
        let next = self.cache.borrow().next_expiry();
        if let Some(next) = next {
            tokio::select! {
                _=self.expiry_changed.notified()=>{},
                _=tokio::time::sleep_until(next.into())=>self.cache.borrow_mut().reclaim(Instant::now()),
            }
        } else {
            self.expiry_changed.notified().await;
        }
    }

    fn probes(self: &Rc<Self>) -> Result<JoinSet<()>> {
        let mut tasks = JoinSet::new();
        let all = self
            .policy
            .servers
            .iter()
            .map(|&ip| Upstream { wired: false, ip })
            .chain(
                self.policy
                    .domains
                    .values()
                    .flatten()
                    .map(|&ip| Upstream { wired: true, ip }),
            )
            .collect::<HashSet<_>>();
        for server in all {
            let nonce = getrandom::u64().context("probe nonce")?;
            let name = Name::from_ascii(format!(
                "{nonce:016x}{:016x}.test.",
                getrandom::u64().context("probe nonce")?
            ))?;
            self.probes.borrow_mut().insert(name.clone(), server);
            let mut q = Message::new();
            q.set_id(nonce as u16)
                .set_recursion_desired(true)
                .add_query(Query::query(name, RecordType::TXT));
            let data = q.to_vec()?;
            let resolver = self.clone();
            tasks.spawn_local(async move {
                let _ = timeout(
                    Duration::from_secs(2),
                    resolver.exchange(server, &data, false),
                )
                .await;
            });
        }
        Ok(tasks)
    }
}

async fn read_frame(conn: &mut TcpStream) -> Result<Vec<u8>> {
    let n = usize::from(conn.read_u16().await?);
    ensure!(n >= 12, "short DNS frame");
    let mut data = vec![0; n];
    conn.read_exact(&mut data).await?;
    Ok(data)
}

async fn send_frame(conn: &mut TcpStream, data: &[u8]) -> Result<()> {
    conn.write_u16(u16::try_from(data.len())?).await?;
    conn.write_all(data).await?;
    Ok(())
}

struct Options {
    policy: PathBuf,
    wired: String,
    wifi: String,
}
impl Options {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self> {
        let (mut policy, mut wired, mut wifi) = (None, None, None);
        while let Some(arg) = args.next() {
            let opt = arg
                .strip_prefix("--")
                .or_else(|| arg.strip_prefix('-'))
                .context("expected DNS worker flag")?;
            let (flag, val) = opt
                .split_once('=')
                .map_or((opt, None), |(f, v)| (f, Some(v.to_owned())));
            let slot = match flag {
                "policy" => &mut policy,
                "wired-interface" => &mut wired,
                "wifi-interface" => &mut wifi,
                _ => bail!("unknown DNS worker flag"),
            };
            ensure!(slot.is_none(), "repeated DNS worker flag");
            *slot = Some(
                val.or_else(|| args.next())
                    .filter(|s| !s.is_empty())
                    .context("missing DNS worker value")?,
            );
        }
        let policy = PathBuf::from(policy.context("missing policy")?);
        ensure!(policy.is_absolute(), "expected absolute policy path");
        Ok(Self {
            policy,
            wired: wired.context("missing wired interface")?,
            wifi: wifi.context("missing Wi-Fi interface")?,
        })
    }
}

pub(crate) fn run(args: impl Iterator<Item = String>) -> Result<()> {
    // Darwin represents the nobody account as uid -2.
    ensure!(
        unsafe { libc::geteuid() } == u32::MAX - 1,
        "DNS worker must run as nobody"
    );
    let opts = Options::parse(args)?;
    let policy = Policy::load(&opts.policy)?;
    let hosts = Hosts::read(File::open("/etc/hosts")?)?;
    let resolver = Resolver::new(policy, opts.wired, opts.wifi, hosts)?;
    let networks = activation::networks()?;
    let log = journal::Journal::new(&resolver.policy.query_log)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = tokio::task::LocalSet::new().block_on(&rt, async {
        let listeners = activation::activate(&resolver.policy)?;
        server::serve(resolver, networks, log, listeners, server::shutdown()).await
    });
    rt.shutdown_timeout(Duration::from_secs(2));
    result
}
