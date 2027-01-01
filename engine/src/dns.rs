use crate::{
    config::{Dns, Egress, Source, public},
    net::Interface,
    nodes::Nodes,
    rules::LIMIT,
    stats::Meter,
};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
    serialize::binary::{BinDecodable, BinDecoder},
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, Response, StatusCode,
    body::Incoming,
    client::conn::{http1, http2},
    header,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeSet, HashMap},
    net::{Ipv4Addr, SocketAddrV4},
    rc::Rc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Mutex,
    task::spawn_local,
    time::timeout,
};
use tokio_native_tls::TlsConnector;

type Sender = http1::SendRequest<Full<Bytes>>;
const DNS_TYPE: &str = "application/dns-message";

const REUSE: Duration = Duration::from_secs(90);
type H2Sender = http2::SendRequest<Full<Bytes>>;

enum DnsChannel {
    Single(Sender),
    Shared(H2Sender),
}

async fn dns_channel<T>(stream: T, alpn: Option<&[u8]>) -> Result<DnsChannel>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match alpn {
        Some(b"h2") => {
            let (tx, conn) = http2::Builder::new(TokioExecutor::new())
                .initial_stream_window_size(65535)
                .initial_connection_window_size(256 * 1024)
                .max_header_list_size(16 * 1024)
                .max_send_buf_size(16 * 1024)
                .handshake(TokioIo::new(stream))
                .await?;
            spawn_local(async move {
                let _ = conn.await;
            });
            Ok(DnsChannel::Shared(tx))
        }
        None | Some(b"http/1.1") => Ok(DnsChannel::Single(channel(stream).await?)),
        _ => bail!("unexpected DNS protocol"),
    }
}

struct Session {
    link: Rc<Interface>,
    channel: DnsChannel,
    used: Instant,
}

#[derive(Default)]
struct Sessions {
    idle: RefCell<smallvec::SmallVec<[Session; 1]>>,
    opening: Mutex<()>,
    single_until: Cell<Option<Instant>>,
}

impl Session {
    fn shared(&self) -> Option<Self> {
        let DnsChannel::Shared(tx) = &self.channel else {
            return None;
        };
        Some(Self {
            link: self.link.clone(),
            channel: DnsChannel::Shared(tx.clone()),
            used: self.used,
        })
    }

    fn closed(&self) -> bool {
        match &self.channel {
            DnsChannel::Single(tx) => tx.is_closed(),
            DnsChannel::Shared(tx) => tx.is_closed(),
        }
    }

    async fn send(&mut self, name: &str, bytes: Bytes) -> Result<Bytes> {
        let builder = match self.channel {
            DnsChannel::Single(_) => Request::post("/dns-query").header(header::HOST, name),
            DnsChannel::Shared(_) => {
                Request::post(format!("https://{name}/dns-query")).version(hyper::Version::HTTP_2)
            }
        };
        let request = builder
            .header(header::CONTENT_TYPE, DNS_TYPE)
            .header(header::ACCEPT, DNS_TYPE)
            .body(Full::new(bytes))?;
        let response = match &mut self.channel {
            DnsChannel::Single(tx) => tx.send_request(request).await,
            DnsChannel::Shared(tx) => tx.send_request(request).await,
        }?;
        ensure!(
            response.status() == StatusCode::OK
                && response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .is_some_and(|v| v == DNS_TYPE),
            "invalid DoH HTTP response"
        );
        body(response, 65535).await
    }
}

impl Sessions {
    fn take(&self, link: &Interface) -> Option<Session> {
        let mut idle = self.idle.borrow_mut();
        let now = Instant::now();
        idle.retain(|s| {
            *s.link == *link
                && !s.closed()
                && (now.duration_since(s.used) < REUSE
                    || matches!(s.channel, DnsChannel::Shared(_)) && Rc::strong_count(&s.link) > 1)
        });
        while let Some(s) = idle.last() {
            match &s.channel {
                DnsChannel::Shared(tx) if tx.is_ready() => return s.shared(),
                DnsChannel::Single(tx) if tx.is_ready() => return idle.pop(),
                _ => {
                    idle.pop();
                }
            }
        }
        None
    }

    fn finish(&self, mut s: Session) {
        let mut idle = self.idle.borrow_mut();
        match &s.channel {
            DnsChannel::Single(tx) if !tx.is_closed() => {
                if let Some(other) = idle.last()
                    && (*other.link != *s.link || matches!(other.channel, DnsChannel::Shared(_)))
                {
                    return;
                }
                let limit = if self.single_until.get().is_some() {
                    8
                } else {
                    1
                };
                if idle.len() >= limit {
                    idle.remove(0);
                }
                s.used = Instant::now();
                idle.push(s);
            }
            DnsChannel::Shared(_) => {
                if let Some(c) = idle.last_mut()
                    && Rc::ptr_eq(&c.link, &s.link)
                {
                    c.used = Instant::now();
                }
            }
            _ => {}
        }
    }

    fn discard(&self, s: &Session) {
        self.idle
            .borrow_mut()
            .retain(|v| !Rc::ptr_eq(&s.link, &v.link) || (v.used > s.used && !v.closed()));
    }

    async fn acquire(
        &self,
        iface: &str,
        multiplex: bool,
        open: impl AsyncFnOnce(&Interface, bool) -> Result<DnsChannel>,
    ) -> Result<(Session, bool)> {
        let negotiate = || multiplex && self.single_until.get().is_none_or(|t| Instant::now() >= t);
        let mut guard = if negotiate() {
            Some(self.opening.lock().await)
        } else {
            None
        };
        let link = Interface::refresh(iface, self.idle.borrow().last().map(|s| &*s.link))?;
        if let Some(s) = self.take(&link) {
            return Ok((s, true));
        }
        if !negotiate() {
            guard = None;
        }
        let channel = open(&link, guard.is_some()).await?;
        ensure!(link.is_current(iface), "DNS interface changed during setup");
        let s = Session {
            link: Rc::new(link),
            channel,
            used: Instant::now(),
        };
        if let Some(shared) = s.shared() {
            self.single_until.set(None);
            self.idle.replace(smallvec::smallvec![shared]);
        } else if guard.is_some() {
            self.single_until.set(Some(Instant::now() + REUSE));
        }
        Ok((s, false))
    }
}

async fn channel<T: AsyncRead + AsyncWrite + Unpin + 'static>(stream: T) -> Result<Sender> {
    let (tx, conn) = http1::handshake(TokioIo::new(stream)).await?;
    spawn_local(async move {
        let _ = conn.await;
    });
    Ok(tx)
}

async fn body(response: Response<Incoming>, limit: usize) -> Result<Bytes> {
    Ok(Limited::new(response.into_body(), limit)
        .collect()
        .await
        .map_err(anyhow::Error::from_boxed)?
        .to_bytes())
}

const MAX_ANSWERS: usize = 4096;

struct Answer {
    until: Instant,
    ips: Ips,
    hits: u8,
    window: u8,
    previous_left: u8,
}

impl Answer {
    fn hit(&mut self, left: Duration) -> bool {
        self.hits = self.hits.saturating_add(1);
        if self.window == 0 || left.as_secs() > u64::from(self.window * 2) {
            return false;
        }
        let remaining = left.as_secs() as u8;
        let gap = self.previous_left.saturating_sub(remaining);
        self.previous_left = remaining;
        (self.hits >= 2 && left <= Duration::from_secs(3))
            || (self.hits >= 3
                && gap <= self.window
                && left <= Duration::from_secs(u64::from((gap + 1).min(self.window))))
    }
}

#[derive(Default)]
struct Answers {
    entries: HashMap<Rc<str>, Answer>,
    expiry: BTreeSet<(Instant, Rc<str>)>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Ips {
    One(Ipv4Addr),
    Pair([Ipv4Addr; 2]),
    Many(Rc<[Ipv4Addr]>),
}

impl Ips {
    pub(crate) fn checked(ips: &[Ipv4Addr]) -> Result<Self> {
        ensure!(
            !ips.is_empty() && ips.iter().copied().all(public),
            "private or unsupported DNS destination rejected"
        );
        Ok(Self::from_slice(ips))
    }

    fn from_slice(ips: &[Ipv4Addr]) -> Self {
        match *ips {
            [ip] => Self::One(ip),
            [a, b] => Self::Pair([a, b]),
            _ => Self::Many(Rc::from(ips)),
        }
    }

    pub(crate) fn as_slice(&self) -> &[Ipv4Addr] {
        match self {
            Self::One(ip) => std::slice::from_ref(ip),
            Self::Pair(ips) => ips,
            Self::Many(ips) => ips,
        }
    }

    pub(crate) fn retain_after_first(&mut self, mut keep: impl FnMut(Ipv4Addr) -> bool) {
        let ips = self.as_slice();
        let Some(i) = (1..ips.len()).find(|&i| !keep(ips[i])) else {
            return;
        };
        let mut kept = smallvec::SmallVec::<[Ipv4Addr; 64]>::with_capacity(ips.len() - 1);
        kept.extend_from_slice(&ips[..i]);
        for &ip in &ips[i + 1..] {
            if keep(ip) {
                kept.push(ip);
            }
        }
        *self = Self::from_slice(&kept);
    }
}

impl Answers {
    #[inline]
    fn get(&mut self, host: &str, now: Instant) -> Option<(&Ips, Option<&Instant>)> {
        for _ in 0..8 {
            if self.expiry.first().is_none_or(|(until, _)| *until > now) {
                break;
            }
            self.evict();
        }
        let entry = self.entries.get_mut(host)?;
        let left = entry.until.checked_duration_since(now)?;
        if left.is_zero() {
            return None;
        }
        let refresh = entry.hit(left).then_some(&entry.until);
        Some((&entry.ips, refresh))
    }

    fn remove(&mut self, host: &str) -> Option<Rc<str>> {
        let (key, answer) = self.entries.remove_entry(host)?;
        self.expiry.remove(&(answer.until, key.clone()));
        Some(key)
    }

    #[cold]
    fn evict(&mut self) {
        if let Some((_, key)) = self.expiry.pop_first() {
            self.entries.remove(&key);
            let capacity = self.entries.capacity();
            if capacity >= 512 && self.entries.len() <= capacity / 8 {
                self.entries.shrink_to((self.entries.len() * 2).max(128));
            }
        }
    }

    fn make_room(&mut self, now: Instant) {
        let cold = self.expiry.iter().take(8).find_map(|(until, name)| {
            (*until <= now || self.entries.get(name)?.hits == 0).then(|| name.clone())
        });
        if let Some(name) = cold {
            self.remove(&name);
        } else {
            self.evict();
        }
    }

    fn insert(&mut self, host: &str, now: Instant, ttl: Duration, ips: Ips) {
        let until = now + ttl;
        let key = if let Some(key) = self.remove(host) {
            key
        } else {
            if self.entries.len() >= MAX_ANSWERS {
                self.make_room(now);
            }
            Rc::from(host)
        };
        self.expiry.insert((until, key.clone()));
        self.entries.insert(
            key,
            Answer {
                until,
                ips,
                hits: 0,
                window: if ttl.as_secs() < 10 {
                    0
                } else {
                    (ttl.as_secs() / 6).clamp(3, 10) as u8
                },
                previous_left: u8::MAX,
            },
        );
    }
}

type Flights = crate::flights::Flights<Ips>;

pub struct Outbound {
    pub iface: String,
    pub nodes: RefCell<Nodes>,
    dns: Dns,
    tls: TlsConnector,
    dns_tls: Option<TlsConnector>,
    sessions: Sessions,
    last_refresh: Cell<Option<Instant>>,
    answers: RefCell<Answers>,
    flights: Flights,
}

impl Outbound {
    pub fn new(e: Egress) -> Result<Rc<Self>> {
        Ok(Rc::new(Self::base(e)?))
    }

    fn base(e: Egress) -> Result<Self> {
        let tls = native_tls::TlsConnector::builder()
            .min_protocol_version(Some(native_tls::Protocol::Tlsv12))
            .build()?;
        Ok(Self {
            iface: e.interface,
            dns: e.dns,
            nodes: RefCell::default(),
            tls: tls.into(),
            dns_tls: None,
            sessions: Sessions::default(),
            last_refresh: Cell::new(None),
            answers: RefCell::default(),
            flights: Flights::default(),
        })
    }

    pub fn foreign(e: Egress) -> Result<Rc<Self>> {
        let mut out = Self::base(e)?;
        out.dns_tls = Some(
            native_tls::TlsConnector::builder()
                .min_protocol_version(Some(native_tls::Protocol::Tlsv12))
                .request_alpns(&["h2", "http/1.1"])
                .build()?
                .into(),
        );
        Ok(Rc::new(out))
    }

    async fn https(&self, server: &str, to: SocketAddrV4) -> Result<Sender> {
        let stream = Interface::read(&self.iface)?
            .connect(&self.iface, to)
            .await?;
        channel(self.tls.connect(server, stream).await?).await
    }

    async fn open_dns(&self, link: &Interface, negotiate: bool) -> Result<DnsChannel> {
        let to = SocketAddrV4::new(self.dns.address.parse()?, 443);
        let stream = link.connect(&self.iface, to).await?;
        let tls = if negotiate {
            self.dns_tls.as_ref().context("missing DNS connector")?
        } else {
            &self.tls
        };
        let stream = tls.connect(&self.dns.server_name, stream).await?;
        let alpn = if negotiate {
            stream.get_ref().negotiated_alpn()?
        } else {
            None
        };
        dns_channel(stream, alpn.as_deref()).await
    }

    async fn query(
        &self,
        host: &str,
        mut refresh: Option<Session>,
        deadline: tokio::time::Instant,
    ) -> Result<((Ips, Duration), bool)> {
        let mut b = Message::new();
        b.set_id(0)
            .set_recursion_desired(true)
            .add_query(Query::query(Name::from_ascii(host)?, RecordType::A));
        let bytes = Bytes::from(b.to_vec()?);
        let mut retry = refresh.is_none();
        loop {
            let (mut s, reused) = match refresh.take() {
                Some(s) => (s, true),
                None => {
                    self.sessions
                        .acquire(
                            &self.iface,
                            self.dns_tls.is_some(),
                            async |link, negotiate| self.open_dns(link, negotiate).await,
                        )
                        .await?
                }
            };
            let data = match tokio::time::timeout_at(
                deadline,
                s.send(&self.dns.server_name, bytes.clone()),
            )
            .await
            {
                Ok(Ok(data)) => data,
                Ok(Err(e)) => {
                    let stale = e.downcast_ref::<hyper::Error>().is_some_and(|e| {
                        e.is_closed() || e.is_canceled() || e.is_incomplete_message() || s.closed()
                    });
                    if stale {
                        self.sessions.discard(&s);
                    }
                    if stale && retry && reused {
                        retry = false;
                        continue;
                    }
                    return Err(e);
                }
                Err(e) => {
                    self.sessions.discard(&s);
                    return Err(e.into());
                }
            };
            ensure!(
                s.link.is_current(&self.iface),
                "DNS interface changed during query"
            );
            let answer = parse_answers(host, &data)?;
            self.sessions.finish(s);
            return Ok((answer, reused));
        }
    }

    fn refresh(self: &Rc<Self>, host: &str, until: Instant, now: Instant) {
        if self
            .last_refresh
            .get()
            .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(30))
        {
            return;
        }
        let Some(s) = self.sessions.idle.borrow().last().and_then(Session::shared) else {
            return;
        };
        if s.closed() || s.used.elapsed() >= REUSE {
            return;
        }
        self.last_refresh.set(Some(now));
        let name = host.to_owned();
        let resolver = self.clone();
        spawn_local(async move {
            let current = resolver
                .answers
                .borrow()
                .entries
                .get(name.as_str())
                .map(|a| a.until);
            let same = resolver
                .sessions
                .idle
                .borrow()
                .last()
                .is_some_and(|v| Rc::ptr_eq(&s.link, &v.link));
            if same
                && current == Some(until)
                && Instant::now() < until
                && s.link.is_current(&resolver.iface)
            {
                let _ = resolver.lookup_miss(&name, Some(s), None).await;
            }
        });
    }

    pub async fn lookup(self: &Rc<Self>, host: &str, meter: Option<Meter<'_>>) -> Result<Ips> {
        if !self.dns.hosts.is_empty() {
            let ips = self
                .dns
                .hosts
                .get(host)
                .context("host missing from fixture DNS")?;
            return Ips::checked(ips);
        }
        let now = Instant::now();
        if let Some((ips, refresh)) = self.answers.borrow_mut().get(host, now) {
            if let Some(m) = meter {
                m.dns(true);
            }
            if let Some(&until) = refresh
                && self.dns_tls.is_some()
            {
                self.refresh(host, until, now);
            }
            return Ok(ips.clone());
        }
        if let Some(m) = meter {
            m.dns(false);
        }
        Box::pin(self.lookup_miss(host, None, meter)).await
    }

    async fn lookup_miss(
        &self,
        host: &str,
        refresh: Option<Session>,
        meter: Option<Meter<'_>>,
    ) -> Result<Ips> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        tokio::time::timeout_at(
            deadline,
            self.flights.lookup(host, async {
                let ((ips, ttl), reused) = Box::pin(self.query(host, refresh, deadline)).await?;
                if let Some(m) = meter {
                    m.doh(reused);
                }
                let mut answers = self.answers.borrow_mut();
                if !ttl.is_zero() {
                    answers.insert(host, Instant::now(), ttl, ips.clone());
                } else {
                    answers.remove(host);
                }
                Ok(ips)
            }),
        )
        .await?
    }

    pub async fn fetch(
        self: &Rc<Self>,
        source: &Source,
        etag: Option<&str>,
    ) -> Result<Option<(Bytes, Option<String>)>> {
        self.fetch_limited(source, etag, LIMIT).await
    }

    pub(crate) async fn fetch_limited(
        self: &Rc<Self>,
        source: &Source,
        etag: Option<&str>,
        limit: usize,
    ) -> Result<Option<(Bytes, Option<String>)>> {
        let uri = source.uri()?;
        let host = uri.host().context("missing server")?;
        let secure = uri.scheme_str() == Some("https");
        let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
        let address = host.parse::<Ipv4Addr>();
        let mut tx = if let Ok(ip) = address
            && ip.is_loopback()
        {
            let stream = Interface::read("lo0")?
                .connect("lo0", SocketAddrV4::new(ip, port))
                .await?;
            if secure {
                channel(self.tls.connect(host, stream).await?).await?
            } else {
                channel(stream).await?
            }
        } else {
            ensure!(secure, "insecure rules endpoint");
            let ips = match address {
                Ok(ip) => Ips::checked(&[ip])?,
                Err(_) => self.lookup(host, None).await?,
            };
            let mut sender = None;
            for &ip in ips.as_slice() {
                if let Ok(Ok(tx)) = timeout(
                    Duration::from_secs(8),
                    self.https(host, SocketAddrV4::new(ip, port)),
                )
                .await
                {
                    sender = Some(tx);
                    break;
                }
            }
            sender.context("rule server unavailable")?
        };
        let mut request = Request::get(uri.path_and_query().map_or("/", |pq| pq.as_str())).header(
            header::HOST,
            uri.authority().context("missing host")?.as_str(),
        );
        if let Some(tag) = etag {
            request = request.header(header::IF_NONE_MATCH, tag);
        }
        let resp = tx
            .send_request(request.body(Full::new(Bytes::new()))?)
            .await?;
        if resp.status() == StatusCode::NOT_MODIFIED && etag.is_some() {
            return Ok(None);
        }
        ensure!(
            resp.status() == StatusCode::OK,
            "rule HTTP status {}",
            resp.status()
        );
        let next = resp
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty() && s.len() <= 1024)
            .map(str::to_owned);
        Ok(Some((body(resp, limit).await?, next)))
    }
}

pub(crate) fn decode(data: &[u8]) -> Result<Message> {
    ensure!(data.len() >= 12, "short DNS header");
    let count = |i: usize| u16::from_be_bytes([data[i], data[i + 1]]) as usize;
    ensure!(
        12 + count(4) * 5 + (count(6) + count(8) + count(10)) * 11 <= data.len(),
        "impossible DNS counts"
    );
    let mut decoder = BinDecoder::new(data);
    let msg = Message::read(&mut decoder)?;
    ensure!(decoder.is_empty(), "trailing DNS data");
    Ok(msg)
}

fn parse_answers(host: &str, data: &[u8]) -> Result<(Ips, Duration)> {
    let packet = decode(data)?;
    ensure!(
        packet.message_type() == MessageType::Response
            && !packet.truncated()
            && packet.id() == 0
            && packet.op_code() == OpCode::Query
            && packet.response_code() == ResponseCode::NoError
            && packet.queries().len() == 1,
        "invalid DNS reply"
    );
    let q = &packet.queries()[0];
    let mut name = Name::from_ascii(host)?;
    name.set_fqdn(true);
    ensure!(
        q.query_class() == DNSClass::IN && q.query_type() == RecordType::A && q.name() == &name,
        "DNS question mismatch"
    );
    let ttl = packet
        .answers()
        .iter()
        .map(|a| {
            if a.ttl() > i32::MAX as u32 {
                0
            } else {
                a.ttl()
            }
        })
        .min()
        .unwrap_or(0)
        .min(300);
    Ok((answer_ips(&packet, name)?, Duration::from_secs(ttl.into())))
}

pub(crate) fn answer_ips(packet: &Message, mut name: Name) -> Result<Ips> {
    for _ in 0..16 {
        let mut ips = smallvec::SmallVec::<[Ipv4Addr; 4]>::new();
        let mut alias = None;
        for a in packet.answers() {
            if a.dns_class() != DNSClass::IN || a.name() != &name {
                continue;
            }
            match a.data() {
                RData::A(ip) => ips.push(ip.0),
                RData::CNAME(next) => {
                    ensure!(alias.is_none(), "ambiguous CNAME");
                    alias = Some(next.0.clone());
                }
                _ => {}
            }
        }
        if let Some(next) = alias {
            ensure!(ips.is_empty(), "conflicting DNS answers");
            name = next;
            continue;
        }
        return Ips::checked(&ips);
    }
    bail!("CNAME chain too long")
}

#[cfg(test)]
mod transport_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn concurrent_misses_share_only_one_egress_and_reclaim_on_cancel() -> Result<()> {
        let a = Flights::default();
        let b = Flights::default();
        let queries = std::cell::Cell::new(0);
        let work = |ip: Ipv4Addr| {
            let queries = &queries;
            async move {
                queries.set(queries.get() + 1);
                tokio::task::yield_now().await;
                Ips::checked(&[ip])
            }
        };
        let local = Ipv4Addr::new(223, 5, 5, 5);
        let remote = Ipv4Addr::new(1, 1, 1, 1);
        let (x, y, z) = tokio::join!(
            a.lookup("h", work(local)),
            a.lookup("h", work(local)),
            b.lookup("h", work(remote))
        );
        assert_eq!(
            (x?, y?, z?),
            (Ips::One(local), Ips::One(local), Ips::One(remote))
        );
        assert_eq!(queries.get(), 2);
        assert!(a.is_empty() && b.is_empty());
        assert!(
            timeout(
                Duration::from_millis(5),
                a.lookup("h", std::future::pending())
            )
            .await
            .is_err()
        );
        assert!(a.is_empty());
        assert!(a.lookup("h", async { bail!("closed") }).await.is_err());
        assert!(a.is_empty());
        assert_eq!(a.lookup("h", work(local)).await?, Ips::One(local));
        Ok(())
    }

    #[test]
    fn cached_addresses_keep_their_order_after_a_caller_filters_them() {
        let now = Instant::now();
        let mut cache = Answers::default();
        for count in [1, 2, 3, 4, 5, 64, 65, 66, 128] {
            let ips: Vec<_> = (0..count)
                .map(|i| Ipv4Addr::new(8, 8, 8, 1 + i % 3))
                .collect();
            cache.insert(
                "host",
                now,
                Duration::from_secs(1),
                Ips::checked(&ips).unwrap(),
            );
            let mut answer = cache.get("host", now).unwrap().0.clone();
            let original = cache.get("host", now).unwrap().0.clone();
            answer.retain_after_first(|_| true);
            if count > 2 {
                assert_eq!(answer.as_slice().as_ptr(), original.as_slice().as_ptr());
            }
            let excluded = Ipv4Addr::new(8, 8, 8, 2);
            answer.retain_after_first(|ip| ip != excluded);
            assert_eq!(
                answer.as_slice(),
                ips.iter()
                    .copied()
                    .filter(|&ip| ip != excluded)
                    .collect::<Vec<_>>()
            );
            assert_eq!(cache.get("host", now).unwrap().0.as_slice(), ips);
            cache.remove("host");
            assert_eq!(original.as_slice(), ips);
        }
    }

    #[test]
    fn refresh_needs_a_second_hit_and_stops_at_the_original_deadline() {
        let now = Instant::now();
        let mut cache = Answers::default();
        let ttl = Duration::from_secs(10);
        let until = now + ttl;
        let early = until - Duration::from_secs(3);
        let ips = Ips::One(Ipv4Addr::new(1, 1, 1, 1));
        cache.insert("one", now, ttl, ips.clone());
        assert!(cache.get("one", early).unwrap().1.is_none());
        assert_eq!(cache.get("one", early).unwrap().1, Some(&until));
        assert!(cache.get("one", until).is_none());
        cache.insert("two", now, ttl, ips);
        for _ in 0..2 {
            assert!(
                cache
                    .get("two", early - Duration::from_nanos(1))
                    .unwrap()
                    .1
                    .is_none()
            );
        }
        assert_eq!(cache.get("two", early).unwrap().1, Some(&until));
    }

    #[test]
    fn warm_answers_survive_one_off_names_but_not_expiry() {
        let now = Instant::now();
        let mut cache = Answers::default();
        let ip = Ips::One(Ipv4Addr::new(1, 1, 1, 1));
        let ttl = Duration::from_secs(60);
        for i in 0..MAX_ANSWERS {
            cache.insert(&format!("cold-{i}"), now, ttl * 2, ip.clone());
        }
        let mut misses = 0;
        for i in 0..32 {
            let at = now + Duration::from_secs(i);
            if cache.get("active", at).is_none() {
                misses += 1;
                cache.insert("active", at, ttl, ip.clone());
            }
            assert_eq!(cache.get("active", at).unwrap().0, &ip);
            cache.insert(&format!("scan-{i}"), at, ttl * 2, ip.clone());
        }
        assert_eq!(misses, 1);
        assert_eq!(cache.entries.len(), MAX_ANSWERS);
        assert_eq!(cache.expiry.len(), MAX_ANSWERS);
        assert!(cache.get("active", now + ttl).is_none());
    }

    #[test]
    fn warm_refresh_tracks_the_recent_query_gap() {
        let now = Instant::now();
        let mut cache = Answers::default();
        let ttl = Duration::from_secs(60);
        let ip = Ips::One(Ipv4Addr::new(8, 8, 8, 8));
        for (name, visits, expected) in [
            ("regular", [36, 45, 54], true),
            ("burst", [52, 53, 54], false),
            ("rare", [1, 20, 54], false),
            ("early", [33, 41, 49], false),
        ] {
            cache.insert(name, now, ttl, ip.clone());
            let results = visits.map(|i| {
                cache
                    .get(name, now + Duration::from_secs(i))
                    .unwrap()
                    .1
                    .is_some()
            });
            assert_eq!(results, [false, false, expected], "{name}");
            assert!(cache.get(name, now + ttl).is_none());
        }
    }

    #[test]
    fn refresh_and_expiry_do_not_evict_the_new_answer() {
        let now = Instant::now();
        let mut cache = Answers::default();
        let ip = Ipv4Addr::new(1, 1, 1, 1);
        for i in 0..MAX_ANSWERS {
            cache.insert(
                &format!("name-{i}"),
                now,
                Duration::from_secs(i as u64),
                Ips::One(ip),
            );
        }
        cache.insert("name-0", now, Duration::from_secs(7200), Ips::One(ip));
        cache.insert("new", now, Duration::from_secs(3600), Ips::One(ip));
        assert_eq!(cache.expiry.len(), MAX_ANSWERS);
        assert_eq!(cache.entries.len(), MAX_ANSWERS);
        assert_eq!(cache.get("name-1", now), None);
        let after = now + Duration::from_secs(5000);
        assert_eq!(cache.get("new", after), None);
        assert_eq!(cache.entries.len(), MAX_ANSWERS - 8);
        assert_eq!(cache.get("name-0", after).unwrap().0.as_slice(), [ip]);
        assert_eq!(cache.entries.len(), cache.expiry.len());
        let peak = cache.entries.capacity();
        for _ in 0..MAX_ANSWERS / 8 {
            assert_eq!(cache.get("name-0", after).unwrap().0.as_slice(), &[ip]);
        }
        assert_eq!(cache.expiry.len(), 1);
        assert_eq!(cache.entries.len(), 1);
        assert!(cache.entries.capacity() < peak / 2);
    }

    #[test]
    fn ignores_unrelated_addresses_and_caps_ttl() -> Result<()> {
        let mut msg = b"\0\0\x81\x80\0\x01\0\x02\0\0\0\0\x01a\x04test\0\0\x01\0\x01".to_vec();
        msg.extend_from_slice(b"\x01b\xc0\x0e\0\x01\0\x01\0\0\x03\xe8\0\x04\x01\x01\x01\x01");
        msg.extend_from_slice(b"\xc0\x0c\0\x01\0\x01\0\0\x02\x58\0\x04\x08\x08\x08\x08");
        let (ips, ttl) = parse_answers("a.test", &msg)?;
        assert_eq!(ips.as_slice(), [Ipv4Addr::new(8, 8, 8, 8)]);
        let mut private = msg.clone();
        private[msg.len() - 4] = 127;
        assert!(parse_answers("a.test", &private).is_err());
        assert_eq!(ttl, Duration::from_secs(300));
        assert!(parse_answers("b.test", &msg).is_err());
        msg[2] |= 2;
        assert!(parse_answers("a.test", &msg).is_err());
        Ok(())
    }
}
