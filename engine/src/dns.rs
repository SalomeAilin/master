use crate::{
    config::{Dns, Egress, Source, public},
    net::Interface,
    nodes::Nodes,
    rules::LIMIT,
};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use dns_parser::{Builder, Class, Opcode, Packet, QueryClass, QueryType, RData, ResponseCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, Response, StatusCode, body::Incoming, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use std::{
    cell::RefCell,
    collections::{BTreeSet, HashMap},
    net::{Ipv4Addr, SocketAddrV4},
    rc::Rc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::OnceCell,
    task::spawn_local,
    time::timeout,
};
use tokio_native_tls::{TlsConnector, native_tls};

type Sender = http1::SendRequest<Full<Bytes>>;
const DNS_TYPE: &str = "application/dns-message";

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

#[derive(Default)]
struct Answers {
    entries: HashMap<Rc<str>, (Instant, Vec<Ipv4Addr>)>,
    expiry: BTreeSet<(Instant, Rc<str>)>,
}

impl Answers {
    fn get(&mut self, host: &str, now: Instant) -> Option<Vec<Ipv4Addr>> {
        // Reclaim expired entries on demand. Bound the work of any one
        // query after sleep, and never serve an expired answer left behind.
        for _ in 0..8 {
            if self.expiry.first().is_none_or(|(until, _)| *until > now) {
                break;
            }
            self.evict();
        }
        self.entries
            .get(host)
            .filter(|(until, _)| *until > now)
            .map(|(_, ips)| ips.clone())
    }

    fn evict(&mut self) {
        if let Some((_, key)) = self.expiry.pop_first() {
            self.entries.remove(&key);
        }
    }

    fn insert(&mut self, host: &str, until: Instant, ips: Vec<Ipv4Addr>) {
        let key = if let Some((key, (old, _))) = self.entries.remove_entry(host) {
            self.expiry.remove(&(old, key.clone()));
            key
        } else {
            if self.entries.len() >= MAX_ANSWERS {
                self.evict();
            }
            Rc::from(host)
        };
        self.expiry.insert((until, key.clone()));
        self.entries.insert(key, (until, ips));
    }
}

type SharedAnswer = Rc<OnceCell<Result<Vec<Ipv4Addr>, String>>>;

#[derive(Default)]
struct Flights(RefCell<HashMap<String, SharedAnswer>>);

struct Lease<'a> {
    flights: &'a Flights,
    name: &'a str,
    cell: SharedAnswer,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        // Remove completed work immediately, including zero-TTL answers.
        // A cancelled initializer can leave a waiter to take over.
        let mut map = self.flights.0.borrow_mut();
        if (self.cell.initialized() || Rc::strong_count(&self.cell) == 2)
            && map
                .get(self.name)
                .is_some_and(|v| Rc::ptr_eq(v, &self.cell))
        {
            map.remove(self.name);
        }
    }
}

impl Flights {
    async fn lookup(
        &self,
        name: &str,
        query: impl Future<Output = Result<Vec<Ipv4Addr>>>,
    ) -> Result<Vec<Ipv4Addr>> {
        let cell = {
            let mut map = self.0.borrow_mut();
            match map.get(name) {
                Some(cell) => cell.clone(),
                None => {
                    let cell = Rc::new(OnceCell::new());
                    map.insert(name.to_owned(), cell.clone());
                    cell
                }
            }
        };
        let lease = Lease {
            flights: self,
            name,
            cell,
        };
        let value = lease
            .cell
            .get_or_init(|| async { query.await.map_err(|err| format!("{err:#}")) })
            .await;
        value.clone().map_err(anyhow::Error::msg)
    }
}

pub struct Outbound {
    pub iface: String,
    pub nodes: RefCell<Nodes>,
    dns: Dns,
    tls: TlsConnector,
    idle: RefCell<Option<(Instant, Sender)>>,
    answers: RefCell<Answers>,
    flights: Flights,
}

pub fn validate(ips: &[Ipv4Addr]) -> Result<()> {
    ensure!(
        !ips.is_empty() && ips.iter().copied().all(public),
        "private or unsupported DNS destination rejected"
    );
    Ok(())
}

impl Outbound {
    pub fn new(e: Egress) -> Result<Self> {
        let tls = native_tls::TlsConnector::builder()
            .min_protocol_version(Some(native_tls::Protocol::Tlsv12))
            .build()?;
        Ok(Self {
            iface: e.interface,
            dns: e.dns,
            nodes: RefCell::default(),
            tls: tls.into(),
            idle: RefCell::default(),
            answers: RefCell::default(),
            flights: Flights::default(),
        })
    }

    async fn https(&self, server: &str, to: SocketAddrV4) -> Result<Sender> {
        let stream = Interface::read(&self.iface)?
            .connect(&self.iface, to)
            .await?;
        channel(self.tls.connect(server, stream).await?).await
    }

    async fn query(&self, host: &str) -> Result<(Vec<Ipv4Addr>, Duration)> {
        let mut b = Builder::new_query(0, true);
        b.add_question(host, false, QueryType::A, QueryClass::IN);
        let request = Request::post("/dns-query")
            .header(header::HOST, &self.dns.server_name)
            .header(header::CONTENT_TYPE, DNS_TYPE)
            .header(header::ACCEPT, DNS_TYPE)
            .body(Full::new(Bytes::from(
                b.build().map_err(|_| anyhow::anyhow!("invalid query"))?,
            )))?;
        let cached = self.idle.take();
        let mut tx = match cached {
            Some((at, tx)) if at.elapsed() < Duration::from_secs(90) && tx.is_ready() => tx,
            _ => {
                self.https(
                    &self.dns.server_name,
                    SocketAddrV4::new(self.dns.address.parse()?, 443),
                )
                .await?
            }
        };
        let response = tx.send_request(request).await?;
        ensure!(
            response.status() == StatusCode::OK
                && response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .is_some_and(|v| v == DNS_TYPE),
            "invalid DoH HTTP response"
        );
        let data = body(response, 65535).await?;
        self.idle.replace(Some((Instant::now(), tx)));
        parse_answers(host, &data)
    }

    pub async fn lookup(&self, host: &str) -> Result<Vec<Ipv4Addr>> {
        if !self.dns.hosts.is_empty() {
            let ips = self
                .dns
                .hosts
                .get(host)
                .context("host missing from fixture DNS")?;
            validate(ips)?;
            return Ok(ips.clone());
        }
        if let Some(ips) = self.answers.borrow_mut().get(host, Instant::now()) {
            return Ok(ips);
        }
        // Each egress has its own in-flight queries. A domestic classification
        // must never satisfy the subsequent foreign lookup for the same name.
        timeout(
            Duration::from_secs(5),
            self.flights.lookup(host, async {
                let (ips, ttl) = self.query(host).await?;
                validate(&ips)?;
                if !ttl.is_zero() {
                    self.answers
                        .borrow_mut()
                        .insert(host, Instant::now() + ttl, ips.clone());
                }
                Ok(ips)
            }),
        )
        .await?
    }

    pub async fn fetch(
        &self,
        source: &Source,
        etag: Option<&str>,
    ) -> Result<Option<(Bytes, Option<String>)>> {
        let uri = source.uri()?;
        let host = uri.host().context("missing server")?;
        let secure = uri.scheme_str() == Some("https");
        let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
        let mut tx = if let Ok(ip) = host.parse::<Ipv4Addr>()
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
            let ips = match host.parse::<Ipv4Addr>() {
                Ok(ip) => vec![ip],
                Err(_) => self.lookup(host).await?,
            };
            validate(&ips)?;
            let mut sender = None;
            for ip in ips {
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
        Ok(Some((body(resp, LIMIT).await?, next)))
    }
}

fn parse_answers(host: &str, data: &[u8]) -> Result<(Vec<Ipv4Addr>, Duration)> {
    let packet = Packet::parse(data)?;
    let h = packet.header;
    ensure!(
        !h.query
            && !h.truncated
            && h.id == 0
            && h.opcode == Opcode::StandardQuery
            && h.response_code == ResponseCode::NoError
            && packet.questions.len() == 1,
        "invalid DNS reply"
    );
    let q = &packet.questions[0];
    ensure!(
        q.qclass == QueryClass::IN
            && q.qtype == QueryType::A
            && q.qname.to_string().eq_ignore_ascii_case(host),
        "DNS question mismatch"
    );
    let ttl = packet
        .answers
        .iter()
        .map(|a| if a.ttl > i32::MAX as u32 { 0 } else { a.ttl })
        .min()
        .unwrap_or(0)
        .min(300);
    let mut name = host.to_owned();
    // Follow only the queried name's CNAME chain. Never admit unrelated A records.
    for _ in 0..16 {
        let mut ips = vec![];
        let mut alias = None;
        for a in &packet.answers {
            if a.cls != Class::IN || !a.name.to_string().eq_ignore_ascii_case(&name) {
                continue;
            }
            match &a.data {
                RData::A(ip) => ips.push(ip.0),
                RData::CNAME(next) => {
                    ensure!(alias.is_none(), "ambiguous CNAME");
                    alias = Some(next.to_string());
                }
                _ => {}
            }
        }
        if let Some(next) = alias {
            ensure!(ips.is_empty(), "conflicting DNS answers");
            name = next;
            continue;
        }
        validate(&ips)?;
        return Ok((ips, Duration::from_secs(ttl.into())));
    }
    bail!("CNAME chain too long")
}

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
                Ok(vec![ip])
            }
        };
        let local = Ipv4Addr::new(223, 5, 5, 5);
        let remote = Ipv4Addr::new(1, 1, 1, 1);
        let (x, y, z) = tokio::join!(
            a.lookup("h", work(local)),
            a.lookup("h", work(local)),
            b.lookup("h", work(remote))
        );
        assert_eq!((x?, y?, z?), (vec![local], vec![local], vec![remote]));
        assert_eq!(queries.get(), 2);
        assert!(a.0.borrow().is_empty() && b.0.borrow().is_empty());
        assert!(
            timeout(
                Duration::from_millis(5),
                a.lookup("h", std::future::pending())
            )
            .await
            .is_err()
        );
        assert!(a.0.borrow().is_empty());
        assert!(a.lookup("h", async { bail!("closed") }).await.is_err());
        assert!(a.0.borrow().is_empty());
        assert_eq!(a.lookup("h", work(local)).await?, vec![local]);
        Ok(())
    }

    #[test]
    fn refresh_and_expiry_do_not_evict_the_new_answer() {
        let now = Instant::now();
        let mut cache = Answers::default();
        let ip = Ipv4Addr::new(1, 1, 1, 1);
        for i in 0..MAX_ANSWERS {
            cache.insert(
                &format!("name-{i}"),
                now + Duration::from_secs(i as u64),
                vec![ip],
            );
        }
        cache.insert("name-0", now + Duration::from_secs(7200), vec![ip]);
        cache.insert("new", now + Duration::from_secs(3600), vec![ip]);
        assert_eq!(cache.expiry.len(), MAX_ANSWERS);
        assert_eq!(cache.entries.len(), MAX_ANSWERS);
        assert_eq!(cache.get("name-1", now), None);
        let after = now + Duration::from_secs(5000);
        assert_eq!(cache.get("new", after), None);
        assert_eq!(cache.entries.len(), MAX_ANSWERS - 8);
        assert_eq!(cache.get("name-0", after), Some(vec![ip]));
        assert_eq!(cache.entries.len(), cache.expiry.len());
    }

    #[test]
    fn ignores_unrelated_addresses_and_caps_ttl() -> Result<()> {
        let mut msg = b"\0\0\x81\x80\0\x01\0\x02\0\0\0\0\x01a\x04test\0\0\x01\0\x01".to_vec();
        msg.extend_from_slice(b"\x01b\xc0\x0e\0\x01\0\x01\0\0\x03\xe8\0\x04\x01\x01\x01\x01");
        msg.extend_from_slice(b"\xc0\x0c\0\x01\0\x01\0\0\x02\x58\0\x04\x08\x08\x08\x08");
        let (ips, ttl) = parse_answers("a.test", &msg)?;
        assert_eq!(ips, [Ipv4Addr::new(8, 8, 8, 8)]);
        assert_eq!(ttl, Duration::from_secs(300));
        assert!(parse_answers("b.test", &msg).is_err());
        msg[2] |= 2;
        assert!(parse_answers("a.test", &msg).is_err());
        Ok(())
    }
}
