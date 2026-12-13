use crate::{
    config::{Dns, Egress, Source, public},
    net::Interface,
    nodes::Nodes,
    rules::LIMIT,
};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
    serialize::binary::{BinDecodable, BinDecoder},
};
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
    entries: HashMap<Rc<str>, (Instant, Box<[Ipv4Addr]>)>,
    expiry: BTreeSet<(Instant, Rc<str>)>,
}

pub(crate) type Ips = smallvec::SmallVec<[Ipv4Addr; 4]>;

impl Answers {
    fn get(&mut self, host: &str, now: Instant) -> Option<Ips> {
        for _ in 0..8 {
            if self.expiry.first().is_none_or(|(until, _)| *until > now) {
                break;
            }
            self.evict();
        }
        self.entries
            .get(host)
            .filter(|(until, _)| *until > now)
            .map(|(_, ips)| Ips::from_slice(ips))
    }

    fn evict(&mut self) {
        if let Some((_, key)) = self.expiry.pop_first() {
            self.entries.remove(&key);
            let capacity = self.entries.capacity();
            if capacity >= 512 && self.entries.len() <= capacity / 8 {
                self.entries.shrink_to((self.entries.len() * 2).max(128));
            }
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
        self.entries.insert(key, (until, ips.into_boxed_slice()));
    }
}

type Flights = crate::flights::Flights<Vec<Ipv4Addr>>;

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
        let mut b = Message::new();
        b.set_id(0)
            .set_recursion_desired(true)
            .add_query(Query::query(Name::from_ascii(host)?, RecordType::A));
        let request = Request::post("/dns-query")
            .header(header::HOST, &self.dns.server_name)
            .header(header::CONTENT_TYPE, DNS_TYPE)
            .header(header::ACCEPT, DNS_TYPE)
            .body(Full::new(Bytes::from(b.to_vec()?)))?;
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

    pub async fn lookup(&self, host: &str) -> Result<Ips> {
        if !self.dns.hosts.is_empty() {
            let ips = self
                .dns
                .hosts
                .get(host)
                .context("host missing from fixture DNS")?;
            validate(ips)?;
            return Ok(Ips::from_slice(ips));
        }
        if let Some(ips) = self.answers.borrow_mut().get(host, Instant::now()) {
            return Ok(ips);
        }
        Box::pin(self.lookup_miss(host)).await
    }

    async fn lookup_miss(&self, host: &str) -> Result<Ips> {
        timeout(
            Duration::from_secs(5),
            self.flights.lookup(host, async {
                let (ips, ttl) = Box::pin(self.query(host)).await?;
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
        .map(Ips::from_vec)
    }

    pub async fn fetch(
        &self,
        source: &Source,
        etag: Option<&str>,
    ) -> Result<Option<(Bytes, Option<String>)>> {
        self.fetch_limited(source, etag, LIMIT).await
    }

    pub(crate) async fn fetch_limited(
        &self,
        source: &Source,
        etag: Option<&str>,
        limit: usize,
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
                Ok(ip) => smallvec::smallvec![ip],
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

fn parse_answers(host: &str, data: &[u8]) -> Result<(Vec<Ipv4Addr>, Duration)> {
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
    for _ in 0..16 {
        let mut ips = vec![];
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
        assert_eq!(a.lookup("h", work(local)).await?, vec![local]);
        Ok(())
    }

    #[test]
    fn cached_addresses_keep_their_order_after_a_caller_filters_them() {
        let now = Instant::now();
        let mut cache = Answers::default();
        for count in [1, 2, 4, 5, 64] {
            let ips: Vec<_> = (0..count)
                .map(|i| Ipv4Addr::new(8, 8, 8, 1 + i % 3))
                .collect();
            cache.insert("host", now + Duration::from_secs(1), ips.clone());
            let mut answer = cache.get("host", now).unwrap();
            assert_eq!(answer.spilled(), count > 4);
            answer.retain(|ip| *ip != ips[0]);
            assert_eq!(cache.get("host", now).unwrap().as_slice(), ips);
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
        assert_eq!(cache.get("name-0", after), Some(smallvec::smallvec![ip]));
        assert_eq!(cache.entries.len(), cache.expiry.len());
        let peak = cache.entries.capacity();
        for _ in 0..MAX_ANSWERS / 8 {
            assert_eq!(cache.get("name-0", after).unwrap().as_slice(), &[ip]);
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
        assert_eq!(ips, [Ipv4Addr::new(8, 8, 8, 8)]);
        assert_eq!(ttl, Duration::from_secs(300));
        assert!(parse_answers("b.test", &msg).is_err());
        msg[2] |= 2;
        assert!(parse_answers("a.test", &msg).is_err());
        Ok(())
    }
}
