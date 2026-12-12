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
    collections::HashMap,
    net::{Ipv4Addr, SocketAddrV4},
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

pub struct Outbound {
    pub iface: String,
    pub nodes: RefCell<Nodes>,
    dns: Dns,
    tls: TlsConnector,
    idle: RefCell<Option<(Instant, Sender)>>,
    answers: RefCell<HashMap<String, (Instant, Vec<Ipv4Addr>)>>,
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
        if let Some((until, ips)) = self.answers.borrow().get(host)
            && Instant::now() < *until
        {
            return Ok(ips.clone());
        }
        let (ips, ttl) = timeout(Duration::from_secs(5), self.query(host)).await??;
        validate(&ips)?;
        if !ttl.is_zero() {
            let mut map = self.answers.borrow_mut();
            if map.len() >= 4096 {
                map.retain(|_, (until, _)| *until > Instant::now());
                if map.len() >= 4096
                    && let Some(key) = map.keys().next().cloned()
                {
                    map.remove(&key);
                }
            }
            map.insert(host.to_owned(), (Instant::now() + ttl, ips.clone()));
        }
        Ok(ips)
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
