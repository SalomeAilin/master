use crate::{
    config::Line,
    logs::Event,
    net::Interface,
    nodes::Connected,
    proxy::{ClientSlot, Engine, Host, Plan},
    relay::{relay, tunnel},
};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response, StatusCode,
    body::Incoming,
    client::conn::http1::{self, SendRequest},
    header::{self, HeaderMap},
    service::service_fn,
    upgrade,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    collections::VecDeque,
    convert::Infallible,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    rc::Rc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    task::spawn_local,
    time::timeout,
};

type Body = UnsyncBoxBody<Bytes, hyper::Error>;
type Slot = Rc<ClientSlot>;

fn response(code: StatusCode, msg: &'static str) -> Response<Body> {
    let body = Full::new(Bytes::from_static(msg.as_bytes()))
        .map_err(|e| match e {})
        .boxed_unsync();
    let mut r = Response::new(body);
    *r.status_mut() = code;
    r
}

struct Entry {
    tx: SendRequest<Incoming>,
    host: String,
    port: u16,
    line: Line,
    source: SocketAddrV4,
    dest: SocketAddrV4,
    ip: Ipv4Addr,
    link: Rc<Interface>,
    reused: bool,
    peer_limit: Duration,
    until: Instant,
}

impl Entry {
    fn matches(&self, line: Line, host: &str, port: u16) -> bool {
        self.line == line && self.host == host && self.port == port
    }
}

#[derive(Default)]
pub struct Pool {
    entries: VecDeque<Entry>,
    pub(super) limit: usize,
}
impl Pool {
    pub(super) const MAX_IDLE: usize = 128;

    fn retain_live(&mut self, now: Instant, mut keep: impl FnMut(usize, &Entry) -> bool) {
        let mut kept = 0;
        self.entries.retain(|e| {
            if now >= e.until || e.tx.is_closed() || !keep(kept, e) {
                return false;
            }
            kept += 1;
            true
        });
    }

    fn take(&mut self, p: &Plan, engine: &Engine) -> Option<Entry> {
        let mut ready = None;
        self.retain_live(Instant::now(), |index, e| {
            if e.matches(p.line, &p.host, p.port) {
                if !p.ips.as_slice().contains(&e.ip) {
                    return false;
                }
                if e.tx.is_ready() {
                    ready = Some(index);
                }
            }
            true
        });
        let mut entry = self.entries.remove(ready?)?;
        if engine.current_link(p.line, &entry.link) {
            entry.reused = true;
            return Some(entry);
        }
        self.entries.retain(|e| !Rc::ptr_eq(&e.link, &entry.link));
        None
    }
    fn save(&mut self, mut entry: Entry, ttl: Duration) {
        if self.limit == 0 || ttl.is_zero() || entry.tx.is_closed() {
            return;
        }
        let now = Instant::now();
        let mut oldest = 0;
        let mut matching = 0;
        let mut cold = None;
        let mut matching_cold = None;
        self.retain_live(now, |index, e| {
            if !e.reused {
                cold.get_or_insert(index);
            }
            if e.matches(entry.line, &entry.host, entry.port) {
                if !e.reused {
                    matching_cold.get_or_insert(index);
                }
                if matching == 0 {
                    oldest = index;
                }
                matching += 1;
            }
            true
        });
        if matching >= 8 {
            self.entries.remove(matching_cold.unwrap_or(oldest));
        } else if self.entries.len() >= self.limit {
            self.entries.remove(cold.unwrap_or(0));
        }
        entry.until = now + ttl;
        self.entries.push_back(entry);
    }
}

fn peer_limit(headers: &HeaderMap, previous: Duration) -> Duration {
    if headers.get_all(header::CONNECTION).iter().any(|v| {
        v.to_str().map_or(true, |s| {
            s.split(',').any(|f| f.trim().eq_ignore_ascii_case("close"))
        })
    }) {
        return Duration::ZERO;
    }
    let mut seconds = previous.as_secs();
    for value in headers.get_all("keep-alive") {
        let Ok(value) = value.to_str() else {
            return Duration::ZERO;
        };
        for pair in value.split(',') {
            if let Some((name, raw)) = pair.split_once('=') {
                if name.trim().eq_ignore_ascii_case("timeout") {
                    let Ok(s) = raw.trim().parse::<u64>() else {
                        return Duration::ZERO;
                    };
                    seconds = seconds.min(s.saturating_sub(1));
                } else if name.trim().eq_ignore_ascii_case("max")
                    && raw.trim().parse::<u64>().unwrap_or(0) <= 1
                {
                    return Duration::ZERO;
                }
            }
        }
    }
    Duration::from_secs(seconds)
}

fn websocket(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .is_some_and(|s| s.as_bytes().eq_ignore_ascii_case(b"websocket"))
        && headers
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|h| h.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|s| s.trim().eq_ignore_ascii_case("upgrade"))
}

fn strip(headers: &mut HeaderMap, upgrade: bool) {
    let fields: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_owned())
        .collect();
    for name in fields {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "keep-alive",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
    if upgrade {
        headers.insert(
            header::CONNECTION,
            header::HeaderValue::from_static("Upgrade"),
        );
        headers.insert(
            header::UPGRADE,
            header::HeaderValue::from_static("websocket"),
        );
    }
}

async fn request(
    engine: &Engine,
    id: u64,
    mut req: Request<Incoming>,
    permit: Slot,
) -> Result<Response<Body>> {
    let connect = req.method() == Method::CONNECT;
    let uri = req.uri().clone();
    let Some(auth) = uri.authority() else {
        return Ok(response(StatusCode::BAD_REQUEST, "missing authority"));
    };
    if auth.as_str().contains('@')
        || (connect && (uri.scheme().is_some() || auth.port_u16().is_none()))
        || (!connect && uri.scheme_str() != Some("http"))
    {
        return Ok(response(StatusCode::BAD_REQUEST, "invalid proxy target"));
    }
    let p = engine
        .resolve(id, auth.host(), auth.port_u16().unwrap_or(80))
        .await?;
    if connect {
        let Connected {
            stream: mut upstream,
            feedback,
            ..
        } = engine.connect(id, p).await?;
        let client = upgrade::on(&mut req);
        spawn_local(async move {
            let _permit = permit;
            if let Ok(client) = client.await {
                let _ = relay(
                    tokio::io::split(TokioIo::new(client)),
                    upstream.split(),
                    feedback,
                )
                .await;
            }
        });
        return Ok(response(StatusCode::OK, ""));
    }
    let wants = websocket(req.headers());
    let client = wants.then(|| upgrade::on(&mut req));
    strip(req.headers_mut(), wants);
    req.headers_mut()
        .insert(header::HOST, auth.as_str().parse()?);
    *req.uri_mut() = uri.path_and_query().map_or("/", |v| v.as_str()).parse()?;
    let share = !wants && !req.headers().contains_key(header::AUTHORIZATION);
    let cached = if share {
        engine.pool.borrow_mut().take(&p, engine)
    } else {
        None
    };
    let mut conn = if let Some(entry) = cached {
        engine.log.emit(Event::Connected {
            id,
            source: entry.source.into(),
            destination: entry.dest.into(),
            outbound: p.line,
            reused: true,
            timing: None,
        });
        entry
    } else {
        let (host, port, line) = (p.host.to_string(), p.port, p.line);
        let socket = engine.connect(id, p).await?;
        let (tx, conn) = http1::handshake(TokioIo::new(socket.stream)).await?;
        spawn_local(async move {
            let _ = conn.with_upgrades().await;
        });
        Entry {
            tx,
            host,
            port,
            line,
            source: socket.source,
            dest: socket.destination,
            ip: socket.ip,
            link: socket.link,
            reused: false,
            peer_limit: Duration::from_secs(90),
            until: Instant::now(),
        }
    };
    let mut reply = timeout(Duration::from_secs(20), conn.tx.send_request(req)).await??;
    let upgraded = reply.status() == StatusCode::SWITCHING_PROTOCOLS;
    if share && !upgraded {
        engine.log.traffic.meter(conn.line).http(conn.reused);
    }
    if upgraded {
        let client = client.context("unexpected protocol switch")?;
        ensure!(websocket(reply.headers()), "invalid upstream upgrade");
        let server = upgrade::on(&mut reply);
        spawn_local(async move {
            let _permit = permit;
            if let Ok((c, s)) = tokio::try_join!(client, server) {
                let _ = relay(
                    tokio::io::split(TokioIo::new(c)),
                    tokio::io::split(TokioIo::new(s)),
                    None,
                )
                .await;
            }
        });
    } else if share && !reply.headers().contains_key(header::WWW_AUTHENTICATE) {
        conn.peer_limit = peer_limit(reply.headers(), conn.peer_limit);
        let ttl = if conn.reused {
            conn.peer_limit
        } else {
            conn.peer_limit.min(Duration::from_secs(30))
        };
        engine.pool.borrow_mut().save(conn, ttl);
    }
    strip(reply.headers_mut(), upgraded);
    Ok(reply.map(BodyExt::boxed_unsync))
}

fn plain_connect(buf: &[u8]) -> Option<(Host<'_>, u16, usize)> {
    let after = buf.strip_prefix(b"CONNECT ")?;
    let n = after.iter().position(|&b| b == b' ')?;
    let target = std::str::from_utf8(&after[..n]).ok()?;
    let rest = after[n..]
        .strip_prefix(b" HTTP/1.1\r\nHost: ")?
        .strip_prefix(target.as_bytes())?
        .strip_prefix(b"\r\n\r\n")?;
    let (name, port) = target.rsplit_once(':')?;
    let host = Host::parse(name).ok()?;
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((host, port.parse().ok()?, buf.len() - rest.len()))
}

async fn immediate(
    engine: &Engine,
    stream: &mut BufReader<TcpStream>,
    from: SocketAddr,
) -> Option<Result<Connected>> {
    let (host, port, consumed) = plain_connect(stream.buffer())?;
    let id = engine.incoming(from, "http");
    let result = {
        let open = async {
            let plan = engine.resolve_host(id, host, port).await?;
            engine.connect(id, plan).await
        };
        tokio::pin!(open);
        let peek = std::future::poll_fn(|cx| {
            stream
                .get_ref()
                .poll_peek(cx, &mut tokio::io::ReadBuf::new(&mut [0]))
        });
        tokio::select! {
            r=&mut open=>r,
            peek=peek, if consumed==stream.buffer().len()=>{
                if matches!(peek,Ok(1)){open.await} else {Err(anyhow::anyhow!("client closed"))}
            }
        }
    };
    match result {
        Ok(upstream) => {
            stream.consume(consumed);
            Some(Ok(upstream))
        }
        Err(e) => {
            engine.reject(id, &e);
            Some(Err(e))
        }
    }
}

pub async fn serve(
    engine: Rc<Engine>,
    mut stream: BufReader<TcpStream>,
    from: SocketAddr,
    permit: ClientSlot,
    handshake: Rc<()>,
) {
    let opened = Box::pin(immediate(&engine, &mut stream, from)).await;
    drop(handshake);
    let failed = match opened {
        Some(Ok(Connected {
            stream: upstream,
            feedback,
            ..
        })) => {
            if stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.is_ok() {
                let _ = tunnel(stream, upstream, feedback).await;
            }
            return;
        }
        Some(Err(_)) => true,
        None => false,
    };
    let failed = std::cell::Cell::new(failed);
    let token = Rc::new(permit);
    let handler = service_fn(move |req| {
        let engine = engine.clone();
        let permit = token.clone();
        let already_rejected = failed.replace(false);
        async move {
            if already_rejected {
                return Ok::<_, Infallible>(response(
                    StatusCode::BAD_GATEWAY,
                    "destination unavailable",
                ));
            }
            let id = engine.incoming(from, "http");
            let result = request(&engine, id, req, permit).await.unwrap_or_else(|e| {
                engine.reject(id, &e);
                response(StatusCode::BAD_GATEWAY, "destination unavailable")
            });
            Ok::<_, Infallible>(result)
        }
    });
    let _ = Box::pin(
        hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .max_buf_size(64 << 10)
            .header_read_timeout(Duration::from_secs(10))
            .serve_connection(TokioIo::new(stream), handler)
            .with_upgrades(),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_keep_alive_never_grows_and_close_disables_reuse() {
        let mut h = HeaderMap::new();
        let max = Duration::from_secs(90);
        assert_eq!(peer_limit(&h, max), max);
        h.insert("keep-alive", "Timeout=15, max=10".parse().unwrap());
        let limit = peer_limit(&h, max);
        assert_eq!(limit, Duration::from_secs(14));
        h.clear();
        assert_eq!(peer_limit(&h, limit), limit);
        for v in ["timeout=1", "timeout=0", "timeout=unknown", "maX=1"] {
            h.insert("keep-alive", v.parse().unwrap());
            assert!(peer_limit(&h, max).is_zero());
        }
        h.clear();
        h.insert(header::CONNECTION, "keep-alive, Close".parse().unwrap());
        assert!(peer_limit(&h, max).is_zero());
    }

    #[tokio::test]
    async fn eviction_counts_only_live_connections_for_the_same_destination() -> Result<()> {
        let mut pool = Pool {
            limit: 12,
            ..Default::default()
        };
        let link = Rc::new(Interface::read("lo0")?);
        let mut peers = vec![];
        let ttl = Duration::from_secs(60);
        for port in 1..=12 {
            let (a, b) = tokio::io::duplex(128);
            let (tx, conn) = http1::handshake(TokioIo::new(a)).await?;
            peers.push((b, conn));
            let source = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
            let entry = Entry {
                tx,
                host: "cache.test".into(),
                port: 80,
                line: if port == 2 {
                    Line::Foreign
                } else {
                    Line::Domestic
                },
                source,
                dest: source,
                ip: Ipv4Addr::LOCALHOST,
                link: link.clone(),
                reused: port == 4,
                peer_limit: ttl,
                until: Instant::now(),
            };
            pool.save(entry, ttl);
            if port == 1 {
                pool.entries[0].until = Instant::now();
            }
            if port == 11 {
                assert_eq!(pool.entries[1].source.port(), 4);
            }
        }
        assert_eq!(
            pool.entries
                .iter()
                .map(|e| e.source.port())
                .collect::<Vec<_>>(),
            [2, 4, 6, 7, 8, 9, 10, 11, 12]
        );
        Ok(())
    }

    #[tokio::test]
    async fn warm_origin_survives_single_use_connections() -> Result<()> {
        use crate::tests::{fixture, headers};
        use std::cell::Cell;
        use tokio::net::TcpListener;
        tokio::task::LocalSet::new()
            .run_until(timeout(Duration::from_secs(8), async {
                let root = tempfile::tempdir()?;
                let (cfg, rules, log) = fixture(root.path())?;
                let mut engine = Engine::new(cfg, rules, log)?;
                let origin = TcpListener::bind("127.0.0.1:0").await?;
                let SocketAddr::V4(addr) = origin.local_addr()? else {
                    unreachable!()
                };
                let opened = Rc::new(Cell::new(0));
                let count = opened.clone();
                engine.check_dial = Some(Box::new(move |p| {
                    assert_eq!(p.line, Line::Foreign);
                    count.set(count.get() + 1);
                    addr
                }));
                let engine = Rc::new(engine);
                let proxy = TcpListener::bind("127.0.0.1:0").await?;
                let endpoint = proxy.local_addr()?;
                let worker = spawn_local(engine.clone().accept(proxy, 8));
                let mut client = TcpStream::connect(endpoint).await?;
                let server = spawn_local(async move {
                    while let Ok((mut peer, _)) = origin.accept().await {
                        spawn_local(async move {
                            while let Ok(request) = headers(&mut peer).await {
                                assert!(request.starts_with("HEAD / HTTP/1.1"));
                                if peer
                                    .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        });
                    }
                });
                for port in [80, 80, 81, 82, 83, 80, 80, 84, 85, 86, 80, 80] {
                    let authority = format!("remote.test:{port}");
                    let req =
                        format!("HEAD http://{authority}/ HTTP/1.1\r\nHost: {authority}\r\n\r\n");
                    client.write_all(req.as_bytes()).await?;
                    assert!(headers(&mut client).await?.starts_with("HTTP/1.1 204"));
                    engine.pool.borrow_mut().limit = 3;
                    assert!(engine.pool.borrow().entries.len() <= 3);
                }
                server.abort();
                let _ = server.await;
                worker.abort();
                let _ = worker.await;
                assert_eq!(opened.get(), 7);
                engine.log.traffic.flush(&engine.log);
                let stats = crate::stats::report(&root.path().join("test.log"))?;
                assert_eq!(
                    stats["foreign"]["http_reuse"],
                    serde_json::json!({"hits":5,"total":12,"percent":41.67})
                );
                assert_eq!(stats["foreign"]["dns_cache"]["total"], 0);
                assert!(stats["domestic"]["http_reuse"]["percent"].is_null());
                Ok::<_, anyhow::Error>(())
            }))
            .await?
    }

    #[tokio::test]
    async fn http_reuse_checks_the_latest_dns_set_link_and_idle_limit() -> Result<()> {
        use crate::tests::{fixture, headers};
        use tokio::net::TcpListener;
        tokio::task::LocalSet::new()
            .run_until(timeout(Duration::from_secs(5), async {
                let root = tempfile::tempdir()?;
                let (cfg, rules, log) = fixture(root.path())?;
                let mut engine = Engine::new(cfg, rules, log)?;
                let origin = TcpListener::bind("127.0.0.1:0").await?;
                let SocketAddr::V4(addr) = origin.local_addr()? else {
                    unreachable!()
                };
                engine.check_dial = Some(Box::new(move |_| addr));
                let engine = Rc::new(engine);
                let proxy = TcpListener::bind("127.0.0.1:0").await?;
                let endpoint = proxy.local_addr()?;
                let worker = spawn_local(engine.clone().accept(proxy, 8));
                let mut client = TcpStream::connect(endpoint).await?;
                let request = b"GET http://remote.test/x HTTP/1.1\r\nHost: remote.test\r\n\r\n";
                client.write_all(request).await?;
                let (mut peer, _) = origin.accept().await?;
                for i in 0..5 {
                    if i > 0 {
                        client.write_all(request).await?;
                    }
                    if i >= 2 {
                        peer = origin.accept().await?.0;
                    }
                    assert!(headers(&mut peer).await?.starts_with("GET /x HTTP/1.1"));
                    peer.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await?;
                    assert!(headers(&mut client).await?.starts_with("HTTP/1.1 204"));
                    let mut pool = engine.pool.borrow_mut();
                    assert_eq!(pool.entries.len(), 1);
                    let entry = &mut pool.entries[0];
                    let left = entry.until.saturating_duration_since(Instant::now());
                    if i == 1 {
                        assert!(left > Duration::from_secs(80));
                        entry.ip = Ipv4Addr::new(9, 9, 9, 9);
                    } else {
                        assert!(left <= Duration::from_secs(30));
                    }
                    if i == 2 {
                        entry.link = Rc::new(Interface::read("lo0")?);
                    }
                    if i == 3 {
                        entry.until = Instant::now();
                    }
                }
                client.write_all(b"GET http://remote.test/x HTTP/1.1\r\nHost: remote.test\r\nAuthorization: test\r\n\r\n").await?;
                let (mut private, _) = origin.accept().await?;
                assert!(headers(&mut private).await?.starts_with("GET /x HTTP/1.1"));
                private.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await?;
                assert!(headers(&mut client).await?.starts_with("HTTP/1.1 204"));
                client.write_all(request).await?;
                assert!(headers(&mut peer).await?.starts_with("GET /x HTTP/1.1"));
                drop(peer);
                assert!(headers(&mut client).await?.starts_with("HTTP/1.1 502"));
                let stats = engine.log.traffic.snapshot(Line::Foreign);
                assert_eq!(stats["http_reuse"], serde_json::json!({"hits":1,"total":5,"percent":20.0}));
                worker.abort();
                let _ = worker.await;
                Ok::<_, anyhow::Error>(())
            }))
            .await?
    }

    #[test]
    fn short_connect_requires_a_whole_unambiguous_header() {
        let valid = b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n";
        for i in 0..valid.len() {
            assert!(plain_connect(&valid[..i]).is_none());
        }
        let mut early = valid.to_vec();
        early.extend_from_slice(&[0xff, 0, 0xfe]);
        assert_eq!(
            plain_connect(&early),
            Some((Host::parse("a.test").unwrap(), 443, valid.len()))
        );
        for extra in [
            "Content-Length: 0",
            "Transfer-Encoding: chunked",
            "Expect: 100-continue",
            "Host: a.test:443",
            "Connection: close",
        ] {
            let msg = format!("CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n{extra}\r\n\r\n");
            assert!(plain_connect(msg.as_bytes()).is_none());
        }
        for invalid in [
            "user@a.test:443",
            "a.test:+443",
            "a.test:123456",
            "a.test",
            "a.test:/",
            "a..test:443",
            "a.test:443#x",
        ] {
            let msg = format!("CONNECT {invalid} HTTP/1.1\r\nHost: {invalid}\r\n\r\n");
            assert!(plain_connect(msg.as_bytes()).is_none());
        }
        assert!(
            plain_connect(b"CONNECT a.test:443 HTTP/1.1\r\nHost: b.test:443\r\n\r\n").is_none()
        );
    }
}
