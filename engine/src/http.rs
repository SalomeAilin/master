use crate::{
    config::Line,
    logs::Event,
    proxy::{Engine, Plan},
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
    net::SocketAddr,
    rc::Rc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::OwnedSemaphorePermit,
    task::spawn_local,
    time::timeout,
};

type Body = UnsyncBoxBody<Bytes, hyper::Error>;
type Slot = Rc<OwnedSemaphorePermit>;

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
    source: SocketAddr,
    dest: SocketAddr,
    used: Instant,
}

impl Entry {
    fn matches(&self, line: Line, host: &str, port: u16) -> bool {
        self.line == line && self.host == host && self.port == port
    }
}

#[derive(Default)]
pub struct Pool(VecDeque<Entry>);
impl Pool {
    fn take(&mut self, p: &Plan) -> Option<Entry> {
        self.0
            .retain(|e| !e.tx.is_closed() && e.used.elapsed() < Duration::from_secs(30));
        let at = self
            .0
            .iter()
            .rposition(|e| e.matches(p.line, &p.host, p.port) && e.tx.is_ready())?;
        self.0.remove(at)
    }
    fn save(&mut self, mut entry: Entry) {
        if self
            .0
            .iter()
            .filter(|e| e.matches(entry.line, &entry.host, entry.port))
            .count()
            >= 8
        {
            return;
        }
        if self.0.len() >= 128 {
            self.0.pop_front();
        }
        entry.used = Instant::now();
        self.0.push_back(entry);
    }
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
        let mut upstream = engine.connect(id, p).await?.stream;
        let client = upgrade::on(&mut req);
        spawn_local(async move {
            let _permit = permit;
            if let Ok(client) = client.await {
                let _ = relay(tokio::io::split(TokioIo::new(client)), upstream.split()).await;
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
    let cached = engine.pool.borrow_mut().take(&p);
    let mut conn = if let Some(entry) = cached {
        engine.log.emit(Event::Connected {
            id,
            source: entry.source,
            destination: entry.dest,
            outbound: p.line,
            reused: true,
            timing: None,
        });
        entry
    } else {
        let (host, port, line) = (p.host.clone(), p.port, p.line);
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
            used: Instant::now(),
        }
    };
    let mut reply = timeout(Duration::from_secs(20), conn.tx.send_request(req)).await??;
    let upgraded = reply.status() == StatusCode::SWITCHING_PROTOCOLS;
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
                )
                .await;
            }
        });
    } else if !conn.tx.is_closed() {
        engine.pool.borrow_mut().save(conn);
    }
    strip(reply.headers_mut(), upgraded);
    Ok(reply.map(BodyExt::boxed_unsync))
}

// Only accept the complete, bodyless CONNECT with one matching Host header.
// Leave every other byte sequence to the normal HTTP parser, unchanged.
fn plain_connect(buf: &[u8]) -> Option<(&str, u16, usize)> {
    let after = buf.strip_prefix(b"CONNECT ")?;
    let n = after.iter().position(|&b| b == b' ')?;
    let target = std::str::from_utf8(&after[..n]).ok()?;
    let rest = after[n..]
        .strip_prefix(b" HTTP/1.1\r\nHost: ")?
        .strip_prefix(target.as_bytes())?
        .strip_prefix(b"\r\n\r\n")?;
    let (name, port) = target.rsplit_once(':')?;
    crate::config::checked(name).ok()?;
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((name, port.parse().ok()?, buf.len() - rest.len()))
}

async fn immediate(
    engine: &Engine,
    stream: &mut BufReader<TcpStream>,
    from: SocketAddr,
) -> Option<Result<TcpStream>> {
    let (host, port, consumed) = plain_connect(stream.buffer())?;
    let id = engine.incoming(from, "http");
    let result = {
        let open = async {
            let plan = engine.resolve(id, host, port).await?;
            engine.connect(id, plan).await.map(|c| c.stream)
        };
        tokio::pin!(open);
        let mut one = [0];
        tokio::select! {
            r=&mut open=>r,
            peek=stream.get_ref().peek(&mut one), if consumed==stream.buffer().len()=>{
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
    permit: OwnedSemaphorePermit,
) {
    // Release DNS and dial state before the long-lived relay starts.
    let failed = match Box::pin(immediate(&engine, &mut stream, from)).await {
        Some(Ok(upstream)) => {
            if stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.is_ok() {
                let _ = tunnel(stream, upstream).await;
            }
            return;
        }
        Some(Err(_)) => true,
        None => false,
    };
    // On failure Hyper returns the usual 502 and can handle another request
    // on this connection. Never log or dial the first target a second time.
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
    // A plain CONNECT can live for hours. Only allocate Hyper's connection
    // state when the request actually needs the full HTTP parser.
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
    fn short_connect_requires_a_whole_unambiguous_header() {
        let valid = b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n";
        for i in 0..valid.len() {
            assert!(plain_connect(&valid[..i]).is_none());
        }
        let mut early = valid.to_vec();
        early.extend_from_slice(&[0xff, 0, 0xfe]);
        assert_eq!(plain_connect(&early), Some(("a.test", 443, valid.len())));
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
