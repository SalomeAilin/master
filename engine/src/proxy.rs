use crate::{
    config::{self, Config, Line, Source},
    dns::{Outbound, validate},
    http::Pool,
    logs::{Event, Log},
    net, nodes,
    relay::tunnel,
    rules::Rules,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    cell::{Cell, RefCell},
    net::{Ipv4Addr, SocketAddr},
    rc::Rc,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::Semaphore,
    task::spawn_local,
    time::{sleep, timeout},
};

pub struct Engine {
    rules: RefCell<Rules>,
    pub log: Rc<Log>,
    domestic: Outbound,
    foreign: Outbound,
    ids: Cell<u64>,
    pub pool: RefCell<Pool>,
    #[cfg(test)]
    pub check_dial: Option<DialCheck>,
}
#[cfg(test)]
pub type DialCheck = Box<dyn Fn(&Plan) -> std::net::SocketAddrV4>;

pub struct Plan {
    pub host: String,
    pub port: u16,
    pub line: Line,
    pub ips: Vec<Ipv4Addr>,
}

// Capture both endpoints once for the log, the SOCKS reply and the HTTP pool.
pub struct Connected {
    pub stream: TcpStream,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

// Let established clients drain while the listener is short of resources.
// Unknown or persistent errors must still reach the service supervisor.
fn accept_backoff(errno: Option<i32>, failures: usize) -> Option<(i32, Duration)> {
    let errno = errno?;
    let delays = match errno {
        libc::ECONNABORTED | libc::ECONNRESET | libc::EINTR | libc::EAGAIN => {
            [1, 2, 4, 8, 16, 32, 64, 128]
        }
        libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM => {
            [10, 20, 40, 80, 160, 320, 640, 1000]
        }
        _ => return None,
    };
    Some((errno, Duration::from_millis(*delays.get(failures)?)))
}

impl Engine {
    pub fn new(c: Config, rules: Rules, log: Rc<Log>) -> Result<Self> {
        Ok(Self {
            rules: RefCell::new(rules),
            log,
            domestic: Outbound::new(c.domestic)?,
            foreign: Outbound::new(c.foreign)?,
            ids: Cell::new(0),
            pool: RefCell::default(),
            #[cfg(test)]
            check_dial: None,
        })
    }

    pub fn incoming(&self, from: SocketAddr, protocol: &'static str) -> u64 {
        let id = self.ids.get() + 1;
        self.ids.set(id);
        self.log.emit(Event::Incoming { id, from, protocol });
        id
    }

    pub fn reject(&self, id: u64, e: &anyhow::Error) {
        self.log.emit(Event::Rejected {
            id,
            error: &e.to_string(),
        });
    }

    fn outbound(&self, line: Line) -> &Outbound {
        match line {
            Line::Domestic => &self.domestic,
            Line::Foreign => &self.foreign,
        }
    }

    pub async fn resolve(&self, id: u64, name: &str, port: u16) -> Result<Plan> {
        ensure!(port != 0, "invalid destination port");
        let host = config::host(name)?;
        let ip = host.parse::<Ipv4Addr>().ok();
        let line = if ip.is_none() {
            self.rules.borrow_mut().domain(&host)
        } else {
            None
        };
        let mut ips = if let Some(ip) = ip {
            vec![ip]
        } else {
            self.outbound(line.unwrap_or(Line::Domestic))
                .lookup(&host)
                .await?
        };
        validate(&ips)?;
        let line = if let Some(line) = line {
            line
        } else {
            let chosen = self.rules.borrow_mut().group(&mut ips)?;
            if ip.is_none() && chosen == Line::Foreign {
                // Domestic answers classify the name only. Re-resolve on the chosen line.
                ips = self.foreign.lookup(&host).await?;
            }
            chosen
        };
        self.log.emit(Event::Route {
            id,
            target: format_args!("{host}:{port}"),
            outbound: line,
            interface: &self.outbound(line).iface,
        });
        Ok(Plan {
            host,
            port,
            line,
            ips,
        })
    }

    pub async fn connect(&self, id: u64, p: Plan) -> Result<Connected> {
        let line = self.outbound(p.line);
        let (stream, metrics) = nodes::connect(
            &line.nodes,
            &line.iface,
            &p.host,
            p.port,
            #[cfg(test)]
            self.check_dial.as_ref().map(|check| check(&p)),
            p.ips,
        )
        .await?;
        let socket = Connected {
            source: stream.local_addr()?,
            destination: stream.peer_addr()?,
            stream,
        };
        self.log.emit(Event::Connected {
            id,
            source: socket.source,
            destination: socket.destination,
            outbound: p.line,
            reused: false,
            timing: Some(metrics),
        });
        Ok(socket)
    }

    async fn update(self: Rc<Self>, source: Source, interval: Duration) {
        let mut etag = None;
        let kind = source.kind;
        loop {
            sleep(interval).await;
            if self.rules.borrow_mut().skip(kind) {
                continue;
            }
            let result = async {
                match timeout(
                    Duration::from_secs(20),
                    self.foreign.fetch(&source, etag.as_deref()),
                )
                .await??
                {
                    None => Ok::<_, anyhow::Error>(Event::RuleUnchanged { kind }),
                    Some((data, next)) => {
                        self.rules.borrow_mut().apply(kind, &data)?;
                        etag = next;
                        Ok(Event::RuleUpdated { kind })
                    }
                }
            }
            .await;
            match result {
                Ok(event) => self.log.emit(event),
                Err(err) => self.log.emit(Event::RuleUpdateFailed {
                    kind,
                    error: &err.to_string(),
                }),
            }
        }
    }

    async fn socks(
        &self,
        client: &mut BufReader<TcpStream>,
        from: SocketAddr,
    ) -> Result<Option<TcpStream>> {
        let id = self.incoming(from, "socks5");
        let (name, port) = timeout(Duration::from_secs(10), negotiate(client)).await??;
        let plan = match self.resolve(id, &name, port).await {
            Ok(plan) => plan,
            Err(e) => {
                self.reject(id, &e);
                reply(client, 4).await?;
                return Ok(None);
            }
        };
        let socket = match self.connect(id, plan).await {
            Ok(socket) => socket,
            Err(e) => {
                self.reject(id, &e);
                reply(client, 5).await?;
                return Ok(None);
            }
        };
        let SocketAddr::V4(bound) = socket.source else {
            reply(client, 1).await?;
            return Ok(None);
        };
        let mut response = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        response[4..8].copy_from_slice(&bound.ip().octets());
        response[8..].copy_from_slice(&bound.port().to_be_bytes());
        client.write_all(&response).await?;
        Ok(Some(socket.stream))
    }

    pub async fn accept(
        self: Rc<Self>,
        listener: tokio::net::TcpListener,
        limit: usize,
    ) -> Result<()> {
        let capacity = Arc::new(Semaphore::new(limit));
        self.log.emit(Event::Started {
            version: crate::VERSION,
            listener: listener.local_addr()?,
        });
        let mut failures = 0;
        const ACCEPT_BURST: usize = 8;
        let mut remaining = ACCEPT_BURST;
        loop {
            if remaining == 0 {
                tokio::task::yield_now().await;
                remaining = ACCEPT_BURST;
            }
            // Only a continuously ready listener needs a forced yield. A
            // pending accept already lets established connections run.
            let accepted = std::future::poll_fn(|cx| {
                let next = listener.poll_accept(cx);
                if next.is_pending() {
                    remaining = ACCEPT_BURST;
                }
                next
            })
            .await;
            let (client, from) = match accepted {
                Ok(pair) => pair,
                Err(error) => {
                    let Some((errno, delay)) = accept_backoff(error.raw_os_error(), failures)
                    else {
                        return Err(error).context("accept proxy connection");
                    };
                    if failures == 0 {
                        self.log.emit(Event::AcceptRetry { errno });
                    }
                    failures += 1;
                    remaining = ACCEPT_BURST;
                    sleep(delay).await;
                    continue;
                }
            };
            failures = 0;
            // Rejected sockets also consume time at the connection limit.
            remaining -= 1;
            let Ok(token) = capacity.clone().try_acquire_owned() else {
                continue;
            };
            let engine = self.clone();
            let _ = client.set_nodelay(true);
            spawn_local(async move {
                // Reuse the first read for protocol detection and negotiation.
                // A complete SOCKS request occupies at most 262 bytes.
                let mut client = BufReader::with_capacity(262, client);
                if let Ok(Ok(first)) = timeout(Duration::from_secs(10), client.fill_buf()).await {
                    match first.first() {
                        None => {}
                        Some(5) => {
                            if let Ok(Some(upstream)) =
                                Box::pin(engine.socks(&mut client, from)).await
                            {
                                let _ = tunnel(client, upstream).await;
                            }
                        }
                        _ => crate::http::serve(engine, client, from, token).await,
                    }
                }
            });
        }
    }
}

async fn reply(s: &mut (impl AsyncWrite + Unpin), code: u8) -> Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    Ok(())
}

async fn negotiate(s: &mut BufReader<TcpStream>) -> Result<(String, u16)> {
    ensure!(s.read_u8().await? == 5, "unsupported SOCKS version");
    let count = s.read_u8().await? as usize;
    let mut data = [0; 255];
    s.read_exact(&mut data[..count]).await?;
    if !data[..count].contains(&0) {
        s.write_all(&[5, 255]).await?;
        bail!("authentication unsupported");
    }
    s.write_all(&[5, 0]).await?;
    let mut req = [0; 4];
    s.read_exact(&mut req).await?;
    ensure!(req[0] == 5 && req[2] == 0, "malformed SOCKS5 request");
    if req[1] != 1 {
        reply(s, 7).await?;
        bail!("only CONNECT supported");
    }
    let name = match req[3] {
        1 => Ipv4Addr::from(s.read_u32().await?).to_string(),
        3 => {
            let n = s.read_u8().await? as usize;
            s.read_exact(&mut data[..n]).await?;
            std::str::from_utf8(&data[..n])?.to_owned()
        }
        _ => {
            reply(s, 8).await?;
            bail!("unsupported address type");
        }
    };
    Ok((name, s.read_u16().await?))
}

pub async fn run(mut c: Config, rules: Rules, log: Rc<Log>, inherited: Option<i32>) -> Result<()> {
    rules.private_cache()?;
    let sources = std::mem::take(&mut c.rule_sources);
    let cap = c.max_clients;
    let listener = net::listener(c.listen, inherited)
        .await
        .context("proxy listener")?;
    let engine = Rc::new(Engine::new(c, rules, log)?);
    for source in sources {
        let period = source.period()?;
        spawn_local(engine.clone().update(source, period));
    }
    engine.accept(listener, cap).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_retries_are_bounded_and_only_for_transient_failures() {
        for errno in [
            libc::ECONNABORTED,
            libc::ECONNRESET,
            libc::EINTR,
            libc::EAGAIN,
            libc::EMFILE,
            libc::ENFILE,
            libc::ENOBUFS,
            libc::ENOMEM,
        ] {
            let mut total = Duration::ZERO;
            for prior in 0..8 {
                let (code, delay) = accept_backoff(Some(errno), prior).unwrap();
                assert_eq!(code, errno);
                assert!(!delay.is_zero());
                total += delay;
            }
            assert!(total < Duration::from_secs(3));
            assert_eq!(accept_backoff(Some(errno), 8), None);
        }
        for error in [
            None,
            Some(libc::EBADF),
            Some(libc::EINVAL),
            Some(libc::EACCES),
        ] {
            assert_eq!(accept_backoff(error, 0), None);
        }
    }
}
