use crate::{
    config::{self, Config, Line, Source},
    dns::{Ips, Outbound},
    http::Pool,
    logs::{Event, Log},
    net,
    nodes::{self, Connected},
    relay::tunnel,
    rules::Rules,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    borrow::Cow,
    cell::{Cell, RefCell},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::fd::AsFd,
    rc::Rc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    task::spawn_local,
    time::{sleep, timeout},
};

const SERVICE_FDS: usize = 64;
pub(crate) const WIRED_PORT: u16 = 17891;
pub(crate) const WIRED_ID: u64 = 1 << 52;

pub(crate) enum WiredListener {
    Launchd(String),
    Isolated(i32, SocketAddrV4),
}

impl std::str::FromStr for WiredListener {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let (source, target) = value
            .split_once('@')
            .context("missing wired listener target")?;
        if source == "launchd" {
            ensure!(
                target
                    .strip_prefix("en")
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit())),
                "invalid wired interface"
            );
            return Ok(Self::Launchd(target.into()));
        }
        let fd = source.parse()?;
        let endpoint: SocketAddrV4 = target.parse()?;
        ensure!(
            (3..=1024).contains(&fd)
                && *endpoint.ip() == Ipv4Addr::LOCALHOST
                && !matches!(endpoint.port(), 0 | 17890 | WIRED_PORT),
            "invalid isolated wired listener"
        );
        Ok(Self::Isolated(fd, endpoint))
    }
}

impl WiredListener {
    async fn open(self, c: &Config, primary: Option<i32>) -> Result<tokio::net::TcpListener> {
        match self {
            Self::Launchd(iface) => {
                ensure!(
                    primary.is_none()
                        && c.listen == SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17890)
                        && c.domestic.interface == iface,
                    "wired proxy policy mismatch"
                );
                net::activated_listener(
                    c"WiredTCP",
                    SocketAddrV4::new(Ipv4Addr::LOCALHOST, WIRED_PORT),
                )
            }
            Self::Isolated(fd, endpoint) => {
                ensure!(
                    primary.is_some_and(|main| main != fd) && c.listen != endpoint,
                    "separate inherited listeners required"
                );
                net::listener(endpoint, Some(fd)).await
            }
        }
    }
}

fn file_limits() -> std::io::Result<libc::rlimit> {
    let mut bounds = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut bounds) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(bounds)
}

fn proxy_file_limit(clients: usize, listeners: usize) -> std::io::Result<usize> {
    let mut bounds = file_limits()?;
    let needed = ((2 * clients + Pool::MAX_IDLE) * listeners + SERVICE_FDS) as libc::rlim_t;
    let target = needed.min(bounds.rlim_max);
    if target > bounds.rlim_cur {
        bounds.rlim_cur = target;
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &bounds) } != 0 {
            eprintln!(
                "cannot raise proxy file limit to {target}: {}",
                std::io::Error::last_os_error()
            );
        }
        bounds = file_limits()?;
    }
    Ok(bounds.rlim_cur as usize)
}

fn connection_limits(clients: usize, files: usize, listeners: usize) -> (usize, usize) {
    let available = (files - SERVICE_FDS.min(files / 2)) / listeners;
    let active = clients.min(available / 2);
    (active, Pool::MAX_IDLE.min(available - 2 * active))
}

pub(crate) struct ClientSlot {
    _owner: Rc<()>,
}

impl ClientSlot {
    fn burst(pending: &Rc<()>) -> usize {
        match Rc::strong_count(pending) - 1 {
            0..=7 => 8,
            8..=15 => 16,
            16..=47 => 8,
            _ => 4,
        }
    }

    async fn next(
        pending: &Rc<()>,
        listener: &tokio::net::TcpListener,
        remaining: &mut usize,
    ) -> std::io::Result<(TcpStream, SocketAddr)> {
        if *remaining == 0 && Rc::strong_count(pending) > 16 {
            tokio::task::yield_now().await;
            *remaining = Self::burst(pending);
        }
        let mut waited = false;
        let pair = std::future::poll_fn(|cx| {
            let next = listener.poll_accept(cx);
            waited |= next.is_pending();
            next
        })
        .await?;
        if *remaining == 0 && !waited {
            std::future::poll_fn(|cx| {
                if std::mem::replace(&mut waited, true) {
                    return std::task::Poll::Ready(());
                }
                cx.waker().wake_by_ref();
                std::task::Poll::Pending
            })
            .await;
        }
        if waited {
            *remaining = Self::burst(pending);
        }
        Ok(pair)
    }

    fn acquire(owner: &Rc<()>, limit: usize) -> Option<Self> {
        let active = Rc::strong_count(owner) - 1;
        (active < limit).then(|| Self {
            _owner: owner.clone(),
        })
    }
}

struct Split {
    rules: RefCell<Rules>,
    foreign: Rc<Outbound>,
}

pub struct Engine {
    split: Option<Box<Split>>,
    pub log: Rc<Log>,
    domestic: Rc<Outbound>,
    ids: Cell<u64>,
    pub pool: RefCell<Pool>,
    #[cfg(test)]
    pub check_dial: Option<DialCheck>,
}
#[cfg(test)]
pub type DialCheck = Box<dyn Fn(&Plan) -> std::net::SocketAddrV4>;

#[derive(Debug, PartialEq)]
pub(super) struct Host<'a>(Cow<'a, str>);

impl<'a> Host<'a> {
    pub fn parse(value: &'a str) -> Result<Self> {
        let name = config::checked(value)?;
        Ok(Self(if name.bytes().any(|c| c.is_ascii_uppercase()) {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        }))
    }
}

pub struct Plan<'a> {
    pub host: Cow<'a, str>,
    pub port: u16,
    pub line: Line,
    pub ips: Ips,
}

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
            split: Some(Box::new(Split {
                rules: RefCell::new(rules),
                foreign: Outbound::foreign(c.foreign)?,
            })),
            log,
            domestic: Outbound::new(c.domestic)?,
            ids: Cell::new(0),
            pool: RefCell::default(),
            #[cfg(test)]
            check_dial: None,
        })
    }

    fn wired(&self) -> Self {
        Self {
            split: None,
            log: self.log.clone(),
            domestic: self.domestic.clone(),
            ids: Cell::new(WIRED_ID),
            pool: RefCell::default(),
            #[cfg(test)]
            check_dial: None,
        }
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

    fn outbound(&self, line: Line) -> Result<&Rc<Outbound>> {
        match line {
            Line::Domestic => Ok(&self.domestic),
            Line::Foreign => Ok(&self
                .split
                .as_ref()
                .context("wired listener has no foreign egress")?
                .foreign),
        }
    }

    pub async fn resolve<'a>(&self, id: u64, name: &'a str, port: u16) -> Result<Plan<'a>> {
        self.resolve_host(id, Host::parse(name)?, port).await
    }

    pub(super) async fn resolve_host<'a>(
        &self,
        id: u64,
        Host(host): Host<'a>,
        port: u16,
    ) -> Result<Plan<'a>> {
        ensure!(port != 0, "invalid destination port");
        let ip = if host.as_bytes()[0].is_ascii_digit() {
            host.parse::<Ipv4Addr>().ok()
        } else {
            None
        };
        let line = match &self.split {
            None => Some(Line::Domestic),
            Some(split) if ip.is_none() => split.rules.borrow_mut().domain(&host),
            Some(_) => None,
        };
        let mut ips = if let Some(ip) = ip {
            Ips::checked(&[ip])?
        } else {
            let first = line.unwrap_or(Line::Domestic);
            self.outbound(first)?
                .lookup(&host, Some(self.log.traffic.meter(first)))
                .await?
        };
        let line = if let Some(line) = line {
            line
        } else {
            let split = self.split.as_ref().context("missing routing policy")?;
            let chosen = split.rules.borrow_mut().group(&mut ips)?;
            if ip.is_none() && chosen == Line::Foreign {
                ips = split
                    .foreign
                    .lookup(&host, Some(self.log.traffic.meter(Line::Foreign)))
                    .await?;
            }
            chosen
        };
        self.log.emit(Event::Route {
            id,
            target: format_args!("{host}:{port}"),
            outbound: line,
            interface: &self.outbound(line)?.iface,
        });
        Ok(Plan {
            host,
            port,
            line,
            ips,
        })
    }

    pub fn current_link(&self, line: Line, link: &Rc<net::Interface>) -> bool {
        let Ok(out) = self.outbound(line) else {
            return false;
        };
        #[cfg(test)]
        let iface = if self.check_dial.is_some() {
            "lo0"
        } else {
            &out.iface
        };
        #[cfg(not(test))]
        let iface = &out.iface;
        out.nodes.borrow().current_link(link) && link.is_current(iface)
    }

    pub async fn connect(&self, id: u64, p: Plan<'_>) -> Result<Connected> {
        let line = self.outbound(p.line)?;
        let (socket, metrics) = nodes::connect(
            &line.nodes,
            &line.iface,
            &p.host,
            p.port,
            #[cfg(test)]
            self.check_dial.as_ref().map(|check| check(&p)),
            p.ips.as_slice(),
        )
        .await?;
        self.log.emit(Event::Connected {
            id,
            source: socket.source.into(),
            destination: socket.destination.into(),
            outbound: p.line,
            reused: false,
            timing: Some(metrics),
        });
        Ok(socket)
    }

    async fn update(self: Rc<Self>, source: Source, interval: Duration) {
        let Some(split) = &self.split else { return };
        let mut etag = None;
        let kind = source.kind;
        loop {
            sleep(interval).await;
            if split.rules.borrow_mut().skip(kind) {
                continue;
            }
            let result = async {
                match timeout(
                    Duration::from_secs(20),
                    split.foreign.fetch(&source, etag.as_deref()),
                )
                .await??
                {
                    None => Ok::<_, anyhow::Error>(Event::RuleUnchanged { kind }),
                    Some((data, next)) => {
                        split.rules.borrow_mut().apply(kind, &data)?;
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
    ) -> Result<Option<Connected>> {
        let id = self.incoming(from, "socks5");
        let mut data = [0; 255];
        let (name, port) = timeout(Duration::from_secs(10), negotiate(client, &mut data)).await??;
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
        let bound = socket.source;
        let mut response = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        response[4..8].copy_from_slice(&bound.ip().octets());
        response[8..].copy_from_slice(&bound.port().to_be_bytes());
        client.write_all(&response).await?;
        Ok(Some(socket))
    }

    #[cfg(test)]
    pub async fn accept(
        self: Rc<Self>,
        listener: tokio::net::TcpListener,
        limit: usize,
    ) -> Result<()> {
        self.serve(listener, limit, None).await
    }

    async fn serve(
        self: Rc<Self>,
        listener: tokio::net::TcpListener,
        clients: usize,
        wired: Option<tokio::net::TcpListener>,
    ) -> Result<()> {
        let count = 1 + usize::from(wired.is_some());
        let file_limit = proxy_file_limit(clients, count)?;
        let (limit, idle) = connection_limits(clients, file_limit, count);
        let extra =
            wired.map(|socket| Rc::new(self.wired()).listen(socket, file_limit, limit, idle));
        let main = self.listen(listener, file_limit, limit, idle);
        match extra {
            None => main.await,
            Some(wired) => tokio::select! {
                result = main => result,
                result = wired => result,
            },
        }
    }

    async fn listen(
        self: Rc<Self>,
        listener: tokio::net::TcpListener,
        file_limit: usize,
        limit: usize,
        idle_limit: usize,
    ) -> Result<()> {
        ensure!(limit > 0, "no file descriptors available for proxy clients");
        self.pool.borrow_mut().limit = idle_limit;
        let capacity = Rc::new(());
        let pending = Rc::new(());
        let inherit_nodelay = socket2::SockRef::from(&listener)
            .set_tcp_nodelay(true)
            .is_ok();
        let mut confirmed = false;
        self.log.emit(Event::Started {
            version: crate::VERSION,
            listener: listener.local_addr()?,
            file_limit,
            client_limit: limit,
            idle_limit,
        });
        let mut failures = 0;
        let mut saturated_at = usize::MAX;
        let mut remaining = ClientSlot::burst(&pending);
        loop {
            let slot = if Rc::strong_count(&capacity) >= saturated_at {
                tokio::task::yield_now().await;
                if Rc::strong_count(&capacity) >= saturated_at {
                    listener
                        .as_fd()
                        .try_clone_to_owned()
                        .map(|_| saturated_at = usize::MAX)
                } else {
                    Ok(())
                }
            } else {
                Ok(())
            };
            let accepted = match slot {
                Ok(()) => ClientSlot::next(&pending, &listener, &mut remaining).await,
                Err(e) => Err(e),
            };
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
                    if matches!(errno, libc::EMFILE | libc::ENFILE) {
                        saturated_at = Rc::strong_count(&capacity);
                    }
                    failures += 1;
                    remaining = ClientSlot::burst(&pending);
                    sleep(delay).await;
                    continue;
                }
            };
            failures = 0;
            remaining -= 1;
            let Some(token) = ClientSlot::acquire(&capacity, limit) else {
                continue;
            };
            let engine = self.clone();
            if !confirmed {
                confirmed = inherit_nodelay && client.nodelay().unwrap_or(false);
                if !confirmed {
                    let _ = client.set_nodelay(true);
                }
            }
            let handshake = pending.clone();
            spawn_local(async move {
                let mut client = BufReader::with_capacity(262, client);
                if let Ok(Ok(first)) = timeout(Duration::from_secs(10), client.fill_buf()).await {
                    match first.first() {
                        None => {}
                        Some(5) => {
                            if let Ok(Some(upstream)) =
                                Box::pin(engine.socks(&mut client, from)).await
                            {
                                drop(handshake);
                                let _ = tunnel(client, upstream.stream, upstream.feedback).await;
                            }
                        }
                        _ => crate::http::serve(engine, client, from, token, handshake).await,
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

async fn negotiate<'a>(
    s: &mut BufReader<TcpStream>,
    data: &'a mut [u8; 255],
) -> Result<(Cow<'a, str>, u16)> {
    ensure!(s.read_u8().await? == 5, "unsupported SOCKS version");
    let count = s.read_u8().await? as usize;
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
        1 => Cow::Owned(Ipv4Addr::from(s.read_u32().await?).to_string()),
        3 => {
            let n = s.read_u8().await? as usize;
            s.read_exact(&mut data[..n]).await?;
            Cow::Borrowed(std::str::from_utf8(&data[..n])?)
        }
        _ => {
            reply(s, 8).await?;
            bail!("unsupported address type");
        }
    };
    Ok((name, s.read_u16().await?))
}

pub async fn run(
    mut c: Config,
    mut rules: Rules,
    log: Rc<Log>,
    inherited: Option<i32>,
    wired: Option<WiredListener>,
) -> Result<()> {
    rules.private_cache()?;
    rules.prime_policy();
    let sources = std::mem::take(&mut c.rule_sources);
    let cap = c.max_clients;
    let listener = net::listener(c.listen, inherited)
        .await
        .context("proxy listener")?;
    let wired = match wired {
        Some(source) => Some(source.open(&c, inherited).await.context("wired listener")?),
        None => None,
    };
    let engine = Rc::new(Engine::new(c, rules, log)?);
    for source in sources {
        let period = source.period()?;
        spawn_local(engine.clone().update(source, period));
    }
    engine.serve(listener, cap, wired).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn wired_has_only_the_primary_domestic_resolver_and_dialer() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (cfg, rules, log) = crate::tests::fixture(root.path())?;
        let main = Engine::new(cfg, rules, log)?;
        let wired = main.wired();
        assert!(Rc::ptr_eq(&main.domestic, &wired.domestic));
        assert!(wired.outbound(Line::Foreign).is_err());
        let normal = main.resolve(1, "remote.test", 443).await?;
        assert_eq!(normal.line, Line::Foreign);
        assert_eq!(normal.ips.as_slice(), [Ipv4Addr::new(8, 8, 8, 8)]);
        assert!(wired.connect(WIRED_ID + 1, normal).await.is_err());
        let plan = wired.resolve(WIRED_ID + 2, "remote.test", 443).await?;
        assert_eq!(plan.line, Line::Domestic);
        assert_eq!(plan.ips.as_slice(), [Ipv4Addr::new(1, 1, 1, 1)]);
        assert!(
            wired
                .resolve(WIRED_ID + 3, "protected.local.test", 443)
                .await
                .is_err()
        );
        assert!(wired.resolve(WIRED_ID + 4, "127.0.0.1", 443).await.is_err());
        assert_eq!(
            main.resolve(2, "remote.test", 443).await?.line,
            Line::Foreign
        );
        Ok(())
    }

    #[test]
    fn wired_inheritance_rejects_public_addresses_and_fixed_production_ports() {
        for source in [
            "3@0.0.0.0:2345",
            "4@127.0.0.1:17891",
            "4@127.0.0.1:17890",
            "4@127.0.0.1:0",
            "2@127.0.0.1:1234",
            "launchd@",
            "launchd@lo0",
        ] {
            assert!(source.parse::<WiredListener>().is_err(), "{source}");
        }
    }

    #[tokio::test]
    async fn wired_forwards_http_connect_and_socks_without_a_controller() -> Result<()> {
        use crate::tests::headers;
        use tokio::{io::AsyncReadExt, net::TcpListener, task::LocalSet};
        LocalSet::new()
            .run_until(timeout(Duration::from_secs(5), async {
                let root = tempfile::tempdir()?;
                let (cfg, rules, log) = crate::tests::fixture(root.path())?;
                let mut wired = Engine::new(cfg, rules, log)?.wired();
                let origin = TcpListener::bind("127.0.0.1:0").await?;
                let SocketAddr::V4(target) = origin.local_addr()? else {
                    unreachable!()
                };
                wired.check_dial = Some(Box::new(move |p| {
                    assert_eq!(p.line, Line::Domestic);
                    assert_eq!(p.host, "remote.test");
                    target
                }));
                let listener = TcpListener::bind("127.0.0.1:0").await?;
                let addr = listener.local_addr()?;
                let server = spawn_local(Rc::new(wired).accept(listener, 4));
                let mut http = TcpStream::connect(addr).await?;
                http.write_all(
                    b"GET http://remote.test/list HTTP/1.1\r\nHost: remote.test\r\n\r\n",
                )
                .await?;
                let mut peer = origin.accept().await?.0;
                assert!(headers(&mut peer).await?.starts_with("GET /list "));
                peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]")
                    .await?;
                assert!(headers(&mut http).await?.starts_with("HTTP/1.1 200"));
                assert_eq!(http.read_u16().await?, u16::from_be_bytes(*b"[]"));
                let mut tunnel = TcpStream::connect(addr).await?;
                tunnel
                    .write_all(
                        b"CONNECT remote.test:443 HTTP/1.1\r\nHost: remote.test:443\r\n\r\nx",
                    )
                    .await?;
                assert!(headers(&mut tunnel).await?.starts_with("HTTP/1.1 200"));
                assert_eq!(origin.accept().await?.0.read_u8().await?, b'x');
                let mut socks = TcpStream::connect(addr).await?;
                socks
                    .write_all(b"\x05\x01\x00\x05\x01\x00\x03\x0bremote.test\x01\xbby")
                    .await?;
                let mut ack = [0; 12];
                socks.read_exact(&mut ack).await?;
                assert_eq!(ack[..6], [5, 0, 5, 0, 0, 1]);
                assert_eq!(origin.accept().await?.0.read_u8().await?, b'y');
                server.abort();
                Ok(())
            }))
            .await?
    }

    #[test]
    fn reserve_files_for_both_ends_before_allowing_idle_http_connections() {
        assert_eq!(connection_limits(512, 1216, 1), (512, 128));
        assert_eq!(connection_limits(512, 1096, 1), (512, 8));
        assert_eq!(connection_limits(512, 256, 1), (96, 0));
        assert_eq!(connection_limits(512, 32, 1), (8, 0));
        assert_eq!(connection_limits(8, usize::MAX, 1), (8, 128));
        for files in 0..=1400 {
            let (clients, idle) = connection_limits(512, files, 1);
            assert!(2 * clients + idle + SERVICE_FDS.min(files / 2) <= files);
            let (clients, idle) = connection_limits(512, files, 2);
            assert!(2 * (2 * clients + idle) + SERVICE_FDS.min(files / 2) <= files);
        }
    }

    #[tokio::test]
    async fn idle_listener_waits_for_io_and_resizes_the_next_burst_on_wake() -> Result<()> {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use std::task::{Context, Wake, Waker};

        struct Marker(AtomicBool);
        impl Wake for Marker {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let pending = Rc::new(());
        for (before, after, mut remaining) in [(0, 48, 0), (48, 8, 3)] {
            let mut active = vec![pending.clone(); before];
            let flag = Arc::new(Marker(AtomicBool::new(false)));
            let waker = Waker::from(flag.clone());
            let mut next = Box::pin(ClientSlot::next(&pending, &listener, &mut remaining));
            assert!(
                next.as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            assert!(!flag.0.load(Ordering::Relaxed));
            active.resize_with(after, || pending.clone());
            let peer = TcpStream::connect(listener.local_addr()?).await?;
            let (_, from) = timeout(Duration::from_secs(2), next).await??;
            assert_eq!(from, peer.local_addr()?);
            assert_eq!(remaining, ClientSlot::burst(&pending));
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_queued_connection_waits_for_runnable_clients_after_a_burst() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let client = TcpStream::connect(listener.local_addr()?).await?;
        let log = Log::new(None, 1024, 1)?;
        timeout(
            Duration::from_secs(2),
            crate::proxy_tasks(&log, async move {
                let ran = Rc::new(Cell::new(false));
                let flag = ran.clone();
                spawn_local(async move { flag.set(true) });
                let mut remaining = 0;
                let owner = Rc::new(());
                let (_, from) = ClientSlot::next(&owner, &listener, &mut remaining).await?;
                assert_eq!(from, client.local_addr()?);
                assert!(ran.get());
                assert_eq!(remaining, ClientSlot::burst(&owner));
                Ok(())
            }),
        )
        .await?
    }

    #[test]
    fn accept_budget_counts_pending_handshakes_independently_of_idle_tunnels() {
        let capacity = Rc::new(());
        let pending = Rc::new(());
        let slots: Vec<_> = (0..128)
            .map(|_| ClientSlot::acquire(&capacity, 128).unwrap())
            .collect();
        let mut waiting = Vec::new();
        for (count, budget) in [
            (0, 8),
            (7, 8),
            (15, 16),
            (16, 8),
            (47, 8),
            (48, 4),
            (128, 4),
            (8, 16),
        ] {
            waiting.resize_with(count, || pending.clone());
            assert_eq!(ClientSlot::burst(&pending), budget);
            assert!(ClientSlot::acquire(&capacity, 128).is_none());
        }
        drop(slots);
        assert!(ClientSlot::acquire(&capacity, 128).is_some());
    }

    #[test]
    fn a_normalized_hostname_can_borrow_the_request_bytes() -> Result<()> {
        assert!(matches!(Host::parse("a.test.")?.0, Cow::Borrowed("a.test")));
        assert_eq!(Host::parse("A.TEST.")?, Host::parse("a.test")?);
        for bad in ["a.test..", "a..test", ".test", "a:test", ""] {
            assert!(Host::parse(bad).is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_delayed_or_fragmented_greeting_preserves_the_payload() -> Result<()> {
        timeout(Duration::from_secs(3), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            for delayed in [false, true] {
                let mut peer = TcpStream::connect(listener.local_addr()?).await?;
                let (stream, _) = listener.accept().await?;
                let mut client = BufReader::with_capacity(262, stream);
                if delayed {
                    let mut first = std::pin::pin!(client.fill_buf());
                    std::future::poll_fn(|cx| {
                        assert!(first.as_mut().poll(cx).is_pending());
                        std::task::Poll::Ready(())
                    })
                    .await;
                }
                peer.write_all(&[5, 1]).await?;
                assert_eq!(client.fill_buf().await?[0], 5);
                peer.write_all(b"\0\x05\x01\x00\x03\x07A.test.\x01\xbbhello")
                    .await?;
                peer.shutdown().await?;
                let mut data = [0; 255];
                let (host, port) = negotiate(&mut client, &mut data).await?;
                assert!(matches!(host, Cow::Borrowed("A.test.")));
                assert_eq!(port, 443);
                assert_eq!(peer.read_u16().await?, 0x0500);
                let mut tail = Vec::new();
                client.read_to_end(&mut tail).await?;
                assert_eq!(tail, b"hello");
                client.write_all(b"ok").await?;
                client.shutdown().await?;
                assert_eq!(peer.read_u16().await?, 0x6f6b);
                assert_eq!(peer.read(&mut [0]).await?, 0);
            }
            Ok(())
        })
        .await?
    }

    #[test]
    fn shared_http_slot_counts_once_until_last_user_leaves() {
        let owner = Rc::new(());
        assert!(ClientSlot::acquire(&owner, 0).is_none());
        let first = Rc::new(ClientSlot::acquire(&owner, 2).unwrap());
        let upgraded = first.clone();
        let second = ClientSlot::acquire(&owner, 2).unwrap();
        drop(first);
        assert!(ClientSlot::acquire(&owner, 2).is_none());
        drop(upgraded);
        let third = ClientSlot::acquire(&owner, 2).unwrap();
        assert!(ClientSlot::acquire(&owner, 2).is_none());
        drop((second, third));
        assert_eq!(Rc::strong_count(&owner), 1);
    }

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
