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
    net::{Ipv4Addr, SocketAddr},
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

fn proxy_file_limit(clients: usize) -> std::io::Result<usize> {
    let mut bounds = file_limits()?;
    let needed = (2 * clients + Pool::MAX_IDLE + SERVICE_FDS) as libc::rlim_t;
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

fn connection_limits(clients: usize, files: usize) -> (usize, usize) {
    let available = files - SERVICE_FDS.min(files / 2);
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

pub struct Engine {
    rules: RefCell<Rules>,
    pub log: Rc<Log>,
    domestic: Rc<Outbound>,
    foreign: Rc<Outbound>,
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
            rules: RefCell::new(rules),
            log,
            domestic: Outbound::new(c.domestic)?,
            foreign: Outbound::foreign(c.foreign)?,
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

    fn outbound(&self, line: Line) -> &Rc<Outbound> {
        match line {
            Line::Domestic => &self.domestic,
            Line::Foreign => &self.foreign,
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
        let line = if ip.is_none() {
            self.rules.borrow_mut().domain(&host)
        } else {
            None
        };
        let mut ips = if let Some(ip) = ip {
            Ips::checked(&[ip])?
        } else {
            self.outbound(line.unwrap_or(Line::Domestic))
                .lookup(&host)
                .await?
        };
        let line = if let Some(line) = line {
            line
        } else {
            let chosen = self.rules.borrow_mut().group(&mut ips)?;
            if ip.is_none() && chosen == Line::Foreign {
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

    pub fn current_link(&self, line: Line, link: &Rc<net::Interface>) -> bool {
        let out = self.outbound(line);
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
        let line = self.outbound(p.line);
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

    pub async fn accept(
        self: Rc<Self>,
        listener: tokio::net::TcpListener,
        limit: usize,
    ) -> Result<()> {
        let file_limit = proxy_file_limit(limit)?;
        let (limit, idle_limit) = connection_limits(limit, file_limit);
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
        let mut remaining = ClientSlot::burst(&pending);
        loop {
            let accepted = ClientSlot::next(&pending, &listener, &mut remaining).await;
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
) -> Result<()> {
    rules.private_cache()?;
    rules.prime_policy();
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
    fn reserve_files_for_both_ends_before_allowing_idle_http_connections() {
        assert_eq!(connection_limits(512, 1216), (512, 128));
        assert_eq!(connection_limits(512, 1096), (512, 8));
        assert_eq!(connection_limits(512, 256), (96, 0));
        assert_eq!(connection_limits(512, 32), (8, 0));
        assert_eq!(connection_limits(8, usize::MAX), (8, 128));
        for files in 0..=1400 {
            let (clients, idle) = connection_limits(512, files);
            assert!(2 * clients + idle + SERVICE_FDS.min(files / 2) <= files);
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
