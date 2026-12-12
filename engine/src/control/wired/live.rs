//! Loopback probes run in disposable subprocesses. Only the explicitly
//! selected administrative test can acquire a PF reference.
use super::*;
use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::{
        fd::{FromRawFd, OwnedFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    process::{Child, Command},
};

const IO: Duration = Duration::from_millis(500);
const HELPER: &str = "control::wired::live::helper";
type Cred = Option<(u32, u32)>;

fn tcp_state(socket: &TcpStream) -> Result<u8> {
    let mut info: libc::tcp_connection_info = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::tcp_connection_info>() as libc::socklen_t;
    ensure!(
        unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_CONNECTION_INFO,
                (&mut info as *mut libc::tcp_connection_info).cast(),
                &mut len,
            )
        } == 0
            && len > 0,
        "TCP state missing"
    );
    Ok(info.tcpi_state)
}

fn client(addr: SocketAddr, proto: &str, nonce: [u8; 8], allow: bool) -> Result<()> {
    let mut buf = [0; 8];
    if proto == "tcp" {
        let mut socket = match TcpStream::connect_timeout(&addr, IO) {
            Ok(s) => s,
            Err(e)
                if !allow
                    && matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::PermissionDenied
                            | io::ErrorKind::ConnectionRefused
                    ) =>
            {
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };
        socket.set_write_timeout(Some(IO))?;
        socket.set_read_timeout(Some(IO))?;
        let state = tcp_state(&socket)?;
        let response = socket
            .write_all(&nonce)
            .and_then(|_| socket.read_exact(&mut buf));
        if !allow {
            // Darwin can report connect success while a dropped SYN is still pending.
            ensure!(
                state == 2 && response.is_err() && tcp_state(&socket)? == 2,
                "TCP was not blocked in SYN_SENT"
            );
            return Ok(());
        }
        ensure!(state == 4, "control TCP connection was not established");
        response?;
    } else {
        let socket = UdpSocket::bind((addr.ip(), 0))?;
        socket.set_read_timeout(Some(IO))?;
        let sent = if proto == "udp" {
            socket.connect(addr)?;
            socket.send(&nonce)
        } else {
            socket.send_to(&nonce, addr)
        };
        match sent {
            Err(e) if !allow && e.kind() == io::ErrorKind::PermissionDenied => return Ok(()),
            result => ensure!(result? == nonce.len(), "short datagram"),
        }
        let received = socket.recv_from(&mut buf);
        if !allow {
            ensure!(received.is_err(), "unexpected UDP echo");
            return Ok(());
        }
        ensure!(received? == (nonce.len(), addr), "invalid control reply");
    }
    ensure!(buf == nonce, "unexpected control nonce");
    Ok(())
}

fn readable(socket: &impl AsRawFd, allow: bool) -> Result<()> {
    let mut event = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let n = unsafe { libc::poll(&mut event, 1, 1350) };
    ensure!(
        if allow {
            n == 1 && event.revents == libc::POLLIN
        } else {
            n == 0
        },
        "unexpected traffic or listener error"
    );
    Ok(())
}

#[test]
#[ignore = "child protocol for loopback tests only"]
fn helper() -> Result<()> {
    let get = std::env::var;
    ensure!(get("MASTER_WIRED_HELPER")? == "loopback", "not a helper");
    unsafe { libc::alarm(8) };
    let addr: SocketAddr = get("PEER")?.parse()?;
    ensure!(addr.ip().is_loopback(), "loopback only");
    let proto = get("PROTO")?;
    ensure!(
        matches!(proto.as_str(), "tcp" | "udp" | "sendto"),
        "unexpected protocol"
    );
    let nonce = get("NONCE")?.parse::<u64>()?.to_be_bytes();
    let allow = get("ECHO")? == "true";
    if get("ROLE")? == "client" {
        return client(addr, &proto, nonce, allow);
    }
    let fd = unsafe { libc::dup(0) };
    ensure!(fd >= 0, "missing control channel");
    let mut channel = unsafe { UnixStream::from_raw_fd(fd) };
    let mut ready = |port: u16| -> Result<()> {
        channel.write_all(&port.to_be_bytes())?;
        let mut start = [0];
        channel.read_exact(&mut start)?;
        ensure!(start == [1], "probe cancelled");
        Ok(())
    };
    let mut buf = [0; 8];
    if proto == "tcp" {
        let listener = if let Ok(raw) = get("INHERIT") {
            let raw = raw.parse::<i32>()?;
            ensure!(
                raw > 2 && addr == ADDRESS.parse()?,
                "unexpected inherited socket"
            );
            let socket = unsafe { TcpListener::from_raw_fd(raw) };
            ensure!(socket.local_addr()? == addr, "wrong listener");
            socket
        } else {
            TcpListener::bind(addr)?
        };
        ready(listener.local_addr()?.port())?;
        readable(&listener, allow)?;
        if allow {
            let (mut s, peer) = listener.accept()?;
            ensure!(peer.ip().is_loopback(), "unexpected peer");
            s.set_read_timeout(Some(IO))?;
            s.read_exact(&mut buf)?;
            ensure!(buf == nonce, "wrong TCP nonce");
            s.write_all(&buf)?;
        }
    } else {
        let socket = UdpSocket::bind(addr)?;
        ready(socket.local_addr()?.port())?;
        readable(&socket, allow)?;
        if allow {
            let (n, peer) = socket.recv_from(&mut buf)?;
            ensure!(
                n == buf.len() && peer.ip().is_loopback() && buf == nonce,
                "wrong UDP nonce"
            );
            socket.send_to(&buf, peer)?;
        }
    }
    Ok(())
}
struct Probe(Child);
impl Probe {
    fn finish(&mut self) -> Result<()> {
        ensure!(self.0.wait()?.success(), "loopback helper failed");
        Ok(())
    }
}
impl Drop for Probe {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

struct Case<'a> {
    proto: &'a str,
    addr: SocketAddr,
    server: Cred,
    client: Cred,
    inherit: bool,
    label: &'a str,
}
impl Case<'_> {
    // A test listener is not part of the app bundle. Verify that exact child
    // separately and keep all sockets in the normal ownership check.
    fn listener_key(&self, s: &State, snap: &mut Snapshot, owner: &Identity) -> Result<Key> {
        ensure!(
            owner.pid > 0 && owner.start > 0 && owner.credentials(s.uid, s.gid),
            "unexpected helper identity"
        );
        let pos = snap
            .processes
            .iter()
            .position(|p| p == owner)
            .context("helper identity changed")?;
        let family = if self.addr.is_ipv4() {
            libc::AF_INET
        } else {
            libc::AF_INET6
        };
        let protocol = if self.proto == "tcp" {
            libc::IPPROTO_TCP
        } else {
            libc::IPPROTO_UDP
        };
        let mut listener = None;
        for (k, holder) in &snap.sockets {
            if !holder.has(s.gid) {
                continue;
            }
            ensure!(
                holder.pid == owner.pid
                    && holder.start == owner.start
                    && holder.credentials(s.uid, s.gid),
                "unexpected group socket holder"
            );
            ensure!(
                k.family == family && k.protocol == protocol && listener.replace(*k).is_none(),
                "unexpected test socket"
            );
        }
        let key = listener.context("helper listener missing")?;
        snap.processes.swap_remove(pos);
        ensure!(
            s.processes(snap)? == 0 && s.counts(snap)?.controlled == 1,
            "unexpected session activity"
        );
        Ok(key)
    }

    fn run(&self, mut live: Option<(&Mac, &mut State)>) -> Result<()> {
        let nonce = getrandom::u64().map_err(|_| anyhow::anyhow!("nonce unavailable"))?;
        let mut addr = self.addr;
        let allowed = self.label.is_empty() || self.inherit;
        let command = |who: Cred, role: &str, dst: SocketAddr| -> Result<Command> {
            let mut cmd = Command::new(std::env::current_exe()?);
            cmd.args(["--ignored", "--exact", HELPER, "--nocapture"])
                .env_clear()
                .env("MASTER_WIRED_HELPER", "loopback")
                .env("NONCE", nonce.to_string())
                .env("ROLE", role)
                .env("PEER", dst.to_string())
                .env("PROTO", self.proto)
                .env("ECHO", allowed.to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::null());
            if let Some((uid, gid)) = who {
                launch::credentials(&mut cmd, uid, gid, Vec::new())
            }
            Ok(cmd)
        };
        let (mut control, remote) = UnixStream::pair()?;
        control.set_read_timeout(Some(Duration::from_secs(4)))?;
        let mut serve = command(self.server, "server", addr)?;
        serve.stdin(Stdio::from(OwnedFd::from(remote)));
        let inherited = if self.inherit {
            let listener = TcpListener::bind(addr)?;
            let fd = listener.as_raw_fd();
            serve.env("INHERIT", fd.to_string());
            unsafe {
                serve.pre_exec(move || {
                    if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                })
            };
            Some(listener)
        } else {
            None
        };
        let mut server = Probe(serve.spawn()?);
        drop(inherited);
        let mut port = [0; 2];
        control.read_exact(&mut port)?;
        addr.set_port(u16::from_be_bytes(port));
        ensure!(
            addr.port() != 0 && (self.addr.port() == 0 || addr == self.addr),
            "listener mismatch"
        );
        if let Some((_, s)) = live.as_mut()
            && self.server == Some((s.uid, s.gid))
        {
            let pid = server.0.id() as i32;
            let owner = identity(pid)?.context("helper exited")?;
            ensure!(
                Path::new(&owner.path) == std::env::current_exe()?.canonicalize()?,
                "helper executable changed"
            );
            let mut snap = inspect(s)?;
            let key = self.listener_key(s, &mut snap, &owner)?;
            s.observe(&snap)?;
            let receipt = State::read()?;
            let counts = receipt.counts(&snap)?;
            ensure!(
                receipt.tracking
                    && receipt.seen_sockets.contains(&key)
                    && counts.controlled > 0
                    && counts.observed > 0,
                "listener tracking was not persisted"
            );
        }
        let counters = || -> Result<(u64, u64)> {
            let Some((mac, _)) = &live else {
                return Ok((0, 0));
            };
            let output = pf::call(mac, &["-a", ANCHOR, "-s", "labels"], "")?;
            for line in output.lines() {
                let f: Vec<_> = line.split_whitespace().collect();
                if f.len() == 8 && f[0] == self.label {
                    return Ok((f[2].parse()?, f[3].parse()?));
                }
            }
            bail!("missing PF label {}", self.label)
        };
        let before = counters()?;
        control.write_all(&[1])?;
        let mut client = Probe(command(self.client, "client", addr)?.spawn()?);
        client.finish()?;
        server.finish()?;
        if live.is_some() {
            let after = counters()?;
            ensure!(
                after.0 > before.0 && after.1 > before.1,
                "{} counters did not advance",
                self.label
            );
        }
        Ok(())
    }
}

fn control(proto: &str, ip: IpAddr) -> Case<'_> {
    Case {
        proto,
        addr: SocketAddr::new(ip, 0),
        server: None,
        client: None,
        inherit: false,
        label: "",
    }
}
const LOOPBACK: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
];

#[test]
fn control_echo_uses_only_unprivileged_loopback() -> Result<()> {
    for proto in ["tcp", "udp", "sendto"] {
        for ip in LOOPBACK {
            control(proto, ip).run(None)?;
        }
    }
    Ok(())
}

fn exercise(mac: &Mac, s: &mut State, a: &Account) -> Result<()> {
    let end = Instant::now() + Duration::from_secs(50);
    let dedicated = Some((s.uid, s.gid));
    let ordinary = Some((s.uid, a.gid));
    for proto in ["tcp", "udp", "sendto"] {
        for ip in LOOPBACK {
            for inbound in [false, true] {
                if inbound && proto == "sendto" {
                    continue;
                }
                ensure!(Instant::now() < end, "PF test deadline");
                let kind = if proto == "tcp" { "tcp" } else { "udp" };
                let label = format!("wired-app-deny-{kind}{}", if inbound { "-in" } else { "" });
                control(proto, ip).run(None)?;
                Case {
                    server: if inbound { dedicated } else { None },
                    client: if inbound { None } else { dedicated },
                    label: &label,
                    ..control(proto, ip)
                }
                .run(Some((mac, s)))
                .with_context(|| format!("checking {label} on {ip}"))?;
                control(proto, ip).run(None)?;
            }
        }
    }
    for inherit in [true, false] {
        ensure!(Instant::now() < end, "PF test deadline");
        Case {
            proto: "tcp",
            addr: ADDRESS.parse()?,
            server: if inherit {
                Some((NOBODY, NOBODY))
            } else {
                ordinary
            },
            client: dedicated,
            inherit,
            label: if inherit {
                "wired-app-root-listener"
            } else {
                "wired-app-deny-server"
            },
        }
        .run(Some((mac, s)))?;
    }
    Ok(())
}

#[test]
#[ignore = "requires separate approval for live PF on a dedicated Mac"]
fn wired_pf_live() -> Result<()> {
    ensure!(
        std::env::var("MASTER_WIRED_PF_LIVE").as_deref() == Ok("1"),
        "explicit PF opt-in required"
    );
    root()?;
    ensure!(unsafe { libc::getegid() } == 0, "requires root group");
    let id = std::env::var("MASTER_WIRED_PF_UID")?.parse::<u32>()?;
    ensure!(
        (1..=i32::MAX as u32).contains(&id),
        "unprivileged test account required"
    );
    let a = Account::lookup(id)?;
    for path in std::env::current_exe()?.ancestors() {
        ensure!(
            fs::metadata(path)?.mode() & 1 != 0,
            "helper cannot traverse the executable path"
        );
    }
    let mac = Mac::new()?;
    let _held = session_lock()?;
    ensure!(
        optional(State::read())?.is_none(),
        "existing protected session"
    );
    let mut s = State::intent("baidu", id)?;
    let snap = inspect(&s)?;
    ensure!(
        !snap.processes.iter().any(|p| s.matches_app(p)),
        "Baidu is running"
    );
    s.gid = a.select(&snap)?;
    s.wired = launch::wired(&mac, true)?;
    s.boot_id = process::boot(&mac)?.0;
    s.phase = "reserved".into();
    s.last_error = "Explicit local PF test. All helpers have independent 8s deadlines.".into();
    s.validate()?;
    pf::empty(&mac, &s)?;
    s.save()?;
    pf::enable(&mac, &mut s, &a.name).map_err(|e| s.hold(e))?;
    let outcome = exercise(&mac, &mut s, &a);
    release(&mac, &mut s, &a, None).map_err(|e| s.hold(e))?;
    outcome
}

#[test]
fn only_the_verified_test_listener_can_run_outside_the_application_bundle() -> Result<()> {
    let state = fixture();
    let helper = Identity {
        pid: 25,
        start: 100,
        path: "/test/pf-helper".into(),
        uid: state.uid,
        gid: state.gid,
        real_gid: state.gid,
        saved_gid: state.gid,
    };
    let key = Key {
        handle: 7,
        pcb: 8,
        generation: 99,
        family: libc::AF_INET,
        protocol: libc::IPPROTO_TCP,
    };
    let snapshot = || Snapshot {
        processes: vec![helper.clone()],
        sockets: vec![(
            key,
            Identity {
                path: String::new(),
                ..helper.clone()
            },
        )],
        ..Default::default()
    };
    let probe = control("tcp", LOOPBACK[0]);
    let mut snap = snapshot();
    assert!(state.processes(&snap).is_err());
    assert_eq!(probe.listener_key(&state, &mut snap, &helper)?, key);
    assert_eq!(state.counts(&snap)?.controlled, 1);
    assert_eq!(state.processes(&snap)?, 0);
    for i in 0..6 {
        let mut snap = snapshot();
        match i {
            0 => snap.processes[0].start += 1,
            1 => snap.processes[0].path = "/other".into(),
            2 => snap.sockets[0].1.start += 1,
            3 => snap.sockets[0].0.family = libc::AF_INET6,
            4 => snap.sockets[0].0.protocol = libc::IPPROTO_UDP,
            _ => snap.processes.push(Identity {
                pid: 26,
                ..helper.clone()
            }),
        }
        assert!(probe.listener_key(&state, &mut snap, &helper).is_err());
    }
    Ok(())
}
