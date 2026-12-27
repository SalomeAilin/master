use super::*;
const BAIDU: &str = r#"=anchor apple generic and identifier "com.baidu.netdisk" and (
 (certificate leaf[field.1.2.840.113635.100.6.1.9]
  and entitlement["com.apple.developer.team-identifier"] = "LKD5676Y5W"
  and entitlement["com.apple.application-identifier"] = "LKD5676Y5W.com.baidu.netdisk")
 or (certificate 1[field.1.2.840.113635.100.6.2.6]
  and certificate leaf[field.1.2.840.113635.100.6.1.13]
  and certificate leaf[subject.OU] = "LKD5676Y5W"))"#;
const FEISHU: &str = r#"=identifier "com.electron.lark" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = "XY6NLV7YTS""#;

use std::{
    net::{SocketAddrV4, TcpStream},
    os::unix::process::CommandExt,
    process::{Child, Command},
};
pub(super) fn command(bin: &str) -> Command {
    let mut c = Command::new(bin);
    c.env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}
pub(super) fn credentials(cmd: &mut Command, uid: u32, gid: u32, groups: Vec<u32>) {
    unsafe {
        cmd.pre_exec(move || {
            if libc::setgroups(groups.len() as i32, groups.as_ptr()) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}
pub(super) fn trusted(path: &str, owner: u32) -> Result<()> {
    let executable = Path::new(path);
    for part in executable.ancestors() {
        let m = fs::symlink_metadata(part)?;
        let system = part == Path::new("/Applications") || part == Path::new("/");
        let applications =
            part == Path::new("/Applications") && m.gid() == 80 && m.mode() & 0o7777 == 0o775;
        ensure!(
            (m.uid() == 0 || !system && m.uid() == owner)
                && (applications || m.mode() & 0o6022 == 0),
            "untrusted executable or directory"
        );
        if part == executable {
            ensure!(
                m.is_file() && m.nlink() == 1 && m.mode() & 0o111 != 0,
                "unsafe executable"
            );
        } else {
            ensure!(m.is_dir(), "unsafe parent");
        }
    }
    Ok(())
}
fn signature(mac: &Mac, s: &State, a: &Account) -> Result<()> {
    trusted(s.executable(), if s.feishu() { a.uid } else { 0 })?;
    let mut cmd = command("/usr/bin/codesign");
    cmd.args([
        "--verify",
        "--deep",
        "--strict",
        "-R",
        if s.feishu() { FEISHU } else { BAIDU },
        s.bundle(),
    ]);
    if s.feishu() {
        credentials(&mut cmd, a.uid, a.gid, a.groups.clone());
    }
    let mut cmd = tokio::process::Command::from(cmd);
    cmd.kill_on_drop(true);
    let result = mac
        .runtime()?
        .block_on(async { timeout(Duration::from_secs(30), cmd.status()).await })??;
    ensure!(
        result.success(),
        "application signature verification failed"
    );
    Ok(())
}
pub(in crate::control) fn ethernet(raw: &str, device: &str) -> bool {
    let mut kind = String::new();
    for line in raw.lines().map(str::trim) {
        if let Some(label) = line.strip_prefix("Hardware Port: ") {
            kind = label.to_ascii_lowercase();
        }
        if line.strip_prefix("Device: ") == Some(device) {
            return !kind.contains("wi-fi")
                && !kind.contains("airport")
                && (kind.contains("ethernet") || kind.contains("lan"));
        }
    }
    false
}
pub(super) fn wired(h: &dyn Host, full: bool) -> Result<String> {
    let cfg: Value = serde_json::from_slice(&load(PROXY, 4 << 20, Some((0o644, 0)))?)?;
    let iface = cfg["domestic"]["interface"]
        .as_str()
        .context("wired interface missing")?;
    ensure!(
        physical(iface) && cfg["foreign"]["interface"] != iface,
        "invalid wired policy"
    );
    if full {
        ensure!(
            Service::load(CFG, true)?.routes.wired_interface == iface
                && ethernet(&h.run(&[NETSETUP, "-listallhardwareports"])?, iface),
            "Ethernet policy mismatch"
        );
    }
    Ok(iface.into())
}
pub(super) fn preflight(h: &Mac, s: &State, a: &Account) -> Result<()> {
    s.validate()?;
    signature(h, s, a)?;
    ensure!(
        wired(h, true)? == s.wired && h.up(&s.wired, None)?,
        "wired interface unavailable"
    );
    shared_proxy(h, &s.wired)?;
    pf::empty(h, s)
}

fn listener_owned(output: &str, pid: i32) -> bool {
    let mut lines = output.lines();
    lines.next() == Some(&format!("p{pid}"))
        && lines.next().is_some_and(|s| {
            s.strip_prefix('f')
                .is_some_and(|fd| fd.parse::<u32>().is_ok())
        })
        && lines.next() == Some(&format!("n{ADDRESS}"))
        && lines.next().is_none()
}

pub(super) fn shared_proxy(h: &Mac, iface: &str) -> Result<Identity> {
    let service = Service::load(CFG, true)?;
    ensure!(
        service.wired_listener && service.routes.wired_interface == iface,
        "shared wired listener is not configured"
    );
    let job = service
        .jobs()
        .into_iter()
        .find(|j| j.label() == PROXY_LABEL)
        .context("missing proxy job")?;
    service::trusted(&job.path(), 0o644)?;
    ensure!(
        service::read_plist(h, &job.path())? == job.0,
        "proxy definition changed"
    );
    let info = service::Launch::read(h, PROXY_LABEL)?.context("proxy not loaded")?;
    ensure!(
        job.matches(&info) && info.state == "running" && info.pid > 0,
        "unexpected proxy job"
    );
    let pid = i32::try_from(info.pid)?;
    let p = identity(pid)?.context("missing proxy process")?;
    ensure!(p.matches(NOBODY, NOBODY, BIN), "unexpected proxy identity");
    let sockets = h.run(&[
        "/usr/sbin/lsof",
        "-nP",
        "-a",
        "-p",
        &pid.to_string(),
        "-iTCP@127.0.0.1:17891",
        "-sTCP:LISTEN",
        "-Fn",
    ])?;
    ensure!(
        listener_owned(&sockets, pid),
        "wired listener does not belong to the main proxy"
    );
    greeting(ADDRESS.parse()?)?;
    ensure!(
        identity(pid)?.as_ref() == Some(&p),
        "proxy changed during verification"
    );
    Ok(p)
}

pub(super) fn ready(h: &Mac, s: &State) -> Result<()> {
    if !s.boot_id.is_empty() {
        ensure!(
            routes::boot(h)?.to_ascii_uppercase() == s.boot_id,
            "session belongs to another boot"
        );
    }
    if s.shared() {
        ensure!(
            s.proxy.as_ref() == Some(&shared_proxy(h, &s.wired)?),
            "shared proxy changed"
        );
        Ok(())
    } else {
        greeting(ADDRESS.parse()?)
    }
}
pub(in crate::control) fn greeting(endpoint: SocketAddrV4) -> Result<()> {
    ensure!(
        *endpoint.ip() == Ipv4Addr::LOCALHOST,
        "non-local proxy probe"
    );
    let mut conn = TcpStream::connect_timeout(&endpoint.into(), Duration::from_millis(200))?;
    conn.set_read_timeout(Some(Duration::from_secs(1)))?;
    conn.set_write_timeout(Some(Duration::from_secs(1)))?;
    conn.write_all(&[5, 1, 0])?;
    let mut answer = [0; 2];
    conn.read_exact(&mut answer)?;
    ensure!(answer == [5, 0], "wrong proxy greeting");
    Ok(())
}
pub(super) fn stop_owned_proxy(h: &Mac, s: &State) -> Result<()> {
    let Some(p) = s.owned_proxy() else {
        return Ok(());
    };
    ensure!(
        !Service::load(CFG, true)?.wired_listener
            && service::Launch::read(h, PROXY_LABEL)?
                .is_some_and(|main| main.pid > 0 && main.pid != p.pid as u32),
        "cannot distinguish legacy proxy from main proxy"
    );
    let Some(current) = identity(p.pid)? else {
        return Ok(());
    };
    ensure!(
        &current == p && p.matches(NOBODY, NOBODY, BIN),
        "proxy identity changed, refusing to signal"
    );
    if unsafe { libc::kill(p.pid, libc::SIGTERM) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if identity(p.pid)?.is_none() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    bail!("temporary proxy remains active")
}
pub(super) fn start_app(
    mac: &Mac,
    s: &mut State,
    a: &Account,
    gui: &mut Option<Child>,
) -> Result<()> {
    pf::verify(mac, s, &a.name)?;
    let user = s.uid.to_string();
    let mut cmd = command(LAUNCH);
    cmd.args(["asuser", &user, BIN, "wired-app", "_launch", "-uid", &user])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    let mut child = cmd.spawn()?;
    let reader = child.stdout.take().context("missing GUI handshake")?;
    let mut ack = child.stdin.take().context("missing GUI acknowledgement")?;
    let mut poll = libc::pollfd {
        fd: reader.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    ensure!(
        unsafe { libc::poll(&mut poll, 1, 15000) } == 1,
        "GUI handshake timeout"
    );
    let mut line = String::new();
    io::BufRead::read_line(&mut io::BufReader::new(reader.take(4096)), &mut line)?;
    let p: Identity = serde_json::from_str(&line)?;
    ensure!(
        p.matches(0, 0, BIN) && identity(p.pid)?.as_ref() == Some(&p),
        "GUI launcher identity mismatch"
    );
    s.launcher = Some(p);
    s.save()?;
    ack.write_all(&[1])?;
    drop(ack);
    *gui = Some(child);
    let deadline = Instant::now() + Duration::from_secs(if s.feishu() { 45 } else { 15 });
    while Instant::now() < deadline {
        match gui.as_mut().unwrap().try_wait()? {
            Some(exit) if s.managed && exit.success() => (),
            Some(_) => bail!("GUI launcher exited"),
            None if s.managed => {
                mac.wait(Duration::from_millis(100))?;
                continue;
            }
            None => (),
        }
        let snap = inspect(s)?;
        if let Some(app) = snap
            .processes
            .into_iter()
            .find(|p| p.matches(a.uid, s.gid, s.executable()))
        {
            s.app = Some(app);
            if s.managed {
                s.launcher = None;
            }
            s.launch_pending = false;
            s.phase("active")?;
            return Ok(());
        }
        mac.wait(Duration::from_millis(100))?;
    }
    bail!("application identity was not confirmed")
}
pub(super) fn child(h: &Mac, mut s: State, a: &Account) -> Result<()> {
    ensure!(
        s.phase == "launching" && s.launch_pending && s.uid == a.uid && s.launcher.is_none(),
        "no pending launch"
    );
    pf::verify(h, &s, &a.name)?;
    ensure!(
        !inspect(&s)?.processes.iter().any(|p| s.matches_app(p)),
        "application already running"
    );
    let me = identity(std::process::id() as i32)?.context("launcher identity missing")?;
    println!("{}", serde_json::to_string(&me)?);
    io::stdout().flush()?;
    let mut ack = [0];
    io::stdin().read_exact(&mut ack)?;
    s.launcher = Some(me);
    ensure!(
        ack == [1] && State::read()? == s,
        "GUI launch ownership changed"
    );
    signature(h, &s, a)?;
    if s.managed {
        if bridge::enabled()? {
            bridge::before_launch(h, &s, a)?;
        } else {
            guard::before_launch(h, &s, a)?;
        }
    }
    pf::verify(h, &s, &a.name)?;
    let mut cmd = command(s.executable());
    cmd.args(s.args())
        .env("USER", &a.name)
        .env("LOGNAME", &a.name)
        .env("HOME", &a.home)
        .env("TMPDIR", "/tmp/")
        .process_group(0);
    credentials(&mut cmd, a.uid, s.gid, a.groups.clone());
    if s.managed {
        controller()?;
        cmd.spawn()?;
        return Ok(());
    }
    ensure!(cmd.status()?.success(), "application exited with failure");
    Ok(())
}
fn log_tail(path: &Path) -> Result<Vec<u8>> {
    use std::io::{Seek, SeekFrom};
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(PRIVATE)
        .open(path)?;
    let m = f.metadata()?;
    regular(&m, 0o600, NOBODY)?;
    f.seek(SeekFrom::Start(m.len().saturating_sub(128 << 10)))?;
    let mut out = Vec::new();
    f.take(128 << 10).read_to_end(&mut out)?;
    Ok(out)
}

fn wired_records(raw: &[u8], start: i64) -> String {
    let mut out = String::new();
    for line in raw.split(|&b| b == b'\n') {
        let Ok(v) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        if v["id"]
            .as_u64()
            .is_some_and(|id| id > crate::proxy::WIRED_ID)
            && v["time"]
                .as_str()
                .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
                .is_some_and(|t| t.unix_timestamp_nanos() / 1000 >= i128::from(start))
        {
            out.push_str(&String::from_utf8_lossy(line));
            out.push('\n');
        }
    }
    out
}

pub(super) fn recent_log(s: &State) -> Result<String> {
    if !s.shared() {
        return cache(s, false);
    }
    let app = s.app.as_ref().context("missing protected application")?;
    Ok(wired_records(&log_tail(Path::new(PROXY_LOG))?, app.start))
}

pub(super) fn cache(s: &State, cleanup: bool) -> Result<String> {
    s.validate()?;
    ensure!(!s.cache.is_empty(), "no recorded cache");
    let dir = Path::new(&s.cache);
    let Some(m) = optional(fs::symlink_metadata(dir).map_err(Into::into))? else {
        ensure!(cleanup, "missing cache");
        return Ok(String::new());
    };
    ensure!(
        m.is_dir() && m.uid() == 0 && m.mode() & 0o7777 == 0o711,
        "untrusted cache parent"
    );
    let worker = dir.join("worker");
    for f in fs::read_dir(dir)? {
        ensure!(f?.path() == worker, "unexpected cache entry");
    }
    if let Some(m) = optional(fs::symlink_metadata(&worker).map_err(Into::into))? {
        ensure!(
            m.is_dir()
                && (m.uid() == NOBODY || cleanup && m.uid() == 0)
                && m.mode() & 0o7777 == 0o700,
            "unsafe worker cache"
        );
        if !cleanup {
            return Ok(String::from_utf8_lossy(&log_tail(&worker.join("proxy.log"))?).into());
        }
        let mut files = vec![];
        for f in fs::read_dir(&worker)? {
            let f = f?;
            let path = f.path();
            ensure!(
                matches!(f.file_name().to_str(), Some("proxy.log" | "proxy.log.1")),
                "unexpected worker file"
            );
            regular(&fs::symlink_metadata(&path)?, 0o600, NOBODY)?;
            files.push(path);
        }
        for file in files {
            fs::remove_file(file)?;
        }
        fs::remove_dir(worker)?;
    }
    ensure!(cleanup, "missing worker");
    fs::remove_dir(dir)?;
    Ok(String::new())
}
#[test]
fn wired_log_excludes_main_traffic_and_previous_sessions() {
    let row = |id: u64, time: &str| json!({"time":time,"id":id,"event":"route"}).to_string();
    let wired = crate::proxy::WIRED_ID + 1;
    let active = row(wired, "2026-01-01T00:00:01Z");
    let text = format!(
        "truncated\n{}\n{}\n{active}\n",
        row(wired, "2025-12-31T23:59:59Z"),
        row(1, "2026-01-01T00:00:02Z")
    );
    assert_eq!(
        wired_records(text.as_bytes(), 1_767_225_600_000_000),
        format!("{active}\n")
    );
}
#[test]
fn wired_listener_requires_the_expected_process_and_address() {
    assert!(listener_owned("p12\nf3\nn127.0.0.1:17891\n", 12));
    assert!(!listener_owned("p13\nf3\nn127.0.0.1:17891\n", 12));
    assert!(!listener_owned("p12\nf3\nn127.0.0.1:17890\n", 12));
    assert!(!listener_owned("p12\nf3\nn*:17891\n", 12));
    assert!(!listener_owned(
        "p12\nf3\nn127.0.0.1:17891\nn127.0.0.1:17891\n",
        12
    ));
    assert!(ethernet("Hardware Port: USB LAN\nDevice: en1", "en1"));
    assert!(!ethernet("Hardware Port: Wi-Fi\nDevice: en1", "en1"));
}
