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
    net::{TcpListener, TcpStream},
    os::unix::{
        fs::{DirBuilderExt, chown},
        process::CommandExt,
    },
    process::{Child, Command},
};
fn command(bin: &str) -> Command {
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
    // Do all allocation before fork. Only async-signal-safe calls may run in the child.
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
        .runtime
        .block_on(async { timeout(Duration::from_secs(30), cmd.status()).await })??;
    ensure!(
        result.success(),
        "application signature verification failed"
    );
    Ok(())
}
fn ethernet(raw: &str, device: &str) -> bool {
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
        wired(h, true)? == s.wired
            && h.up(&s.wired, None)?
            && unsafe { libc::if_nametoindex(c"en999".as_ptr()) } == 0,
        "wired interface unavailable or closed interface present"
    );
    pf::empty(h, s)
}
fn configuration(dir: &str, iface: &str) -> Value {
    let line = |name: &str| json!({"interface":name,"dns":{"address":"223.5.5.5","server_name":"dns.alidns.com"}});
    let sources=["domestic","foreign","china"].map(|kind|json!({"kind":kind,"url":"http://127.0.0.1:1/disabled","seed":format!("/usr/local/etc/network-domain-rules-independent/{kind}.json"),"interval":"168h"}));
    json!({"version":1,"listen":ADDRESS,"max_clients":512,"domestic":line(iface),"foreign":line("en999"),
        "protected_foreign":{},"local_domestic":{"domain_regex":[".*"]},"china_cidr":["0.0.0.0/0"],"cache_directory":dir,"rule_sources":sources})
}
pub(super) fn ready(h: &Mac, s: &State) -> Result<()> {
    if !s.boot_id.is_empty() {
        ensure!(
            routes::boot(h)?.to_ascii_uppercase() == s.boot_id,
            "session belongs to another boot"
        );
    }
    greeting()
}
fn greeting() -> Result<()> {
    let mut conn = TcpStream::connect_timeout(&ADDRESS.parse()?, Duration::from_millis(200))?;
    conn.set_read_timeout(Some(Duration::from_secs(1)))?;
    conn.set_write_timeout(Some(Duration::from_secs(1)))?;
    conn.write_all(&[5, 1, 0])?;
    let mut answer = [0; 2];
    conn.read_exact(&mut answer)?;
    ensure!(answer == [5, 0], "wrong proxy greeting");
    Ok(())
}
pub(super) struct Workers {
    pub _listener: TcpListener,
    pub proxy: Child,
    pub gui: Option<Child>,
}
impl Workers {
    pub fn reap(&mut self) -> Result<()> {
        self.proxy.try_wait()?;
        if let Some(child) = &mut self.gui {
            child.try_wait()?;
        }
        Ok(())
    }
}
pub(super) fn start_proxy(h: &Mac, s: &mut State) -> Result<Workers> {
    ensure!(
        s.cache.is_empty() && s.proxy.is_none(),
        "session proxy already registered"
    );
    let listener = TcpListener::bind(ADDRESS)?;
    let cache = tempfile::Builder::new()
        .prefix("network-domain-wired-app.")
        .tempdir_in("/private/tmp")?;
    fs::set_permissions(cache.path(), Permissions::from_mode(0o711))?;
    s.cache = cache.path().display().to_string();
    s.save()?;
    let dir = cache.keep().join("worker");
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let nobody = service::account(Some("nobody"))?;
    ensure!(
        (nobody.0, nobody.1) == (NOBODY, NOBODY),
        "unexpected nobody account"
    );
    chown(&dir, Some(NOBODY), Some(NOBODY))?;
    let data = serde_json::to_vec(&configuration(
        dir.to_str().context("worker path")?,
        &s.wired,
    ))?;
    let fd = listener.as_raw_fd();
    ensure!((3..=1024).contains(&fd), "invalid listener descriptor");
    let mut cmd = command(BIN);
    cmd.args([
        "run",
        "-c",
        "/dev/fd/0",
        "-listen-fd",
        &fd.to_string(),
        "-log-file",
    ])
    .arg(dir.join("proxy.log"))
    .args(["-log-max-size", "1048576", "-log-max-backups", "1"])
    .stdin(Stdio::piped())
    .process_group(0);
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    credentials(&mut cmd, NOBODY, NOBODY, vec![]);
    let mut child = cmd.spawn()?;
    let start = (|| -> Result<()> {
        child.stdin.take().context("proxy pipe")?.write_all(&data)?;
        let deadline = Instant::now() + Duration::from_secs(12);
        while Instant::now() < deadline {
            ensure!(child.try_wait()?.is_none(), "temporary proxy exited");
            if let Some(p) = identity(child.id() as i32)?
                && p.matches(NOBODY, NOBODY, BIN)
            {
                if s.proxy.is_none() {
                    s.proxy = Some(p.clone());
                    s.save()?;
                }
                ensure!(s.proxy.as_ref() == Some(&p), "proxy identity changed");
                if greeting().is_ok() {
                    return Ok(());
                }
            }
            h.wait(Duration::from_millis(100))?;
        }
        bail!("temporary proxy startup timed out")
    })();
    if let Err(e) = start {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    Ok(Workers {
        _listener: listener,
        proxy: child,
        gui: None,
    })
}
pub(super) fn stop_proxy(p: &Identity) -> Result<()> {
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
    workers: &mut Workers,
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
    workers.gui = Some(child);
    let deadline = Instant::now() + Duration::from_secs(if s.feishu() { 45 } else { 15 });
    while Instant::now() < deadline {
        ensure!(
            workers.gui.as_mut().unwrap().try_wait()?.is_none(),
            "GUI launcher exited"
        );
        let snap = inspect(s)?;
        if let Some(app) = snap
            .processes
            .into_iter()
            .find(|p| p.matches(a.uid, s.gid, s.executable()))
        {
            s.app = Some(app);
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
    pf::verify(h, &s, &a.name)?;
    let mut cmd = command(s.executable());
    cmd.args(s.args())
        .env("USER", &a.name)
        .env("LOGNAME", &a.name)
        .env("HOME", &a.home)
        .env("TMPDIR", "/tmp/")
        .process_group(0);
    credentials(&mut cmd, a.uid, s.gid, a.groups.clone());
    ensure!(cmd.status()?.success(), "application exited with failure");
    Ok(())
}
pub(super) fn cache(s: &State, cleanup: bool) -> Result<String> {
    use std::io::{Seek, SeekFrom};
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
            let mut f = OpenOptions::new()
                .read(true)
                .custom_flags(PRIVATE)
                .open(worker.join("proxy.log"))?;
            let m = f.metadata()?;
            regular(&m, 0o600, NOBODY)?;
            f.seek(SeekFrom::Start(m.len().saturating_sub(128 << 10)))?;
            let mut out = vec![];
            f.take(128 << 10).read_to_end(&mut out)?;
            return Ok(String::from_utf8_lossy(&out).into());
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
fn app_proxy_has_closed_foreign_interface() -> Result<()> {
    let file = tempfile::NamedTempFile::new()?;
    fs::write(
        file.path(),
        serde_json::to_vec(&configuration("/private/tmp/cache", "en1"))?,
    )?;
    let c = crate::config::Config::load(file.path())?;
    assert_eq!(c.foreign.interface, "en999");
    assert!(ethernet("Hardware Port: USB LAN\nDevice: en1", "en1"));
    assert!(!ethernet("Hardware Port: Wi-Fi\nDevice: en1", "en1"));
    Ok(())
}
