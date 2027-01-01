mod deploy;
mod domains;
mod evidence;
mod health;
mod observer;
mod routes;
mod service;
mod status;
#[cfg(test)]
mod tests;
mod update;
mod wifi;
mod wired;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use service::{Routes, Service};
use std::{
    collections::{HashMap, HashSet},
    ffi::{CStr, CString},
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddrV4},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::Stdio,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::{
    runtime::{Builder, Runtime},
    task::LocalSet,
    time::timeout,
};

pub const COMMANDS: &[&str] = &[
    "service",
    "worker",
    "check-resident",
    "prepare-service",
    "check-service",
    "maintenance",
    "upgrade",
    "wired-app",
    "status",
    "evidence",
];
const RESIDENT: &str = "/usr/local/libexec/network-domain-resident";
const CONTROL_BIN: &str = if cfg!(split_resident) { RESIDENT } else { BIN };
const BIN: &str = "/usr/local/libexec/network-domain-engine";
const CFG: &str = "/usr/local/etc/network-split-service.json";
const PROXY: &str = "/usr/local/etc/network-domain-proxy.json";
const DNS: &str = "/usr/local/etc/dnsmasq-network-split.conf";
const EXTERNAL: &str = "/usr/local/sbin/dnsmasq-network-split";
const QUERY: &str = "/var/log/dnsmasq-network-split-query.log";
const CHINA: &str = "/usr/local/etc/china_ip_list.txt";
const EXTRA: &str = "/usr/local/etc/domestic_extra_routes.txt";
const DOMAINS: &str = "/usr/local/etc/domestic_domains.conf";
const JOBS: &str = "/usr/local/etc/network-split-jobs";
const PARENT: &str = "com.local.network-split-service";
const PROXY_LABEL: &str = "com.local.network-domain-proxy";
const DNS_LABEL: &str = "com.local.network-split-dns";
const LEGACY_DNS: &str = "homebrew.mxcl.dnsmasq";
const GUARD: &str = "com.local.network-split-guard";
const ROUTES: &str = "com.local.china-route";
const OBSERVER: &str = "com.local.network-split-dns-event-route-agent";
const STATUS: &str = "com.local.network-split-log-guard";
const HEALTH: &str = "com.local.network-split-domestic-health";
const PLIST: &str = "/Library/LaunchDaemons/com.local.network-split-service.plist";
pub(crate) const PROXY_LOG: &str = "/var/log/network-domain-proxy/service.log";
const DEPLOY_LOCK: &str = "/var/db/network-domain-proxy.deploy.lock";
const CHINA_LOCK: &str = "/var/db/china-route.flock";
const PENDING: &str = "/var/db/china-route.flock.pending.json";
const BIND_LOCK: &str = "/var/db/china-route.flock.bindings";
const GUARD_LOCK: &str = "/var/db/network-split-guard.flock";
const GUARD_LOG: &str = "/var/log/network-split-guard.log";
const LAUNCH: &str = "/bin/launchctl";
const ROUTE: &str = "/sbin/route";
const NETSETUP: &str = "/usr/sbin/networksetup";
const PRIVATE: i32 = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
const NOBODY: u32 = u32::MAX - 1;
static QUIT: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: i32) {
    QUIT.store(true, Ordering::Relaxed);
}
fn stopping() -> bool {
    QUIT.load(Ordering::Relaxed)
}
fn running() -> Result<()> {
    ensure!(!stopping(), "interrupted");
    Ok(())
}
fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}
fn stamp() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_default()
}
fn uid() -> u32 {
    unsafe { libc::geteuid() }
}
fn root() -> Result<()> {
    ensure!(uid() == 0, "administrator authorization required");
    Ok(())
}
fn missing(e: &anyhow::Error) -> bool {
    e.downcast_ref::<io::Error>()
        .is_some_and(|v| v.kind() == io::ErrorKind::NotFound)
}
fn optional<T>(v: Result<T>) -> Result<Option<T>> {
    match v {
        Ok(v) => Ok(Some(v)),
        Err(e) if missing(&e) => Ok(None),
        Err(e) => Err(e),
    }
}
fn regular(meta: &fs::Metadata, mode: u32, owner: u32) -> Result<()> {
    ensure!(
        meta.is_file()
            && meta.nlink() == 1
            && meta.mode() & 0o7777 == mode
            && meta.uid() == owner
            && (owner != 0 || meta.gid() == 0),
        "unexpected file identity or permissions"
    );
    Ok(())
}
fn directory(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_dir() && meta.uid() == uid() && meta.mode() & 0o022 == 0,
        "unsafe directory {}",
        path.display()
    );
    Ok(())
}
fn open_input(path: &Path, limit: u64, trusted: Option<(u32, u32)>) -> Result<(File, usize)> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(PRIVATE)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let m = f.metadata()?;
    ensure!(
        m.is_file() && m.nlink() == 1 && m.len() <= limit,
        "invalid file {}",
        path.display()
    );
    if let Some((mode, owner)) = trusted {
        regular(&m, mode, owner)?;
    }
    Ok((f, m.len() as usize))
}
fn load(path: impl AsRef<Path>, limit: u64, trusted: Option<(u32, u32)>) -> Result<Vec<u8>> {
    let (f, len) = open_input(path.as_ref(), limit, trusted)?;
    let mut buf = Vec::with_capacity(len);
    f.take(limit + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() as u64 <= limit, "file exceeds limit");
    Ok(buf)
}
fn state<T: DeserializeOwned>(path: impl AsRef<Path>) -> Result<T> {
    Ok(serde_json::from_slice(&load(
        path,
        4 << 20,
        Some((0o600, uid())),
    )?)?)
}
fn atomic(path: impl AsRef<Path>, data: &[u8], mode: u32, new: bool) -> Result<()> {
    let path = path.as_ref();
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !new {
        directory(parent)?;
        if let Some(m) = optional(fs::symlink_metadata(path).map_err(Into::into))? {
            ensure!(
                m.is_file() && m.nlink() == 1 && m.uid() == uid(),
                "unsafe publication target"
            );
        }
    }
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(data)?;
    tmp.as_file()
        .set_permissions(Permissions::from_mode(mode))?;
    tmp.as_file().sync_all()?;
    if new {
        tmp.persist_noclobber(path)?;
    } else {
        tmp.persist(path)?;
    }
    Ok(())
}
fn save(path: impl AsRef<Path>, value: &impl Serialize) -> Result<()> {
    atomic(path, &serde_json::to_vec(value)?, 0o600, false)
}
fn private(path: impl AsRef<Path>) -> Result<File> {
    let f = OpenOptions::new()
        .create(true)
        .append(true)
        .read(true)
        .mode(0o600)
        .custom_flags(PRIVATE)
        .open(path)?;
    regular(&f.metadata()?, 0o600, uid())?;
    Ok(f)
}
fn try_lock(f: &File, shared: bool) -> Result<bool> {
    let flags = if shared { libc::LOCK_SH } else { libc::LOCK_EX };
    if unsafe { libc::flock(f.as_raw_fd(), flags | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let e = io::Error::last_os_error();
    if e.kind() == io::ErrorKind::WouldBlock {
        return Ok(false);
    }
    Err(e.into())
}
fn lock(path: impl AsRef<Path>, shared: bool) -> Result<Option<File>> {
    let f = private(path)?;
    Ok(try_lock(&f, shared)?.then_some(f))
}
fn record_lock(path: &str) -> Result<Option<File>> {
    try_record_lock(private(path)?)
}
fn try_record_lock(f: File) -> Result<Option<File>> {
    let mut l: libc::flock = unsafe { std::mem::zeroed() };
    l.l_type = libc::F_WRLCK;
    if unsafe { libc::fcntl(f.as_raw_fd(), libc::F_SETLK, &l) } == 0 {
        return Ok(Some(f));
    }
    let err = io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(libc::EAGAIN | libc::EACCES)) {
        return Ok(None);
    }
    Err(err.into())
}
fn exclusive(path: impl AsRef<Path>) -> Result<File> {
    lock(path, false)?.context("operation already in progress")
}
fn log_file(path: &str) -> Result<File> {
    let f = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(PRIVATE)
        .open(path)?;
    let m = f.metadata()?;
    let mode = m.mode() & 0o7777;
    ensure!(
        matches!(mode, 0o600 | 0o640 | 0o644),
        "unsafe runtime log permissions"
    );
    regular(&m, mode, uid())?;
    Ok(f)
}
fn log(path: &str, text: impl std::fmt::Display) {
    let result = (|| -> Result<()> {
        writeln!(log_file(path)?, "{} {}", stamp(), text)?;
        Ok(())
    })();
    if let Err(e) = result {
        eprintln!("could not append {path}: {e}");
    }
}
fn sha(data: &[u8]) -> String {
    unsafe extern "C" {
        fn CC_SHA256(bytes: *const u8, n: u32, out: *mut u8) -> *mut u8;
    }
    let mut digest = [0; 32];
    unsafe {
        CC_SHA256(
            data.as_ptr(),
            u32::try_from(data.len()).expect("bounded input"),
            digest.as_mut_ptr(),
        );
    }
    digest.iter().map(|b| format!("{b:02x}")).collect()
}
#[derive(Default, Debug)]
struct Response {
    code: i32,
    out: String,
    err: String,
}
impl Response {
    fn ok(self) -> Result<String> {
        ensure!(
            self.code == 0,
            "command exited {}: {} {}",
            self.code,
            self.err.trim(),
            self.out.trim()
        );
        Ok(self.out)
    }
    fn suffix(&self, s: &str) -> bool {
        self.code == 1
            && format!("{}{}", self.out, self.err)
                .trim_end()
                .ends_with(&format!(": {s}"))
    }
}

trait Host {
    fn confirms_wired(
        &self,
        _queries: &mut crate::rejects::RouteQueries,
        _ip: Ipv4Addr,
        _r: &Routes,
    ) -> bool {
        false
    }
    fn exec(&self, args: &[&str], seconds: u64) -> Result<Response>;
    fn run(&self, args: &[&str]) -> Result<String> {
        self.exec(args, 8)?
            .ok()
            .with_context(|| format!("executing {}", args[0]))
    }
    fn wait(&self, d: Duration) -> Result<()> {
        let end = Instant::now() + d;
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            running()?;
            std::thread::sleep(left.min(Duration::from_millis(250)));
        }
        running()
    }
    fn blocks(&self) -> Result<crate::rejects::Blocks>;
    fn up(&self, iface: &str, ip: Option<Ipv4Addr>) -> Result<bool>;
    fn wifi_ready(&self, iface: &str) -> Result<bool> {
        self.up(iface, None)
    }
    fn query_until(
        &self,
        args: &[&str],
        _end: Instant,
        _check: &dyn Fn() -> Result<()>,
    ) -> Result<Response> {
        self.exec(args, 1)
    }
}
struct ChildSignal {
    was_blocked: bool,
    _thread: std::marker::PhantomData<std::rc::Rc<()>>,
}
impl ChildSignal {
    fn change(how: libc::c_int) -> io::Result<bool> {
        unsafe {
            let mut child = std::mem::zeroed();
            let mut old = std::mem::zeroed();
            if libc::sigemptyset(&mut child) != 0 || libc::sigaddset(&mut child, libc::SIGCHLD) != 0
            {
                return Err(io::Error::last_os_error());
            }
            let err = libc::pthread_sigmask(how, &child, &mut old);
            if err != 0 {
                return Err(io::Error::from_raw_os_error(err));
            }
            Ok(libc::sigismember(&old, libc::SIGCHLD) == 1)
        }
    }
    fn enable() -> io::Result<Self> {
        Ok(Self {
            was_blocked: Self::change(libc::SIG_UNBLOCK)?,
            _thread: std::marker::PhantomData,
        })
    }
}
impl Drop for ChildSignal {
    fn drop(&mut self) {
        if self.was_blocked
            && let Err(e) = Self::change(libc::SIG_BLOCK)
        {
            eprintln!("failed to restore SIGCHLD mask: {e}");
        }
    }
}
struct Mac {
    runtime: std::cell::OnceCell<Runtime>,
    child_signal: ChildSignal,
}
impl Mac {
    fn new() -> Result<Self> {
        let child_signal = ChildSignal::enable().context("enable child exit notifications")?;
        Ok(Self {
            runtime: std::cell::OnceCell::new(),
            child_signal,
        })
    }
    fn runtime(&self) -> Result<&Runtime> {
        if let Some(runtime) = self.runtime.get() {
            return Ok(runtime);
        }
        let runtime = Builder::new_current_thread()
            .max_io_events_per_tick(32)
            .enable_all()
            .build()?;
        Ok(self.runtime.get_or_init(|| runtime))
    }
    fn local<T>(&self, f: impl Future<Output = Result<T>>) -> Result<T> {
        LocalSet::new().block_on(self.runtime()?, f)
    }
    fn pipe(&self, args: &[&str], seconds: u64, stdin: &[u8]) -> Result<Response> {
        self.pipe_until(
            args,
            stdin,
            Instant::now() + Duration::from_secs(seconds),
            None,
        )
    }
    fn pipe_until(
        &self,
        args: &[&str],
        stdin: &[u8],
        end: Instant,
        recheck: Option<&dyn Fn() -> Result<()>>,
    ) -> Result<Response> {
        use tokio::io::AsyncWriteExt;
        let expired = || io::Error::new(io::ErrorKind::TimedOut, "command deadline exceeded");
        if Instant::now() >= end {
            return Err(expired().into());
        }
        ensure!(
            !args.is_empty() && Path::new(args[0]).is_absolute(),
            "absolute command required"
        );
        self.runtime()?.block_on(async {
            let mut cmd = tokio::process::Command::new(args[0]);
            cmd.args(&args[1..])
                .env_clear()
                .env("LC_ALL", "C")
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .stdin(if stdin.is_empty() {
                    Stdio::null()
                } else {
                    Stdio::piped()
                })
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            let mut child = cmd.spawn()?;
            let mut input = child.stdin.take();
            let mut stdout = child.stdout.take().context("missing stdout")?;
            let mut stderr = child.stderr.take().context("missing stderr")?;
            let limit = if args[0] == "/usr/sbin/netstat" {
                32 << 20
            } else {
                1 << 20
            };
            let work = async {
                use tokio::io::AsyncReadExt;
                let send = async move {
                    if let Some(ref mut w) = input {
                        w.write_all(stdin).await?;
                    }
                    drop(input);
                    Ok::<_, io::Error>(())
                };
                async fn bounded(
                    r: &mut (impl tokio::io::AsyncRead + Unpin),
                    limit: u64,
                ) -> io::Result<Vec<u8>> {
                    let mut out = vec![];
                    r.take(limit + 1).read_to_end(&mut out).await?;
                    if out.len() as u64 > limit {
                        return Err(io::Error::other("command response exceeds limit"));
                    }
                    Ok(out)
                }
                tokio::try_join!(
                    child.wait(),
                    bounded(&mut stdout, limit),
                    bounded(&mut stderr, 1 << 20),
                    send
                )
            };
            let result = {
                tokio::pin!(work);
                let limit = tokio::time::sleep_until(end.into());
                tokio::pin!(limit);
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut limit => break Err(expired().into()),
                        result = &mut work => break result.map_err(Into::into),
                        _ = tokio::time::sleep(Duration::from_millis(25)), if recheck.is_some() => {
                            if let Some(check) = recheck && let Err(e) = check() {
                                break Err(e);
                            }
                        }
                    }
                }
            };
            let (exit, out, err, _) = match result {
                Ok(values) => values,
                Err(e) => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                    return Err(e);
                }
            };
            let string = |buf: Vec<u8>| {
                String::from_utf8(buf)
                    .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
            };
            Ok(Response {
                code: exit.code().unwrap_or(-1),
                out: string(out),
                err: string(err),
            })
        })
    }
}
impl Host for Mac {
    fn confirms_wired(
        &self,
        queries: &mut crate::rejects::RouteQueries,
        ip: Ipv4Addr,
        r: &Routes,
    ) -> bool {
        queries
            .confirms(ip, &r.wired_interface, r.wired_gateway)
            .unwrap_or(false)
    }
    fn exec(&self, args: &[&str], seconds: u64) -> Result<Response> {
        self.pipe(args, seconds, &[])
    }
    fn query_until(
        &self,
        args: &[&str],
        end: Instant,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Response> {
        self.pipe_until(args, &[], end, Some(check))
    }
    fn blocks(&self) -> Result<crate::rejects::Blocks> {
        crate::rejects::blocks()
    }
    fn wifi_ready(&self, iface: &str) -> Result<bool> {
        Ok(
            crate::net::Interface::read(iface).is_ok_and(|dev| dev.usable_ipv4())
                && wifi::link_active(iface)?,
        )
    }
    fn up(&self, iface: &str, ip: Option<Ipv4Addr>) -> Result<bool> {
        let Ok(dev) = crate::net::Interface::read(iface) else {
            return Ok(false);
        };
        Ok(ip.is_none_or(|ip| dev.has_address(ip)))
    }
}

fn flag<'a>(args: &'a [String], k: &str) -> Option<&'a str> {
    args.windows(2).find(|v| v[0] == k).map(|v| v[1].as_str())
}
fn command_args(args: &[String], takes: &[&str], switches: &[&str]) -> Result<Vec<String>> {
    let mut seen = HashSet::new();
    let mut it = args.iter();
    let mut positional = vec![];
    while let Some(k) = it.next() {
        if !k.starts_with('-') {
            positional.push(k.clone());
            continue;
        }
        ensure!(
            seen.insert(k)
                && (switches.contains(&k.as_str())
                    || (takes.contains(&k.as_str())
                        && it
                            .next()
                            .is_some_and(|s| !s.is_empty() && !s.starts_with('-')))),
            "invalid or repeated argument {k}"
        );
    }
    Ok(positional)
}
fn installed_worker(rest: &[String]) -> Result<Service> {
    root()?;
    ensure!(
        (rest.is_empty() || rest == ["-service-config", CFG])
            && std::env::current_exe()?.canonicalize()? == Path::new(CONTROL_BIN),
        "installed worker required"
    );
    unsafe {
        libc::umask(0o077);
    }
    let c = Service::load(CFG, true)?;
    if cfg!(split_resident) {
        deploy::resident::installed(c.resident_sha256.as_deref().context("unpaired observer")?)?;
    }
    Ok(c)
}

pub(crate) const PROBE_PENDING: u8 = 75;

#[derive(Debug)]
pub(crate) enum ProbePending {
    Health(i64),
    Busy(&'static str),
    Scan { timeouts: usize, deferred: usize },
}

impl std::fmt::Display for ProbePending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Health(n) => write!(f, "domestic probe unhealthy, consecutive failures={n}"),
            Self::Busy(label) => write!(f, "verification deferred, worker busy: {label}"),
            Self::Scan { timeouts, deferred } => write!(
                f,
                "domestic scan incomplete: DNS timeouts={timeouts}, deferred bindings={deferred}"
            ),
        }
    }
}

fn combine_checks<const N: usize>(checks: [Result<()>; N]) -> Result<()> {
    let mut failures = checks.into_iter().filter_map(Result::err);
    let Some(first) = failures.next() else {
        return Ok(());
    };
    Err(failures.fold(first, |prior, next| anyhow::anyhow!("{prior:#}, {next:#}")))
}

fn command_line(mac: &Mac, cmd: &str, args: &[String]) -> Result<()> {
    match cmd {
        "service" => service::command(mac, "service", args),
        "worker" if args.first().is_some_and(|r| r == "observe") => {
            observer::run(mac, &installed_worker(&args[1..])?)
        }
        _ if cfg!(split_resident) => bail!("unsupported resident command"),
        "prepare-service" | "check-service" => service::command(mac, cmd, args),
        "worker" => {
            let (role, rest) = args.split_first().context("missing worker role")?;
            if role == "verify-page" {
                return status::page_worker(rest);
            }
            if role == "status" {
                ensure!(uid() != 0, "status must be unprivileged");
                return status::run(mac, rest);
            }
            match role.as_str() {
                "guard" => routes::guard(mac, &installed_worker(rest)?),
                "routes" => routes::rebuild(mac, &installed_worker(rest)?),
                "bridge-recover" => {
                    ensure!(rest.len() == 1, "expected ProxyBridge process identities");
                    ensure!(
                        installed_worker(&[])?.wired_listener,
                        "wired listener disabled"
                    );
                    wired::bridge::recover_exit(mac, &rest[0])
                }
                "health" => health::run(mac, &installed_worker(rest)?),
                _ => bail!("unknown worker role"),
            }
        }
        "status" => {
            ensure!(args.is_empty(), "usage: status");
            status::run(mac, &["-check".into()])
        }
        "evidence" => evidence::run(mac, args),
        "upgrade" | "maintenance" => deploy::command(mac, cmd, args),
        "wired-app" => wired::command(mac, args),
        _ => bail!("unknown command"),
    }
}
pub fn command(cmd: &str, args: Vec<String>) -> Result<()> {
    if !cfg!(split_resident) {
        if cmd == "check-resident" {
            ensure!(args.is_empty(), "check-resident takes no arguments");
            return deploy::resident::check_pair();
        }
        deploy::resident::dispatch(cmd, &args)?;
    }
    if cmd == "worker" && args.first().is_some_and(|r| r == "dns") {
        return crate::dns_policy::worker::run(args.into_iter().skip(1));
    }
    let mac = Mac::new()?;
    unsafe {
        libc::signal(libc::SIGINT, stop as *const () as usize);
        libc::signal(libc::SIGTERM, stop as *const () as usize);
    }
    match command_line(&mac, cmd, &args) {
        Err(e) if cmd == "worker" && stopping() && e.to_string() == "interrupted" => Ok(()),
        result => result,
    }
}

fn home_file(home: &str, path: &str, owner: u32, is_dir: bool) -> Result<File> {
    use std::os::fd::FromRawFd;
    ensure!(
        service::valid_path(home) && service::valid_path(path),
        "invalid account path"
    );
    let rel = Path::new(path).strip_prefix(home)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(PRIVATE | libc::O_DIRECTORY)
        .open(home)?;
    ensure!(file.metadata()?.uid() == owner, "unexpected home owner");
    let mut parts = rel.iter().peekable();
    while let Some(part) = parts.next() {
        let name = CString::new(part.as_encoded_bytes())?;
        let flags = if is_dir || parts.peek().is_some() {
            libc::O_DIRECTORY
        } else {
            0
        };
        let fd = unsafe {
            libc::openat(
                file.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | PRIVATE | flags,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        file = unsafe { File::from_raw_fd(fd) };
    }
    let m = file.metadata()?;
    if is_dir {
        ensure!(
            m.is_dir() && m.uid() == owner,
            "untrusted account directory"
        );
        return Ok(file);
    }
    ensure!(
        m.uid() == owner && m.is_file() && m.nlink() == 1 && m.mode() & 0o022 == 0,
        "untrusted account file"
    );
    Ok(file)
}

fn home_open(home: &str, path: &str, owner: u32) -> Result<File> {
    home_file(home, path, owner, false)
}
