use super::*;
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{Request, client::conn::http1};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio_native_tls::{TlsConnector, native_tls};
use url::Url;
const STATE: &str = "/var/db/network-split-domestic-health.state";
const LOG: &str = "/var/log/network-split-domestic-health.log";
const LOCK: &str = "/var/run/network-split-domestic-health.flock";

fn lock_owner(uid: u32, gid: u32) -> bool {
    const WHEEL: u32 = 0;
    const DAEMON: u32 = 1;
    uid == 0 && matches!(gid, WHEEL | DAEMON)
}

fn validate_lock(m: &fs::Metadata) -> Result<()> {
    ensure!(
        m.is_file() && m.nlink() == 1 && m.mode() & 0o7777 == 0o600 && lock_owner(m.uid(), m.gid()),
        "expected a single regular domestic health lock owned by root:wheel or root:daemon with mode 0600"
    );
    Ok(())
}

fn open_lock(path: &Path, create: bool) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .mode(0o600)
        .custom_flags(PRIVATE)
        .open(path)?;
    validate_lock(&f.metadata()?)?;
    Ok(f)
}

pub(super) fn writer_lock() -> Result<Option<File>> {
    let f = open_lock(Path::new(LOCK), true).context("open domestic health lock")?;
    try_record_lock(f)
}

pub(super) fn check_lock() -> Result<()> {
    check_lock_at(Path::new(LOCK))
}

fn check_lock_at(path: &Path) -> Result<()> {
    if let Some(m) = optional(fs::symlink_metadata(path).map_err(Into::into))? {
        validate_lock(&m)?;
        if uid() == 0 {
            let _file = open_lock(path, false).context("open domestic health lock")?;
        }
    }
    Ok(())
}

const KEYS: [&str; 8] = [
    "version",
    "failure_count",
    "probe_interval",
    "last_probe",
    "cooldown_until",
    "baseline_ms",
    "slow_count",
    "probe_samples",
];

#[derive(Default, Debug)]
pub(super) struct Probe {
    pub status: u16,
    pub remote: Option<Ipv4Addr>,
    pub local: Option<Ipv4Addr>,
    pub interface: String,
    pub elapsed: i64,
    pub error: String,
    pub phase: &'static str,
}
pub(super) fn source(ip: Ipv4Addr) -> Option<String> {
    let mut head = std::ptr::null_mut();
    let mut found = None;
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return None;
        }
        let mut ptr = head;
        while let Some(row) = ptr.as_ref() {
            ptr = row.ifa_next;
            let addr = row.ifa_addr;
            if addr.is_null()
                || row.ifa_name.is_null()
                || row.ifa_flags & libc::IFF_UP as u32 == 0
                || (*addr).sa_family as i32 != libc::AF_INET
                || usize::from((*addr).sa_len) < size_of::<libc::sockaddr_in>()
            {
                continue;
            }
            if u32::from_be((*addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr) == u32::from(ip) {
                let name = CStr::from_ptr(row.ifa_name).to_string_lossy().into_owned();
                if found.as_ref().is_some_and(|s| s != &name) {
                    found = None;
                    break;
                }
                found = Some(name);
            }
        }
        libc::freeifaddrs(head);
    }
    found
}
async fn request(
    result: &mut Probe,
    mut url: Url,
    head: bool,
    bound: Option<&str>,
    proxy: Option<SocketAddrV4>,
) -> Result<()> {
    let tls = TlsConnector::from(
        native_tls::TlsConnector::builder()
            .min_protocol_version(Some(native_tls::Protocol::Tlsv12))
            .build()?,
    );
    for _ in 0..10 {
        ensure!(
            url.scheme() == "https" && url.username().is_empty() && url.password().is_none(),
            "unsafe redirect"
        );
        let host = url.host_str().context("missing host")?;
        let port = url.port().unwrap_or(443);
        result.phase = "dns";
        let stream = if let Some(addr) = proxy {
            let mut stream = timeout(Duration::from_secs(4), TcpStream::connect(addr)).await??;
            crate::control::evidence::connect(&mut stream, host, port).await?;
            stream
        } else {
            let mut server = None;
            let addresses = tokio::net::lookup_host((host, port)).await?;
            for addr in addresses {
                let std::net::SocketAddr::V4(v4) = addr else {
                    continue;
                };
                ensure!(
                    crate::addresses::public_network(*v4.ip(), 32),
                    "nonpublic probe destination"
                );
                result.phase = "connect";
                let connect = async {
                    if let Some(iface) = bound {
                        return crate::net::Interface::read(iface)?.connect(iface, v4).await;
                    }
                    Ok(TcpStream::connect(v4).await?)
                };
                if let Ok(Ok(conn)) = timeout(Duration::from_secs(4), connect).await {
                    server = Some(conn);
                    break;
                }
            }
            server.context("no reachable IPv4 address")?
        };
        result.phase = "tls";
        let local = stream.local_addr()?;
        let peer = stream.peer_addr()?;
        if let (std::net::SocketAddr::V4(l), std::net::SocketAddr::V4(p)) = (local, peer) {
            result.local = Some(*l.ip());
            result.remote = Some(*p.ip());
            result.interface = source(*l.ip()).unwrap_or_default();
            if let Some(device) = bound {
                ensure!(device == result.interface, "probe interface mismatch");
            }
        }
        let conn = timeout(Duration::from_secs(4), tls.connect(host, stream)).await??;
        let (mut tx, driver) = http1::handshake(TokioIo::new(conn)).await?;
        let req = Request::builder()
            .method(if head { "HEAD" } else { "GET" })
            .uri(&url[url::Position::BeforePath..url::Position::AfterQuery])
            .header(
                "Host",
                &url[url::Position::BeforeHost..url::Position::AfterPort],
            )
            .header("User-Agent", "network-split-health/1")
            .header("Connection", "close")
            .body(Empty::<Bytes>::new())?;
        result.phase = "response";
        let next = {
            let send = async {
                let response = tx.send_request(req).await?;
                result.status = response.status().as_u16();
                if !head
                    && matches!(result.status, 301 | 302 | 303 | 307 | 308)
                    && let Some(location) = response.headers().get("location")
                {
                    return Ok::<_, anyhow::Error>(Some(url.join(location.to_str()?)?));
                }
                result.phase = "response_body";
                if !head {
                    Limited::new(response.into_body(), 4 << 20)
                        .collect()
                        .await
                        .map_err(anyhow::Error::from_boxed)?;
                }
                Ok(None)
            };
            tokio::pin!(send);
            tokio::select! {
                result=&mut send=>result?,
                end=driver=>{end?;send.await?}
            }
        };
        if let Some(next) = next {
            url = next;
        } else {
            result.phase = "complete";
            return Ok(());
        }
    }
    bail!("redirect limit exceeded")
}
pub(super) fn http(
    mac: &Mac,
    url: &str,
    head: bool,
    bound: Option<&str>,
    proxy: Option<SocketAddrV4>,
) -> Probe {
    let start = Instant::now();
    let mut p = Probe {
        phase: "request",
        ..Default::default()
    };
    let status = mac.local(async {
        timeout(
            Duration::from_secs(10),
            request(&mut p, Url::parse(url)?, head, bound, proxy),
        )
        .await?
    });
    p.elapsed = (start.elapsed().as_secs_f64() * 1000.).round() as i64;
    if let Err(e) = status {
        p.error = format!("{e:#}").chars().take(1024).collect();
    }
    p
}
pub(super) fn probe(mac: &Mac, host: &str, head: bool) -> Probe {
    http(mac, &format!("https://{host}/"), head, None, None)
}
#[derive(Debug, PartialEq)]
struct State {
    failures: i64,
    interval: i64,
    last: i64,
    cooldown: i64,
    baseline: i64,
    slow: i64,
    samples: Vec<i64>,
}
impl Default for State {
    fn default() -> Self {
        Self {
            failures: 0,
            interval: 30,
            last: 0,
            cooldown: 0,
            baseline: 0,
            slow: 0,
            samples: vec![],
        }
    }
}
impl State {
    fn outcome(&self) -> Result<()> {
        ensure!(self.failures == 0, ProbePending::Health(self.failures));
        Ok(())
    }

    fn parse(bytes: &[u8], t: i64) -> Result<Self> {
        ensure!(bytes.len() <= 4096, "oversized health state");
        let mut fields = HashMap::new();
        for line in std::str::from_utf8(bytes)?.lines() {
            let (k, v) = line.split_once('=').context("incomplete field")?;
            ensure!(
                KEYS.contains(&k) && fields.insert(k, v).is_none(),
                "unknown or duplicate state field"
            );
        }
        ensure!(
            fields.len() == KEYS.len() && fields["version"] == "1",
            "unexpected health state format"
        );
        let num = |v: &str, n: usize| -> Result<i64> {
            ensure!(
                v.len() <= n && v.bytes().all(|c| c.is_ascii_digit()),
                "invalid sample"
            );
            Ok(v.parse()?)
        };
        let field = |i: usize| num(fields[KEYS[i]], 10);
        let raw = fields[KEYS[7]];
        let samples = if raw.is_empty() {
            vec![]
        } else {
            raw.split(',')
                .map(|v| num(v, 5))
                .collect::<Result<Vec<_>>>()?
        };
        let s = Self {
            failures: field(1)?,
            interval: field(2)?,
            last: field(3)?,
            cooldown: field(4)?,
            baseline: field(5)?,
            slow: field(6)?,
            samples,
        };
        ensure!(
            s.samples.len() <= 6
                && s.samples.iter().all(|&ms| ms <= 10000)
                && s.failures <= 1_000_000
                && s.baseline <= 10000
                && s.slow < 3
                && (t - 600..=t).contains(&s.last)
                && s.cooldown <= t + 600
                && matches!(s.interval, 30 | 60 | 120)
                && (s.interval == 30 || s.cooldown <= t),
            "invalid or stale state"
        );
        Ok(s)
    }
    fn encode(&self) -> String {
        let mut s = String::new();
        for (key, v) in KEYS.iter().zip([
            1,
            self.failures,
            self.interval,
            self.last,
            self.cooldown,
            self.baseline,
            self.slow,
        ]) {
            s.push_str(&format!("{key}={v}\n"));
        }
        s.push_str(&format!(
            "probe_samples={}\n",
            self.samples
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ));
        s
    }
    fn record(&mut self, t: i64, ms: i64, mut good: bool) {
        self.last = t;
        if good {
            if self.samples.len() == 6 {
                self.samples.remove(0);
            }
            self.samples.push(ms);
        }
        let median = if self.samples.len() == 6 {
            let mut v = self.samples.clone();
            v.sort_unstable();
            (v[2] + v[3]) / 2
        } else {
            0
        };
        let threshold = (self.baseline + 250).max(self.baseline * 3 / 2);
        if good && self.interval > 30 {
            self.slow = if ms > threshold { self.slow + 1 } else { 0 };
            good = self.slow < 3 && median <= threshold;
        }
        if !good {
            self.interval = 30;
            self.cooldown = t + 600;
            self.baseline = 0;
            self.slow = 0;
            self.samples.clear();
        } else if self.samples.len() == 6 && self.cooldown <= t {
            match self.interval {
                30 => {
                    self.baseline = median;
                    self.interval = 60;
                }
                60 if median <= threshold && self.slow == 0 => self.interval = 120,
                60 => return,
                _ => {}
            }
            self.samples.clear();
        }
    }
}
fn verify(h: &dyn Host, p: &Probe, r: &Routes) -> Result<bool> {
    ensure!(!p.interface.is_empty(), "unknown source interface");
    let interface = &crate::config::Config::load(Path::new(PROXY))?
        .domestic
        .interface;
    ensure!(
        interface == &r.wired_interface,
        "mismatched domestic interface"
    );
    if &p.interface != interface {
        return Ok(false);
    }
    let (want, _) =
        routes::parse(&h.run(&[ROUTE, "-n", "get", "-ifscope", interface, "default"])?)?;
    ensure!(
        want.interface == *interface && !want.reject && !want.gateway.is_empty(),
        "unknown wired gateway"
    );
    let actual = routes::lookup(h, &p.remote.context("missing peer")?.to_string())?
        .context("missing route")?;
    Ok(actual == want)
}
pub(super) fn run(mac: &Mac, c: &Service) -> Result<()> {
    combine_checks([
        network(mac, c),
        wired::tick(mac)
            .context("netdisk protection")
            .inspect_err(|e| log(LOG, format!("{e:#}"))),
    ])
}

fn network(mac: &Mac, c: &Service) -> Result<()> {
    let Some(_lock) = writer_lock()? else {
        return Ok(());
    };
    if let Err(e) = deploy::clean_residues(mac, true) {
        log(LOG, format!("state cleanup deferred: {e}"));
    }
    let t = now();
    let mut state = optional(load(STATE, 65536, None))?
        .and_then(|v| State::parse(&v, t).ok())
        .unwrap_or_default();
    if state.last != 0 && t - state.last < state.interval {
        return state.outcome();
    }
    running()?;
    let p = probe(mac, "live.douyin.com", false);
    running()?;
    let verified = if p.remote.is_some() {
        verify(mac, &p, &c.routes)
    } else {
        Ok(true)
    };
    let reason = match verified {
        Err(_) => "route_check_failed".to_owned(),
        Ok(false) => "route_drift".to_owned(),
        _ if !p.error.is_empty() => "probe_failed".into(),
        _ if p.remote.is_none() => "missing_remote_ip".into(),
        _ if !(200..400).contains(&p.status) && !matches!(p.status, 401 | 403) => {
            format!("http_{}", p.status)
        }
        _ if p.elapsed > 10000 => "invalid_timing".into(),
        _ if p.elapsed > 4000 => "slow_probe".into(),
        _ => "ok".into(),
    };
    let good = reason == "ok";
    let old = state.interval;
    state.record(t, p.elapsed, good && (200..400).contains(&p.status));
    if old != state.interval {
        log(
            LOG,
            format!(
                "probe schedule interval={old}->{} reason={reason}",
                state.interval
            ),
        );
    }
    if good {
        if state.failures > 0 {
            log(
                LOG,
                format!(
                    "recovered backend=rust http={} time_ms={} prior_failures={}",
                    p.status, p.elapsed, state.failures
                ),
            );
        }
        state.failures = 0;
    } else {
        state.failures = (state.failures + 1).min(1_000_000);
        log(
            LOG,
            format!(
                "unhealthy backend=rust ip={} local_ip={} reason={reason} http={} time_ms={} failures={} phase={:?} error={:?}",
                p.remote.map(|v| v.to_string()).unwrap_or_default(),
                p.local.map(|v| v.to_string()).unwrap_or_default(),
                p.status,
                p.elapsed,
                state.failures,
                p.phase,
                p.error
            ),
        );
        if reason == "route_drift"
            && let Err(e) = mac.run(&[LAUNCH, "kickstart", &format!("system/{GUARD}")])
        {
            log(LOG, format!("route recovery request failed: {e}"));
        }
    }
    atomic(STATE, state.encode().as_bytes(), 0o600, false)?;
    ensure!(
        matches!(verified, Ok(true)),
        "domestic route verification failed ({reason})"
    );
    state
        .outcome()
        .with_context(|| format!("domestic health check failed ({reason})"))
}

pub(super) fn temporary(bytes: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    let keys = KEYS
        .into_iter()
        .chain(["last_refresh"])
        .collect::<HashSet<_>>();
    let mut seen = HashSet::new();
    let mut lines = s.split_terminator('\n').peekable();
    while let Some(line) = lines.next() {
        let partial = lines.peek().is_none() && !s.ends_with('\n');
        let Some((k, v)) = line.split_once('=') else {
            return partial
                && keys
                    .iter()
                    .any(|key| key.starts_with(line) && !seen.contains(key));
        };
        if !keys.contains(k)
            || !seen.insert(k)
            || (v.is_empty() && k != "probe_samples" && !partial)
            || !v
                .bytes()
                .all(|b| b.is_ascii_digit() || (k == "probe_samples" && b == b','))
        {
            return false;
        }
    }
    true
}
pub(super) fn sample() -> Result<(i64, i64)> {
    let Some(bytes) = optional(load(STATE, 4096, Some((0o600, 0))))? else {
        return Ok((0, 0));
    };
    let s = State::parse(&bytes, now())?;
    Ok((s.last, s.failures))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn health_reports_network_and_protection_failures_independently() {
        for failures in [0, 1] {
            let network = State {
                failures,
                ..State::default()
            };
            for bridge_down in [false, true] {
                let protection = if bridge_down {
                    Err(anyhow::anyhow!("bridge unavailable"))
                } else {
                    Ok(())
                };
                let result =
                    combine_checks([network.outcome(), protection.context("netdisk protection")]);
                assert_eq!(result.is_ok(), failures == 0 && !bridge_down);
                if let Err(e) = result {
                    assert_eq!(e.is::<ProbePending>(), failures > 0 && !bridge_down);
                    let detail = format!("{e:#}");
                    assert_eq!(detail.contains("domestic probe unhealthy"), failures != 0);
                    assert_eq!(detail.contains("netdisk protection"), bridge_down);
                    assert_eq!(detail.contains("bridge unavailable"), bridge_down);
                }
            }
        }
    }

    #[test]
    fn health_lock_requires_root_and_a_known_group() -> Result<()> {
        for gid in [0, 1] {
            assert!(lock_owner(0, gid));
            assert!(!lock_owner(1, gid));
        }
        for gid in [2, 20, u32::MAX] {
            assert!(!lock_owner(0, gid));
        }
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("health.flock");
        check_lock_at(&path)?;
        assert!(!path.try_exists()?);
        std::os::unix::fs::symlink(dir.path().join("missing"), &path)?;
        assert!(check_lock_at(&path).is_err());
        assert!(open_lock(&path, true).is_err());
        assert!(!dir.path().join("missing").try_exists()?);
        Ok(())
    }

    #[test]
    #[ignore = "uses root-owned fixtures in a disposable macOS runner"]
    fn health_lock_preflight_and_writer_agree() -> Result<()> {
        use std::os::unix::fs::{chown, symlink};
        root()?;
        ensure!(
            std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true"),
            "CI only"
        );
        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in("/private/tmp")?;
        let path = dir.path().join("health.flock");
        let alias = dir.path().join("alias");
        atomic(&path, b"unchanged", 0o600, true)?;
        let inode = fs::metadata(&path)?.ino();
        for group in [0, 1] {
            chown(&path, Some(0), Some(group))?;
            check_lock_at(&path)?;
            let f = open_lock(&path, true)?;
            assert_eq!(f.metadata()?.ino(), inode);
            assert!(try_record_lock(f)?.is_some());
            assert_eq!(private(&path).is_ok(), group == 0);
        }
        let reject = |p: &Path| {
            assert!(check_lock_at(p).is_err());
            assert!(open_lock(p, true).is_err());
        };
        symlink(&path, &alias)?;
        reject(&alias);
        fs::remove_file(&alias)?;
        fs::hard_link(&path, &alias)?;
        reject(&path);
        fs::remove_file(&alias)?;
        for mode in [0o400, 0o640, 0o660, 0o4600] {
            fs::set_permissions(&path, Permissions::from_mode(mode))?;
            reject(&path);
        }
        fs::set_permissions(&path, Permissions::from_mode(0o600))?;
        chown(&path, Some(0), Some(20))?;
        reject(&path);
        chown(&path, Some(1), Some(1))?;
        reject(&path);
        assert_eq!(fs::read(path)?, b"unchanged");
        Ok(())
    }

    #[test]
    fn adaptive_schedule_roundtrips_and_backs_off() -> Result<()> {
        let mut s = State::default();
        for i in 0..12 {
            s.record(1200 + i, 100, true);
        }
        assert_eq!(s.interval, 120);
        assert_eq!(State::parse(s.encode().as_bytes(), 1212)?, s);
        assert!(State::parse(s.encode().as_bytes(), 2000).is_err());
        for i in 0..3 {
            s.record(1220 + i, 600, true);
        }
        assert_eq!((s.interval, s.cooldown), (30, 1822));
        for i in 0..8 {
            s.record(1230 + i, 100, true);
        }
        assert_eq!(s.interval, 30);
        assert!(temporary(b"version=1\nlast_pr"));
        assert!(!temporary(b"extra=2\n"));
        assert!(!temporary(b"failure_count=2\nfailure_count=3"));
        Ok(())
    }
}
