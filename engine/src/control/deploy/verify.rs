use super::*;
use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{Name, RecordType},
};
use std::{
    net::{TcpListener, TcpStream, UdpSocket},
    os::unix::{fs::chown, process::CommandExt},
    process::Command,
};

pub(super) fn proxy(h: &dyn Host, port: u16) -> Result<bool> {
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let until = Instant::now() + Duration::from_secs(15);
    while TcpStream::connect_timeout(&addr.into(), Duration::from_millis(250)).is_err() {
        ensure!(
            Instant::now() < until,
            "proxy listener did not become ready"
        );
        h.wait(Duration::from_millis(100))?;
    }
    let url = format!("http://{addr}");
    for (host, head) in [
        ("https://www.douyin.com/", false),
        ("https://github.com/", true),
    ] {
        running()?;
        let mut args = vec![
            "/usr/bin/curl",
            "-q",
            "--proxy",
            &url,
            "--noproxy",
            "",
            "-fsS",
            "-o",
            "/dev/null",
            "--max-time",
            "15",
        ];
        if head {
            args.push("--head");
        }
        args.push(host);
        let r = h.exec(&args, 18)?;
        if matches!(r.code, 5 | 6 | 7 | 18 | 22 | 28 | 35 | 52 | 55 | 56) {
            return Ok(false);
        }
        r.ok()?;
    }
    Ok(true)
}
fn preflight_proxy(h: &Mac, bin: &str, c: &Service) -> Result<()> {
    let cfg = crate::config::Config::load(Path::new(PROXY))?;
    ensure!(
        cfg.domestic.interface == c.routes.wired_interface
            && cfg.foreign.interface == c.routes.wifi_interface
            && wired::ethernet(
                &h.run(&[NETSETUP, "-listallhardwareports"])?,
                &c.routes.wired_interface
            ),
        "route, proxy or Ethernet interface mismatch"
    );
    let tmp = tempfile::Builder::new()
        .prefix("network-domain-independent-preflight.")
        .permissions(Permissions::from_mode(0o755))
        .tempdir_in(DB)?;
    let dir = tmp.path().canonicalize()?;
    let data = dir.join("worker");
    fs::create_dir(&data)?;
    fs::set_permissions(&data, Permissions::from_mode(0o700))?;
    chown(&data, Some(NOBODY), Some(0))?;
    let mut isolated: Value = serde_json::from_slice(&load(PROXY, 4 << 20, Some((0o644, 0)))?)?;
    let sock = TcpListener::bind("127.0.0.1:0")?;
    let wired = TcpListener::bind("127.0.0.1:0")?;
    let wired_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, wired.local_addr()?.port());
    let wired_fd = wired.as_raw_fd();
    let port = sock.local_addr()?.port();
    isolated["cache_directory"] = json!(data.join("cache"));
    isolated["listen"] = json!(sock.local_addr()?.to_string());
    for src in isolated["rule_sources"]
        .as_array_mut()
        .context("missing rules")?
    {
        let name = src["kind"].as_str().context("invalid source kind")?;
        ensure!(
            matches!(name, "domestic" | "foreign" | "china"),
            "unknown rule set"
        );
        let seed = Path::new(SEEDS).join(format!("{name}.json"));
        ensure!(
            src["seed"] == json!(seed),
            "rule seed differs from production location"
        );
        service::trusted(seed.to_str().unwrap(), 0o644)?;
    }
    let policy = dir.join("config.json");
    let log = data.join("service.log");
    atomic(&policy, &serde_json::to_vec(&isolated)?, 0o644, true)?;
    let fd = sock.as_raw_fd();
    ensure!(
        (3..=1024).contains(&fd) && (3..=1024).contains(&wired_fd),
        "invalid isolated listener descriptor"
    );
    let mut cmd = Command::new(bin);
    cmd.args([
        "run",
        "--listen-fd",
        &fd.to_string(),
        "--wired-listener",
        &format!("{wired_fd}@{wired_addr}"),
        "--log-file",
    ])
    .arg(&log)
    .arg("-c")
    .arg(&policy)
    .env_clear()
    .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
    .env("LC_ALL", "C")
    .stdin(Stdio::null())
    .stdout(Stdio::null());
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0
                || libc::fcntl(wired_fd, libc::F_SETFD, 0) < 0
                || libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(0) != 0
                || libc::setuid(NOBODY) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    println!("Isolated proxy pid={} at 127.0.0.1:{port}", child.id());
    drop(sock);
    drop(wired);
    let result = (|| -> Result<()> {
        let end = Instant::now() + Duration::from_secs(15);
        loop {
            ensure!(
                child.try_wait()?.is_none(),
                "candidate exited during startup"
            );
            if let Some(text) = optional(load(&log, 2 << 20, Some((0o600, NOBODY))))?
                && text.split(|&b| b == b'\n').any(|l| {
                    serde_json::from_slice::<Value>(l).is_ok_and(|v| v["event"] == "started")
                })
            {
                break;
            }
            ensure!(Instant::now() < end, "candidate start timeout");
            h.wait(Duration::from_millis(100))?;
        }
        wired::greeting(wired_addr)?;
        evidence::verify_wired(h, child.id(), wired_addr, &log, &c.routes.wired_interface)?;
        ensure!(
            proxy(h, port)? && child.try_wait()?.is_none(),
            "candidate health probes failed"
        );
        Ok(())
    })();
    if child.try_wait()?.is_none() {
        unsafe {
            libc::kill(child.id() as i32, libc::SIGTERM);
        }
        let end = Instant::now() + Duration::from_secs(5);
        while child.try_wait()?.is_none() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(50));
        }
        if child.try_wait()?.is_none() {
            child.kill()?;
        }
    }
    child.wait()?;
    tmp.close()?;
    result
}
fn exchange(addr: SocketAddrV4, tcp: bool, q: &Message) -> Result<Message> {
    let query = q.to_vec()?;
    let mut bytes = vec![0u8; 65535];
    let limit = Duration::from_secs(8);
    let n = if tcp {
        let mut conn = TcpStream::connect_timeout(&addr.into(), limit)?;
        conn.set_read_timeout(Some(limit))?;
        conn.set_write_timeout(Some(limit))?;
        conn.write_all(&u16::try_from(query.len())?.to_be_bytes())?;
        conn.write_all(&query)?;
        let mut size = [0; 2];
        conn.read_exact(&mut size)?;
        let n = u16::from_be_bytes(size) as usize;
        conn.read_exact(&mut bytes[..n])?;
        n
    } else {
        let udp = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
        udp.connect(addr)?;
        udp.set_read_timeout(Some(limit))?;
        udp.send(&query)?;
        udp.recv(&mut bytes)?
    };
    let m = crate::dns::decode(&bytes[..n])?;
    ensure!(
        m.id() == q.id()
            && m.message_type() == MessageType::Response
            && m.queries() == q.queries()
            && !m.truncated(),
        "DNS reply mismatch"
    );
    Ok(m)
}
fn dns(addr: SocketAddrV4) -> Result<bool> {
    use RecordType::{A, AAAA};
    for tcp in [false, true] {
        for (name, kind, positive) in [
            ("localhost.", A, true),
            ("www.douyin.com.", A, true),
            ("github.com.", A, true),
            ("github.com.", AAAA, false),
            ("native-dns-preflight.invalid.", A, false),
        ] {
            running()?;
            let mut q = Message::new();
            q.set_id(getrandom::u32().map_err(|_| anyhow::anyhow!("DNS nonce"))? as u16)
                .set_recursion_desired(true)
                .add_query(Query::query(Name::from_ascii(name)?, kind));
            let m = match exchange(addr, tcp, &q) {
                Err(e)
                    if e.downcast_ref::<io::Error>().is_some_and(|v| {
                        matches!(
                            v.kind(),
                            io::ErrorKind::TimedOut
                                | io::ErrorKind::WouldBlock
                                | io::ErrorKind::ConnectionRefused
                                | io::ErrorKind::ConnectionReset
                        )
                    }) =>
                {
                    return Ok(false);
                }
                v => v?,
            };
            if m.response_code() == ResponseCode::ServFail {
                return Ok(false);
            }
            let code = if name.ends_with(".invalid.") {
                ResponseCode::NXDomain
            } else {
                ResponseCode::NoError
            };
            ensure!(
                m.response_code() == code
                    && !m.answers().iter().any(|r| r.record_type() == AAAA)
                    && m.answers().iter().any(|r| r.record_type() == A) == positive,
                "unexpected DNS response for {name}"
            );
        }
    }
    Ok(true)
}
fn isolated_policy(text: &str, port: u16, log: &Path) -> String {
    let mut out = format!(
        "port={port}\nlisten-address=127.0.0.1\nlog-facility={}\n",
        log.display()
    );
    for line in text.lines() {
        if !["port=", "listen-address=", "log-facility="]
            .iter()
            .any(|k| line.trim().starts_with(k))
        {
            out += line;
            out.push('\n');
        }
    }
    out
}
fn dns_started(
    mut inspect: impl FnMut() -> Result<Launch>,
    mut delay: impl FnMut(Duration) -> Result<()>,
) -> Result<u32> {
    let mut pid = 0;
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let job = inspect()?;
        ensure!(
            matches!(job.exit.as_str(), "" | "(never exited)"),
            "candidate DNS exited during startup"
        );
        if job.pid > 0 {
            ensure!(pid == 0 || pid == job.pid, "candidate DNS restarted");
            pid = job.pid;
            if job.state == "running" {
                return Ok(pid);
            }
        }
        ensure!(Instant::now() < deadline, "candidate DNS did not start");
        delay(Duration::from_millis(50))?;
    }
}

fn preflight_dns(h: &Mac, bin: &str, c: &Service) -> Result<()> {
    let r = &c.routes;
    crate::dns_policy::installed(Path::new(DNS), r.dns)?;
    let tmp = tempfile::Builder::new()
        .prefix("network-native-dns-preflight.")
        .permissions(Permissions::from_mode(0o755))
        .tempdir_in(DB)?;
    let dir = tmp.path().canonicalize()?;
    let staged = c
        .resident_sha256
        .as_deref()
        .map(|sum| resident::stage_dns(h, bin, sum, &dir))
        .transpose()?;
    let bin = staged
        .as_deref()
        .unwrap_or_else(|| Path::new(bin))
        .to_str()
        .context("invalid preflight DNS path")?;
    let addr = (0..10)
        .find_map(|_| {
            let tcp = TcpListener::bind("127.0.0.1:0").ok()?;
            let udp = UdpSocket::bind(tcp.local_addr().ok()?).ok()?;
            Some(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                udp.local_addr().ok()?.port(),
            ))
        })
        .context("no shared TCP and UDP port")?;
    let log = dir.join("query.log");
    let startup = dir.join("startup.log");
    for (file, mode) in [(&log, 0o660), (&startup, 0o600)] {
        atomic(file, b"", mode, true)?;
        chown(file, Some(NOBODY), Some(0))?;
    }
    let policy = dir.join("policy.conf");
    let raw = isolated_policy(&fs::read_to_string(DNS)?, addr.port(), &log);
    atomic(&policy, raw.as_bytes(), 0o644, true)?;
    let label = format!(
        "com.local.network-split-dns-preflight.{}",
        dir.file_name().unwrap().to_string_lossy()
    );
    let path = dir.join(format!("{label}.plist"));
    let socket = |kind: &str| json!([{"SockType":kind,"SockFamily":"IPv4","SockNodeName":"127.0.0.1","SockServiceName":addr.port().to_string(),"SockPassive":true}]);
    let definition = json!({"Label":label,"UserName":"nobody","RunAtLoad":true,"KeepAlive":false,"ExitTimeOut":10,
        "StandardOutPath":startup,"StandardErrorPath":startup,"ProgramArguments":[bin,"worker","dns","-policy",policy,"-wired-interface",r.wired_interface,"-wifi-interface",r.wifi_interface],
        "Sockets":{"DNSUDP":socket("dgram"),"DNSTCP":socket("stream")}});
    atomic(&path, &service::plist(&definition)?, 0o644, true)?;
    let job = install::Installed::system(
        &label,
        path.to_str().context("invalid preflight path")?,
        bin,
    );
    let result = (|| -> Result<()> {
        job.start(h)?;
        let inspect = || job.inspect(h)?.context("missing candidate DNS");
        let pid = dns_started(inspect, |d| h.wait(d))?;
        ensure!(dns(addr)?, "candidate DNS unavailable");
        let after = inspect()?;
        ensure!(
            pid == after.pid
                && after.state == "running"
                && h.run(&["/bin/ps", "-p", &pid.to_string(), "-o", "user="])?
                    .trim()
                    == "nobody",
            "unexpected DNS worker identity"
        );
        if c.resident_sha256.is_some() {
            ensure!(
                Path::new(&wired::executable_path(pid.try_into()?)?)
                    == Path::new(bin).with_file_name("network-domain-resident"),
                "preflight did not enter the resident DNS worker"
            );
        }
        println!("Native DNS preflight pid={pid} user=nobody listener={addr}");
        Ok(())
    })();
    if let Err(e) = job.stop(h) {
        return Err(e.context(format!(
            "could not stop DNS preflight, retained {}",
            tmp.keep().display()
        )));
    }
    tmp.close()?;
    result
}
pub(super) fn preflight(mac: &Mac, bin: &str, c: &Service) -> Result<()> {
    health::check_lock()?;
    preflight_proxy(mac, bin, c)?;
    if c.version == 2 {
        preflight_dns(mac, bin, c)?;
    }
    Ok(())
}

const PAGE_LIMIT: Duration = Duration::from_secs(120);

fn page_poll(
    info: &Launch,
    args: &Value,
    elapsed: Duration,
    budget: Duration,
) -> Result<Option<Duration>> {
    ensure!(
        json!(info.args) == *args,
        "unexpected status page verifier arguments"
    );
    ensure!(elapsed < budget, "status page verifier timed out");
    match info.exit.as_str() {
        "0" if info.state == "not running" && info.pid == 0 => return Ok(None),
        "" | "(never exited)" | "0" => {}
        code => bail!("status page verifier exited with {code}"),
    }
    let remaining = if info.state == "running" && info.pid > 0 {
        budget - elapsed
    } else {
        let start_limit = budget.min(Duration::from_secs(15));
        ensure!(elapsed < start_limit, "status page verifier did not start");
        start_limit - elapsed
    };
    let delay = if elapsed < Duration::from_secs(1) {
        100
    } else {
        500
    };
    Ok(Some(remaining.min(Duration::from_millis(delay))))
}

pub(in crate::control) fn page_as_user(
    h: &Mac,
    bin: &str,
    user: &service::User,
    owner: u32,
    size: usize,
    digest: &str,
    deadline: Option<Instant>,
) -> Result<()> {
    root()?;
    let tmp = tempfile::Builder::new()
        .prefix("network-split-page-check.")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(DB)?;
    let dir = tmp.path().canonicalize()?;
    let label = format!("com.local.{}", dir.file_name().unwrap().to_string_lossy());
    let path = dir.join(format!("{label}.plist"));
    let args = json!([
        bin,
        "worker",
        "verify-page",
        owner.to_string(),
        user.output,
        size.to_string(),
        digest
    ]);
    let definition = json!({"Label":label,"UserName":user.user,"RunAtLoad":true,
        "KeepAlive":false,"ExitTimeOut":5,"ProgramArguments":args});
    atomic(&path, &service::plist(&definition)?, 0o600, true)?;
    let job = install::Installed::system(
        &label,
        path.to_str().context("invalid page verifier path")?,
        bin,
    );
    let result = (|| -> Result<()> {
        let start = Instant::now();
        let budget = deadline.map_or(PAGE_LIMIT, |end| {
            end.saturating_duration_since(start).min(PAGE_LIMIT)
        });
        ensure!(!budget.is_zero(), "acceptance timeout");
        job.start(h)?;
        loop {
            running()?;
            let current = job.inspect(h)?.context("missing status page verifier")?;
            let Some(delay) = page_poll(&current, &args, start.elapsed(), budget)? else {
                return Ok(());
            };
            h.wait(delay)?;
        }
    })();
    if let Err(e) = job.stop(h) {
        return Err(e.context(format!(
            "could not remove page verifier, retained {}",
            tmp.keep().display()
        )));
    }
    tmp.close()?;
    result.context("status page verification as publishing user")
}

fn worker_ready(label: &str, info: &Launch) -> Result<bool> {
    if matches!(label, HEALTH | GUARD | ROUTES) && info.exit.parse::<u8>() == Ok(PROBE_PENDING) {
        return Ok(false);
    }
    ensure!(
        matches!(info.exit.as_str(), "" | "0" | "(never exited)"),
        "unexpected worker exit {label} ({})",
        info.exit
    );
    if matches!(label, DNS_LABEL | LEGACY_DNS | PROXY_LABEL | OBSERVER) {
        Ok(info.state == "running" && info.pid > 0)
    } else {
        Ok(info.state == "not running" && info.exit == "0")
    }
}

fn workers(h: &dyn Host, c: &Service, end: Instant) -> Result<()> {
    let jobs = c.jobs();
    for _ in 0..90 {
        running()?;
        ensure!(Instant::now() < end, "acceptance timeout");
        let mut ready = true;
        for job in &jobs {
            let Some(info) = Launch::read(h, job.label())? else {
                ready = false;
                break;
            };
            ensure!(
                job.matches(&info),
                "unexpected worker identity {}",
                job.label()
            );
            ready &= worker_ready(job.label(), &info)?;
        }
        if ready {
            return Ok(());
        }
        h.wait(Duration::from_secs(2))?;
    }
    bail!("workers did not become ready")
}
fn validated(h: &dyn Host, c: &Service, expected: &str) -> Result<RuntimeState> {
    c.installed()?;
    let mut state = runtime(h)?;
    ensure!(
        Service::load(CFG, true)? == *c && state.files[BIN] == expected,
        "installed program or configuration changed"
    );
    if let Some(sum) = &c.resident_sha256 {
        ensure!(
            state.files.get(RESIDENT) == Some(sum),
            "resident executable digest mismatch"
        );
    }
    if c.version == 2 {
        for label in [PARENT, DNS_LABEL, OBSERVER, PROXY_LABEL] {
            let expected = if c.resident_sha256.is_some() && label != PROXY_LABEL {
                RESIDENT
            } else {
                BIN
            };
            let pid = state
                .pids
                .get(label)
                .with_context(|| format!("missing PID for {label}"))?;
            ensure!(
                wired::executable_path((*pid).try_into()?)? == expected,
                "wrong executable for {label}"
            );
        }
    }
    for path in state.files.keys() {
        service::trusted(
            path,
            match path.as_str() {
                BIN | RESIDENT => 0o755,
                EXTERNAL => 0o555,
                CFG => 0o600,
                _ => 0o644,
            },
        )?;
    }
    for path in [CHINA, EXTRA, DOMAINS] {
        state.files.insert(path.into(), digest(path)?);
    }
    for j in c.jobs().into_iter().chain([service::parent()]) {
        ensure!(
            sha(&service::plist(&j.0)?) == state.files[&j.path()],
            "job definition changed"
        );
    }
    ensure!(service::parent().inspect(h)?, "missing supervisor");
    Ok(state)
}
fn round(h: &Mac, c: &Service, prior: i64, since: OffsetDateTime, end: Instant) -> Result<bool> {
    let mut fresh = false;
    for i in 0..31 {
        ensure!(Instant::now() < end, "acceptance timeout");
        let (t, fail) = health::sample()?;
        if t > 0 && t != prior && fail == 0 {
            fresh = true;
            break;
        }
        if i < 30 {
            h.wait(Duration::from_secs(5))?;
        }
    }
    if !fresh {
        return Ok(false);
    }
    for i in 0..46 {
        ensure!(Instant::now() < end, "acceptance timeout");
        match status::accept(h, BIN, c, Some((since, end)))
            .context("verify fresh status receipt and page")
        {
            Ok(true) => break,
            Ok(false) if i == 45 => return Ok(false),
            Err(e) if !missing(&e) || i == 45 => return Err(e),
            _ => h.wait(Duration::from_secs(2))?,
        }
    }
    if c.version == 2 {
        for ip in [Ipv4Addr::LOCALHOST, c.routes.dns] {
            if !dns(SocketAddrV4::new(ip, 53))? {
                return Ok(false);
            }
        }
    }
    if c.wired_listener {
        let pid = wired::verify_shared(h, &c.routes.wired_interface)?;
        evidence::verify_wired(
            h,
            pid,
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, crate::proxy::WIRED_PORT),
            Path::new(PROXY_LOG),
            &c.routes.wired_interface,
        )?;
    }
    proxy(h, 17890)
}
pub(super) fn accept(
    h: &Mac,
    c: &Service,
    hash: &str,
    mut previous: i64,
    mut started: OffsetDateTime,
) -> Result<()> {
    let end = Instant::now() + Duration::from_secs(600);
    let mut baseline = None;
    for i in 0..3 {
        workers(h, c, end)?;
        let current = validated(h, c, hash)?;
        if let Some(base) = &baseline {
            ensure!(*base == current, "runtime changed across acceptance rounds");
            previous = health::sample()?.0;
            ensure!(previous > 0, "missing health baseline");
            started = OffsetDateTime::now_utc();
            let j = c
                .jobs()
                .into_iter()
                .find(|j| j.label() == STATUS)
                .context("status job missing")?;
            let v = Launch::read(h, STATUS)?.context("missing status worker")?;
            ensure!(
                j.matches(&v) && v.state == "not running" && v.exit == "0",
                "status task not ready"
            );
            h.run(&[LAUNCH, "kickstart", &format!("system/{STATUS}")])?;
        } else {
            baseline = Some(current);
        }
        let passed = round(h, c, previous, started, end)?;
        workers(h, c, end)?;
        ensure!(
            baseline.as_ref() == Some(&validated(h, c, hash)?),
            "runtime changed during acceptance"
        );
        running()?;
        ensure!(Instant::now() < end, "acceptance timed out");
        if passed {
            println!("Complete acceptance round {}/3 passed", i + 1);
            return Ok(());
        }
        if i < 2 {
            h.wait(Duration::from_secs(5))?;
        }
    }
    bail!("three acceptance rounds failed")
}

#[test]
fn probe_failure_requires_a_fresh_success_and_never_hides_a_protection_failure() -> Result<()> {
    let mut info = Launch {
        state: "not running".into(),
        exit: PROBE_PENDING.to_string(),
        ..Default::default()
    };
    for label in [HEALTH, GUARD, ROUTES] {
        assert!(!worker_ready(label, &info)?);
    }
    for label in [DNS_LABEL, LEGACY_DNS, STATUS, OBSERVER, PROXY_LABEL] {
        assert!(worker_ready(label, &info).is_err());
    }
    for label in [HEALTH, GUARD, ROUTES] {
        info.exit = "1".into();
        assert!(worker_ready(label, &info).is_err());
        info.exit = "0".into();
        info.state = "running".into();
        assert!(!worker_ready(label, &info)?);
        info.state = "not running".into();
        assert!(worker_ready(label, &info)?);
    }
    Ok(())
}

#[test]
fn page_verifier_must_complete_the_expected_job_successfully() -> Result<()> {
    let args = json!(["bin", "worker", "verify-page"]);
    let mut info = Launch {
        args: serde_json::from_value(args.clone())?,
        state: "running".into(),
        exit: "(never exited)".into(),
        pid: 42,
        ..Default::default()
    };
    let poll =
        |job: &Launch, seconds| page_poll(job, &args, Duration::from_secs(seconds), PAGE_LIMIT);
    assert_eq!(poll(&info, 0)?, Some(Duration::from_millis(100)));
    info.exit = "0".into();
    assert!(poll(&info, 1)?.is_some());
    info.state = "not running".into();
    info.pid = 0;
    assert!(poll(&info, 53)?.is_none());
    assert!(page_poll(&info, &json!(["other"]), Duration::ZERO, PAGE_LIMIT).is_err());
    info.exit = "1".into();
    assert!(poll(&info, 0).is_err());
    Ok(())
}

#[test]
fn page_verifier_allows_a_slow_permission_prompt_but_respects_both_deadlines() -> Result<()> {
    let args = json!(["bin", "worker", "verify-page"]);
    let mut job = Launch {
        args: serde_json::from_value(args.clone())?,
        exit: "(never exited)".into(),
        ..Default::default()
    };
    let poll =
        |job: &Launch, seconds| page_poll(job, &args, Duration::from_secs(seconds), PAGE_LIMIT);
    assert!(poll(&job, 15).is_err());
    job.state = "running".into();
    job.pid = 42;
    for elapsed in [15, 41, 53, 119] {
        assert_eq!(poll(&job, elapsed)?, Some(Duration::from_millis(500)));
    }
    assert!(poll(&job, 120).is_err());
    let remaining = Duration::from_secs(21);
    assert_eq!(
        page_poll(
            &job,
            &args,
            remaining - Duration::from_millis(20),
            remaining
        )?,
        Some(Duration::from_millis(20))
    );
    assert!(page_poll(&job, &args, remaining, remaining).is_err());
    Ok(())
}

#[test]
fn dns_preflight_waits_for_socket_activation_without_hiding_restarts() -> Result<()> {
    let fixture = |state: &str, pid: u32, exit: &str| {
        Launch::parse(&format!(
            "state = {state}\npid = {pid}\nlast exit code = {exit}\n"
        ))
    };
    let sequence = |next: Launch| {
        let mut jobs = [fixture("xpcproxy", 18, "(never exited)"), next].into_iter();
        dns_started(|| jobs.next().context("unexpected poll"), |_| Ok(()))
    };
    assert_eq!(sequence(fixture("running", 18, "(never exited)"))?, 18);
    assert!(sequence(fixture("running", 19, "(never exited)")).is_err());
    assert!(sequence(fixture("running", 18, "1")).is_err());
    assert!(dns_started(|| Ok(fixture("waiting", 0, "")), |_| bail!("cancelled")).is_err());
    Ok(())
}
