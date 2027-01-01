use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    fs,
    net::{SocketAddr, TcpListener},
    os::unix::{
        fs::PermissionsExt,
        io::{AsRawFd, FromRawFd, OwnedFd},
        process::CommandExt,
    },
    path::Path,
    process::{Child, Command},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};

const EXE: &str = env!("CARGO_BIN_EXE_network-domain-engine");
const WAIT: Duration = Duration::from_secs(6);

struct Worker(Child);

impl Drop for Worker {
    fn drop(&mut self) {
        if self.0.try_wait().is_ok_and(|s| s.is_none()) {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

async fn until(mut condition: impl FnMut() -> bool) -> Result<()> {
    timeout(WAIT, async {
        while !condition() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("timed out waiting for child")
}

impl Worker {
    async fn start(dir: &Path, listener: &TcpListener, limit: u64) -> Result<Self> {
        Self::spawn(dir, listener, limit, None).await
    }

    async fn spawn(
        dir: &Path,
        listener: &TcpListener,
        limit: u64,
        fd_limit: Option<(libc::rlim_t, usize)>,
    ) -> Result<Self> {
        Self::with_wired(dir, listener, limit, fd_limit, None).await
    }

    async fn with_wired(
        dir: &Path,
        listener: &TcpListener,
        limit: u64,
        fd_limit: Option<(libc::rlim_t, usize)>,
        wired: Option<&TcpListener>,
    ) -> Result<Self> {
        let file = fs::File::open(dir.join("input.json"))?;
        let log = dir.join("service.log");
        let dup = |fd| -> Result<OwnedFd> {
            let raw = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 6) };
            ensure!(raw >= 0, "cannot duplicate test descriptor");
            Ok(unsafe { OwnedFd::from_raw_fd(raw) })
        };
        let config = dup(file.as_raw_fd())?;
        let socket = dup(listener.as_raw_fd())?;
        let mut cmd = Command::new(EXE);
        cmd.args([
            "run",
            "-c",
            "/dev/fd/3",
            "--listen-fd=4",
            "--disable-color",
            "--log-file",
        ])
        .arg(&log)
        .arg("--log-max-size")
        .arg(limit.to_string())
        .args(["--log-max-backups", "3"]);
        let extra = wired
            .map(|socket| -> Result<OwnedFd> {
                cmd.arg("--wired-listener")
                    .arg(format!("5@{}", socket.local_addr()?));
                dup(socket.as_raw_fd())
            })
            .transpose()?;
        unsafe {
            cmd.pre_exec(move || {
                if libc::dup2(config.as_raw_fd(), 3) < 0
                    || libc::dup2(socket.as_raw_fd(), 4) < 0
                    || extra
                        .as_ref()
                        .is_some_and(|fd| libc::dup2(fd.as_raw_fd(), 5) < 0)
                {
                    return Err(std::io::Error::last_os_error());
                }
                if let Some((n, inherited)) = fd_limit {
                    for _ in 0..inherited {
                        if libc::dup(libc::STDERR_FILENO) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    let bounds = libc::rlimit {
                        rlim_cur: n,
                        rlim_max: n,
                    };
                    if libc::setrlimit(libc::RLIMIT_NOFILE, &bounds) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let child = Self(cmd.spawn()?);
        eprintln!(
            "loopback worker PID {} exits at test teardown",
            child.0.id()
        );
        until(|| fs::read_to_string(&log).is_ok_and(|s| s.contains("\"event\":\"started\"")))
            .await?;
        Ok(child)
    }
    async fn stop(mut self) -> Result<()> {
        ensure!(self.0.try_wait()?.is_none(), "unexpected child exit");
        ensure!(
            unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) } == 0,
            "signal failed"
        );
        until(|| self.0.try_wait().is_ok_and(|s| s.is_some())).await?;
        ensure!(self.0.wait()?.success(), "proxy did not exit cleanly");
        Ok(())
    }
}

#[tokio::test]
async fn a_low_hard_limit_caps_clients_before_outbound_files_run_out() -> Result<()> {
    let root = tempfile::tempdir()?;
    let listener = setup(root.path(), "127.0.0.1:1".parse()?)?;
    let addr = listener.local_addr()?;
    let worker = Worker::spawn(root.path(), &listener, 1 << 20, Some((32, 0))).await?;
    drop(listener);
    let log = root.path().join("service.log");
    let events = fs::read_to_string(&log)?;
    let start: Value = serde_json::from_str(events.lines().next().context("no startup")?)?;
    assert_eq!(start["file_limit"], 32);
    assert_eq!(start["client_limit"], 8);
    assert_eq!(start["idle_limit"], 0);
    timeout(WAIT, async {
        let mut held = Vec::new();
        for _ in 0..8 {
            held.push(greet(addr).await?);
        }
        let mut excess = TcpStream::connect(addr).await?;
        ensure!(excess.read(&mut [0]).await? == 0, "excess client accepted");
        let mut released = held.pop().unwrap();
        released.write_all(&[5, 2, 0, 1]).await?;
        assert_eq!(released.read_u16().await?, 0x0507);
        assert_eq!(released.read_to_end(&mut Vec::new()).await?, 8);
        drop(greet(addr).await?);
        ensure!(
            !fs::read_to_string(&log)?.contains("accept_retry"),
            "exhausted file descriptors"
        );
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    worker.stop().await
}

async fn greet(addr: SocketAddr) -> Result<TcpStream> {
    let mut client = TcpStream::connect(addr).await?;
    client.write_all(&[5, 1, 0]).await?;
    ensure!(
        client.read_u16().await? == 0x0500,
        "unexpected SOCKS5 method"
    );
    Ok(client)
}

#[test]
fn descriptor_pressure_preserves_existing_clients_and_resumes_accept() -> Result<()> {
    let concurrent_files = (0..24)
        .map(|_| fs::File::open("/dev/null"))
        .collect::<std::io::Result<Vec<_>>>()?;
    let output = Command::new(std::env::current_exe()?)
        .args([
            "--ignored",
            "--exact",
            "isolated_descriptor_pressure",
            "--nocapture",
        ])
        .output()?;
    drop(concurrent_files);
    let report = String::from_utf8_lossy(&output.stdout);
    ensure!(
        output.status.success() && report.contains("1 passed"),
        "isolated descriptor pressure failed: {report} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[tokio::test]
#[ignore = "runs in its own process to isolate the descriptor table from parallel tests"]
async fn isolated_descriptor_pressure() -> Result<()> {
    let root = tempfile::tempdir()?;
    let dir = root.path();
    let listener = setup(dir, "127.0.0.1:1".parse()?)?;
    let addr = listener.local_addr()?;
    let log = dir.join("service.log");
    let worker = Worker::spawn(dir, &listener, 1 << 20, Some((32, 18))).await?;
    drop(listener);
    timeout(WAIT, async {
        let mut first = greet(addr).await?;
        let mut held = Vec::new();
        for _ in 0..32 {
            match TcpStream::connect(addr).await {
                Ok(s) => held.push(s),
                Err(_) => break,
            }
        }
        until(|| {
            fs::read_to_string(&log).is_ok_and(|s| {
                s.contains("\"event\":\"accept_retry\"")
                    || s.contains("\"event\":\"startup_failed\"")
            })
        })
        .await?;
        drop(held);
        let events = fs::read_to_string(&log)?;
        let retry = events
            .lines()
            .find(|l| l.contains("\"event\":\"accept_retry\""))
            .with_context(|| format!("proxy did not retry: {:?}", events.lines().last()))?;
        let record: Value = serde_json::from_str(retry)?;
        ensure!(record["errno"] == libc::EMFILE, "wrong accept failure");
        first.write_all(&[5, 2, 0, 1, 127, 0, 0, 1, 1, 187]).await?;
        let mut response = [0; 10];
        first.read_exact(&mut response).await?;
        ensure!(response[0..2] == [5, 7], "old session did not survive");
        drop(greet(addr).await?);
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("waiting for EMFILE and subsequent client recovery")??;
    worker.stop().await
}

fn rules(kind: &str, revision: usize) -> String {
    match (kind, revision) {
        ("china", _) => r#"{"version":2,"rules":[{"ip_cidr":["223.5.5.0/24"]}]}"#,
        ("foreign", _) => r#"{"version":2,"rules":[{"domain":["foreign.test"]}]}"#,
        ("domestic", 0) => r#"{"version":2,"rules":[{"domain":["domestic.test"]}]}"#,
        ("domestic", 1) => r#"{"version":2,"rules":[{"domain":["domestic.test","changed.test"]}]}"#,
        _ => "corrupt",
    }
    .to_string()
}

fn setup(dir: &Path, server: SocketAddr) -> Result<TcpListener> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let path = dir.join("input.json");
    let mut sources = Vec::new();
    for kind in ["domestic", "foreign", "china"] {
        let seed = dir.join(format!("{kind}.json"));
        fs::write(&seed, rules(kind, 0))?;
        sources.push(json!({"kind":kind,"url":format!("http://{server}/{kind}"),"seed":seed,"interval":"200ms"}));
    }
    let names = json!({"protected.test":["223.5.5.5"],"local.test":["1.1.1.1"],"foreign.test":["223.5.5.5"],
        "domestic.test":["1.1.1.1"],"changed.test":["1.1.1.1"],"cn.test":["223.5.5.5"],"other.test":["1.1.1.1"],
        "bad.test":["127.0.0.1"],"second.test":["1.1.1.1"]});
    let mut other = names.clone();
    other["second.test"] = json!(["127.0.0.1"]);
    let input = json!({
        "version":1,"listen":listener.local_addr()?,"cache_directory":dir.join("cache"),
        "domestic":{"interface":"missing-domestic-fixture","dns":{"hosts":names}},
        "foreign":{"interface":"missing-foreign-fixture","dns":{"hosts":other}},
        "protected_foreign":{"domain_suffix":["protected.test"]},
        "local_domestic":{"domain_suffix":["local.test"]},"rule_sources":sources
    });
    fs::write(&path, serde_json::to_vec(&input)?)?;
    ensure!(
        Command::new(EXE)
            .args(["check", "-c"])
            .arg(path)
            .status()?
            .success(),
        "invalid test config"
    );
    Ok(listener)
}

async fn request(addr: SocketAddr, host: &str) -> Result<()> {
    timeout(WAIT, async {
        let mut s = TcpStream::connect(addr).await?;
        s.write_all(
            format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
        let mut reply = [0; 12];
        s.read_exact(&mut reply).await?;
        ensure!(&reply == b"HTTP/1.1 502", "expected a closed destination");
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn inherited_listener_private_rotation_and_signal() -> Result<()> {
    let root = tempfile::tempdir()?;
    let dir = root.path();
    let listener = setup(dir, "127.0.0.1:1".parse()?)?;
    let worker = Worker::start(dir, &listener, 1024).await?;
    for _ in 0..40 {
        request(listener.local_addr()?, "127.0.0.1").await?;
    }
    worker.stop().await?;
    let mut count = 0;
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if !path
            .file_name()
            .unwrap()
            .as_encoded_bytes()
            .starts_with(b"service.log")
        {
            continue;
        }
        count += 1;
        let m = fs::metadata(&path)?;
        assert_eq!(m.permissions().mode() & 0o777, 0o600);
        assert!(m.len() <= 1024);
        for line in fs::read_to_string(path)?.lines() {
            let record: Value = serde_json::from_str(line)?;
            assert!(record["time"].is_string());
            assert_ne!(record["event"], "route");
        }
    }
    assert_eq!(count, 4);
    let input = dir.join("input.json");
    fs::write(&input, "broken")?;
    let log = dir.join("service.log");
    let failed = Command::new(EXE)
        .args(["run", "-c"])
        .arg(input)
        .args(["--log-max-size", "1024", "--log-file"])
        .arg(&log)
        .output()?;
    assert!(!failed.status.success());
    assert!(fs::read_to_string(log)?.contains("startup_failed"));
    Ok(())
}

async fn assert_route(dir: &Path, addr: SocketAddr, name: &str, line: Option<&str>) -> Result<()> {
    let path = dir.join("service.log");
    let start = fs::metadata(&path)?.len() as usize;
    request(addr, name).await?;
    let data = fs::read_to_string(&path)?;
    let mut actual = None;
    let mut rejected = false;
    for row in data[start..].lines() {
        let v: Value = serde_json::from_str(row)?;
        match v["event"].as_str() {
            Some("route") => {
                assert_eq!(v["target"], format!("{name}:443"));
                actual = Some(v["outbound"].as_str().unwrap().to_owned());
            }
            Some("rejected") => rejected = true,
            Some("connected") => panic!("missing interface must fail closed"),
            _ => {}
        }
    }
    assert!(rejected);
    assert_eq!(actual.as_deref(), line, "{name}");
    Ok(())
}

#[tokio::test]
async fn one_process_serves_both_ports_without_a_session_or_cross_line_fallback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let main = setup(path, "127.0.0.1:1".parse()?)?;
    let wired = TcpListener::bind("127.0.0.1:0")?;
    let worker = Worker::with_wired(path, &main, 1 << 20, Some((128, 0)), Some(&wired)).await?;
    let (primary, dedicated) = (main.local_addr()?, wired.local_addr()?);
    drop((main, wired));
    for name in ["protected.test", "foreign.test", "1.1.1.1"] {
        assert_route(path, primary, name, Some("foreign")).await?;
        assert_route(path, dedicated, name, Some("domestic")).await?;
    }
    assert_route(path, dedicated, "bad.test", None).await?;
    assert_route(path, primary, "domestic.test", Some("domestic")).await?;
    let log = fs::read_to_string(path.join("service.log"))?;
    let starts = log
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<Result<Vec<_>, _>>()?;
    let starts = starts
        .iter()
        .filter(|v| v["event"] == "started")
        .collect::<Vec<_>>();
    assert_eq!(starts.len(), 2);
    assert!(
        starts
            .iter()
            .all(|v| v["client_limit"] == 16 && v["idle_limit"] == 0)
    );
    let mut busy = Vec::new();
    for _ in 0..16 {
        busy.push(timeout(WAIT, greet(dedicated)).await??);
    }
    assert!(timeout(WAIT, greet(dedicated)).await?.is_err());
    assert_route(path, primary, "foreign.test", Some("foreign")).await?;
    drop(busy);
    worker.stop().await?;
    assert!(TcpStream::connect(primary).await.is_err());
    assert!(TcpStream::connect(dedicated).await.is_err());
    Ok(())
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn netdisk_guard_wired_only() -> Result<()> {
    let os = Command::new("/usr/bin/sw_vers")
        .arg("-productVersion")
        .output()?;
    ensure!(os.status.success(), "cannot determine macOS version");
    if std::str::from_utf8(&os.stdout)?
        .split('.')
        .next()
        .context("no macOS version")?
        .trim()
        .parse::<u32>()?
        < 15
    {
        eprintln!("NetdiskGuard requires macOS 15 or later");
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let check = path.join("netdisk-guard-tests");
    let build = Command::new("/usr/bin/xcrun")
        .args([
            "swiftc",
            "-swift-version",
            "5",
            "-warnings-as-errors",
            "-D",
            "OFFLINE_TEST",
            "-parse-as-library",
            "-target",
        ])
        .arg(if cfg!(target_arch = "aarch64") {
            "arm64-apple-macosx15.0"
        } else {
            "x86_64-apple-macosx15.0"
        })
        .arg("-module-cache-path")
        .arg(path.join("modules"))
        .args([
            "macos/NetdiskGuard/Policy.swift",
            "macos/NetdiskGuard/Providers.swift",
            "macos/NetdiskGuard/WiredRelay.swift",
            "tests/netdisk_guard.swift",
            "-o",
        ])
        .arg(&check)
        .status()?;
    ensure!(build.success(), "cannot build NetdiskGuard tests");
    let main = setup(path, "127.0.0.1:1".parse()?)?;
    let wired = TcpListener::bind("127.0.0.1:0")?;
    let worker = Worker::with_wired(path, &main, 1 << 20, None, Some(&wired)).await?;
    let port = wired.local_addr()?.port();
    drop((main, wired));
    let result = Command::new(check).arg(port.to_string()).status()?;
    worker.stop().await?;
    ensure!(result.success(), "NetdiskGuard regression failed");
    let log = fs::read_to_string(path.join("service.log"))?;
    let mut targets = Vec::new();
    let mut rejected = 0;
    for row in log.lines() {
        let v: Value = serde_json::from_str(row)?;
        match v["event"].as_str() {
            Some("route") => {
                assert_eq!(v["outbound"], "domestic");
                assert_eq!(v["interface"], "missing-domestic-fixture");
                targets.push(v["target"].as_str().context("no target")?.to_owned());
            }
            Some("connected") => panic!("unexpected fallback without a wired interface"),
            Some("rejected") => rejected += 1,
            _ => {}
        }
    }
    assert_eq!(targets, ["203.0.113.25:443", "protected.test:443"]);
    assert_eq!(rejected, 2);
    Ok(())
}

#[tokio::test]
async fn refresh_rejects_bad_data_and_restart_uses_cache() -> Result<()> {
    let root = tempfile::tempdir()?;
    let dir = root.path();
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let listener = setup(dir, server.local_addr()?)?;
    let addr = listener.local_addr()?;
    let revision = Arc::new(AtomicUsize::new(0));
    let current = revision.clone();
    let service = tokio::spawn(async move {
        while let Ok((mut s, _)) = server.accept().await {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") && request.len() < 4096 {
                request.push(s.read_u8().await?);
            }
            let path = std::str::from_utf8(&request)?
                .split_ascii_whitespace()
                .nth(1)
                .context("path")?;
            let body = rules(path.trim_start_matches('/'), current.load(Ordering::SeqCst));
            s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await?;
        }
        Ok::<_, anyhow::Error>(())
    });
    let worker = Worker::start(dir, &listener, 1 << 20).await?;
    for name in [
        "protected.test",
        "foreign.test",
        "other.test",
        "changed.test",
    ] {
        assert_route(dir, addr, name, Some("foreign")).await?;
    }
    for name in ["local.test", "domestic.test", "cn.test"] {
        assert_route(dir, addr, name, Some("domestic")).await?;
    }
    for name in ["bad.test", "second.test"] {
        assert_route(dir, addr, name, None).await?;
    }
    revision.store(1, Ordering::SeqCst);
    until(|| {
        ["domestic", "foreign", "china"].into_iter().all(|kind| {
            fs::read_to_string(dir.join(format!("cache/{kind}.json")))
                .is_ok_and(|s| s == rules(kind, 1))
        })
    })
    .await?;
    assert_route(dir, addr, "changed.test", Some("domestic")).await?;
    let log = dir.join("service.log");
    let offset = fs::metadata(&log)?.len() as usize;
    revision.store(2, Ordering::SeqCst);
    until(|| {
        fs::read_to_string(&log).is_ok_and(|s| {
            s.get(offset..).is_some_and(|tail| {
                tail.lines().any(|line| {
                    serde_json::from_str::<Value>(line).is_ok_and(|event| {
                        event["event"] == "rule_update_failed" && event["kind"] == "domestic"
                    })
                })
            })
        })
    })
    .await?;
    assert_eq!(
        fs::read_to_string(dir.join("cache/domestic.json"))?,
        rules("domestic", 1)
    );
    assert_route(dir, addr, "changed.test", Some("domestic")).await?;
    service.abort();
    assert!(service.await.unwrap_err().is_cancelled());
    worker.stop().await?;
    fs::remove_file(&log)?;
    for kind in ["domestic", "foreign", "china"] {
        fs::remove_file(dir.join(format!("{kind}.json")))?;
    }
    let worker = Worker::start(dir, &listener, 1 << 20).await?;
    assert_route(dir, addr, "changed.test", Some("domestic")).await?;
    worker.stop().await
}

async fn assert_doh_blocked(dir: &Path, addr: SocketAddr, host: &str) -> Result<()> {
    let path = dir.join("service.log");
    let offset = fs::metadata(&path)?.len() as usize;
    request(addr, host).await?;
    let log = fs::read_to_string(path)?;
    let mut incoming = None;
    let mut rejected = None;
    for line in log.get(offset..).context("log rotated")?.lines() {
        let v: Value = serde_json::from_str(line)?;
        match v["event"].as_str() {
            Some("incoming") => {
                ensure!(incoming.is_none(), "multiple incoming connections");
                incoming = Some(v["id"].as_u64().context("missing connection id")?);
            }
            Some("rejected") => {
                ensure!(
                    v["error"]
                        .as_str()
                        .is_some_and(|e| e.contains("no such network interface")),
                    "unexpected reason for rejection"
                );
                rejected = v["id"].as_u64();
            }
            Some("route" | "connected") => {
                anyhow::bail!("missing interface allowed an outbound attempt")
            }
            _ => {}
        }
    }
    ensure!(
        incoming.is_some() && incoming == rejected,
        "missing interface rejection"
    );
    Ok(())
}

#[tokio::test]
async fn missing_interface_blocks_protected_dns_before_routing() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let listener = setup(dir, "127.0.0.1:1".parse()?)?;
    let path = dir.join("input.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&path)?)?;
    cfg["foreign"]["dns"] = json!({"address":"1.1.1.1","server_name":"cloudflare-dns.com"});
    fs::write(path, serde_json::to_vec(&cfg)?)?;
    let worker = Worker::start(dir, &listener, 1 << 20).await?;
    assert_doh_blocked(dir, listener.local_addr()?, "protected.test").await?;
    let log = dir.join("service.log");
    let stats = || -> Result<Value> {
        let output = Command::new(EXE).arg("proxy-stats").arg(&log).output()?;
        ensure!(output.status.success(), "stats command failed");
        Ok(serde_json::from_slice(&output.stdout)?)
    };
    assert!(stats()?["as_of"].is_null());
    let pid = worker.0.id();
    worker.stop().await?;
    let sample = stats()?;
    assert_eq!(sample["pid"], pid);
    assert_eq!(
        sample["foreign"]["dns_cache"],
        json!({"hits":0,"total":1,"percent":0.0})
    );
    assert_eq!(sample["foreign"]["doh_reuse"]["total"], 0);
    assert_eq!(sample["foreign"]["http_reuse"]["total"], 0);
    assert!(sample["domestic"]["dns_cache"]["percent"].is_null());
    Ok(())
}

#[tokio::test]
#[ignore = "requires opt-in for real HTTPS HEAD requests on both interfaces"]
async fn live_binding_and_fail_closed() -> Result<()> {
    ensure!(
        std::env::var("NETWORK_SPLIT_LIVE").as_deref() == Ok("1"),
        "live network opt-in required"
    );
    ensure!(
        unsafe { libc::if_nametoindex(c"en999".as_ptr()) } == 0,
        "test interface is present"
    );
    for closed in [true, false] {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let listen = listener.local_addr()?;
        let path = dir.join("input.json");
        let mut generate = Command::new(EXE);
        generate
            .args(["config", "-policy-dir", "../config", "-cache-path"])
            .arg(dir.join("cache"));
        if let Some(seeds) = std::env::var_os("NETWORK_SPLIT_RULES").filter(|s| !s.is_empty()) {
            generate.arg("-rules-directory").arg(seeds);
        }
        ensure!(
            generate.arg(&path).status()?.success(),
            "config generation failed"
        );
        let mut cfg: Value = serde_json::from_slice(&fs::read(&path)?)?;
        cfg["listen"] = json!(listen.to_string());
        if closed {
            cfg["foreign"]["interface"] = json!("en999")
        }
        fs::write(path, serde_json::to_vec(&cfg)?)?;
        let worker = Worker::start(dir, &listener, 1 << 20).await?;
        drop(listener);
        for (host, line) in [("github.com", "foreign"), ("www.douyin.com", "domestic")] {
            if closed && line == "foreign" {
                assert_doh_blocked(dir, listen, host).await?;
                continue;
            }
            let iface = cfg[line]["interface"]
                .as_str()
                .context("missing interface")?;
            let log = dir.join("service.log");
            let offset = fs::metadata(&log)?.len() as usize;
            let output = Command::new("/usr/bin/curl")
                .env_clear()
                .args([
                    "-q",
                    "--proxy",
                    &format!("http://{listen}"),
                    "--noproxy",
                    "",
                    "--head",
                    "-sS",
                    "-o",
                    "/dev/null",
                    "--max-time",
                    "15",
                    "-w",
                    "%{http_code}",
                    &format!("https://{host}/"),
                ])
                .output()?;
            let data = fs::read_to_string(log)?;
            let rows = data
                .get(offset..)
                .context("log rotated")?
                .lines()
                .map(serde_json::from_str::<Value>)
                .collect::<Result<Vec<_>, _>>()?;
            let route = rows
                .iter()
                .find(|v| v["event"] == "route" && v["target"] == format!("{host}:443"))
                .context("route missing")?;
            let id = route["id"].as_u64().context("route id missing")?;
            ensure!(
                route["outbound"] == line && route["interface"] == iface,
                "unexpected decision"
            );
            let connected = rows
                .iter()
                .find(|v| v["event"] == "connected" && v["id"] == id);
            ensure!(
                output.status.success()
                    && std::str::from_utf8(&output.stdout)?.parse::<u16>()? >= 100,
                "certificate-verified HEAD failed for {host}"
            );
            let source = connected.context("no socket")?["source"]
                .as_str()
                .context("no source")?
                .parse::<SocketAddr>()?
                .ip()
                .to_string();
            let device = Command::new("/sbin/ifconfig").arg(iface).output()?;
            ensure!(
                device.status.success()
                    && std::str::from_utf8(&device.stdout)?.lines().any(|s| {
                        let mut f = s.split_whitespace();
                        f.next() == Some("inet") && f.next() == Some(source.as_str())
                    }),
                "source address mismatch for {host}"
            );
        }
        worker.stop().await?;
    }
    Ok(())
}
