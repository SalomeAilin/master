use super::*;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::{io::AsRawFd, process::CommandExt},
    path::Path,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PAYLOAD: [u8; 1024] = {
    let mut contents = [0; 1024];
    let mut n = 0;
    while n < contents.len() {
        contents[n] = b"split123"[n % 8];
        n += 1;
    }
    contents
};

fn prepare(dir: &Path, listen: SocketAddr) -> Result<Vec<String>> {
    let config = if let Some(path) = env::var_os("NETWORK_SPLIT_BENCH_CONFIG") {
        PathBuf::from(path)
    } else {
        tests::fixture(dir)?;
        dir.join("config.json")
    };
    let mut c: Value = serde_json::from_slice(&fs::read(config)?)?;
    c["listen"] = json!(listen);
    c["cache_directory"] = json!(dir.join("cache"));
    for (name, suffix) in [
        ("protected_foreign", "foreign.split.test"),
        ("local_domestic", "local.split.test"),
    ] {
        c[name]["domain_suffix"]
            .as_array_mut()
            .context("suffix rules")?
            .push(json!(suffix));
    }
    if c["china_cidr"].is_null() {
        c["china_cidr"] = json!([]);
    }
    c["china_cidr"]
        .as_array_mut()
        .context("address rules")?
        .push(json!("223.5.5.0/24"));
    let mut names = Vec::with_capacity(512);
    let mut expected = json!({});
    c["domestic"]["dns"]["hosts"] = json!({});
    c["foreign"]["dns"]["hosts"] = json!({});
    for i in 0..512 {
        let (host, cn) = match i / 2 % 4 {
            0 => ("video.local.split.test".to_string(), true),
            1 => ("media.foreign.split.test".to_string(), false),
            2 => (format!("edge-{}.unlisted.split.test", i / 8), true),
            _ => (format!("cdn-{}.unlisted.split.test", i / 8), false),
        };
        expected[&host] = json!(if cn { "domestic" } else { "foreign" });
        let other = json!(["1.1.1.1", "1.0.0.1"]);
        c["domestic"]["dns"]["hosts"][&host] = if cn {
            json!(["223.5.5.5", "223.5.5.6"])
        } else {
            other.clone()
        };
        c["foreign"]["dns"]["hosts"][&host] = other;
        names.push(host);
    }
    fs::write(dir.join("expected.json"), serde_json::to_vec(&expected)?)?;
    fs::write(dir.join("input.json"), serde_json::to_vec(&c)?)?;
    Ok(names)
}

struct Worker(Child);
impl Worker {
    fn footprint(&self) -> Result<u64> {
        let mut stats = std::mem::MaybeUninit::<libc::rusage_info_v0>::uninit();
        let rc = unsafe {
            libc::proc_pid_rusage(
                self.0.id() as i32,
                libc::RUSAGE_INFO_V0,
                stats.as_mut_ptr().cast(),
            )
        };
        ensure!(rc == 0, "missing proxy footprint");
        Ok(unsafe { stats.assume_init() }.ri_phys_footprint)
    }

    fn rss(&self) -> Result<u64> {
        let mut info = std::mem::MaybeUninit::<libc::proc_taskinfo>::uninit();
        let len = size_of::<libc::proc_taskinfo>() as i32;
        let n = unsafe {
            libc::proc_pidinfo(
                self.0.id() as i32,
                libc::PROC_PIDTASKINFO,
                0,
                info.as_mut_ptr().cast(),
                len,
            )
        };
        ensure!(n == len, "incomplete task statistics");
        Ok(unsafe { info.assume_init() }.pti_resident_size)
    }
    fn stop(&mut self) -> Result<()> {
        unsafe {
            libc::kill(self.0.id() as i32, libc::SIGINT);
        }
        ensure!(self.0.wait()?.success(), "proxy test worker failed");
        Ok(())
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        if self.0.try_wait().is_ok_and(|s| s.is_none()) {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

fn start(dir: &Path, listener: &TcpListener, echo: SocketAddr) -> Result<Worker> {
    start_with(dir, listener, echo, "SPLIT_BENCH_PROGRAM", None)
}

fn start_with(
    dir: &Path,
    listener: &TcpListener,
    echo: SocketAddr,
    var: &str,
    soft: Option<libc::rlim_t>,
) -> Result<Worker> {
    use std::os::unix::net::UnixStream;
    let (mut ready, notify) = UnixStream::pair()?;
    ready.set_read_timeout(Some(Duration::from_secs(6)))?;
    let binary = env::var_os(var)
        .map(PathBuf::from)
        .unwrap_or(env::current_exe()?);
    ensure!(binary.is_absolute(), "test executable must be absolute");
    let mut cmd = Command::new(binary);
    cmd.env("SPLIT_BENCH_ROOT", dir)
        .env("SPLIT_BENCH_ECHO", echo.to_string())
        .args(["--exact", "--ignored", "--nocapture", "tests::batch_worker"]);
    let dup = |fd| -> Result<std::os::fd::OwnedFd> {
        use std::os::fd::FromRawFd;
        let raw = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 5) };
        ensure!(raw >= 0, "could not duplicate descriptor");
        Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) })
    };
    let socket = dup(listener.as_raw_fd())?;
    let ack = dup(notify.as_raw_fd())?;
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(socket.as_raw_fd(), 3) < 0 || libc::dup2(ack.as_raw_fd(), 4) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(n) = soft {
                let mut limits = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                limits.rlim_cur = n;
                if libc::setrlimit(libc::RLIMIT_NOFILE, &limits) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let worker = Worker(cmd.spawn()?);
    drop(cmd);
    drop(notify);
    eprintln!("worker PID {} exits after this sample", worker.0.id());
    let mut started = [0];
    ready.read_exact(&mut started)?;
    ensure!(started == [1], "invalid worker acknowledgement");
    Ok(worker)
}

fn connect(addr: SocketAddr) -> Result<TcpStream> {
    let limit = Duration::from_secs(5);
    let stream = TcpStream::connect_timeout(&addr, limit)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(limit))?;
    stream.set_write_timeout(Some(limit))?;
    Ok(stream)
}

fn open(addr: SocketAddr, name: &str, socks: bool) -> Result<TcpStream> {
    let mut stream = connect(addr)?;
    if socks {
        stream.write_all(&[5, 1, 0])?;
        let mut method = [0; 2];
        stream.read_exact(&mut method)?;
        ensure!(method == [5, 0], "bad SOCKS5 negotiation");
        let mut msg = vec![5, 1, 0, 3, name.len() as u8];
        msg.extend_from_slice(name.as_bytes());
        msg.extend_from_slice(&443u16.to_be_bytes());
        stream.write_all(&msg)?;
        let mut reply = [0; 10];
        stream.read_exact(&mut reply)?;
        ensure!(reply[..4] == [5, 0, 0, 1], "bad SOCKS5 bound address");
    } else {
        let req = format!("CONNECT {name}:443 HTTP/1.1\r\nHost: {name}:443\r\n\r\n");
        stream.write_all(req.as_bytes())?;
        let mut reader = BufReader::new(&stream);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        ensure!(line.starts_with("HTTP/1.1 200 "), "CONNECT failed: {line}");
        loop {
            line.clear();
            ensure!(reader.read_line(&mut line)? > 0, "missing end of headers");
            if line == "\r\n" {
                break;
            }
        }
        ensure!(reader.buffer().is_empty(), "unexpected CONNECT payload");
    }
    Ok(stream)
}

async fn echo(server: TcpListener) -> Result<()> {
    server.set_nonblocking(true)?;
    let server = tokio::net::TcpListener::from_std(server)?;
    loop {
        let (mut peer, _) = server.accept().await?;
        tokio::spawn(async move {
            let mut payload = [0; 1024];
            if peer.read_exact(&mut payload).await.is_ok() && payload == PAYLOAD {
                let _ = peer.write_all(&payload).await;
            }
        });
    }
}

fn run(
    open_client: &(impl Fn(usize) -> Result<TcpStream> + Sync),
    clients: usize,
    latencies: &mut Vec<Duration>,
) -> Result<()> {
    thread::scope(|scope| {
        let workers: Vec<_> = (0..clients)
            .map(|n| {
                scope.spawn(move || -> Result<Vec<Duration>> {
                    let mut elapsed = Vec::with_capacity(512usize.div_ceil(clients));
                    for i in (n..512).step_by(clients) {
                        let start = Instant::now();
                        let mut client = open_client(i)?;
                        client.write_all(&PAYLOAD)?;
                        let mut reply = [0; 1024];
                        client.read_exact(&mut reply)?;
                        ensure!(
                            reply == PAYLOAD && client.read(&mut reply[..1])? == 0,
                            "echo mismatch"
                        );
                        elapsed.push(start.elapsed());
                    }
                    Ok(elapsed)
                })
            })
            .collect();
        for w in workers {
            latencies.extend(w.join().expect("benchmark client panic")?);
        }
        Ok(())
    })
}

fn client_count() -> Result<usize> {
    let clients = env::var("SPLIT_BENCH_WORKERS").map_or(Ok(8), |v| v.parse::<usize>())?;
    ensure!((1..=128).contains(&clients), "invalid client count");
    Ok(clients)
}

fn with_echo<T>(server: TcpListener, test: impl FnOnce() -> Result<T>) -> Result<T> {
    let (stop, end) = tokio::sync::oneshot::channel();
    let echo = thread::spawn(move || {
        Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                tokio::select! {r=echo(server)=>r,_=end=>Ok(())}
            })
    });
    let result = test();
    let _ = stop.send(());
    echo.join().expect("echo service panic")?;
    result
}

fn p95(latencies: &mut [Duration]) -> Result<Duration> {
    ensure!(latencies.len() == 2048, "incomplete samples");
    Ok(percentile(latencies, 95))
}

fn percentile(latencies: &mut [Duration], percent: usize) -> Duration {
    let rank = (latencies.len() * percent).div_ceil(100) - 1;
    *latencies.select_nth_unstable(rank).1
}

fn worst_batch_p99(times: &mut [Duration]) -> Duration {
    times
        .chunks_mut(512)
        .map(|batch| percentile(batch, 99))
        .max()
        .unwrap_or_default()
}

fn initial_attempt_p99(batch: &[Duration], clients: usize) -> Duration {
    let mut first = [Duration::ZERO; 128];
    let per_client = batch.len() / clients;
    let extra = batch.len() % clients;
    for (n, t) in first[..clients].iter_mut().enumerate() {
        *t = batch[n * per_client + n.min(extra)];
    }
    percentile(&mut first[..clients], 99)
}

#[test]
fn first_attempts_follow_client_order_even_for_uneven_batches() {
    for clients in [1, 8, 37, 127, 128] {
        let mut batch = vec![];
        for n in 0..clients {
            for i in (n..512).step_by(clients) {
                batch.push(Duration::from_millis(if i == n { 17 } else { 1 }));
            }
        }
        let original = batch.clone();
        assert_eq!(
            initial_attempt_p99(&batch, clients),
            Duration::from_millis(17)
        );
        assert_eq!(batch, original);
    }
}

#[test]
fn one_stalled_wave_is_visible_even_when_the_aggregate_is_fast() {
    let mut times = vec![Duration::from_millis(1); 2048];
    times[1024..1032].fill(Duration::from_millis(22));
    assert_eq!(worst_batch_p99(&mut times), Duration::from_millis(22));
    assert_eq!(percentile(&mut times, 99), Duration::from_millis(1));
}

#[test]
fn percentiles_match_the_sorted_connection_times() -> Result<()> {
    let mut times: Vec<_> = (0..2048)
        .map(|i| Duration::from_nanos(i * 2971 % 1024))
        .collect();
    for n in [512, 1536, 2048] {
        let mut sample = times[..n].to_vec();
        let p95 = percentile(&mut sample, 95);
        let p99 = percentile(&mut sample, 99);
        sample.sort_unstable();
        assert_eq!(p95, sample[(95 * n).div_ceil(100) - 1]);
        assert_eq!(p99, sample[(99 * n).div_ceil(100) - 1]);
    }
    assert!(p95(&mut times[..512]).is_err());
    Ok(())
}

fn measure(
    server: TcpListener,
    open_client: impl Fn(usize) -> Result<TcpStream> + Sync,
) -> Result<(usize, Duration, Duration)> {
    let clients = client_count()?;
    let mut latencies = Vec::with_capacity(2048);
    let duration = with_echo(server, || {
        let start = Instant::now();
        for _ in 0..4 {
            run(&open_client, clients, &mut latencies)?;
        }
        Ok(start.elapsed())
    })?;
    println!(
        "initial_attempt_p99_ns={}",
        initial_attempt_p99(&latencies[..512], clients).as_nanos()
    );
    println!(
        "worst_batch_p99_ns={}",
        worst_batch_p99(&mut latencies).as_nanos()
    );
    let first = &mut latencies[..512];
    println!("first_p99_ns={}", percentile(first, 99).as_nanos());
    Ok((clients, duration / 4, p95(&mut latencies)?))
}

#[test]
#[ignore = "direct TCP control for the loopback connection benchmark"]
fn direct() -> Result<()> {
    let server = TcpListener::bind("127.0.0.1:0")?;
    let addr = server.local_addr()?;
    let (clients, batch, p95) = measure(server, |_| connect(addr))?;
    println!(
        "direct_ns={} connections=512 batches=4 workers={clients} p95_us={}",
        batch.as_nanos(),
        p95.as_micros()
    );
    Ok(())
}

#[test]
#[ignore = "explicit loopback benchmark"]
fn connections() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let names = prepare(dir.path(), addr)?;
    let server = TcpListener::bind("127.0.0.1:0")?;
    let mut worker = start(dir.path(), &listener, server.local_addr()?)?;
    drop(listener);
    let (clients, batch, p95) = measure(server, |i| open(addr, &names[i], i % 2 == 1))?;
    let rss = worker.rss()?;
    worker.stop()?;
    let cpu = child_cpu_us()?;
    let bytes = verified_log_size(dir.path(), 2048)?;
    println!(
        "batch_ns={} connections=512 batches=4 workers={clients} p95_us={} cpu_us={cpu} rss_bytes={rss} log_bytes={bytes}",
        batch.as_nanos(),
        p95.as_micros(),
    );
    Ok(())
}

fn child_cpu_us() -> Result<i64> {
    let mut stats = std::mem::MaybeUninit::<libc::rusage>::uninit();
    ensure!(
        unsafe { libc::getrusage(libc::RUSAGE_CHILDREN, stats.as_mut_ptr()) } == 0,
        "missing child usage"
    );
    let stats = unsafe { stats.assume_init() };
    let micros = |t: libc::timeval| t.tv_sec * 1_000_000 + i64::from(t.tv_usec);
    Ok(micros(stats.ru_utime) + micros(stats.ru_stime))
}

fn verified_log_size(dir: &Path, count: usize) -> Result<usize> {
    let log = fs::read_to_string(dir.join("service.log"))?;
    let mut events = vec![0u8; count];
    for line in log.lines() {
        let v: Value = serde_json::from_str(line)?;
        if v["event"] == "started" {
            continue;
        }
        let id = v["id"].as_u64().context("missing log id")?;
        ensure!((1..=count as u64).contains(&id), "unexpected connection id");
        let state = &mut events[id as usize - 1];
        let order = ["incoming", "route", "connected"];
        ensure!(
            order.get(*state as usize).copied()
                == Some(v["event"].as_str().context("missing event")?),
            "missing or duplicate event"
        );
        *state += 1;
    }
    ensure!(events.iter().all(|&n| n == 3), "incomplete connection log");
    Ok(log.len())
}

fn check_tunnel_capacity(soft: libc::rlim_t, count: usize) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let names = prepare(dir.path(), addr)?;
    let server = TcpListener::bind("127.0.0.1:0")?;
    let mut worker = start_with(
        dir.path(),
        &listener,
        server.local_addr()?,
        "SPLIT_BENCH_PROGRAM",
        Some(soft),
    )?;
    drop(listener);
    with_echo(server, || {
        for round in 0..4 {
            let mut held = Vec::with_capacity(count);
            for (i, name) in names.iter().take(count).enumerate() {
                held.push(
                    open(addr, name, i % 2 == 1)
                        .with_context(|| format!("round {round}, tunnel {}", i + 1))?,
                );
            }
            for mut stream in held {
                stream.write_all(&PAYLOAD)?;
                let mut reply = [0; 1024];
                stream.read_exact(&mut reply)?;
                ensure!(
                    reply == PAYLOAD && stream.read(&mut reply[..1])? == 0,
                    "held tunnel mismatch"
                );
            }
        }
        Ok(())
    })?;
    worker.stop()?;
    verified_log_size(dir.path(), count * 4)?;
    Ok(())
}

#[test]
fn low_inherited_soft_limit_allows_both_ends_of_each_tunnel() -> Result<()> {
    check_tunnel_capacity(64, 48)
}

#[test]
#[ignore = "requires a hard limit sufficient for 512 simultaneous tunnels"]
fn full_capacity_with_launchd_soft_limit() -> Result<()> {
    check_tunnel_capacity(256, 512)
}

#[test]
#[ignore = "interleaved comparison of two isolated loopback proxy workers"]
fn paired_connections() -> Result<()> {
    let clients = client_count()?;
    let server = TcpListener::bind("127.0.0.1:0")?;
    let mut sides = Vec::with_capacity(2);
    for var in ["SPLIT_BENCH_PROGRAM", "SPLIT_BENCH_COMPARE"] {
        let dir = tempfile::tempdir()?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let names = prepare(dir.path(), addr)?;
        let worker = start_with(dir.path(), &listener, server.local_addr()?, var, None)?;
        sides.push((dir, addr, names, worker));
    }
    ensure!(sides[0].2 == sides[1].2, "different connection targets");
    let mut samples = [Vec::with_capacity(2048), Vec::with_capacity(2048)];
    with_echo(server, || {
        for side in [0, 1, 1, 0, 1, 0, 0, 1] {
            let (_, addr, names, _) = &sides[side];
            let start = Instant::now();
            run(
                &|i| open(*addr, &names[i], i % 2 == 1),
                clients,
                &mut samples[side],
            )?;
            println!("side={side} elapsed_ns={}", start.elapsed().as_nanos());
        }
        Ok(())
    })?;
    let mut cpu = child_cpu_us()?;
    for (side, (dir, _, _, mut worker)) in sides.into_iter().enumerate() {
        let rss = worker.rss()?;
        let footprint = worker.footprint()?;
        worker.stop()?;
        let next = child_cpu_us()?;
        let times = &mut samples[side];
        ensure!(times.len() == 2048, "incomplete paired run");
        if env::var("SPLIT_BENCH_SAMPLES").as_deref() == Ok("1") {
            let nanos: Vec<_> = times.iter().map(Duration::as_nanos).collect();
            println!("samples_side={side} ns={}", serde_json::to_string(&nanos)?);
        }
        println!(
            "batch_side={side} initial_attempt_p99_ns={}",
            initial_attempt_p99(&times[..512], clients).as_nanos()
        );
        println!(
            "batch_side={side} worst_batch_p99_ns={}",
            worst_batch_p99(times).as_nanos()
        );
        let (first, rest) = times.split_at_mut(512);
        println!(
            "latency_side={side} first_p95_ns={} rest_p95_ns={} first_p99_ns={} rest_p99_ns={} p99_ns={}",
            percentile(first, 95).as_nanos(),
            percentile(rest, 95).as_nanos(),
            percentile(first, 99).as_nanos(),
            percentile(rest, 99).as_nanos(),
            percentile(times, 99).as_nanos()
        );
        println!(
            "side={side} workers={clients} p95_us={} cpu_us={} rss_bytes={rss} footprint={footprint} log_bytes={}",
            p95(times)?.as_micros(),
            next - cpu,
            verified_log_size(dir.path(), 2048)?
        );
        cpu = next;
    }
    Ok(())
}

pub fn tunnel_rounds() -> Result<usize> {
    let rounds = env::var("SPLIT_BENCH_ROUNDS").map_or(Ok(4), |s| s.parse::<usize>())?;
    ensure!((1..=600).contains(&rounds), "invalid round count");
    Ok(rounds)
}

#[test]
#[ignore = "bounded loopback test of idle and active tunnel memory"]
fn held_tunnels() -> Result<()> {
    let rounds = tunnel_rounds()?;
    let idle = env::var("SPLIT_BENCH_IDLE_SECONDS").map_or(Ok(0), |s| s.parse::<u64>())?;
    ensure!(
        idle == 0 || (rounds == 1 && idle <= 60),
        "idle sampling requires one round and at most 60 seconds"
    );
    let dir = tempfile::tempdir()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let names = prepare(dir.path(), addr)?;
    let server = TcpListener::bind("127.0.0.1:0")?;
    let mut worker = start(dir.path(), &listener, server.local_addr()?)?;
    drop(listener);
    let mut peers = Vec::with_capacity(128);
    let empty = worker.rss()?;
    for (i, name) in names.iter().take(128).enumerate() {
        let client = open(addr, name, i % 2 == 1)?;
        let peer = server.accept()?.0;
        peer.set_nodelay(true)?;
        peer.set_read_timeout(Some(Duration::from_secs(5)))?;
        peer.set_write_timeout(Some(Duration::from_secs(5)))?;
        peers.push((client, peer));
    }
    println!(
        "tunnels=128 idle_rss={empty} held_rss={} footprint={}",
        worker.rss()?,
        worker.footprint()?
    );
    let mut body = [0u8; 32768];
    let mut output = [0u8; 32768];
    let start = Instant::now();
    for n in 0..rounds {
        let at = Instant::now();
        for (i, (client, peer)) in peers.iter_mut().enumerate() {
            body.fill(i as u8);
            body[..8].copy_from_slice(&(n as u64).to_be_bytes());
            client.write_all(&body)?;
            peer.read_exact(&mut output)?;
            ensure!(output == body, "upload mismatch");
            output[8] ^= 255;
            peer.write_all(&output)?;
            client.read_exact(&mut output)?;
            body[8] ^= 255;
            ensure!(output == body, "download mismatch");
        }
        println!(
            "round={n} transfer_us={} rss_bytes={}",
            at.elapsed().as_micros(),
            worker.rss()?
        );
        if rounds > 4 {
            thread::sleep(Duration::from_secs((n + 1) as u64).saturating_sub(start.elapsed()));
        }
    }
    for second in 1..=idle {
        thread::sleep(Duration::from_secs(1));
        println!(
            "idle_seconds={second} rss_bytes={} footprint={}",
            worker.rss()?,
            worker.footprint()?
        );
    }
    if idle > 0 {
        for (client, peer) in &peers {
            for side in [client, peer] {
                side.set_nonblocking(true)?;
                ensure!(
                    matches!(side.peek(&mut [0]), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
                    "idle socket closed or received unexpected data"
                );
            }
        }
    }
    drop(peers);
    worker.stop()
}
