//! Isolated proxy benchmark. Use the same client binary for both revisions.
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
impl Drop for Worker {
    fn drop(&mut self) {
        if self.0.try_wait().is_ok_and(|s| s.is_none()) {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

fn start(dir: &Path, listener: &TcpListener, echo: SocketAddr) -> Result<Worker> {
    use std::os::unix::net::UnixStream;
    let (mut ready, notify) = UnixStream::pair()?;
    ready.set_read_timeout(Some(Duration::from_secs(6)))?;
    let binary = env::var_os("SPLIT_BENCH_PROGRAM")
        .map(PathBuf::from)
        .unwrap_or(env::current_exe()?);
    ensure!(binary.is_absolute(), "test executable must be absolute");
    let mut cmd = Command::new(binary);
    cmd.env("SPLIT_BENCH_ROOT", dir)
        .env("SPLIT_BENCH_ECHO", echo.to_string())
        .args(["--exact", "--ignored", "--nocapture", "tests::batch_worker"]);
    // Duplicate above both destinations before fork. The child only calls dup2.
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

fn open(addr: SocketAddr, name: &str, socks: bool) -> Result<TcpStream> {
    let limit = Duration::from_secs(5);
    let mut stream = TcpStream::connect_timeout(&addr, limit)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(limit))?;
    stream.set_write_timeout(Some(limit))?;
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

fn run(addr: SocketAddr, names: &[String]) -> Result<()> {
    thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|n| {
                scope.spawn(move || -> Result<()> {
                    for i in (n..512).step_by(8) {
                        let mut client = open(addr, &names[i], i % 2 == 1)?;
                        client.write_all(&PAYLOAD)?;
                        let mut reply = [0; 1024];
                        client.read_exact(&mut reply)?;
                        ensure!(
                            reply == PAYLOAD && client.read(&mut reply[..1])? == 0,
                            "echo mismatch"
                        );
                    }
                    Ok(())
                })
            })
            .collect();
        for w in workers {
            w.join().expect("benchmark client panic")?;
        }
        Ok(())
    })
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
    let (stop, end) = tokio::sync::oneshot::channel();
    let echo = thread::spawn(move || {
        Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                tokio::select! {r=echo(server)=>r,_=end=>Ok(())}
            })
    });
    let start = Instant::now();
    for _ in 0..4 {
        run(addr, &names)?;
    }
    let duration = start.elapsed();
    let _ = stop.send(());
    echo.join().expect("echo service panic")?;
    // This is our own unreaped subprocess, which installed its signal handler
    // before acknowledging startup. The worker has a separate 90 second limit.
    unsafe {
        libc::kill(worker.0.id() as i32, libc::SIGINT);
    }
    ensure!(worker.0.wait()?.success(), "proxy test worker failed");
    let log = fs::read_to_string(dir.path().join("service.log"))?;
    for event in ["incoming", "route", "connected"] {
        ensure!(
            log.matches(&format!("\"event\":\"{event}\"")).count() == 2048,
            "incomplete {event} log"
        );
    }
    println!(
        "batch_ns={} connections=512 batches=4",
        duration.as_nanos() / 4
    );
    Ok(())
}
