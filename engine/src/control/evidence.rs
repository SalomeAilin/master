use super::*;
use service::Launch;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
};
use tokio_native_tls::{TlsConnector, native_tls};

pub(super) async fn connect(stream: &mut TcpStream, host: &str, port: u16) -> Result<()> {
    ensure!(!host.contains(['\r', '\n']), "invalid CONNECT authority");
    stream
        .write_all(
            format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n").as_bytes(),
        )
        .await?;
    let mut header = Vec::with_capacity(128);
    loop {
        ensure!(header.len() < 16384, "oversized CONNECT response");
        header.push(stream.read_u8().await?);
        if header.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    ensure!(
        header.starts_with(b"HTTP/1.1 200 ") || header.starts_with(b"HTTP/1.0 200 "),
        "proxy refused CONNECT"
    );
    Ok(())
}
fn engine(h: &dyn Host) -> Result<String> {
    let p = Launch::read(h, PROXY_LABEL)?.context("proxy not loaded")?;
    ensure!(
        p.pid > 0
            && p.state == "running"
            && p.program == BIN
            && p.args.len() >= 4
            && p.args[..2] == [BIN, "run"]
            && p.args[p.args.len() - 2..] == ["-c", PROXY],
        "missing verified proxy process"
    );
    Ok(p.pid.to_string())
}
fn socket(s: &str) -> bool {
    s.split_once("->").is_some_and(|(l, r)| {
        l.parse::<SocketAddrV4>()
            .is_ok_and(|x| !x.ip().is_loopback())
            && r.parse::<SocketAddrV4>()
                .is_ok_and(|x| x.port() == 443 && !x.ip().is_loopback())
    })
}
fn table(raw: &str, pid: &str) -> HashSet<String> {
    let marker = format!(":{pid}");
    let normalize = |v: &str| {
        v.rsplit_once('.')
            .map(|(ip, p)| format!("{ip}:{p}"))
            .unwrap_or_default()
    };
    raw.lines()
        .filter_map(|s| {
            let c: Vec<_> = s.split_whitespace().collect();
            if c.len() < 11
                || c[0] != "tcp4"
                || c[5] != "ESTABLISHED"
                || !c[6..].iter().any(|f| f.ends_with(&marker))
            {
                return None;
            }
            let pair = format!("{}->{}", normalize(c[3]), normalize(c[4]));
            socket(&pair).then_some(pair)
        })
        .collect()
}
fn sockets(h: &dyn Host, pid: &str) -> Result<HashSet<String>> {
    let raw = h.run(&["/usr/sbin/netstat", "-anv", "-p", "tcp"])?;
    if raw.contains("Proto") {
        return Ok(table(&raw, pid));
    }
    let r = h.exec(
        &[
            "/usr/sbin/lsof",
            "-nP",
            "-a",
            "-p",
            pid,
            "-iTCP",
            "-sTCP:ESTABLISHED",
            "-F",
            "n",
        ],
        10,
    )?;
    ensure!(
        r.code == 0 || (r.code == 1 && uid() == 0 && r.err.is_empty()),
        "cannot inspect engine sockets"
    );
    let pairs: HashSet<_> = r
        .out
        .lines()
        .filter_map(|s| s.strip_prefix('n'))
        .filter(|s| socket(s))
        .map(str::to_owned)
        .collect();
    ensure!(
        uid() == 0 || !pairs.is_empty(),
        "filtered socket table requires administrator privileges"
    );
    Ok(pairs)
}

#[derive(Default)]
struct Match {
    log: Vec<Value>,
    exact: HashSet<String>,
}
fn correlate(raw: &[u8], port: u16, target: &str, start: OffsetDateTime, wired: bool) -> Match {
    let mut found = Match::default();
    let from = format!("127.0.0.1:{port}");
    let mut id = None;
    let mut routed = false;
    for line in raw.split(|&b| b == b'\n') {
        let Ok(v) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        if v["time"]
            .as_str()
            .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
            .is_none_or(|t| t < start)
        {
            continue;
        }
        let current = v["id"].as_u64().filter(|&n| n > 0);
        match v["event"].as_str() {
            Some("started") => {
                found = Match::default();
                id = None;
                routed = false;
            }
            Some("incoming")
                if v["from"] == from
                    && current.is_some_and(|n| (n > crate::proxy::WIRED_ID) == wired) =>
            {
                found = Match::default();
                id = current;
                routed = false;
            }
            _ if id.is_none() || id != current => continue,
            Some("route") => {
                routed = v["target"] == target;
                if routed {
                    found.log.push(v);
                }
            }
            Some("connected") if routed => {
                if let (Some(l), Some(r)) = (v["source"].as_str(), v["destination"].as_str()) {
                    let pair = format!("{l}->{r}");
                    if socket(&pair) {
                        found.exact.insert(pair);
                    }
                }
                found.log.push(v);
            }
            _ => {}
        }
    }
    found
}
fn attempt(
    mac: &Mac,
    pid: &str,
    host: &str,
    wired: Option<(SocketAddrV4, &Path, &str)>,
) -> Result<Value> {
    let (endpoint, log, owner) = match wired {
        Some((addr, file, _)) => (addr, file, Some((0o600, NOBODY))),
        None => (
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17890),
            Path::new(PROXY_LOG),
            None,
        ),
    };
    let before = sockets(mac, pid)?;
    let start = OffsetDateTime::now_utc();
    let clock = Instant::now();
    let (port, mut tls) = mac.runtime()?.block_on(async {
        timeout(Duration::from_secs(30), async {
            let mut conn = TcpStream::connect(endpoint).await?;
            let port = conn.local_addr()?.port();
            connect(&mut conn, host, 443).await?;
            let tls = TlsConnector::from(native_tls::TlsConnector::new()?)
                .connect(host, conn)
                .await?;
            Ok::<_, anyhow::Error>((port, tls))
        })
        .await
    })??;
    let after = sockets(mac, pid)?;
    let status=mac.runtime()?.block_on(async{
        timeout(Duration::from_secs(10),async{
            tls.write_all(format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: network-split-verification/1\r\n\r\n").as_bytes()).await?;
            let mut line=String::new();
            BufReader::new(tls.take(8192)).read_line(&mut line).await?;
            ensure!(line.starts_with("HTTP/")&&line.ends_with('\n'),"invalid response");
            Ok::<_,anyhow::Error>(line)
        }).await
    })??;
    let elapsed = clock.elapsed().as_secs_f64();
    let mut pairs: Vec<_> = after.difference(&before).collect();
    pairs.sort_unstable();
    let matched = correlate(
        &load(log, 32 << 20, owner).unwrap_or_default(),
        port,
        &format!("{host}:443"),
        start,
        wired.is_some(),
    );
    let attr = if matched.exact.is_empty() {
        "unverified; missing matching proxy connection log"
    } else {
        pairs.retain(|s| matched.exact.contains(*s));
        if pairs.len() == 1 && matched.exact.len() == 1 {
            "unique"
        } else {
            "ambiguous; do not treat candidates as exact attribution"
        }
    };
    if let Some((_, _, iface)) = wired {
        ensure!(
            attr == "unique",
            "wired probe socket could not be attributed"
        );
        let [route, connected] = matched.log.as_slice() else {
            bail!("incomplete wired probe log")
        };
        ensure!(
            route["interface"] == iface
                && route["outbound"] == "domestic"
                && connected["outbound"] == "domestic"
                && connected["reused"] == false,
            "wired probe used an unexpected outbound"
        );
        let source: SocketAddrV4 = connected["source"]
            .as_str()
            .context("missing wired source")?
            .parse()?;
        ensure!(
            crate::net::Interface::read(iface)?.has_address(*source.ip()),
            "wired probe source address mismatch"
        );
    }
    Ok(
        json!({"host":host,"certificate_verified":true,"status":status.trim(),"seconds_to_response_headers_including_socket_inspection":elapsed,"outbound_log":matched.log,"new_external_tcp_sockets":pairs,"socket_attribution":attr}),
    )
}
pub(super) fn verify_wired(
    mac: &Mac,
    pid: u32,
    endpoint: SocketAddrV4,
    log: &Path,
    iface: &str,
) -> Result<()> {
    ensure!(
        *endpoint.ip() == Ipv4Addr::LOCALHOST && pid > 0,
        "invalid wired probe"
    );
    attempt(
        mac,
        &pid.to_string(),
        "pan.baidu.com",
        Some((endpoint, log, iface)),
    )?;
    println!("Baidu HTTPS probe matched the wired listener, source address and proxy socket");
    Ok(())
}

pub(super) fn run(mac: &Mac, args: &[String]) -> Result<()> {
    ensure!(
        command_args(args, &["-output"], &[])?.is_empty(),
        "unexpected evidence arguments"
    );
    let pid = engine(mac)?;
    let time = stamp();
    let mut probes = vec![];
    let mut all = true;
    for host in ["www.douyin.com", "www.csdn.net", "github.com"] {
        let mut attempts = vec![];
        for _ in 0..3 {
            running()?;
            attempts.push(attempt(mac, &pid, host, None).with_context(|| host)?);
            if attempts.last().unwrap()["socket_attribution"] == "unique" {
                break;
            }
        }
        all &= attempts.last().unwrap()["socket_attribution"] == "unique";
        probes.push(json!({"host":host,"attempts":attempts}));
    }
    ensure!(
        engine(mac)? == pid,
        "production proxy restarted during sampling"
    );
    let mut data = serde_json::to_vec_pretty(
        &json!({"time":time,"engine_pid":pid,"probes":probes,"engine_log_correlated":all,
        "limitations":["A short live sample cannot establish video playback quality","Concurrent connections can make attribution ambiguous"]}),
    )?;
    data.push(b'\n');
    if let Some(path) = flag(args, "-output") {
        atomic(path, &data, 0o600, true)?;
    }
    io::stdout().write_all(&data)?;
    Ok(())
}

#[test]
fn isolate_parallel_connections() {
    let raw = "tcp4 0 0 10.0.0.2.36 1.1.1.1.443 ESTABLISHED 0 0 proc:421 0 0\ntcp4 0 0 10.0.0.2.33 1.1.1.1.443 ESTABLISHED 0 0 proc:42 0 0";
    let pairs = table(raw, "42");
    assert_eq!(pairs.len(), 1);
    let mut rows = String::new();
    for mut v in [
        json!({"id":1,"event":"incoming","from":"127.0.0.1:4"}),
        json!({"id":2,"event":"incoming","from":"127.0.0.1:5"}),
        json!({"id":crate::proxy::WIRED_ID+1,"event":"incoming","from":"127.0.0.1:4"}),
        json!({"id":crate::proxy::WIRED_ID+1,"event":"route","target":"a:443"}),
        json!({"id":crate::proxy::WIRED_ID+1,"event":"connected","source":"10.0.0.2:37","destination":"1.1.1.1:443"}),
        json!({"id":1,"event":"route","target":"a:443"}),
        json!({"id":2,"event":"connected","source":"10.0.0.2:36","destination":"1.1.1.1:443"}),
        json!({"id":1,"event":"connected","source":"10.0.0.2:33","destination":"1.1.1.1:443"}),
    ] {
        v["time"] = stamp().into();
        rows += &format!("{v}\n");
    }
    let grab =
        |s: &str, host| correlate(s.as_bytes(), 4, host, OffsetDateTime::UNIX_EPOCH, false).exact;
    assert_eq!(grab(&rows, "a:443"), pairs);
    let wired = correlate(
        rows.as_bytes(),
        4,
        "a:443",
        OffsetDateTime::UNIX_EPOCH,
        true,
    );
    assert_eq!(
        wired.exact,
        HashSet::from(["10.0.0.2:37->1.1.1.1:443".into()])
    );
    assert!(grab(&rows, "b:443").is_empty());
    rows += &json!({"event":"started","time":stamp()}).to_string();
    assert!(grab(&rows, "a:443").is_empty());
}
