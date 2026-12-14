use super::*;
use crate::{config::Line, proxy::Engine};
use serde_json::json;
use std::{
    collections::HashMap,
    fs,
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::spawn_local,
    time::timeout,
};

pub(super) fn fixture(root: &std::path::Path) -> Result<(Config, Rules, Rc<Log>)> {
    let mut sources = vec![];
    for kind in ["domestic", "foreign", "china"] {
        let seed = root.join(format!("{kind}.json"));
        let set = if kind == "china" {
            json!({"ip_cidr":["223.5.5.0/24","2001:db8::/32"]})
        } else {
            json!({"domain_suffix":[format!("listed-{kind}.test")]})
        };
        fs::write(&seed, json!({"version":2,"rules":[set]}).to_string())?;
        sources.push(
            json!({"kind":kind,"url":"http://127.0.0.1:1/disabled","seed":seed,"interval":"1h"}),
        );
    }
    let path = root.join("config.json");
    fs::write(
        &path,
        json!({
            "version":1,"listen":"127.0.0.1:12345","cache_directory":root.join("cache"),
            "domestic":{"interface":"cn-fixture","dns":{"hosts":{
                "mixed.test":["223.5.5.6","1.1.1.1","223.5.5.5"],"remote.test":["1.1.1.1"],
                "video.local.test":["1.1.1.1"],"bad.test":["223.5.5.5","127.0.0.1"]}}},
            "foreign":{"interface":"other-fixture","dns":{"hosts":{
                "remote.test":["8.8.8.8"],"protected.local.test":["223.5.5.5"]}}},
            "protected_foreign":{"domain_suffix":["protected.local.test"]},
            "local_domestic":{"domain_suffix":["local.test"]},"rule_sources":sources
        })
        .to_string(),
    )?;
    let mut c = Config::load(&path)?;
    let rules = Rules::new(&mut c, &path)?;
    let log = Log::new(Some(root.join("test.log")), 1024 * 1024, 1)?;
    Ok((c, rules, Rc::new(log)))
}

#[test]
fn check_rejects_listener_descriptor_and_invalid_targets() {
    assert!(
        parse(
            "check",
            ["-c", "unused", "-listen-fd", "4"]
                .map(String::from)
                .into_iter()
        )
        .is_err()
    );
    assert!(
        parse(
            "run",
            ["-c", "unused", "-listen-fd", "2"]
                .map(String::from)
                .into_iter()
        )
        .is_err()
    );
    for host in ["::1", "a..test", "-bad", "x:443", "a@b", "é"] {
        assert!(config::host(host).is_err());
    }
    for ip in [
        "127.0.0.1",
        "100.64.0.1",
        "198.18.2.3",
        "0.0.0.0",
        "224.0.0.2",
        "240.0.0.1",
        "192.168.2.3",
    ] {
        assert!(!config::public(ip.parse().unwrap()));
    }
}

#[tokio::test]
async fn routes_use_one_snapshot_and_repeat_foreign_lookup() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (c, rules, log) = fixture(root.path())?;
    let e = Engine::new(c, rules, log)?;
    assert_eq!(
        e.resolve(1, "PROTECTED.local.test.", 443).await?.line,
        Line::Foreign
    );
    assert_eq!(
        e.resolve(2, "video.local.test", 443).await?.line,
        Line::Domestic
    );
    let mixed = e.resolve(3, "mixed.test", 443).await?;
    assert_eq!(mixed.line, Line::Domestic);
    assert_eq!(
        mixed.ips.as_slice(),
        [Ipv4Addr::new(223, 5, 5, 6), Ipv4Addr::new(223, 5, 5, 5)]
    );
    let remote = e.resolve(4, "remote.test", 443).await?;
    assert_eq!(remote.line, Line::Foreign);
    assert_eq!(remote.ips.as_slice(), [Ipv4Addr::new(8, 8, 8, 8)]);
    assert!(e.resolve(5, "bad.test", 443).await.is_err());
    assert!(e.resolve(6, "missing.test", 443).await.is_err());
    assert!(e.resolve(7, "10.0.0.1", 443).await.is_err());
    assert!(e.connect(4, remote).await.is_err());
    Ok(())
}

#[test]
fn cache_rejects_symlinks_and_bad_replacements() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (_, mut rules, _) = fixture(root.path())?;
    let kind = config::Kind::Domestic;
    let good = br#"{"version":2,"rules":[{"domain":["mixed.test"]}]}"#;
    assert_eq!(rules.domain("mixed.test"), None);
    rules.apply(kind, good)?;
    assert_eq!(rules.domain("mixed.test"), Some(Line::Domestic));
    for bad in [
        b"invalid".as_slice(),
        br#"{"version":2,"rules":[{"ip_cidr":["1.0.0.0/8"]}]}"#,
    ] {
        assert!(rules.apply(kind, bad).is_err());
        assert_eq!(rules.domain("mixed.test"), Some(Line::Domestic));
    }
    assert_eq!(fs::read(root.path().join("cache/domestic.json"))?, good);
    let symlink = root.path().join("danger");
    std::os::unix::fs::symlink(root.path().join("test.log"), &symlink)?;
    assert!(Log::new(Some(symlink), 2048, 1).is_err());
    Ok(())
}

pub(super) async fn headers(s: &mut TcpStream) -> Result<String> {
    let mut data = Vec::new();
    while !data.ends_with(b"\r\n\r\n") {
        ensure!(data.len() < 65536, "unbounded header");
        data.push(s.read_u8().await?);
    }
    Ok(String::from_utf8(data)?)
}

async fn local_proxy(
    root: &std::path::Path,
    upstream: &TcpListener,
    limit: usize,
) -> Result<std::net::SocketAddr> {
    let (c, rules, log) = fixture(root)?;
    let mut e = Engine::new(c, rules, log)?;
    let std::net::SocketAddr::V4(addr) = upstream.local_addr()? else {
        unreachable!()
    };
    e.check_dial = Some(Box::new(move |p| {
        let want = if p.host == "remote.test" {
            Line::Foreign
        } else {
            Line::Domestic
        };
        assert_eq!(p.line, want);
        addr
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    spawn_local(Rc::new(e).accept(listener, limit));
    Ok(address)
}

#[tokio::test]
async fn a_full_listener_preserves_existing_clients_and_reuses_the_slot() -> Result<()> {
    LocalSet::new()
        .run_until(timeout(Duration::from_secs(4), async {
            let root = tempfile::tempdir()?;
            let (c, rules, log) = fixture(root.path())?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let engine = Rc::new(Engine::new(c, rules, log)?);
            let service = spawn_local(engine.accept(listener, 1));
            let greet = async || -> Result<TcpStream> {
                let mut stream = TcpStream::connect(addr).await?;
                stream.write_all(&[5, 1, 0]).await?;
                assert_eq!(stream.read_u16().await?, 0x0500);
                Ok(stream)
            };
            let mut first = greet().await?;
            let mut extra = Vec::new();
            for _ in 0..65 {
                extra.push(spawn_local(TcpStream::connect(addr)));
            }
            for stream in extra {
                assert_eq!(stream.await??.read(&mut [0]).await?, 0);
            }
            first.write_all(&[5, 2, 0, 1]).await?;
            assert_eq!(first.read_u16().await?, 0x0507);
            drop(greet().await?);
            service.abort();
            assert!(service.await.unwrap_err().is_cancelled());
            Ok(())
        }))
        .await?
}

#[tokio::test]
async fn partial_handshakes_do_not_block_a_complete_tunnel() -> Result<()> {
    partial_handshakes(8).await
}

#[tokio::test]
#[ignore = "requires enough descriptors for 128 simultaneous loopback clients"]
async fn one_ready_client_among_127_partial_handshakes() -> Result<()> {
    partial_handshakes(128).await
}

async fn partial_handshakes(limit: usize) -> Result<()> {
    LocalSet::new()
        .run_until(timeout(Duration::from_secs(5), async {
            let root = tempfile::tempdir()?;
            let upstream = TcpListener::bind("127.0.0.1:0").await?;
            let addr = local_proxy(root.path(), &upstream, limit).await?;
            let mut slow = Vec::new();
            for _ in 1..limit {
                let mut s = TcpStream::connect(addr).await?;
                s.write_all(b"CON").await?;
                slow.push(s);
            }
            let mut fast = TcpStream::connect(addr).await?;
            fast.write_all(b"\x05\x01\x00\x05\x01\x00\x03\x0bremote.test\x01\xbbx")
                .await?;
            let mut ack = [0; 12];
            fast.read_exact(&mut ack).await?;
            assert_eq!(ack[..6], [5, 0, 5, 0, 0, 1]);
            assert_eq!(upstream.accept().await?.0.read_u8().await?, b'x');
            for (i, mut s) in slow.into_iter().enumerate() {
                s.write_all(b"NECT mixed.test:443 HTTP/1.1\r\nHost: mixed.test:443\r\n\r\n")
                    .await?;
                assert!(headers(&mut s).await?.starts_with("HTTP/1.1 200"));
                let mut peer = upstream.accept().await?.0;
                peer.write_u8(i as u8).await?;
                assert_eq!(s.read_u8().await?, i as u8);
            }
            Ok(())
        }))
        .await?
}

#[tokio::test]
async fn connect_and_socks_preserve_early_payload_and_half_close() -> Result<()> {
    LocalSet::new()
        .run_until(timeout(Duration::from_secs(5), async {
            let root = tempfile::tempdir()?;
            let upstream = TcpListener::bind("127.0.0.1:0").await?;
            let address = local_proxy(root.path(), &upstream, 8).await?;
            for socks in [false, true] {
                let mut client = TcpStream::connect(address).await?;
                if socks {
                    client.write_all(b"\x05\x01\x00").await?;
                    assert_eq!(client.read_u16().await?, 0x0500);
                    client
                        .write_all(b"\x05\x01\x00\x03\x0bremote.test\x01\xbbhello")
                        .await?;
                    let mut ack = [0; 10];
                    client.read_exact(&mut ack).await?;
                    assert_eq!(ack[..4], [5, 0, 0, 1]);
                    assert_eq!(&ack[4..8], &[127, 0, 0, 1]);
                } else {
                    client
                        .write_all(b"CONNECT mixed.test:443 HTTP/1.1\r\n")
                        .await?;
                    client
                        .write_all(b"Host: mixed.test:443\r\n\r\nhello")
                        .await?;
                    assert!(headers(&mut client).await?.starts_with("HTTP/1.1 200"));
                }
                let (mut peer, _) = upstream.accept().await?;
                client.shutdown().await?;
                let mut req = Vec::new();
                peer.read_to_end(&mut req).await?;
                assert_eq!(&req, b"hello");
                let payload = vec![0x5a; 128 * 1024];
                peer.write_all(&payload).await?;
                peer.shutdown().await?;
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await?;
                assert_eq!(reply, payload);
            }
            Ok(())
        }))
        .await?
}

#[tokio::test]
async fn absolute_http_strips_proxy_headers_and_reuses_connection() -> Result<()> {
    LocalSet::new()
        .run_until(timeout(Duration::from_secs(5), async {
            let root = tempfile::tempdir()?;
            let upstream = TcpListener::bind("127.0.0.1:0").await?;
            let address = local_proxy(root.path(), &upstream, 8).await?;
            let mut client = TcpStream::connect(address).await?;
            let msg = concat!(
                "GET http://mixed.test/q?x HTTP/1.1\r\nHost: other.test\r\n",
                "Connection: X-Remove\r\nX-Remove: no\r\nProxy-Authorization: secret\r\n\r\n"
            )
            .as_bytes();
            client.write_all(msg).await?;
            let (mut peer, _) = upstream.accept().await?;
            for i in 0..2 {
                if i == 1 {
                    client.write_all(msg).await?;
                }
                let req = headers(&mut peer).await?.to_lowercase();
                assert!(req.starts_with("get /q?x http/1.1") && req.contains("host: mixed.test"));
                assert!(!req.contains("secret") && !req.contains("x-remove"));
                let reply =
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nProxy-Authenticate: test\r\n\r\nOK";
                peer.write_all(reply).await?;
                assert!(
                    !headers(&mut client)
                        .await?
                        .to_lowercase()
                        .contains("proxy-authenticate")
                );
                assert_eq!(client.read_u16().await?, 0x4f4b);
            }
            assert!(fs::read_to_string(root.path().join("test.log"))?.contains("\"reused\":true"));
            Ok(())
        }))
        .await?
}

#[test]
#[ignore]
fn batch_worker() -> Result<()> {
    proxy_runtime()?.block_on(run_batch_worker())
}

async fn run_batch_worker() -> Result<()> {
    let root = PathBuf::from(env::var("SPLIT_BENCH_ROOT")?);
    let path = root.join("input.json");
    let mut c = Config::load(&path)?;
    let rules = Rules::new(&mut c, &path)?;
    let expected: HashMap<String, Line> =
        serde_json::from_slice(&fs::read(root.join("expected.json"))?)?;
    let echo: SocketAddrV4 = env::var("SPLIT_BENCH_ECHO")?.parse()?;
    ensure!(
        echo.ip().is_loopback()
            && !c.domestic.dns.hosts.is_empty()
            && !c.foreign.dns.hosts.is_empty(),
        "invalid fixture"
    );
    let addr = c.listen;
    let log = Rc::new(Log::new(Some(root.join("service.log")), 2 << 20, 3)?);
    let mut e = Engine::new(c, rules, log.clone())?;
    e.check_dial = Some(Box::new(move |plan| {
        assert_eq!(expected.get(plan.host.as_ref()), Some(&plan.line));
        echo
    }));
    let listener = net::listener(addr, Some(3)).await?;
    let server = Rc::new(e).accept(listener, 512);
    let mut stop = signal(SignalKind::interrupt())?;
    let lifetime = Duration::from_secs((crate::batch::tunnel_rounds()? as u64 + 30).max(90));
    std::io::Write::write_all(
        &mut fs::OpenOptions::new().write(true).open("/dev/fd/4")?,
        &[1],
    )?;
    proxy_tasks(&log, async move {
        tokio::select! {
            r=server=>r,
            _=stop.recv()=>Ok(()),
            _=tokio::time::sleep(lifetime)=>bail!("benchmark did not stop"),
        }
    })
    .await?;
    eprintln!("proxy_record_groups={}", log.groups());
    Ok(())
}

#[tokio::test]
async fn inherited_listener_preserves_port_and_rejects_mismatch() -> Result<()> {
    use std::{net::TcpListener as StdListener, os::fd::IntoRawFd};
    let original = StdListener::bind("127.0.0.1:0")?;
    let std::net::SocketAddr::V4(addr) = original.local_addr()? else {
        unreachable!()
    };
    let another = StdListener::bind("127.0.0.1:0")?;
    let std::net::SocketAddr::V4(other) = another.local_addr()? else {
        unreachable!()
    };
    assert!(
        net::listener(other, Some(original.try_clone()?.into_raw_fd()))
            .await
            .is_err()
    );
    let inherited = net::listener(addr, Some(original.try_clone()?.into_raw_fd())).await?;
    drop(original);
    assert!(StdListener::bind(addr).is_err());
    let client = TcpStream::connect(addr).await?;
    let (_, peer) = inherited.accept().await?;
    assert_eq!(client.local_addr()?, peer);
    Ok(())
}

#[tokio::test]
async fn rejected_connect_can_be_followed_by_a_valid_request() -> Result<()> {
    LocalSet::new()
        .run_until(timeout(Duration::from_secs(4), async {
            let root = tempfile::tempdir()?;
            let upstream = TcpListener::bind("127.0.0.1:0").await?;
            let addr = local_proxy(root.path(), &upstream, 8).await?;
            let mut client = TcpStream::connect(addr).await?;
            client
                .write_all(b"CONNECT bad.test:443 HTTP/1.1\r\nHost: bad.test:443\r\n\r\n")
                .await?;
            let response = headers(&mut client).await?;
            assert!(response.starts_with("HTTP/1.1 502"));
            let mut body = vec![0; b"destination unavailable".len()];
            client.read_exact(&mut body).await?;
            client
                .write_all(b"CONNECT mixed.test:443 HTTP/1.1\r\nHost: mixed.test:443\r\n\r\n")
                .await?;
            assert!(headers(&mut client).await?.starts_with("HTTP/1.1 200"));
            let log = fs::read_to_string(root.path().join("test.log"))?;
            assert_eq!(log.matches("\"event\":\"route\"").count(), 1);
            assert_eq!(log.matches("\"event\":\"rejected\"").count(), 1);
            Ok(())
        }))
        .await?
}

#[tokio::test]
async fn websocket_upgrade_keeps_prefetched_bytes() -> Result<()> {
    LocalSet::new()
        .run_until(timeout(Duration::from_secs(4), async {
            let root = tempfile::tempdir()?;
            let upstream = TcpListener::bind("127.0.0.1:0").await?;
            let addr = local_proxy(root.path(), &upstream, 8).await?;
            let mut client = TcpStream::connect(addr).await?;
            let get = concat!(
                "GET http://mixed.test/chat HTTP/1.1\r\nHost: mixed.test\r\n",
                "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\nhi"
            );
            client.write_all(get.as_bytes()).await?;
            let (mut peer, _) = upstream.accept().await?;
            assert!(
                headers(&mut peer)
                    .await?
                    .to_lowercase()
                    .contains("upgrade: websocket")
            );
            let reply = concat!(
                "HTTP/1.1 101 Switching Protocols\r\n",
                "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\nok"
            );
            peer.write_all(reply.as_bytes()).await?;
            assert!(headers(&mut client).await?.starts_with("HTTP/1.1 101"));
            assert_eq!(client.read_u16().await?, 0x6f6b);
            assert_eq!(peer.read_u16().await?, 0x6869);
            Ok(())
        }))
        .await?
}
