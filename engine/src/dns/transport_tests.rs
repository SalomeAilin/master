use super::*;
use hickory_proto::rr::{Record, rdata::A};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering::SeqCst},
};
use tokio::{sync::Barrier, task::LocalSet};

fn fixture() -> Result<Rc<Outbound>> {
    Outbound::foreign(Egress {
        interface: "lo0".into(),
        dns: Dns {
            address: String::new(),
            server_name: "resolver.test".into(),
            hosts: HashMap::new(),
        },
    })
}

#[tokio::test]
#[ignore = "explicit proxy DNS cache hit benchmark"]
async fn cached_lookup() -> Result<()> {
    use std::hint::black_box;
    let resolver = fixture()?;
    let stats = crate::stats::Traffic::default();
    let meter = Some(stats.meter(crate::config::Line::Foreign));
    for count in [1, 2, 4, 8, 64] {
        let ips: Vec<_> = (1..=count).map(|i| Ipv4Addr::new(1, 1, 1, i)).collect();
        resolver.answers.borrow_mut().insert(
            "cached.test",
            Instant::now(),
            Duration::from_secs(300),
            Ips::checked(&ips)?,
        );
        assert_eq!(resolver.lookup("cached.test", meter).await?.as_slice(), ips);
        let start = Instant::now();
        for _ in 0..200_000 {
            black_box(resolver.lookup(black_box("cached.test"), meter).await?);
        }
        println!(
            "addresses={count} elapsed_ns={}",
            start.elapsed().as_nanos()
        );
    }
    Ok(())
}

async fn mock_dns(
    h2: bool,
    calls: Arc<AtomicUsize>,
    gate: Option<Arc<Barrier>>,
) -> Result<DnsChannel> {
    let (client, server) = tokio::io::duplex(65536);
    let service = hyper::service::service_fn(move |req: Request<Incoming>| {
        let gate = gate.clone();
        let calls = calls.clone();
        async move {
            ensure!(
                req.method() == hyper::Method::POST
                    && req.uri().path() == "/dns-query"
                    && req.headers()[header::CONTENT_TYPE] == DNS_TYPE,
                "wrong DNS request"
            );
            if h2 {
                ensure!(
                    req.version() == hyper::Version::HTTP_2
                        && req.uri().host() == Some("resolver.test")
                        && req.uri().scheme_str() == Some("https"),
                    "bad h2 authority"
                );
            } else {
                ensure!(
                    req.version() == hyper::Version::HTTP_11
                        && req.headers()[header::HOST] == "resolver.test",
                    "bad h1 host"
                );
            }
            let mut msg = decode(&req.into_body().collect().await?.to_bytes())?;
            let name = msg.queries()[0].name().clone();
            let n = calls.fetch_add(1, SeqCst);
            if name.to_ascii() == "stalled.test." {
                std::future::pending::<()>().await;
            }
            if let Some(gate) = gate {
                gate.wait().await;
            }
            let (ip, ttl) = match name.to_ascii().as_str() {
                "blocked.test." => (Ipv4Addr::LOCALHOST, 30),
                "zero.test." => (Ipv4Addr::new(8, 8, 8, 8), 0),
                "other.test." => (Ipv4Addr::new(1, 1, 1, 1), 30),
                _ => (Ipv4Addr::new(8, 8, 4, 4 + (n % 128) as u8), 30),
            };
            msg.set_message_type(MessageType::Response)
                .add_answer(Record::from_rdata(name, ttl, RData::A(A(ip))));
            Ok::<_, anyhow::Error>(
                Response::builder()
                    .header(header::CONTENT_TYPE, DNS_TYPE)
                    .body(Full::new(Bytes::from(msg.to_vec()?)))?,
            )
        }
    });
    spawn_local(async move {
        let io = TokioIo::new(server);
        if h2 {
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(io, service)
                .await;
        } else {
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .await;
        }
    });
    dns_channel(client, if h2 { Some(b"h2") } else { None }).await
}

#[tokio::test]
async fn cold_foreign_queries_share_setup_and_run_in_parallel() -> Result<()> {
    LocalSet::new()
        .run_until(async {
            let r = fixture()?;
            let opens = Cell::new(0);
            let calls = Arc::new(AtomicUsize::new(0));
            let gate = Arc::new(Barrier::new(2));
            let start = || {
                r.sessions.acquire("lo0", true, async |_, negotiate| {
                    assert!(negotiate);
                    opens.set(opens.get() + 1);
                    tokio::task::yield_now().await;
                    mock_dns(true, calls.clone(), Some(gate.clone())).await
                })
            };
            let (a, b) = tokio::try_join!(start(), start())?;
            assert_ne!(a.1, b.1);
            assert!(Rc::ptr_eq(&a.0.link, &b.0.link));
            assert_eq!(opens.get(), 1);
            let stats = crate::stats::Traffic::default();
            let meter = Some(stats.meter(crate::config::Line::Foreign));
            let (x, y, z) = timeout(Duration::from_secs(2), async {
                tokio::try_join!(
                    r.lookup("one.test", meter),
                    r.lookup("other.test", meter),
                    r.lookup("one.test", meter)
                )
            })
            .await??;
            assert_eq!(x, z);
            assert_ne!(x, y);
            assert_eq!(y.as_slice(), [Ipv4Addr::new(1, 1, 1, 1)]);
            assert_eq!(calls.load(SeqCst), 2);
            assert!(r.flights.is_empty());
            assert_eq!(r.lookup("one.test", meter).await?, x);
            assert_eq!(calls.load(SeqCst), 2);
            let counts = stats.snapshot(crate::config::Line::Foreign);
            assert_eq!(
                counts["dns_cache"],
                serde_json::json!({"hits":1, "total":4, "percent":25.0})
            );
            assert_eq!(
                counts["doh_reuse"],
                serde_json::json!({"hits":2, "total":2, "percent":100.0})
            );
            Ok(())
        })
        .await
}

#[tokio::test]
async fn http1_fallback_is_exclusive_and_never_uses_a_closed_stream() -> Result<()> {
    LocalSet::new()
        .run_until(async {
            let r = fixture()?;
            let calls = Arc::new(AtomicUsize::new(0));
            let (s, cached) = r
                .sessions
                .acquire("lo0", true, async |_, negotiate| {
                    assert!(negotiate);
                    mock_dns(false, calls.clone(), None).await
                })
                .await?;
            assert!(!cached && r.sessions.idle.borrow().is_empty());
            r.sessions.finish(s);
            r.lookup("first.test", None).await?;
            r.lookup("other.test", None).await?;
            assert_eq!(calls.load(SeqCst), 2);
            let d = &r.sessions;
            d.idle.borrow_mut().last_mut().unwrap().used = Instant::now() - REUSE;
            let (s, reused) = d
                .acquire("lo0", true, async |_, negotiate| {
                    assert!(!negotiate);
                    mock_dns(false, calls.clone(), None).await
                })
                .await?;
            assert!(!reused && d.idle.borrow().is_empty());
            drop(s);
            let (client, server) = tokio::io::duplex(512);
            let closed = dns_channel(client, Some(b"http/1.1")).await?;
            drop(server);
            tokio::task::yield_now().await;
            d.idle.borrow_mut().push(Session {
                link: Rc::new(Interface::read("lo0")?),
                used: Instant::now(),
                channel: closed,
            });
            assert!(d.take(&Interface::read("lo0")?).is_none());
            assert!(
                dns_channel(tokio::io::duplex(128).0, Some(b"unknown"))
                    .await
                    .is_err()
            );
            Ok(())
        })
        .await
}

async fn prime(r: &Outbound, gate: Option<Arc<Barrier>>) -> Result<Arc<AtomicUsize>> {
    let count = Arc::new(AtomicUsize::new(0));
    let (_, reused) = r
        .sessions
        .acquire("lo0", true, async |_, _| {
            mock_dns(true, count.clone(), gate).await
        })
        .await?;
    assert!(!reused);
    Ok(count)
}

#[tokio::test]
async fn h1_bursts_reuse_exclusive_slots_but_h2_takes_precedence() -> Result<()> {
    LocalSet::new()
        .run_until(async {
            let sessions = Sessions::default();
            let calls = Arc::new(AtomicUsize::new(0));
            let opens = Cell::new(0);
            let mut batch = Vec::new();
            for size in [10, 8] {
                for _ in 0..size {
                    let (s, reused) = sessions
                        .acquire("lo0", true, async |_, _| {
                            opens.set(opens.get() + 1);
                            mock_dns(false, calls.clone(), None).await
                        })
                        .await?;
                    assert_eq!(reused, size == 8);
                    batch.push(s);
                }
                for s in batch.drain(..) {
                    sessions.finish(s)
                }
                assert_eq!(sessions.idle.borrow().len(), 8);
            }
            assert_eq!(opens.get(), 10);
            let late = sessions.take(&Interface::read("lo0")?).unwrap();
            sessions.idle.borrow_mut().clear();
            sessions.single_until.set(None);
            let (fresh, _) = sessions
                .acquire("lo0", true, async |_, _| {
                    mock_dns(true, calls.clone(), None).await
                })
                .await?;
            sessions.finish(late);
            let id = sessions.take(&Interface::read("lo0")?).unwrap();
            assert!(Rc::ptr_eq(&id.link, &fresh.link));
            assert!(id.shared().is_some());
            Ok(())
        })
        .await
}

#[tokio::test]
async fn warm_h2_with_an_active_query_is_not_idle() -> Result<()> {
    LocalSet::new()
        .run_until(timeout(Duration::from_secs(2), async {
            let r = fixture()?;
            let gate = Arc::new(Barrier::new(2));
            let calls = prime(&r, Some(gate.clone())).await?;
            let link = Interface::read("lo0")?;
            let (answer, check) = tokio::join!(r.lookup("flight.test", None), async {
                while calls.load(SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
                r.sessions.idle.borrow_mut()[0].used = Instant::now() - REUSE;
                let (_, reused) = r
                    .sessions
                    .acquire("lo0", true, async |_, _| {
                        mock_dns(true, calls.clone(), None).await
                    })
                    .await?;
                gate.wait().await;
                Ok::<_, anyhow::Error>(reused)
            });
            answer?;
            assert!(check?);
            assert_eq!(calls.load(SeqCst), 1);
            r.sessions.idle.borrow_mut()[0].used = Instant::now() - REUSE;
            assert!(r.sessions.take(&link).is_none());
            Ok::<_, anyhow::Error>(())
        }))
        .await?
}

#[tokio::test]
async fn one_timed_out_query_keeps_a_shared_connection_that_made_progress() -> Result<()> {
    LocalSet::new()
        .run_until(async {
            let r = fixture()?;
            let calls = prime(&r, None).await?;
            let before = r.sessions.take(&Interface::read("lo0")?).unwrap();
            let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
            let (slow, live) = tokio::join!(
                r.query("stalled.test", None, deadline),
                timeout(Duration::from_secs(1), async {
                    while calls.load(SeqCst) == 0 {
                        tokio::task::yield_now().await;
                    }
                    r.lookup("alive.test", None).await
                })
            );
            assert!(slow.unwrap_err().is::<tokio::time::error::Elapsed>());
            live??;
            let new = r.sessions.take(&Interface::read("lo0")?).unwrap();
            assert!(Rc::ptr_eq(&new.link, &before.link));
            r.lookup("next.test", None).await?;
            assert_eq!(calls.load(SeqCst), 3);
            Ok(())
        })
        .await
}

#[tokio::test]
async fn regular_visits_refresh_once_on_the_existing_channel_before_the_next_miss() -> Result<()> {
    LocalSet::new()
        .run_until(timeout(Duration::from_secs(2), async {
            let r = fixture()?;
            let count = prime(&r, None).await?;
            let now = Instant::now();
            let sec = Duration::from_secs;
            let name = "periodic.test";
            let original = Ips::One(Ipv4Addr::new(9, 9, 9, 9));
            {
                let mut cache = r.answers.borrow_mut();
                cache.insert(name, now - sec(54), sec(60), original.clone());
                for ago in [18, 9] {
                    assert!(cache.get(name, now - sec(ago)).unwrap().1.is_none());
                }
            }
            let stats = crate::stats::Traffic::default();
            let meter = Some(stats.meter(crate::config::Line::Foreign));
            assert_eq!(r.lookup(name, meter).await?, original);
            assert_eq!(r.lookup(name, meter).await?, original);
            while count.load(SeqCst) == 0 || !r.flights.is_empty() {
                tokio::task::yield_now().await;
            }
            assert_eq!(count.load(SeqCst), 1);
            let counts = stats.snapshot(crate::config::Line::Foreign);
            assert_eq!(
                counts["dns_cache"],
                serde_json::json!({"hits":2,"total":2,"percent":100.0})
            );
            assert_eq!(counts["doh_reuse"]["total"], 0);
            let mut cache = r.answers.borrow_mut();
            assert_eq!(
                cache.get(name, now + sec(9)).unwrap().0.as_slice(),
                [Ipv4Addr::new(8, 8, 4, 4)]
            );
            assert!(cache.get(name, now + sec(35)).is_none());
            Ok::<_, anyhow::Error>(())
        }))
        .await?
}

#[tokio::test]
async fn refresh_only_on_hot_hits_and_never_extend_invalid_answers() -> Result<()> {
    LocalSet::new()
        .run_until(async {
            let old = Ipv4Addr::new(9, 9, 9, 9);
            for name in ["hot.test", "blocked.test", "zero.test"] {
                let r = fixture()?;
                let count = prime(&r, None).await?;
                let now = Instant::now();
                let ttl = Duration::from_secs(30);
                let until = now + Duration::from_secs(2);
                for h in [name, "second.test"] {
                    r.answers
                        .borrow_mut()
                        .insert(h, until - ttl, ttl, Ips::One(old));
                }
                assert_eq!(r.lookup(name, None).await?.as_slice(), [old]);
                assert!(r.last_refresh.get().is_none());
                for h in [name, name, "second.test", "second.test"] {
                    assert_eq!(r.lookup(h, None).await?.as_slice(), [old]);
                }
                timeout(Duration::from_secs(1), async {
                    while count.load(SeqCst) == 0 || !r.flights.is_empty() {
                        tokio::task::yield_now().await
                    }
                })
                .await?;
                assert_eq!(count.load(SeqCst), 1);
                let mut cache = r.answers.borrow_mut();
                assert_eq!(cache.get("second.test", now).unwrap().0.as_slice(), [old]);
                match name {
                    "blocked.test" => {
                        assert_eq!(cache.get(name, now).unwrap().0.as_slice(), [old]);
                        assert!(cache.get(name, until).is_none());
                    }
                    "zero.test" => assert!(cache.get(name, now).is_none()),
                    _ => assert_eq!(
                        cache.get(name, until).unwrap().0.as_slice(),
                        [Ipv4Addr::new(8, 8, 4, 4)]
                    ),
                }
                assert_eq!(cache.entries.len(), cache.expiry.len());
            }
            Ok(())
        })
        .await
}

#[tokio::test]
async fn expired_entries_short_ttls_and_absent_sessions_never_start_a_refresh() -> Result<()> {
    let r = fixture()?;
    let now = Instant::now();
    let ip = Ipv4Addr::new(9, 9, 9, 9);
    {
        let mut cache = r.answers.borrow_mut();
        cache.insert("short.test", now, Duration::from_secs(2), Ips::One(ip));
        for _ in 0..3 {
            assert!(cache.get("short.test", now).unwrap().1.is_none());
        }
        assert!(
            cache
                .get("short.test", now + Duration::from_secs(2))
                .is_none()
        );
        cache.insert(
            "hot.test",
            now - Duration::from_secs(28),
            Duration::from_secs(30),
            Ips::One(ip),
        );
    }
    for _ in 0..3 {
        assert_eq!(r.lookup("hot.test", None).await?.as_slice(), [ip]);
    }
    assert!(r.last_refresh.get().is_none() && r.flights.is_empty());
    Ok(())
}

#[tokio::test]
async fn failed_session_cannot_discard_its_replacement() -> Result<()> {
    LocalSet::new()
        .run_until(async {
            let r = fixture()?;
            let gate = Arc::new(Barrier::new(2));
            let _ = prime(&r, Some(gate)).await?;
            let old = r.sessions.idle.borrow().last().unwrap().shared().unwrap();
            let deadline = tokio::time::Instant::now() + Duration::from_millis(40);
            let e = r.query("timeout.test", None, deadline).await.unwrap_err();
            assert!(e.is::<tokio::time::error::Elapsed>());
            assert!(r.sessions.idle.borrow().is_empty());
            let count = prime(&r, None).await?;
            r.sessions.discard(&old);
            assert!(r.lookup("other.test", None).await.is_ok());
            assert_eq!(count.load(SeqCst), 1);
            assert!(r.sessions.take(&Interface::read("lo0")?).is_some());
            Ok(())
        })
        .await
}

#[tokio::test]
async fn cancelled_handshake_releases_the_gate_and_expired_hits_join_refresh() -> Result<()> {
    LocalSet::new()
        .run_until(async {
            let r = fixture()?;
            let pending = r
                .sessions
                .acquire("lo0", true, async |_, _| std::future::pending().await);
            assert!(timeout(Duration::from_millis(30), pending).await.is_err());
            assert!(r.sessions.opening.try_lock().is_ok());
            let gate = Arc::new(Barrier::new(2));
            let count = prime(&r, Some(gate.clone())).await?;
            let ip = Ipv4Addr::new(9, 9, 9, 9);
            let name = "warm.test";
            r.answers.borrow_mut().insert(
                name,
                Instant::now() - Duration::from_secs(28),
                Duration::from_secs(30),
                Ips::One(ip),
            );
            for _ in 0..2 {
                assert_eq!(r.lookup(name, None).await?.as_slice(), [ip]);
            }
            timeout(Duration::from_secs(2), async {
                while count.load(SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
                r.answers.borrow_mut().remove(name);
                let (reply, _) = tokio::join!(biased;r.lookup(name,None),gate.wait());
                assert_eq!(reply?.as_slice(), [Ipv4Addr::new(8, 8, 4, 4)]);
                assert_eq!(count.load(SeqCst), 1);
                Ok::<_, anyhow::Error>(())
            })
            .await??;
            Ok(())
        })
        .await
}
