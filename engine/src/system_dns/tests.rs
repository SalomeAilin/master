use super::super::tests::FIXTURE;
use super::*;
use hickory_proto::rr::rdata::{
    AAAA, CNAME, HTTPS, NULL, SOA, TXT,
    opt::EdnsOption,
    svcb::{IpHint, SVCB, SvcParamKey, SvcParamValue},
};
use std::{
    fs,
    net::{Ipv6Addr, SocketAddr},
    os::{
        fd::AsRawFd,
        unix::fs::{PermissionsExt, symlink},
    },
    sync::Arc,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::Mutex,
};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const PUBLIC: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const DOMESTIC: Ipv4Addr = Ipv4Addr::new(223, 5, 5, 5);

fn dns_pair(
    first: Option<std::net::TcpListener>,
) -> Result<(std::net::TcpListener, std::net::UdpSocket)> {
    let mut first = first;
    for _ in 0..16 {
        let tcp = match first.take() {
            Some(tcp) => tcp,
            None => std::net::TcpListener::bind((LOCAL, 0)).context("allocate TCP fixture")?,
        };
        match std::net::UdpSocket::bind(tcp.local_addr()?) {
            Ok(udp) => return Ok((tcp, udp)),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(e) => return Err(e).context("allocate UDP fixture"),
        }
    }
    bail!("no common loopback port for DNS test")
}

#[test]
fn dns_fixture_retries_an_occupied_udp_port() -> Result<()> {
    let (tcp, occupied) = dns_pair(None)?;
    let (tcp, udp) = dns_pair(Some(tcp))?;
    assert_ne!(udp.local_addr()?, occupied.local_addr()?);
    assert_eq!(tcp.local_addr()?, udp.local_addr()?);
    Ok(())
}

fn resolver() -> Result<Resolver> {
    let hosts = Hosts::read(
        &b"127.0.0.1 localhost local-alias\n127.0.0.1 localhost\n::1 localhost # comment\n"[..],
    )?;
    let p = Policy::parse(FIXTURE)?;
    Resolver::new(
        p,
        "no-wired-test-interface".into(),
        "no-wifi-test-interface".into(),
        hosts,
    )
}

fn question(name: &str, kind: RecordType) -> Message {
    let mut m = Message::new();
    m.set_id(4096)
        .set_recursion_desired(true)
        .add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    m
}

fn query(name: &str) -> Message {
    question(name, RecordType::A)
}
fn answer(q: &Message, ip: Ipv4Addr) -> Message {
    let mut m = reply(q, NoError);
    m.add_answer(Record::from_rdata(
        q.queries()[0].name().clone(),
        300,
        RData::A(A(ip)),
    ));
    m
}

fn check_input(data: &[u8]) -> Result<ResponseCode> {
    let wire::Input::Error(error) = wire::parse(data)? else {
        bail!("accepted invalid query")
    };
    Ok(decode(&error)?.response_code())
}

#[test]
fn flags_permissions_acl_and_socket_sets() -> Result<()> {
    let parse = |s: &str| Options::parse(s.split_whitespace().map(str::to_owned));
    let opts = parse("-policy /tmp/policy --wired-interface=left -wifi-interface right")?;
    assert_eq!(opts.wired, "left");
    for invalid in [
        "-policy rel -wired-interface a -wifi-interface b",
        "-policy /x -wifi-interface b",
        "-policy /x -policy /y -wired-interface a -wifi-interface b",
        "--unrelated",
    ] {
        assert!(parse(invalid).is_err());
    }
    assert!(
        Resolver::new(
            Policy::parse(FIXTURE)?,
            "same".into(),
            "same".into(),
            Hosts::default()
        )
        .is_err()
    );
    let nets = activation::networks()?;
    assert!(nets.allows((LOCAL, 1234).into()));
    let allowed = activation::Networks(vec![(0xc0000200, 0xffffff00)]);
    assert!(allowed.allows("192.0.2.200:13".parse()?));
    assert!(!allowed.allows("192.0.3.1:13".parse()?));
    assert!(!allowed.allows("[::1]:123".parse()?));
    let mut p = Policy::parse(FIXTURE)?;
    p.listen = vec![LOCAL];
    let (tcp, udp) = dns_pair(None)?;
    p.port = udp.local_addr()?.port();
    assert!(
        activation::listeners(
            &p,
            vec![tcp.try_clone()?.into()],
            vec![udp.try_clone()?.into()]
        )
        .is_err()
    );
    assert!(activation::listeners(&p, vec![], vec![tcp.try_clone()?.into()]).is_err());
    p.port = 0;
    assert!(activation::listeners(&p, vec![udp.into()], vec![tcp.into()]).is_err());
    Ok(())
}

#[test]
fn input_rejects_malformed_queries_and_protocol_extensions() -> Result<()> {
    let mut q = query("example.test.");
    let data = q.to_vec()?;
    assert!(matches!(wire::parse(&data[..11])?, wire::Input::Ignore));
    assert!(matches!(
        wire::parse(&answer(&q, PUBLIC).to_vec()?)?,
        wire::Input::Ignore
    ));
    for (idx, byte, expected) in [
        (2, 8, NotImp),
        (5, 0, FormErr),
        (7, 1, FormErr),
        (9, 1, FormErr),
        (11, 2, FormErr),
        (12, 255, FormErr),
    ] {
        let mut bad = data.clone();
        bad[idx] = byte;
        assert_eq!(check_input(&bad)?, expected);
    }
    let mut junk = data;
    junk.push(1);
    assert_eq!(check_input(&junk)?, FormErr);
    let mut extra = q.clone();
    extra.add_additional(Record::from_rdata(Name::root(), 30, RData::A(A(PUBLIC))));
    assert_eq!(check_input(&extra.to_vec()?)?, Refused);
    let mut e = Edns::new();
    e.set_version(1);
    q.set_edns(e);
    assert_eq!(u16::from(check_input(&q.to_vec()?)?), 16);
    Ok(())
}

#[tokio::test]
async fn local_answers_and_private_reverses_never_forward() -> Result<()> {
    let r = resolver()?;
    for (name, kind, count, code) in [
        ("LOCALHOST.", RecordType::A, 1, NoError),
        ("localhost.", RecordType::AAAA, 0, NoError),
        ("local-alias.", RecordType::ANY, 1, NoError),
        ("1.0.0.127.in-addr.arpa.", RecordType::PTR, 1, NoError),
        ("printer.", RecordType::A, 0, NXDomain),
        ("host.", RecordType::AAAA, 0, NXDomain),
        ("1.168.192.in-addr.arpa.", RecordType::PTR, 0, NXDomain),
        ("x.16.172.in-addr.arpa.", RecordType::PTR, 0, NXDomain),
        ("1.1.64.100.in-addr.arpa.", RecordType::PTR, 0, NXDomain),
        ("d.f.ip6.arpa.", RecordType::PTR, 0, NXDomain),
        ("9.e.f.ip6.arpa.", RecordType::PTR, 0, NXDomain),
        ("example.test.", RecordType::AXFR, 0, Refused),
        ("example.test.", RecordType::IXFR, 0, Refused),
    ] {
        let q = question(name, kind);
        let result = decode(&r.resolve(&q).await?.packet.render(&q, 0, false)?)?;
        assert_eq!(result.response_code(), code, "{name}");
        assert_eq!(result.authoritative(), code == NoError);
        assert_eq!(result.answers().len(), count);
    }
    let mut q = query("one.test.");
    q.set_recursion_desired(false);
    assert_eq!(r.resolve(&q).await?.packet.code, Refused);
    q.queries_mut()[0].set_query_class(DNSClass::CH);
    assert_eq!(r.resolve(&q).await?.packet.code, Refused);
    assert!(!private_reverse(&Name::from(PUBLIC)));
    assert!(private_reverse(&Name::from(Ipv6Addr::LOCALHOST)));
    assert!(Hosts::read(&vec![0; (1 << 20) + 1][..]).is_err());
    Ok(())
}

#[test]
fn routing_uses_wire_labels_and_changed_interfaces_fail_closed() -> Result<()> {
    let r = resolver()?;
    let embedded = Name::from_labels([&b"evil.cn"[..]])?;
    assert!(!r.select(&embedded).1);
    let real = Name::from_labels([&b"label.part"[..], b"EXAMPLE", b"cn"])?;
    assert_eq!(
        r.select(&real),
        (&["119.29.29.29".parse::<Ipv4Addr>()?][..], true)
    );
    assert!(!r.select(&Name::root()).1);
    for (name, iface) in [("www.cn.", 1), ("other.test.", 0)] {
        let (group, wired) = r.select(&Name::from_ascii(name)?);
        let (actual, addr) = r.endpoint(Upstream {
            ip: group[0],
            wired,
        });
        assert_eq!(actual, r.interfaces[iface]);
        assert_eq!(addr.port(), 53);
        assert!(Interface::read(actual).is_err());
    }
    Ok(())
}

#[test]
fn response_checks_filter_records_and_private_hints() -> Result<()> {
    let q = query("www.test.");
    let clean = |m: Message| wire::clean(&q, decode(&m.to_vec()?)?, 60);
    let mut wrong = answer(&q, PUBLIC);
    wrong.set_id(411);
    assert!(clean(wrong).is_err());
    assert!(clean(answer(&query("other.test."), PUBLIC)).is_err());
    assert!(clean(q.clone()).is_err());
    for ip in [
        LOCAL,
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(100, 64, 1, 1),
    ] {
        assert!(clean(answer(&q, ip)).is_err());
    }
    let v4 = SVCB::new(
        1,
        Name::root(),
        vec![(
            SvcParamKey::Ipv4Hint,
            SvcParamValue::Ipv4Hint(IpHint(vec![A(LOCAL)])),
        )],
    );
    let v6 = SVCB::new(
        1,
        Name::root(),
        vec![(
            SvcParamKey::Ipv6Hint,
            SvcParamValue::Ipv6Hint(IpHint(vec![AAAA(LOCAL.to_ipv6_mapped())])),
        )],
    );
    for data in [RData::SVCB(v4), RData::HTTPS(HTTPS(v6)), RData::A(A(LOCAL))] {
        let mut m = answer(&q, PUBLIC);
        m.add_additional(Record::from_rdata(Name::root(), 100, data));
        assert!(clean(m).is_err());
    }
    let mut m = answer(&q, PUBLIC);
    m.set_authentic_data(true)
        .add_additional(Record::from_rdata(
            Name::root(),
            100,
            RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
        ))
        .add_name_server(Record::from_rdata(
            Name::root(),
            100,
            RData::Unknown {
                code: RecordType::from(46),
                rdata: NULL::with(vec![0, 28, 1, 1]),
            },
        ))
        .add_answer(Record::from_rdata(
            Name::root(),
            u32::MAX,
            RData::Unknown {
                code: RecordType::from(65400),
                rdata: NULL::with(vec![1, 2, 3]),
            },
        ));
    let filtered = clean(m)?;
    assert!(!filtered.authentic_data());
    assert_eq!(filtered.all_sections().count(), 2);
    assert_eq!(filtered.answers()[0].ttl(), 60);
    assert_eq!(filtered.answers()[1].ttl(), 0);
    assert_eq!(u16::from(filtered.answers()[1].record_type()), 65400);
    assert_eq!(Packet::new(&filtered)?.ttl, 0);
    Ok(())
}

#[test]
fn wire_cache_preserves_client_id_ttls_case_and_sections() -> Result<()> {
    let q = query("a.Test.");
    let mut other = query("A.test.");
    other.set_id(42);
    let mut m = answer(&q, PUBLIC);
    m.add_additional(Record::from_rdata(Name::root(), 55, RData::A(A(DOMESTIC))));
    let mut e = Edns::new();
    e.set_dnssec_ok(true).set_max_payload(1232);
    m.set_edns(e);
    let packet = Packet::new(&wire::clean(&q, m, 60)?)?;
    assert_eq!(packet.ttl, 55);
    let out = decode(&packet.render(&other, 3, false)?)?;
    assert_eq!(out.queries()[0].name().to_ascii(), "A.test.");
    assert_eq!(out.id(), 42);
    assert_eq!(out.answers()[0].ttl(), 57);
    assert_eq!(out.additionals()[0].ttl(), 52);
    assert!(out.extensions().as_ref().unwrap().flags().dnssec_ok);
    let original = decode(&packet.render(&q, 0, true)?)?;
    assert_eq!(original.id(), q.id());
    assert_eq!(original.answers()[0].ttl(), 60);
    let mut negative = reply(&q, NXDomain);
    assert_eq!(Packet::new(&negative)?.ttl, 0);
    negative.add_name_server(Record::from_rdata(
        Name::root(),
        90,
        RData::SOA(SOA::new(Name::root(), Name::root(), 1, 2, 3, 4, 21)),
    ));
    let negative = wire::clean(&q, negative, 60)?;
    assert_eq!(Packet::new(&negative)?.ttl, 21);
    assert_eq!(negative.name_servers()[0].ttl(), 21);
    for code in [ServFail, Refused] {
        assert_eq!(Packet::new(&reply(&q, code))?.ttl, 0);
    }
    Ok(())
}

fn cache_key(q: &Message) -> Option<String> {
    cache::key(q, &mut [0; cache::KEY_LIMIT]).map(str::to_owned)
}

#[test]
fn key_encoding_matches_the_wire_limits_and_original_flags() -> Result<()> {
    let label = "X".repeat(63);
    let longest = format!("{label}.{label}.{label}.{}.", "Y".repeat(61));
    let mut q = query(&longest);
    let mut scratch = [0; cache::KEY_LIMIT];
    let key = cache::key(&q, &mut scratch).unwrap();
    assert_eq!(key.len(), cache::KEY_LIMIT);
    assert!(key.ends_with("\x00000100010"));
    q.queries_mut()[0]
        .set_query_type(RecordType::Unknown(0xabcd))
        .set_query_class(DNSClass::Unknown(0x1ef2));
    q.set_checking_disabled(true)
        .set_authentic_data(true)
        .set_edns(Edns::new());
    q.extensions_mut().as_mut().unwrap().set_dnssec_ok(true);
    assert!(
        cache::key(&q, &mut scratch)
            .unwrap()
            .ends_with("\x00abcd1ef2f")
    );
    assert_eq!(cache::key(&query("."), &mut scratch), Some("\x00000100010"));
    q.queries_mut()[0].set_name(Name::from_labels([b"\xc3\xa9".as_slice()])?);
    assert!(cache::key(&q, &mut scratch).is_none());
    Ok(())
}

#[test]
fn cache_key_isolation_eviction_and_idle_expiry() -> Result<()> {
    let mut q = query("A.test.");
    let base = cache_key(&q);
    assert_eq!(base, cache_key(&query("a.Test.")));
    q.set_checking_disabled(true);
    assert_ne!(base, cache_key(&q));
    q.set_checking_disabled(false).set_authentic_data(true);
    assert_ne!(base, cache_key(&q));
    q.set_authentic_data(false).set_edns(Edns::new());
    let edns = cache_key(&q);
    assert_ne!(base, edns);
    q.extensions_mut().as_mut().unwrap().set_dnssec_ok(true);
    assert_ne!(cache_key(&q), edns);
    q.extensions_mut()
        .as_mut()
        .unwrap()
        .options_mut()
        .insert(EdnsOption::Unknown(10, vec![5; 8]));
    assert!(cache_key(&q).is_none());
    let mut m = answer(&q, PUBLIC);
    m.set_edns(q.extensions().clone().unwrap());
    assert_eq!(Packet::new(&m)?.ttl, 0);
    let mut cache = cache::Cache::default();
    let mut policy = Policy::parse(FIXTURE)?;
    policy.cache_entries = 2;
    let t = Instant::now();
    let packet = Rc::new(Packet::new(&answer(&q, PUBLIC))?);
    for k in ["k", "j"] {
        cache.insert(k, packet.clone(), &policy, t);
    }
    assert!(cache.get("k", t).unwrap().cached);
    cache.insert("z", packet.clone(), &policy, t);
    assert!(cache.get("j", t).is_none());
    assert_eq!(cache.get("k", t + Duration::from_secs(12)).unwrap().age, 12);
    assert!(cache.get("k", t + Duration::from_secs(60)).is_none());
    policy.cache_entries = 10000;
    for i in 0..132 {
        cache.insert(&i.to_string(), packet.clone(), &policy, t);
    }
    let later = t + Duration::from_secs(61);
    cache.reclaim(later);
    assert_eq!(cache.accounting().0, 69);
    cache.reclaim(later);
    cache.reclaim(later);
    assert_eq!(cache.accounting(), (0, 0, 0, 0));
    assert_eq!(cache.capacity(), 0);
    for i in 0..1024 {
        cache.insert(&i.to_string(), packet.clone(), &policy, t);
    }
    cache.insert("live", packet.clone(), &policy, t + Duration::from_secs(30));
    let peak = cache.capacity();
    for _ in 0..16 {
        cache.reclaim(later);
    }
    assert!(cache.capacity() < peak / 2);
    assert!(Rc::ptr_eq(
        &cache.get("live", later).unwrap().packet,
        &packet
    ));
    assert_eq!(cache.accounting().0, 1);
    Ok(())
}

fn only_v4(a: SocketAddr) -> SocketAddrV4 {
    let SocketAddr::V4(addr) = a else {
        panic!("not an IPv4 fixture")
    };
    addr
}

async fn mock(r: &mut Resolver, wired: bool, ip: Ipv4Addr) -> Result<UdpSocket> {
    let sock = UdpSocket::bind((LOCAL, 0)).await?;
    r.fixtures
        .insert(Upstream { wired, ip }, only_v4(sock.local_addr()?));
    Ok(sock)
}

async fn respond(socket: &UdpSocket, make: impl FnOnce(&Message) -> Message) -> Result<Message> {
    let mut buf = [0; 4096];
    let (n, src) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf)).await??;
    assert!(src.ip().is_loopback());
    let q = decode(&buf[..n])?;
    let data = make(&q).to_vec()?;
    socket.send_to(&data, src).await?;
    Ok(q)
}

fn unused(sock: &UdpSocket) {
    assert_eq!(
        sock.try_recv(&mut [0; 12]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn retries_and_loop_blocks_are_scoped_to_the_selected_egress() -> Result<()> {
    let mut r = resolver()?;
    r.policy.domains.get_mut("cn").unwrap().push(PUBLIC);
    let a = mock(&mut r, true, DOMESTIC).await?;
    let b = mock(&mut r, true, PUBLIC).await?;
    let foreign = mock(&mut r, false, PUBLIC).await?;
    let q = query("failed.cn.");
    let (result, first, second) = tokio::join!(
        r.resolve(&q),
        respond(&a, |q| reply(q, ServFail)),
        respond(&b, |q| answer(q, LOCAL))
    );
    first?;
    second?;
    assert!(result.is_err());
    unused(&foreign);
    let (result, first, second) = tokio::join!(
        r.resolve(&q),
        respond(&a, |q| reply(q, Refused)),
        respond(&b, |q| answer(q, PUBLIC))
    );
    first?;
    second?;
    assert_eq!(result?.packet.ips.as_ref(), &[PUBLIC]);
    let other = query("other.cn.");
    let (result, second) = tokio::join!(r.resolve(&other), respond(&b, |q| answer(q, DOMESTIC)));
    second?;
    assert_eq!(result?.packet.ips.as_ref(), &[DOMESTIC]);
    unused(&a);
    unused(&foreign);
    let probe = question("nonce.test.", RecordType::TXT);
    r.probes.borrow_mut().insert(
        probe.queries()[0].name().clone(),
        Upstream {
            ip: PUBLIC,
            wired: false,
        },
    );
    assert!(r.resolve(&probe).await.is_err());
    assert!(r.resolve(&query("blocked.test.")).await.is_err());
    unused(&foreign);
    let other = query("again.cn.");
    let (result, second) = tokio::join!(r.resolve(&other), respond(&b, |q| answer(q, DOMESTIC)));
    result?;
    second?;
    Ok(())
}

#[tokio::test]
async fn simultaneous_requests_share_only_eligible_work_and_tcp_fallback() -> Result<()> {
    let mut r = resolver()?;
    let (tcp, socket) = dns_pair(None)?;
    tcp.set_nonblocking(true)?;
    socket.set_nonblocking(true)?;
    let tcp = TcpListener::from_std(tcp)?;
    let socket = UdpSocket::from_std(socket)?;
    r.fixtures.insert(
        Upstream {
            wired: false,
            ip: PUBLIC,
        },
        only_v4(socket.local_addr()?),
    );
    let wired = mock(&mut r, true, DOMESTIC).await?;
    let mut q = query("a.Test.");
    let mut opt = Edns::new();
    opt.set_max_payload(4096);
    q.set_edns(opt);
    let mut other = query("A.test.");
    other.set_id(52).set_edns(Edns::new());
    let upstream = async {
        let udp = respond(&socket, |q| {
            let mut m = reply(q, NoError);
            m.set_truncated(true);
            m
        })
        .await?;
        assert_eq!(udp.max_payload(), 1232);
        let (mut conn, _) = timeout(Duration::from_secs(2), tcp.accept()).await??;
        let t = timeout(Duration::from_secs(2), read_frame(&mut conn)).await??;
        let got = decode(&t)?;
        assert_eq!(udp.id(), got.id());
        assert_eq!(udp.queries(), got.queries());
        let mut m = answer(&got, PUBLIC);
        for _ in 0..4 {
            m.add_answer(Record::from_rdata(
                Name::root(),
                150,
                RData::TXT(TXT::new(vec!["x".repeat(180)])),
            ));
        }
        send_frame(&mut conn, &m.to_vec()?).await
    };
    let (left, right, done) = tokio::join!(r.resolve(&q), r.resolve(&other), upstream);
    done?;
    let (a, b) = (left?, right?);
    assert!(!a.cached && !b.cached && Rc::ptr_eq(&a.packet, &b.packet));
    assert!(decode(&b.packet.render(&other, 0, true)?)?.truncated());
    let full = decode(&a.packet.render(&q, 0, false)?)?;
    assert!(!full.truncated() && full.answers().len() == 5 && full.id() == q.id());
    assert_eq!(decode(&b.packet.render(&other, 0, false)?)?.id(), 52);
    assert!(r.resolve(&other).await?.cached);
    unused(&socket);
    unused(&wired);
    q.extensions_mut()
        .as_mut()
        .unwrap()
        .options_mut()
        .insert(EdnsOption::Unknown(10, vec![1; 8]));
    let twice = async {
        for _ in 0..2 {
            respond(&socket, |q| answer(q, PUBLIC)).await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    let (left, right, done) = tokio::join!(r.resolve(&q), r.resolve(&q), twice);
    done?;
    assert!(!left?.cached && !right?.cached);
    Ok(())
}

#[tokio::test]
async fn real_probe_only_disables_the_reflected_upstream() -> Result<()> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut r = resolver()?;
            let f = mock(&mut r, false, PUBLIC).await?;
            let r = Rc::new(r);
            let mut jobs = r.probes()?;
            let nonce = respond(&f, |q| reply(q, ServFail)).await?;
            assert_eq!(nonce.queries()[0].query_type(), RecordType::TXT);
            assert!(r.resolve(&nonce).await.is_err());
            assert_eq!(
                *r.blocked.borrow(),
                HashSet::from([Upstream {
                    wired: false,
                    ip: PUBLIC
                }])
            );
            jobs.shutdown().await;
            Ok(())
        })
        .await
}

fn log_file() -> Result<tempfile::NamedTempFile> {
    let log = tempfile::NamedTempFile::new()?;
    log.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(log)
}

#[tokio::test]
async fn log_batches_follow_cnames_and_count_both_kinds_of_loss() -> Result<()> {
    let path = log_file()?;
    let dir = tempfile::tempdir()?;
    let link = dir.path().join("log");
    symlink(path.path(), &link)?;
    assert!(journal::Journal::new(&link).is_err());
    let link2 = dir.path().join("hard");
    fs::hard_link(path.path(), &link2)?;
    assert!(journal::Journal::new(path.path()).is_err());
    fs::remove_file(link2)?;
    let log = Arc::new(Mutex::new(journal::Journal::new(path.path())?));
    let q = query("source.cn.");
    let alias = Name::from_ascii("target.test.")?;
    let mut m = reply(&q, NoError);
    m.add_answer(Record::from_rdata(
        q.queries()[0].name().clone(),
        30,
        RData::CNAME(CNAME(alias.clone())),
    ));
    for i in 1..=68 {
        m.add_answer(Record::from_rdata(
            alias.clone(),
            30,
            RData::A(A(Ipv4Addr::new(1, 2, 3, i))),
        ));
    }
    m.add_answer(Record::from_rdata(
        Name::from_ascii("other.test.")?,
        30,
        RData::A(A(DOMESTIC)),
    ))
    .add_additional(Record::from_rdata(alias, 30, RData::A(A(PUBLIC))));
    let mut a = Answer::local(&m)?;
    a.cached = true;
    let client = (LOCAL, 5000).into();
    let write =
        || journal::Journal::record(&log, &q, &a, client, Duration::from_millis(1234), None);
    path.as_file().set_len(journal::LIMIT - 4)?;
    write().await?;
    assert_eq!(path.as_file().metadata()?.len(), journal::LIMIT - 4);
    path.as_file().set_len(0)?;
    path.as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    write().await?;
    path.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    write().await?;
    let err = Answer::local(&reply(&q, ServFail))?;
    journal::Journal::record(
        &log,
        &q,
        &err,
        client,
        Duration::ZERO,
        Some("error\ninjected"),
    )
    .await?;
    let text = fs::read_to_string(path.path())?;
    assert_eq!(
        text.matches("log_gap reason=capacity dropped_batches=1")
            .count(),
        1
    );
    assert_eq!(
        text.matches("log_gap reason=write_error dropped_batches=1")
            .count(),
        1
    );
    assert_eq!(text.matches("cached source.cn is ").count(), 64);
    assert!(text.contains("cached source.cn is 1.2.3.64\n"));
    assert!(!text.contains(" is 223.5.5.5") && !text.contains(" is 1.1.1.1"));
    assert!(text.contains("elapsed 1234ms") && !text.contains("elapsed 0ms"));
    assert!(text.contains("rcode=2 elapsed_ms=0 cached=false") && !text.contains("\ninjected"));
    Ok(())
}

#[tokio::test]
async fn log_append_rechecks_size_after_observer_reclaim() -> Result<()> {
    use std::os::fd::AsRawFd;
    let path = log_file()?;
    let log = Arc::new(Mutex::new(journal::Journal::new(path.path())?));
    path.as_file().set_len(journal::LIMIT)?;
    let fd = path.as_file().as_raw_fd();
    assert_eq!(unsafe { libc::flock(fd, libc::LOCK_EX) }, 0);
    let q = query("a.cn.");
    let a = Answer::local(&answer(&q, PUBLIC))?;
    let write = journal::Journal::record(&log, &q, &a, (LOCAL, 1000).into(), Duration::ZERO, None);
    tokio::pin!(write);
    let waiting = timeout(Duration::from_millis(30), &mut write)
        .await
        .is_err();
    path.as_file().set_len(0)?;
    assert_eq!(unsafe { libc::flock(fd, libc::LOCK_UN) }, 0);
    assert!(waiting);
    timeout(Duration::from_secs(2), write).await??;
    let text = fs::read_to_string(path.path())?;
    assert!(text.contains("reply a.cn is 1.1.1.1") && !text.contains("log_gap"));
    Ok(())
}

async fn rebind_udp(fd: i32, addr: SocketAddr) -> Result<std::net::UdpSocket> {
    let mut local: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    if unsafe {
        libc::getsockname(
            fd,
            (&mut local as *mut libc::sockaddr_storage).cast(),
            &mut len,
        )
    } == 0
    {
        if local.ss_family as i32 == libc::AF_INET && len as usize >= size_of::<libc::sockaddr_in>()
        {
            let v4 =
                unsafe { &*(&local as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            ensure!(
                u16::from_be(v4.sin_port) != addr.port()
                    || u32::from_be(v4.sin_addr.s_addr) != u32::from(LOCAL),
                "server still owns its UDP descriptor"
            );
        }
    } else {
        let e = std::io::Error::last_os_error();
        if !matches!(e.raw_os_error(), Some(libc::EBADF | libc::ENOTSOCK)) {
            return Err(e.into());
        }
    }
    timeout(Duration::from_millis(500), async {
        loop {
            match std::net::UdpSocket::bind(addr) {
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    tokio::time::sleep(Duration::from_millis(5)).await
                }
                other => return other,
            }
        }
    })
    .await
    .context("UDP port still in use after shutdown")?
    .context("rebind DNS fixture")
}

#[tokio::test]
async fn shutdown_check_distinguishes_a_live_server_from_a_transient_duplicate() -> Result<()> {
    let listener = std::net::UdpSocket::bind((LOCAL, 0))?;
    let addr = listener.local_addr()?;
    let fd = listener.as_raw_fd();
    let duplicate = listener.try_clone()?;
    assert!(
        rebind_udp(fd, addr)
            .await
            .unwrap_err()
            .to_string()
            .contains("still owns")
    );
    drop(listener);
    let (bound, ()) = tokio::join!(rebind_udp(fd, addr), async move {
        tokio::time::sleep(Duration::from_millis(15)).await;
        drop(duplicate);
    });
    assert_eq!(bound?.local_addr()?, addr);
    Ok(())
}

#[tokio::test]
async fn activated_listeners_serve_both_protocols_then_release_the_port() -> Result<()> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let mut r = resolver()?;
            let journal = log_file()?;
            let log = journal::Journal::new(journal.path())?;
            let (tcp, udp) = dns_pair(None)?;
            let addr = tcp.local_addr()?;
            r.policy.listen = vec![LOCAL];
            r.policy.port = addr.port();
            let udp_fd = udp.as_raw_fd();
            let sockets = activation::listeners(&r.policy, vec![udp.into()], vec![tcp.into()])?;
            let (tx, rx) = tokio::sync::oneshot::channel();
            let service = tokio::task::spawn_local(server::serve(
                r,
                activation::networks()?,
                log,
                sockets,
                async {
                    rx.await?;
                    Ok(())
                },
            ));
            let client = async {
                let sock = UdpSocket::bind((LOCAL, 0)).await?;
                let q = query("localhost.").to_vec()?;
                sock.send_to(&q, addr).await?;
                let mut buf = [0; 512];
                let (n, _) = sock.recv_from(&mut buf).await?;
                assert!(decode(&buf[..n])?.authoritative());
                let mut stream = TcpStream::connect(addr).await?;
                for _ in 0..2 {
                    send_frame(&mut stream, &q).await?;
                    assert_eq!(
                        decode(&read_frame(&mut stream).await?)?.answers()[0].data(),
                        &RData::A(A(LOCAL))
                    );
                }
                Ok::<_, anyhow::Error>(())
            };
            let result = timeout(Duration::from_secs(4), client).await;
            let _ = tx.send(());
            timeout(Duration::from_secs(2), service).await???;
            result??;
            assert_eq!(
                fs::read_to_string(journal.path())?
                    .matches("query[TYPE1] localhost ")
                    .count(),
                3
            );
            let _rebind = rebind_udp(udp_fd, addr).await?;
            assert!(TcpStream::connect(addr).await.is_err());
            Ok(())
        })
        .await
}

#[tokio::test]
async fn idle_timer_expires_without_a_new_query() -> Result<()> {
    let r = resolver()?;
    let now = Instant::now();
    let mut m = answer(&query("idle.test."), PUBLIC);
    m.answers_mut()[0].set_ttl(1);
    let packet = Rc::new(Packet::new(&m)?);
    r.cache
        .borrow_mut()
        .insert("idle", packet, &r.policy, now - Duration::from_millis(980));
    timeout(Duration::from_secs(2), r.reclaim()).await?;
    assert_eq!(r.cache.borrow().accounting(), (0, 0, 0, 0));
    Ok(())
}

#[test]
fn cache_respects_byte_budget_even_when_entries_are_large() -> Result<()> {
    let mut cache = cache::Cache::default();
    let policy = Policy::parse(FIXTURE)?;
    let q = query("large.test.");
    let mut m = answer(&q, PUBLIC);
    m.add_answer(Record::from_rdata(
        Name::root(),
        60,
        RData::Unknown {
            code: RecordType::from(65400),
            rdata: NULL::with(vec![7; 32768]),
        },
    ));
    let packet = Rc::new(Packet::new(&m)?);
    let t = Instant::now();
    for i in 0..1500 {
        cache.insert(&i.to_string(), packet.clone(), &policy, t);
    }
    let (keys, uses, expiries, bytes) = cache.accounting();
    assert!(
        keys > 900 && keys < 1024 && keys == uses && keys == expiries && bytes <= cache::BUDGET
    );
    assert!(cache.get("0", t).is_none() && cache.get("1499", t).is_some());
    Ok(())
}

#[test]
#[ignore = "explicit in-memory DNS response benchmark"]
fn cached_packets() -> Result<()> {
    use std::hint::black_box;
    const N: u32 = 20_000;
    let q = query("video.cdn.example.test.");
    for count in [1, 8, 64] {
        let mut m = reply(&q, NoError);
        for i in 1..=count {
            m.add_answer(Record::from_rdata(
                q.queries()[0].name().clone(),
                60,
                RData::A(A(Ipv4Addr::new(1, 2, 3, i))),
            ));
        }
        let packet = Packet::new(&m)?;
        let rebuild = |client: &Message, age: u32| -> Result<Vec<u8>> {
            let mut out = m.clone();
            out.set_id(client.id());
            out.queries_mut()[0] = client.queries()[0].clone();
            for rr in out.answers_mut() {
                rr.set_ttl(rr.ttl().saturating_sub(age));
            }
            Ok(out.to_vec()?)
        };
        let mut client = q.clone();
        for age in 0..60 {
            client.set_id(age as u16);
            assert_eq!(packet.render(&client, age, false)?, rebuild(&client, age)?);
        }
        let mut elapsed = [Vec::new(), Vec::new()];
        for pass in 0..6 {
            for index in [pass % 2, 1 - pass % 2] {
                let start = Instant::now();
                for i in 0..N {
                    client.set_id(i as u16);
                    let data = if index == 0 {
                        rebuild(black_box(&client), i % 60)?
                    } else {
                        packet.render(black_box(&client), i % 60, false)?
                    };
                    black_box(data);
                }
                elapsed[index].push(start.elapsed().as_nanos());
            }
        }
        let median = elapsed.map(|mut v| {
            v.sort_unstable();
            (v[2] + v[3]) as f64 / 2.0 / f64::from(N)
        });
        println!(
            "records={count} n={N} rebuild_ns={:.1} wire_ns={:.1} ratio={:.2} payload_bytes={}",
            median[0],
            median[1],
            median[0] / median[1],
            packet.bytes()
        );
    }
    Ok(())
}

#[test]
#[ignore = "explicit in-memory DNS cache benchmark"]
fn cached_lookups() -> Result<()> {
    use std::hint::black_box;
    let policy = Policy::parse(FIXTURE)?;
    let now = Instant::now();
    let mut cache = cache::Cache::default();
    for count in [1, 128, 4096] {
        let requests: Vec<_> = (0..count)
            .map(|i| query(&format!("edge-{i}.example.test.")))
            .collect();
        for q in &requests {
            let packet = Rc::new(Packet::new(&answer(q, PUBLIC))?);
            cache.insert(&cache_key(q).unwrap(), packet, &policy, now);
        }
        let start = Instant::now();
        for q in requests.iter().cycle().take(65536) {
            let cache::Lookup::Hit(answer) = cache.lookup(black_box(q), now) else {
                panic!("missing live answer");
            };
            black_box(answer);
        }
        println!(
            "dns_hosts={count} ns={:.2}",
            start.elapsed().as_nanos() as f64 / 65536.0
        );
    }
    Ok(())
}
