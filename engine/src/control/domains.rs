use super::*;
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};

pub(super) fn lines(path: &str) -> Result<Vec<String>> {
    Ok(std::str::from_utf8(&load(path, 4 << 20, None)?)?
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect())
}
pub(super) fn timed_out(error: &anyhow::Error) -> bool {
    error.is::<tokio::time::error::Elapsed>()
        || error
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::TimedOut)
}

fn lookup_dns(h: &dyn Host, ip: Ipv4Addr, domain: &str) -> Result<Vec<Ipv4Addr>> {
    crate::config::checked(domain)?;
    let data = h.exec(
        &[
            "/usr/bin/dig",
            "+time=6",
            "+tries=1",
            "+short",
            "A",
            &format!("@{ip}"),
            domain,
        ],
        7,
    )?;
    dns_addresses(data)
}

fn dns_addresses(data: Response) -> Result<Vec<Ipv4Addr>> {
    if data.code == 9 {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "DNS server did not reply").into());
    }
    let data = data.ok()?;
    Ok(data.lines().filter_map(|s| s.trim().parse().ok()).collect())
}

pub(super) const YK_ROOT: &str = "ykimg.com";
pub(super) const YK_STATIC: &str = "static.ykimg.com";

fn checked_a(query: &Message, answer: &Message) -> Result<Option<Vec<Ipv4Addr>>> {
    ensure!(
        answer.id() == query.id()
            && answer.message_type() == MessageType::Response
            && answer.op_code() == OpCode::Query
            && !answer.truncated()
            && answer.response_code() == ResponseCode::NoError
            && answer.signature().is_empty()
            && answer.queries() == query.queries(),
        "invalid DNS response"
    );
    let [question] = query.queries() else {
        bail!("expected one DNS question")
    };
    ensure!(
        question.query_class() == DNSClass::IN && question.query_type() == RecordType::A,
        "expected an IPv4 question"
    );
    let name = question.name();
    if answer.answers().is_empty() {
        ensure!(
            matches!(answer.name_servers(), [rr] if rr.name() == name
                && rr.dns_class() == DNSClass::IN && matches!(rr.data(), RData::SOA(_)))
                && answer.additionals().is_empty(),
            "missing DNS proof of no A record"
        );
        return Ok(None);
    }
    let ips = crate::dns::answer_ips(answer, name.clone())?;
    ensure!(
        answer
            .answers()
            .iter()
            .all(|rr| rr.dns_class() == DNSClass::IN
                && matches!(rr.data(), RData::A(_) | RData::CNAME(_)))
            && answer
                .answers()
                .iter()
                .filter(|r| matches!(r.data(), RData::A(_)))
                .count()
                == ips.as_slice().len(),
        "unrelated DNS address"
    );
    Ok(Some(ips.as_slice().to_vec()))
}

async fn query_a(ip: Ipv4Addr, iface: Option<&str>, name: &str) -> Result<Option<Vec<Ipv4Addr>>> {
    let mut q = Message::new();
    q.set_id(getrandom::u32()? as u16)
        .set_recursion_desired(true)
        .add_query(Query::query(
            Name::from_ascii(format!("{name}."))?,
            RecordType::A,
        ));
    let target = SocketAddrV4::new(ip, 53);
    let sock = if let Some(wired) = iface {
        crate::net::Interface::read(wired)?
            .datagram(wired, target)
            .await?
    } else {
        let local = tokio::net::UdpSocket::bind((ip, 0)).await?;
        local.connect(target).await?;
        local
    };
    let data = q.to_vec()?;
    ensure!(sock.send(&data).await? == data.len(), "short DNS query");
    let mut buf = [0; 4097];
    let n = sock.recv(&mut buf).await?;
    ensure!(n < buf.len(), "oversized DNS response");
    checked_a(&q, &crate::dns::decode(&buf[..n])?)
}

fn ykimg(
    local: Ipv4Addr,
    opts: &[String],
    mut ask: impl FnMut(Ipv4Addr, &str) -> Result<Option<Vec<Ipv4Addr>>>,
) -> Result<Answer> {
    if let Some(ips) = ask(local, YK_ROOT)? {
        return Answer::new(ips, false);
    }
    let servers = opts
        .iter()
        .filter_map(|s| s.strip_prefix("server=/ykimg.com/"))
        .map(str::parse::<Ipv4Addr>)
        .collect::<Result<HashSet<_>, _>>()?;
    ensure!(
        servers.len() == 2
            && servers
                .iter()
                .all(|ip| crate::addresses::public_network(*ip, 32) && *ip != local),
        "missing wired DNS consensus"
    );
    for &server in &servers {
        ensure!(
            ask(server, YK_ROOT)?.is_none(),
            "inconsistent root response"
        );
    }
    let mut ips = Vec::new();
    for server in std::iter::once(local).chain(servers) {
        ips.extend(ask(server, YK_STATIC)?.context("missing static A records")?);
    }
    Answer::new(ips, true)
}

#[derive(Clone, Default)]
pub(super) struct Answer {
    pub ips: Vec<Ipv4Addr>,
    pub verify_only: bool,
}

impl Answer {
    fn new(mut ips: Vec<Ipv4Addr>, verify_only: bool) -> Result<Self> {
        ensure!(!ips.is_empty(), "no IPv4 answers");
        ips.sort_unstable();
        ips.dedup();
        Ok(Self { ips, verify_only })
    }
}

pub(super) struct Resolver<'a> {
    pub host: &'a Mac,
    pub dns: Ipv4Addr,
    pub wired: &'a str,
    pub options: Option<&'a [String]>,
}

impl Resolver<'_> {
    pub fn lookup(&self, name: &str, end: Instant, mut checkpoint: impl FnMut()) -> Result<Answer> {
        if name != YK_ROOT {
            return Answer::new(lookup_dns(self.host, self.dns, name)?, false);
        }
        let loaded;
        let opts = match self.options {
            Some(opts) => opts,
            None => {
                loaded = lines(DNS)?;
                &loaded
            }
        };
        ykimg(self.dns, opts, |ip, host| {
            running()?;
            checkpoint();
            let left = end
                .checked_duration_since(Instant::now())
                .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timed out"))?;
            self.host
                .local(async {
                    timeout(
                        left.min(Duration::from_secs(3)),
                        query_a(ip, (ip != self.dns).then_some(self.wired), host),
                    )
                    .await?
                })
                .with_context(|| format!("query {host} via {ip}"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{
        Record,
        rdata::{A, CNAME, SOA},
    };

    #[test]
    fn only_a_missing_reply_or_deadline_is_a_dns_timeout() -> Result<()> {
        for code in [1, 8, 9, 10, -1] {
            let error = dns_addresses(Response {
                code,
                ..Default::default()
            })
            .unwrap_err();
            assert_eq!(timed_out(&error), code == 9);
        }
        let empty = dns_addresses(Response::default())?;
        let error = Answer::new(empty, false)
            .err()
            .context("expected no answers")?;
        assert!(!timed_out(&error));
        let error = io::Error::from(io::ErrorKind::TimedOut);
        assert!(timed_out(&anyhow::Error::new(error).context("query")));
        Ok(())
    }

    #[test]
    fn no_address_requires_matching_question_and_zone_soa() -> Result<()> {
        let name = Name::from_ascii("ykimg.com.")?;
        let mut q = Message::new();
        q.set_id(8)
            .add_query(Query::query(name.clone(), RecordType::A));
        let mut m = q.clone();
        m.set_message_type(MessageType::Response);
        assert!(checked_a(&q, &m).is_err());
        let soa = |zone| {
            Record::from_rdata(
                zone,
                60,
                RData::SOA(SOA::new(Name::root(), Name::root(), 1, 2, 3, 4, 21)),
            )
        };
        assert!(checked_a(&q, m.clone().add_name_server(soa(Name::root()))).is_err());
        m.add_name_server(soa(name));
        assert_eq!(checked_a(&q, &m)?, None);
        for code in [
            ResponseCode::NXDomain,
            ResponseCode::ServFail,
            ResponseCode::Refused,
        ] {
            assert!(checked_a(&q, m.clone().set_response_code(code)).is_err());
        }
        assert!(checked_a(&q, m.clone().set_id(9)).is_err());
        assert!(checked_a(&q, m.clone().set_truncated(true)).is_err());
        m.queries_mut()[0].set_name(Name::from_ascii("example.org.")?);
        assert!(checked_a(&q, &m).is_err());
        Ok(())
    }

    #[test]
    fn static_cname_preserves_every_address_and_rejects_mixed_answers() -> Result<()> {
        let name = Name::from_ascii("static.ykimg.com.")?;
        let cdn = Name::from_ascii("cdn.example.")?;
        let mut q = Message::new();
        q.add_query(Query::query(name.clone(), RecordType::A));
        let mut m = q.clone();
        m.set_message_type(MessageType::Response)
            .add_answer(Record::from_rdata(
                name.clone(),
                15,
                RData::CNAME(CNAME(cdn.clone())),
            ));
        assert!(checked_a(&q, &m).is_err());
        let record = |host, ip| Record::from_rdata(host, 15, RData::A(A(ip)));
        let ips = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];
        for ip in ips {
            m.add_answer(record(cdn.clone(), ip));
        }
        assert_eq!(checked_a(&q, &m)?, Some(ips.to_vec()));
        assert!(checked_a(&q, m.clone().add_answer(record(Name::root(), ips[0]))).is_err());
        assert!(checked_a(&q, m.add_answer(record(cdn, Ipv4Addr::LOCALHOST))).is_err());
        Ok(())
    }

    #[test]
    fn ykimg_requires_consensus_and_checks_the_union_without_relaxing_routes() -> Result<()> {
        let local = Ipv4Addr::LOCALHOST;
        let a = Ipv4Addr::new(223, 5, 5, 5);
        let b = Ipv4Addr::new(119, 29, 29, 29);
        let opts = [a, b].map(|ip| format!("server=/{YK_ROOT}/{ip}"));
        let mut calls = Vec::new();
        let got = ykimg(local, &opts, |ip, name| {
            calls.push((ip, name.to_owned()));
            Ok((name == YK_STATIC).then(|| if ip == local { vec![a] } else { vec![a, b] }))
        })?;
        assert_eq!(got.ips, [b, a]);
        assert!(got.verify_only);
        assert_eq!(calls.len(), 6);
        assert!(calls[..3].iter().all(|(_, n)| n == YK_ROOT));
        let direct = ykimg(local, &[], |ip, host| {
            assert_eq!((ip, host), (local, YK_ROOT));
            Ok(Some(vec![a, a]))
        })?;
        assert_eq!(direct.ips, [a]);
        assert!(!direct.verify_only);
        assert!(ykimg(local, &opts, |_, _| Ok(Some(Vec::new()))).is_err());
        for bad in [local, a, b] {
            assert!(
                ykimg(local, &opts, |ip, name| {
                    assert_eq!(name, YK_ROOT);
                    ensure!(ip != bad, "timeout");
                    Ok(None)
                })
                .is_err()
            );
            assert!(
                ykimg(local, &opts, |ip, name| {
                    Ok((name == YK_STATIC && ip != bad).then_some(vec![a]))
                })
                .is_err()
            );
        }
        assert!(
            ykimg(local, &opts, |ip, name| {
                assert_eq!(name, YK_ROOT);
                Ok((ip == b).then_some(vec![b]))
            })
            .is_err()
        );
        assert!(ykimg(local, &opts[..1], |_, _| Ok(None)).is_err());
        Ok(())
    }
}
