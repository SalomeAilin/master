use super::*;
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use routes::{Route, lookup};
use service::{Launch, escape};
const SAMPLES: [&str; 5] = [
    "google.com",
    "baidu.com",
    "claude.ai",
    "api.anthropic.com",
    "console.anthropic.com",
];
pub(super) const URLS: [&str; 3] = [
    "https://www.google.com/generate_204",
    "https://claude.ai/",
    "https://api.anthropic.com/",
];
fn checks(native: bool) -> impl Iterator<Item = &'static str> {
    [
        "default-route",
        "foreign-route",
        "domestic-route",
        if native { DNS_LABEL } else { LEGACY_DNS },
        OBSERVER,
        "dns-Wi-Fi",
        "dns-Ethernet",
        "system-resolvers",
        "dns-security-baseline",
        "negative-dns",
        "address-policy",
        "domestic-domain-list",
        "extra-domestic-routes",
        "public-dns-answers",
    ]
    .into_iter()
    .chain(SAMPLES)
    .chain(URLS)
}
#[derive(Default, Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "PascalCase")]
struct Row {
    name: String,
    address: String,
    state: String,
    detail: String,
}
impl Row {
    fn issue(&self) -> bool {
        matches!(self.state.as_str(), "bad" | "drift" | "unknown")
    }
}
#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "PascalCase")]
struct Snapshot {
    state: String,
    checks: Vec<Row>,
    domains: Vec<Row>,
    checked: String,
    published: String,
    #[serde(rename = "HTMLPath")]
    path: String,
    #[serde(rename = "HTMLSHA256")]
    digest: String,
    #[serde(rename = "HTMLBytes")]
    size: usize,
}

fn external_args(job: &Value) -> bool {
    let Some(list) = job["ProgramArguments"].as_array() else {
        return false;
    };
    let mut args = list.iter();
    if !args.next().is_some_and(|v| v == EXTERNAL) {
        return false;
    }
    let mut count = 0;
    while let Some(v) = args.next() {
        match v.as_str() {
            Some("--keep-in-foreground" | "--no-daemon" | "-k" | "-d") => {}
            Some("-C" | "--conf-file") if args.next().is_some_and(|x| x == DNS) => count += 1,
            Some(s) if s.strip_prefix("--conf-file=") == Some(DNS) => count += 1,
            _ => return false,
        }
    }
    count == 1
}
fn scope(h: &dyn Host, iface: &str) -> Result<Route> {
    let (r, via) = routes::parse(&h.run(&[ROUTE, "-n", "get", "-ifscope", iface, "default"])?)?;
    ensure!(
        via && r.interface == iface && !r.reject,
        "missing scoped default"
    );
    Ok(r)
}
fn describe(r: &Route) -> String {
    format!(
        "{} via {}{}",
        r.interface,
        r.gateway,
        if r.reject { " REJECT" } else { "" }
    )
}
fn matches(got: &Route, want: &Route) -> bool {
    !want.gateway.is_empty() && !want.reject && got == want
}
fn blocked(r: &Route) -> bool {
    r.reject && r.interface == "lo0" && r.gateway == "127.0.0.1"
}
fn fallback(
    wired: &Route,
    wifi: &Route,
    default: &Route,
    probes: &[Route; 2],
    blocks: Option<&crate::rejects::Blocks>,
) -> bool {
    wifi.gateway.is_empty()
        && matches(default, wired)
        && probes.iter().all(blocked)
        && blocks.is_some_and(|b| {
            b.iter()
                .all(|r| r.as_ref().is_some_and(|b| blocked(&Route::from(b))))
        })
}
fn resolvers(raw: &str, ip: &str) -> bool {
    let mut found = false;
    for line in raw
        .lines()
        .map(str::trim)
        .filter(|s| s.starts_with("nameserver["))
    {
        let Some((_, addr)) = line.split_once(':') else {
            return false;
        };
        if addr.trim() != ip {
            return false;
        }
        found = true;
    }
    found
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
) -> Result<(Vec<Ipv4Addr>, bool)> {
    if let Some(ips) = ask(local, YK_ROOT)? {
        return Ok((ips, false));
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
    ips.sort_unstable();
    ips.dedup();
    Ok((ips, true))
}

pub(super) fn lookup_ykimg(
    h: &Mac,
    dns: Ipv4Addr,
    wired_if: &str,
    opts: &[String],
    end: Instant,
    mut checkpoint: impl FnMut(),
) -> Result<(Vec<Ipv4Addr>, bool)> {
    ykimg(dns, opts, |ip, host| {
        running()?;
        checkpoint();
        let left = end
            .checked_duration_since(Instant::now())
            .context("DNS lookup timed out")?;
        h.local(async {
            timeout(
                left.min(Duration::from_secs(3)),
                query_a(ip, (ip != dns).then_some(wired_if), host),
            )
            .await?
        })
        .with_context(|| format!("query {host} via {ip}"))
    })
}

fn domain_route(actual: &Route, wired: &Route, allowed: bool, substitute: bool) -> &'static str {
    if !allowed {
        return if substitute { "bad" } else { "policy-excluded" };
    }
    if matches(actual, wired) {
        "wired"
    } else {
        "drift"
    }
}

impl Snapshot {
    fn entry(&mut self, name: &str, kind: &str, detail: impl Into<String>) {
        if kind == "bad" {
            self.state = "BAD".into();
        }
        self.checks.push(Row {
            name: name.into(),
            state: kind.into(),
            detail: detail.into(),
            ..Row::default()
        });
    }
    fn add(&mut self, name: &str, ok: bool, detail: impl Into<String>) {
        self.entry(name, if ok { "ok" } else { "bad" }, detail);
    }
    fn collect(&mut self, h: &Mac, worker: bool) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(90);
        let deadline = || -> Result<()> {
            running()?;
            ensure!(Instant::now() < end, "status collection timed out");
            Ok(())
        };
        let cfg: Value = serde_json::from_slice(&load(PROXY, 4 << 20, None)?)?;
        let wired_if = cfg["domestic"]["interface"]
            .as_str()
            .context("missing domestic interface")?;
        let wifi_if = cfg["foreign"]["interface"]
            .as_str()
            .context("missing foreign interface")?;
        ensure!(
            !wired_if.is_empty() && !wifi_if.is_empty() && wired_if != wifi_if,
            "invalid proxy interfaces"
        );
        let opts = routes::lines(DNS)?;
        let dns = opts
            .iter()
            .filter_map(|l| l.strip_prefix("listen-address="))
            .flat_map(|s| s.split(','))
            .filter_map(|s| s.trim().parse::<Ipv4Addr>().ok())
            .find(|a| !a.is_loopback() && !a.is_unspecified())
            .context("missing DNS listener")?;
        let addr = dns.to_string();
        let wired = scope(h, wired_if).unwrap_or_default();
        let wifi = scope(h, wifi_if).unwrap_or_default();
        let mut cache = HashMap::new();
        let mut route = |target: &str| {
            cache
                .entry(target.to_string())
                .or_insert_with(|| lookup(h, target).ok().flatten().unwrap_or_default())
                .clone()
        };
        let default = route("default");
        let foreign = [route("1.1.1.1"), route("208.67.222.222")];
        let blocks = h.blocks().ok();
        let down = fallback(&wired, &wifi, &default, &foreign, blocks.as_ref());
        self.add(
            "default-route",
            matches(&default, &wifi) || down,
            describe(&default),
        );
        self.add(
            "foreign-route",
            down || (blocks == Some([None, None]) && foreign.iter().all(|r| matches(r, &wifi))),
            describe(&foreign[0]),
        );
        let domestic = route("223.5.5.5");
        self.add(
            "domestic-route",
            matches(&domestic, &wired),
            describe(&domestic),
        );
        let unified = worker || Launch::read(h, PARENT)?.is_some_and(|l| l.program == BIN);
        let jobs = if unified {
            JOBS
        } else {
            "/Library/LaunchDaemons"
        };
        let native = unified && Path::new(&format!("{jobs}/{DNS_LABEL}.plist")).try_exists()?;
        let (label, program, mode) = if native {
            (DNS_LABEL, BIN, 0o755)
        } else {
            (LEGACY_DNS, EXTERNAL, 0o555)
        };
        let observer = if unified {
            BIN
        } else {
            "/usr/local/sbin/network-split-dns-event-route-agent"
        };
        for (l, p) in [(label, program), (OBSERVER, observer)] {
            let job = Launch::read(h, l).ok().flatten();
            self.add(
                l,
                job.as_ref()
                    .is_some_and(|j| j.state == "running" && j.program == p),
                job.map(|j| j.state).unwrap_or_default(),
            );
        }
        for svc in ["Wi-Fi", "Ethernet"] {
            let servers = h
                .run(&[NETSETUP, "-getdnsservers", svc])
                .unwrap_or_default();
            self.add(
                &format!("dns-{svc}"),
                servers.trim() == addr,
                servers.trim(),
            );
        }
        self.add(
            "system-resolvers",
            h.run(&["/usr/sbin/scutil", "--dns"])
                .is_ok_and(|s| resolvers(&s, &addr)),
            &addr,
        );
        let path = format!("{jobs}/{label}.plist");
        let metadata = [(program, mode), (DNS, 0o644), (&path, 0o644)]
            .iter()
            .all(|(p, m)| service::trusted(p, *m).is_ok());
        let options = [
            "no-resolv",
            "filter-AAAA",
            "domain-needed",
            "bogus-priv",
            "stop-dns-rebind",
            "dns-loop-detect",
            "local-service",
        ]
        .iter()
        .all(|s| opts.iter().any(|l| l == s));
        let args = service::read_plist(h, &path).is_ok_and(|job| {
            if !native {
                return external_args(&job);
            }
            let expected = service::dns_job(true, dns, wired_if, wifi_if);
            crate::dns_policy::installed(Path::new(DNS), dns).is_ok()
                && ["UserName", "ProgramArguments", "Sockets"]
                    .iter()
                    .all(|k| job[*k] == expected[*k])
        });
        self.add(
            "dns-security-baseline",
            metadata && options && args,
            format!("metadata={metadata} options={options} launch_arguments={args}"),
        );
        deadline()?;
        let mut lookups = HashMap::new();
        let mut resolve = |name: &str| {
            lookups
                .entry(name.to_owned())
                .or_insert_with(|| {
                    let mut ips = routes::lookup_dns(h, dns, name).unwrap_or_default();
                    ips.sort_unstable();
                    ips.dedup();
                    ips
                })
                .clone()
        };
        let nonce = getrandom::u64().map_err(|_| anyhow::anyhow!("cannot create DNS nonce"))?;
        let neg = h
            .exec(
                &[
                    "/usr/bin/dig",
                    "+time=6",
                    "+tries=1",
                    "+noall",
                    "+comments",
                    "+answer",
                    &format!("@{dns}"),
                    &format!("{nonce:x}.invalid."),
                    "A",
                ],
                7,
            )
            .and_then(Response::ok);
        let negative = neg
            .as_ref()
            .is_ok_and(|s| s.contains("status: NXDOMAIN,") && s.contains("ANSWER: 0,"));
        if down
            && !negative
            && neg.as_ref().map_or(true, |s| {
                !s.contains("status: NOERROR,")
                    && !s.lines().any(|l| !l.is_empty() && !l.starts_with(';'))
            })
            && !resolve("baidu.com").is_empty()
        {
            self.entry(
                "negative-dns",
                "blocked",
                "Wi-Fi unavailable; foreign DNS blocked",
            );
        } else {
            self.add("negative-dns", negative, "reserved nonexistent name");
        }
        let mut policy = routes::Policy::default();
        let mut allow = |ip| policy.allows([CHINA, EXTRA], ip);
        let control = allow(Ipv4Addr::new(223, 5, 5, 5)).unwrap_or(false);
        self.add("address-policy", control, "domestic resolver control");
        let domains = routes::lines(DOMAINS).unwrap_or_default();
        self.add(
            "domestic-domain-list",
            (1..=256).contains(&domains.len()),
            format!("{} entries", domains.len()),
        );
        let mut public = true;
        for name in domains.into_iter().take(256) {
            deadline()?;
            let (ips, substitute) = if name == YK_ROOT {
                lookup_ykimg(h, dns, wired_if, &opts, end, || {}).unwrap_or_default()
            } else {
                (resolve(&name), false)
            };
            if ips.is_empty() {
                self.domains.push(Row {
                    name,
                    state: "unknown".into(),
                    detail: "DNS lookup failed".into(),
                    ..Default::default()
                });
                self.state = "BAD".into();
                continue;
            }
            for ip in ips {
                deadline()?;
                let address = ip.to_string();
                let actual = route(&address);
                let state = if !control {
                    "unknown"
                } else if !crate::addresses::public_network(ip, 32) {
                    public = false;
                    "bad"
                } else {
                    domain_route(&actual, &wired, allow(ip)?, substitute)
                };
                let row = Row {
                    name: name.clone(),
                    address,
                    state: state.into(),
                    detail: if substitute {
                        format!("{YK_ROOT} NODATA → {YK_STATIC} {}", describe(&actual))
                    } else {
                        describe(&actual)
                    },
                };
                if row.issue() {
                    self.state = "BAD".into();
                }
                self.domains.push(row);
            }
        }
        let extra = load(EXTRA, 4 << 20, None).and_then(|d| crate::addresses::prefixes(&d));
        self.add(
            "extra-domestic-routes",
            extra.is_ok_and(|list| {
                list.iter().all(|p| {
                    deadline().is_ok() && matches(&route(&Ipv4Addr::from(p.0).to_string()), &wired)
                })
            }),
            "configured address exceptions",
        );
        for name in SAMPLES {
            deadline()?;
            let ips = resolve(name);
            let mut ok = !ips.is_empty();
            let mut detail = "DNS and IP-route sample".to_owned();
            for ip in &ips {
                deadline()?;
                if !crate::addresses::public_network(*ip, 32) {
                    public = false;
                    ok = false;
                }
                if name != "baidu.com" {
                    let r = route(&ip.to_string());
                    if !(if down {
                        blocked(&r)
                    } else {
                        matches(&r, &wifi)
                    }) {
                        ok = false;
                        detail = format!("unexpected route for {ip}: {}", describe(&r));
                    }
                }
            }
            if down && name != "baidu.com" && ips.is_empty() {
                self.entry(
                    name,
                    "unresolved",
                    "Wi-Fi unavailable; no IPv4 address to verify",
                );
            } else if down && name != "baidu.com" && ok {
                self.entry(name, "blocked", "reject routes verified for all answers");
            } else {
                self.add(name, ok, detail);
            }
        }
        self.add(
            "public-dns-answers",
            public,
            "check for private or reserved IPv4 answers",
        );
        if down {
            self.entry(
                "foreign-http",
                "blocked",
                "Wi-Fi unavailable; no wired probe",
            );
        } else {
            for url in URLS {
                deadline()?;
                let p = health::http(h, url, true, Some(wifi_if), None);
                let ok = p.error.is_empty()
                    && if url == URLS[0] {
                        p.status == 204
                    } else {
                        (200..500).contains(&p.status)
                    };
                self.add(
                    url,
                    ok,
                    if p.error.is_empty() {
                        format!("HTTP {}; {} ms; interface={wifi_if}", p.status, p.elapsed)
                    } else {
                        p.error
                    },
                );
            }
        }
        deadline()?;
        if down && self.state == "OK" {
            self.state = "FALLBACK".into();
        }
        Ok(())
    }

    fn html(&self) -> String {
        let mut out = String::new();
        let mut rest = include_str!("page.html");
        while let Some((before, after)) = rest.split_once("<!--") {
            out.push_str(before);
            let (key, tail) = after.split_once("-->").expect("static template");
            rest = tail;
            match key {
                "State" => out += &escape(&self.state),
                "Updated" => out += &escape(&self.checked),
                "Checks" | "Domains" => {
                    for row in if key == "Checks" {
                        &self.checks
                    } else {
                        &self.domains
                    } {
                        out += &format!("<tr><td>{}</td>", escape(&row.name));
                        if key == "Domains" {
                            out += &format!("<td>{}</td>", escape(&row.address));
                        }
                        out += &format!(
                            "<td class=\"{0}\">{0}</td><td>{1}</td></tr>",
                            escape(&row.state),
                            escape(&row.detail)
                        );
                    }
                }
                _ => unreachable!(),
            }
        }
        out += rest;
        out
    }
    fn publish(&mut self, path: &str, state: &str, log: &str) -> Result<()> {
        let html = self.html();
        ensure!(html.len() <= 4 << 20, "oversized status page");
        atomic(path, html.as_bytes(), 0o600, false)?;
        self.path = path.into();
        self.digest = sha(html.as_bytes());
        self.size = html.len();
        self.published = stamp();
        for row in &mut self.checks {
            if row.name.starts_with("https://")
                && let Some(i) = row.detail.find(';')
            {
                row.detail.truncate(i);
            }
        }
        let prior = optional(load(state, 4 << 20, None))?
            .and_then(|b| serde_json::from_slice::<Snapshot>(&b).ok());
        if !prior.is_some_and(|s| {
            s.state == self.state && s.checks == self.checks && s.domains == self.domains
        }) {
            let issues = self
                .checks
                .iter()
                .chain(&self.domains)
                .filter(|r| r.issue());
            let count = issues.clone().count();
            let mut data:Vec<_>=issues.take(6).map(|row|{
                let cut=|s:&str,n|s.chars().take(n).collect::<String>();
                json!({"Name":cut(&row.name,128),"State":row.state,"Address":cut(&row.address,45),"Detail":cut(&row.detail,256)})
            }).collect();
            while serde_json::to_vec(&data)?.len() > 6000 {
                data.pop();
            }
            append(
                log,
                &format!(
                    "{} state={} checks={} domains={} issues={} details={}\n",
                    self.checked,
                    self.state,
                    self.checks.len(),
                    self.domains.len(),
                    count,
                    serde_json::to_string(&data)?
                ),
            )?;
        }
        save(state, self)
    }
    fn coverage(&self, native: bool, names: &[String]) -> Result<()> {
        let mut seen = HashSet::new();
        for row in &self.checks {
            ensure!(
                !row.name.is_empty() && seen.insert(row.name.as_str()),
                "duplicate or empty check"
            );
        }
        for name in checks(native) {
            ensure!(seen.contains(name), "missing status check {name}");
        }
        ensure!(
            (1..=256).contains(&names.len()),
            "invalid domestic domain list"
        );
        seen.clear();
        seen.extend(self.domains.iter().map(|r| r.name.as_str()));
        for name in names {
            ensure!(seen.contains(name.as_str()), "missing domain {name}");
        }
        Ok(())
    }
    fn outcome(&self) -> Result<bool> {
        ensure!(
            !self.checks.is_empty() && !self.domains.is_empty(),
            "incomplete receipt"
        );
        let mut issue = false;
        for r in &self.checks {
            if r.state == "ok" {
                continue;
            }
            ensure!(
                r.state == "bad" && URLS.contains(&r.name.as_str()),
                "failed status check {}",
                r.name
            );
            issue = true;
        }
        for r in &self.domains {
            if matches!(r.state.as_str(), "wired" | "policy-excluded") {
                continue;
            }
            ensure!(
                r.state == "unknown" && r.detail == "DNS lookup failed",
                "failed domain route {}",
                r.name
            );
            issue = true;
        }
        ensure!(
            self.state == if issue { "BAD" } else { "OK" },
            "inconsistent status receipt"
        );
        Ok(!issue)
    }
}
fn verify_page(home: &str, owner: u32, path: &str, size: usize, digest: &str) -> Result<()> {
    ensure!(
        uid() == owner && owner > 0 && owner < NOBODY,
        "wrong status page reader"
    );
    ensure!((1..=4 << 20).contains(&size), "invalid status page size");
    let mut buf = Vec::with_capacity(size);
    home_open(home, path, owner)?
        .take(size as u64 + 1)
        .read_to_end(&mut buf)?;
    ensure!(
        buf.len() == size && sha(&buf) == digest,
        "page changed after publication"
    );
    Ok(())
}

pub(super) fn page_worker(args: &[String]) -> Result<()> {
    let [owner, path, size, digest] = args else {
        bail!("invalid page check arguments")
    };
    let (id, _, _, home) = service::account(None)?;
    ensure!(id == owner.parse::<u32>()?, "wrong status account");
    verify_page(&home, id, path, size.parse()?, digest)
}

pub(super) fn accept(
    mac: &Mac,
    bin: &str,
    c: &Service,
    since: Option<OffsetDateTime>,
) -> Result<bool> {
    let user = &c.status;
    let owner = service::account(Some(&user.user))?.0;
    let f = home_open(&user.home, &user.state, owner).context("open status receipt")?;
    let m = f.metadata()?;
    if since.is_some_and(|t| {
        OffsetDateTime::from(m.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH)) <= t
    }) {
        return Ok(false);
    }
    let mut buf = vec![];
    f.take((4 << 20) + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() <= 4 << 20, "oversized receipt");
    let report: Snapshot = serde_json::from_slice(&buf)?;
    if let Some(t) = since
        && (OffsetDateTime::parse(&report.checked, &Rfc3339)? <= t
            || OffsetDateTime::parse(&report.published, &Rfc3339)? <= t)
    {
        return Ok(false);
    }
    if since.is_some() || !report.published.is_empty() {
        ensure!(
            report.path == user.output
                && (1..=4 << 20).contains(&report.size)
                && report.digest.len() == 64
                && report.digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid page receipt"
        );
        report.coverage(c.version == 2, &routes::lines(DOMAINS)?)?;
        if uid() == 0 {
            deploy::page_as_user(mac, bin, user, owner, report.size, &report.digest)?;
        } else {
            verify_page(&user.home, owner, &user.output, report.size, &report.digest)?;
        }
    }
    report.outcome()
}
fn append(path: &str, line: &str) -> Result<()> {
    ensure!(line.len() <= 8192, "oversized status entry");
    let slot = |n| {
        if n == 0 {
            path.to_string()
        } else {
            format!("{path}.{n}")
        }
    };
    let mut gap = 3;
    let mut bytes = 0;
    for i in 0..=3 {
        if let Some(m) = optional(fs::symlink_metadata(slot(i)).map_err(Into::into))? {
            ensure!(
                m.is_file() && m.uid() == uid() && m.nlink() == 1 && m.len() <= 1 << 20,
                "unsafe or oversized status log"
            );
            if i == 0 {
                bytes = m.len();
            }
        } else {
            gap = gap.min(i);
        }
    }
    if bytes + line.len() as u64 > 1 << 20 {
        for i in (1..=gap).rev() {
            fs::rename(slot(i - 1), slot(i))?;
        }
    }
    private(path)?.write_all(line.as_bytes())?;
    Ok(())
}
pub(super) fn run(mac: &Mac, args: &[String]) -> Result<()> {
    let check = args.iter().any(|s| s == "-check");
    let output = flag(args, "-output").unwrap_or_default();
    ensure!(
        command_args(args, &["-output", "-state", "-log"], &["-check"])?.is_empty()
            && (check || service::valid_path(output)),
        "invalid status arguments"
    );
    let mut report = Snapshot {
        checked: stamp(),
        state: "OK".into(),
        ..Snapshot::default()
    };
    if let Err(err) = report.collect(mac, !check) {
        report.add("collection", false, err.to_string());
    }
    running()?;
    report.checks.sort_by(|a, b| a.name.cmp(&b.name));
    if check {
        println!(
            "state={} checked={} checks={} domain_routes={}",
            report.state,
            report.checked,
            report.checks.len(),
            report.domains.len()
        );
        for r in report
            .checks
            .iter()
            .chain(&report.domains)
            .filter(|r| r.issue())
        {
            println!("{}: {} {}", r.name, r.state, r.detail);
        }
        return Ok(());
    }
    let home = service::account(None)?.3;
    let file = format!("{home}/Library/Caches/network-split-log-guard.state");
    let state = flag(args, "-state").unwrap_or(&file);
    let hist = format!("{home}/Library/Logs/network-split-log-guard.log");
    let log = flag(args, "-log").unwrap_or(&hist);
    ensure!(
        service::valid_path(state)
            && service::valid_path(log)
            && state != output
            && state != log
            && output != log,
        "invalid status paths"
    );
    let _lock = record_lock(&format!("{state}.lock"))?.context("status publisher active")?;
    report.publish(output, state, log).inspect_err(|e| {
        let _ = append(
            log,
            &format!(
                "{} publish_failed={:?}\n",
                stamp(),
                e.to_string().chars().take(1024).collect::<String>()
            ),
        );
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{
        Record,
        rdata::{A, CNAME, SOA},
    };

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
        assert_eq!(got, (vec![b, a], true));
        assert_eq!(calls.len(), 6);
        assert!(calls[..3].iter().all(|(_, n)| n == YK_ROOT));
        assert_eq!(
            ykimg(local, &[], |ip, host| {
                assert_eq!((ip, host), (local, YK_ROOT));
                Ok(Some(vec![a]))
            })?,
            (vec![a], false)
        );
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
        let wired = Route {
            interface: "wired".into(),
            gateway: a.to_string(),
            reject: false,
        };
        let mut actual = wired.clone();
        assert_eq!(domain_route(&actual, &wired, true, true), "wired");
        actual.interface = "wireless".into();
        assert_eq!(domain_route(&actual, &wired, true, true), "drift");
        assert_eq!(domain_route(&actual, &wired, false, true), "bad");
        assert_eq!(
            domain_route(&actual, &wired, false, false),
            "policy-excluded"
        );
        Ok(())
    }

    #[test]
    fn page_check_requires_the_owner_exact_content_and_a_single_link() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = dir.path().to_str().unwrap();
        let path = format!("{home}/status.html");
        let digest = sha(b"ok");
        atomic(&path, b"ok", 0o600, true)?;
        let verify = || verify_page(home, uid(), &path, 2, &digest);
        verify()?;
        assert!(verify_page(home, 0, &path, 2, &digest).is_err());
        assert!(verify_page(home, uid(), &path, 1, &digest).is_err());
        fs::write(&path, b"no")?;
        assert!(verify().is_err());
        fs::write(&path, b"ok")?;
        let alias = format!("{home}/alias");
        fs::hard_link(&path, &alias)?;
        assert!(verify().is_err());
        fs::remove_file(&alias)?;
        std::os::unix::fs::symlink(&path, &alias)?;
        assert!(verify_page(home, uid(), &alias, 2, &digest).is_err());
        Ok(())
    }

    #[test]
    fn receipt_cannot_hide_missing_checks_or_changed_routes() -> Result<()> {
        let mut s = Snapshot {
            state: "OK".into(),
            checked: stamp(),
            ..Default::default()
        };
        for name in checks(true) {
            s.add(name, true, "<unsafe>");
        }
        let names = ["a.example".to_owned()];
        s.domains.push(Row {
            name: names[0].clone(),
            state: "wired".into(),
            ..Default::default()
        });
        assert_eq!(s.checks.len(), 22);
        s.coverage(true, &names)?;
        assert!(s.coverage(false, &names).is_err());
        assert!(s.outcome()?);
        let html = s.html();
        assert!(!html.contains("<unsafe>"));
        assert!(html.contains("&lt;unsafe&gt;"));
        let dir = tempfile::tempdir()?;
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700))?;
        let [path, state, log] =
            ["page", "state", "log"].map(|f| dir.path().join(f).display().to_string());
        s.publish(&path, &state, &log)?;
        let orig = fs::read(&log)?;
        s.checks.last_mut().unwrap().detail += "; 25 ms";
        s.publish(&path, &state, &log)?;
        assert_eq!(orig, fs::read(&log)?);
        let receipt: Snapshot = super::super::state(&state)?;
        assert_eq!(receipt.digest, sha(&fs::read(&path)?));
        s.domains[0].state = "drift".into();
        assert!(s.outcome().is_err());
        s.checks.pop();
        assert!(s.coverage(true, &names).is_err());
        Ok(())
    }
    #[test]
    fn resolver_and_dns_daemon_arguments() {
        assert!(!resolvers(
            "nameserver[0] : 10.0.0.2\nnameserver[1] : 1.1.1.1",
            "10.0.0.2"
        ));
        assert!(!resolvers("", "10.0.0.2"));
        assert!(external_args(&service::dns_job(
            false,
            Ipv4Addr::LOCALHOST,
            "a",
            "b"
        )));
        assert!(!external_args(
            &json!({"ProgramArguments":[EXTERNAL,"-C",DNS,"-C",DNS]})
        ));
    }
}
