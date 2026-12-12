//! A transaction keeps the prior policy authoritative until both egress
//! probes and a fresh kernel table agree. Retries use only the recorded delta.
use super::*;
use crate::{
    addresses::{self, Prefix},
    rules::Ranges,
};
use routes::{Route, cidr, prefix_arg};
const REFRESH: &str = "/var/db/china-route.flock.refresh.json";
const FEED: &str =
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/cn.json";
type Table = HashMap<Prefix, bool>;
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Schedule {
    #[serde(rename = "Next")]
    next: String,
    #[serde(rename = "ETag")]
    etag: String,
    #[serde(rename = "PolicyHash")]
    hash: String,
}
impl Schedule {
    fn postpone(&mut self, secs: i64) -> Result<()> {
        self.next = OffsetDateTime::from_unix_timestamp(now() + secs)?.format(&Rfc3339)?;
        save(REFRESH, self)
    }
}
pub(super) fn due() -> bool {
    if routes::pending() {
        return true;
    }
    match optional(state::<Schedule>(REFRESH)) {
        Ok(None) => true,
        Ok(Some(s)) => OffsetDateTime::parse(&s.next, &Rfc3339)
            .is_ok_and(|t| !(1..=7200).contains(&(t.unix_timestamp() - now()))),
        Err(e) => {
            log(GUARD_LOG, format!("invalid address refresh schedule {e}"));
            false
        }
    }
}
#[derive(Serialize, Deserialize, Clone, Default, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Delta {
    add: Option<Vec<String>>,
    retire: Option<Vec<String>>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Journal {
    boot: String,
    old_hash: String,
    new_hash: String,
    extra_hash: String,
    wired: Route,
    delta: Delta,
}
impl Delta {
    fn new(add: &[Prefix], retire: &[Prefix]) -> Self {
        let names = |p: &[Prefix]| Some(p.iter().copied().map(cidr).collect());
        Self {
            add: names(add),
            retire: names(retire),
        }
    }
    fn parts(&self) -> Result<[Vec<Prefix>; 2]> {
        let mut seen = HashSet::new();
        let mut decode = |list: &Option<Vec<String>>| -> Result<Vec<Prefix>> {
            let mut out = vec![];
            for raw in list.iter().flatten() {
                let (ip, bits) = crate::rules::network(raw, true)?.context("expected IPv4")?;
                ensure!(
                    bits >= 8 && addresses::public_network(ip, bits),
                    "unsafe pending route"
                );
                let p = (
                    u32::from(ip),
                    u32::from(ip) | u32::MAX.checked_shr(bits).unwrap_or(0),
                );
                ensure!(
                    cidr(p) == *raw && seen.insert(p) && seen.len() <= 2048,
                    "invalid pending delta"
                );
                out.push(p);
            }
            Ok(out)
        };
        Ok([decode(&self.add)?, decode(&self.retire)?])
    }
}
fn read(path: &str) -> Result<Vec<u8>> {
    load(path, 4 << 20, Some((0o644, 0)))
}
fn verify(mac: &Mac, r: &Routes) -> Result<()> {
    let def = routes::lookup(mac, "default")?.context("missing default route")?;
    ensure!(
        !def.reject && def.interface == r.wifi_interface && mac.blocks()? == [None, None],
        "Wi-Fi unavailable"
    );
    for (host, want) in [("www.baidu.com", r.wired()), ("1.1.1.1", def)] {
        let result = health::probe(mac, host, true);
        let ip = result.remote.context("missing endpoint")?;
        ensure!(
            result.error.is_empty()
                && (200..400).contains(&result.status)
                && addresses::public_network(ip, 32)
                && result.interface == want.interface
                && (want != r.wired() || result.local == Some(r.wired_ip))
                && routes::lookup(mac, &ip.to_string())?.as_ref() == Some(&want),
            "failed egress validation for {host}"
        );
    }
    running()
}
fn snapshot(r: &Routes) -> Result<Table> {
    crate::rejects::wired_prefixes(&r.wired_interface, r.wired_gateway)
}
fn check(table: &Table, add: &[Prefix], retire: &[Prefix]) -> Result<()> {
    ensure!(
        add.iter().all(|p| !table.contains_key(p))
            && retire.iter().all(|p| table.get(p) == Some(&true)),
        "unexpected route ownership"
    );
    Ok(())
}
fn changes(
    h: &dyn Host,
    r: &Routes,
    d: [&[Prefix]; 2],
    before: &Table,
    mut attempt: Option<&mut Delta>,
    end: Instant,
) -> Result<()> {
    let gw = r.wired_gateway.to_string();
    for (op, list) in ["add", "delete"].into_iter().zip(d) {
        for &p in list {
            ensure!(Instant::now() < end, "address transaction expired");
            if attempt.is_some() {
                running()?;
            }
            let current = before.get(&p);
            ensure!(current != Some(&false), "conflicting route {}", cidr(p));
            if current.is_some() == (op == "add") {
                continue;
            }
            let (kind, target) = prefix_arg(p);
            let mut args = vec![ROUTE, "-n", op, kind, &target, &gw];
            if op == "add" {
                args.extend(["-ifp", &r.wired_interface]);
            }
            let result = h.exec(&args, 5);
            if let Some(a) = attempt.as_deref_mut() {
                if op == "delete" {
                    a.retire.get_or_insert_default().push(cidr(p));
                } else if !result.as_ref().is_ok_and(|v| v.suffix("File exists")) {
                    a.add.get_or_insert_default().push(cidr(p));
                }
            }
            result?.ok()?;
        }
    }
    Ok(())
}

fn recover(h: &dyn Host, r: &Routes) -> Result<()> {
    let j: Journal = state(PENDING)?;
    let hash = sha(&read(CHINA)?);
    ensure!(
        j.wired == r.wired()
            && routes::valid_boot(&j.boot)
            && j.extra_hash == sha(&read(EXTRA)?)
            && j.old_hash.len() == 64
            && j.new_hash.len() == 64
            && (j.old_hash == hash || j.new_hash == hash),
        "incompatible address journal"
    );
    let [add, retire] = j.delta.parts()?;
    if j.boot != routes::boot(h)? {
        private(routes::MARKER)?;
    } else if hash == j.old_hash {
        changes(
            h,
            r,
            [&retire, &add],
            &snapshot(r)?,
            None,
            Instant::now() + Duration::from_secs(60),
        )?;
        check(&snapshot(r)?, &add, &retire)?;
    }
    fs::remove_file(PENDING)?;
    Ok(())
}
fn coverage(r: &Ranges, (lo, hi): Prefix) -> u64 {
    let start = r.0.partition_point(|&(_, b)| b < lo);
    r.0[start..]
        .iter()
        .take_while(|&&(a, _)| a <= hi)
        .map(|&(a, b)| u64::from(b.min(hi) - a.max(lo)) + 1)
        .sum()
}
fn overrides(
    table: &Table,
    base: &[u8],
    next: &[u8],
    extra: &[u8],
    retire: &[Prefix],
) -> Result<()> {
    let extra = addresses::prefixes(extra)?;
    let combined = |data: &[u8]| -> Result<Ranges> {
        let mut ranges = Ranges(addresses::prefixes(data)?);
        ranges.0.extend_from_slice(&extra);
        ranges.merge();
        Ok(ranges)
    };
    let (old, new) = (combined(base)?, combined(next)?);
    let mut union = Ranges(old.0.clone());
    union.0.extend_from_slice(&new.0);
    union.merge();
    let retire: HashSet<_> = retire.iter().collect();
    for (&p, &wired) in table {
        if !retire.contains(&p) {
            ensure!(
                coverage(&union, p) <= coverage(if wired { &new } else { &old }, p),
                "unmanaged route overlaps {}",
                cidr(p)
            );
        }
    }
    Ok(())
}
fn apply(
    mac: &Mac,
    r: &Routes,
    base: &[u8],
    extra: &[u8],
    next: &[u8],
    plan: &addresses::Plan,
) -> Result<()> {
    let end = Instant::now() + Duration::from_secs(120);
    verify(mac, r)?;
    let _bindings = exclusive(BIND_LOCK)?;
    ensure!(!routes::pending(), "pending update");
    let mut journal = Journal {
        boot: routes::boot(mac)?,
        old_hash: sha(base),
        new_hash: sha(next),
        extra_hash: sha(extra),
        wired: r.wired(),
        delta: Delta::new(&plan.add, &plan.retire),
    };
    let unchanged = || -> Result<()> {
        ensure!(
            read(CHINA)? == base && read(EXTRA)? == extra,
            "policy changed during refresh"
        );
        Ok(())
    };
    unchanged()?;
    let table = snapshot(r)?;
    check(&table, &plan.add, &plan.retire)?;
    overrides(&table, base, next, extra, &plan.retire)?;
    save(PENDING, &journal)?;
    let mut attempt = Delta::default();
    let result = changes(
        mac,
        r,
        [&plan.add, &plan.retire],
        &table,
        Some(&mut attempt),
        end,
    );
    if result.is_err() {
        journal.delta = attempt;
        save(PENDING, &journal)?;
    }
    let result = result.and_then(|()| {
        check(&snapshot(r)?, &plan.retire, &plan.add)?;
        verify(mac, r)?;
        let table = snapshot(r)?;
        check(&table, &plan.retire, &plan.add)?;
        overrides(&table, base, next, extra, &plan.retire)?;
        unchanged()?;
        running()?;
        atomic(CHINA, next, 0o644, false)
    });
    if let Err(e) = result {
        recover(mac, r)
            .with_context(|| format!("address update failed ({e}), rollback pending"))?;
        return Err(e);
    }
    fs::remove_file(PENDING)?;
    log(
        GUARD_LOG,
        format!(
            "domestic update verified added={} retired={}",
            plan.add.len(),
            plan.retire.len()
        ),
    );
    Ok(())
}
fn encode(plan: &addresses::Plan) -> String {
    let mut next = String::from("# network-domain-engine verified IPv4 list v1\n");
    for &p in &plan.next {
        next.push_str(&cidr(p));
        next.push('\n');
    }
    next
}

pub(super) fn sync(mac: &Mac, r: &Routes) -> Result<()> {
    let _deploy = exclusive(DEPLOY_LOCK)?;
    if routes::pending() {
        return recover(mac, r);
    }
    if !due() {
        return Ok(());
    }
    let mut s = optional(state::<Schedule>(REFRESH))?.unwrap_or_default();
    s.postpone(900)?;
    let (base, extra) = (read(CHINA)?, read(EXTRA)?);
    if s.hash != sha(&base) + &sha(&extra) {
        s.etag.clear();
    }
    let cfg = crate::config::Config::load(Path::new(PROXY))?;
    ensure!(
        cfg.foreign.interface == r.wifi_interface
            && cfg.foreign.dns.hosts.is_empty()
            && cfg.cache_directory == Path::new("/var/db/network-domain-proxy/independent-cache"),
        "unexpected address source"
    );
    let src = cfg
        .rule_sources
        .iter()
        .find(|s| s.kind == crate::config::Kind::China && s.url == FEED)
        .context("unapproved address source")?;
    let resolver = crate::dns::Outbound::new(cfg.foreign)?;
    let etag = (!s.etag.is_empty()).then_some(s.etag.as_str());
    let fetched =
        mac.local(async { timeout(Duration::from_secs(20), resolver.fetch(src, etag)).await? })?;
    if let Some((data, tag)) = fetched {
        ensure!(
            !data.is_empty() && data.len() <= 4 << 20,
            "invalid feed size"
        );
        let plan = addresses::plan(&base, &extra, &data)?;
        let next = encode(&plan);
        if next.as_bytes() != base {
            apply(mac, r, &base, &extra, next.as_bytes(), &plan)?;
        }
        s.etag = tag.unwrap_or_default();
        s.hash = sha(next.as_bytes()) + &sha(&extra);
    }
    s.postpone(3600)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "local address files and read-only kernel snapshot"]
    fn local_address_plan() -> Result<()> {
        let dir = std::env::var_os("NETWORK_TEST_ADDRESS_DIR").context("no address directory")?;
        let data = |file: &str| fs::read(Path::new(&dir).join(file));
        let old = data("china_ip_list.txt")?;
        let extra = data("domestic_extra_routes.txt")?;
        let src = data("network-domain-rules-independent/china.json")?;
        let plan = addresses::plan(&old, &extra, &src)?;
        let next = encode(&plan);
        let second = addresses::plan(next.as_bytes(), &extra, &src)?;
        ensure!(
            next == encode(&second) && second.add.is_empty() && second.retire.is_empty(),
            "unstable second pass"
        );
        if std::env::var("NETWORK_TEST_ADDRESS_TABLE").as_deref() == Ok("1") {
            let host = Mac::new()?;
            let want = routes::lookup(&host, "223.5.5.5")?.context("missing control route")?;
            ensure!(!want.reject, "control route rejected");
            let table = crate::rejects::wired_prefixes(&want.interface, want.gateway.parse()?)?;
            check(&table, &plan.add, &plan.retire)?;
            overrides(&table, &old, next.as_bytes(), &extra, &plan.retire)?;
        }
        println!(
            "add={} retire={} repeated_changes=0",
            plan.add.len(),
            plan.retire.len()
        );
        Ok(())
    }
    #[test]
    fn never_delete_a_competing_addition_during_rollback() -> Result<()> {
        struct Competitor;
        impl Host for Competitor {
            fn blocks(&self) -> Result<crate::rejects::Blocks> {
                bail!("unexpected route snapshot")
            }
            fn up(&self, _: &str, _: Option<Ipv4Addr>) -> Result<bool> {
                bail!("unexpected interface query")
            }
            fn exec(&self, args: &[&str], _: u64) -> Result<Response> {
                ensure!(args[2] == "add", "unexpected operation");
                Ok(Response {
                    code: 1,
                    out: String::new(),
                    err: "route: File exists\n".into(),
                })
            }
        }
        let mut attempt = Delta::default();
        let cfg = super::super::tests::config();
        let p = (0x01010100, 0x010101ff);
        assert!(
            changes(
                &Competitor,
                &cfg.routes,
                [&[p], &[]],
                &Table::new(),
                Some(&mut attempt),
                Instant::now() + Duration::from_secs(1)
            )
            .is_err()
        );
        assert_eq!(attempt, Delta::default());
        Ok(())
    }
    #[test]
    fn overlapping_more_specific_coverage_and_journal_validation() -> Result<()> {
        let p = (0x01010100, 0x010101ff);
        let old = b"1.1.1.0/24\n";
        let new = b"1.1.1.0/25\n";
        assert!(overrides(&HashMap::from([(p, true)]), old, new, &[], &[]).is_err());
        assert!(overrides(&HashMap::from([(p, false)]), new, old, &[], &[]).is_err());
        let delta = Delta::new(&[p], &[]);
        assert_eq!(delta.parts()?[0], [p]);
        assert!(Delta::new(&[p], &[p]).parts().is_err());
        assert!(
            Delta::new(&[(0x0a000000, 0x0affffff)], &[])
                .parts()
                .is_err()
        );
        assert!(check(&HashMap::from([(p, true)]), &[p], &[]).is_err());
        assert!(check(&HashMap::from([(p, false)]), &[], &[p]).is_err());
        Ok(())
    }
}
