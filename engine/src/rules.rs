use crate::{
    config::{Config, Domains, Kind, Line},
    names::{Decisions, Names},
};
use anyhow::{Context, Result, ensure};
use regex::bytes::{RegexSet, RegexSetBuilder};
use serde::Deserialize;
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

pub const LIMIT: usize = 16 << 20;
pub(crate) const VERIFIED: &str = "# network-domain-engine verified IPv4 list v1\n";

pub(super) fn read(path: &Path) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= LIMIT as u64,
        "unsafe or oversized rule file"
    );
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    file.take(LIMIT as u64 + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() <= LIMIT, "oversized rule file");
    Ok(buf)
}

#[derive(Default)]
pub(super) struct Ranges(pub(super) Vec<(u32, u32)>);
pub(super) fn network(value: &str, strict: bool) -> Result<Option<(Ipv4Addr, u32)>> {
    let (address, mask) = value.split_once('/').unwrap_or((value, "32"));
    ensure!(strict || value.contains('/'), "missing CIDR prefix");
    let ip = address.parse::<IpAddr>()?;
    let bits = if strict && mask.contains('.') {
        let x = u32::from(mask.parse::<Ipv4Addr>()?);
        let m = if x != 0 && x.leading_zeros() > 0 {
            !x
        } else {
            x
        };
        ensure!(
            m.leading_ones() + m.trailing_zeros() == 32,
            "noncontiguous mask"
        );
        m.leading_ones()
    } else {
        ensure!(
            mask.bytes().all(|c| c.is_ascii_digit()),
            "invalid network prefix"
        );
        mask.parse::<u32>()?
    };
    let IpAddr::V4(ip) = ip else {
        ensure!(!strict && bits <= 128, "IPv4 policy required");
        return Ok(None);
    };
    ensure!(bits <= 32, "invalid IPv4 prefix");
    let start = u32::from(ip);
    let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
    ensure!(!strict || start & !mask == 0, "noncanonical address policy");
    Ok(Some((ip, bits)))
}
impl Ranges {
    fn add(&mut self, value: &str, strict: bool) -> Result<()> {
        if let Some((ip, bits)) = network(value, strict)? {
            let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
            let start = u32::from(ip);
            self.0.push((start & mask, start | !mask));
        }
        Ok(())
    }
    pub(super) fn merge(&mut self) {
        self.0.sort_unstable();
        self.0.dedup_by(|next, prev| {
            if next.0 > prev.1.saturating_add(1) {
                return false;
            }
            prev.1 = prev.1.max(next.1);
            true
        });
        self.0.shrink_to_fit();
    }
    pub(super) fn contains(&self, ip: Ipv4Addr) -> bool {
        let x = u32::from(ip);
        let at = self.0.partition_point(|&(_, hi)| hi < x);
        self.0.get(at).is_some_and(|&(lo, _)| lo <= x)
    }

    fn include(&mut self, fixed: &Self) {
        if !fixed.0.is_empty() {
            self.0.extend_from_slice(&fixed.0);
            self.merge();
        }
    }

    // Classify the whole interval around x, including gaps between domestic
    // ranges. A previous end is strictly below x and a next start above it.
    fn span(&self, x: u32) -> (u32, u32, Line) {
        let at = self.0.partition_point(|&(_, hi)| hi < x);
        let end = match self.0.get(at) {
            Some(&(lo, hi)) if lo <= x => return (lo, hi, Line::Domestic),
            Some(&(lo, _)) => lo - 1,
            None => u32::MAX,
        };
        let start = if at == 0 { 0 } else { self.0[at - 1].1 + 1 };
        (start, end, Line::Foreign)
    }

    fn filter(&self, first: Ipv4Addr, ips: &mut Vec<Ipv4Addr>) -> Line {
        if ips.len() == 1 {
            return if self.contains(first) {
                Line::Domestic
            } else {
                Line::Foreign
            };
        }
        let mut span = self.span(first.into());
        let chosen = span.2;
        // Reuse the search only within this DNS answer. Retain preserves
        // duplicates and order, which also determine node selection ties.
        ips.retain(|&ip| {
            let x = u32::from(ip);
            if x < span.0 || x > span.1 {
                span = self.span(x);
            }
            span.2 == chosen
        });
        chosen
    }
}

#[derive(Default)]
struct Set {
    exact: Names,
    suffix: Names,
    keywords: Vec<String>,
    regex: Option<RegexSet>,
    ranges: Ranges,
}

// Large rule downloads usually contain plain ASCII. Borrow those strings
// until the index is built. JSON escapes still need an owned decoded value.
#[derive(Default, Deserialize)]
struct Text<'a>(#[serde(borrow)] std::borrow::Cow<'a, str>);

impl AsRef<str> for Text<'_> {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document<'a> {
    version: u8,
    #[serde(borrow)]
    rules: Vec<Domains<Text<'a>>>,
}

impl Set {
    fn compile<T: AsRef<str>>(rules: Vec<Domains<T>>, kind: Option<Kind>) -> Result<Self> {
        let mut set = Set {
            exact: Names::build(rules.iter().flat_map(|d| &d.domain).map(AsRef::as_ref))?,
            suffix: Names::build(
                rules
                    .iter()
                    .flat_map(|d| &d.domain_suffix)
                    .map(AsRef::as_ref),
            )?,
            ..Self::default()
        };
        let mut patterns = Vec::new();
        for d in rules {
            let domains = d.domain.len()
                + d.domain_suffix.len()
                + d.domain_keyword.len()
                + d.domain_regex.len();
            if let Some(k) = kind {
                ensure!(
                    if k == Kind::China {
                        domains == 0
                    } else {
                        d.ip_cidr.is_empty()
                    },
                    "wrong rule type"
                );
            }
            ensure!(
                d.domain_keyword.iter().all(|s| !s.is_empty()),
                "empty keyword"
            );
            set.keywords.extend(d.domain_keyword);
            patterns.extend(d.domain_regex);
            for cidr in d.ip_cidr {
                set.ranges.add(cidr.as_ref(), false)?;
            }
        }
        if !patterns.is_empty() {
            set.regex = Some(RegexSetBuilder::new(patterns).unicode(false).build()?);
        }
        set.ranges.merge();
        ensure!(
            kind.is_none()
                || !set.exact.is_empty()
                || !set.suffix.is_empty()
                || !set.keywords.is_empty()
                || set.regex.is_some()
                || !set.ranges.0.is_empty(),
            "empty rule update"
        );
        Ok(set)
    }
    fn parse(kind: Kind, data: &[u8]) -> Result<Self> {
        ensure!(data.len() <= LIMIT, "oversized rule data");
        let doc: Document = serde_json::from_slice(data)?;
        ensure!((1..=3).contains(&doc.version), "invalid rule version");
        Self::compile(doc.rules, Some(kind))
    }
    fn matches(&self, name: &str) -> bool {
        self.exact.contains(name)
            || self.suffix.contains(name)
            || !self.suffix.is_empty()
                && name
                    .match_indices('.')
                    .any(|(i, _)| self.suffix.contains(&name[i + 1..]))
            || self.keywords.iter().any(|w| name.contains(w))
            || self
                .regex
                .as_ref()
                .is_some_and(|r| r.is_match(name.as_bytes()))
    }
}

#[derive(PartialEq)]
struct Signature(u64, u64, i64, i64, i64, i64, u64);

struct Policy {
    files: [PathBuf; 2],
    signature: Option<[Signature; 2]>,
    active: Option<Ranges>,
}

impl Policy {
    fn signature(&self) -> Result<[Signature; 2]> {
        let stat = |path: &Path| -> Result<Signature> {
            let m = fs::symlink_metadata(path)?;
            ensure!(m.is_file(), "invalid policy file");
            Ok(Signature(
                m.dev(),
                m.ino(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
                m.size(),
            ))
        };
        Ok([stat(&self.files[0])?, stat(&self.files[1])?])
    }
    fn refresh(&mut self) -> Result<()> {
        let signature = self.signature()?;
        if self.signature.as_ref() == Some(&signature) {
            return Ok(());
        }
        let mut ranges = Ranges::default();
        let mut managed = false;
        for (i, path) in self.files.iter().enumerate() {
            let data = read(path)?;
            ensure!(data.is_ascii(), "non-ASCII policy");
            let text = std::str::from_utf8(&data)?;
            if i == 0 {
                managed = text.starts_with(VERIFIED);
            }
            for line in text.split(['\n', '\r']) {
                let value = line.split('#').next().unwrap_or("").trim();
                if !value.is_empty() {
                    ranges.add(value, true)?;
                }
            }
        }
        ensure!(
            self.signature()? == signature,
            "address policy changed while reading"
        );
        ranges.merge();
        self.active = managed.then_some(ranges);
        self.signature = Some(signature);
        Ok(())
    }
}

pub struct Rules {
    protected: Set,
    local: Set,
    fixed: Ranges,
    china: Ranges,
    domestic: Set,
    foreign: Set,
    policy: Option<Policy>,
    cache: PathBuf,
    names: Decisions,
}

impl Rules {
    pub fn new(c: &mut Config, path: &Path) -> Result<Self> {
        let (mut domestic, mut foreign, mut china) = (None, None, None);
        for src in &c.rule_sources {
            let load = |path: &Path| Set::parse(src.kind, &read(path)?);
            let set = load(&c.cache_directory.join(src.kind.file()))
                .or_else(|_| load(&src.seed))
                .with_context(|| format!("no usable {:?} rules", src.kind))?;
            match src.kind {
                Kind::Domestic => domestic = Some(set),
                Kind::Foreign => foreign = Some(set),
                Kind::China => china = Some(set.ranges),
            }
        }
        let mut fixed = Ranges::default();
        for value in std::mem::take(&mut c.china_cidr) {
            fixed.add(&value, false)?;
        }
        fixed.merge();
        let mut china = china.context("missing IPv4 rules")?;
        china.include(&fixed);
        let managed = path == Path::new("/usr/local/etc/network-domain-proxy.json")
            && c.cache_directory == Path::new("/var/db/network-domain-proxy/independent-cache");
        Ok(Self {
            protected: Set::compile(vec![std::mem::take(&mut c.protected_foreign)], None)?,
            local: Set::compile(vec![std::mem::take(&mut c.local_domestic)], None)?,
            policy: managed.then(|| Policy {
                files: [
                    "/usr/local/etc/china_ip_list.txt".into(),
                    "/usr/local/etc/domestic_extra_routes.txt".into(),
                ],
                signature: None,
                active: None,
            }),
            fixed,
            china,
            domestic: domestic.context("missing domestic rules")?,
            foreign: foreign.context("missing foreign rules")?,
            cache: c.cache_directory.clone(),
            names: Decisions::default(),
        })
    }
    pub fn private_cache(&self) -> Result<()> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.cache)?;
        let m = fs::symlink_metadata(&self.cache)?;
        ensure!(m.is_dir() && m.mode() & 0o077 == 0, "unsafe rule cache");
        Ok(())
    }
    pub fn domain(&mut self, name: &str) -> Option<Line> {
        self.names.resolve(name, || {
            [
                (&self.protected, Line::Foreign),
                (&self.local, Line::Domestic),
                (&self.foreign, Line::Foreign),
                (&self.domestic, Line::Domestic),
            ]
            .into_iter()
            .find_map(|(s, l)| s.matches(name).then_some(l))
        })
    }
    fn managed(&mut self) -> Option<&Ranges> {
        let p = self.policy.as_mut()?;
        // A transient read error must retain the last complete managed snapshot.
        let _ = p.refresh();
        p.active.as_ref()
    }
    pub fn skip(&mut self, kind: Kind) -> bool {
        kind == Kind::China && self.managed().is_some()
    }
    pub fn group(&mut self, ips: &mut Vec<Ipv4Addr>) -> Result<Line> {
        let first = *ips.first().context("no IPv4 answers")?;
        let table = match self.managed() {
            Some(active) => active,
            None => &self.china,
        };
        Ok(table.filter(first, ips))
    }
    pub fn apply(&mut self, kind: Kind, data: &[u8]) -> Result<()> {
        let mut set = Set::parse(kind, data)?;
        // Keep the downloaded document intact. Only its in-memory fallback
        // includes the fixed ranges. A verified managed table stands alone.
        if kind == Kind::China {
            set.ranges.include(&self.fixed);
        }
        self.private_cache()?;
        let mut f = tempfile::NamedTempFile::new_in(&self.cache)?;
        f.write_all(data)?;
        f.as_file().sync_all()?;
        f.persist(self.cache.join(kind.file()))?;
        match kind {
            Kind::China => self.china = set.ranges,
            Kind::Domestic => self.domestic = set,
            Kind::Foreign => self.foreign = set,
        }
        if kind != Kind::China {
            self.names.clear();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacing_one_set_preserves_precedence_and_invalidates_prior_decisions() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (_, mut rules, _) = crate::tests::fixture(root.path())?;
        let name = "edge.example.test";
        let both = br#"{"version":2,"rules":[{"domain":["edge.example.test","video.local.test","protected.local.test"]}]}"#;
        let other = br#"{"version":2,"rules":[{"domain":["other.example.test"]}]}"#;
        assert_eq!(rules.domain(name), None);
        rules.apply(Kind::Domestic, both)?;
        assert_eq!(rules.domain(name), Some(Line::Domestic));
        rules.apply(Kind::Foreign, both)?;
        assert_eq!(rules.domain(name), Some(Line::Foreign));
        assert_eq!(rules.domain("video.local.test"), Some(Line::Domestic));
        assert_eq!(rules.domain("protected.local.test"), Some(Line::Foreign));
        rules.apply(Kind::Foreign, other)?;
        assert_eq!(rules.domain(name), Some(Line::Domestic));
        rules.apply(Kind::Domestic, other)?;
        assert_eq!(rules.domain(name), None);
        assert_eq!(rules.domain("other.example.test"), Some(Line::Foreign));
        Ok(())
    }

    #[test]
    fn answer_filter_matches_individual_queries_including_gaps_and_edges() {
        let mut state = 41u32;
        for ranges in [
            vec![],
            vec![(0, u32::MAX)],
            vec![(0, 0), (5, 10), (12, 13), (u32::MAX, u32::MAX)],
            (0..76).map(|i| (i * 41 + 1, i * 41 + 17)).collect(),
        ] {
            let table = Ranges(ranges);
            let edges = [0, 1, 4, 5, 10, 11, 12, 13, 14, u32::MAX - 1, u32::MAX];
            for i in 0..1024 {
                let mut ips: Vec<_> = (0..=i % 64)
                    .map(|j| {
                        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                        let x = if j % 3 == 0 {
                            edges[(i + j) % edges.len()]
                        } else {
                            (state >> 16) % 4096
                        };
                        Ipv4Addr::from(x)
                    })
                    .collect();
                let mut reference = ips.clone();
                let first = table.contains(reference[0]);
                reference.retain(|&ip| table.contains(ip) == first);
                assert_eq!(table.filter(ips[0], &mut ips) == Line::Domestic, first);
                assert_eq!(ips, reference);
            }
        }
    }

    #[test]
    fn fixed_ranges_survive_updates_but_do_not_override_managed_policy() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (mut c, _, _) = crate::tests::fixture(root.path())?;
        c.china_cidr = vec!["1.1.1.0/24".into(), "223.5.5.128/25".into()];
        let mut rules = Rules::new(&mut c, &root.path().join("config.json"))?;
        let fixed = Ipv4Addr::new(1, 1, 1, 1);
        let old = Ipv4Addr::new(223, 5, 5, 1);
        let overlap = Ipv4Addr::new(223, 5, 5, 160);
        let new = Ipv4Addr::new(8, 8, 8, 8);
        let check = |r: &mut Rules, expected: &[Ipv4Addr]| -> Result<()> {
            let mut ips = vec![fixed, old, overlap, new, fixed];
            assert_eq!(r.group(&mut ips)?, Line::Domestic);
            assert_eq!(ips, expected);
            Ok(())
        };
        check(&mut rules, &[fixed, old, overlap, fixed])?;
        let update = br#"{"version":2,"rules":[{"ip_cidr":["8.8.8.0/24"]}]}"#;
        rules.apply(Kind::China, update)?;
        assert_eq!(fs::read(rules.cache.join(Kind::China.file()))?, update);
        check(&mut rules, &[fixed, overlap, new, fixed])?;
        assert!(rules.apply(Kind::China, b"bad").is_err());
        check(&mut rules, &[fixed, overlap, new, fixed])?;
        let files = [root.path().join("managed"), root.path().join("extra")];
        fs::write(&files[0], format!("{VERIFIED}223.5.5.0/25\n"))?;
        fs::write(&files[1], b"")?;
        rules.policy = Some(Policy {
            files,
            signature: None,
            active: None,
        });
        let mut ips = vec![fixed, old, overlap, new];
        assert_eq!(rules.group(&mut ips)?, Line::Foreign);
        assert_eq!(ips, [fixed, overlap, new]);
        assert!(rules.group(&mut Vec::new()).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "explicit IPv4 answer classification benchmark"]
    fn group_answers() -> Result<()> {
        use std::{hint::black_box, time::Instant};
        let root = tempfile::tempdir()?;
        let (_, mut rules, _) = crate::tests::fixture(root.path())?;
        let table = &mut rules.china;
        table.0 = (0..8192u32)
            .map(|n| {
                let start = 0x0100_0000 + n * 512;
                (start, start + 255)
            })
            .collect();
        for (count, step) in [(1, 1), (2, 1), (8, 1), (64, 1), (64, 769)] {
            let mut ips = Vec::with_capacity(count);
            let start = Instant::now();
            for i in 0..16384u32 {
                let base = 0x0100_0000 + (i * 7919 % 16384) * 256;
                ips.clear();
                ips.extend((0..count).map(|j| Ipv4Addr::from(base + j as u32 * step)));
                black_box(rules.group(black_box(&mut ips))?);
                black_box(&ips);
            }
            println!(
                "group_{count}_{step} ns={:.2}",
                start.elapsed().as_nanos() as f64 / 16384.
            );
        }
        Ok(())
    }

    #[test]
    fn borrowed_and_escaped_rules_outlive_the_source_buffer() -> Result<()> {
        let rules = {
            let json = br#"{"version":2,"rules":[{"domain":["MiXed.Example.","a\u002eb"]},{"domain_suffix":["Sub.Example"],"domain_regex":["^vid[0-9]+[.]example$"],"domain_keyword":["needle"]}]}"#.to_vec();
            let doc: Document = serde_json::from_slice(&json)?;
            assert!(matches!(
                doc.rules[0].domain[0].0,
                std::borrow::Cow::Borrowed(_)
            ));
            assert!(matches!(
                doc.rules[0].domain[1].0,
                std::borrow::Cow::Owned(_)
            ));
            Set::parse(Kind::Domestic, &json)?
        };
        for host in [
            "mixed.example",
            "a.b",
            "a.sub.example",
            "sub.example",
            "vid3.example",
            "needle.test",
        ] {
            assert!(rules.matches(host), "{host}");
        }
        for host in [
            "a.mixed.example",
            "a.sub.example.com",
            "notsub.example",
            "vid.example",
        ] {
            assert!(!rules.matches(host), "{host}");
        }
        let ip = br#"{"version":2,"rules":[{"ip_cidr":["223.5.5.0\/24"]}]}"#;
        assert!(
            Set::parse(Kind::China, ip)?
                .ranges
                .contains(Ipv4Addr::new(223, 5, 5, 5))
        );
        assert!(Set::parse(Kind::Foreign, ip).is_err());
        for invalid in [
            br#"{"domain":["a..b"]}"#.as_slice(),
            br#"{"extra":[]}"#,
            br#"{"domain_regex":["("]}"#,
        ] {
            let doc = format!(
                r#"{{"version":2,"rules":[{}]}}"#,
                std::str::from_utf8(invalid)?
            );
            assert!(Set::parse(Kind::Domestic, doc.as_bytes()).is_err());
        }
        Ok(())
    }
    #[test]
    fn verified_ranges_survive_partial_replacement_and_refresh_atomically() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut policy = Policy {
            files: [root.path().join("table"), root.path().join("extra")],
            signature: None,
            active: None,
        };
        fs::write(
            &policy.files[0],
            format!("{VERIFIED}1.1.1.0/25\n1.1.1.128/25\n"),
        )?;
        fs::write(&policy.files[1], "8.8.8.8\n")?;
        policy.refresh()?;
        let ip = Ipv4Addr::new(1, 1, 1, 1);
        assert!(policy.active.as_ref().unwrap().contains(ip));
        assert_eq!(policy.active.as_ref().unwrap().0.len(), 2);
        fs::write(&policy.files[0], "broken")?;
        assert!(policy.refresh().is_err());
        assert!(policy.active.as_ref().unwrap().contains(ip));
        fs::write(&policy.files[0], format!("{VERIFIED}223.5.5.0/24\n"))?;
        policy.refresh()?;
        let ranges = policy.active.as_ref().unwrap();
        assert!(!ranges.contains(ip));
        assert!(ranges.contains(Ipv4Addr::new(223, 5, 5, 5)));
        assert!(ranges.contains(Ipv4Addr::new(8, 8, 8, 8)));
        Ok(())
    }
}
