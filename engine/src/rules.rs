use crate::{
    config::{Config, Domains, Kind, Line},
    names::{Decisions, Names},
};
use anyhow::{Context, Result, ensure};
use regex::bytes::{RegexSet, RegexSetBuilder};
use serde::Deserialize;
use std::{
    collections::HashMap,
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
    china: Ranges,
    sets: HashMap<Kind, Set>,
    policy: Option<Policy>,
    cache: PathBuf,
    names: Decisions,
}

impl Rules {
    pub fn new(c: &mut Config, path: &Path) -> Result<Self> {
        let mut sets = HashMap::new();
        for src in &c.rule_sources {
            let load = |path: &Path| Set::parse(src.kind, &read(path)?);
            let set = load(&c.cache_directory.join(src.kind.file()))
                .or_else(|_| load(&src.seed))
                .with_context(|| format!("no usable {:?} rules", src.kind))?;
            sets.insert(src.kind, set);
        }
        let mut china = Ranges::default();
        for value in std::mem::take(&mut c.china_cidr) {
            china.add(&value, false)?;
        }
        china.merge();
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
            china,
            sets,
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
                (&self.sets[&Kind::Foreign], Line::Foreign),
                (&self.sets[&Kind::Domestic], Line::Domestic),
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
        let mut filter = |is_cn: &dyn Fn(Ipv4Addr) -> bool| {
            let domestic = is_cn(first);
            if ips.len() > 1 {
                ips.retain(|ip| is_cn(*ip) == domestic);
            }
            if domestic {
                Line::Domestic
            } else {
                Line::Foreign
            }
        };
        Ok(match self.managed() {
            Some(table) => filter(&|ip| table.contains(ip)),
            None => {
                filter(&|ip| self.china.contains(ip) || self.sets[&Kind::China].ranges.contains(ip))
            }
        })
    }
    pub fn apply(&mut self, kind: Kind, data: &[u8]) -> Result<()> {
        let set = Set::parse(kind, data)?;
        self.private_cache()?;
        let mut f = tempfile::NamedTempFile::new_in(&self.cache)?;
        f.write_all(data)?;
        f.as_file().sync_all()?;
        f.persist(self.cache.join(kind.file()))?;
        self.sets.insert(kind, set);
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
