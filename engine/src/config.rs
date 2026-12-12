use anyhow::{Context, Result, ensure};
use hyper::Uri;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::File,
    io::Read,
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Line {
    Domestic,
    Foreign,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Domestic,
    Foreign,
    China,
}

impl Kind {
    pub fn file(self) -> &'static str {
        match self {
            Self::China => "china.json",
            Self::Domestic => "domestic.json",
            Self::Foreign => "foreign.json",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub kind: Kind,
    pub url: String,
    pub seed: PathBuf,
    pub interval: String,
}

impl Source {
    pub fn period(&self) -> Result<Duration> {
        let mut value = self.interval.as_str();
        let mut seconds = 0.0;
        while !value.is_empty() {
            let n = value
                .find(|c: char| !c.is_ascii_digit() && c != '.')
                .context("missing interval unit")?;
            let number = value[..n].parse::<f64>()?;
            let tail = &value[n..];
            let (unit, scale) = [("ms", 0.001), ("s", 1.), ("m", 60.), ("h", 3600.)]
                .into_iter()
                .find(|(unit, _)| tail.starts_with(unit))
                .context("invalid interval")?;
            seconds += number * scale;
            value = &tail[unit.len()..];
        }
        ensure!(
            (0.1..=604800.).contains(&seconds),
            "rule interval out of range"
        );
        Ok(Duration::from_secs_f64(seconds))
    }

    pub fn uri(&self) -> Result<Uri> {
        ensure!(!self.url.contains('#'), "rule URL fragment");
        let uri = self.url.parse::<Uri>()?;
        let auth = uri.authority().context("missing rule origin")?;
        ensure!(!auth.as_str().contains('@'), "rule URL credentials");
        let name = host(auth.host())?;
        ensure!(
            uri.scheme_str() == Some("https")
                || (uri.scheme_str() == Some("http")
                    && name.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())),
            "rule downloads require HTTPS outside loopback"
        );
        Ok(uri)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Egress {
    pub interface: String,
    pub dns: Dns,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns {
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub server_name: String,
    #[serde(default)]
    pub hosts: HashMap<String, Vec<Ipv4Addr>>,
}

pub(crate) struct ParseText<F>(pub F);

impl<'de, T, F: FnOnce(&str) -> Result<T>> serde::de::Visitor<'de> for ParseText<F> {
    type Value = T;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a rule string")
    }
    fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<T, E> {
        (self.0)(s).map_err(E::custom)
    }
}

impl<'de, T, F: FnOnce(&str) -> Result<T>> serde::de::DeserializeSeed<'de> for ParseText<F> {
    type Value = T;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<T, D::Error> {
        d.deserialize_str(self)
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Domains {
    pub domain: crate::names::NameList,
    pub domain_suffix: crate::names::NameList,
    pub domain_keyword: Vec<String>,
    pub domain_regex: Vec<String>,
    pub ip_cidr: Vec<crate::rules::Cidr>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    version: u32,
    pub listen: SocketAddrV4,
    #[serde(default)]
    pub max_clients: usize,
    pub domestic: Egress,
    pub foreign: Egress,
    #[serde(default)]
    pub protected_foreign: Domains,
    #[serde(default)]
    pub local_domestic: Domains,
    #[serde(default)]
    pub china_cidr: Vec<crate::rules::Cidr>,
    pub cache_directory: PathBuf,
    pub rule_sources: Vec<Source>,
}

pub(super) struct InputBuffer(memmap2::MmapMut);

impl InputBuffer {
    pub fn new(limit: usize) -> Result<Self> {
        Ok(Self(memmap2::MmapMut::map_anon(
            limit.checked_add(1).context("input limit overflow")?,
        )?))
    }

    pub fn read(&mut self, source: impl Read, error: &'static str) -> Result<&[u8]> {
        let size = self.0.len();
        let used = std::io::copy(&mut source.take(size as u64), &mut &mut self.0[..])? as usize;
        ensure!(used < size, error);
        Ok(&self.0[..used])
    }
}

#[test]
fn input_buffer_checks_real_length_and_reuses_only_the_read_prefix() -> Result<()> {
    let mut input = InputBuffer::new(4)?;
    assert_eq!(input.read(&b"1234"[..], "oversize")?, b"1234");
    assert_eq!(input.read(&b"1"[..], "oversize")?, b"1");
    assert_eq!(input.read(std::io::empty(), "oversize")?, b"");
    assert_eq!(
        input
            .read(&b"12345"[..], "oversize")
            .unwrap_err()
            .to_string(),
        "oversize"
    );
    assert!(input.read(std::io::repeat(0), "oversize").is_err());
    assert_eq!(input.read(&b"ok"[..], "oversize")?, b"ok");
    assert!(InputBuffer::new(usize::MAX).is_err());
    Ok(())
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let mut c: Config = serde_json::from_slice(
            InputBuffer::new(4 << 20)?.read(File::open(path)?, "configuration too large")?,
        )?;
        ensure!(
            c.version == 1 && c.listen.ip().is_loopback() && c.listen.port() != 0,
            "invalid version or listener"
        );
        if c.max_clients == 0 {
            c.max_clients = 512;
        }
        ensure!(
            c.max_clients <= 4096 && c.cache_directory.is_absolute(),
            "invalid limit or cache"
        );
        ensure!(
            c.domestic.interface != c.foreign.interface,
            "interfaces must differ"
        );
        for e in [&c.domestic, &c.foreign] {
            ensure!(
                !e.interface.trim().is_empty() && !e.interface.contains('\0'),
                "missing interface"
            );
            if e.dns.hosts.is_empty() {
                ensure!(public(e.dns.address.parse()?), "invalid DoH server IP");
                host(&e.dns.server_name)?;
            } else {
                for (key, ips) in &e.dns.hosts {
                    host(key)?;
                    ensure!(!ips.is_empty(), "empty fixture");
                }
            }
        }
        ensure!(
            c.rule_sources.len() == 3
                && [Kind::Domestic, Kind::Foreign, Kind::China]
                    .iter()
                    .all(|k| c.rule_sources.iter().any(|s| s.kind == *k)),
            "invalid rule sets"
        );
        for source in &c.rule_sources {
            ensure!(source.seed.is_absolute(), "invalid seed path");
            source.uri()?;
            source.period()?;
        }
        Ok(c)
    }
}

pub fn host(s: &str) -> Result<String> {
    Ok(checked(s)?.to_ascii_lowercase())
}

pub const MAX_HOST_LEN: usize = 253;

pub fn checked(s: &str) -> Result<&str> {
    let s = s.strip_suffix('.').unwrap_or(s);
    ensure!(
        s.len() <= MAX_HOST_LEN
            && s.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
            }),
        "invalid IPv4 destination or hostname"
    );
    Ok(s)
}

pub fn public(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || a == 0
        || a >= 224
        || a == 100 && (64..=127).contains(&b)
        || a == 198 && (b == 18 || b == 19))
}
