#[path = "system_dns/mod.rs"]
pub(crate) mod worker;
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{HashMap, HashSet},
    fs::OpenOptions,
    io::Read,
    net::Ipv4Addr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const MAX_POLICY: usize = 1 << 20;
const REQUIRED: [&str; 8] = [
    "bind-interfaces",
    "no-resolv",
    "filter-AAAA",
    "domain-needed",
    "bogus-priv",
    "stop-dns-rebind",
    "dns-loop-detect",
    "local-service",
];

type Servers = smallvec::SmallVec<[Ipv4Addr; 2]>;

#[derive(Debug)]
struct Policy {
    port: u16,
    listen: Vec<Ipv4Addr>,
    servers: Servers,
    domains: HashMap<Box<str>, Servers>,
    cache_entries: u32,
    max_ttl: u32,
    cache_ttl: u32,
    query_log: PathBuf,
}

fn domain(value: &str) -> Result<&str> {
    let s = value.strip_suffix('.').unwrap_or(value);
    ensure!(
        s.len() <= 253
            && s.split('.').all(|part| (1..=63).contains(&part.len())
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')),
        "invalid DNS suffix"
    );
    Ok(s)
}

fn number(value: &str, max: u32) -> Result<u32> {
    ensure!(
        value.bytes().all(|v| v.is_ascii_digit()),
        "invalid DNS limit"
    );
    let n = value.parse::<u32>()?;
    ensure!(n <= max, "DNS limit exceeded");
    Ok(n)
}

impl Policy {
    fn load(path: &Path) -> Result<Self> {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let m = f.metadata()?;
        ensure!(
            m.is_file() && m.size() <= MAX_POLICY as u64 && m.nlink() == 1 && m.mode() & 0o022 == 0,
            "invalid DNS policy file"
        );
        let mut data = String::with_capacity(m.len() as usize);
        f.take((MAX_POLICY + 1) as u64).read_to_string(&mut data)?;
        Self::parse(&data)
    }

    fn parse(data: &str) -> Result<Self> {
        ensure!(data.len() <= MAX_POLICY, "oversized DNS policy");
        let mut c = Self {
            port: 53,
            listen: vec![],
            servers: Servers::new(),
            domains: HashMap::new(),
            cache_entries: 150,
            max_ttl: 3600,
            cache_ttl: 3600,
            query_log: PathBuf::new(),
        };
        let mut seen = HashSet::new();
        let mut upstreams = HashSet::new();
        for (index, raw) in data.lines().enumerate() {
            let line = raw.split_once(" #").map_or(raw, |x| x.0).trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let n = index + 1;
            let Some((k, v)) = line.split_once('=') else {
                ensure!(
                    REQUIRED.contains(&line) && seen.insert(line),
                    "unknown or duplicate DNS flag at line {n}"
                );
                continue;
            };
            ensure!(
                k == "server" || seen.insert(k),
                "duplicate DNS option at line {n}"
            );
            match k {
                "port" => {
                    c.port = number(v, 65535)? as u16;
                    ensure!(c.port != 0, "invalid DNS port");
                }
                "cache-size" => c.cache_entries = number(v, 10000)?,
                "max-ttl" => c.max_ttl = number(v, 86400)?,
                "max-cache-ttl" => c.cache_ttl = number(v, 86400)?,
                "listen-address" => {
                    for addr in v.split(',') {
                        let ip = addr.parse::<Ipv4Addr>()?;
                        ensure!(
                            !ip.is_unspecified()
                                && !ip.is_multicast()
                                && !ip.is_broadcast()
                                && !ip.is_link_local()
                                && !c.listen.contains(&ip)
                                && c.listen.len() < 4,
                            "invalid DNS listener"
                        );
                        c.listen.push(ip);
                    }
                }
                "server" => {
                    let (list, addr) = if let Some(pair) = v.strip_prefix('/') {
                        let (name, addr) = pair.split_once('/').context("missing DNS upstream")?;
                        (
                            c.domains
                                .entry(domain(name)?.to_ascii_lowercase().into_boxed_str())
                                .or_default(),
                            addr,
                        )
                    } else {
                        (&mut c.servers, v)
                    };
                    let ip = addr.parse::<Ipv4Addr>()?;
                    ensure!(
                        crate::addresses::public_network(ip, 32),
                        "invalid DNS upstream"
                    );
                    upstreams.insert(ip);
                    if !list.contains(&ip) {
                        list.push(ip);
                    }
                    ensure!(
                        list.len() <= 8 && c.domains.len() <= 256 && upstreams.len() <= 32,
                        "too many DNS upstreams"
                    );
                }
                "log-queries" => ensure!(v == "extra", "missing query details"),
                "log-facility" => {
                    ensure!(
                        v.starts_with('/')
                            && !v.contains('\0')
                            && (v == "/"
                                || v[1..].split('/').all(|p| !matches!(p, "" | "." | ".."))),
                        "invalid DNS log path"
                    );
                    c.query_log = v.into();
                }
                _ => bail!("unsupported DNS option at line {n}"),
            }
        }
        ensure!(
            REQUIRED.into_iter().all(|key| seen.contains(key))
                && !c.listen.is_empty()
                && !c.servers.is_empty()
                && !c.domains.is_empty()
                && seen.contains("log-queries")
                && seen.contains("log-facility"),
            "incomplete DNS policy"
        );
        ensure!(
            !c.listen.iter().any(|a| upstreams.contains(a)),
            "DNS loop to listener"
        );
        Ok(c)
    }

    fn select(&self, input: &str) -> Result<(&[Ipv4Addr], bool)> {
        use std::borrow::Cow;
        let name = domain(input)?;
        let normalized: Cow<'_, str> = if name.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        };
        Ok(self.lookup(&normalized))
    }

    fn lookup(&self, mut rest: &str) -> (&[Ipv4Addr], bool) {
        loop {
            if let Some(group) = self.domains.get(rest) {
                return (group, true);
            }
            let Some((_, next)) = rest.split_once('.') else {
                return (&self.servers, false);
            };
            rest = next;
        }
    }
}

pub fn check(mut args: impl Iterator<Item = String>) -> Result<()> {
    ensure!(
        matches!(args.next().as_deref(), Some("-c" | "--c")),
        "check-dns -c POLICY [NAME ...]"
    );
    let policy = Policy::load(Path::new(&args.next().context("missing DNS policy")?))?;
    println!(
        "port={} listeners={} domains={} default_servers={} cache_entries={} max_ttl={} cache_ttl={}",
        policy.port,
        policy.listen.len(),
        policy.domains.len(),
        policy.servers.len(),
        policy.cache_entries,
        policy.max_ttl,
        policy.cache_ttl
    );
    for name in args {
        let (servers, domestic) = policy.select(&name)?;
        println!(
            "{name} {} upstreams={}",
            if domestic { "domestic" } else { "foreign" },
            servers.len()
        );
    }
    Ok(())
}

pub(crate) fn installed(path: &Path, dns: Ipv4Addr) -> Result<PathBuf> {
    let c = Policy::load(path)?;
    ensure!(
        c.port == 53 && c.listen == [Ipv4Addr::LOCALHOST, dns],
        "native DNS listener mismatch"
    );
    Ok(c.query_log)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    pub(super) const FIXTURE: &str = "port=53
listen-address=127.0.0.1,192.0.2.10
bind-interfaces
no-resolv
filter-AAAA
domain-needed
bogus-priv
stop-dns-rebind
dns-loop-detect
local-service
cache-size=10000
server=1.1.1.1
server=/cn/223.5.5.5
server=/EXAMPLE.CN./119.29.29.29 # more specific
log-queries=extra
log-facility=/var/log/test.log
max-ttl=60
max-cache-ttl=60
";

    #[test]
    fn longest_suffix_limits_and_repository_domains() -> Result<()> {
        let p = Policy::parse(FIXTURE)?;
        for (name, expected) in [
            ("any.cn", "223.5.5.5"),
            ("WWW.EXAMPLE.CN.", "119.29.29.29"),
            ("example.cn.other.test", "1.1.1.1"),
            ("notexample.cn", "223.5.5.5"),
        ] {
            let (servers, domestic) = p.select(name)?;
            assert_eq!(servers, &[expected.parse::<Ipv4Addr>()?]);
            assert_eq!(domestic, expected != "1.1.1.1");
        }
        let config = Policy::parse(include_str!("../../config/dnsmasq-network-split.conf"))?;
        assert_eq!(
            (
                config.port,
                config.servers.len(),
                config.max_ttl,
                config.cache_ttl
            ),
            (53, 3, 60, 60)
        );
        for line in include_str!("../../config/domestic_domains.conf").lines() {
            let name = line.split('#').next().unwrap().trim();
            if !name.is_empty() {
                assert!(config.select(name)?.1, "{name}");
            }
        }
        Ok(())
    }

    #[test]
    fn inline_servers_preserve_lookup_order_when_a_third_upstream_is_added() -> Result<()> {
        let p = Policy::parse(&format!(
            "{FIXTURE}server=/CN/1.1.1.1\nserver=/cn/223.5.5.5\nserver=/cn/8.8.8.8\n"
        ))?;
        let (servers, domestic) = p.select("host.cn")?;
        assert!(domestic);
        assert_eq!(
            servers,
            ["223.5.5.5", "1.1.1.1", "8.8.8.8"].map(|v| v.parse::<Ipv4Addr>().unwrap())
        );
        assert_eq!(p.select("example.cn")?.0.len(), 1);
        Ok(())
    }

    #[test]
    fn unsupported_options_private_upstreams_and_loops_fail_closed() {
        for (from, to) in [
            ("stop-dns-rebind", ""),
            ("10000", "10001"),
            ("1.1.1.1", "127.0.0.1"),
            ("1.1.1.1", "192.0.2.1"),
            ("1.1.1.1", "100.64.0.3"),
            ("/cn/", "/*cn/"),
            ("192.0.2.10", "1.1.1.1"),
            ("127.0.0.1", "0.0.0.0"),
            ("port=53", "port=53\nport=53"),
            ("max-ttl=60", "max-ttl=86401"),
            ("extra", "unknown"),
            ("test.log", "../other"),
            ("dns-loop-detect", "unknown-option=value"),
        ] {
            assert!(
                Policy::parse(&FIXTURE.replace(from, to)).is_err(),
                "{from} -> {to}"
            );
        }
    }
    #[test]
    fn file_loader_rejects_links_and_writable_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("config");
        let link = dir.path().join("other");
        fs::write(&file, FIXTURE)?;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
        Policy::load(&file)?;
        symlink(&file, &link)?;
        assert!(Policy::load(&link).is_err());
        fs::remove_file(&link)?;
        fs::hard_link(&file, &link)?;
        assert!(Policy::load(&file).is_err());
        fs::remove_file(&link)?;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o666))?;
        assert!(Policy::load(&file).is_err());
        Ok(())
    }
}
