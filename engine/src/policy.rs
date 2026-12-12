//! Generate the existing proxy configuration without changing installed files.
use crate::{
    config::{Kind, Source, host},
    rules::{network, read},
};
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    env,
    io::Write,
    path::{Path, PathBuf},
};

const RULES: &str = "/usr/local/etc/network-domain-rules-independent";
const CACHE: &str = "/var/db/network-domain-proxy/independent-cache";
const REMOTE: &str = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/";
const FOREIGN: &[&str] = &[
    "github.com",
    "githubusercontent.com",
    "githubassets.com",
    "githubcopilot.com",
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "youtube.com",
    "googlevideo.com",
    "ytimg.com",
    "tiktok.com",
];

// The installed format includes empty local lists but no fixture DNS fields.
// Keep field order stable for the installation's byte comparisons.
#[derive(Serialize)]
struct Output {
    version: u8,
    listen: &'static str,
    max_clients: usize,
    domestic: Line,
    foreign: Line,
    protected_foreign: Protected,
    local_domestic: Local,
    china_cidr: Vec<String>,
    cache_directory: PathBuf,
    rule_sources: [Source; 3],
}
#[derive(Serialize)]
struct Line {
    interface: &'static str,
    dns: Resolver,
}
#[derive(Serialize)]
struct Resolver {
    address: &'static str,
    server_name: &'static str,
}
#[derive(Serialize)]
struct Protected {
    domain_suffix: &'static [&'static str],
}
#[derive(Default, Serialize)]
struct Local {
    domain: BTreeSet<String>,
    domain_suffix: BTreeSet<String>,
}

fn lines(root: &Path, file: &str, mut visit: impl FnMut(&str) -> Result<()>) -> Result<()> {
    let bytes = read(&root.join(file)).with_context(|| format!("cannot read {file}"))?;
    ensure!(bytes.is_ascii(), "non-ASCII policy in {file}");
    for (i, line) in std::str::from_utf8(&bytes)?.split(['\r', '\n']).enumerate() {
        let value = line
            .split('#')
            .next()
            .unwrap_or("")
            .trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c));
        if !value.is_empty() {
            visit(value).with_context(|| format!("invalid {file} entry {}", i + 1))?;
        }
    }
    Ok(())
}

fn build(root: &Path, rules: &Path, cache_directory: PathBuf) -> Result<Output> {
    let mut local = Local::default();
    for (file, names) in [
        ("domestic_proxy_hosts.conf", &mut local.domain),
        ("domestic_domains.conf", &mut local.domain_suffix),
    ] {
        lines(root, file, |value| {
            let name = value.trim_end_matches('.');
            if !name.is_empty() {
                names.insert(host(name)?);
            }
            Ok(())
        })?;
    }
    lines(root, "dnsmasq-network-split.conf", |value| {
        if let Some(server) = value.strip_prefix("server=/") {
            let (domain, ip) = server.split_once('/').context("missing DNS server")?;
            if matches!(ip, "223.5.5.5" | "119.29.29.29") {
                local
                    .domain_suffix
                    .insert(host(domain.trim_end_matches('.'))?);
            }
        }
        Ok(())
    })?;
    ensure!(
        local.domain_suffix.contains("douyinvod.com") && local.domain_suffix.contains("cn"),
        "incomplete domestic domain policy"
    );

    let mut china_cidr = Vec::new();
    for file in ["china_ip_list.txt", "domestic_extra_routes.txt"] {
        lines(root, file, |value| {
            let (ip, bits) = network(value, true)?.context("IPv4 policy required")?;
            china_cidr.push(format!("{ip}/{bits}"));
            Ok(())
        })?;
    }
    ensure!(!china_cidr.is_empty(), "empty address policy");
    Ok(Output {
        version: 1,
        listen: "127.0.0.1:17890",
        max_clients: 512,
        domestic: Line {
            interface: "en0",
            dns: Resolver {
                address: "223.5.5.5",
                server_name: "dns.alidns.com",
            },
        },
        foreign: Line {
            interface: "en1",
            dns: Resolver {
                address: "1.1.1.1",
                server_name: "cloudflare-dns.com",
            },
        },
        protected_foreign: Protected {
            domain_suffix: FOREIGN,
        },
        local_domestic: local,
        china_cidr,
        cache_directory,
        rule_sources: [
            (Kind::Domestic, "geo/geosite/geolocation-cn"),
            (Kind::Foreign, "geo/geosite/geolocation-!cn"),
            (Kind::China, "geo/geoip/cn"),
        ]
        .map(|(kind, tail)| Source {
            kind,
            url: format!("{REMOTE}{tail}.json"),
            seed: rules.join(kind.file()),
            interval: "1h".into(),
        }),
    })
}

fn find_policy(start: &Path) -> Result<PathBuf> {
    start
        .ancestors()
        .map(|p| p.join("config"))
        .find(|p| p.join("domestic_domains.conf").is_file())
        .context("routing policy directory not found, pass -policy-dir")
}

pub fn generate(mut args: impl Iterator<Item = String>) -> Result<()> {
    let mut root = None;
    let mut rules = PathBuf::from(RULES);
    let mut cache = PathBuf::from(CACHE);
    let output = loop {
        let arg = args.next().context("config requires an output file")?;
        if arg == "--" {
            break PathBuf::from(args.next().context("missing output file")?);
        }
        let Some(flag) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
            break PathBuf::from(arg);
        };
        let (flag, value) = flag
            .split_once('=')
            .map_or_else(|| (flag, args.next()), |(k, v)| (k, Some(v.to_owned())));
        let path = PathBuf::from(value.context("missing option value")?);
        match flag {
            "policy-dir" => root = Some(path),
            "rules-directory" => rules = path,
            "cache-path" => cache = path,
            _ => bail!("unknown config option"),
        }
    };
    ensure!(
        args.next().is_none() && !output.as_os_str().is_empty(),
        "expected one output path"
    );
    ensure!(
        rules.is_absolute() && cache.is_absolute(),
        "absolute rules and cache paths required"
    );
    let root = match root {
        Some(p) => p,
        None => find_policy(&env::current_dir()?)?,
    };
    let data = build(&root, &rules, cache)?;
    let dir = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut f = tempfile::NamedTempFile::new_in(dir)?;
    // Only publish a complete file, even if a second writer wins the race.
    let mut bytes = serde_json::to_vec_pretty(&data)?;
    bytes.push(b'\n');
    f.write_all(&bytes)?;
    f.as_file().sync_all()?;
    f.persist_noclobber(output)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    #[test]
    fn repository_policy_preserves_routes_and_exclusive_output() -> Result<()> {
        let root = find_policy(Path::new(env!("CARGO_MANIFEST_DIR")))?;
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("config.json");
        let args = || {
            [
                "-policy-dir".into(),
                root.display().to_string(),
                path.display().to_string(),
            ]
            .into_iter()
        };
        generate(args())?;
        let bytes = fs::read(&path)?;
        assert!(bytes.ends_with(b"}\n"));
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        assert!(generate(args()).is_err());
        assert_eq!(bytes, fs::read(&path)?);
        let c = Config::load(&path)?;
        assert_eq!(c.listen.to_string(), "127.0.0.1:17890");
        assert_eq!(
            (c.domestic.interface.as_str(), c.foreign.interface.as_str()),
            ("en0", "en1")
        );
        assert_eq!(c.domestic.dns.address, "223.5.5.5");
        assert_eq!(c.foreign.dns.address, "1.1.1.1");
        let local = |name: &str| {
            c.local_domestic.domain.iter().any(|d| d == name)
                || c.local_domestic
                    .domain_suffix
                    .iter()
                    .any(|s| s == name || name.ends_with(&format!(".{s}")))
        };
        for name in [
            "v26-web-prime.douyinvod.com",
            "vc-gate-edge.ndcpp.com",
            "api.smoot.apple.cn",
            "lf-cdn-tos.bytescm.com",
        ] {
            assert!(local(name), "{name}");
        }
        for name in [
            "notdouyin.com",
            "douyin.com.attacker.test",
            "github.com",
            "x.vc-gate-edge.ndcpp.com",
        ] {
            assert!(!local(name), "{name}");
        }
        for name in ["github.com", "claude.ai", "tiktok.com", "google.com"] {
            assert!(c.protected_foreign.domain_suffix.iter().any(|s| s == name));
        }
        fs::remove_file(&path)?;
        let target = temp.path().join("unused");
        symlink(&target, &path)?;
        assert!(generate(args()).is_err() && !target.exists());
        Ok(())
    }

    #[test]
    fn normalizes_masks_dns_comments_and_rejects_incomplete_policy() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let build_local = || build(dir, Path::new(RULES), CACHE.into());
        fs::write(
            dir.join("domestic_proxy_hosts.conf"),
            "HOST.TEST..\rhost.test\n",
        )?;
        fs::write(dir.join("domestic_domains.conf"), "cn\rdouyinvod.com\n")?;
        let dns = dir.join("dnsmasq-network-split.conf");
        fs::write(
            &dns,
            "  server=/A.example/223.5.5.5 # comment\nserver=/ignored/8.8.8.8\n",
        )?;
        fs::write(
            dir.join("china_ip_list.txt"),
            "1.2.3.0/255.255.255.0\r\n1.2.4.0/0.0.0.255",
        )?;
        let extra = dir.join("domestic_extra_routes.txt");
        fs::write(&extra, "8.8.8.8\n")?;
        let c = build_local()?;
        assert_eq!(c.china_cidr, ["1.2.3.0/24", "1.2.4.0/24", "8.8.8.8/32"]);
        assert_eq!(c.local_domestic.domain.len(), 1);
        assert!(c.local_domestic.domain_suffix.contains("a.example"));
        assert!(!c.local_domestic.domain_suffix.contains("ignored"));
        for invalid in [
            "1.2.3.4/24",
            "0.0.0.0/+8",
            "8.8.8.8/255.192.128.0",
            "::1/128",
            "非 ASCII",
        ] {
            fs::write(&extra, invalid)?;
            assert!(build_local().is_err(), "{invalid}");
        }
        fs::write(&extra, "")?;
        fs::write(&dns, "server=/missing")?;
        assert!(build_local().is_err());
        fs::write(&dns, "")?;
        fs::write(dir.join("domestic_domains.conf"), "cn\n")?;
        assert!(build_local().is_err());
        Ok(())
    }
}
