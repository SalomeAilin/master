use super::*;
const DNS_STATE: &str = "network-split-dns-routes.json";
const HEALTH_TEMP: &str = "network-split-domestic-health.state.tmp.";
#[derive(Debug, Default, Serialize, PartialEq, Eq)]
struct Residue {
    name: String,
    bytes: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    sha256: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    skipped: String,
    #[serde(skip)]
    identity: (u64, u64),
}
fn candidate(name: &str, health_only: bool) -> bool {
    !health_only && name == DNS_STATE
        || name.strip_prefix(HEALTH_TEMP).is_some_and(|s| {
            s.parse::<u32>()
                .is_ok_and(|id| id > 0 && id.to_string() == s)
        })
}
fn inspect(base: &Path, name: &str, t: i64) -> Residue {
    let mut r = Residue {
        name: name.into(),
        ..Default::default()
    };
    let result = (|| -> Result<()> {
        let path = base.join(name);
        let m = fs::symlink_metadata(&path)?;
        r.bytes = m.len();
        r.identity = (m.dev(), m.ino());
        regular(&m, 0o600, uid())?;
        ensure!(
            r.bytes <= 4096 && m.mtime() <= t - 300,
            "recent or oversized state"
        );
        let data = load(&path, 4096, Some((0o600, uid())))?;
        ensure!(
            fingerprint(&m) == fingerprint(&fs::symlink_metadata(path)?)
                && data.len() as u64 == r.bytes,
            "state changed while reading"
        );
        let safe = if name == DNS_STATE {
            matches!(std::str::from_utf8(&data)?.trim(), "{}" | "[]")
        } else {
            health::temporary(&data)
        };
        ensure!(safe, "unrecognized or nonempty state");
        r.sha256 = sha(&data);
        Ok(())
    })();
    if let Err(e) = result {
        r.skipped = e.to_string();
    }
    r
}
fn residues(health_only: bool) -> Result<Vec<Residue>> {
    let mut items = vec![];
    let t = now();
    for file in fs::read_dir(DB)? {
        let name = file?.file_name();
        if let Some(s) = name.to_str()
            && candidate(s, health_only)
        {
            items.push(inspect(Path::new(DB), s, t));
        }
    }
    items.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(items)
}
pub(super) fn list() -> Result<()> {
    println!("{}", serde_json::to_string(&residues(false)?)?);
    Ok(())
}
pub(in crate::control) fn clean_residues(h: &Mac, health_only: bool) -> Result<()> {
    // The scheduled health worker already owns this POSIX lock. Opening and
    // closing a second descriptor would drop all of this process's record locks.
    let _writer = if health_only {
        None
    } else {
        Some(record_lock(health::LOCK)?.context("health writer busy")?)
    };
    let items = residues(health_only)?;
    let selected: Vec<_> = items.iter().filter(|r| r.skipped.is_empty()).collect();
    if selected.is_empty() {
        if !health_only {
            println!("State residues: removed=0 remaining={}", items.len());
        }
        return Ok(());
    }
    let before = runtime(h)?;
    if !health_only {
        no_users(
            h,
            &["/usr/bin/pgrep", "-f", "[/]network-split-dns-route-agent"],
        )?;
    }
    let paths: Vec<_> = selected
        .iter()
        .map(|r| format!("{DB}/{}", r.name))
        .collect();
    for part in paths.chunks(128) {
        let mut args = vec!["/usr/sbin/lsof", "-nP", "-t"];
        args.extend(part.iter().map(String::as_str));
        no_users(h, &args)?;
    }
    for r in &selected {
        ensure!(
            &inspect(Path::new(DB), &r.name, now()) == *r,
            "state replaced, aborting cleanup"
        );
    }
    running()?;
    for path in &paths {
        fs::remove_file(path)?;
    }
    ensure!(runtime(h)? == before, "runtime changed during cleanup");
    println!(
        "State residues: removed={} bytes={} remaining={}",
        paths.len(),
        selected.iter().map(|r| r.bytes).sum::<u64>(),
        residues(health_only)?.len()
    );
    Ok(())
}

const SERVICES: [&str; 2] = ["Wi-Fi", "Ethernet"];
const KINDS: [&str; 2] = ["webproxy", "securewebproxy"];
type Settings = BTreeMap<String, BTreeMap<String, Map>>;
fn valid(v: &Map) -> Result<()> {
    let server = v.get("Server").context("missing proxy address")?;
    ensure!(
        matches!(v.get("Enabled").map(String::as_str), Some("Yes" | "No"))
            && (v["Enabled"] == "No" || !server.is_empty()),
        "invalid proxy settings"
    );
    ensure!(
        !server.starts_with('-')
            && !server.contains(['\n', '\r', '\0'])
            && (server.is_empty()
                || v.get("Port")
                    .is_some_and(|s| s.parse::<u16>().is_ok_and(|n| n > 0))),
        "invalid proxy endpoint"
    );
    ensure!(
        v.get("Authenticated Proxy Enabled")
            .is_some_and(|a| a == "0"),
        "refusing to overwrite authenticated proxy"
    );
    Ok(())
}
fn settings(h: &dyn Host) -> Result<Settings> {
    let mut saved = Settings::new();
    for svc in SERVICES {
        for kind in KINDS {
            let body = h.run(&[NETSETUP, &format!("-get{kind}"), svc])?;
            let v = body
                .lines()
                .filter_map(|l| l.split_once(':'))
                .map(|(k, v)| (k.trim().into(), v.trim().into()))
                .collect();
            valid(&v)?;
            saved.entry(svc.into()).or_default().insert(kind.into(), v);
        }
    }
    Ok(saved)
}
fn restore(h: &dyn Host, s: &Settings) -> Result<()> {
    for (svc, items) in s {
        ensure!(SERVICES.contains(&svc.as_str()), "unexpected service");
        for (kind, v) in items {
            ensure!(KINDS.contains(&kind.as_str()), "unexpected proxy type");
            valid(v)?;
        }
    }
    let mut errors = vec![];
    for svc in SERVICES {
        for kind in KINDS {
            let Some(v) = s.get(svc).and_then(|m| m.get(kind)) else {
                continue;
            };
            if !v["Server"].is_empty()
                && let Err(e) = h.run(&[
                    NETSETUP,
                    &format!("-set{kind}"),
                    svc,
                    &v["Server"],
                    &v["Port"],
                ])
            {
                errors.push(e.to_string());
            }
            let active = if v["Enabled"] == "Yes" { "on" } else { "off" };
            if let Err(e) = h.run(&[NETSETUP, &format!("-set{kind}state"), svc, active]) {
                errors.push(e.to_string());
            }
        }
    }
    ensure!(errors.is_empty(), "proxy restoration failed: {errors:?}");
    Ok(())
}
pub(super) fn enable(h: &Mac) -> Result<()> {
    ensure!(verify::proxy(h, 17890)?, "local proxy not ready");
    let saved = settings(h)?;
    atomic(PREVIOUS, &serde_json::to_vec_pretty(&saved)?, 0o600, true)?;
    let mut touched = Settings::new();
    let change = (|| -> Result<()> {
        for svc in SERVICES {
            for kind in KINDS {
                running()?;
                touched
                    .entry(svc.into())
                    .or_default()
                    .insert(kind.into(), saved[svc][kind].clone());
                h.run(&[NETSETUP, &format!("-set{kind}"), svc, "127.0.0.1", "17890"])?;
                h.run(&[NETSETUP, &format!("-set{kind}state"), svc, "on"])?;
            }
        }
        for kinds in settings(h)?.values() {
            for v in kinds.values() {
                ensure!(
                    v["Enabled"] == "Yes" && v["Server"] == "127.0.0.1" && v["Port"] == "17890",
                    "proxy setting did not apply"
                );
            }
        }
        Ok(())
    })();
    if let Err(e) = change {
        restore(h, &touched).with_context(|| format!("proxy change failed: {e}"))?;
        return Err(e);
    }
    Ok(())
}
pub(super) fn rollback(h: &Mac) -> Result<()> {
    let old: Settings = state(PREVIOUS)?;
    ensure!(
        old.len() == 2 && old.values().all(|v| v.len() == 2),
        "incomplete proxy state"
    );
    restore(h, &old)?;
    println!("Restored the prior HTTP and HTTPS proxy settings. Bypass lists unchanged.");
    Ok(())
}

#[test]
fn residues_require_canonical_pid_old_private_file_and_known_content() -> Result<()> {
    assert!(candidate(&format!("{HEALTH_TEMP}123"), true));
    for tail in ["0", "-1", "1.0", "01", "4294967296"] {
        assert!(!candidate(&format!("{HEALTH_TEMP}{tail}"), true));
    }
    assert!(!candidate(DNS_STATE, true));
    let d = tempfile::tempdir()?;
    let p = d.path().join(DNS_STATE);
    atomic(&p, b"{}", 0o600, true)?;
    assert!(!inspect(d.path(), DNS_STATE, now()).skipped.is_empty());
    assert!(inspect(d.path(), DNS_STATE, now() + 600).skipped.is_empty());
    fs::write(p, br#"{"route":1}"#)?;
    assert!(!inspect(d.path(), DNS_STATE, now() + 600).skipped.is_empty());
    Ok(())
}
