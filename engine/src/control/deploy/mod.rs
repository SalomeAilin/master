use super::*;
use service::{Job, Launch};
use std::collections::BTreeMap;
mod backup;
mod install;
mod maintenance;
pub(super) mod resident;
mod verify;
pub(super) use install::upgrade;
pub(super) use maintenance::clean_residues;
pub(super) use verify::page_as_user;
const DB: &str = "/var/db";
const DAEMONS: &str = "/Library/LaunchDaemons";
const NEWS: &str = "/etc/newsyslog.d/network-split.conf";
const TOOL: &str = "/usr/local/sbin/network-domain-proxy-deploy";
const PREVIOUS: &str = "/var/db/network-domain-proxy.previous.json";
const OLD_OBSERVER: &str = "/usr/local/sbin/network-split-dns-event-route-agent";
const SBIN: &str = "/usr/local/sbin";
const SEEDS: &str = "/usr/local/etc/network-domain-rules-independent";
const RULE_CACHE: &str = "/var/db/network-domain-proxy/independent-cache";
type Map = BTreeMap<String, String>;

fn no_users(h: &dyn Host, args: &[&str]) -> Result<()> {
    let r = h.exec(args, 30)?;
    ensure!(
        r.code == 1 && r.out.trim().is_empty() && r.err.trim().is_empty(),
        "usage check failed or target still in use"
    );
    Ok(())
}
fn stable_file(path: impl AsRef<Path>) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(PRIVATE)
        .open(path)?;
    let m = f.metadata()?;
    ensure!(
        m.is_file() && m.mode() & 0o022 == 0 && m.nlink() == 1,
        "not a unique protected regular file"
    );
    Ok(f)
}
fn fingerprint(m: &fs::Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
fn hash(mut f: File, limit: u64) -> Result<(String, u64)> {
    unsafe extern "C" {
        fn CC_SHA256_Init(ctx: *mut u64) -> i32;
        fn CC_SHA256_Update(ctx: *mut u64, input: *const u8, n: u32) -> i32;
        fn CC_SHA256_Final(output: *mut u8, ctx: *mut u64) -> i32;
    }
    let before = f.metadata()?;
    ensure!(before.len() <= limit, "oversized managed file");
    let mut ctx = [0u64; 32];
    let mut buf = [0; 32768];
    let mut digest = [0; 32];
    let mut bytes = 0;
    ensure!(
        unsafe { CC_SHA256_Init(ctx.as_mut_ptr()) } == 1,
        "digest init"
    );
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        bytes += n as u64;
        ensure!(
            bytes <= limit
                && unsafe { CC_SHA256_Update(ctx.as_mut_ptr(), buf.as_ptr(), n as u32) } == 1,
            "digest update"
        );
    }
    ensure!(
        bytes == before.len()
            && fingerprint(&before) == fingerprint(&f.metadata()?)
            && unsafe { CC_SHA256_Final(digest.as_mut_ptr(), ctx.as_mut_ptr()) } == 1,
        "file changed during hashing"
    );
    Ok((digest.iter().map(|v| format!("{v:02x}")).collect(), bytes))
}
fn digest(path: impl AsRef<Path>) -> Result<String> {
    Ok(hash(stable_file(path)?, 128 << 20)?.0)
}

#[derive(Debug, Default, PartialEq, Eq)]
struct RuntimeState {
    pids: BTreeMap<String, u32>,
    files: Map,
}
fn runtime(h: &dyn Host) -> Result<RuntimeState> {
    let mut state = RuntimeState::default();
    let unified = Path::new(PLIST).try_exists()?;
    let config = unified.then(|| Service::load(CFG, true)).transpose()?;
    let native = config.as_ref().is_some_and(|c| c.version == 2);
    let dns = if native { DNS_LABEL } else { LEGACY_DNS };
    let mut services = vec![
        (PROXY_LABEL, BIN),
        (OBSERVER, if unified { BIN } else { OLD_OBSERVER }),
        (dns, if native { BIN } else { EXTERNAL }),
    ];
    if unified {
        services.push((PARENT, BIN));
    }
    for (label, program) in services {
        let p = Launch::read(h, label)?.with_context(|| format!("missing job {label}"))?;
        ensure!(
            p.pid > 0 && p.state == "running" && p.program == program,
            "unexpected service {label}"
        );
        state.pids.insert(label.to_string(), p.pid);
    }
    let mut paths = [BIN, PROXY, DNS].map(String::from).to_vec();
    if config.is_some_and(|c| c.resident_sha256.is_some()) {
        paths.push(RESIDENT.into());
    }
    let jobs = if unified { JOBS } else { DAEMONS };
    if unified {
        paths.extend([CFG, PLIST].map(String::from));
        paths.extend([dns, ROUTES, GUARD, STATUS].map(|f| format!("{JOBS}/{f}.plist")));
    } else {
        paths.extend([TOOL, OLD_OBSERVER].map(String::from));
        paths.extend(
            [
                "network-split-policy",
                "china-route.sh",
                "network-split-guard.sh",
            ]
            .map(|p| format!("{SBIN}/{p}")),
        );
        for file in ["network-split-domestic-health.sh", "network-split-health"] {
            let path = format!("{SBIN}/{file}");
            if Path::new(&path).try_exists()? {
                paths.push(path);
            }
        }
    }
    if !native {
        paths.push(EXTERNAL.into());
    }
    paths.extend([PROXY_LABEL, OBSERVER, HEALTH].map(|f| format!("{jobs}/{f}.plist")));
    for p in paths {
        state.files.insert(p.clone(), digest(p)?);
    }
    Ok(state)
}
pub(super) fn command(mac: &Mac, cmd: &str, args: &[String]) -> Result<()> {
    if cmd == "upgrade" {
        let paths = command_args(args, &[], &["-native-dns", "-recover-wired-after-reboot"])?;
        ensure!(
            paths.len() <= 1,
            "usage: upgrade [-native-dns] [-recover-wired-after-reboot] [service.json]"
        );
        return upgrade(
            mac,
            paths.first().map_or(CFG, String::as_str),
            args.iter().any(|v| v == "-native-dns"),
            false,
            args.iter().any(|v| v == "-recover-wired-after-reboot"),
        );
    }
    let first = args.first().map(String::as_str).unwrap_or_default();
    if args.len() == 1 && matches!(first, "-h" | "--help") {
        println!(
            "maintenance: backups | inspect-backup <exact-path> | remove-backup <exact-path> | residues | cleanup-residues | enable | rollback | recover-0.5.13-blocks"
        );
        return Ok(());
    }
    ensure!(
        matches!(
            (first, args.len()),
            (
                "backups"
                    | "residues"
                    | "cleanup-residues"
                    | "enable"
                    | "rollback"
                    | "recover-0.5.13-blocks",
                1
            ) | ("inspect-backup" | "remove-backup", 2)
        ),
        "invalid maintenance arguments"
    );
    root()?;
    let _lock = exclusive(DEPLOY_LOCK)?;
    if first == "recover-0.5.13-blocks" {
        return routes::recover_0513(mac, &Service::load(CFG, true)?);
    }
    if Path::new(PLIST).try_exists()? {
        Service::load(CFG, true)?;
    }
    match first {
        "backups" | "inspect-backup" | "remove-backup" => backup::command(mac, args),
        "residues" => maintenance::list(),
        "cleanup-residues" => clean_residues(mac, false),
        "enable" => maintenance::enable(mac),
        "rollback" => maintenance::rollback(mac),
        _ => unreachable!(),
    }
}
