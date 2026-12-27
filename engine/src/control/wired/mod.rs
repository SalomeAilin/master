use super::*;
pub(super) mod bridge;
pub(super) mod guard;
mod launch;
#[cfg(test)]
mod live;
mod model;
mod pf;
mod process;
pub(super) use launch::{ethernet, greeting};
use model::*;
pub(super) use process::path as executable_path;
use process::{Account, identity, inspect};
use std::process::Child;

const HELPER: &str = "com.baidu.netdisk.loginhelper";
const LOGIN: &str = "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow";

fn parse_helper(raw: &str) -> Result<Option<bool>> {
    let mut result = None;
    for l in raw.lines() {
        let Some((key, value)) = l.split_once("=>") else {
            continue;
        };
        if key.trim().trim_matches('"') != HELPER {
            continue;
        }
        ensure!(result.is_none(), "duplicate Netdisk login setting");
        result = Some(match value.trim() {
            "enabled" => true,
            "disabled" => false,
            _ => bail!("unknown Netdisk login setting"),
        });
    }
    Ok(result)
}
fn helper_state(h: &Mac, id: u32) -> Result<Option<bool>> {
    let domain = format!("gui/{id}");
    let value = parse_helper(&h.run(&[LAUNCH, "print-disabled", &domain])?)?;
    if value.is_none() {
        let service = format!("{domain}/{HELPER}");
        let r = h.exec(&[LAUNCH, "print", &service], 5)?;
        ensure!(
            r.code != 0 && r.err.contains("Could not find service"),
            "unverified Netdisk login helper"
        );
    }
    Ok(value)
}
fn set_helper(h: &Mac, id: u32, on: bool) -> Result<()> {
    h.run(&[
        LAUNCH,
        if on { "enable" } else { "disable" },
        &format!("gui/{id}/{HELPER}"),
    ])?;
    ensure!(
        helper_state(h, id)? == Some(on),
        "Netdisk login setting did not persist"
    );
    Ok(())
}
fn verify_login(h: &Mac, id: u32) -> Result<()> {
    ensure!(
        helper_state(h, id)? != Some(true),
        "Netdisk login helper enabled outside managed startup"
    );
    Ok(())
}
fn process_named(h: &Mac, name: &str, owner: u32) -> Result<Option<Identity>> {
    let r = h.exec(&["/usr/bin/pgrep", "-x", "-u", &owner.to_string(), name], 3)?;
    if r.code == 1 && r.out.is_empty() && r.err.is_empty() {
        return Ok(None);
    }
    let ids = r.ok()?;
    let pid = ids.trim().parse::<i32>().context("expected one process")?;
    ensure!(pid > 1, "invalid PID");
    identity(pid)
}
fn login(h: &Mac, a: &Account) -> Result<Identity> {
    ensure!(
        fs::metadata("/dev/console")?.uid() == a.uid,
        "no active console for configured user"
    );
    let p = process_named(h, "loginwindow", a.uid)?.context("no GUI login")?;
    ensure!(
        p.path == LOGIN && p.uid == a.uid,
        "unexpected login process"
    );
    Ok(p)
}
fn verify_session(h: &Mac, s: &State, a: &Account) -> Result<Snapshot> {
    ensure!(
        s.managed
            && s.uid == a.uid
            && s.phase == "active"
            && s.tracking
            && !s.launch_pending
            && s.last_error.is_empty(),
        "managed session needs inspection"
    );
    pf::verify(h, s, &a.name)?;
    let snap = inspect(s)?;
    s.processes(&snap)?;
    s.counts(&snap)?;
    Ok(snap)
}

fn verify_launch(
    h: &Mac,
    s: &State,
    a: &Account,
    owner: u32,
    started: Option<&Identity>,
) -> Result<()> {
    controller()?;
    let gui = login(h, a)?;
    verify_login(h, a.uid)?;
    ensure!(
        s.managed && s.uid == a.uid && owner == a.uid && started == Some(&gui),
        "login changed during launch"
    );
    launch::ready(h, s)?;
    ensure!(
        h.up(&s.wired, None)? && !inspect(s)?.processes.iter().any(|p| s.matches_app(p)),
        "wired link or application changed"
    );
    Ok(())
}
fn should_start(started: Option<&Identity>, gui: &Identity, explicit: bool, active: bool) -> bool {
    !active && (explicit || started != Some(gui))
}
trait Enrollment: Serialize {
    const PATH: &'static str;
    fn started(&mut self) -> &mut Option<Identity>;
    fn save(&self) -> Result<()> {
        atomic(Self::PATH, &serde_json::to_vec(self)?, 0o600, false)
    }
    fn start_managed(&mut self, h: &Mac, s: &mut State, gui: Identity) -> Result<()> {
        let previous = self.started().replace(gui);
        self.save()?;
        if let Err(e) = start(h, s, false) {
            if !s.launch_pending && s.app.is_none() && optional(State::read())?.is_none() {
                *self.started() = previous;
                self.save()?;
            }
            return Err(e);
        }
        Ok(())
    }
}

fn managed_session(h: &Mac, a: &Account) -> Result<Option<State>> {
    let mut existing = optional(State::read())?;
    if let Some(s) = &existing {
        ensure!(
            s.managed && s.uid == a.uid,
            "a separate wired session owns the barrier"
        );
        if s.boot_id != routes::boot(h)?.to_ascii_uppercase() {
            archive(h, s)?;
            existing = None;
        }
    }
    if let Some(s) = existing.as_mut() {
        if s.releasing() {
            release(h, s, a, None)?;
            existing = None;
        } else {
            let snap = verify_session(h, s, a)?;
            if s.observe(&snap)? == (0, 0) {
                release(h, s, a, None)?;
                existing = None;
            } else {
                refresh_proxy(h, s, &snap)?;
            }
        }
    }
    Ok(existing)
}
fn check_active(h: &Mac, s: &State) -> Result<()> {
    launch::ready(h, s)?;
    let app = s.app.as_ref().context("missing application identity")?;
    ensure!(
        identity(app.pid)?.as_ref() == Some(app),
        "waiting for remaining helpers"
    );
    Ok(())
}
fn can_disable(id: u32) -> Result<()> {
    ensure!(
        optional(State::read())?.is_none(),
        "close Netdisk and verify release before disabling"
    );
    let intent = State::intent("baidu", id)?;
    ensure!(
        !inspect(&intent)?
            .processes
            .iter()
            .any(|p| intent.matches_app(p)),
        "Netdisk still running"
    );
    Ok(())
}
fn managed() -> Result<bool> {
    Ok(bridge::enabled()? || guard::enabled()?)
}
pub(super) fn tick(h: &Mac) -> Result<()> {
    if bridge::enabled()? {
        bridge::tick(h)
    } else {
        guard::tick(h)
    }
}

fn archive(h: &Mac, s: &State) -> Result<PathBuf> {
    let boot = process::boot(h)?;
    s.previous(&boot.0, boot.1)?;
    for _ in 0..2 {
        running()?;
        pf::empty(h, s)?;
        s.empty(&inspect(s)?)?;
    }
    ensure!(
        boot == process::boot(h)? && State::read()? == *s,
        "boot or session changed during inspection"
    );
    let dest = tempfile::Builder::new()
        .prefix("session-before-reboot-")
        .tempfile_in(DIR)?;
    let (_, path) = dest.keep()?;
    fs::rename(SESSION, &path)?;
    Ok(path)
}
pub(super) fn verify_shared(h: &Mac, iface: &str) -> Result<u32> {
    Ok(launch::shared_proxy(h, iface)?.pid.try_into()?)
}

pub(super) fn upgrade_lock(h: &Mac, reboot: bool) -> Result<File> {
    let lock = session_lock()?;
    ensure!(
        !managed()?,
        "disable Netdisk management before replacing its engine"
    );
    if let Some(state) = optional(State::read())? {
        ensure!(reboot, "active wired protection blocks upgrade");
        Account::lookup(state.uid)?;
        let archive = archive(h, &state)?;
        println!(
            "Previous wired session archived at {}. PF and cache unchanged.",
            archive.display()
        );
    }
    Ok(lock)
}
fn controller() -> Result<Identity> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(PRIVATE)
        .open(LOCK)?;
    regular(&file.metadata()?, 0o600, 0)?;
    let mut l: libc::flock = unsafe { std::mem::zeroed() };
    l.l_type = libc::F_WRLCK;
    ensure!(
        unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut l) } == 0
            && l.l_type == libc::F_WRLCK
            && l.l_start == 0
            && l.l_len == 0
            && l.l_pid > 0,
        "no controller holds the session lock"
    );
    let p = identity(l.l_pid)?.context("session controller absent")?;
    ensure!(p.matches(0, 0, BIN), "controller identity mismatch");
    Ok(p)
}
fn reuse(h: &Mac, mut s: State, uid: u32) -> Result<()> {
    ensure!(
        s.uid == uid
            && s.phase == "active"
            && !s.launch_pending
            && s.tracking
            && s.last_error.is_empty(),
        "session cannot be reused"
    );
    let a = Account::lookup(uid)?;
    let owner = controller()?;
    let snap = inspect(&s)?;
    s.members(&snap)?;
    s.processes(&snap)?;
    s.counts(&snap)?;
    pf::verify(h, &s, &a.name)?;
    launch::ready(h, &s)?;
    let latest = State::read()?;
    s.seen_sockets.clone_from(&latest.seen_sockets);
    ensure!(
        s == latest && controller()? == owner,
        "session changed during reopen"
    );
    println!(
        "{}",
        json!({"session":"reused","app_pid":s.app.unwrap().pid,"barrier_verified":true,"ordinary_launch_protected":false})
    );
    Ok(())
}
fn release(h: &Mac, s: &mut State, a: &Account, mut gui: Option<Child>) -> Result<()> {
    ensure!(
        !s.digest.is_empty() && !s.token.is_empty() && (s.app.is_none() || s.tracking),
        "incomplete PF or socket ownership"
    );
    if s.releasing() {
        pf::barrier(h, s, &a.name)?;
    } else {
        pf::verify(h, s, &a.name)?;
    }
    for _ in 0..2 {
        ensure!(
            s.observe(&inspect(s)?)? == (0, 0),
            "controlled processes or socket handles remain"
        );
    }
    s.phase("releasing")?;
    launch::stop_owned_proxy(h, s)?;
    if let Some(child) = gui.as_mut() {
        child.try_wait()?;
    }
    drop(gui);
    pf::release(h, s, &a.name)?;
    ensure!(State::read()? == *s, "session changed during cleanup");
    if !s.cache.is_empty() {
        launch::cache(s, true)?;
    }
    fs::remove_file(SESSION)?;
    Ok(())
}
fn supervise(h: &Mac, s: &mut State, a: &Account, mut gui: Option<Child>) -> Result<()> {
    loop {
        if let Err(e) = h
            .wait(Duration::from_secs(5))
            .and_then(|_| pf::verify(h, s, &a.name))
        {
            launch::stop_owned_proxy(h, s)?;
            return Err(e.context("wired supervision interrupted, retaining PF"));
        }
        if let Some(child) = gui.as_mut() {
            child.try_wait()?;
        }
        let snap = inspect(s)?;
        let counts = s.observe(&snap)?;
        if counts == (0, 0) {
            return release(h, s, a, gui);
        }
        refresh_proxy(h, s, &snap)?;
    }
}
fn refresh_proxy(h: &Mac, s: &mut State, snap: &Snapshot) -> Result<()> {
    let previous = s.proxy.as_ref().context("missing session proxy")?;
    if snap.processes.contains(previous) {
        return Ok(());
    }
    ensure!(
        s.shared() && identity(previous.pid)?.is_none(),
        "proxy identity lost or recycled"
    );
    s.proxy = Some(launch::shared_proxy(h, &s.wired)?);
    s.save()
}

fn recover(h: &Mac, s: &mut State, a: &Account) -> Result<()> {
    if s.releasing() {
        return release(h, s, a, None);
    }
    pf::verify(h, s, &a.name)?;
    let snap = inspect(s)?;
    s.observe(&snap)?;
    ensure!(
        matches!(s.phase.as_str(), "held" | "active") && !s.launch_pending && !s.token.is_empty(),
        "incomplete session"
    );
    refresh_proxy(h, s, &snap)?;
    s.members(&inspect(s)?)?;
    launch::ready(h, s)?;
    s.last_error.clear();
    s.phase("active")?;
    supervise(h, s, a, None)
}
fn begin(h: &Mac, s: &mut State, a: &Account) -> Result<()> {
    pf::enable(h, s, &a.name)?;
    s.proxy = Some(launch::shared_proxy(h, &s.wired)?);
    let mut gui = None;
    s.phase("proxy")?;
    ensure!(
        !inspect(s)?.processes.iter().any(|id| s.matches_app(id)),
        "application appeared before controlled launch"
    );
    s.launch_pending = true;
    s.phase("launching")?;
    launch::start_app(h, s, a, &mut gui)?;
    let snap = inspect(s)?;
    s.observe(&snap)?;
    s.members(&snap)?;
    if s.managed {
        return Ok(());
    }
    let instruction = if s.feishu() {
        "Verify Feishu proxy use and helper sockets with actual traffic."
    } else {
        "Set Baidu HTTP proxy to 127.0.0.1:17891 and verify an actual download."
    };
    println!(
        "{}",
        json!({"session":"started","state":s,"unresolved_paths":snap.unresolved,"download_verified":false,"instruction":instruction})
    );
    supervise(h, s, a, gui)
}
const CREDENTIALS: &str = "unknown: libproc does not expose so_cred";
fn status(h: &Mac, s: &State, a: &Account) -> Value {
    let mut errors = vec![];
    let snap = inspect(s).unwrap_or_else(|e| {
        errors.push(e.to_string());
        Snapshot::default()
    });
    let n = s.processes(&snap).unwrap_or_else(|e| {
        errors.push(e.to_string());
        0
    });
    let counts = s.counts(&snap).unwrap_or_else(|e| {
        errors.push(e.to_string());
        Counts {
            controlled: 0,
            observed: 0,
            remaining: 0,
        }
    });
    let verified = pf::verify(h, s, &a.name)
        .inspect_err(|e| errors.push(e.to_string()))
        .is_ok();
    json!({"state":s,"controlled_processes":n,"remaining_socket_objects":counts.remaining,"controlled_holder_socket_objects":counts.controlled,
        "seen_socket_objects_still_held":counts.observed,"socket_observation_persisted":s.tracking,"status_observation_saved":false,
        "original_socket_credentials":CREDENTIALS,"unresolved_paths":snap.unresolved,"barrier_verified":verified,"inspection_error":errors.join("\n"),
        "physical_disconnect_verified":false,"boundary":"External brokers and transfers never observed by the controller are outside the session"})
}
fn evidence(h: &Mac, s: &State, a: &Account) -> Result<Value> {
    let p = s.proxy.as_ref().context("missing proxy")?;
    let sample = || -> Result<(Snapshot, Vec<Identity>)> {
        ensure!(
            identity(p.pid)?.as_ref() == Some(p),
            "proxy identity changed"
        );
        pf::verify(h, s, &a.name)?;
        let snap = inspect(s)?;
        s.processes(&snap)?;
        s.counts(&snap)?;
        let mut ids = if s.shared() {
            Vec::new()
        } else {
            vec![p.clone()]
        };
        for id in &snap.processes {
            if id.has(s.gid) && !ids.iter().any(|v| v.pid == id.pid) {
                ids.push(id.clone());
            }
        }
        ensure!(
            !ids.is_empty() && ids.len() <= 64,
            "invalid controlled process count"
        );
        ids.sort_by_key(|v| v.pid);
        Ok((snap, ids))
    };
    let labels = || -> Result<String> {
        let raw = pf::call(h, &["-a", ANCHOR, "-s", "labels"], "")?;
        ensure!(raw.len() <= 128 << 10, "excessive PF label output");
        Ok(raw)
    };
    let (before, ids) = sample()?;
    let first = labels()?;
    let start = stamp();
    let pids: Vec<_> = ids.iter().map(|p| p.pid.to_string()).collect();
    let mut cmd = vec!["/usr/bin/nettop", "-n", "-x"];
    for pid in &pids {
        cmd.extend(["-p", pid.as_str()]);
    }
    cmd.extend(["-L", "3", "-s", "2"]);
    let csv = h.exec(&cmd, 15)?.ok()?;
    ensure!(csv.len() <= 1 << 20, "excessive nettop output");
    let recent = launch::recent_log(s)?;
    let last = labels()?;
    let (after, next) = sample()?;
    let mut exited = vec![];
    for p in &ids {
        if let Some(live) = identity(p.pid)? {
            ensure!(&live == p, "sampled PID recycled");
        } else {
            exited.push(p);
        }
    }
    let added: Vec<_> = next.iter().filter(|id| !ids.contains(id)).collect();
    Ok(
        json!({"state":s,"sample_started_at":start,"sample_finished_at":stamp(),"nettop_csv":csv,"recent_proxy_log":recent,
        "proxy_log_scope":if s.shared() { "wired listener since app start, not per-process attribution" } else { "legacy session proxy" },
        "barrier_verified_before_and_after":true,"proxy_identity_verified_before_and_after":true,"sampled_processes":ids,
        "exited_sampled_processes":exited,"new_controlled_processes_not_sampled":added,"sampled_process_set_stable":exited.is_empty()&&added.is_empty(),
        "pf_labels_before":first,"pf_labels_after":last,"original_socket_credentials":CREDENTIALS,"socket_observation_persisted":s.tracking,
        "unresolved_paths_before":before.unresolved,"unresolved_paths_after":after.unresolved}),
    )
}
pub(super) fn command(mac: &Mac, args: &[String]) -> Result<()> {
    let action = args.first().map(String::as_str).unwrap_or("-h");
    if matches!(action, "--help" | "-h") {
        println!(
            "wired-app: plan | preflight | open | start | status | evidence | recover | recover-reboot | release [-uid UID] [-app baidu|feishu]\nProxyBridge: bridge-enable | bridge-status | bridge-disable [-uid UID]\nNetdiskGuard: guard-enable | guard-status | guard-disable [-uid UID]. Use guard-check from the signed bundle."
        );
        return Ok(());
    }
    if action == "guard-check" {
        ensure!(args.len() == 1, "guard-check accepts no arguments");
        guard::check_package(mac)?;
        println!("NetdiskGuard signed package and engine pair verified");
        return Ok(());
    }
    ensure!(
        matches!(
            action,
            "plan"
                | "bridge-enable"
                | "bridge-status"
                | "bridge-disable"
                | "_bridge"
                | "guard-enable"
                | "guard-status"
                | "guard-disable"
                | "_guard"
                | "preflight"
                | "open"
                | "start"
                | "status"
                | "evidence"
                | "recover"
                | "recover-reboot"
                | "release"
                | "_launch"
        ),
        "unknown wired-app action"
    );
    let rest = &args[1..];
    let options: &[&str] = if action == "_guard" {
        &["-uid", "-op", "-nonce"]
    } else if matches!(
        action,
        "status"
            | "evidence"
            | "_launch"
            | "_bridge"
            | "bridge-enable"
            | "bridge-status"
            | "bridge-disable"
            | "guard-enable"
            | "guard-status"
            | "guard-disable"
    ) {
        &["-uid"]
    } else {
        &["-uid", "-app"]
    };
    ensure!(
        command_args(rest, options, &[])?.is_empty(),
        "invalid wired-app arguments"
    );
    let default = if uid() == 0 {
        std::env::var("SUDO_UID")
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(0)
    } else {
        uid()
    };
    let id = flag(rest, "-uid")
        .map(str::parse)
        .transpose()?
        .unwrap_or(default);
    let mut intent = State::intent(flag(rest, "-app").unwrap_or("baidu"), id)?;
    if action == "plan" {
        let a = Account::lookup(id)?;
        println!(
            "{}",
            json!({"application":intent.executable(),"launch_arguments":intent.args(),"uid":a.uid,"original_gid":a.gid,
            "groups_before_primary_replacement":a.groups,"proxy":ADDRESS,"interface":launch::wired(mac,false)?,"anchor":ANCHOR,"state_directory":DIR,
            "deployment_verified":false,"requires":"administrator preflight, explicit restart, PF and socket checks and disconnect test",
            "boundary":"Only processes and sockets retaining dedicated session credentials are covered."})
        );
        return Ok(());
    }
    root()?;
    if matches!(action, "status" | "evidence") {
        let Some(s) = optional(State::read())? else {
            ensure!(action == "status", "no session");
            println!("{}", json!({"session":"absent","verified":false}));
            return Ok(());
        };
        let a = Account::lookup(s.uid)?;
        println!(
            "{}",
            if action == "status" {
                status(mac, &s, &a)
            } else {
                evidence(mac, &s, &a)?
            }
        );
        return Ok(());
    }
    if action != "preflight" {
        ensure!(
            unsafe { libc::getegid() } == 0 && std::env::current_exe()? == Path::new(BIN),
            "installed engine required"
        );
        launch::trusted(BIN, 0)?;
    }
    if action == "_launch" {
        return launch::child(mac, State::read()?, &Account::lookup(id)?);
    }
    if action == "_bridge" || action.starts_with("bridge-") {
        return bridge::command(mac, action, id);
    }
    if action == "_guard" {
        return guard::child(
            mac,
            id,
            flag(rest, "-op").context("missing guard operation")?,
            flag(rest, "-nonce").context("missing guard nonce")?,
        );
    }
    if action.starts_with("guard-") {
        return guard::command(mac, action, id);
    }
    if matches!(action, "open" | "start") && !intent.feishu() {
        if bridge::enabled()? {
            return bridge::command(mac, "open", id);
        }
        if guard::enabled()? {
            return guard::command(mac, "open", id);
        }
    }
    if action == "open"
        && let Some(s) = optional(State::read())?
    {
        ensure!(
            s.target == intent.target,
            "different application owns this session"
        );
        return reuse(mac, s, id);
    }
    let _held = if action == "preflight" {
        None
    } else {
        Some(session_lock()?)
    };
    let existing = optional(State::read())?;
    if matches!(action, "open" | "start" | "preflight") {
        ensure!(existing.is_none(), "inspect the existing session first");
        ensure!(
            intent.feishu() || action == "preflight" || !managed()?,
            "manager changed, retry open"
        );
        return start(mac, &mut intent, action == "preflight");
    }
    let mut s = existing.context("no wired session")?;
    ensure!(s.target == intent.target, "specify the session application");
    let a = Account::lookup(s.uid)?;
    if action == "recover-reboot" {
        println!(
            "{}",
            json!({"session":"archived","record":archive(mac,&s)?,"pf_changed":false,"cache_removed":false})
        );
        return Ok(());
    }
    ensure!(
        !s.managed || action == "release",
        "managed recovery belongs to the Netdisk manager"
    );
    let result = if action == "recover" {
        recover(mac, &mut s, &a)
    } else {
        release(mac, &mut s, &a, None)
    };
    result.map_err(|e| s.hold(e))
}
fn prepare(mac: &Mac, intent: &mut State, a: &Account) -> Result<Snapshot> {
    let snap = inspect(intent)?;
    intent.gid = a.select(&snap)?;
    intent.wired = launch::wired(mac, true)?;
    intent.phase = "reserved".into();
    intent.boot_id = process::boot(mac)?.0;
    ensure!(
        !snap
            .processes
            .iter()
            .any(|p| intent.matches_app(p) || p.has(intent.gid))
            && !snap.sockets.iter().any(|(_, p)| p.has(intent.gid)),
        "existing application or group collision"
    );
    launch::preflight(mac, intent, a)?;
    Ok(snap)
}
fn start(mac: &Mac, intent: &mut State, preflight: bool) -> Result<()> {
    let a = Account::lookup(intent.uid)?;
    let snap = prepare(mac, intent, &a)?;
    if preflight {
        println!(
            "{}",
            json!({"preflight":"passed","application":intent.executable(),"uid":a.uid,"candidate_gid":intent.gid,
                "unresolved_paths":snap.unresolved,"system_changed":false,"live_disconnect_test":"not_run"})
        );
        return Ok(());
    }
    drop(snap);
    let before = inspect(intent)?;
    ensure!(
        !before
            .processes
            .iter()
            .any(|p| intent.matches_app(p) || p.has(intent.gid))
            && intent.counts(&before)?.remaining == 0,
        "session group collision"
    );
    intent.save()?;
    begin(mac, intent, &a).map_err(|e| intent.hold(e))
}
