use super::*;
use std::os::unix::process::CommandExt;

const FILE: &str = "/var/db/network-domain-wired-app/guard.json";
const LEGACY: &str = "/var/db/network-domain-wired-app/bridge.json";
const APP: &str = "/Applications/NetdiskGuard.app";
const CLI: &str = "/Applications/NetdiskGuard.app/Contents/MacOS/NetdiskGuard";
const ID: &str = match option_env!("GUARD_ID") {
    Some(value) => value,
    None => "org.networksplit.NetdiskGuard",
};
const HELPER: &str = "com.baidu.netdisk.loginhelper";
const LOGIN: &str = "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow";

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manager {
    uid: u32,
    team: String,
    armed: bool,
    restore_login_helper: bool,
    started: Option<Identity>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    nonce: String,
    provider: String,
    version: String,
    pid: i32,
    filter: bool,
    proxy: bool,
    listener: u16,
}

fn valid_nonce(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_team(value: &str) -> bool {
    value.len() == 10
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
}

impl Proof {
    fn verify(
        &self,
        nonce: &str,
        lookup: impl Fn(i32) -> Result<Option<Identity>>,
        check: impl FnOnce(&str, &str) -> Result<()>,
    ) -> Result<Identity> {
        ensure!(
            valid_nonce(nonce)
                && self.nonce == nonce
                && self.provider == format!("{ID}.provider")
                && self.version == crate::VERSION
                && self.pid > 1
                && self.filter
                && self.proxy
                && format!("127.0.0.1:{}", self.listener) == ADDRESS,
            "invalid or incomplete NetdiskGuard reply"
        );
        let p = lookup(self.pid)?.context("NetdiskGuard provider exited")?;
        let suffix = format!(
            "/{}.systemextension/Contents/MacOS/{}",
            self.provider, self.provider
        );
        ensure!(
            p.pid == self.pid
                && p.credentials(0, 0)
                && p.start > 0
                && p.path
                    .strip_prefix("/Library/SystemExtensions/")
                    .and_then(|v| v.strip_suffix(&suffix))
                    .is_some_and(routes::valid_boot),
            "unexpected system extension process"
        );
        check(&p.path, &self.provider)?;
        ensure!(
            lookup(p.pid)?.as_ref() == Some(&p),
            "NetdiskGuard changed during verification"
        );
        Ok(p)
    }
}

fn read() -> Result<Option<Manager>> {
    optional((|| {
        store(false)?;
        let m: Manager = state(FILE)?;
        ensure!(
            m.uid > 0 && valid_team(&m.team),
            "invalid NetdiskGuard enrollment"
        );
        Ok(m)
    })())
}
pub(super) fn enabled() -> Result<bool> {
    ensure!(
        !Path::new(LEGACY).try_exists()?,
        "disable the earlier bridge manager first"
    );
    Ok(read()?.is_some())
}

fn code(h: &Mac, path: &str, bundle: &str, team: &str) -> Result<()> {
    ensure!(
        valid_team(team)
            && !bundle.is_empty()
            && bundle
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.')),
        "invalid signing identity"
    );
    let requirement = format!(
        "=anchor apple generic and identifier \"{bundle}\" and certificate leaf[subject.OU] = \"{team}\""
    );
    h.exec(
        &[
            "/usr/bin/codesign",
            "--verify",
            "--strict",
            "-R",
            &requirement,
            path,
        ],
        5,
    )?
    .ok()?;
    Ok(())
}

fn rights(h: &Mac, path: &str) -> Result<Value> {
    let xml = h
        .exec(
            &[
                "/usr/bin/codesign",
                "-d",
                "--entitlements",
                "-",
                "--xml",
                path,
            ],
            5,
        )?
        .ok()?;
    let raw = h
        .pipe(
            &["/usr/bin/plutil", "-convert", "json", "-o", "-", "--", "-"],
            5,
            xml.as_bytes(),
        )?
        .ok()?;
    Ok(serde_json::from_str(&raw)?)
}

fn capabilities(team: &str, host: &Value, provider: &Value) -> bool {
    let group = format!("{team}.{ID}");
    let both = [host, provider];
    host["com.apple.developer.system-extension.install"] == true
        && provider["com.apple.security.network.client"] == true
        && both.iter().all(|v| {
            v["com.apple.security.application-groups"]
                .as_array()
                .is_some_and(|groups| groups.iter().any(|g| *g == group))
        })
        && ["", "-systemextension"].iter().any(|suffix| {
            both.iter().all(|v| {
                v["com.apple.developer.networking.networkextension"]
                    .as_array()
                    .is_some_and(|values| {
                        ["app-proxy-provider", "content-filter-provider"]
                            .iter()
                            .all(|role| values.iter().any(|v| *v == format!("{role}{suffix}")))
                    })
            })
        })
}

fn package(h: &Mac, app: &str, engine: &str) -> Result<String> {
    let embedded = format!("{app}/Contents/Helpers/network-domain-engine");
    let resident = format!("{app}/Contents/Helpers/network-domain-resident");
    let expected = deploy::resident::expected().context("paired engine required")?;
    ensure!(
        sha(&load(&embedded, 32 << 20, None)?) == sha(&load(engine, 32 << 20, None)?)
            && sha(&load(&resident, 32 << 20, None)?) == expected,
        "mismatched NetdiskGuard engine pair"
    );
    let ext = format!("{ID}.provider");
    let path = format!("{app}/Contents/Library/SystemExtensions/{ext}.systemextension");
    let host = service::read_plist(h, &format!("{app}/Contents/Info.plist"))?;
    let provider = service::read_plist(h, &format!("{path}/Contents/Info.plist"))?;
    let classes = &provider["NetworkExtension"]["NEProviderClasses"];
    ensure!(
        host["CFBundleIdentifier"] == ID
            && provider["CFBundleIdentifier"] == ext
            && host["CFBundleExecutable"] == "NetdiskGuard"
            && provider["CFBundleExecutable"] == ext
            && host["CFBundleShortVersionString"] == crate::VERSION
            && provider["CFBundleShortVersionString"] == crate::VERSION
            && host["CFBundleVersion"]
                .as_str()
                .is_some_and(|build| !build.is_empty() && provider["CFBundleVersion"] == build)
            && classes["com.apple.networkextension.app-proxy"] == "NetdiskProxy"
            && classes["com.apple.networkextension.filter-data"] == "NetdiskBarrier",
        "NetdiskGuard bundle identifiers, versions or providers do not match"
    );
    let info = h.exec(&["/usr/bin/codesign", "-dv", "--verbose=4", app], 5)?;
    ensure!(info.code == 0, "missing NetdiskGuard signature");
    let team = info
        .err
        .lines()
        .find_map(|line| line.strip_prefix("TeamIdentifier="))
        .filter(|id| valid_team(id))
        .context("Apple signing team required")?;
    code(h, app, ID, team)?;
    h.exec(
        &["/usr/bin/codesign", "--verify", "--deep", "--strict", app],
        10,
    )?
    .ok()?;
    code(h, &path, &ext, team)?;
    ensure!(
        provider["NetworkExtension"]["NEMachServiceName"] == format!("{team}.{ext}")
            && capabilities(team, &rights(h, app)?, &rights(h, &path)?),
        "missing NetdiskGuard entitlements or mismatched extension group"
    );
    Ok(team.to_owned())
}

pub(in crate::control) fn check_package(h: &Mac) -> Result<()> {
    let exe = std::env::current_exe()?;
    let app = exe.ancestors().nth(3).context("missing host application")?;
    ensure!(
        app.join("Contents/Helpers/network-domain-engine") == exe,
        "run the embedded NetdiskGuard engine"
    );
    package(
        h,
        app.to_str().context("invalid host path")?,
        exe.to_str().context("invalid engine path")?,
    )?;
    Ok(())
}

pub(super) fn child(h: &Mac, id: u32, op: &str, nonce: &str) -> Result<()> {
    ensure!(
        matches!(op, "status" | "recover" | "enable" | "disable") && valid_nonce(nonce),
        "invalid NetdiskGuard operation"
    );
    controller()?;
    let m = read()?.context("NetdiskGuard not enrolled")?;
    ensure!(
        m.uid == id
            && match op {
                "enable" | "disable" => !m.armed,
                _ => m.armed,
            },
        "wrong NetdiskGuard account or state"
    );
    let a = Account::lookup(id)?;
    login(h, &a)?;
    launch::trusted(CLI, 0)?;
    code(h, APP, ID, &m.team)?;
    let mut cmd = launch::command(CLI);
    cmd.args([op, nonce])
        .env("HOME", &a.home)
        .env("USER", &a.name)
        .env("LOGNAME", &a.name)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    launch::credentials(&mut cmd, id, a.gid, a.groups);
    Err(cmd.exec().into())
}

impl Manager {
    fn save(&self) -> Result<()> {
        atomic(FILE, &serde_json::to_vec(self)?, 0o600, false)
    }
    fn invoke(&self, h: &Mac, op: &str) -> Result<(String, Response)> {
        let user = self.uid.to_string();
        let nonce = format!(
            "{:016x}{:016x}",
            getrandom::u64().context("guard nonce")?,
            getrandom::u64().context("guard nonce")?
        );
        let seconds = match op {
            "enable" => 125,
            "status" => 8,
            _ => 24,
        };
        let r = h.exec(
            &[
                LAUNCH,
                "asuser",
                &user,
                BIN,
                "wired-app",
                "_guard",
                "-uid",
                &user,
                "-op",
                op,
                "-nonce",
                &nonce,
            ],
            seconds,
        )?;
        Ok((nonce, r))
    }
    fn probe(&self, h: &Mac, op: &str, recover: bool) -> Result<Identity> {
        ensure!(
            self.armed || op == "enable",
            "NetdiskGuard enrollment incomplete"
        );
        let (nonce, response) = probe_once(op, recover, |cmd| self.invoke(h, cmd))?;
        let raw = response.ok()?;
        ensure!(raw.len() <= 1024, "oversize NetdiskGuard reply");
        let proof: Proof = serde_json::from_str(&raw)?;
        proof.verify(&nonce, identity, |path, provider| {
            code(h, path, provider, &self.team)
        })
    }
    fn disable(&mut self, h: &Mac, a: &Account) -> Result<()> {
        self.armed = false;
        self.save()?;
        let (nonce, r) = self.invoke(h, "disable")?;
        ensure!(nonce == r.ok()?, "unconfirmed NetdiskGuard shutdown");
        if self.restore_login_helper && helper_state(h, a.uid)? == Some(false) {
            set_helper(h, a.uid, true)?;
        }
        fs::remove_file(FILE)?;
        Ok(())
    }
}

fn probe_once(
    op: &str,
    recover: bool,
    mut run: impl FnMut(&str) -> Result<(String, Response)>,
) -> Result<(String, Response)> {
    let reply = run(op)?;
    if op == "status" && recover && reply.1.code == 75 {
        return run("recover");
    }
    Ok(reply)
}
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
pub(super) fn before_launch(h: &Mac, s: &State, a: &Account) -> Result<()> {
    let m = read()?.context("manager disabled")?;
    controller()?;
    let gui = login(h, a)?;
    verify_login(h, a.uid)?;
    ensure!(
        s.managed && s.uid == a.uid && m.uid == a.uid && m.started.as_ref() == Some(&gui),
        "login changed during launch"
    );
    launch::ready(h, s)?;
    ensure!(
        h.up(&s.wired, None)? && !inspect(s)?.processes.iter().any(|p| s.matches_app(p)),
        "wired link or application changed"
    );
    m.probe(h, "status", false)?;
    Ok(())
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

fn report(h: &Mac, m: &Manager, a: &Account) -> Result<Value> {
    verify_login(h, a.uid)?;
    let live = optional(State::read())?;
    let outside = if let Some(s) = &live {
        let snap = verify_session(h, s, a)?;
        s.members(&snap)?;
        launch::ready(h, s)?;
        0
    } else {
        let intent = State::intent("baidu", a.uid)?;
        launch::shared_proxy(h, &launch::wired(h, true)?)?;
        inspect(&intent)?
            .processes
            .iter()
            .filter(|p| intent.matches_app(p))
            .count()
    };
    let extension = m.probe(h, "status", false)?;
    Ok(json!({"enabled":true,"extension_pid":extension.pid,
        "filter_ready":true,"proxy_ready":true,"listener_verified":true,"independent_login":false,
        "app_pid":live.as_ref().and_then(|s|s.app.as_ref()).map(|p|p.pid),
        "outside_session":outside,"barrier_verified":live.is_some(),"barrier_scope":"managed session group only"}))
}

fn should_start(m: &Manager, gui: &Identity, explicit: bool, active: bool) -> bool {
    !active && (explicit || m.started.as_ref() != Some(gui))
}

fn reconcile(h: &Mac, m: &mut Manager, explicit: bool) -> Result<()> {
    let a = Account::lookup(m.uid)?;
    let present = fs::metadata("/dev/console")?.uid() == m.uid;
    ensure!(m.armed, "NetdiskGuard enrollment incomplete");
    let provider = present.then(|| m.probe(h, "status", true));
    let mut existing = optional(State::read())?;
    if let Some(s) = &existing {
        ensure!(
            s.managed && s.uid == m.uid,
            "a separate wired session owns the barrier"
        );
        if s.boot_id != routes::boot(h)?.to_ascii_uppercase() {
            archive(h, s)?;
            existing = None;
        }
    }
    if let Some(s) = existing.as_mut() {
        if s.releasing() {
            release(h, s, &a, None)?;
            existing = None;
        } else {
            let snap = verify_session(h, s, &a)?;
            if s.observe(&snap)? == (0, 0) {
                release(h, s, &a, None)?;
                existing = None;
            } else {
                refresh_proxy(h, s, &snap)?;
            }
        }
    }
    if !explicit && !present {
        return Ok(());
    }
    let gui = login(h, &a)?;
    verify_login(h, a.uid)?;
    provider.context("no active console for NetdiskGuard")??;
    let start_requested = should_start(m, &gui, explicit, existing.is_some());
    if let Some(s) = existing {
        launch::ready(h, &s)?;
        let app = s.app.as_ref().context("missing application identity")?;
        ensure!(
            identity(app.pid)?.as_ref() == Some(app),
            "waiting for remaining helpers"
        );
        return Ok(());
    }
    let mut s = State::intent("baidu", a.uid)?;
    if inspect(&s)?.processes.iter().any(|p| s.matches_app(p)) {
        if m.started.as_ref() != Some(&gui) {
            m.started = Some(gui);
            m.save()?;
        }
        ensure!(
            !explicit,
            "Netdisk is already running outside the managed session"
        );
        launch::shared_proxy(h, &launch::wired(h, true)?)?;
        return Ok(());
    }
    if start_requested {
        s.managed = true;
        start_managed(h, m, &mut s, gui)?;
    } else {
        launch::shared_proxy(h, &launch::wired(h, false)?)?;
    }
    Ok(())
}

fn start_managed(h: &Mac, m: &mut Manager, s: &mut State, gui: Identity) -> Result<()> {
    let previous = m.started.replace(gui);
    m.save()?;
    if let Err(e) = start(h, s, false) {
        if !s.launch_pending && s.app.is_none() && optional(State::read())?.is_none() {
            m.started = previous;
            m.save()?;
        }
        return Err(e);
    }
    Ok(())
}

pub(in crate::control) fn tick(h: &Mac) -> Result<()> {
    if !enabled()? {
        return Ok(());
    }
    let _lock = session_lock()?;
    if let Some(mut m) = read()?
        && m.armed
    {
        reconcile(h, &mut m, false)?;
    }
    Ok(())
}

pub(super) fn command(h: &Mac, action: &str, id: u32) -> Result<()> {
    let a = Account::lookup(id)?;
    let _lock = session_lock()?;
    ensure!(
        !Path::new(LEGACY).try_exists()?,
        "disable the earlier bridge manager first"
    );
    let current = read()?;
    if action == "guard-status" && current.is_none() {
        println!("{}", json!({"enabled":false}));
        return Ok(());
    }
    ensure!(
        current.is_some() || action == "guard-enable",
        "NetdiskGuard not enrolled"
    );
    let mut m = current.unwrap_or_else(|| Manager {
        uid: id,
        ..Default::default()
    });
    ensure!(m.uid == id, "wrong NetdiskGuard account");
    match action {
        "guard-disable" => {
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
            login(h, &a)?;
            m.disable(h, &a)?;
            println!("{}", json!({"enabled":false}));
            return Ok(());
        }
        "guard-status" => (),
        "guard-enable" | "open" => {
            if action == "guard-enable" {
                login(h, &a)?;
                launch::trusted(CLI, 0)?;
                let team = package(h, APP, BIN)?;
                ensure!(
                    m.team.is_empty() || m.team == team,
                    "NetdiskGuard signing team changed"
                );
                deploy::resident::installed(
                    deploy::resident::expected().context("missing resident digest")?,
                )?;
                ensure!(
                    optional(State::read())?.is_none()
                        && process_named(h, "ProxyBridge", id)?.is_none()
                        && process_named(h, "com.interceptsuite.ProxyBridge.extension", 0)?
                            .is_none(),
                    "finish earlier sessions and stop competing interception before enrollment"
                );
                prepare(h, &mut State::intent("baidu", id)?, &a)?;
                m.team = team;
                m.armed = false;
                m.save()?;
                m.probe(h, "enable", false)?;
                if helper_state(h, id)? == Some(true) {
                    m.restore_login_helper = true;
                    m.save()?;
                    set_helper(h, id, false)?;
                }
                verify_login(h, id)?;
                m.armed = true;
                m.save()?;
            }
            reconcile(h, &mut m, true)?;
        }
        _ => bail!("unknown NetdiskGuard action"),
    }
    println!("{}", report(h, &m, &a)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_manages_exact_netdisk_login_item() -> Result<()> {
        let line = format!("\t\"{HELPER}\" => disabled");
        let other = format!("\"{HELPER}.other\" => enabled");
        assert_eq!(parse_helper(&other)?, None);
        assert_eq!(parse_helper(&format!("{other}\n{line}"))?, Some(false));
        assert_eq!(
            parse_helper(&line.replace("disabled", "enabled"))?,
            Some(true)
        );
        assert!(parse_helper(&line.replace("disabled", "unknown")).is_err());
        assert!(parse_helper(&format!("{line}\n{line}")).is_err());
        Ok(())
    }

    fn id(pid: i32, uid: u32, gid: u32, path: &str) -> Identity {
        Identity {
            pid,
            uid,
            gid,
            real_gid: gid,
            saved_gid: gid,
            start: 100,
            path: path.into(),
        }
    }

    #[test]
    fn fresh_login_once_and_explicit_reopen() {
        let gui = id(22, 501, 20, LOGIN);
        let mut m = Manager::default();
        assert!(should_start(&m, &gui, false, false));
        m.started = Some(gui.clone());
        assert!(!should_start(&m, &gui, false, false));
        assert!(should_start(&m, &gui, true, false));
        let mut next = gui.clone();
        next.start += 1;
        assert!(should_start(&m, &next, false, false));
        assert!(!should_start(&m, &next, true, true));
        assert!(!should_start(&m, &next, false, true));
    }

    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn require_both_roles_for_the_same_application_group_and_distribution() {
        let team = "ABCDEFGHI1";
        let make = |suffix: &str| {
            json!({
                "com.apple.developer.system-extension.install":true,
                "com.apple.security.network.client":true,
                "com.apple.security.application-groups":[format!("{team}.{ID}")],
                "com.apple.developer.networking.networkextension":[
                    format!("app-proxy-provider{suffix}"),format!("content-filter-provider{suffix}")
                ]
            })
        };
        let dev = make("");
        let signed = make("-systemextension");
        assert!(capabilities(team, &dev, &dev));
        assert!(capabilities(team, &signed, &signed));
        assert!(!capabilities("OTHER12345", &dev, &dev));
        assert!(!capabilities(team, &dev, &signed));
        for key in [
            "com.apple.security.application-groups",
            "com.apple.developer.system-extension.install",
            "com.apple.developer.networking.networkextension",
        ] {
            let mut missing = dev.clone();
            missing[key] = Value::Null;
            assert!(!capabilities(team, &missing, &dev));
        }
        let mut partial = dev.clone();
        partial["com.apple.developer.networking.networkextension"] = json!(["app-proxy-provider"]);
        assert!(!capabilities(team, &dev, &partial));
    }

    fn reply() -> Value {
        json!({"nonce":NONCE,"version":crate::VERSION,"provider":format!("{ID}.provider"),"filter":true,"proxy":true,
            "listener":17891,"pid":66})
    }

    fn provider() -> Identity {
        let ext = format!("{ID}.provider");
        id(
            66,
            0,
            0,
            &format!(
                "/Library/SystemExtensions/AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE/{ext}.systemextension/Contents/MacOS/{ext}"
            ),
        )
    }

    #[test]
    fn require_fresh_reply_from_both_providers() -> Result<()> {
        let verify = |value| -> Result<Identity> {
            serde_json::from_value::<Proof>(value)?.verify(
                NONCE,
                |_| Ok(Some(provider())),
                |_, _| Ok(()),
            )
        };
        assert_eq!(verify(reply())?, provider());
        for (field, bad) in [
            ("nonce", json!("1123456789abcdef0123456789abcdef")),
            ("provider", json!("other")),
            ("pid", json!(1)),
            ("version", json!("0.0.0")),
            ("listener", json!(17890)),
            ("filter", json!(false)),
            ("proxy", json!(false)),
            ("extra", json!(true)),
        ] {
            let mut data = reply();
            data[field] = bad;
            assert!(verify(data).is_err(), "{field}");
        }
        assert!(!valid_nonce(&NONCE.to_uppercase()));
        assert!(!valid_nonce(&NONCE[1..]));
        assert!(!valid_team("adhoc"));
        assert!(!valid_team("AAAAAAAAA\""));
        Ok(())
    }

    #[test]
    fn death_pid_reuse_or_wrong_code_invalidates_current_reply() -> Result<()> {
        let proof: Proof = serde_json::from_value(reply())?;
        let p = provider();
        assert!(
            proof
                .verify(NONCE, |_| Ok(None), |_, _| unreachable!())
                .is_err()
        );
        assert!(
            proof
                .verify(
                    NONCE,
                    |_| Ok(Some(p.clone())),
                    |_, _| bail!("signature changed")
                )
                .is_err()
        );
        let mut recycled = p.clone();
        recycled.start += 1;
        for after in [None, Some(recycled)] {
            let checked = std::cell::Cell::new(false);
            assert!(
                proof
                    .verify(
                        NONCE,
                        |_| Ok(if checked.get() {
                            after.clone()
                        } else {
                            Some(p.clone())
                        }),
                        |_, _| {
                            checked.set(true);
                            Ok(())
                        }
                    )
                    .is_err()
            );
            assert!(checked.get());
        }
        let mut other = p;
        other.path = other.path.replace("/Library/", "/tmp/Library/");
        assert!(
            proof
                .verify(NONCE, |_| Ok(Some(other.clone())), |_, _| unreachable!())
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn one_recovery_only_for_an_unavailable_provider_on_a_managed_check() -> Result<()> {
        for (op, managed, code, expected) in [
            ("status", true, 75, vec!["status", "recover"]),
            ("status", false, 75, vec!["status"]),
            ("status", true, 1, vec!["status"]),
            ("status", true, 0, vec!["status"]),
            ("enable", false, 75, vec!["enable"]),
        ] {
            let mut calls = vec![];
            let (_, result) = probe_once(op, managed, |cmd| {
                calls.push(cmd.to_owned());
                Ok((
                    NONCE.to_owned(),
                    Response {
                        code,
                        ..Default::default()
                    },
                ))
            })?;
            assert_eq!(calls, expected);
            assert_eq!(result.ok().is_ok(), code == 0);
        }
        Ok(())
    }

    #[test]
    fn recovery_requires_its_own_fresh_reply() -> Result<()> {
        let after = "fedcba9876543210fedcba9876543210";
        for stale in [true, false] {
            let (nonce, response) = probe_once("status", true, |op| {
                if op == "status" {
                    return Ok((
                        NONCE.into(),
                        Response {
                            code: 75,
                            ..Default::default()
                        },
                    ));
                }
                assert_eq!(op, "recover");
                let mut data = reply();
                if !stale {
                    data["nonce"] = json!(after);
                }
                Ok((
                    after.into(),
                    Response {
                        out: data.to_string(),
                        ..Default::default()
                    },
                ))
            })?;
            let proof: Proof = serde_json::from_str(&response.ok()?)?;
            assert_eq!(
                proof
                    .verify(&nonce, |_| Ok(Some(provider())), |_, _| Ok(()))
                    .is_ok(),
                !stale
            );
        }
        Ok(())
    }

    #[test]
    fn session_does_not_depend_on_a_resident_launcher() -> Result<()> {
        let mut s = State {
            managed: true,
            version: 3,
            boot_id: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE".into(),
            phase: "active".into(),
            tracking: true,
            ..fixture()
        };
        let app = id(45, s.uid, s.gid, s.executable());
        let proxy = id(9, NOBODY, NOBODY, BIN);
        s.app = Some(app.clone());
        s.proxy = Some(proxy.clone());
        s.validate()?;
        let mut snap = Snapshot {
            processes: vec![app, proxy],
            ..Default::default()
        };
        assert!(s.members(&snap).is_ok());
        assert_eq!(s.processes(&snap)?, 1);
        snap.processes.push(id(
            46,
            s.uid,
            20,
            "/Applications/BaiduNetdisk.app/Contents/MacOS/baidunetdiskhost",
        ));
        assert!(s.processes(&snap).is_err());
        s.managed = false;
        assert!(s.members(&snap).is_err());
        let raw = serde_json::to_value(&s)?;
        assert!(raw.get("managed").is_none());
        assert_eq!(serde_json::from_value::<State>(raw)?, s);
        Ok(())
    }
}
