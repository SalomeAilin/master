use super::*;
use std::os::unix::{fs::FileExt, process::CommandExt};

const FILE: &str = "/var/db/network-domain-wired-app/bridge.json";
const CLI: &str = "/Applications/ProxyBridge.app/Contents/MacOS/ProxyBridge";
const EXT: &str = "com.interceptsuite.ProxyBridge.extension";
const HELPER: &str = "com.baidu.netdisk.loginhelper";
const LOGIN: &str = "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow";
const TARGETS: &str = "com.baidu.netdisk;com.baidu.netdisk.*;/Applications/BaiduNetdisk.app/*;netdisk_service;baidunetdiskhost";

fn profile() -> Value {
    let proxy = "09586A2C-B381-4B7E-9806-E1339FCEC45B";
    let rule = |name: &str, hosts: &str, ports: &str, proto: &str, action: &str, local: bool| {
        json!({
            "name":name,"processNames":TARGETS,"targetHosts":hosts,"targetPorts":ports,"protocol":proto,
            "action":action,"enabled":true,"includeLocalhost":local
        })
    };
    json!({"name":"Netdisk-Wired","dnsEnabled":false,
    "proxyConfigs":[{"name":"BaiduNetdisk Wired","id":proxy,"type":"socks5","host":"127.0.0.1","port":17891,"sendDomain":false}],
    "proxyRules":[
        rule("Block UDP","*","*","UDP","BLOCK",false),
        rule("Wired listener","127.0.0.1","17891","TCP","DIRECT",true),
        rule("Wired IPv4","0.0.0.0-255.255.255.255","*","TCP",proxy,false),
        rule("Block remaining TCP","*","*","TCP","BLOCK",true)
    ]})
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manager {
    uid: u32,
    restore_login_helper: bool,
    started: Option<Identity>,
    pair: Option<Pair>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    client: Identity,
    extension: Identity,
}
fn read() -> Result<Option<Manager>> {
    optional((|| {
        store(false)?;
        let m: Manager = state(FILE)?;
        ensure!(m.uid > 0, "invalid manager account");
        Ok(m)
    })())
}
pub(super) fn enabled() -> Result<bool> {
    Ok(read()?.is_some())
}
impl Manager {
    fn save(&self) -> Result<()> {
        atomic(FILE, &serde_json::to_vec(self)?, 0o600, false)
    }
    fn disable(&self, h: &Mac, a: &Account) -> Result<()> {
        if let Some(pair) = &self.pair {
            stop_owned(h, &pair.client, a)?
        }
        if self.restore_login_helper && helper_state(h, a.uid)? == Some(false) {
            set_helper(h, a.uid, true)?;
        }
        fs::remove_file(FILE)?;
        Ok(())
    }
    fn ready(&self, a: &Account) -> Result<&Pair> {
        self.verify(a, identity)
    }
    fn verify(
        &self,
        a: &Account,
        lookup: impl Fn(i32) -> Result<Option<Identity>>,
    ) -> Result<&Pair> {
        let pair = self
            .pair
            .as_ref()
            .context("no acknowledged ProxyBridge profile")?;
        ensure!(
            self.uid == a.uid
                && pair.client.matches(a.uid, a.gid, CLI)
                && extension_identity(&pair.extension)
                && lookup(pair.client.pid)?.as_ref() == Some(&pair.client)
                && lookup(pair.extension.pid)?.as_ref() == Some(&pair.extension),
            "ProxyBridge controller or extension changed"
        );
        Ok(pair)
    }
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
fn extension_identity(p: &Identity) -> bool {
    let suffix = format!("/{EXT}.systemextension/Contents/MacOS/{EXT}");
    p.credentials(0, 0)
        && p.start > 0
        && p.pid > 1
        && p.path
            .strip_prefix("/Library/SystemExtensions/")
            .and_then(|v| v.strip_suffix(&suffix))
            .is_some_and(routes::valid_boot)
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
fn code(h: &Mac, path: &str, bundle: &str) -> Result<()> {
    let requirement = format!(
        "=anchor apple generic and identifier \"{bundle}\" and certificate leaf[subject.OU] = \"L4HJT32Z59\""
    );
    h.exec(
        &[
            "/usr/bin/codesign",
            "--verify",
            "--strict",
            "--deep",
            "-R",
            &requirement,
            path,
        ],
        10,
    )?
    .ok()?;
    Ok(())
}
fn acknowledged(raw: &str) -> bool {
    let mut lines = raw.lines();
    [
        "Extension: active",
        "DNS proxy: off (host name rules and send hostname do not work)",
        "Profile \"Netdisk-Wired\": 1 proxies, 4 rules applied",
        "Redirecting traffic. Press Ctrl+C to stop.",
    ]
    .into_iter()
    .all(|item| lines.any(|l| l == item))
        && !raw.lines().any(|l| {
            l.starts_with("ERROR:") || l.starts_with("warning:") || l.starts_with("DNS proxy: on")
        })
}

fn launch_controller(h: &Mac, a: &Account) -> Result<Pair> {
    controller()?;
    login(h, a)?;
    ensure!(
        process_named(h, "ProxyBridge", a.uid)?.is_none(),
        "another ProxyBridge controller is running"
    );
    launch::trusted(CLI, a.uid)?;
    code(
        h,
        "/Applications/ProxyBridge.app",
        "com.interceptsuite.ProxyBridge",
    )?;
    let f = tempfile::tempfile_in(DIR)?;
    let mut cmd = launch::command(CLI);
    cmd.args(["--cli", "--profile", "-", "--verbose", "0"])
        .env("HOME", &a.home)
        .env("USER", &a.name)
        .env("LOGNAME", &a.name)
        .stdin(Stdio::piped())
        .stdout(f.try_clone()?)
        .stderr(f.try_clone()?)
        .process_group(0);
    launch::credentials(&mut cmd, a.uid, a.gid, a.groups.clone());
    let mut child = cmd.spawn()?;
    let result = (|| -> Result<Pair> {
        serde_json::to_writer(
            child.stdin.take().context("missing profile pipe")?,
            &profile(),
        )?;
        let until = Instant::now() + Duration::from_secs(15);
        let mut bytes = [0u8; 8192];
        loop {
            let n = f.read_at(&mut bytes, 0)?;
            let text = String::from_utf8_lossy(&bytes[..n]);
            ensure!(
                child.try_wait()?.is_none(),
                "ProxyBridge exited before rule acknowledgement"
            );
            if acknowledged(&text) {
                break;
            }
            ensure!(
                n < bytes.len() && Instant::now() < until,
                "ProxyBridge profile acknowledgement failed"
            );
            h.wait(Duration::from_millis(100))?;
        }
        let client = identity(child.id().try_into()?)?.context("ProxyBridge exited")?;
        ensure!(client.matches(a.uid, a.gid, CLI), "unexpected controller");
        let extension = process_named(h, r"com\.interceptsuite\.ProxyBridge\.extension", 0)?
            .context("extension absent")?;
        ensure!(extension_identity(&extension), "unexpected extension");
        code(h, &extension.path, EXT)?;
        Ok(Pair { client, extension })
    })();
    if result.is_err() && child.try_wait()?.is_none() {
        unsafe {
            libc::kill(child.id() as i32, libc::SIGTERM);
        }
    }
    result
}
fn stop_owned(h: &Mac, client: &Identity, a: &Account) -> Result<()> {
    ensure!(
        client.matches(a.uid, a.gid, CLI) && client.pid > 1,
        "unrecognized controller"
    );
    if identity(client.pid)?.as_ref() != Some(client) {
        return Ok(());
    }
    ensure!(
        unsafe { libc::kill(client.pid, libc::SIGTERM) } == 0,
        "could not stop owned controller"
    );
    for _ in 0..65 {
        if identity(client.pid)?.as_ref() != Some(client) {
            return Ok(());
        }
        h.wait(Duration::from_millis(100))?;
    }
    bail!("ProxyBridge still running")
}
fn ensure_controller(h: &Mac, m: &mut Manager, a: &Account) -> Result<()> {
    if let Some(pair) = &m.pair {
        if identity(pair.client.pid)?.as_ref() == Some(&pair.client)
            && identity(pair.extension.pid)?.as_ref() == Some(&pair.extension)
        {
            ensure!(
                process_named(h, "ProxyBridge", a.uid)?.as_ref() == Some(&pair.client),
                "unexpected ProxyBridge controller"
            );
            return Ok(());
        }
        stop_owned(h, &pair.client, a)?;
    }
    ensure!(
        process_named(h, "ProxyBridge", a.uid)?.is_none(),
        "close the competing ProxyBridge controller"
    );
    let u = a.uid.to_string();
    let text = h
        .exec(
            &[
                LAUNCH,
                "asuser",
                &u,
                BIN,
                "wired-app",
                "_bridge",
                "-uid",
                &u,
            ],
            32,
        )?
        .ok()?;
    m.pair = Some(serde_json::from_str(text.trim())?);
    m.ready(a)?;
    m.save()?;
    log(
        "/var/log/network-split-domestic-health.log",
        "ProxyBridge ready, four Netdisk rules acknowledged",
    );
    Ok(())
}

pub(super) fn before_launch(h: &Mac, s: &State, a: &Account) -> Result<()> {
    let m = read()?.context("manager disabled")?;
    controller()?;
    let gui = login(h, a)?;
    verify_login(h, a.uid)?;
    ensure!(
        s.managed && s.uid == a.uid && m.started.as_ref() == Some(&gui),
        "login changed during launch"
    );
    launch::ready(h, s)?;
    ensure!(
        h.up(&s.wired, None)? && !inspect(s)?.processes.iter().any(|p| s.matches_app(p)),
        "wired link or application changed"
    );
    m.ready(a)?;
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
    if let Some(s) = &live {
        let snap = verify_session(h, s, a)?;
        s.members(&snap)?;
        launch::ready(h, s)?;
    } else {
        let intent = State::intent("baidu", a.uid)?;
        ensure!(
            !inspect(&intent)?
                .processes
                .iter()
                .any(|p| intent.matches_app(p)),
            "unmanaged Netdisk process"
        );
        launch::shared_proxy(h, &launch::wired(h, true)?)?;
    }
    let pair = m.ready(a)?;
    Ok(
        json!({"enabled":true,"controller_pid":pair.client.pid,"extension_pid":pair.extension.pid,
        "acknowledged_rules":4,"dns_requested":false,"listener_verified":true,"independent_login":false,
        "app_pid":live.as_ref().and_then(|s|s.app.as_ref()).map(|p|p.pid),
        "barrier_verified":live.is_some(),"scope":"managed launch, session group only"}),
    )
}

fn should_start(m: &Manager, gui: &Identity, explicit: bool, active: bool) -> bool {
    !active && (explicit || m.started.as_ref() != Some(gui))
}

fn reconcile(h: &Mac, m: &mut Manager, explicit: bool) -> Result<()> {
    let a = Account::lookup(m.uid)?;
    let present = fs::metadata("/dev/console")?.uid() == m.uid;
    if present {
        ensure_controller(h, m, &a)?;
    }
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
    m.ready(&a)?;
    if should_start(m, &gui, explicit, existing.is_some()) {
        let mut s = State::intent("baidu", a.uid)?;
        s.managed = true;
        start_managed(h, m, &mut s, gui)?;
    } else if let Some(s) = existing {
        launch::ready(h, &s)?;
        let app = s.app.as_ref().context("missing application identity")?;
        ensure!(
            identity(app.pid)?.as_ref() == Some(app),
            "waiting for remaining helpers"
        );
    } else {
        let s = State::intent("baidu", a.uid)?;
        ensure!(
            !inspect(&s)?.processes.iter().any(|p| s.matches_app(p)),
            "unmanaged Netdisk process"
        );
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
    if let Some(mut m) = read()? {
        reconcile(h, &mut m, false)?;
    }
    Ok(())
}

pub(super) fn command(h: &Mac, action: &str, id: u32) -> Result<()> {
    let a = Account::lookup(id)?;
    if action == "_bridge" {
        let m = read()?.context("manager disabled")?;
        ensure!(m.uid == id, "wrong manager account");
        println!("{}", serde_json::to_string(&launch_controller(h, &a)?)?);
        return Ok(());
    }
    let _lock = session_lock()?;
    let current = read()?;
    let first = current.is_none();
    if action == "bridge-status" && current.is_none() {
        println!("{}", json!({"enabled":false}));
        return Ok(());
    }
    let mut m = match current {
        Some(m) => m,
        None => {
            ensure!(action == "bridge-enable", "manager not enabled");
            login(h, &a)?;
            ensure!(
                optional(State::read())?.is_none()
                    && process_named(h, "ProxyBridge", id)?.is_none(),
                "close ProxyBridge and finish earlier sessions first"
            );
            prepare(h, &mut State::intent("baidu", id)?, &a)?;
            let m = Manager {
                uid: id,
                restore_login_helper: helper_state(h, id)? == Some(true),
                ..Default::default()
            };
            m.save()?;
            if m.restore_login_helper
                && let Err(e) = set_helper(h, id, false)
            {
                m.disable(h, &a)?;
                return Err(e);
            }
            m
        }
    };
    ensure!(m.uid == a.uid, "wrong manager account");
    match action {
        "bridge-disable" => {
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
            m.disable(h, &a)?;
            println!("{}", json!({"enabled":false}));
            return Ok(());
        }
        "bridge-status" => (),
        "bridge-enable" | "open" => {
            if let Err(e) = reconcile(h, &mut m, true) {
                if first && optional(State::read())?.is_none() {
                    m.disable(h, &a)?;
                }
                return Err(e);
            }
        }
        _ => bail!("unknown bridge action"),
    }
    println!("{}", report(h, &m, &a)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACK: &str = "Extension: active\nDNS proxy: off (host name rules and send hostname do not work)\nProfile \"Netdisk-Wired\": 1 proxies, 4 rules applied\nRedirecting traffic. Press Ctrl+C to stop.\n";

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

    #[test]
    fn four_netdisk_rules_have_one_local_exception() {
        let cfg = profile();
        assert_eq!(cfg["dnsEnabled"], false);
        let proxies = cfg["proxyConfigs"].as_array().unwrap();
        assert_eq!(proxies.len(), 1);
        let p = &proxies[0];
        assert_eq!(p["type"], "socks5");
        assert_eq!(p["sendDomain"], false);
        assert_eq!(
            format!("{}:{}", p["host"].as_str().unwrap(), p["port"]),
            ADDRESS
        );
        let rules = cfg["proxyRules"].as_array().unwrap();
        assert_eq!(rules.len(), 4);
        assert!(
            rules
                .iter()
                .all(|r| r["enabled"] == true && r["processNames"] == TARGETS)
        );
        for (r, (proto, action, host, port, local)) in rules.iter().zip([
            ("UDP", "BLOCK", "*", "*", false),
            ("TCP", "DIRECT", "127.0.0.1", "17891", true),
            (
                "TCP",
                p["id"].as_str().unwrap(),
                "0.0.0.0-255.255.255.255",
                "*",
                false,
            ),
            ("TCP", "BLOCK", "*", "*", true),
        ]) {
            assert_eq!(r["protocol"], proto);
            assert_eq!(r["action"], action);
            assert_eq!(r["targetHosts"], host);
            assert_eq!(r["targetPorts"], port);
            assert_eq!(r["includeLocalhost"], local);
        }
    }

    #[test]
    fn tunnel_or_partial_rules_alone_are_not_ready() {
        assert!(acknowledged(ACK));
        for missing in ACK.lines() {
            assert!(!acknowledged(&ACK.replace(missing, "")));
        }
        for bad in [
            ACK.replace("4 rules", "3 rules"),
            ACK.replace("off", "on"),
            format!("{ACK}warning: DNS proxy setup failed\n"),
            ACK.replace("Netdisk-Wired", "Default"),
        ] {
            assert!(!acknowledged(&bad));
        }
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

    #[test]
    fn missing_or_recycled_extension_invalidates_acknowledgement() {
        let a = Account {
            uid: 501,
            gid: 20,
            name: "user".into(),
            home: "/Users/user".into(),
            groups: vec![20],
        };
        let client = id(55, a.uid, a.gid, CLI);
        let ext = id(
            66,
            0,
            0,
            &format!(
                "/Library/SystemExtensions/AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE/{EXT}.systemextension/Contents/MacOS/{EXT}"
            ),
        );
        let m = Manager {
            uid: a.uid,
            restore_login_helper: false,
            started: None,
            pair: Some(Pair {
                client: client.clone(),
                extension: ext.clone(),
            }),
        };
        let verify = |c: Option<&Identity>, e: Option<&Identity>| {
            m.verify(&a, |pid| {
                Ok(if pid == 55 { c.cloned() } else { e.cloned() })
            })
            .is_ok()
        };
        assert!(verify(Some(&client), Some(&ext)));
        assert!(!verify(Some(&client), None));
        assert!(!verify(None, Some(&ext)));
        let mut recycled = ext.clone();
        recycled.start += 1;
        assert!(!verify(Some(&client), Some(&recycled)));
        recycled.path = recycled.path.replace("/Library/", "/tmp/Library/");
        assert!(!extension_identity(&recycled));
        assert!(Manager::default().verify(&a, |_| unreachable!()).is_err());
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
