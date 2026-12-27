use super::*;
pub(in crate::control) mod events;
use std::os::unix::{fs::FileExt, process::CommandExt};

pub(super) const FILE: &str = "/var/db/network-domain-wired-app/bridge.json";
const CLI: &str = "/Applications/ProxyBridge.app/Contents/MacOS/ProxyBridge";
const EXT: &str = "com.interceptsuite.ProxyBridge.extension";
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    client: Identity,
    extension: Identity,
}
impl Pair {
    fn key(&self) -> String {
        format!(
            "{}:{}:{}:{}",
            self.client.pid, self.client.start, self.extension.pid, self.extension.start
        )
    }
    fn needs_repair(
        &self,
        key: &str,
        lookup: impl Fn(i32) -> Result<Option<Identity>>,
    ) -> Result<bool> {
        Ok(self.key() == key && !self.alive(lookup)?)
    }
    fn alive(&self, lookup: impl Fn(i32) -> Result<Option<Identity>>) -> Result<bool> {
        Ok(lookup(self.client.pid)?.as_ref() == Some(&self.client)
            && lookup(self.extension.pid)?.as_ref() == Some(&self.extension))
    }
}
fn read() -> Result<Option<Manager>> {
    optional((|| {
        store(false)?;
        let m: Manager = state(FILE)?;
        ensure!(
            !Path::new(guard::FILE).try_exists()?,
            "conflicting Netdisk managers"
        );
        ensure!(m.uid > 0, "invalid manager account");
        Ok(m)
    })())
}
pub(super) fn enabled() -> Result<bool> {
    Ok(read()?.is_some())
}
impl Enrollment for Manager {
    const PATH: &'static str = FILE;
    fn started(&mut self) -> &mut Option<Identity> {
        &mut self.started
    }
}
impl Manager {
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
                && pair.alive(lookup)?,
            "ProxyBridge controller or extension changed"
        );
        Ok(pair)
    }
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
    if let Some(pair) = &m.pair
        && pair.alive(identity)?
    {
        ensure!(
            process_named(h, "ProxyBridge", a.uid)?.as_ref() == Some(&pair.client),
            "unexpected ProxyBridge controller"
        );
        return Ok(());
    }
    with_protection(
        || protected_session(h, a),
        || {
            if let Some(pair) = &m.pair {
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
            m.save()
        },
    )?;
    m.ready(a)?;
    log(
        "/var/log/network-split-domestic-health.log",
        "ProxyBridge ready, four Netdisk rules acknowledged",
    );
    Ok(())
}

pub(super) fn before_launch(h: &Mac, s: &State, a: &Account) -> Result<()> {
    let m = read()?.context("manager disabled")?;
    verify_launch(h, s, a, m.uid, m.started.as_ref())?;
    m.ready(a)?;
    Ok(())
}

fn protected_session(h: &Mac, a: &Account) -> Result<Option<State>> {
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
    Ok(live)
}

pub(in crate::control) fn recover_exit(h: &Mac, key: &str) -> Result<()> {
    let start = Instant::now();
    let _lock = session_lock()?;
    let Some(mut m) = read()? else {
        return Ok(());
    };
    let Some(pair) = m.pair.as_ref() else {
        return Ok(());
    };
    if !pair.needs_repair(key, identity)? {
        return Ok(());
    }
    let a = Account::lookup(m.uid)?;
    ensure!(
        pair.client.matches(a.uid, a.gid, CLI) && extension_identity(&pair.extension),
        "unverified ProxyBridge identities"
    );
    let gui = login(h, &a)?;
    ensure!(m.started.as_ref() == Some(&gui), "managed login changed");
    ensure_controller(h, &mut m, &a)?;
    log(
        "/var/log/network-split-domestic-health.log",
        format!(
            "ProxyBridge exit recovery verified worker_ms={}",
            start.elapsed().as_millis()
        ),
    );
    Ok(())
}

fn with_protection(
    verify: impl Fn() -> Result<Option<State>>,
    restore: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let before = verify()?;
    restore()?;
    ensure!(verify()? == before, "wired session changed during recovery");
    Ok(())
}

fn report(h: &Mac, m: &Manager, a: &Account) -> Result<Value> {
    let live = protected_session(h, a)?;
    let pair = m.ready(a)?;
    Ok(
        json!({"enabled":true,"controller_pid":pair.client.pid,"extension_pid":pair.extension.pid,
        "acknowledged_rules":4,"dns_requested":false,"listener_verified":true,"independent_login":false,
        "app_pid":live.as_ref().and_then(|s|s.app.as_ref()).map(|p|p.pid),
        "barrier_verified":live.is_some(),"scope":"managed launch, session group only"}),
    )
}

fn reconcile(h: &Mac, m: &mut Manager, explicit: bool) -> Result<()> {
    let a = Account::lookup(m.uid)?;
    let present = fs::metadata("/dev/console")?.uid() == m.uid;
    let existing = managed_session(h, &a)?;
    if !explicit && !present {
        return Ok(());
    }
    let gui = login(h, &a)?;
    verify_login(h, a.uid)?;
    ensure_controller(h, m, &a)?;
    m.ready(&a)?;
    if should_start(m.started.as_ref(), &gui, explicit, existing.is_some()) {
        let mut s = State::intent("baidu", a.uid)?;
        s.managed = true;
        m.start_managed(h, &mut s, gui)?;
    } else if let Some(s) = existing {
        check_active(h, &s)?;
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

pub(super) fn tick(h: &Mac) -> Result<()> {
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
    ensure!(
        !Path::new(guard::FILE).try_exists()?,
        "disable NetdiskGuard first"
    );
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
                    && process_named(h, "ProxyBridge", id)?.is_none()
                    && guard::provider_absent(h)?,
                "finish earlier sessions and stop competing interception first"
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
            can_disable(id)?;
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
    fn exit_recovery_requires_the_original_barrier_before_and_after() -> Result<()> {
        use std::cell::Cell;
        let active = fixture();
        let counter = Cell::new(0);
        let denied = with_protection(|| bail!("unverified PF"), || panic!("unverified barrier"));
        assert!(denied.is_err());
        for changed in [false, true] {
            counter.set(0);
            let verify = || {
                let mut s = active.clone();
                if changed && counter.get() > 0 {
                    s.gid += 1;
                }
                counter.set(counter.get() + 1);
                Ok(Some(s))
            };
            let result = with_protection(verify, || {
                assert_eq!(counter.get(), 1);
                Ok(())
            });
            assert_eq!(counter.get(), 2);
            assert_eq!(result.is_err(), changed);
        }
        assert!(
            with_protection(
                || Ok(Some(active.clone())),
                || bail!("rules not acknowledged")
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn stale_exit_does_not_replace_the_current_controller() -> Result<()> {
        let mut pair = Pair {
            client: id(100, 501, 20, CLI),
            extension: id(101, 0, 0, EXT),
        };
        let old = pair.key();
        assert!(!pair.needs_repair(&old, |pid| Ok(Some(if pid == 100 {
            pair.client.clone()
        } else {
            pair.extension.clone()
        })))?);
        assert!(pair.needs_repair(&old, |_| Ok(None))?);
        assert!(
            pair.needs_repair(&old, |_| bail!("inspection failed"))
                .is_err()
        );
        pair.client.start += 1;
        assert!(!pair.needs_repair(&old, |_| panic!("stale event"))?);
        pair.client.start -= 1;
        pair.extension.start += 1;
        assert!(!pair.needs_repair(&old, |_| panic!("stale event"))?);
        Ok(())
    }
}
