use super::*;
use crate::rejects::{Block, Blocks};
use routes::{Guard, Route};
use std::cell::{Cell, RefCell};

#[test]
fn inherited_child_signal_does_not_delay_reaping() -> Result<()> {
    use std::os::unix::process::CommandExt;
    let mut child = std::process::Command::new(std::env::current_exe()?);
    child.args([
        "--ignored",
        "--exact",
        "control::tests::masked_controller",
        "--nocapture",
    ]);
    unsafe {
        child.pre_exec(|| {
            let mut set = std::mem::zeroed();
            if libc::sigemptyset(&mut set) != 0
                || libc::sigaddset(&mut set, libc::SIGCHLD) != 0
                || libc::sigaddset(&mut set, libc::SIGUSR1) != 0
                || libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = child.output()?;
    ensure!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("short_command_ms="),
        "signal regression failed: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
#[ignore = "run by inherited_child_signal_does_not_delay_reaping in an isolated process"]
fn masked_controller() -> Result<()> {
    fn blocked(sig: i32) -> bool {
        unsafe {
            let mut mask = std::mem::zeroed();
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut mask),
                0
            );
            libc::sigismember(&mask, sig) == 1
        }
    }
    assert!(blocked(libc::SIGCHLD) && blocked(libc::SIGUSR1));
    unsafe { libc::alarm(12) };
    let mac = Mac::new()?;
    assert!(mac.runtime.get().is_none());
    let t = Instant::now();
    let out = mac.exec(
        &[
            "/bin/sh",
            "-c",
            "printf ready; exec 1>&- 2>&-; exec /bin/sleep 0.1",
        ],
        4,
    )?;
    assert_eq!(out.ok()?, "ready");
    let runtime = mac.runtime.get().unwrap();
    assert!(std::ptr::eq(runtime, mac.runtime()?));
    let elapsed = t.elapsed();
    println!("short_command_ms={}", elapsed.as_millis());
    ensure!(
        elapsed < Duration::from_secs(3),
        "short command waited {elapsed:?}"
    );
    assert!(!blocked(libc::SIGCHLD) && blocked(libc::SIGUSR1));
    assert_eq!(mac.exec(&["/usr/bin/false"], 4)?.code, 1);
    let start = Instant::now();
    let interrupted = mac
        .pipe_until(
            &["/bin/sleep", "5"],
            &[],
            start + Duration::from_secs(3),
            Some(&|| bail!("lost Wi-Fi during command")),
        )
        .unwrap_err();
    assert_eq!(interrupted.to_string(), "lost Wi-Fi during command");
    assert!(start.elapsed() < Duration::from_secs(2));
    println!("interrupted_query_ms={}", start.elapsed().as_millis());
    let err = mac.exec(&["/bin/sleep", "5"], 1).unwrap_err();
    assert!(err.to_string().contains("deadline exceeded"));
    assert_eq!(
        unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) },
        -1
    );
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
    drop(mac);
    assert!(blocked(libc::SIGCHLD) && blocked(libc::SIGUSR1));
    Ok(())
}

pub(super) fn tmp() -> Result<tempfile::TempDir> {
    Ok(tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()?)
}
pub(super) fn config() -> Service {
    let home = "/Users/test".to_owned();
    Service {
        version: 2,
        wired_listener: false,
        resident_sha256: None,
        engine_config: PROXY.into(),
        status: service::User {
            user: "test".into(),
            output: format!("{home}/status.html"),
            state: format!("{home}/state"),
            log: format!("{home}/log"),
            home,
        },
        routes: Routes {
            wired_interface: "en7".into(),
            wifi_interface: "en8".into(),
            wired_service: "Ethernet".into(),
            wifi_service: "Wi-Fi".into(),
            wired_ip: Ipv4Addr::new(192, 0, 2, 10),
            dns: Ipv4Addr::new(192, 0, 2, 10),
            wired_gateway: Ipv4Addr::new(192, 0, 2, 1),
            wifi_gateway: Ipv4Addr::new(198, 51, 100, 1),
        },
    }
}
fn ok(out: impl Into<String>) -> Result<Response> {
    Ok(Response {
        out: out.into(),
        ..Default::default()
    })
}
fn route(r: &Route) -> Result<Response> {
    ok(format!(
        "gateway: {}\ninterface: {}\nflags: <UP,GATEWAY,STATIC{}>\n",
        r.gateway,
        r.interface,
        if r.reject { ",REJECT" } else { "" }
    ))
}
fn wifi() -> Route {
    Route {
        interface: "en8".into(),
        gateway: "198.51.100.99".into(),
        reject: false,
    }
}
fn rebound() -> Block {
    Block {
        interface: "en8".into(),
        gateway: Ipv4Addr::new(198, 51, 100, 99),
    }
}
fn local() -> Block {
    Block {
        interface: "lo0".into(),
        gateway: Ipv4Addr::LOCALHOST,
    }
}
#[derive(Default)]
struct Network {
    blocks: RefCell<Blocks>,
    default: RefCell<Option<Route>>,
    up: Cell<bool>,
    link_lost: Cell<bool>,
    media_error: Cell<bool>,
    lookup_error: Cell<Option<&'static str>>,
    drop_during: Cell<Option<&'static str>>,
    gateway_queries: Cell<usize>,
    stale_lease: Cell<bool>,
    query_deadlines: RefCell<Vec<Instant>>,
    lease_queries: Cell<usize>,
    dns_before: Cell<Option<&'static str>>,
    dns_after: Cell<Option<&'static str>>,
    host_readback_timeout: Cell<bool>,
    blocks_at_gateway_query: RefCell<Option<Blocks>>,
    fail: Cell<Option<(&'static str, usize)>>,
    mutations: RefCell<Vec<String>>,
    read_calls: Cell<usize>,
    replace: Cell<usize>,
    change_fails: Cell<bool>,
    shadow: Cell<bool>,
    legacy_mask_error: Cell<bool>,
    drop_after_delete: Cell<Option<usize>>,
    snapshot_errors: Cell<usize>,
    waits: Cell<usize>,
}
impl Host for Network {
    fn query_until(
        &self,
        args: &[&str],
        end: Instant,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Response> {
        self.query_deadlines.borrow_mut().push(end);
        check()?;
        self.exec(args, 1)
    }
    fn wait(&self, delay: Duration) -> Result<()> {
        if delay == Duration::from_millis(50) {
            std::thread::sleep(delay);
            return Ok(());
        }
        assert_eq!(delay, Duration::from_secs(3));
        self.waits.set(self.waits.get() + 1);
        Ok(())
    }
    fn up(&self, name: &str, _: Option<Ipv4Addr>) -> Result<bool> {
        Ok(name == "en7" || self.up.get())
    }
    fn wifi_ready(&self, name: &str) -> Result<bool> {
        ensure!(!self.media_error.get(), "media unavailable");
        Ok(!self.link_lost.get() && self.up(name, None)?)
    }
    fn blocks(&self) -> Result<Blocks> {
        self.read_calls.set(self.read_calls.get() + 1);
        if let Some(left) = self.snapshot_errors.get().checked_sub(1) {
            self.snapshot_errors.set(left);
            bail!("injected snapshot error");
        }
        if self.read_calls.get() == self.replace.get() {
            self.blocks.borrow_mut()[1] = Some(Block {
                interface: "en4".into(),
                ..rebound()
            });
        }
        Ok(self.blocks.borrow().clone())
    }
    fn exec(&self, a: &[&str], _: u64) -> Result<Response> {
        let drop_link = |step| {
            if self.drop_during.get() == Some(step) {
                self.drop_during.set(None);
                self.up.set(false);
                self.default.replace(Some(config().routes.wired()));
            }
        };
        if let [ROUTE, "-n", "get", target] = a {
            if *target == "default" && self.drop_during.get() == Some("default") {
                drop_link("default");
                return route(&wifi());
            }
            if *target == "198.51.100.99" {
                self.gateway_queries.set(self.gateway_queries.get() + 1);
                drop_link("gateway");
                self.blocks_at_gateway_query
                    .replace(Some(self.blocks.borrow().clone()));
            }
            if *target == "208.67.222.222" && self.blocks.borrow().iter().all(Option::is_none) {
                drop_link("verification");
            }
            ensure!(
                self.lookup_error.get() != Some(*target),
                "route query timeout for {target}"
            );
        }
        match a {
            [NETSETUP, "-listallnetworkservices"] => ok("Wi-Fi\nEthernet"),
            [NETSETUP, "-getdnsservers", name] => {
                let changed = self.mutations.borrow().iter().any(|s| s == name);
                let value = if changed {
                    self.dns_after.get()
                } else {
                    self.dns_before.get()
                };
                match value {
                    Some("error") => bail!("read failed"),
                    Some(s) => ok(s),
                    None => ok("192.0.2.100"),
                }
            }
            [NETSETUP, "-setdnsservers", name, _] => {
                self.mutations.borrow_mut().push(name.to_string());
                if self.dns_after.get().is_some() {
                    return ok("");
                }
                bail!("restore failed");
            }
            [BIN, "version"] => ok("network-domain-engine 0.5.13\n"),
            [BIN, "inspect-blocks"] if self.legacy_mask_error.get() => Ok(Response {
                code: 1,
                err: "invalid mask\n".into(),
                ..Default::default()
            }),
            [BIN, "inspect-blocks"] => ok(""),
            ["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"] => {
                ok("12345678-1234-1234-1234-123456789ABC")
            }
            ["/usr/sbin/ipconfig", "getpacket", "en8"] => {
                self.lease_queries.set(self.lease_queries.get() + 1);
                drop_link("lease");
                if self.stale_lease.get() {
                    return ok("router (ip_mult): {198.51.100.99, 198.51.100.99}");
                }
                ok("router (ip_mult): {198.51.100.99}")
            }
            [ROUTE, "-n", "get", "192.0.2.1"] => ok("interface: en7\nflags: <UP,HOST>"),
            [ROUTE, "-n", "get", "198.51.100.99"] if self.stale_lease.get() => Ok(Response {
                code: 1,
                err: "route: not in table".into(),
                ..Default::default()
            }),
            [ROUTE, "-n", "get", "198.51.100.1"] if self.stale_lease.get() => {
                ok("interface: en8\nflags: <UP,HOST>")
            }
            [ROUTE, "-n", "get", "198.51.100.99"] => ok("interface: en8\nflags: <UP,HOST>"),
            [ROUTE, "-n", "get", target] => {
                if let Some(i) = ["8.8.8.8", "208.67.222.222"]
                    .iter()
                    .position(|n| n == target)
                    && let Some(b) = &self.blocks.borrow()[i]
                    && !self.shadow.get()
                {
                    return route(&Route::from(b));
                }
                if let Some(r) = self.default.borrow().as_ref() {
                    return route(r);
                }
                Ok(Response {
                    code: 1,
                    err: "route: not in table".into(),
                    ..Default::default()
                })
            }
            [ROUTE, "-n", op, "default", gw, "-ifp", iface] => {
                self.mutations.borrow_mut().push(a.join(" "));
                if self.change_fails.get() {
                    return Ok(Response {
                        code: 1,
                        ..Default::default()
                    });
                }
                assert!(matches!(*op, "change" | "add"));
                self.default.replace(Some(Route {
                    gateway: gw.to_string(),
                    interface: iface.to_string(),
                    reject: false,
                }));
                ok("")
            }
            [ROUTE, "-n", "add", "-host", target, ..] => {
                self.mutations.borrow_mut().push(a.join(" "));
                if self.host_readback_timeout.get() {
                    assert_eq!(*target, "223.5.5.5");
                    self.lookup_error.set(Some("223.5.5.5"));
                    return ok("");
                }
                bail!("injected host repair failure")
            }
            [ROUTE, "-n", op, "-net", prefix, gw, ..] => {
                let i = ["0.0.0.0/1", "128.0.0.0/1"]
                    .iter()
                    .position(|n| n == prefix)
                    .unwrap();
                self.mutations.borrow_mut().push(a.join(" "));
                if self.fail.get() == Some((*op, i)) {
                    self.fail.set(None);
                    bail!("injected route failure");
                }
                let mut table = self.blocks.borrow_mut();
                match *op {
                    "delete" => {
                        assert_eq!(table[i].as_ref().unwrap().gateway.to_string(), *gw);
                        table[i] = None;
                        if self.drop_after_delete.get() == Some(i) {
                            self.up.set(false);
                            self.drop_after_delete.set(None);
                        }
                    }
                    "add" => {
                        ensure!(table[i].is_none(), "existing prefix");
                        table[i] = Some(local());
                    }
                    "change" => {
                        assert_eq!(table[i], Some(rebound()));
                        table[i] = Some(local());
                    }
                    _ => panic!("unexpected mutation"),
                }
                ok("")
            }
            _ => panic!("unexpected command {a:?}"),
        }
    }
}

#[test]
fn ready_network_has_one_verified_pass_and_failure_keeps_its_cause() -> Result<()> {
    let d = tmp()?;
    let file = d.path().join("fallback");
    let h = Network::default();
    let r = config().routes;
    h.up.set(true);
    h.default.replace(Some(wifi()));
    let mut guard = Guard::new(&h, &r, &file);
    guard.wait_ready(|e| panic!("{e}"))?;
    assert_eq!(h.read_calls.get(), 2);
    h.snapshot_errors.set(1);
    guard.wait_ready(|e| assert_eq!(e.to_string(), "injected snapshot error"))?;
    assert_eq!(h.waits.get(), 0);
    h.snapshot_errors.set(100);
    let error = guard.wait_ready(|_| {}).unwrap_err();
    assert_eq!(error.root_cause().to_string(), "injected snapshot error");
    assert_eq!(h.waits.get(), 20);
    assert!(h.mutations.borrow().is_empty());
    Ok(())
}

#[test]
#[ignore = "read-only check for an installed 0.5.13 with both rebound routes"]
fn verify_installed_0513_blocks() -> Result<()> {
    service::trusted(BIN, 0o755)?;
    let h = Mac::new()?;
    let mut r = config().routes;
    r.wifi_interface = crate::config::Config::load(Path::new(PROXY))?
        .foreign
        .interface;
    let d = tmp()?;
    Guard::new(&h, &r, &d.path().join("fallback")).verify_0513()?;
    Ok(())
}

#[test]
fn interrupted_removal_rearms_until_a_new_worker_sees_wifi() -> Result<()> {
    let r = config().routes;
    for drop_after in [Some(0), Some(1), None] {
        let d = tmp()?;
        let file = d.path().join("fallback");
        let h = Network::default();
        h.up.set(true);
        h.default.replace(Some(wifi()));
        h.blocks.replace([Some(rebound()), Some(rebound())]);
        h.legacy_mask_error.set(true);
        h.drop_after_delete.set(drop_after);
        if drop_after.is_none() {
            h.fail.set(Some(("delete", 1)));
        }
        assert!(Guard::new(&h, &r, &file).recover_0513().is_err());
        if drop_after == Some(0) {
            assert!(
                !h.mutations
                    .borrow()
                    .iter()
                    .any(|s| s.contains("delete -net 128."))
            );
        }
        assert_eq!(h.blocks()?, [Some(local()), Some(local())]);
        let receipt: Value = state(&file)?;
        assert_eq!(receipt["prefixes"], json!(["0.0.0.0/1", "128.0.0.0/1"]));
        h.up.set(true);
        h.blocks.replace([Some(rebound()), Some(rebound())]);
        assert!(Guard::new(&h, &r, &file).foreign()?);
        assert_eq!(h.blocks()?, [None, None]);
        assert!(!file.exists());
    }
    Ok(())
}

#[test]
fn legacy_recovery_requires_both_unchanged_routes_and_a_matching_failure() -> Result<()> {
    let d = tmp()?;
    let file = d.path().join("fallback");
    let h = Network::default();
    let r = config().routes;
    let recover = || Guard::new(&h, &r, &file).recover_0513();
    let pair = || [Some(rebound()), Some(rebound())];
    h.up.set(true);
    h.default.replace(Some(wifi()));
    h.blocks.replace(pair());
    assert!(recover().is_err());
    h.legacy_mask_error.set(true);
    h.up.set(false);
    assert!(recover().is_err());
    h.up.set(true);
    h.default.replace(Some(r.wired()));
    assert!(recover().is_err());
    h.default.replace(Some(wifi()));
    h.shadow.set(true);
    assert!(recover().is_err());
    h.shadow.set(false);
    h.blocks.replace([Some(rebound()), None]);
    assert!(recover().is_err());
    h.blocks.replace(pair());
    h.replace.set(h.read_calls.get() + 2);
    assert!(recover().is_err());
    assert!(!file.exists());
    h.blocks.replace(pair());
    fs::write(&file, "existing")?;
    assert!(recover().is_err());
    assert_eq!(fs::read_to_string(&file)?, "existing");
    assert!(h.mutations.borrow().is_empty());
    fs::remove_file(&file)?;
    recover()?;
    assert_eq!(h.blocks()?, [None, None]);
    assert!(!file.exists());
    assert_eq!(h.mutations.borrow().len(), 2);
    assert_eq!(*h.default.borrow(), Some(wifi()));
    Ok(())
}

#[test]
fn link_loss_with_stale_ip_blocks_and_only_a_usable_address_restores_wifi() -> Result<()> {
    let d = tmp()?;
    let file = d.path().join("fallback");
    let h = Network::default();
    let r = config().routes;
    h.default.replace(Some(wifi()));
    h.up.set(true);
    h.link_lost.set(true);
    let mut guard = Guard::new(&h, &r, &file);
    let other = exclusive(file.with_extension("wifi"))?;
    let start = Instant::now();
    assert_eq!(
        guard.foreign().unwrap_err().to_string(),
        "operation already in progress"
    );
    assert!(start.elapsed() >= Duration::from_millis(50));
    assert!(h.mutations.borrow().is_empty());
    drop(other);
    h.media_error.set(true);
    assert!(guard.foreign().is_err());
    assert_eq!(h.blocks()?, [Some(local()), Some(local())]);
    assert_eq!(*h.default.borrow(), Some(wifi()));
    h.media_error.set(false);
    assert!(!guard.foreign()?);
    assert_eq!(h.blocks()?, [Some(local()), Some(local())]);
    assert_eq!(*h.default.borrow(), Some(r.wired()));
    h.up.set(false);
    h.link_lost.set(false);
    h.mutations.borrow_mut().clear();
    assert!(!guard.foreign()?);
    assert!(h.mutations.borrow().is_empty());
    assert!(file.is_file());
    h.up.set(true);
    assert!(guard.foreign()?);
    assert_eq!(*h.default.borrow(), Some(wifi()));
    assert_eq!(h.blocks()?, [None, None]);
    assert!(!file.exists());
    Ok(())
}

#[test]
fn wifi_events_drive_the_guard_through_disconnect_and_rebind() -> Result<()> {
    let (send, recv) = std::os::unix::net::UnixDatagram::pair()?;
    let mut watch = wifi::Watch::from_socket(recv)?;
    let d = tmp()?;
    let file = d.path().join("fallback");
    let h = Network::default();
    let r = config().routes;
    h.default.replace(Some(wifi()));
    let mut guard = Guard::new(&h, &r, &file);
    let mut packet = [0u8; 48];
    packet[..16].copy_from_slice(&[48, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0]);
    packet[20] = 12;
    packet[28] = 8;
    packet[32..34].copy_from_slice(b"en");
    send.send(&packet)?;
    let start = Instant::now();
    let mut states = Vec::new();
    watch.drive(
        &h,
        &r.wifi_interface,
        start + Duration::from_millis(800),
        || {
            let up = guard.foreign()?;
            if !up {
                assert!(states.is_empty());
                assert_eq!(h.blocks()?, [Some(local()), Some(local())]);
                assert_eq!(*h.default.borrow(), Some(r.wired()));
                assert!(file.is_file());
                h.up.set(true);
                h.blocks.replace([Some(rebound()), Some(rebound())]);
                packet[12] = 1;
                packet[20] = 1;
                for _ in 0..8 {
                    send.send(&packet)?;
                }
            }
            states.push(up);
            Ok(up)
        },
        |_| {},
    )?;
    assert_eq!(states, [false, true, true]);
    assert_eq!(h.blocks()?, [None, None]);
    assert_eq!(*h.default.borrow(), Some(wifi()));
    assert!(!file.exists());
    assert_eq!(h.mutations.borrow().len(), 8);
    Ok(())
}

#[test]
fn wifi_loss_during_discovery_stops_before_the_next_query_and_rearms() -> Result<()> {
    let mut r = config().routes;
    r.wifi_gateway = rebound().gateway;
    for (stage, leases, probes) in [
        ("default", 0, 0),
        ("lease", 1, 0),
        ("gateway", 1, 1),
        ("verification", 1, 1),
    ] {
        let d = tmp()?;
        let file = d.path().join("fallback");
        let h = Network::default();
        h.up.set(true);
        h.default.replace(Some(wifi()));
        h.drop_during.set(Some(stage));
        let mut guard = Guard::new(&h, &r, &file);
        assert!(guard.foreign().is_err(), "{stage}");
        assert_eq!(h.lease_queries.get(), leases, "{stage}");
        assert_eq!(h.gateway_queries.get(), probes, "{stage}");
        assert_eq!(h.blocks()?, [Some(local()), Some(local())]);
        assert_eq!(*h.default.borrow(), Some(r.wired()));
        assert_eq!(h.mutations.borrow().len(), 2);
        assert!(file.is_file());
        h.up.set(true);
        assert!(guard.foreign()?);
        assert_eq!(h.blocks()?, [None, None]);
        assert_eq!(*h.default.borrow(), Some(wifi()));
        assert!(!file.exists());
    }
    Ok(())
}

#[test]
fn duplicate_stale_routers_share_a_deadline_and_do_not_hide_a_valid_gateway() -> Result<()> {
    let dir = tmp()?;
    let h = Network::default();
    let r = config().routes;
    let expected = Route {
        gateway: r.wifi_gateway.to_string(),
        ..wifi()
    };
    h.default.replace(Some(expected.clone()));
    h.up.set(true);
    h.stale_lease.set(true);
    let start = Instant::now();
    assert!(Guard::new(&h, &r, &dir.path().join("fallback")).foreign()?);
    assert_eq!(h.gateway_queries.get(), 1);
    assert_eq!(*h.default.borrow(), Some(expected));
    let deadlines = h.query_deadlines.borrow();
    assert!(deadlines[..4].iter().all(|t| *t == deadlines[0]));
    assert!(deadlines[0] <= start + Duration::from_millis(1100));
    assert!(h.mutations.borrow().is_empty());
    Ok(())
}

#[test]
fn gateway_timeout_is_not_repeated_for_lease_default_and_config() -> Result<()> {
    let d = tmp()?;
    let file = d.path().join("fallback");
    let mut r = config().routes;
    r.wifi_gateway = rebound().gateway;
    let h = Network::default();
    h.up.set(true);
    h.default.replace(Some(wifi()));
    h.lookup_error.set(Some("198.51.100.99"));
    let mut guard = Guard::new(&h, &r, &file);
    assert!(guard.foreign().is_err());
    assert_eq!(h.gateway_queries.get(), 1);
    assert_eq!(h.blocks()?, [Some(local()), Some(local())]);
    h.lookup_error.set(None);
    assert!(guard.foreign()?);
    h.mutations.borrow_mut().clear();
    assert!(guard.foreign()?);
    assert!(h.mutations.borrow().is_empty());
    Ok(())
}

#[test]
fn wired_default_is_protected_before_gateway_query_and_recovers_on_retry() -> Result<()> {
    let d = tmp()?;
    let file = d.path().join("fallback");
    let r = config().routes;
    let barriers = [Some(local()), Some(local())];
    let malformed = Route {
        gateway: "link#8".into(),
        ..wifi()
    };
    for current in [Some(r.wired()), None, Some(malformed)] {
        let h = Network::default();
        h.up.set(true);
        h.default.replace(current.clone());
        h.lookup_error.set(Some("198.51.100.99"));
        let mut guard = Guard::new(&h, &r, &file);
        let error = guard.foreign().unwrap_err();
        assert!(format!("{error:#}").contains("route query timeout"));
        assert_eq!(h.blocks_at_gateway_query.take(), Some(barriers.clone()));
        assert_eq!(h.blocks()?, barriers);
        assert_eq!(*h.default.borrow(), current);
        assert!(file.is_file());
        h.mutations.borrow_mut().clear();
        assert!(guard.foreign().is_err());
        assert!(h.mutations.borrow().is_empty());
        h.lookup_error.set(None);
        assert!(Guard::new(&h, &r, &file).foreign()?);
        assert_eq!(*h.default.borrow(), Some(wifi()));
        assert_eq!(h.blocks()?, [None, None]);
        assert!(!file.exists());
    }
    Ok(())
}

#[test]
fn gateway_timeout_on_wifi_is_protected_and_a_partial_barrier_stops_recovery() -> Result<()> {
    let dir = tmp()?;
    let file = dir.path().join("fallback");
    let r = config().routes;
    let h = Network::default();
    h.up.set(true);
    h.default.replace(Some(r.wired()));
    h.fail.set(Some(("add", 1)));
    let mut guard = Guard::new(&h, &r, &file);
    assert!(guard.foreign().is_err());
    assert!(h.blocks_at_gateway_query.borrow().is_none());
    assert_eq!(h.blocks()?, [Some(local()), None]);
    assert_eq!(*h.default.borrow(), Some(r.wired()));
    h.fail.set(None);
    assert!(guard.foreign()?);
    assert_eq!(h.blocks()?, [None, None]);
    h.lookup_error.set(Some("198.51.100.99"));
    assert!(guard.foreign().is_err());
    assert_eq!(h.blocks()?, [Some(local()), Some(local())]);
    assert_eq!(*h.default.borrow(), Some(wifi()));
    h.lookup_error.set(None);
    assert!(guard.foreign()?);
    assert_eq!(h.blocks()?, [None, None]);
    Ok(())
}

#[test]
fn gateway_timeout_keeps_rebound_rejects_until_the_gateway_is_verified() -> Result<()> {
    let d = tmp()?;
    let file = d.path().join("fallback");
    let r = config().routes;
    let h = Network::default();
    h.default.replace(Some(r.wired()));
    Guard::new(&h, &r, &file).block(None)?;
    let proof = fs::read(&file)?;
    let rejects = [Some(rebound()), Some(rebound())];
    h.blocks.replace(rejects.clone());
    h.up.set(true);
    h.mutations.borrow_mut().clear();
    h.lookup_error.set(Some("198.51.100.99"));
    let error = Guard::new(&h, &r, &file).foreign().unwrap_err();
    assert!(format!("{error:#}").contains("route query timeout"));
    assert_eq!(h.blocks_at_gateway_query.take(), Some(rejects.clone()));
    assert_eq!(h.blocks()?, rejects);
    assert_eq!(fs::read(&file)?, proof);
    assert!(h.mutations.borrow().is_empty());
    h.lookup_error.set(None);
    assert!(Guard::new(&h, &r, &file).foreign()?);
    assert_eq!(*h.default.borrow(), Some(wifi()));
    assert_eq!(h.blocks()?, [None, None]);
    assert!(!file.exists());
    Ok(())
}

#[test]
fn unreadable_default_fails_closed_without_replacing_the_default() -> Result<()> {
    let d = tmp()?;
    let file = d.path().join("fallback");
    let r = config().routes;
    let h = Network::default();
    h.up.set(true);
    h.default.replace(Some(r.wired()));
    h.lookup_error.set(Some("default"));
    let mut guard = Guard::new(&h, &r, &file);
    let error = guard.foreign().unwrap_err();
    assert!(format!("{error:#}").contains("route query timeout"));
    assert_eq!(h.blocks()?, [Some(local()), Some(local())]);
    assert_eq!(*h.default.borrow(), Some(r.wired()));
    h.lookup_error.set(None);
    assert!(guard.foreign()?);
    assert_eq!(h.blocks()?, [None, None]);
    Ok(())
}

#[test]
fn disconnect_then_dhcp_rebind_across_worker_restart() -> Result<()> {
    let d = tmp()?;
    let file = d.path().join("fallback");
    let h = Network::default();
    let r = config().routes;
    h.default.replace(Some(wifi()));
    assert!(!Guard::new(&h, &r, &file).foreign()?);
    assert_eq!(h.blocks()?, [Some(local()), Some(local())]);
    assert_eq!(*h.default.borrow(), Some(r.wired()));
    assert!(file.is_file());
    let ops = h.mutations.take();
    assert!(
        ops[0].contains("0.0.0.0/1")
            && ops[1].contains("128.0.0.0/1")
            && ops[2].contains("change default")
    );
    h.up.set(true);
    h.blocks.replace([Some(rebound()), Some(rebound())]);
    assert!(Guard::new(&h, &r, &file).foreign()?);
    assert_eq!(h.blocks()?, [None, None]);
    assert_eq!(*h.default.borrow(), Some(wifi()));
    assert!(!file.exists());
    let n = h.mutations.borrow().len();
    assert!(Guard::new(&h, &r, &file).foreign()?);
    assert_eq!(h.mutations.borrow().len(), n);
    Ok(())
}

#[test]
fn failed_or_partial_barrier_retains_only_proven_prefixes() -> Result<()> {
    let d = tmp()?;
    let file = d.path().join("fallback");
    let h = Network::default();
    h.up.set(true);
    let r = config().routes;
    h.fail.set(Some(("add", 1)));
    assert!(Guard::new(&h, &r, &file).block(None).is_err());
    let receipt: Value = state(&file)?;
    assert_eq!(receipt["prefixes"], json!(["0.0.0.0/1"]));
    Guard::new(&h, &r, &file).block(None)?;
    h.default.replace(Some(wifi()));
    h.blocks.replace([Some(rebound()), Some(rebound())]);
    h.fail.set(Some(("delete", 1)));
    assert!(
        Guard::new(&h, &r, &file)
            .unblock(rebound().gateway)
            .is_err()
    );
    assert_eq!(h.blocks()?, [Some(local()), Some(local())]);
    Guard::new(&h, &r, &file).unblock(rebound().gateway)?;
    assert_eq!(h.blocks()?, [None, None]);
    Ok(())
}

#[test]
fn unknown_or_replaced_routes_cannot_be_claimed() -> Result<()> {
    let d = tmp()?;
    let file = d.path().join("fallback");
    let h = Network::default();
    h.up.set(true);
    let r = config().routes;
    h.default.replace(Some(wifi()));
    h.blocks.replace([Some(rebound()), Some(rebound())]);
    assert!(
        Guard::new(&h, &r, &file)
            .unblock(rebound().gateway)
            .is_err()
    );
    assert!(h.mutations.borrow().is_empty());
    h.blocks.replace([None, None]);
    Guard::new(&h, &r, &file).block(None)?;
    h.replace.set(h.read_calls.get() + 3);
    assert!(
        Guard::new(&h, &r, &file)
            .unblock(rebound().gateway)
            .is_err()
    );
    assert_eq!(h.blocks()?[1].as_ref().unwrap().interface, "en4");
    assert!(
        !h.mutations
            .borrow()
            .iter()
            .any(|s| s.contains("delete -net 128."))
    );
    Ok(())
}
#[test]
fn corrupt_receipt_does_not_prevent_protection_or_allow_withdrawal() -> Result<()> {
    let d = tmp()?;
    let file = d.path().join("fallback");
    let h = Network::default();
    h.up.set(true);
    let r = config().routes;
    h.default.replace(Some(wifi()));
    for v in [json!(["0.0.0.0/1", "0.0.0.0/1"]), json!(["0.0.0.0/0"])] {
        save(
            &file,
            &json!({"boot":"12345678-1234-1234-1234-123456789ABC","wired":"en7","wifi":"en8","prefixes":v}),
        )?;
        assert!(Guard::new(&h, &r, &file).block(None).is_err());
        assert_eq!(h.blocks()?, [Some(local()), Some(local())]);
        assert!(
            Guard::new(&h, &r, &file)
                .unblock(rebound().gateway)
                .is_err()
        );
    }
    Ok(())
}
#[test]
fn failed_gateway_change_preserves_working_wifi_default() -> Result<()> {
    let h = Network::default();
    let r = config().routes;
    let old = Route {
        gateway: r.wifi_gateway.to_string(),
        ..wifi()
    };
    h.default.replace(Some(old.clone()));
    h.change_fails.set(true);
    assert!(
        Guard::new(&h, &r, Path::new("unused"))
            .restore(Some(&old), &wifi())
            .is_err()
    );
    assert_eq!(h.default.take(), Some(old));
    assert_eq!(h.mutations.take().len(), 1);
    assert!(routes::parse("gateway: 1.1.1.1\ninterface: en0").is_err());
    assert!(
        !routes::parse("gateway: 1.1.1.1\ninterface: en0\nflags: <UP,NOREJECT>")?
            .0
            .reject
    );
    Ok(())
}
#[test]
fn dns_read_failures_and_unrecognized_output_never_authorize_a_write() -> Result<()> {
    let h = Network::default();
    for input in ["error", "", "networksetup failed", "192.0.2.100\n?"] {
        h.dns_before.set(Some(input));
        assert!(routes::ensure_dns(&h, &config()).is_err(), "{input}");
        assert!(h.mutations.borrow().is_empty(), "{input}");
    }
    h.dns_before.set(Some("192.0.2.10\n"));
    routes::ensure_dns(&h, &config())?;
    assert!(h.mutations.borrow().is_empty());
    Ok(())
}

#[test]
fn dns_writes_require_a_matching_readback() {
    for after in ["192.0.2.10", "192.0.2.100", "error", ""] {
        let h = Network::default();
        h.dns_before.set(Some("192.0.2.100\n2001:db8::1"));
        h.dns_after.set(Some(after));
        assert_eq!(
            routes::ensure_dns(&h, &config()).is_ok(),
            after == "192.0.2.10"
        );
        assert_eq!(h.mutations.take(), ["Wi-Fi", "Ethernet"]);
    }
}

#[test]
fn dns_restore_reports_both_failures_and_attempts_both_services() {
    let h = Network::default();
    let error = routes::ensure_dns(&h, &config()).unwrap_err();
    assert_eq!(h.mutations.take(), ["Wi-Fi", "Ethernet"]);
    assert!(error.to_string().contains("could not restore DNS Wi-Fi"));
    assert!(error.to_string().contains("could not restore DNS Ethernet"));
}

#[test]
fn domestic_route_timeout_is_distinct_from_confirmed_drift() -> Result<()> {
    let dir = tmp()?;
    let extra = dir.path().join("extra").display().to_string();
    fs::write(&extra, "")?;
    let r = config().routes;
    let h = Network::default();
    h.default.replace(Some(r.wired()));
    let sample = Some(Ipv4Addr::new(203, 0, 113, 1));
    assert!(routes::fixed(&h, &r, &extra, sample)?);
    h.lookup_error.set(Some("203.0.113.1"));
    assert!(routes::fixed(&h, &r, &extra, sample).is_err());
    assert!(routes::fixed(&h, &r, &extra, None)?);
    h.default.replace(Some(wifi()));
    assert!(!routes::fixed(&h, &r, &extra, sample)?);
    assert!(h.mutations.borrow().is_empty());
    Ok(())
}

#[test]
fn binding_distinguishes_an_unreadable_route_from_an_attempted_repair() -> Result<()> {
    use routes::Binding;
    let dir = tmp()?;
    let [china, extra, lock, pending] =
        ["china", "extra", "lock", "pending"].map(|p| dir.path().join(p).display().to_string());
    fs::write(&china, "223.5.5.0/24\n")?;
    fs::write(&extra, "")?;
    let mut policy = routes::Policy::new([&china, &extra], &lock, &pending);
    let h = Network::default();
    let r = config().routes;
    let mut queries = crate::rejects::RouteQueries::default();
    let ip = "223.5.5.5".parse()?;
    let mut bind = |ip| policy.bind(&h, &r, &mut queries, ip, true);
    let verify = |result, rebuild, deferred| {
        let mut report = routes::Scan::default();
        assert!(report.record(result, "example.net", ip).is_some());
        assert_eq!(report.needs_rebuild(), rebuild);
        assert_eq!(report.finish().unwrap_err().is::<ProbePending>(), deferred);
    };
    h.default.replace(Some(r.wired()));
    h.lookup_error.set(Some("223.5.5.5"));
    let guard = exclusive(&lock)?;
    verify(bind(ip), false, true);
    drop(guard);
    fs::write(&pending, "")?;
    verify(bind(ip), false, true);
    fs::remove_file(&pending)?;
    verify(bind(ip), false, false);
    h.lookup_error.set(None);
    assert_eq!(bind(ip)?, Binding::Verified);
    assert_eq!(bind("1.1.1.1".parse()?)?, Binding::Excluded);
    assert!(h.mutations.borrow().is_empty());
    h.default.replace(Some(wifi()));
    verify(bind(ip), true, false);
    assert_eq!(h.mutations.borrow().len(), 1);
    h.host_readback_timeout.set(true);
    verify(bind(ip), false, false);
    assert_eq!(h.mutations.borrow().len(), 2);
    Ok(())
}

#[test]
fn invalidated_address_policy_cannot_use_a_stale_match() -> Result<()> {
    let dir = tmp()?;
    let paths = ["policy", "extra"].map(|n| dir.path().join(n).display().to_string());
    fs::write(&paths[0], "223.5.5.0/24\n")?;
    fs::write(&paths[1], "")?;
    let files = paths.each_ref().map(|p| p.as_str());
    let mut policy = routes::Policy::new(files, BIND_LOCK, PENDING);
    let ip = "223.5.5.5".parse()?;
    assert!(policy.allows(ip)?);
    atomic(&paths[0], b"not an address\n", 0o600, false)?;
    assert!(policy.allows(ip).is_err());
    fs::write(&paths[0], "1.1.1.0/24\n")?;
    assert!(!policy.allows(ip)?);
    assert!(!policy.allows(Ipv4Addr::LOCALHOST)?);
    Ok(())
}
#[test]
fn dns_correlation_ttl_port_pid_and_bounded_history() -> Result<()> {
    let mut c = observer::Correlator::default();
    c.reload("server=/example.com/223.5.5.5")?;
    let t = Instant::now();
    let query =
        |id| format!("network-dns[12]: {id} 127.0.0.1#200 query[A] a.example.com from 127.0.0.1");
    let answer = "network-dns[12]: 8 127.0.0.1#200 reply edge.net is 223.5.5.5";
    c.process(&query(8), t);
    assert!(c.process(&answer.replace("[12]", "[13]"), t).is_none());
    assert!(c.process(&answer.replace("#200", "#201"), t).is_none());
    assert_eq!(c.process(answer, t).unwrap().0, "a.example.com");
    assert!(c.process(answer, t + Duration::from_secs(30)).is_none());
    for n in 1..=8200 {
        c.process(&query(n), t);
    }
    assert_eq!(c.len(), 4096);
    c.process("network-dns[12]: log_gap lost=1", t);
    assert_eq!(c.len(), 0);
    Ok(())
}

#[test]
fn both_service_layouts_roundtrip_and_reject_argument_drift() -> Result<()> {
    let h = Mac::new()?;
    let d = tmp()?;
    for (version, wired_listener) in [(1, false), (2, false), (1, true), (2, true)] {
        let mut c = config();
        c.version = version;
        c.wired_listener = wired_listener;
        let jobs = c.jobs();
        assert_eq!(jobs.len(), 7);
        for job in jobs.into_iter().chain([service::parent()]) {
            let filename = d.path().join(job.label());
            atomic(&filename, &service::plist(&job.0)?, 0o644, false)?;
            assert_eq!(service::read_plist(&h, filename.to_str().unwrap())?, job.0);
            let args: Vec<String> = serde_json::from_value(job.0["ProgramArguments"].clone())?;
            let mut info = service::Launch::parse(&format!(
                "state = running\npid = 2\nprogram = {}\npath = {}\narguments = {{\n{}\n}}\n",
                args[0],
                job.path(),
                args.join("\n")
            ));
            assert!(job.matches(&info));
            info.args.push("unexpected".into());
            assert!(!job.matches(&info));
        }
    }
    Ok(())
}
#[test]
fn wired_listener_upgrade_changes_only_the_proxy_job_and_preserves_legacy_config() -> Result<()> {
    let mut c = config();
    let legacy = serde_json::to_value(&c)?;
    assert!(legacy.get("wired_listener").is_none());
    let prior: Service = serde_json::from_value(legacy)?;
    c.wired_listener = true;
    assert_eq!(c.routes, prior.routes);
    for (old, new) in prior.jobs().into_iter().zip(c.jobs()) {
        if old.label() == PROXY_LABEL {
            assert!(old.0.get("Sockets").is_none());
            assert_eq!(new.0["UserName"], "nobody");
            let socket = &new.0["Sockets"]["WiredTCP"];
            assert_eq!(socket["SockNodeName"], "127.0.0.1");
            assert_eq!(socket["SockServiceName"], "17891");
            let args: Vec<String> = serde_json::from_value(new.0["ProgramArguments"].clone())?;
            assert_eq!(&args[args.len() - 2..], ["-c", PROXY]);
            let opts = crate::parse("run", args.into_iter().skip(2))?;
            assert!(
                matches!(opts.wired, Some(crate::proxy::WiredListener::Launchd(iface)) if iface == c.routes.wired_interface)
            );
        } else {
            assert_eq!(old.0, new.0);
        }
    }
    Ok(())
}

#[test]
fn files_never_follow_links_or_truncate_live_output() -> Result<()> {
    let d = tmp()?;
    let file = d.path().join("existing");
    let alias = d.path().join("other");
    atomic(&file, b"before", 0o600, true)?;
    assert!(atomic(&file, b"after", 0o600, true).is_err());
    std::os::unix::fs::symlink(&file, &alias)?;
    assert!(private(&alias).is_err());
    assert!(atomic(&alias, b"after", 0o600, false).is_err());
    fs::remove_file(&alias)?;
    fs::hard_link(&file, &alias)?;
    assert!(private(&alias).is_err());
    assert_eq!(fs::read(file)?, b"before");
    Ok(())
}

#[test]
fn logs_accept_existing_rotations_without_weakening_state_or_following_links() -> Result<()> {
    let dir = tmp()?;
    let file = dir.path().join("job.log");
    let path = file.to_str().unwrap();
    for mode in [0o600, 0o640, 0o644] {
        atomic(path, b"old\n", mode, false)?;
        writeln!(log_file(path)?, "new")?;
        assert_eq!(fs::read(path)?, b"old\nnew\n");
        assert_eq!(fs::metadata(path)?.mode() & 0o777, mode);
        assert_eq!(private(path).is_ok(), mode == 0o600);
    }
    fs::set_permissions(path, Permissions::from_mode(0o666))?;
    assert!(log_file(path).is_err());
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    fs::hard_link(path, dir.path().join("alias"))?;
    assert!(log_file(path).is_err());
    Ok(())
}

#[test]
#[ignore = "compare live route queries without changing any routes"]
fn route_confirmation_batch() -> Result<()> {
    let mac = Mac::new()?;
    let mut r = config().routes;
    let targets = crate::addresses::HEALTH;
    let lookup = |ip: Ipv4Addr| routes::lookup(&mac, &ip.to_string())?.context("missing route");
    let expected = lookup(targets[0])?;
    ensure!(!expected.reject, "rejected control target");
    r.wired_interface = expected.interface.clone();
    r.wired_gateway = expected.gateway.parse()?;
    let mut queries = crate::rejects::RouteQueries::default();
    for ip in targets {
        ensure!(lookup(ip)? == expected, "control paths differ");
        ensure!(
            queries.confirms(ip, &r.wired_interface, r.wired_gateway)?,
            "route mismatch"
        );
        ensure!(
            !queries.confirms(ip, "missing", r.wired_gateway)?,
            "wrong interface"
        );
    }
    #[derive(Clone, Copy, Debug)]
    enum Query {
        Command,
        Single,
        Batch,
    }
    use Query::{Batch, Command, Single};
    for method in [Command, Batch, Batch, Command, Single, Batch, Batch, Single] {
        let mut fallback = 0;
        let start = Instant::now();
        let mut queries = crate::rejects::RouteQueries::default();
        for i in 0..512 {
            let ip = targets[i % targets.len()];
            let confirmed = match method {
                Command => false,
                Single => mac.confirms_wired(&mut Default::default(), ip, &r),
                Batch => mac.confirms_wired(&mut queries, ip, &r),
            };
            if confirmed {
                continue;
            }
            fallback += usize::from(!matches!(method, Command));
            ensure!(lookup(ip)? == expected, "route changed during sample");
        }
        drop(queries);
        println!(
            "method={method:?} checks=512 total_us={} fallback={fallback}",
            start.elapsed().as_micros()
        );
    }
    Ok(())
}

#[test]
#[ignore = "read-only compatibility check against the existing macOS deployment"]
fn installed_definitions_read_only() -> Result<()> {
    health::check_lock()?;
    let host = Mac::new()?;
    let read = |label: &str| service::read_plist(&host, &format!("{JOBS}/{label}.plist"));
    let status = read(STATUS)?;
    let uid = status["UserName"].as_str().context("no status account")?;
    let args: Vec<String> = serde_json::from_value(status["ProgramArguments"].clone())?;
    let value =
        |arg: &str| -> Result<String> { Ok(flag(&args, arg).context("missing path")?.to_string()) };
    let dns = read(DNS_LABEL)?;
    let ip: Ipv4Addr = dns["Sockets"]["DNSUDP"]
        .as_array()
        .context("DNS sockets")?
        .iter()
        .filter_map(|v| v["SockNodeName"].as_str()?.parse::<Ipv4Addr>().ok())
        .find(|ip| !ip.is_loopback())
        .context("missing DNS listener")?;
    let proxy = crate::config::Config::load(Path::new(PROXY))?;
    let mut c = config();
    c.status = service::User {
        user: uid.to_owned(),
        home: service::account(Some(uid))?.3,
        output: value("-output")?,
        log: value("-log")?,
        state: value("-state")?,
    };
    c.routes.dns = ip;
    c.routes.wired_ip = ip;
    c.routes.wired_interface = proxy.domestic.interface;
    c.routes.wifi_interface = proxy.foreign.interface;
    c.validate()?;
    c.installed()?;
    let version = host.run(&[BIN, "version"])?;
    let release = version
        .trim()
        .strip_prefix("network-domain-engine ")
        .context("unknown installed engine")?
        .split('.')
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()?;
    ensure!(release.len() == 3, "invalid installed version");
    c.wired_listener = release.as_slice() >= [0, 5, 31].as_slice();
    for j in c.jobs().into_iter().chain([service::parent()]) {
        let actual = service::read_plist(&host, &j.path())?;
        if j.0 != actual {
            let keys =
                j.0.as_object()
                    .unwrap()
                    .keys()
                    .chain(actual.as_object().unwrap().keys())
                    .filter(|key| actual[*key] != j.0[*key])
                    .collect::<HashSet<_>>();
            bail!("{} changed fields {keys:?}", j.label());
        }
        ensure!(j.inspect(&host)?, "{} not loaded", j.label());
    }
    ensure!(
        status::accept(
            &host,
            BIN,
            &c,
            Some((
                OffsetDateTime::UNIX_EPOCH,
                Instant::now() + Duration::from_secs(120)
            ))
        )?,
        "installed status receipt not accepted"
    );
    let default = routes::lookup(&host, "default")?.context("no default")?;
    ensure!(
        default.interface == c.routes.wifi_interface && !default.reject,
        "unexpected default"
    );
    let wired = routes::lookup(&host, "223.5.5.5")?.context("no domestic control route")?;
    ensure!(
        wired.interface == c.routes.wired_interface && !wired.reject,
        "unexpected domestic route"
    );
    let table = crate::rejects::wired_prefixes(&wired.interface, wired.gateway.parse()?)?;
    ensure!(table.values().any(|v| *v), "missing managed static routes");
    let names = domains::lines(DOMAINS)?;
    ensure!(
        !names.is_empty() && names.len() <= 256,
        "invalid domain count"
    );
    ensure!(host.blocks()? == [None, None], "unexpected fallback");
    println!(
        "Matched parent and seven loaded definitions, status receipt and HTML digest, native DNS, static route inventory and default and domestic samples"
    );
    Ok(())
}

fn isolated_proxy_job(path: &Path, bin: &str, job: &mut Value) -> Result<()> {
    use std::os::unix::fs::chown;
    for port in [17890, crate::proxy::WIRED_PORT] {
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    }
    fs::set_permissions(path, Permissions::from_mode(0o755))?;
    drop(crate::tests::fixture(path)?);
    let data = path.join("worker");
    fs::create_dir(&data)?;
    fs::set_permissions(&data, Permissions::from_mode(0o700))?;
    chown(&data, Some(NOBODY), Some(NOBODY))?;
    let worker = path.join("proxy");
    fs::copy(bin, &worker)?;
    fs::set_permissions(&worker, Permissions::from_mode(0o755))?;
    let config = path.join("config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&config)?)?;
    cfg["listen"] = json!("127.0.0.1:17890");
    cfg["domestic"]["interface"] = json!("en999");
    cfg["cache_directory"] = json!(data.join("cache"));
    fs::write(&config, serde_json::to_vec(&cfg)?)?;
    for name in ["config", "china", "domestic", "foreign"] {
        fs::set_permissions(
            path.join(format!("{name}.json")),
            Permissions::from_mode(0o644),
        )?;
    }
    for arg in job["ProgramArguments"]
        .as_array_mut()
        .context("missing proxy arguments")?
    {
        match arg.as_str() {
            Some(BIN) => *arg = json!(worker),
            Some(PROXY) => *arg = json!(config),
            Some(PROXY_LOG) => *arg = json!(data.join("proxy.log")),
            _ => {}
        }
    }
    job["KeepAlive"] = json!(false);
    Ok(())
}

#[test]
#[ignore = "only in a disposable macOS CI VM"]
fn launchd_accepts_generated_jobs() -> Result<()> {
    ensure!(
        uid() == 0
            && std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
            && std::env::var("NETWORK_SPLIT_LAUNCHD_TEST").as_deref() == Ok("1"),
        "requires isolated CI runner"
    );
    let user = std::env::var("SUDO_USER")?;
    let (owner, _, _, home) = service::account(Some(&user))?;
    ensure!(owner > 0, "unprivileged runner required");
    let h = Mac::new()?;
    let d = tempfile::Builder::new()
        .prefix("network-job-test.")
        .tempdir_in("/private/tmp")?;
    let mut c = config();
    c.version = 1;
    c.wired_listener = true;
    c.routes.wired_interface = "en999".into();
    c.status.user = user;
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("Cargo.toml")
        .canonicalize()?;
    ensure!(
        file.starts_with(&home),
        "runner checkout must be inside its home"
    );
    c.status.output = file.to_str().context("invalid runner path")?.into();
    let bin = std::env::current_exe()?
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("network-domain-engine");
    let bin = bin.to_str().context("invalid test executable path")?;
    let data = include_bytes!("../../Cargo.toml");
    deploy::page_as_user(&h, bin, &c.status, owner, data.len(), &sha(data), None)?;
    let err = deploy::page_as_user(&h, bin, &c.status, owner, data.len(), &"0".repeat(64), None)
        .unwrap_err();
    ensure!(
        format!("{err:#}").contains("verifier exited with 1"),
        "unexpected digest rejection: {err:#}"
    );
    for (i, mut job) in c.jobs().into_iter().chain([service::parent()]).enumerate() {
        let test_user = job.label() == STATUS;
        let proxy = job.label() == PROXY_LABEL;
        let name = format!("com.local.network-split-test.{}.{i}", std::process::id());
        if proxy {
            isolated_proxy_job(d.path(), bin, &mut job.0)?;
        }
        let map = job.0.as_object_mut().unwrap();
        map.insert("Label".into(), json!(name));
        if !proxy {
            map.insert("ProgramArguments".into(), json!(["/usr/bin/true"]));
            for k in ["KeepAlive", "RunAtLoad"] {
                map.insert(k.into(), json!(false));
            }
        }
        for k in [
            "StartInterval",
            "EnvironmentVariables",
            "StandardOutPath",
            "StandardErrorPath",
        ] {
            map.remove(k);
        }
        if !test_user && !proxy {
            map.remove("UserName");
        }
        let path = d.path().join(format!("{name}.plist"));
        atomic(&path, &service::plist(&job.0)?, 0o600, true)?;
        let path = path.to_str().unwrap();
        h.run(&["/usr/bin/plutil", "-lint", path])?;
        ensure!(
            service::Launch::read(&h, &name)?.is_none(),
            "test label collision"
        );
        h.run(&[LAUNCH, "bootstrap", "system", path])?;
        let label = format!("system/{name}");
        let result = (|| -> Result<()> {
            if proxy {
                for _ in 0..60 {
                    let info = service::Launch::read(&h, &name)?.context("test proxy missing")?;
                    ensure!(
                        matches!(info.exit.as_str(), "" | "(never exited)"),
                        "test proxy exited"
                    );
                    if info.pid > 0
                        && info.state == "running"
                        && wired::greeting(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17890)).is_ok()
                    {
                        wired::greeting(SocketAddrV4::new(
                            Ipv4Addr::LOCALHOST,
                            crate::proxy::WIRED_PORT,
                        ))?;
                        let pid = info.pid.to_string();
                        ensure!(
                            h.run(&["/bin/ps", "-p", &pid, "-o", "user="])?.trim() == "nobody"
                                && service::Launch::read(&h, &name)?
                                    .is_some_and(|next| next.pid == info.pid),
                            "test proxy identity changed"
                        );
                        return Ok(());
                    }
                    h.wait(Duration::from_millis(100))?;
                }
                bail!("isolated proxy did not serve both listeners");
            }
            if test_user {
                h.run(&[LAUNCH, "kickstart", &label])?;
                for _ in 0..50 {
                    let info = service::Launch::read(&h, &name)?.context("test job missing")?;
                    if info.state == "not running" && info.exit == "0" {
                        return Ok(());
                    }
                    h.wait(Duration::from_millis(100))?;
                }
                bail!("test status worker did not exit successfully");
            }
            Ok(())
        })();
        h.run(&[LAUNCH, "bootout", &label])?;
        result?;
    }
    Ok(())
}

#[test]
fn service_preserves_adopted_jobs_and_refuses_unowned_jobs_before_bootstrap() -> Result<()> {
    struct Jobs {
        definitions: Vec<service::Job>,
        registered: RefCell<HashSet<usize>>,
        actions: RefCell<Vec<(String, usize)>>,
        retried: Cell<bool>,
        drift: bool,
    }
    impl Host for Jobs {
        fn blocks(&self) -> Result<crate::rejects::Blocks> {
            bail!("unexpected route access")
        }
        fn up(&self, _: &str, _: Option<Ipv4Addr>) -> Result<bool> {
            bail!("unexpected interface access")
        }
        fn wait(&self, delay: Duration) -> Result<()> {
            ensure!(delay == Duration::from_millis(500), "unexpected wait");
            Ok(())
        }
        fn exec(&self, args: &[&str], _: u64) -> Result<Response> {
            ensure!(args.first() == Some(&LAUNCH), "unexpected command");
            let index = self
                .definitions
                .iter()
                .position(|j| {
                    args.last()
                        .is_some_and(|v| *v == j.path() || *v == format!("system/{}", j.label()))
                })
                .context("unknown service")?;
            let job = &self.definitions[index];
            let fail = |code| {
                Ok(Response {
                    code,
                    ..Default::default()
                })
            };
            if args[1] == "print" {
                if !self.registered.borrow().contains(&index) {
                    return fail(113);
                }
                let mut a: Vec<String> = serde_json::from_value(job.0["ProgramArguments"].clone())?;
                if self.drift {
                    a.push("-stale".into())
                }
                return ok(format!(
                    "path = {}\nprogram = {}\narguments = {{\n{}\n}}\n",
                    job.path(),
                    a[0],
                    a.join("\n")
                ));
            }
            self.actions.borrow_mut().push((args[1].to_owned(), index));
            match args[1] {
                "bootstrap" if index == 1 && !self.retried.replace(true) => return fail(5),
                "bootstrap" if index == 3 => return fail(1),
                "bootstrap" => assert!(self.registered.borrow_mut().insert(index)),
                "bootout" => assert!(self.registered.borrow_mut().remove(&index)),
                _ => bail!("unexpected launchctl action"),
            }
            ok("")
        }
    }
    for drift in [true, false] {
        let mut definitions = config().jobs();
        definitions.truncate(4);
        let host = Jobs {
            definitions,
            registered: RefCell::new(HashSet::from([2])),
            actions: RefCell::default(),
            retried: Cell::new(false),
            drift,
        };
        assert!(service::supervise(&host, &host.definitions, &config().routes).is_err());
        assert_eq!(*host.registered.borrow(), HashSet::from([2]));
        if drift {
            assert!(host.actions.borrow().is_empty())
        } else {
            assert_eq!(
                *host.actions.borrow_mut(),
                [
                    ("bootstrap", 0),
                    ("bootstrap", 1),
                    ("bootstrap", 1),
                    ("bootstrap", 3),
                    ("bootout", 1),
                    ("bootout", 0)
                ]
                .map(|(s, i)| (s.to_string(), i))
            );
        }
    }
    Ok(())
}

#[test]
fn service_and_maintenance_reject_invalid_flags_before_requesting_privileges() -> Result<()> {
    let mac = Mac::new()?;
    for (cmd, raw) in [
        ("service", "-native-dns"),
        ("check-service", "-native-dns"),
        ("check-service", "-c a -c b"),
        ("maintenance", "remove-backup"),
        ("maintenance", "residues extra"),
        ("maintenance", "recover-0.5.13-blocks extra"),
        ("upgrade", "a b"),
        ("worker", "unknown"),
        ("worker", "status -output a -output b"),
        ("status", "-live"),
    ] {
        let args: Vec<_> = raw.split_whitespace().map(str::to_owned).collect();
        assert!(command_line(&mac, cmd, &args).is_err(), "{cmd} {raw}");
    }
    Ok(())
}
