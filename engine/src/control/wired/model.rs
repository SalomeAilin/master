use super::*;
pub(super) const DIR: &str = "/var/db/network-domain-wired-app";
pub(super) const SESSION: &str = "/var/db/network-domain-wired-app/session.json";
pub(super) const LOCK: &str = "/var/db/network-domain-wired-app/lock";
pub(super) const ANCHOR: &str = "com.apple/000.network-domain-wired-app";
pub(super) const ADDRESS: &str = "127.0.0.1:17891";
pub(super) const CACHE: &str = "/private/tmp/network-domain-wired-app.";
pub(super) const RESERVED: std::ops::RangeInclusive<u32> = 62000..=62127;
pub(super) fn physical(s: &str) -> bool {
    s.strip_prefix("en")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    pub pid: i32,
    #[serde(rename = "started_microseconds")]
    pub start: i64,
    pub path: String,
    pub uid: u32,
    pub gid: u32,
    pub real_gid: u32,
    pub saved_gid: u32,
}
impl Identity {
    pub fn has(&self, g: u32) -> bool {
        self.gid == g || self.real_gid == g || self.saved_gid == g
    }
    pub fn reserved(&self) -> bool {
        [self.gid, self.real_gid, self.saved_gid]
            .iter()
            .any(|v| RESERVED.contains(v))
    }
    pub fn credentials(&self, u: u32, g: u32) -> bool {
        self.uid == u && self.gid == g && self.real_gid == g && self.saved_gid == g
    }
    pub fn matches(&self, u: u32, g: u32, path: &str) -> bool {
        self.pid > 0 && self.start > 0 && self.credentials(u, g) && self.path == path
    }
}
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Key {
    pub handle: u64,
    pub pcb: u64,
    pub generation: u64,
    pub family: i32,
    pub protocol: i32,
}
impl Key {
    fn valid(self) -> bool {
        self.handle != 0
            && self.pcb != 0
            && self.generation != 0
            && matches!(self.family, libc::AF_INET | libc::AF_INET6)
            && (0..=255).contains(&self.protocol)
    }
}
#[derive(Default)]
pub(super) struct Snapshot {
    pub processes: Vec<Identity>,
    pub sockets: Vec<(Key, Identity)>,
    pub unresolved: Vec<Value>,
}
#[derive(Default, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct State {
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub managed: bool,
    pub target: String,
    pub version: u8,
    pub boot_id: String,
    pub uid: u32,
    pub gid: u32,
    pub phase: String,
    #[serde(rename = "pf_enable_token")]
    pub token: String,
    #[serde(rename = "loaded_rule_sha256")]
    pub digest: String,
    pub proxy: Option<Identity>,
    pub app: Option<Identity>,
    pub last_error: String,
    #[serde(rename = "proxy_cache")]
    pub cache: String,
    #[serde(rename = "wired_interface")]
    pub wired: String,
    #[serde(rename = "gui_launcher")]
    pub launcher: Option<Identity>,
    pub launch_pending: bool,
    #[serde(rename = "socket_observation_started")]
    pub tracking: bool,
    pub seen_sockets: Vec<Key>,
}
pub(super) struct Counts {
    pub controlled: usize,
    pub observed: usize,
    pub remaining: usize,
}
impl State {
    pub fn intent(name: &str, uid: u32) -> Result<Self> {
        let target = match name {
            "baidu" => "",
            "feishu" => "feishu",
            _ => bail!("expected -app baidu or -app feishu"),
        };
        Ok(Self {
            version: 3,
            target: target.into(),
            uid,
            ..Self::default()
        })
    }
    pub fn shared(&self) -> bool {
        self.version == 3
    }
    pub fn owned_proxy(&self) -> Option<&Identity> {
        self.proxy
            .as_ref()
            .filter(|_| !self.shared() && !self.cache.is_empty())
    }
    pub fn feishu(&self) -> bool {
        self.target == "feishu"
    }
    pub fn bundle(&self) -> &'static str {
        if self.feishu() {
            "/Applications/Lark.app"
        } else {
            "/Applications/BaiduNetdisk.app"
        }
    }
    pub fn executable(&self) -> &'static str {
        if self.feishu() {
            "/Applications/Lark.app/Contents/MacOS/Feishu"
        } else {
            "/Applications/BaiduNetdisk.app/Contents/MacOS/BaiduNetdisk"
        }
    }
    pub fn args(&self) -> &'static [&'static str] {
        if self.feishu() {
            &["--proxy-server=http://127.0.0.1:17891", "--disable-quic"]
        } else {
            &[]
        }
    }
    pub fn matches_app(&self, p: &Identity) -> bool {
        if Path::new(&p.path).starts_with(self.bundle()) {
            return true;
        }
        let name = p
            .path
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if self.feishu() {
            matches!(name.as_str(), "lark" | "feishu")
                || name.starts_with("feishu helper")
                || name.starts_with("lark helper")
        } else {
            matches!(
                name.as_str(),
                "baidunetdisk" | "baidunetdiskhost" | "netdisk_service" | "baidunetdiskhelper"
            )
        }
    }
    pub fn known(&self) -> impl Iterator<Item = &Identity> {
        [&self.proxy, &self.app, &self.launcher]
            .into_iter()
            .flatten()
    }
    pub fn releasing(&self) -> bool {
        matches!(self.phase.as_str(), "releasing" | "cleared" | "released")
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.managed
                || (self.shared()
                    && !self.feishu()
                    && !self.boot_id.is_empty()
                    && (self.launch_pending || self.launcher.is_none())),
            "invalid managed session"
        );
        ensure!(
            matches!(
                (self.version, self.target.as_str()),
                (1, "") | (2, "feishu") | (3, "" | "feishu")
            ) && (1..=i32::MAX as u32).contains(&self.uid)
                && RESERVED.contains(&self.gid)
                && physical(&self.wired),
            "invalid session identity"
        );
        ensure!(
            self.boot_id.is_empty()
                || (routes::valid_boot(&self.boot_id)
                    && self.boot_id == self.boot_id.to_ascii_uppercase()),
            "invalid boot"
        );
        ensure!(
            self.releasing()
                || matches!(
                    self.phase.as_str(),
                    "reserved" | "enabled" | "barrier" | "proxy" | "launching" | "active" | "held"
                ),
            "unknown session phase"
        );
        ensure!(
            self.token.is_empty()
                || (self.token.bytes().all(|c| c.is_ascii_digit())
                    && self.token.parse::<u64>().is_ok()),
            "invalid PF token"
        );
        ensure!(
            self.digest.is_empty()
                || (self.digest.len() == 64 && self.digest.bytes().all(|c| c.is_ascii_hexdigit())),
            "invalid rule digest"
        );
        ensure!(
            self.cache.is_empty()
                || !self.shared()
                    && self.cache.strip_prefix(CACHE).is_some_and(|s| !s.is_empty()
                        && !s.contains('/')
                        && !s.contains("..")
                        && !s.contains('\0')),
            "invalid proxy cache path"
        );
        ensure!(
            self.app
                .as_ref()
                .is_none_or(|p| p.matches(self.uid, self.gid, self.executable()))
                && self
                    .proxy
                    .as_ref()
                    .is_none_or(|p| p.matches(NOBODY, NOBODY, BIN))
                && self.launcher.as_ref().is_none_or(|p| p.matches(0, 0, BIN)),
            "invalid recorded process"
        );
        let mut set = HashSet::new();
        ensure!(
            self.seen_sockets.len() <= 4096
                && (self.tracking || self.seen_sockets.is_empty())
                && self.seen_sockets.iter().all(|k| k.valid() && set.insert(k)),
            "invalid socket observation history"
        );
        Ok(())
    }
    pub fn read() -> Result<Self> {
        store(false)?;
        let s: Self = serde_json::from_slice(&load(SESSION, 1 << 20, Some((0o600, 0)))?)?;
        s.validate()?;
        Ok(s)
    }
    pub fn save(&self) -> Result<()> {
        self.validate()?;
        store(false)?;
        if let Some(m) = optional(fs::symlink_metadata(SESSION).map_err(Into::into))? {
            regular(&m, 0o600, 0)?;
        }
        let bytes = serde_json::to_vec(self)?;
        ensure!(bytes.len() <= 1 << 20, "session record too large");
        atomic(SESSION, &bytes, 0o600, false)
    }
    pub fn phase(&mut self, phase: &str) -> Result<()> {
        self.phase = phase.into();
        self.save()
    }
    pub fn hold(&mut self, err: anyhow::Error) -> anyhow::Error {
        if !self.releasing() {
            self.phase = "held".into();
        }
        self.last_error = format!("{err:#}").chars().take(2048).collect();
        if let Err(e) = self.save() {
            return err.context(format!("failed to persist hold: {e}"));
        }
        err
    }
    pub fn processes(&self, s: &Snapshot) -> Result<usize> {
        let mut n = 0;
        for p in &s.processes {
            if let Some(l) = &self.launcher
                && p.pid == l.pid
            {
                ensure!(p == l, "launcher PID reused");
                n += 1;
            }
            if p.has(self.gid) {
                ensure!(
                    p.credentials(self.uid, self.gid)
                        && Path::new(&p.path).starts_with(self.bundle()),
                    "unknown holder of session group"
                );
                n += 1;
            }
            ensure!(
                !self.matches_app(p) || p.credentials(self.uid, self.gid),
                "uncontrolled application process"
            );
        }
        ensure!(
            !self.launch_pending || self.launcher.is_some(),
            "unacknowledged GUI launch"
        );
        Ok(n)
    }
    pub fn members(&self, s: &Snapshot) -> Result<()> {
        let required = [&self.app, &self.proxy, &self.launcher];
        for p in &required[..if self.managed { 2 } else { 3 }] {
            ensure!(
                p.as_ref().is_some_and(|id| s.processes.contains(id)),
                "recorded application or proxy is missing"
            );
        }
        Ok(())
    }
    fn inventory(&self, s: &Snapshot) -> Result<(Counts, Vec<Key>)> {
        let seen: HashSet<_> = self.seen_sockets.iter().copied().collect();
        let handles: HashSet<_> = self.seen_sockets.iter().map(|k| k.handle).collect();
        let mut controlled = HashSet::new();
        let mut present = HashSet::new();
        for (key, holder) in &s.sockets {
            ensure!(
                !handles.contains(&key.handle) || key.valid(),
                "incomplete observed socket identity"
            );
            if holder.has(self.gid) {
                ensure!(
                    holder.pid > 0 && holder.start > 0 && key.valid(),
                    "incomplete controlled socket identity"
                );
                controlled.insert(*key);
            }
            if seen.contains(key) {
                present.insert(*key);
            }
        }
        let mut keys: Vec<_> = self
            .seen_sockets
            .iter()
            .copied()
            .filter(|k| present.contains(k))
            .collect();
        let observed = keys.len();
        let count = controlled.len();
        for (key, _) in &s.sockets {
            if controlled.remove(key) && !present.contains(key) {
                keys.push(*key);
            }
        }
        ensure!(keys.len() <= 4096, "socket history full");
        Ok((
            Counts {
                controlled: count,
                observed,
                remaining: keys.len(),
            },
            keys,
        ))
    }
    pub fn counts(&self, s: &Snapshot) -> Result<Counts> {
        Ok(self.inventory(s)?.0)
    }
    pub fn observe(&mut self, s: &Snapshot) -> Result<(usize, usize)> {
        let (counts, keys) = self.inventory(s)?;
        if !self.tracking || self.seen_sockets != keys {
            self.seen_sockets = keys;
            self.tracking = true;
            self.save()?;
        }
        Ok((self.processes(s)?, counts.remaining))
    }
    pub fn previous(&self, boot: &str, micros: i64) -> Result<()> {
        self.validate()?;
        ensure!(
            routes::valid_boot(boot) && micros > 0 && boot != self.boot_id,
            "cannot establish a previous boot"
        );
        if self.boot_id.is_empty() {
            ensure!(
                !self.launch_pending
                    && self.known().count() == 3
                    && self.known().all(|p| p.start < micros - 300_000_000),
                "legacy session lacks earlier process identities"
            );
        }
        Ok(())
    }
    pub fn empty(&self, s: &Snapshot) -> Result<()> {
        ensure!(
            s.processes
                .iter()
                .all(|p| !self.matches_app(p) && !p.reserved() && !self.known().any(|v| v == p))
                && s.sockets.iter().all(|(_, p)| !p.reserved())
                && self.counts(s)?.remaining == 0,
            "session still in use"
        );
        Ok(())
    }
}
pub(super) fn store(create: bool) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if create
        && let Err(e) = fs::DirBuilder::new().mode(0o700).create(DIR)
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(e.into());
    }
    let m = fs::symlink_metadata(DIR)?;
    ensure!(
        m.is_dir() && m.uid() == 0 && m.mode() & 0o7777 == 0o700,
        "untrusted wired state directory"
    );
    Ok(())
}
pub(super) fn session_lock() -> Result<File> {
    root()?;
    store(true)?;
    record_lock(LOCK)?.context("another wired controller holds the session lock")
}

#[cfg(test)]
pub(super) fn fixture() -> State {
    State {
        version: 1,
        uid: 501,
        gid: 62000,
        wired: "en9".into(),
        phase: "held".into(),
        ..Default::default()
    }
}
#[test]
fn only_legacy_sessions_own_their_proxy_and_cache() -> Result<()> {
    let p = Identity {
        pid: 7,
        start: 1,
        uid: NOBODY,
        gid: NOBODY,
        real_gid: NOBODY,
        saved_gid: NOBODY,
        path: BIN.into(),
    };
    for app in ["baidu", "feishu"] {
        let mut s = State::intent(app, 501)?;
        s.gid = 62000;
        s.wired = "en9".into();
        s.phase = "held".into();
        s.proxy = Some(p.clone());
        s.validate()?;
        assert!(s.owned_proxy().is_none());
        assert_eq!(s.feishu(), app == "feishu");
        s.cache = format!("{CACHE}test");
        assert!(s.validate().is_err());
        assert!(s.owned_proxy().is_none());
        s.version = if s.feishu() { 2 } else { 1 };
        let old: State = serde_json::from_slice(&serde_json::to_vec(&s)?)?;
        old.validate()?;
        assert_eq!(old.owned_proxy(), Some(&p));
    }
    Ok(())
}
#[test]
fn transferred_socket_and_reused_pid() {
    let mut s = fixture();
    let k = Key {
        handle: 10,
        pcb: 17,
        generation: 5,
        family: libc::AF_INET,
        protocol: 6,
    };
    let p = Identity {
        pid: 3,
        start: 1,
        gid: s.gid,
        ..Default::default()
    };
    let mut snap = Snapshot::default();
    snap.sockets.push((k, p));
    let (_, keys) = s.inventory(&snap).unwrap();
    s.seen_sockets = keys;
    s.tracking = true;
    snap.sockets[0].1.gid = 20;
    let n = s.counts(&snap).unwrap();
    assert_eq!((n.controlled, n.observed, n.remaining), (0, 1, 1));
    snap.sockets[0].0.generation = 0;
    assert!(s.counts(&snap).is_err());
    snap.sockets[0].0.generation = 6;
    assert_eq!(s.counts(&snap).unwrap().remaining, 0);
    s.launcher = Some(Identity {
        pid: 4,
        start: 2,
        path: BIN.into(),
        ..Default::default()
    });
    snap.processes.push(Identity {
        pid: 4,
        start: 3,
        path: BIN.into(),
        ..Default::default()
    });
    assert!(s.processes(&snap).is_err());
    s.cache = format!("{CACHE}x/../bad");
    assert!(s.validate().is_err());
}
