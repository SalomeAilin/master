use super::*;
use std::os::fd::FromRawFd;
const UNIFIED: &str = "network-unified-backup.";
const SOFTWARE: &str = "sing-box-1.14.2-darwin-arm64";
const HISTORIC: [&str; 11] = [
    "china-route.sh",
    "network-split-guard.sh",
    "network-split-policy",
    "network-split-dns-event-route-agent",
    "network-domain-proxy-deploy",
    "com.local.network-split-dns-event-route-agent.plist",
    "network_split_policy.py",
    "network-split-dns-event-route-agent.py",
    "network-domain-proxy-deploy.py",
    "network-split-dns-route-agent.py",
    "network-split-guard.before-log-fix.sh",
];
pub(super) fn retired(c: &Service) -> Vec<String> {
    let mut files = vec![format!(
        "{}/.local/share/network-split-log-guard/network-split-status",
        c.status.home
    )];
    files.extend(
        [
            "network-domain-proxy-deploy",
            "network-split-policy",
            "network-split-health",
            "network-split-dns-event-route-agent",
            "network-split-guard.sh",
            "china-route.sh",
        ]
        .map(|n| format!("{SBIN}/{n}")),
    );
    files
}
pub(super) fn user_plist(c: &Service) -> String {
    format!("{}/Library/LaunchAgents/{STATUS}.plist", c.status.home)
}
fn targets(c: &Service, legacy: bool, migration: bool, paired: bool) -> Vec<String> {
    let mut files = [BIN, CFG, PLIST, NEWS].map(String::from).to_vec();
    if paired {
        files.push(RESIDENT.into());
    }
    files.extend(c.jobs().iter().map(Job::path));
    if legacy {
        files.extend(
            [LEGACY_DNS, PROXY_LABEL, OBSERVER, ROUTES, GUARD, HEALTH]
                .map(|label| format!("{DAEMONS}/{label}.plist")),
        );
        files.push(user_plist(c));
        files.extend(retired(c));
    }
    if migration {
        files.extend([
            EXTERNAL.to_string(),
            format!("{JOBS}/{LEGACY_DNS}.plist"),
            format!("{JOBS}/{DNS_LABEL}.plist"),
        ]);
    }
    files.sort();
    files.dedup();
    files
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    target: String,
    present: bool,
    copy: String,
    #[serde(default)]
    mode: u32,
    #[serde(default)]
    uid: u32,
    #[serde(default)]
    gid: u32,
}
pub(super) struct Rollback {
    pub dir: PathBuf,
    records: Vec<Record>,
    hashes: Map,
    home: String,
    owner: u32,
}
impl Rollback {
    fn user(&self, path: &str) -> bool {
        Path::new(path).starts_with(&self.home)
    }
    fn source(&self, path: &str) -> Result<File> {
        if self.user(path) {
            home_open(&self.home, path, self.owner)
        } else {
            let f = stable_file(path)?;
            ensure!(f.metadata()?.uid() == 0, "unexpected system file owner");
            Ok(f)
        }
    }
    pub fn capture(c: &Service, prior: &Service, legacy: bool, migration: bool) -> Result<Self> {
        let tmp = tempfile::Builder::new()
            .prefix(UNIFIED)
            .rand_bytes(12)
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(DB)?;
        let mut backup = Self {
            dir: tmp.path().into(),
            records: vec![],
            hashes: Map::new(),
            home: c.status.home.clone(),
            owner: service::account(Some(&c.status.user))?.0,
        };
        for (index, target) in targets(
            c,
            legacy,
            migration,
            c.resident_sha256.is_some() || prior.resident_sha256.is_some(),
        )
        .into_iter()
        .enumerate()
        {
            let from = optional(backup.source(&target))?;
            let mut rec = Record {
                target,
                present: from.is_some(),
                copy: index.to_string(),
                mode: 0,
                uid: 0,
                gid: 0,
            };
            if let Some(f) = from {
                let m = f.metadata()?;
                ensure!(m.len() <= 128 << 20, "oversized deployment file");
                rec.mode = m.mode() & 0o7777;
                rec.uid = m.uid();
                rec.gid = m.gid();
                let path = tmp.path().join(&rec.copy);
                let mut copy = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&path)?;
                ensure!(
                    io::copy(&mut f.take((128 << 20) + 1), &mut copy)? == m.len(),
                    "source changed during backup"
                );
                copy.sync_all()?;
                let d = digest(&path)?;
                ensure!(
                    hash(backup.source(&rec.target)?, 128 << 20)?.0 == d,
                    "backup verification failed"
                );
                backup.hashes.insert(rec.target.clone(), d);
            }
            if rec.target == RESIDENT {
                ensure!(
                    backup.hashes.get(RESIDENT) == prior.resident_sha256.as_ref(),
                    "unmanaged or changed resident executable"
                );
            }
            backup.records.push(rec);
        }
        atomic(
            tmp.path().join("manifest.json"),
            &serde_json::to_vec(&backup.records)?,
            0o600,
            true,
        )?;
        backup.dir = tmp.keep();
        println!("Unified rollback directory: {}", backup.dir.display());
        Ok(backup)
    }
    fn parent(&self, target: &str) -> Result<(File, CString)> {
        let (dir, base) = target.rsplit_once('/').context("invalid backup path")?;
        let f = if self.user(target) {
            home_file(&self.home, dir, self.owner, true)?
        } else {
            directory(Path::new(dir))?;
            OpenOptions::new()
                .read(true)
                .custom_flags(PRIVATE | libc::O_DIRECTORY)
                .open(dir)?
        };
        Ok((f, CString::new(base)?))
    }
    fn unlink(&self, path: &str) -> Result<()> {
        if optional(self.source(path))?.is_none() {
            return Ok(());
        }
        let (parent, name) = self.parent(path)?;
        if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }
    pub fn retire(&self, path: &str) -> Result<()> {
        if let Some(expected) = self.hashes.get(path) {
            ensure!(
                &hash(self.source(path)?, 128 << 20)?.0 == expected,
                "retired file changed: {path}"
            );
            self.unlink(path)?;
        } else {
            ensure!(
                optional(self.source(path))?.is_none(),
                "unrecorded retirement target"
            );
        }
        Ok(())
    }
    fn remove_new_resident(&self, path: &str, expected: Option<&str>) -> Result<()> {
        let Some(file) = optional(self.source(path))? else {
            return Ok(());
        };
        ensure!(
            Some(hash(file, 32 << 20)?.0.as_str()) == expected,
            "unexpected resident file during rollback"
        );
        self.unlink(path)
    }
    fn restore_one(&self, r: &Record) -> Result<()> {
        if !r.present {
            if r.target == RESIDENT {
                return self.remove_new_resident(RESIDENT, resident::expected());
            }
            return self.unlink(&r.target);
        }
        let src = self.dir.join(&r.copy);
        let mut from = stable_file(&src)?;
        ensure!(
            digest(&src)? == self.hashes[&r.target],
            "rollback copy changed"
        );
        let (parent, file) = self.parent(&r.target)?;
        let dir = parent.as_raw_fd();
        let tmp = CString::new(format!(
            ".network-restore-{:016x}",
            getrandom::u64().map_err(|_| anyhow::anyhow!("random source unavailable"))?
        ))?;
        let fd = unsafe {
            libc::openat(
                dir,
                tmp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | PRIVATE,
                0o600u32,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut out = unsafe { File::from_raw_fd(fd) };
        let result = (|| -> Result<()> {
            io::copy(&mut from, &mut out)?;
            if unsafe { libc::fchown(fd, r.uid, r.gid) } != 0 {
                return Err(io::Error::last_os_error().into());
            }
            out.set_permissions(Permissions::from_mode(r.mode))?;
            out.sync_all()?;
            if unsafe { libc::renameat(dir, tmp.as_ptr(), dir, file.as_ptr()) } != 0 {
                return Err(io::Error::last_os_error().into());
            }
            Ok(())
        })();
        if result.is_err() {
            unsafe {
                libc::unlinkat(dir, tmp.as_ptr(), 0);
            }
        }
        result?;
        ensure!(
            hash(self.source(&r.target)?, 128 << 20)?.0 == self.hashes[&r.target],
            "rollback hash mismatch"
        );
        Ok(())
    }
    pub fn restore(&self) -> Result<()> {
        for record in self.records.iter().filter(|r| r.present) {
            ensure!(
                self.hashes.get(&record.target) == Some(&digest(self.dir.join(&record.copy))?),
                "rollback copy changed for {}",
                record.target
            );
        }
        let mut errors = vec![];
        for r in &self.records {
            if let Err(e) = self.restore_one(r) {
                errors.push(format!("{}: {e}", r.target));
            }
        }
        ensure!(errors.is_empty(), "incomplete rollback {errors:?}");
        Ok(())
    }
    pub(super) fn prune(&self, h: &Mac) -> Result<()> {
        self.retain_two(&manifests(true)?, |name, b| remove(h, name, b))
    }
    fn retain_two(
        &self,
        choices: &[Vec<String>],
        mut delete: impl FnMut(&str, &Backup) -> Result<()>,
    ) -> Result<()> {
        let root = self.dir.parent().context("missing rollback parent")?;
        let current = self
            .dir
            .file_name()
            .and_then(|s| s.to_str())
            .context("invalid rollback name")?;
        ensure!(kind(current) == Some("unified"), "unexpected rollback kind");
        let read = |name: &str| inspect_dir(&root.join(name), "unified", choices);
        let latest = read(current)?;
        ensure!(
            latest.files_sha256.get("manifest.json")
                == Some(&sha(&serde_json::to_vec(&self.records)?))
                && self
                    .records
                    .iter()
                    .filter(|r| r.present)
                    .all(|r| { latest.files_sha256.get(&r.copy) == self.hashes.get(&r.target) }),
            "current rollback changed"
        );
        let created = latest.created.context("missing rollback creation time")?;
        let mut older = vec![];
        for name in names(root)? {
            if name == current || kind(&name) != Some("unified") {
                continue;
            }
            let b = match read(&name) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("Skipping unverified rollback {name}: {e:#}");
                    continue;
                }
            };
            let time = b.created.context("missing rollback creation time")?;
            ensure!(time <= created, "unexpected newer rollback {name}");
            older.push((time, name, b));
        }
        older.sort_unstable_by_key(|entry| entry.0);
        let Some((cutoff, keep, previous)) = older.pop() else {
            return Ok(());
        };
        for (time, name, b) in older {
            ensure!(time < cutoff, "ambiguous rollback creation times");
            ensure!(
                read(current)? == latest && read(&keep)? == previous,
                "retained rollback changed"
            );
            delete(&name, &b).with_context(|| format!("removing {name}"))?;
        }
        Ok(())
    }
}
fn kind(name: &str) -> Option<&'static str> {
    [
        ("network-domain-independent-backup.", "acceptance"),
        ("network-split-backup.", "installation"),
        (UNIFIED, "unified"),
        ("network-software-update.", "software-update"),
    ]
    .into_iter()
    .find_map(|(prefix, kind)| {
        name.strip_prefix(prefix)
            .filter(|s| (6..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric()))
            .map(|_| kind)
    })
}
fn exact(input: &str) -> Result<&str> {
    let name = input.rsplit('/').next().unwrap_or_default();
    ensure!(
        kind(name).is_some()
            && (input == name
                || input == format!("{DB}/{name}")
                || input == format!("/private{DB}/{name}")),
        "expected an exact recognized backup name or absolute path"
    );
    Ok(name)
}
fn names(dir: &Path) -> Result<Vec<String>> {
    let mut v = vec![];
    for item in fs::read_dir(dir)? {
        v.push(
            item?
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF-8 directory entry"))?,
        );
    }
    v.sort();
    Ok(v)
}
#[derive(Default, PartialEq, Eq, Serialize)]
struct Backup {
    path: String,
    kind: String,
    bytes: u64,
    files_sha256: Map,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    directories: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
    #[serde(skip)]
    identity: (u64, u64),
    #[serde(skip)]
    created: Option<std::time::SystemTime>,
}
fn manifests(unified: bool) -> Result<Vec<Vec<String>>> {
    if !unified {
        let mut list = vec![
            BIN.into(),
            PROXY.into(),
            format!("{DAEMONS}/{PROXY_LABEL}.plist"),
            TOOL.into(),
        ];
        for dir in [SEEDS, RULE_CACHE] {
            list.extend(["domestic", "foreign", "china"].map(|k| format!("{dir}/{k}.json")));
        }
        return Ok(vec![list]);
    }
    let mut c = Service::load(CFG, true)?;
    c.version = 1;
    let mut out = vec![
        targets(&c, true, false, false),
        targets(&c, false, false, false),
    ];
    c.version = 2;
    out.extend([
        targets(&c, false, false, false),
        targets(&c, false, true, false),
        targets(&c, false, false, true),
    ]);
    Ok(out)
}
fn validate_records(records: &[Record], choices: &[Vec<String>]) -> Result<HashSet<String>> {
    ensure!(
        choices
            .iter()
            .any(|v| records.iter().map(|r| &r.target).eq(v)),
        "manifest differs from all managed target lists"
    );
    let mut required = HashSet::from(["manifest.json".to_owned()]);
    for (i, r) in records.iter().enumerate() {
        ensure!(r.copy == i.to_string(), "invalid copy index");
        if r.present {
            required.insert(r.copy.clone());
        }
    }
    ensure!(required.len() > 1, "empty recovery snapshot");
    Ok(required)
}
fn inspect(name: &str) -> Result<Backup> {
    let category = kind(name).context("unknown backup kind")?;
    let choices = match category {
        "unified" | "acceptance" => manifests(category == "unified")?,
        _ => vec![],
    };
    inspect_dir(&Path::new(DB).join(name), category, &choices)
}
fn inspect_dir(base: &Path, category: &str, choices: &[Vec<String>]) -> Result<Backup> {
    let m = fs::symlink_metadata(base)?;
    ensure!(
        m.is_dir() && m.uid() == uid() && m.mode() & 0o7777 == 0o700,
        "unsafe backup directory"
    );
    let mut b = Backup {
        path: base.to_str().context("invalid backup path")?.into(),
        kind: category.into(),
        identity: (m.dev(), m.ino()),
        created: m.created().ok(),
        ..Default::default()
    };
    let mut files = names(base)?;
    let mut allowed = HashSet::new();
    let software = category == "software-update";
    match category {
        "unified" | "acceptance" => {
            let records: Vec<Record> =
                serde_json::from_slice(&load(base.join("manifest.json"), 64 << 10, None)?)?;
            let mut required = validate_records(&records, choices)?;
            ensure!(
                required.iter().all(|s| files.contains(s)),
                "missing recovery copy"
            );
            if category == "unified" {
                required.extend((0..7).map(|i| format!("job-{i}.plist")));
                required.extend(
                    [
                        "parent.plist",
                        "newsyslog.conf",
                        "service.json",
                        "firewall.json",
                    ]
                    .map(String::from),
                );
            }
            allowed = required;
        }
        "installation" => {
            ensure!(
                HISTORIC[..2].iter().all(|s| files.iter().any(|f| f == s)),
                "missing route guards"
            );
            allowed.extend(HISTORIC.map(String::from));
        }
        "software-update" => {
            ensure!(
                files == ["previous-dnsmasq", "previous-sing-box", SOFTWARE],
                "unknown software archive"
            );
            let dir = base.join(SOFTWARE);
            let m = fs::symlink_metadata(&dir)?;
            ensure!(
                m.is_dir() && m.mode() & 0o022 == 0 && names(&dir)? == ["LICENSE", "sing-box"],
                "invalid release directory"
            );
            files.pop();
            files.extend(["LICENSE", "sing-box"].map(|s| format!("{SOFTWARE}/{s}")));
            b.directories.push(SOFTWARE.into());
            allowed.extend(files.iter().cloned());
        }
        _ => bail!("unknown backup type"),
    }
    for file in files {
        ensure!(allowed.contains(&file), "unexpected backup entry");
        let limit = if file == "previous-dnsmasq" {
            16 << 20
        } else if file.ends_with("/LICENSE") {
            64 << 10
        } else {
            128 << 20
        };
        let (sum, size) = hash(stable_file(base.join(&file))?, limit)?;
        b.bytes += size;
        ensure!(
            !software || (size > 0 && b.bytes <= 256 << 20),
            "invalid software archive size"
        );
        b.files_sha256.insert(file, sum);
    }
    ensure!(
        fingerprint(&m) == fingerprint(&fs::symlink_metadata(base)?),
        "backup directory changed"
    );
    Ok(b)
}
fn remove(h: &Mac, name: &str, b: &Backup) -> Result<()> {
    if b.kind == "software-update" {
        ensure!(
            Path::new(PLIST).try_exists()? && Service::load(CFG, true)?.version == 2,
            "native DNS required for software retirement"
        );
    }
    let before = runtime(h)?;
    no_users(
        h,
        &[
            "/usr/bin/pgrep",
            "-f",
            r"[/]deploy-security-update\.zsh([[:space:]]|$)",
        ],
    )?;
    no_users(h, &["/usr/sbin/lsof", "-nP", "-t", "+D", &b.path])?;
    ensure!(
        &inspect(name)? == b && runtime(h)? == before,
        "backup or service changed"
    );
    running()?;
    remove_files(b)?;
    ensure!(
        !Path::new(&b.path).try_exists()? && runtime(h)? == before,
        "could not confirm backup removal and runtime"
    );
    println!("Removed backup: {}", b.path);
    Ok(())
}
fn remove_files(b: &Backup) -> Result<()> {
    let base = Path::new(&b.path);
    let m = fs::symlink_metadata(base)?;
    ensure!(
        m.is_dir() && (m.dev(), m.ino()) == b.identity,
        "backup replaced"
    );
    for path in b.files_sha256.keys() {
        ensure!(
            digest(base.join(path))? == b.files_sha256[path],
            "backup file changed"
        );
        fs::remove_file(base.join(path))?;
    }
    for dir in &b.directories {
        fs::remove_dir(base.join(dir))?;
    }
    fs::remove_dir(base)?;
    Ok(())
}
pub(super) fn command(h: &Mac, args: &[String]) -> Result<()> {
    if args[0] == "backups" {
        let mut list = vec![];
        for name in names(Path::new(DB))? {
            if !name.starts_with("network-")
                || !(name.contains("backup") || name.contains("software-update"))
            {
                continue;
            }
            list.push(inspect(&name).unwrap_or_else(|e| Backup {
                path: format!("{DB}/{name}"),
                kind: kind(&name).unwrap_or("unrecognized").into(),
                error: e.to_string(),
                ..Default::default()
            }));
        }
        println!("{}", serde_json::to_string(&list)?);
        return Ok(());
    }
    let name = exact(&args[1])?;
    let b = inspect(name)?;
    if args[0] == "remove-backup" {
        return remove(h, name, &b);
    }
    println!("{}", serde_json::to_string(&b)?);
    Ok(())
}

#[cfg(test)]
fn snapshot(root: &Path, suffix: &str, targets: &[String]) -> Result<Rollback> {
    let dir = root.join(format!("{UNIFIED}{suffix}"));
    fs::create_dir(&dir)?;
    fs::set_permissions(&dir, Permissions::from_mode(0o700))?;
    let mut b = Rollback {
        dir,
        records: vec![],
        hashes: Map::new(),
        home: root.display().to_string(),
        owner: uid(),
    };
    for (index, target) in targets.iter().enumerate() {
        let copy = index.to_string();
        fs::write(b.dir.join(&copy), target)?;
        b.hashes.insert(target.clone(), sha(target.as_bytes()));
        b.records.push(Record {
            target: target.clone(),
            present: true,
            copy,
            mode: 0o600,
            uid: uid(),
            gid: 0,
        });
    }
    fs::write(b.dir.join("manifest.json"), serde_json::to_vec(&b.records)?)?;
    Ok(b)
}

#[test]
fn retention_keeps_current_and_previous_by_birth_time_across_upgrades() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let c = crate::control::tests::config();
    let choices = [
        targets(&c, false, false, false),
        targets(&c, false, false, true),
    ];
    let old = snapshot(root, "zzzzzz", &choices[0])?;
    old.retain_two(&choices, |_, _| panic!("only snapshot"))?;
    let prior = snapshot(root, "aaaaaa", &choices[1])?;
    prior.retain_two(&choices, |_, _| panic!("only two snapshots"))?;
    let current = snapshot(root, "mmmmmm", &choices[1])?;
    fs::write(old.dir.join("service.json"), b"staged")?;
    current.retain_two(&choices, |_, b| remove_files(b))?;
    assert!(!old.dir.exists() && prior.dir.exists() && current.dir.exists());
    let next = snapshot(root, "bbbbbb", &choices[1])?;
    next.retain_two(&choices, |_, b| remove_files(b))?;
    next.retain_two(&choices, |_, _| panic!("repeated cleanup"))?;
    assert!(!prior.dir.exists() && current.dir.exists() && next.dir.exists());
    assert_eq!(names(root)?.len(), 2);
    Ok(())
}

#[test]
fn retention_ignores_unrelated_and_unverified_snapshots() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let choices = [vec![BIN.into(), CFG.into()]];
    let old = snapshot(root, "111111", &choices[0])?;
    let prior = snapshot(root, "222222", &choices[0])?;
    let broken = snapshot(root, "333333", &choices[0])?;
    fs::remove_file(broken.dir.join("0"))?;
    let other = root.join("network-split-backup.444444");
    fs::rename(snapshot(root, "444444", &choices[0])?.dir, &other)?;
    let link = root.join(format!("{UNIFIED}555555"));
    std::os::unix::fs::symlink(&other, &link)?;
    let current = snapshot(root, "666666", &choices[0])?;
    current.retain_two(&choices, |_, b| remove_files(b))?;
    assert!(!old.dir.exists() && prior.dir.exists() && current.dir.exists());
    assert!(broken.dir.exists() && other.exists() && link.is_symlink());
    Ok(())
}

#[test]
fn retention_stops_on_busy_or_changed_backups() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let choices = [vec![BIN.into(), CFG.into()]];
    let old = snapshot(root, "111111", &choices[0])?;
    let prior = snapshot(root, "222222", &choices[0])?;
    let current = snapshot(root, "333333", &choices[0])?;
    let err = current
        .retain_two(&choices, |_, _| bail!("in use"))
        .unwrap_err();
    assert_eq!(err.root_cause().to_string(), "in use");
    assert!(old.dir.exists() && prior.dir.exists() && current.dir.exists());
    fs::write(current.dir.join("0"), b"changed")?;
    assert!(
        current
            .retain_two(&choices, |_, _| panic!("corrupt current"))
            .is_err()
    );
    fs::write(current.dir.join("0"), BIN)?;
    let next = snapshot(root, "444444", &choices[0])?;
    assert!(
        next.retain_two(&choices, |_, b| {
            remove_files(b)?;
            fs::write(current.dir.join("0"), b"changed")?;
            Ok(())
        })
        .is_err()
    );
    assert!(!old.dir.exists() && prior.dir.exists() && current.dir.exists() && next.dir.exists());
    Ok(())
}

#[test]
fn exact_names_and_manifest_indices() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("sample");
    atomic(&file, b"data", 0o600, true)?;
    assert_eq!(digest(&file)?, sha(b"data"));
    let name = "network-unified-backup.123456";
    assert_eq!(exact(name)?, name);
    for prefix in ["/tmp/", "/var/db/../db/", "./", "/var/db//"] {
        assert!(exact(&format!("{prefix}{name}")).is_err());
    }
    let mut records = vec![Record {
        target: "a".into(),
        copy: "0".into(),
        present: true,
        uid: 0,
        gid: 0,
        mode: 0o600,
    }];
    let choices = [vec!["a".to_owned()]];
    validate_records(&records, &choices)?;
    records[0].copy = "../other".into();
    assert!(validate_records(&records, &choices).is_err());
    std::os::unix::fs::symlink(&file, dir.path().join("link"))?;
    assert!(digest(dir.path().join("link")).is_err());
    Ok(())
}

#[test]
fn rollback_restores_bytes_and_mode_and_refuses_a_swapped_directory() -> Result<()> {
    let d = tempfile::tempdir()?;
    let home = d.path().join("home");
    let dir = home.join("state");
    let saved = d.path().join("backup");
    fs::create_dir_all(&dir)?;
    fs::create_dir(&saved)?;
    let target = dir.join("previous");
    let added = dir.join("candidate");
    let t = target.display().to_string();
    let gid = unsafe { libc::getegid() };
    atomic(saved.join("0"), b"original", 0o600, true)?;
    let b = Rollback {
        dir: saved,
        home: home.display().to_string(),
        owner: uid(),
        hashes: Map::from([(t.clone(), sha(b"original"))]),
        records: vec![
            Record {
                target: t,
                copy: "0".into(),
                present: true,
                mode: 0o755,
                uid: uid(),
                gid,
            },
            Record {
                target: added.display().to_string(),
                copy: "1".into(),
                present: false,
                mode: 0,
                uid: 0,
                gid: 0,
            },
        ],
    };
    atomic(&target, b"changed", 0o600, true)?;
    atomic(&added, b"temporary", 0o600, true)?;
    b.restore()?;
    assert_eq!(fs::read(&target)?, b"original");
    assert_eq!(fs::metadata(&target)?.mode() & 0o7777, 0o755);
    assert!(!added.try_exists()?);
    let moved = home.join("moved");
    fs::rename(&dir, &moved)?;
    std::os::unix::fs::symlink(&moved, &dir)?;
    assert!(b.restore().is_err());
    assert_eq!(fs::read(moved.join("previous"))?, b"original");
    Ok(())
}

#[test]
fn rollback_only_removes_the_newly_installed_image() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let backup = Rollback {
        dir: dir.path().join("snapshot"),
        records: vec![],
        hashes: Map::new(),
        home: dir.path().display().to_string(),
        owner: uid(),
    };
    let path = dir.path().join("network-domain-resident");
    let path = path.to_str().unwrap();
    let sum = sha(b"new");
    atomic(path, b"changed", 0o755, true)?;
    assert!(backup.remove_new_resident(path, Some(&sum)).is_err());
    assert_eq!(fs::read(path)?, b"changed");
    atomic(path, b"new", 0o755, false)?;
    assert!(backup.remove_new_resident(path, None).is_err());
    assert_eq!(fs::read(path)?, b"new");
    backup.remove_new_resident(path, Some(&sum))?;
    assert!(!Path::new(path).try_exists()?);
    backup.remove_new_resident(path, Some(&sum))
}

#[test]
fn resident_rollbacks_restore_both_programs_and_configuration() -> Result<()> {
    for (had, install) in [(false, true), (true, true), (true, false)] {
        let d = tempfile::tempdir()?;
        let saved = d.path().join("snapshot");
        fs::create_dir(&saved)?;
        let mut b = Rollback {
            dir: saved,
            home: d.path().display().to_string(),
            owner: uid(),
            hashes: Map::new(),
            records: vec![],
        };
        let paths =
            [BIN, RESIDENT, CFG, PLIST].map(|p| d.path().join(Path::new(p).file_name().unwrap()));
        for (i, file) in paths.iter().enumerate() {
            let present = i != 1 || had;
            let target = file.display().to_string();
            let copy = i.to_string();
            let mode = if i < 2 { 0o755 } else { 0o600 };
            if present {
                let data = format!("old-{i}");
                atomic(b.dir.join(&copy), data.as_bytes(), 0o600, true)?;
                b.hashes.insert(target.clone(), sha(data.as_bytes()));
                atomic(file, data.as_bytes(), mode, true)?;
            }
            b.records.push(Record {
                target,
                copy,
                present,
                mode,
                uid: uid(),
                gid: unsafe { libc::getegid() },
            });
        }
        for (i, file) in paths.iter().enumerate() {
            if i == 1 && !install {
                b.retire(&b.records[i].target)?;
            } else {
                atomic(file, b"new", 0o600, false)?;
            }
        }
        let last = b.dir.join("3");
        let saved = fs::read(&last)?;
        fs::write(&last, b"corrupt")?;
        assert!(b.restore().is_err());
        assert_eq!(fs::read(&paths[0])?, b"new");
        fs::write(last, saved)?;
        b.restore()?;
        for (i, file) in paths.iter().enumerate() {
            if i == 1 && !had {
                assert!(!file.try_exists()?);
            } else {
                assert_eq!(fs::read_to_string(file)?, format!("old-{i}"));
                assert_eq!(fs::metadata(file)?.mode() & 0o777, b.records[i].mode);
            }
        }
    }
    Ok(())
}

#[test]
fn paired_backups_only_add_the_resident_executable() {
    let mut c = crate::control::tests::config();
    let legacy = targets(&c, false, false, false);
    assert!(!legacy.iter().any(|v| v == RESIDENT));
    let jobs = c.jobs().into_iter().map(|j| j.0).collect::<Vec<_>>();
    c.resident_sha256 = Some(sha(b"resident"));
    let mut paired = targets(&c, false, false, true);
    assert_eq!(paired.len(), legacy.len() + 1);
    paired.retain(|v| v != RESIDENT);
    assert_eq!(paired, legacy);
    assert_eq!(jobs, c.jobs().into_iter().map(|j| j.0).collect::<Vec<_>>());
}
