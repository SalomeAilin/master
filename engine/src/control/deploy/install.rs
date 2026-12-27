use super::*;
const FIREWALL: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";
#[derive(Clone)]
pub(super) struct Installed {
    domain: String,
    label: String,
    path: String,
    program: String,
}
impl Installed {
    pub fn system(label: &str, path: &str, program: &str) -> Self {
        Self {
            domain: "system".into(),
            label: label.into(),
            path: path.into(),
            program: program.into(),
        }
    }
    fn key(&self) -> String {
        format!("{}/{}", self.domain, self.label)
    }
    pub fn inspect(&self, h: &dyn Host) -> Result<Option<Launch>> {
        let r = h.exec(&[LAUNCH, "print", &self.key()], 10)?;
        if r.code == 113 {
            return Ok(None);
        }
        let info = Launch::parse(&r.ok()?);
        ensure!(
            info.path == self.path && info.program == self.program,
            "unexpected job {}",
            self.key()
        );
        Ok(Some(info))
    }
    pub fn start(&self, h: &dyn Host) -> Result<()> {
        for attempt in 0..10 {
            let r = h.exec(&[LAUNCH, "bootstrap", &self.domain, &self.path], 30)?;
            if r.code != 5 || attempt == 9 {
                r.ok()?;
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        bail!("bootstrap exhausted")
    }
    pub fn stop(&self, h: &dyn Host) -> Result<()> {
        let Some(info) = self.inspect(h)? else {
            return Ok(());
        };
        let timeout = if self.label == PARENT { 255 } else { 30 };
        h.exec(&[LAUNCH, "bootout", &self.key()], timeout)?.ok()?;
        let end = Instant::now() + Duration::from_secs(if self.label == PARENT { 245 } else { 15 });
        if info.pid == 0 {
            return Ok(());
        }
        let pid = i32::try_from(info.pid)?;
        loop {
            if unsafe { libc::kill(pid, 0) } != 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::ESRCH) {
                    break;
                }
                return Err(e.into());
            }
            ensure!(Instant::now() < end, "worker did not exit: {}", self.key());
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }
}
fn managed(c: &Service) -> Vec<Installed> {
    c.jobs()
        .into_iter()
        .chain([service::parent()])
        .map(|j| {
            Installed::system(
                j.label(),
                &j.path(),
                j.0["ProgramArguments"][0].as_str().unwrap(),
            )
        })
        .collect()
}
fn legacy(c: &Service) -> Result<Vec<Installed>> {
    let id = service::account(Some(&c.status.user))?.0;
    let mut jobs = [
        (LEGACY_DNS, EXTERNAL),
        (PROXY_LABEL, BIN),
        (OBSERVER, OLD_OBSERVER),
        (ROUTES, "/usr/local/sbin/china-route.sh"),
        (GUARD, "/usr/local/sbin/network-split-guard.sh"),
        (HEALTH, "/usr/local/sbin/network-split-health"),
    ]
    .map(|(l, p)| Installed::system(l, &format!("{DAEMONS}/{l}.plist"), p))
    .to_vec();
    jobs.push(Installed {
        domain: format!("gui/{id}"),
        label: STATUS.into(),
        path: backup::user_plist(c),
        program: backup::retired(c)[0].clone(),
    });
    Ok(jobs)
}
fn firewall(raw: &str, files: &[&str]) -> Result<Map> {
    let mut lines = raw.lines().map(str::trim).filter(|l| !l.is_empty());
    let count = lines
        .next()
        .and_then(|s| s.strip_prefix("Total number of apps = "))
        .context("firewall inventory missing")?
        .trim()
        .parse::<usize>()?;
    let mut states: Map = files
        .iter()
        .map(|f| (f.to_string(), "absent".into()))
        .collect();
    for index in 1..=count {
        let (n, path) = lines
            .next()
            .and_then(|s| s.split_once(" : "))
            .context("incomplete firewall inventory")?;
        ensure!(
            n.parse::<usize>()? == index,
            "firewall inventory order mismatch"
        );
        let state = match lines.next() {
            Some("(Allow incoming connections)") => "allowed",
            Some("(Block incoming connections)") => "blocked",
            _ => bail!("unknown firewall state"),
        };
        if let Some(v) = states.get_mut(path.trim()) {
            ensure!(v == "absent", "duplicate firewall entry");
            *v = state.into();
        }
    }
    ensure!(lines.next().is_none(), "unexpected firewall record");
    Ok(states)
}
fn set_firewall(h: &dyn Host, path: &str, want: &str) -> Result<()> {
    ensure!(
        matches!(path, BIN | EXTERNAL) && matches!(want, "absent" | "allowed" | "blocked"),
        "invalid firewall change"
    );
    let read = || -> Result<String> {
        Ok(firewall(&h.run(&[FIREWALL, "--listapps"])?, &[path])?[path].clone())
    };
    if want == "absent" {
        if read()? == "absent" {
            return Ok(());
        }
        h.run(&[FIREWALL, "--remove", path])?;
    } else {
        h.run(&[FIREWALL, "--add", path])?;
        h.run(&[
            FIREWALL,
            if want == "allowed" {
                "--unblockapp"
            } else {
                "--blockapp"
            },
            path,
        ])?;
    }
    ensure!(read()? == want, "firewall state did not apply");
    Ok(())
}
fn rotation(raw: &str) -> String {
    let mut text = raw.to_owned();
    for name in [
        "network-split-service.log",
        "network-split-service.out",
        "network-split-service.err",
        "china-route.out",
        "china-route.err",
    ] {
        let path = format!("/var/log/{name}");
        if !raw
            .lines()
            .any(|s| s.split_whitespace().next() == Some(&path))
        {
            text += &format!("\n{path} root:wheel 644 3 256 * N\n");
        }
    }
    text
}
fn restore_jobs(h: &dyn Host, old: &[(Installed, bool)], fw: &Map) -> Result<()> {
    let mut errors = vec![];
    for (path, mode) in fw {
        if let Err(e) = set_firewall(h, path, mode) {
            errors.push(format!("firewall: {e}"));
        }
    }
    for (job, loaded) in old {
        if *loaded
            && let Err(e) = job
                .inspect(h)
                .and_then(|r| if r.is_none() { job.start(h) } else { Ok(()) })
        {
            errors.push(format!("{}: {e}", job.key()));
        }
    }
    ensure!(errors.is_empty(), "runtime rollback incomplete {errors:?}");
    Ok(())
}
fn install(
    h: &Mac,
    bin: &str,
    expected: &str,
    c: &Service,
    prior: &Service,
    unified: bool,
) -> Result<()> {
    let migration = prior.version == 1 && c.version == 2;
    let previous = if unified {
        managed(prior)
    } else {
        legacy(prior)?
    };
    let mut old = vec![];
    for job in previous {
        let loaded = job.inspect(h)?.is_some();
        old.push((job, loaded));
    }
    let backup = backup::Rollback::capture(c, prior, !unified, migration)?;
    let dir = &backup.dir;
    let mut fw = Map::new();
    if c.version == 2 {
        let files: &[&str] = if migration { &[BIN, EXTERNAL] } else { &[BIN] };
        fw = firewall(&h.run(&[FIREWALL, "--listapps"])?, files)?;
        save(dir.join("firewall.json"), &fw)?;
    }
    let mut plan = vec![];
    let mut stage = |name: &str, dest: String, bytes: Vec<u8>, mode: u32| -> Result<()> {
        atomic(dir.join(name), &bytes, 0o600, true)?;
        plan.push((dest, bytes, mode));
        Ok(())
    };
    stage(
        "service.json",
        CFG.into(),
        serde_json::to_vec_pretty(c)?,
        0o600,
    )?;
    for (i, job) in c.jobs().iter().enumerate() {
        stage(
            &format!("job-{i}.plist"),
            job.path(),
            service::plist(&job.0)?,
            0o644,
        )?;
    }
    stage(
        "parent.plist",
        PLIST.into(),
        service::plist(&service::parent().0)?,
        0o644,
    )?;
    let news = load(NEWS, 4 << 20, None)?;
    stage(
        "newsyslog.conf",
        NEWS.into(),
        rotation(std::str::from_utf8(&news)?).into_bytes(),
        0o644,
    )?;
    let exec = load(bin, 128 << 20, None)?;
    ensure!(sha(&exec) == expected, "candidate changed after preflight");
    let companion = c
        .resident_sha256
        .as_deref()
        .map(|sum| resident::image(bin, sum))
        .transpose()?;
    let jobs = managed(c);
    running()?;
    let mut changed = false;
    let result = (|| -> Result<()> {
        for (job, loaded) in old.iter().rev() {
            running()?;
            if *loaded {
                job.stop(h)?;
            }
        }
        let prior_probe = health::sample().unwrap_or_default().0;
        let started = OffsetDateTime::now_utc();
        if !Path::new(JOBS).try_exists()? {
            fs::create_dir(JOBS)?;
            fs::set_permissions(JOBS, Permissions::from_mode(0o755))?;
        }
        directory(Path::new(JOBS))?;
        running()?;
        changed = true;
        if let Some(bytes) = &companion {
            atomic(RESIDENT, bytes, 0o755, prior.resident_sha256.is_none())?;
            resident::installed(
                c.resident_sha256
                    .as_deref()
                    .context("missing resident hash")?,
            )?;
        } else if prior.resident_sha256.is_some() {
            backup.retire(RESIDENT)?;
        }
        atomic(BIN, &exec, 0o755, false)?;
        if c.version == 2 {
            set_firewall(h, BIN, "allowed")?;
        }
        for (dest, bytes, mode) in &plan {
            atomic(dest, bytes, *mode, false)?;
        }
        if !unified {
            for (job, _) in &old {
                backup.retire(&job.path)?;
            }
        }
        if migration {
            backup.retire(&format!("{JOBS}/{LEGACY_DNS}.plist"))?;
        }
        running()?;
        jobs.last().context("missing parent")?.start(h)?;
        verify::accept(h, c, expected, prior_probe, started)?;
        if !unified {
            for p in backup::retired(c) {
                backup.retire(&p)?;
            }
        }
        if migration {
            set_firewall(h, EXTERNAL, "absent")?;
            backup.retire(EXTERNAL)?;
        }
        running()
    })();
    if let Err(cause) = result {
        let rollback = (|| -> Result<()> {
            if changed {
                let mut failures = vec![];
                for job in jobs.iter().rev() {
                    if let Err(e) = job.stop(h) {
                        failures.push(format!("{}: {e}", job.key()));
                    }
                }
                ensure!(
                    failures.is_empty(),
                    "new jobs could not be stopped {failures:?}"
                );
                backup.restore()?;
            }
            if !changed {
                fw.clear();
            }
            restore_jobs(h, &old, &fw)?;
            if changed {
                if unified {
                    ensure!(
                        Service::load(CFG, true)? == *prior,
                        "restored configuration differs"
                    );
                }
                prior.installed()?;
            }
            Ok(())
        })();
        if let Err(e) = rollback {
            bail!(
                "upgrade failed: {cause:#}, recovery incomplete: {e:#}, backup {}",
                dir.display()
            );
        }
        return Err(cause.context("upgrade failed, restored previous deployment"));
    }
    println!(
        "Unified application accepted. Rollback directory {}",
        dir.display()
    );
    if let Err(e) = backup.prune(h) {
        eprintln!("Upgrade accepted, rollback cleanup incomplete: {e:#}");
    }
    Ok(())
}
pub(in crate::control) fn upgrade(
    h: &Mac,
    path: &str,
    native: bool,
    preflight_only: bool,
    recover: bool,
) -> Result<()> {
    root()?;
    ensure!(
        unsafe { libc::getegid() } == 0,
        "administrator group required"
    );
    let bin = std::env::current_exe()?.canonicalize()?;
    if bin
        .ancestors()
        .any(|p| p.extension().is_some_and(|ext| ext == "app"))
    {
        wired::guard::check_package(h)?;
    }
    let _session = if preflight_only {
        None
    } else {
        Some(wired::upgrade_lock(h, recover)?)
    };
    let _lock = exclusive(DEPLOY_LOCK)?;
    let prior = Service::load(path, path == CFG)?;
    prior.installed()?;
    let unified = Path::new(PLIST).try_exists()?;
    if unified {
        ensure!(
            prior == Service::load(CFG, true)?,
            "upgrade must preserve installed service configuration"
        );
    }
    let mut c = prior.clone();
    c.wired_listener = true;
    if native {
        ensure!(unified, "native DNS migration requires unified service");
        c.version = 2;
    }
    c.resident_sha256 = resident::expected().map(str::to_owned);
    if c.resident_sha256.is_some() || prior.resident_sha256.is_some() {
        ensure!(
            unified && prior.version == 2 && !native,
            "resident changes require an existing native deployment"
        );
        if prior.resident_sha256.is_none() {
            ensure!(
                optional(fs::symlink_metadata(RESIDENT).map_err(Into::into))?.is_none(),
                "resident path occupied"
            );
        }
        c.validate()?;
    }
    let bin = bin.to_str().context("invalid executable path")?;
    let expected = digest(bin)?;
    verify::preflight(h, bin, &c)?;
    ensure!(
        digest(bin)? == expected,
        "candidate changed during preflight"
    );
    if preflight_only {
        ensure!(
            status::accept(h, bin, &prior, None)?,
            "unhealthy status receipt"
        );
        println!("Unified candidate preflight accepted. Installed services unchanged.");
        return Ok(());
    }
    install(h, bin, &expected, &c, &prior, unified)
}

#[test]
fn firewall_distinguishes_an_absent_rule_from_an_explicit_allow() -> Result<()> {
    let text = format!("Total number of apps = 1\n1 : {BIN}\n(Allow incoming connections)\n");
    let map = firewall(&text, &[BIN, EXTERNAL])?;
    assert_eq!(map[BIN], "allowed");
    assert_eq!(map[EXTERNAL], "absent");
    assert!(firewall(&text.replace("= 1", "= 2"), &[BIN]).is_err());
    assert_eq!(rotation(&rotation("")), rotation(""));
    Ok(())
}
