use super::*;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Routes {
    pub dns: Ipv4Addr,
    pub wired_ip: Ipv4Addr,
    pub wired_gateway: Ipv4Addr,
    pub wifi_gateway: Ipv4Addr,
    pub wired_interface: String,
    pub wifi_interface: String,
    pub wired_service: String,
    pub wifi_service: String,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct User {
    pub user: String,
    pub home: String,
    pub output: String,
    pub state: String,
    pub log: String,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Service {
    pub version: u8,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub wired_listener: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resident_sha256: Option<String>,
    pub engine_config: String,
    pub routes: Routes,
    pub status: User,
}
pub(super) fn account(name: Option<&str>) -> Result<(u32, u32, String, String)> {
    lookup_account(name, unsafe { libc::getuid() })
}
pub(super) fn lookup_account(name: Option<&str>, id: u32) -> Result<(u32, u32, String, String)> {
    let mut buf = vec![0u8; 65536];
    let mut record = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    let n = name.map(CString::new).transpose()?;
    unsafe {
        let status = if let Some(n) = n {
            libc::getpwnam_r(
                n.as_ptr(),
                record.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        } else {
            libc::getpwuid_r(
                id,
                record.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        ensure!(status == 0 && !result.is_null(), "unknown local account");
        let r = record.assume_init();
        ensure!(
            !r.pw_name.is_null() && !r.pw_dir.is_null(),
            "incomplete account"
        );
        Ok((
            r.pw_uid,
            r.pw_gid,
            CStr::from_ptr(r.pw_name).to_str()?.to_owned(),
            CStr::from_ptr(r.pw_dir).to_str()?.to_owned(),
        ))
    }
}

pub(super) fn valid_path(s: &str) -> bool {
    s.starts_with('/')
        && !s.contains('\0')
        && s[1..].split('/').all(|p| !matches!(p, "" | "." | ".."))
}
impl Service {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            matches!(self.version, 1 | 2) && self.engine_config == PROXY,
            "unsupported configuration"
        );
        if let Some(sum) = &self.resident_sha256 {
            ensure!(
                self.version == 2
                    && sum.len() == 64
                    && sum
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "invalid resident binding"
            );
        }
        let r = &self.routes;
        for ip in [r.dns, r.wired_ip, r.wired_gateway, r.wifi_gateway] {
            ensure!(
                !ip.is_unspecified() && !ip.is_multicast(),
                "invalid address"
            );
        }
        for iface in [&r.wired_interface, &r.wifi_interface] {
            ensure!(
                !iface.is_empty()
                    && !iface.starts_with('-')
                    && !iface.contains([' ', '/', '\t', '\r', '\n', '\0']),
                "invalid interface"
            );
        }
        ensure!(
            r.wired_interface != r.wifi_interface
                && !r.wired_service.is_empty()
                && !r.wifi_service.is_empty(),
            "invalid service pair"
        );
        let u = &self.status;
        let (id, _, name, home) = account(Some(&u.user))?;
        ensure!(
            id > 0 && id < NOBODY && name == u.user && home == u.home && valid_path(&home),
            "unprivileged status account required"
        );
        let mut seen = HashSet::new();
        for path in [&u.output, &u.state, &u.log] {
            ensure!(
                valid_path(path) && path.starts_with(&format!("{home}/")) && seen.insert(path),
                "status destinations must be distinct and within home"
            );
        }
        Ok(())
    }
    pub fn load(path: &str, installed: bool) -> Result<Self> {
        if installed {
            directory(Path::new(path).parent().context("configuration path")?)?;
        }
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(PRIVATE)
            .open(path)?;
        let m = f.metadata()?;
        ensure!(
            m.is_file() && m.len() <= 65536 && m.nlink() == 1 && m.mode() & 0o022 == 0,
            "unsafe service configuration"
        );
        if installed {
            regular(&m, 0o600, 0)?;
        }
        let mut bytes = vec![];
        f.take(65537).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 65536, "configuration too large");
        let c: Self = serde_json::from_slice(&bytes)?;
        c.validate()?;
        Ok(c)
    }
    pub fn installed(&self) -> Result<()> {
        if let Some(sum) = &self.resident_sha256 {
            deploy::resident::installed(sum)?;
        }
        for path in [PROXY, DNS, CHINA, EXTRA, DOMAINS] {
            trusted(path, 0o644)?;
        }
        if self.version == 2 {
            trusted(BIN, 0o755)?;
            let log = crate::dns_policy::installed(Path::new(DNS), self.routes.dns)?;
            ensure!(
                self.routes.wired_ip == self.routes.dns && log.as_os_str() == QUERY,
                "DNS observer settings differ from service"
            );
            return Ok(());
        }
        trusted(EXTERNAL, 0o555)?;
        let raw = fs::read_to_string(DNS)?;
        let mut options = raw
            .lines()
            .map(|l| l.split('#').next().unwrap_or("").trim());
        let dns = self.routes.dns.to_string();
        ensure!(
            self.routes.wired_ip == self.routes.dns
                && options.clone().any(|l| l
                    .strip_prefix("listen-address=")
                    .is_some_and(|v| v.split(',').any(|s| s == dns)))
                && options.clone().any(|l| l == "log-queries=extra")
                && options.any(|l| l.strip_prefix("log-facility=") == Some(QUERY)),
            "DNS observer settings differ from service"
        );
        Ok(())
    }
    fn prepare(h: &dyn Host) -> Result<Self> {
        let (_, _, user, home) = account(None)?;
        let cfg = crate::config::Config::load(Path::new(PROXY))?;
        let wired = cfg.domestic.interface;
        let wifi = cfg.foreign.interface;
        let gateway = |iface: &str| -> Result<Ipv4Addr> {
            let raw = h.run(&[ROUTE, "-n", "get", "-ifscope", iface, "default"])?;
            let (route, _) = routes::parse(&raw)?;
            ensure!(
                route.interface == iface && !route.reject,
                "scoped gateway mismatch"
            );
            Ok(route.gateway.parse()?)
        };
        let dns = |service: &str| -> Result<Ipv4Addr> {
            Ok(h.run(&[NETSETUP, "-getdnsservers", service])?
                .trim()
                .parse()?)
        };
        let dns_ip = dns("Ethernet")?;
        ensure!(
            dns("Wi-Fi")? == dns_ip,
            "system DNS differs between interfaces"
        );
        let routes = Routes {
            dns: dns_ip,
            wired_gateway: gateway(&wired)?,
            wifi_gateway: gateway(&wifi)?,
            wired_ip: h
                .run(&["/usr/sbin/ipconfig", "getifaddr", &wired])?
                .trim()
                .parse()?,
            wired_interface: wired,
            wifi_interface: wifi,
            wired_service: "Ethernet".into(),
            wifi_service: "Wi-Fi".into(),
        };
        let config = format!("{home}/Library/LaunchAgents/{STATUS}.plist");
        let job = read_plist(h, &config)?;
        ensure!(
            job["Label"] == STATUS && job["StartInterval"] == 300,
            "unexpected installed status task"
        );
        let args = job["ProgramArguments"]
            .as_array()
            .context("status arguments")?;
        let output = args
            .windows(2)
            .find(|p| p[0] == "-output")
            .and_then(|p| p[1].as_str())
            .context("missing output")?
            .to_owned();
        let status = User {
            user,
            output,
            state: format!("{home}/Library/Caches/network-split-log-guard.state"),
            log: format!("{home}/Library/Logs/network-split-log-guard.log"),
            home,
        };
        let c = Self {
            version: 1,
            wired_listener: false,
            resident_sha256: None,
            engine_config: PROXY.into(),
            routes,
            status,
        };
        c.validate()?;
        Ok(c)
    }
    pub fn jobs(&self) -> Vec<Job> {
        let r = &self.routes;
        let u = &self.status;
        let dns = dns_job(
            self.version == 2,
            r.dns,
            &r.wired_interface,
            &r.wifi_interface,
        );
        let worker = |label: &str, role: &str, log: &str, interval: u64, keep: Value| {
            let mut job = json!({"Label":label,"RunAtLoad":true,"ExitTimeOut":15,
                "ProgramArguments":[BIN,"worker",role,"-service-config",CFG],
                "StandardOutPath":format!("/var/log/{log}.out"),"StandardErrorPath":format!("/var/log/{log}.err")});
            if interval > 0 {
                job["StartInterval"] = json!(interval);
            }
            if !keep.is_null() {
                job["KeepAlive"] = keep;
            }
            job
        };
        let mut args = vec![
            BIN,
            "run",
            "--disable-color",
            "--log-file",
            PROXY_LOG,
            "--log-max-size",
            "2097152",
            "--log-max-backups",
            "3",
        ];
        let mut proxy = json!({"Label":PROXY_LABEL,"UserName":"nobody","RunAtLoad":true,"KeepAlive":true,"ThrottleInterval":5,"ExitTimeOut":10});
        let source = format!("launchd@{}", r.wired_interface);
        if self.wired_listener {
            args.extend(["--wired-listener", &source]);
            proxy["Sockets"] = json!({"WiredTCP":{"SockType":"stream","SockFamily":"IPv4","SockNodeName":"127.0.0.1",
                "SockServiceName":crate::proxy::WIRED_PORT.to_string(),"SockPassive":true}});
        }
        args.extend(["-c", PROXY]);
        proxy["ProgramArguments"] = json!(args);
        [dns,proxy,
            worker(OBSERVER,"observe","network-split-dns-event-route-agent",0,json!(true)),
            worker(ROUTES,"routes","china-route",0,json!({"NetworkState":true})),
            worker(GUARD,"guard","network-split-guard",30,json!({"NetworkState":true})),
            worker(HEALTH,"health","network-split-domestic-health",30,Value::Null),
            json!({"Label":STATUS,"UserName":u.user,"RunAtLoad":true,"StartInterval":300,"ExitTimeOut":15,
            "EnvironmentVariables":{"HOME":u.home},"ProgramArguments":[BIN,"worker","status","-output",u.output,"-state",u.state,"-log",u.log]})
        ].into_iter().map(Job).collect()
    }
}
pub(super) fn trusted(path: &str, mode: u32) -> Result<()> {
    regular(&fs::symlink_metadata(path)?, mode, 0).with_context(|| format!("untrusted {path}"))?;
    let m = fs::symlink_metadata(Path::new(path).parent().context("missing parent")?)?;
    ensure!(
        m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
        "untrusted parent directory"
    );
    Ok(())
}
pub(super) fn read_plist(h: &dyn Host, path: &str) -> Result<Value> {
    Ok(serde_json::from_str(&h.run(&[
        "/usr/bin/plutil",
        "-convert",
        "json",
        "-o",
        "-",
        path,
    ])?)?)
}
pub(super) fn parent() -> Job {
    Job(
        json!({"Label":PARENT,"RunAtLoad":true,"KeepAlive":true,"ThrottleInterval":10,"ExitTimeOut":240,
        "ProgramArguments":[BIN,"service","-c",CFG],"StandardOutPath":"/var/log/network-split-service.out",
        "StandardErrorPath":"/var/log/network-split-service.err"}),
    )
}
pub(super) fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}
pub(super) fn plist(v: &Value) -> Result<Vec<u8>> {
    use std::fmt::Write;
    fn emit(s: &mut String, v: &Value, n: usize) -> Result<()> {
        let p = "  ".repeat(n);
        match v {
            Value::Array(a) => {
                writeln!(s, "{p}<array>")?;
                for item in a {
                    emit(s, item, n + 1)?;
                }
                writeln!(s, "{p}</array>")?;
            }
            Value::Object(a) => {
                writeln!(s, "{p}<dict>")?;
                for (k, item) in a {
                    writeln!(s, "{p}  <key>{}</key>", escape(k))?;
                    emit(s, item, n + 1)?;
                }
                writeln!(s, "{p}</dict>")?;
            }
            Value::Bool(b) => writeln!(s, "{p}<{b}/>")?,
            Value::String(x) => {
                ensure!(!x.chars().any(char::is_control), "invalid plist string");
                writeln!(s, "{p}<string>{}</string>", escape(x))?;
            }
            Value::Number(x) if x.is_i64() => writeln!(s, "{p}<integer>{x}</integer>")?,
            _ => bail!("unsupported plist value"),
        }
        Ok(())
    }
    let mut s = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n",
    );
    emit(&mut s, v, 1)?;
    s.push_str("</plist>\n");
    Ok(s.into_bytes())
}
#[derive(Default, Debug)]
pub(super) struct Launch {
    pub path: String,
    pub program: String,
    pub args: Vec<String>,
    pub state: String,
    pub exit: String,
    pub pid: u32,
}
impl Launch {
    pub fn parse(raw: &str) -> Self {
        let mut args = false;
        let mut info = Self::default();
        let mut keys = HashSet::new();
        for l in raw.lines().map(str::trim) {
            if args {
                if l == "}" {
                    args = false;
                } else {
                    info.args.push(l.to_owned());
                }
            } else if l == "arguments = {" {
                args = true;
            } else if let Some((k, v)) = l.split_once(" = ")
                && keys.insert(k)
            {
                match k {
                    "path" => info.path = v.to_owned(),
                    "program" => info.program = v.to_owned(),
                    "state" => info.state = v.to_owned(),
                    "last exit code" => info.exit = v.to_owned(),
                    "pid" => info.pid = v.parse().unwrap_or_default(),
                    _ => {}
                }
            }
        }
        info
    }
    pub fn read(h: &dyn Host, label: &str) -> Result<Option<Self>> {
        let r = h.exec(&[LAUNCH, "print", &format!("system/{label}")], 8)?;
        if r.code == 113 {
            return Ok(None);
        }
        Ok(Some(Self::parse(&r.ok()?)))
    }
}
pub(super) struct Job(pub Value);
impl Job {
    pub fn label(&self) -> &str {
        self.0["Label"].as_str().unwrap()
    }
    pub fn path(&self) -> String {
        if self.label() == PARENT {
            PLIST.into()
        } else {
            format!("{JOBS}/{}.plist", self.label())
        }
    }
    pub fn matches(&self, s: &Launch) -> bool {
        let args = &self.0["ProgramArguments"];
        s.path == self.path() && args[0] == s.program && *args == json!(s.args)
    }
    pub fn inspect(&self, h: &dyn Host) -> Result<bool> {
        let Some(r) = Launch::read(h, self.label())? else {
            return Ok(false);
        };
        ensure!(self.matches(&r), "unrelated or stale job {}", self.label());
        Ok(true)
    }
    pub fn start(&self, h: &dyn Host) -> Result<()> {
        for attempt in 0..10 {
            running()?;
            let r = h.exec(&[LAUNCH, "bootstrap", "system", &self.path()], 12)?;
            if r.code != 5 || attempt == 9 {
                r.ok()?;
                break;
            }
            h.wait(Duration::from_millis(500))?;
        }
        Ok(())
    }
    pub fn stop(&self, h: &dyn Host) -> Result<()> {
        if self.inspect(h)? {
            let r = h.exec(
                &[LAUNCH, "bootout", &format!("system/{}", self.label())],
                20,
            )?;
            if r.code != 113 {
                r.ok()?;
            }
        }
        Ok(())
    }
}
pub(super) fn supervise(h: &dyn Host, jobs: &[Job], routes: &Routes) -> Result<()> {
    let existing = jobs
        .iter()
        .map(|j| j.inspect(h))
        .collect::<Result<Vec<_>>>()?;
    let mut created: Vec<&Job> = vec![];
    let launch = (|| -> Result<()> {
        for (job, found) in jobs.iter().zip(existing) {
            if !found {
                job.start(h)?;
                created.push(job);
                ensure!(job.inspect(h)?, "missing worker after registration");
            }
        }
        Ok(())
    })();
    if let Err(e) = launch {
        for job in created.into_iter().rev() {
            if let Err(err) = job.stop(h) {
                eprintln!("{err:#}");
            }
        }
        return Err(e);
    }
    let log_path = "/var/log/network-split-service.log";
    log(
        log_path,
        format!("unified service active workers={}", jobs.len()),
    );
    let mut watch = wifi::Watch::default();
    while watch.wait(h, routes, Duration::from_secs(30)).is_ok() {
        for job in jobs {
            if let Err(err) = job.inspect(h).and_then(|found| {
                if found {
                    return Ok(());
                }
                job.start(h)?;
                ensure!(job.inspect(h)?, "worker did not register");
                Ok(())
            }) {
                log(log_path, format!("worker {}: {err:#}", job.label()));
            }
        }
    }
    let failures = jobs
        .iter()
        .rev()
        .filter_map(|j| j.stop(h).err())
        .collect::<Vec<_>>();
    ensure!(
        failures.is_empty(),
        "worker shutdown incomplete {failures:?}"
    );
    Ok(())
}

pub(super) fn command(mac: &Mac, cmd: &str, args: &[String]) -> Result<()> {
    if cmd == "prepare-service" {
        ensure!(args.len() == 1, "expected output file");
        let mut data = serde_json::to_vec_pretty(&Service::prepare(mac)?)?;
        data.push(b'\n');
        return atomic(&args[0], &data, 0o600, true);
    }
    let live = args.iter().any(|s| s == "-live");
    let native = args.iter().any(|s| s == "-native-dns");
    ensure!(
        command_args(args, &["-c"], &["-live", "-native-dns"])?.is_empty() && (!native || live),
        "invalid service arguments"
    );
    let path = flag(args, "-c").unwrap_or(CFG);
    if cmd == "check-service" {
        if live {
            let start = Instant::now();
            let result = deploy::upgrade(mac, path, native, true, false);
            println!(
                "Preflight inherited_sigchld_blocked={} elapsed_ms={}",
                mac.child_signal.was_blocked,
                start.elapsed().as_millis()
            );
            return result;
        }
        let c = Service::load(path, false)?;
        if c.version == 2 {
            c.installed()?;
        }
        return Ok(());
    }
    root()?;
    ensure!(
        !live && path == CFG && std::env::current_exe()?.canonicalize()? == Path::new(CONTROL_BIN),
        "installed service required"
    );
    let c = Service::load(path, true)?;
    trusted(BIN, 0o755)?;
    ensure!(
        cfg!(split_resident) == c.resident_sha256.is_some(),
        "supervisor executable does not match deployment"
    );
    c.installed()?;
    let _lock =
        record_lock("/var/db/network-split-service.flock")?.context("service already running")?;
    directory(Path::new(JOBS))?;
    let jobs = c.jobs();
    for j in &jobs {
        ensure!(
            load(j.path(), 65536, Some((0o644, 0)))? == plist(&j.0)?,
            "worker definition mismatch {}",
            j.label()
        );
    }
    let _bridge_events = c
        .wired_listener
        .then(wired::bridge::events::listen)
        .flatten();
    supervise(mac, &jobs, &c.routes)
}

pub(super) fn dns_job(native: bool, ip: Ipv4Addr, wired: &str, wifi: &str) -> Value {
    if native {
        let sockets = |kind: &str| {
            [Ipv4Addr::LOCALHOST,ip].map(|ip|json!({"SockType":kind,"SockFamily":"IPv4","SockNodeName":ip,"SockServiceName":"53","SockPassive":true}))
        };
        json!({"Label":DNS_LABEL,"UserName":"nobody","RunAtLoad":true,"KeepAlive":true,"ThrottleInterval":5,"ExitTimeOut":10,
                "ProgramArguments":[BIN,"worker","dns","-policy",DNS,"-wired-interface",wired,"-wifi-interface",wifi],
                "Sockets":{"DNSUDP":sockets("dgram"),"DNSTCP":sockets("stream")}})
    } else {
        json!({"Label":LEGACY_DNS,"RunAtLoad":true,"KeepAlive":true,"ProgramArguments":[EXTERNAL,"--keep-in-foreground","-C",DNS]})
    }
}
