use super::*;
use std::ptr::null_mut;

pub(super) struct Account {
    pub uid: u32,
    pub gid: u32,
    pub name: String,
    pub home: String,
    pub groups: Vec<u32>,
}
impl Account {
    pub fn lookup(id: u32) -> Result<Self> {
        ensure!(
            (1..=i32::MAX as u32).contains(&id),
            "expected an unprivileged GUI account"
        );
        let (uid, gid, name, home) = service::lookup_account(None, id)?;
        ensure!(
            uid == id && service::valid_path(&home),
            "unexpected account"
        );
        let user = CString::new(name.as_str())?;
        let mut ids = [0i32; 64];
        let mut n = ids.len() as i32;
        let mut groups = vec![gid];
        ensure!(
            unsafe { libc::getgrouplist(user.as_ptr(), gid as i32, ids.as_mut_ptr(), &mut n) } >= 0
                && (0..=64).contains(&n),
            "cannot read account groups"
        );
        for &g in &ids[..n as usize] {
            if !groups.contains(&(g as u32)) {
                groups.push(g as u32);
            }
        }
        ensure!(groups.len() <= 16, "account exceeds Darwin group limit");
        Ok(Self {
            uid,
            gid,
            name,
            home,
            groups,
        })
    }
    pub fn select(&self, s: &Snapshot) -> Result<u32> {
        let mut buf = [0u8; 16384];
        for id in RESERVED {
            if self.groups.contains(&id)
                || s.processes.iter().any(|p| p.has(id))
                || s.sockets.iter().any(|(_, p)| p.has(id))
            {
                continue;
            }
            let mut group = std::mem::MaybeUninit::uninit();
            let mut result = null_mut();
            let code = unsafe {
                libc::getgrgid_r(
                    id,
                    group.as_mut_ptr(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    &mut result,
                )
            };
            ensure!(code == 0, "group database query failed");
            if result.is_null() {
                return Ok(id);
            }
        }
        bail!("no unclaimed wired session group")
    }
}

const PROC: usize = 648;
const SOCK: usize = 792;
const NAME_RETRIES: u8 = 2;
fn word(raw: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(raw[at..at + 4].try_into().unwrap())
}
fn wide(raw: &[u8], at: usize) -> u64 {
    u64::from_ne_bytes(raw[at..at + 8].try_into().unwrap())
}
#[derive(Debug, PartialEq, Eq)]
struct Kernel {
    user: Identity,
    comm: String,
}
impl Kernel {
    fn parse(bytes: &[u8]) -> Result<Option<Self>> {
        ensure!(bytes.len() == PROC, "short kinfo_proc");
        let pid = word(bytes, 40) as i32;
        if pid <= 0 || bytes[36] == 5 {
            return Ok(None);
        }
        let comm = &bytes[243..260];
        let comm = String::from_utf8_lossy(comm.split(|b| *b == 0).next().unwrap_or_default())
            .into_owned();
        let seconds = wide(bytes, 0) as i64;
        let us = word(bytes, 8);
        ensure!(
            seconds > 0 && seconds < i64::MAX / 1_000_000 && us < 1_000_000,
            "invalid process timestamp"
        );
        Ok(Some(Self {
            comm,
            user: Identity {
                pid,
                start: seconds * 1_000_000 + i64::from(us),
                path: String::new(),
                uid: word(bytes, 420),
                gid: word(bytes, 428),
                real_gid: word(bytes, 400),
                saved_gid: word(bytes, 404),
            },
        }))
    }
    fn protected(&self, s: &State) -> bool {
        let n = self.comm.to_ascii_lowercase();
        self.user.reserved()
            || n.contains("baidu")
            || n.contains("netdisk")
            || (s.feishu() && (n.contains("feishu") || n.contains("lark")))
            || s.known().any(|p| p.pid == self.user.pid)
    }
}
fn kernel(pid: Option<i32>, buf: &mut [u8]) -> Result<usize> {
    let mut mib = [
        libc::CTL_KERN,
        libc::KERN_PROC,
        if pid.is_some() {
            libc::KERN_PROC_PID
        } else {
            libc::KERN_PROC_ALL
        },
        pid.unwrap_or_default(),
    ];
    let mut len = buf.len();
    let out = if buf.is_empty() {
        null_mut()
    } else {
        buf.as_mut_ptr().cast()
    };
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            if pid.is_some() { 4 } else { 3 },
            out,
            &mut len,
            null_mut(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    ensure!(
        len <= 32768 * PROC && (buf.is_empty() || len <= buf.len() && len.is_multiple_of(PROC)),
        "incomplete process inventory"
    );
    Ok(len)
}
fn current(pid: i32) -> Result<Option<Kernel>> {
    ensure!(pid > 0, "invalid process id");
    let mut data = [0; PROC];
    if kernel(Some(pid), &mut data)? == 0 {
        return Ok(None);
    }
    ensure!(
        word(&data, 40) == pid as u32,
        "process identity changed pid={pid} stage=current fields=pid"
    );
    Kernel::parse(&data)
}
pub(in crate::control) fn path(pid: i32) -> Result<String> {
    let mut buf = [0u8; 4096];
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return Err(io::Error::last_os_error().into());
    }
    ensure!(
        (n as usize) < buf.len() && buf[0] == b'/',
        "invalid executable path"
    );
    Ok(CStr::from_bytes_until_nul(&buf)?.to_str()?.to_owned())
}
struct Inspection<'a> {
    remaining: u8,
    report: &'a dyn Fn(&str),
}

impl Inspection<'_> {
    fn new() -> Self {
        Self {
            remaining: NAME_RETRIES,
            report: &|line| log("/var/log/network-split-domestic-health.log", line),
        }
    }

    fn checked<T>(
        &mut self,
        k: &mut Kernel,
        next: Kernel,
        stage: &str,
        sample: Result<T>,
    ) -> Result<Option<T>> {
        if *k == next {
            return sample.map(Some);
        }
        let a = &k.user;
        let b = &next.user;
        let pid = a.pid;
        if a != b {
            let fields = [
                ("pid", a.pid != b.pid),
                ("start", a.start != b.start),
                ("path", a.path != b.path),
                ("uid", a.uid != b.uid),
                ("gid", a.gid != b.gid),
                ("real_gid", a.real_gid != b.real_gid),
                ("saved_gid", a.saved_gid != b.saved_gid),
                ("comm", k.comm != next.comm),
            ];
            let kind = if a.pid != b.pid || a.start != b.start || a.path != b.path {
                "identity"
            } else {
                "credentials"
            };
            let changed = fields
                .iter()
                .filter_map(|(name, diff)| diff.then_some(*name))
                .collect::<Vec<_>>()
                .join(",");
            bail!("process {kind} changed pid={pid} stage={stage} fields={changed}");
        }
        sample.with_context(|| {
            format!("process name changed pid={pid} stage={stage} fields=comm read failed")
        })?;
        ensure!(
            self.remaining > 0,
            "process name unstable pid={pid} stage={stage} fields=comm retries={NAME_RETRIES}"
        );
        self.remaining -= 1;
        (self.report)(&format!(
            "process name changed pid={pid} stage={stage} fields=comm retry={}/{NAME_RETRIES}",
            NAME_RETRIES - self.remaining
        ));
        k.comm = next.comm;
        Ok(None)
    }

    fn identity(&mut self, pid: i32) -> Result<Option<Identity>> {
        let Some(mut k) = current(pid)? else {
            return Ok(None);
        };
        let initial = self.remaining;
        loop {
            let exe = path(pid);
            let Some(next) = current(pid)? else {
                ensure!(
                    self.remaining == initial,
                    "process disappeared during name recheck pid={pid} stage=path"
                );
                return Ok(None);
            };
            let exe =
                exe.map_err(|e| anyhow::anyhow!("live process {pid} has no verified path: {e}"));
            if let Some(path) = self.checked(&mut k, next, "path", exe)? {
                k.user.path = path;
                return Ok(Some(k.user));
            }
        }
    }
}

pub(super) fn identity(pid: i32) -> Result<Option<Identity>> {
    Inspection::new().identity(pid)
}
fn socket_key(info: &[u8]) -> Result<Option<Key>> {
    ensure!(info.len() == SOCK, "incomplete socket descriptor");
    let family = word(info, 184) as i32;
    if !matches!(family, libc::AF_INET | libc::AF_INET6) {
        return Ok(None);
    }
    let generation = if matches!(word(info, 256), 1 | 2) {
        wide(info, 272)
    } else {
        0
    };
    Ok(Some(Key {
        handle: wide(info, 160),
        pcb: wide(info, 168),
        generation,
        family,
        protocol: word(info, 180) as i32,
    }))
}
fn sockets(pid: i32, scratch: &mut Vec<u8>, keys: &mut Vec<Key>) -> Result<()> {
    let unit = size_of::<libc::proc_fdinfo>();
    let list = |ptr, size| unsafe {
        *libc::__error() = 0;
        libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, ptr, size)
    };
    let bytes = list(null_mut(), 0);
    if bytes <= 0 {
        let err = io::Error::last_os_error();
        if bytes == 0 && err.raw_os_error() == Some(0) {
            return Ok(());
        }
        return Err(err.into());
    }
    ensure!(
        bytes as usize <= 65536 * unit,
        "descriptor inventory exceeds limit"
    );
    let size = bytes as usize + 32 * unit;
    scratch.resize(size, 0);
    let read = list(scratch.as_mut_ptr().cast(), size as i32);
    if read <= 0 {
        return Err(io::Error::last_os_error().into());
    }
    ensure!(
        (read as usize) < size && (read as usize).is_multiple_of(unit),
        "descriptor inventory changed"
    );
    let mut info = [0u8; SOCK];
    for fd in scratch[..read as usize].chunks_exact(unit) {
        if word(fd, 4) != 2 {
            continue;
        }
        let n = unsafe {
            *libc::__error() = 0;
            libc::proc_pidfdinfo(
                pid,
                word(fd, 0) as i32,
                3,
                info.as_mut_ptr().cast(),
                SOCK as i32,
            )
        };
        if n != SOCK as i32 {
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::EBADF | libc::ENOENT)) {
                continue;
            }
            return Err(err.into());
        }
        if let Some(key) = socket_key(&info)? {
            ensure!(keys.len() < 4096, "socket inventory exceeds limit");
            keys.push(key);
        }
    }
    Ok(())
}
impl Inspection<'_> {
    fn scan(
        &mut self,
        s: &State,
        mut k: Kernel,
        keys: &mut Vec<Key>,
        mut current: impl FnMut(i32) -> Result<Option<Kernel>>,
        mut path: impl FnMut(i32) -> Result<String>,
        mut sockets: impl FnMut(i32, &mut Vec<Key>) -> Result<()>,
    ) -> Result<Option<(Kernel, Option<String>)>> {
        let pid = k.user.pid;
        let initial = self.remaining;
        loop {
            running()?;
            let retrying = self.remaining != initial;
            keys.clear();
            let mut exe = None;
            if retrying || k.user.uid == s.uid || k.protected(s) {
                let result = path(pid);
                let Some(next) = current(pid)? else {
                    ensure!(
                        !retrying,
                        "process disappeared during name recheck pid={pid} stage=before_sockets"
                    );
                    return Ok(None);
                };
                let unresolved = result.as_ref().is_err_and(missing)
                    && !retrying
                    && k == next
                    && !k.protected(s);
                if !unresolved {
                    let result = result.with_context(|| format!("cannot classify pid={pid}"));
                    exe = self.checked(&mut k, next, "before_sockets", result)?;
                    if exe.is_none() {
                        continue;
                    }
                }
            }
            let result = sockets(pid, keys);
            let Some(next) = current(pid)? else {
                ensure!(
                    !retrying,
                    "process disappeared during name recheck pid={pid} stage=after_sockets"
                );
                return Ok(None);
            };
            let result = result.with_context(|| format!("socket inventory of PID {pid}"));
            if self
                .checked(&mut k, next, "after_sockets", result)?
                .is_some()
            {
                return Ok(Some((k, exe)));
            }
        }
    }
}

fn inventory(s: &State, check: &mut Inspection<'_>) -> Result<Snapshot> {
    let size = kernel(None, &mut [])?;
    ensure!(size > 0, "empty process inventory");
    let mut data = vec![0; (size + PROC * 64).min(32768 * PROC)];
    let n = kernel(None, &mut data)?;
    ensure!(n > 0, "empty process reply");
    let mut found = Snapshot::default();
    let mut scratch = vec![];
    let mut keys = vec![];
    for bytes in data[..n].chunks_exact(PROC) {
        let Some(k) = Kernel::parse(bytes)? else {
            continue;
        };
        let Some((k, exe)) = check.scan(s, k, &mut keys, current, path, |pid, keys| {
            sockets(pid, &mut scratch, keys)
        })?
        else {
            continue;
        };
        let mut p = k.user;
        ensure!(
            found.sockets.len() + keys.len() <= 65536,
            "system socket inventory exceeds limit"
        );
        found
            .sockets
            .extend(keys.iter().map(|&key| (key, p.clone())));
        if let Some(path) = exe {
            p.path = path;
            found.processes.push(p);
        } else if p.uid == s.uid {
            ensure!(
                found.unresolved.len() < 128,
                "too many unresolved executables"
            );
            found.unresolved.push(json!({"process":p,"kernel_name":k.comm,"reason":"proc_pidpath returned ENOENT; socket descriptors inspected"}));
            found.processes.push(p);
        }
    }
    for p in s.known() {
        if let Some(live) = check.identity(p.pid)?
            && !found.processes.contains(&live)
        {
            found.processes.push(live);
        }
    }
    Ok(found)
}
pub(super) fn inspect(s: &State) -> Result<Snapshot> {
    let mut check = Inspection::new();
    match inventory(s, &mut check) {
        Err(e)
            if check.remaining == NAME_RETRIES
                && e.downcast_ref::<io::Error>()
                    .and_then(io::Error::raw_os_error)
                    == Some(libc::ESRCH) =>
        {
            inventory(s, &mut check)
        }
        result => result,
    }
}
pub(super) fn boot(h: &dyn Host) -> Result<(String, i64)> {
    let id = routes::boot(h)?.to_ascii_uppercase();
    let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::timeval>();
    ensure!(
        unsafe {
            libc::sysctlbyname(
                c"kern.boottime".as_ptr(),
                (&mut tv as *mut libc::timeval).cast(),
                &mut len,
                null_mut(),
                0,
            )
        } == 0
            && len == size_of::<libc::timeval>()
            && tv.tv_sec > 0,
        "boot clock unavailable"
    );
    Ok((id, tv.tv_sec * 1_000_000 + i64::from(tv.tv_usec)))
}

#[test]
fn current_process_abi() -> Result<()> {
    let own = std::process::id() as i32;
    let p = identity(own)?.context("current PID missing")?;
    assert_eq!(p.uid, uid());
    assert_eq!(p.gid, unsafe { libc::getegid() });
    assert_eq!(p.real_gid, unsafe { libc::getgid() });
    assert_eq!(
        Path::new(&p.path).canonicalize()?,
        std::env::current_exe()?.canonicalize()?
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let mut keys = vec![];
    sockets(own, &mut vec![], &mut keys)?;
    assert!(
        keys.iter().any(|k| k.family == libc::AF_INET
            && k.protocol == libc::IPPROTO_TCP
            && k.generation > 0)
    );
    drop(listener);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn process(name: &str) -> Kernel {
        Kernel {
            user: Identity {
                pid: 42,
                start: 123,
                uid: 502,
                gid: 62001,
                real_gid: 62001,
                saved_gid: 62001,
                path: String::new(),
            },
            comm: name.into(),
        }
    }

    #[test]
    fn exec_during_socket_scan_rechecks_the_same_child() -> Result<()> {
        use std::{net::TcpListener, os::fd::OwnedFd, os::unix::net::UnixStream, process::Command};
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let (mut control, child_io) = UnixStream::pair()?;
        control.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut child = Command::new("/bin/sh")
            .args(["-c", "read line || exit 1; exec /bin/cat 2>&-"])
            .stdin(OwnedFd::from(child_io.try_clone()?))
            .stdout(OwnedFd::from(child_io))
            .stderr(OwnedFd::from(listener))
            .spawn()?;
        let pid = child.id() as i32;
        let mut check = Inspection {
            report: &|msg| eprintln!("{msg}"),
            ..Inspection::new()
        };
        let mut keys = vec![];
        let mut reads = 0;
        let result = (|| {
            let k = current(pid)?.context("missing test child")?;
            let state = State::intent("baidu", k.user.uid)?;
            check.scan(&state, k, &mut keys, current, path, |id, keys| {
                sockets(id, &mut vec![], keys)?;
                reads += 1;
                if reads == 1 {
                    ensure!(
                        keys.iter().any(|key| key.family == libc::AF_INET),
                        "missing inherited listener"
                    );
                    control.write_all(b"exec\nx")?;
                    let mut reply = [0];
                    control.read_exact(&mut reply)?;
                    ensure!(reply == *b"x", "unexpected child reply");
                }
                Ok(())
            })
        })();
        drop(control);
        let status = child.wait()?;
        let (k, exe) = result?.context("test child exited during scan")?;
        assert!(status.success());
        assert_eq!((reads, k.user.pid, k.comm.as_str()), (2, pid, "cat"));
        assert_eq!(exe.as_deref(), Some("/bin/cat"));
        assert!(keys.is_empty());
        Ok(())
    }

    #[test]
    fn rename_discards_stale_paths_and_socket_keys() -> Result<()> {
        let events = RefCell::new(Vec::new());
        let mut check = Inspection {
            report: &|msg| events.borrow_mut().push(msg.to_owned()),
            ..Inspection::new()
        };
        let mut names = ["middle", "middle", "final", "final", "final"].into_iter();
        let mut paths = ["/old", "/middle", "/final"].into_iter();
        let mut keys = vec![];
        let mut calls = 0;
        let (k, exe) = check
            .scan(
                &State::default(),
                process("private\nname"),
                &mut keys,
                |_| Ok(names.next().map(process)),
                |_| Ok(paths.next().unwrap().to_owned()),
                |_, keys| {
                    calls += 1;
                    keys.push(Key {
                        handle: calls,
                        ..Key::default()
                    });
                    Ok(())
                },
            )?
            .unwrap();
        assert_eq!(k, process("final"));
        assert_eq!(exe.as_deref(), Some("/final"));
        assert_eq!(calls, 2);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].handle, 2);
        assert_eq!(
            *events.borrow(),
            [
                "process name changed pid=42 stage=before_sockets fields=comm retry=1/2",
                "process name changed pid=42 stage=after_sockets fields=comm retry=2/2",
            ]
        );
        Ok(())
    }

    #[test]
    fn credentials_and_recycled_pids_never_retry() {
        let mut check = Inspection {
            report: &|_| panic!("unexpected retry"),
            ..Inspection::new()
        };
        for field in [
            "uid",
            "gid",
            "real_gid",
            "saved_gid",
            "pid",
            "start",
            "path",
        ] {
            let mut next = process("original");
            match field {
                "uid" => next.user.uid += 1,
                "gid" => next.user.gid += 1,
                "real_gid" => next.user.real_gid += 1,
                "saved_gid" => next.user.saved_gid += 1,
                "pid" => next.user.pid += 1,
                "start" => next.user.start += 1,
                _ => next.user.path = "/secret".into(),
            }
            let e = check
                .checked(&mut process("original"), next, "path", Ok(()))
                .unwrap_err();
            let kind = if matches!(field, "pid" | "start" | "path") {
                "identity"
            } else {
                "credentials"
            };
            assert_eq!(
                e.to_string(),
                format!("process {kind} changed pid=42 stage=path fields={field}")
            );
        }
        let mut mixed = process("new");
        mixed.user.uid = 0;
        mixed.user.saved_gid = 0;
        let e = check
            .checked(&mut process("old"), mixed, "after_sockets", Ok(()))
            .unwrap_err();
        assert!(
            e.to_string().contains(
                "credentials changed pid=42 stage=after_sockets fields=uid,saved_gid,comm"
            )
        );
        assert_eq!(check.remaining, NAME_RETRIES);
    }

    #[test]
    fn repeated_renames_stop_at_the_scan_limit() -> Result<()> {
        let mut check = Inspection {
            report: &|_| {},
            ..Inspection::new()
        };
        let mut names = ["second", "third", "fourth"].into_iter();
        let e = check
            .scan(
                &State::default(),
                process("first"),
                &mut vec![],
                |_| Ok(Some(process(names.next().unwrap()))),
                |_| Ok("/bin/sh".into()),
                |_, _| panic!("unverified process reached socket inspection"),
            )
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            "process name unstable pid=42 stage=before_sockets fields=comm retries=2"
        );
        let mut other = process("stable");
        other.user.pid = 43;
        let mut changed = process("other");
        changed.user.pid = 43;
        assert!(check.checked(&mut other, changed, "path", Ok(())).is_err());
        let stable = process("same");
        assert_eq!(
            check.checked(&mut process("same"), stable, "path", Ok(1))?,
            Some(1)
        );
        Ok(())
    }

    #[test]
    fn rename_cannot_hide_lost_credentials_or_a_missing_path() {
        for missing_path in [false, true] {
            let mut check = Inspection {
                report: &|_| {},
                ..Inspection::new()
            };
            let mut calls = 0;
            let mut path_reads = 0;
            let e = check
                .scan(
                    &State::default(),
                    process("old"),
                    &mut vec![],
                    |_| {
                        calls += 1;
                        let mut k = process("new");
                        if calls == 2 && !missing_path {
                            k.user.real_gid = 20
                        }
                        Ok(Some(k))
                    },
                    |_| {
                        path_reads += 1;
                        if path_reads == 2 && missing_path {
                            return Err(io::Error::from_raw_os_error(libc::ENOENT).into());
                        }
                        Ok("/bin/sh".into())
                    },
                    |_, _| panic!("lost protection"),
                )
                .unwrap_err();
            assert_eq!(calls, 2);
            assert!(e.to_string().contains(if missing_path {
                "cannot classify pid=42"
            } else {
                "fields=real_gid"
            }));
        }
    }

    #[test]
    fn failed_socket_read_cannot_mask_a_credentials_change() {
        let mut check = Inspection {
            report: &|_| panic!("unsafe retry"),
            ..Inspection::new()
        };
        let mut next = process("new");
        next.user.gid = 20;
        let mut samples = [process("old"), next].into_iter();
        let e = check
            .scan(
                &State::default(),
                process("old"),
                &mut vec![],
                |_| Ok(samples.next()),
                |_| Ok("/bin/sh".into()),
                |_, _| Err(io::Error::from_raw_os_error(libc::ESRCH).into()),
            )
            .unwrap_err();
        assert!(e.downcast_ref::<io::Error>().is_none());
        assert_eq!(
            e.to_string(),
            "process credentials changed pid=42 stage=after_sockets fields=gid,comm"
        );
    }

    #[test]
    fn exit_during_recheck_is_not_an_empty_inventory() {
        let mut check = Inspection {
            report: &|_| {},
            ..Inspection::new()
        };
        let mut samples = [process("new"), process("new")].into_iter();
        let e = check
            .scan(
                &State::default(),
                process("old"),
                &mut vec![],
                |_| Ok(samples.next()),
                |_| Ok("/bin/sh".into()),
                |_, _| Ok(()),
            )
            .unwrap_err();
        assert!(
            e.to_string()
                .contains("disappeared during name recheck pid=42")
        );
    }
}
