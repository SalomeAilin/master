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

// Darwin LP64 kinfo_proc and socket_fdinfo are kernel ABIs. Reject short
// records and read only native-endian fields from the validated byte slices.
const PROC: usize = 648;
const SOCK: usize = 792;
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
    ensure!(word(&data, 40) == pid as u32, "PID mismatch");
    Kernel::parse(&data)
}
fn path(pid: i32) -> Result<String> {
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
pub(super) fn identity(pid: i32) -> Result<Option<Identity>> {
    let Some(p) = current(pid)? else {
        return Ok(None);
    };
    let exe = path(pid);
    let Some(after) = current(pid)? else {
        return Ok(None);
    };
    ensure!(p == after, "process identity changed during path lookup");
    let mut user = p.user;
    user.path = exe.map_err(|e| anyhow::anyhow!("live process {pid} has no verified path: {e}"))?;
    Ok(Some(user))
}
fn socket_key(info: &[u8]) -> Result<Option<Key>> {
    ensure!(info.len() == SOCK, "incomplete socket descriptor");
    let family = word(info, 184) as i32;
    if !matches!(family, libc::AF_INET | libc::AF_INET6) {
        return Ok(None);
    }
    // Both SOCKINFO_IN and SOCKINFO_TCP begin with in_sockinfo.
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
fn inventory(s: &State) -> Result<Snapshot> {
    let size = kernel(None, &mut [])?;
    ensure!(size > 0, "empty process inventory");
    let mut data = vec![0; (size + PROC * 64).min(32768 * PROC)];
    let n = kernel(None, &mut data)?;
    ensure!(n > 0, "empty process reply");
    let mut found = Snapshot::default();
    let mut scratch = vec![];
    let mut keys = vec![];
    for bytes in data[..n].chunks_exact(PROC) {
        running()?;
        let Some(k) = Kernel::parse(bytes)? else {
            continue;
        };
        let p = &k.user;
        let include = p.uid == s.uid || k.protected(s);
        let mut unknown = false;
        let mut identified = p.clone();
        if include {
            let exe = path(p.pid);
            let Some(again) = current(p.pid)? else {
                continue;
            };
            ensure!(
                again == k,
                "process identity changed before socket inspection"
            );
            match exe {
                Ok(exe) => identified.path = exe,
                Err(e) if missing(&e) && p.uid == s.uid && !k.protected(s) => unknown = true,
                Err(e) => return Err(e.context("cannot classify process")),
            }
        }
        keys.clear();
        let result = sockets(p.pid, &mut scratch, &mut keys);
        let Some(after) = current(p.pid)? else {
            continue;
        };
        result.with_context(|| format!("socket inventory of PID {}", p.pid))?;
        ensure!(after == k, "credentials changed during socket inspection");
        ensure!(
            found.sockets.len() + keys.len() <= 65536,
            "system socket inventory exceeds limit"
        );
        found
            .sockets
            .extend(keys.iter().map(|&key| (key, p.clone())));
        if unknown {
            ensure!(
                found.unresolved.len() < 128,
                "too many unresolved executables"
            );
            found.unresolved.push(json!({"process":p,"kernel_name":k.comm,"reason":"proc_pidpath returned ENOENT; socket descriptors inspected"}));
        }
        if include {
            found.processes.push(identified);
        }
    }
    for p in s.known() {
        if let Some(live) = identity(p.pid)?
            && !found.processes.contains(&live)
        {
            found.processes.push(live);
        }
    }
    Ok(found)
}
pub(super) fn inspect(s: &State) -> Result<Snapshot> {
    match inventory(s) {
        Err(e)
            if e.downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error)
                == Some(libc::ESRCH) =>
        {
            inventory(s)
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
