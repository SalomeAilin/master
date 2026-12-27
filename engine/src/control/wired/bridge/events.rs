use super::*;
use std::{
    os::{fd::FromRawFd, unix::net::UnixStream},
    ptr, thread,
};

const LOG: &str = "/var/log/network-split-domestic-health.log";

struct Queue(File);

impl Queue {
    fn open() -> io::Result<Self> {
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(file))
    }

    fn arm(&self, id: i32, filter: i16, flags: u32) -> io::Result<()> {
        let change = libc::kevent {
            ident: id as usize,
            filter,
            flags: libc::EV_ADD | libc::EV_CLEAR,
            fflags: flags,
            data: 0,
            udata: ptr::null_mut(),
        };
        if unsafe {
            libc::kevent(
                self.0.as_raw_fd(),
                &change,
                1,
                ptr::null_mut(),
                0,
                ptr::null(),
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn watch(&self, expected: &Identity) -> Result<bool> {
        ensure!(
            expected.pid > 1 && expected.start > 0,
            "invalid managed process"
        );
        match self.arm(expected.pid, libc::EVFILT_PROC, libc::NOTE_EXIT) {
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Ok(false),
            Err(e) => Err(e.into()),
            Ok(()) => match identity(expected.pid) {
                Ok(current) => Ok(current.as_ref() == Some(expected)),
                Err(_) if self.wait(Some(Duration::from_millis(25)))? == libc::EVFILT_PROC => {
                    Ok(false)
                }
                Err(e) => Err(e),
            },
        }
    }

    fn wait(&self, delay: Option<Duration>) -> io::Result<i16> {
        let mut event = std::mem::MaybeUninit::uninit();
        #[cfg(test)]
        let delay = delay.or(Some(Duration::from_secs(3)));
        let ts = delay.map(|d| libc::timespec {
            tv_sec: d.as_secs() as _,
            tv_nsec: d.subsec_nanos() as _,
        });
        let n = unsafe {
            libc::kevent(
                self.0.as_raw_fd(),
                ptr::null(),
                0,
                event.as_mut_ptr(),
                1,
                ts.as_ref().map_or(ptr::null(), ptr::from_ref),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            return Ok(0);
        }
        let event = unsafe { event.assume_init() };
        if event.flags & libc::EV_ERROR != 0 {
            return Err(io::Error::from_raw_os_error(event.data as i32));
        }
        Ok(event.filter)
    }
}

fn next(
    stop: &UnixStream,
    directory: &Path,
    load: impl FnOnce() -> Result<Option<Pair>>,
    suppressed: Option<&Pair>,
) -> Result<Wake> {
    let k = Queue::open()?;
    k.arm(stop.as_raw_fd(), libc::EVFILT_READ, 0)?;
    let open = |path: &Path| {
        OpenOptions::new()
            .read(true)
            .custom_flags(PRIVATE | libc::O_DIRECTORY)
            .open(path)
    };
    let handle = match open(directory) {
        Ok(dir) => dir,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let parent = open(directory.parent().context("missing state parent")?)?;
            k.arm(parent.as_raw_fd(), libc::EVFILT_VNODE, libc::NOTE_WRITE)?;
            while !directory.try_exists()? {
                if k.wait(None)? == libc::EVFILT_READ {
                    return Ok(Wake::Stop);
                }
            }
            return Ok(Wake::Reload);
        }
        Err(e) => return Err(e.into()),
    };
    k.arm(
        handle.as_raw_fd(),
        libc::EVFILT_VNODE,
        libc::NOTE_WRITE | libc::NOTE_DELETE | libc::NOTE_RENAME | libc::NOTE_ATTRIB,
    )?;
    let pair = load()?.filter(|p| Some(p) != suppressed);
    if let Some(p) = &pair
        && (!k.watch(&p.extension)? || !k.watch(&p.client)?)
    {
        return Ok(Wake::Lost(p.clone()));
    }
    match k.wait(None)? {
        libc::EVFILT_READ => Ok(Wake::Stop),
        libc::EVFILT_PROC => Ok(Wake::Lost(pair.context("unpaired process event")?)),
        _ => Ok(Wake::Reload),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Wake {
    Reload,
    Lost(Pair),
    Stop,
}

fn repair(pair: &Pair) -> Result<()> {
    let key = pair.key();
    let h = Mac::new()?;
    service::trusted(BIN, 0o755)?;
    h.exec(&[BIN, "worker", "bridge-recover", &key], 60)?.ok()?;
    Ok(())
}

fn retry(mut invoke: impl FnMut() -> Result<()>, mut sleep: impl FnMut(Duration)) -> Result<()> {
    let start = Instant::now();
    let mut delays = [500, 1500, 3500].into_iter();
    loop {
        running()?;
        let Err(err) = invoke() else { return Ok(()) };
        let Some(delay) = delays
            .next()
            .filter(|_| start.elapsed() < Duration::from_secs(20))
        else {
            return Err(err);
        };
        sleep(Duration::from_millis(delay));
    }
}

fn monitor(stop: UnixStream) {
    let mut blocked = None;
    let mut last = None;
    while !stopping() {
        let event = next(
            &stop,
            Path::new(DIR),
            || Ok(read()?.and_then(|m| m.pair)),
            blocked.as_ref(),
        );
        let pair = match event {
            Ok(Wake::Stop) => break,
            Ok(Wake::Reload) => continue,
            Ok(Wake::Lost(p)) => p,
            Err(e)
                if e.downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::Interrupted) =>
            {
                continue;
            }
            Err(e) => {
                log(LOG, format!("ProxyBridge event subscription: {e:#}"));
                thread::sleep(Duration::from_secs(5));
                continue;
            }
        };
        let start = Instant::now();
        if last.is_some_and(|t| start.duration_since(t) < Duration::from_secs(2)) {
            thread::sleep(Duration::from_secs(2));
        }
        last = Some(start);
        if let Err(e) = retry(|| repair(&pair), thread::sleep) {
            log(
                LOG,
                format!("ProxyBridge recovery deferred to health check: {e:#}"),
            );
        }
        blocked = Some(pair);
    }
}

pub(in crate::control) fn listen() -> Option<UnixStream> {
    let result = UnixStream::pair().and_then(|(writer, reader)| {
        thread::Builder::new()
            .name("netdisk-events".into())
            .stack_size(512 << 10)
            .spawn(move || monitor(reader))?;
        Ok(writer)
    });
    result
        .map_err(|e| log(LOG, format!("ProxyBridge event watcher unavailable: {e}")))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    struct Sleeper(Child);
    impl Sleeper {
        fn start() -> Result<Self> {
            let child = Command::new("/bin/sleep").arg("10").spawn()?;
            Ok(Self(child))
        }
        fn id(&self) -> Result<Identity> {
            identity(self.0.id() as i32)?.context("test process missing")
        }
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn darwin_exit_delivery_and_rearm() -> Result<()> {
        let mut times = vec![];
        let mut ids = vec![];
        let steady = Sleeper::start()?;
        let original = steady.id()?;
        for i in 0..16 {
            let mut pilot = Sleeper::start()?;
            let target = pilot.id()?;
            let k = Queue::open()?;
            let pair = if i % 2 == 0 {
                Pair {
                    client: original.clone(),
                    extension: target.clone(),
                }
            } else {
                Pair {
                    extension: original.clone(),
                    client: target.clone(),
                }
            };
            assert!(k.watch(&pair.extension)? && k.watch(&pair.client)?);
            assert_eq!(k.wait(Some(Duration::ZERO))?, 0);
            ids.push(target.pid);
            let start = Instant::now();
            pilot.0.kill()?;
            assert_eq!(k.wait(Some(Duration::from_secs(2)))?, libc::EVFILT_PROC);
            times.push(start.elapsed().as_micros());
            pilot.0.wait()?;
            assert!(!Queue::open()?.watch(&target)?);
            assert_eq!(steady.id()?, original);
        }
        times.sort_unstable();
        eprintln!(
            "test client PID {}, exit PIDs {ids:?}, signal to NOTE_EXIT (us) {times:?}",
            original.pid
        );
        Ok(())
    }

    #[test]
    fn stale_pid_is_not_accepted_and_disabled_manager_stops() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let live = Sleeper::start()?;
        let client = live.id()?;
        let mut old = client.clone();
        old.start += 1;
        assert!(!Queue::open()?.watch(&old)?);
        let pair = Pair {
            client,
            extension: old,
        };
        let (writer, stop) = UnixStream::pair()?;
        assert_eq!(
            next(&stop, dir.path(), || Ok(Some(pair.clone())), None)?,
            Wake::Lost(pair.clone())
        );
        drop(writer);
        assert_eq!(
            next(&stop, dir.path(), || Ok(Some(pair.clone())), Some(&pair))?,
            Wake::Stop
        );
        assert_eq!(next(&stop, dir.path(), || Ok(None), None)?, Wake::Stop);
        Ok(())
    }

    #[test]
    fn atomic_enrollment_and_removal_rebind_the_watch() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("bridge.json");
        let (writer, stop) = UnixStream::pair()?;
        let replace = || {
            let tmp = tempfile::NamedTempFile::new_in(dir.path())?;
            tmp.persist(&path)?;
            Ok(None)
        };
        for _ in 0..2 {
            assert_eq!(next(&stop, dir.path(), replace, None)?, Wake::Reload);
        }
        assert_eq!(
            next(
                &stop,
                dir.path(),
                || {
                    fs::remove_file(&path)?;
                    Ok(None)
                },
                None
            )?,
            Wake::Reload
        );
        drop(writer);
        Ok(())
    }

    #[test]
    fn retry_is_immediate_bounded_and_stops_on_success() {
        for expected in [1, 2, 4, 5] {
            let mut n = 0;
            let mut waits = vec![];
            let result = retry(
                || {
                    n += 1;
                    ensure!(n == expected, "busy or extension restarting");
                    Ok(())
                },
                |d| waits.push(d.as_millis()),
            );
            assert_eq!(n, expected.min(4));
            assert_eq!(result.is_ok(), expected <= 4);
            assert_eq!(waits, &[500_u128, 1500, 3500][..n - 1]);
        }
    }
    #[test]
    fn observed_exit_rebinds_to_a_new_pair_and_coalesces_duplicates() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (_sender, reader) = UnixStream::pair()?;
        let controller = Sleeper::start()?;
        let mut dead = None;
        for _ in 0..2 {
            let mut helper = Sleeper::start()?;
            let pair = Pair {
                client: controller.id()?,
                extension: helper.id()?,
            };
            let path = dir.path().to_owned();
            let listener = reader.try_clone()?;
            let expected = pair.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            let handler = thread::spawn(move || {
                next(
                    &listener,
                    &path,
                    || {
                        tx.send(())?;
                        Ok(Some(expected))
                    },
                    dead.as_ref(),
                )
            });
            rx.recv_timeout(Duration::from_secs(2))?;
            helper.0.kill()?;
            helper.0.wait()?;
            let event = handler.join().unwrap()?;
            assert_eq!(event, Wake::Lost(pair.clone()));
            assert_eq!(
                next(
                    &reader,
                    dir.path(),
                    || {
                        tempfile::NamedTempFile::new_in(dir.path())?;
                        Ok(Some(pair.clone()))
                    },
                    Some(&pair)
                )?,
                Wake::Reload
            );
            dead = Some(pair);
        }
        Ok(())
    }
}
