use super::*;
use socket2::{Domain, Protocol, Socket, Type};
use std::os::fd::OwnedFd;

const SIOCSKEVFILT: libc::c_ulong = 0x800c6502;
const SIOCGIFMEDIA: libc::c_ulong = 0xc02c6938;
const APPLE_NETWORK: [u32; 3] = [1, 1, 0];
const IPV4: u32 = 1;
const LINK: u32 = 2;

pub(super) fn link_active(iface: &str) -> Result<bool> {
    ensure!(iface.len() < libc::IFNAMSIZ, "invalid Wi-Fi interface");
    let fd = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    let mut req = [0u8; 44];
    req[..iface.len()].copy_from_slice(iface.as_bytes());
    if unsafe { libc::ioctl(fd.as_raw_fd(), SIOCGIFMEDIA, req.as_mut_ptr()) } < 0 {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ENXIO | libc::ENETDOWN | libc::ENODEV) => Ok(false),
            Some(libc::EOPNOTSUPP | libc::ENOTTY) => Ok(true),
            _ => Err(err.into()),
        };
    }
    let status = u32::from_ne_bytes(req[24..28].try_into()?);
    Ok(status & 1 == 0 || status & 2 != 0)
}

fn subscribe() -> Result<File> {
    let socket = Socket::new(
        Domain::from(libc::PF_SYSTEM),
        Type::from(libc::SOCK_RAW),
        Some(Protocol::from(libc::SYSPROTO_EVENT)),
    )?;
    socket.set_nonblocking(true)?;
    if unsafe { libc::ioctl(socket.as_raw_fd(), SIOCSKEVFILT, APPLE_NETWORK.as_ptr()) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(File::from(OwnedFd::from(socket)))
}

fn relevant(msg: &[u8], iface: &str) -> bool {
    if msg.len() < 32 + libc::IFNAMSIZ {
        return false;
    }
    let word = |i: usize| u32::from_ne_bytes(msg[i..i + 4].try_into().unwrap());
    if word(0) as usize != msg.len()
        || word(4) != APPLE_NETWORK[0]
        || word(8) != APPLE_NETWORK[1]
        || !matches!((word(12), word(20)), (IPV4, 1..=3) | (LINK, 1 | 9..=13))
    {
        return false;
    }
    let name = &msg[32..32 + libc::IFNAMSIZ];
    let Some(end) = name.iter().position(|&b| b == 0) else {
        return false;
    };
    let base = iface.trim_end_matches(|c: char| c.is_ascii_digit());
    !base.is_empty()
        && (name[..end] == *base.as_bytes() || name[..end] == *iface.as_bytes())
        && iface[base.len()..].parse::<u32>() == Ok(word(28))
}

fn receive(mut file: &File, iface: &str, delay: Duration) -> io::Result<bool> {
    let mut fd = libc::pollfd {
        fd: file.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let millis = delay.as_millis().clamp(1, 250) as i32;
    match unsafe { libc::poll(&mut fd, 1, millis) } {
        -1 => return Err(io::Error::last_os_error()),
        0 => return Ok(false),
        _ if fd.revents != libc::POLLIN => {
            return Err(io::Error::other("Wi-Fi event socket closed"));
        }
        _ => {}
    }
    let mut message = [0u8; 4096];
    let mut pending = false;
    for _ in 0..64 {
        match file.read(&mut message) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => pending |= relevant(&message[..n], iface),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => return Ok(true),
            Err(e) => return Err(e),
        }
    }
    Ok(pending)
}

#[derive(Default)]
struct Pending {
    due: Option<Instant>,
    last: Option<Instant>,
    attempts: usize,
}
impl Pending {
    fn wake(&mut self, now: Instant) {
        let earliest = self
            .last
            .map_or(now, |t| (t + Duration::from_millis(100)).max(now));
        self.due = Some(self.due.map_or(earliest, |t| t.min(earliest)));
        self.attempts = 0;
    }
    fn finish(&mut self, now: Instant, online: bool) {
        self.last = Some(now);
        let delays = [150, 500, 1500, 4000];
        self.due = delays
            .get(self.attempts)
            .filter(|_| !online || self.attempts == 0)
            .map(|&ms| now + Duration::from_millis(ms));
        self.attempts += 1;
    }
}

#[derive(Default)]
pub(super) struct Watch {
    socket: Option<File>,
    pending: Pending,
    failed: bool,
    online: Option<bool>,
}
impl Watch {
    pub(super) fn wait(&mut self, h: &dyn Host, routes: &Routes, duration: Duration) -> Result<()> {
        let end = Instant::now() + duration;
        let mut guard = routes::Guard::new(h, routes, Path::new(routes::RECEIPT));
        self.drive(
            h,
            &routes.wifi_interface,
            end,
            || guard.foreign(),
            |msg| log(GUARD_LOG, msg),
        )
    }

    pub(super) fn drive(
        &mut self,
        h: &dyn Host,
        iface: &str,
        end: Instant,
        mut sync: impl FnMut() -> Result<bool>,
        mut report: impl FnMut(String),
    ) -> Result<()> {
        while Instant::now() < end {
            running()?;
            let now = Instant::now();
            let result = if self.socket.is_none() {
                subscribe().map(|socket| {
                    self.socket = Some(socket);
                    self.failed = false;
                    report(format!("subscribed to Wi-Fi events on {iface}"));
                    true
                })
            } else if self.pending.due.is_some_and(|due| due <= now) {
                let attempt = sync();
                self.pending
                    .finish(Instant::now(), matches!(attempt, Ok(true)));
                match attempt {
                    Ok(up) if self.online != Some(up) => {
                        self.online = Some(up);
                        let state = if up { "ready" } else { "blocked" };
                        report(format!("Wi-Fi event verified: {state}"));
                    }
                    Err(e) if self.pending.due.is_none() => {
                        self.online = None;
                        report(format!("Wi-Fi event retries exhausted: {e:#}"));
                    }
                    _ => {}
                }
                continue;
            } else {
                let deadline = self.pending.due.unwrap_or(end).min(end);
                match receive(
                    self.socket.as_ref().unwrap(),
                    iface,
                    deadline.saturating_duration_since(now),
                ) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    result => result.map_err(Into::into),
                }
            };
            match result {
                Ok(true) => self.pending.wake(Instant::now()),
                Ok(false) => {}
                Err(e) => {
                    self.socket = None;
                    if !self.failed {
                        report(format!(
                            "Wi-Fi events unavailable; periodic checks remain active: {e:#}"
                        ));
                        self.failed = true;
                    }
                    return h.wait(end.saturating_duration_since(Instant::now()));
                }
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn from_socket(socket: std::os::unix::net::UnixDatagram) -> Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket: Some(File::from(OwnedFd::from(socket))),
            ..Self::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    fn event(subclass: u32, code: u32, unit: u32) -> [u8; 48] {
        let mut msg = [0; 48];
        for (slot, value) in msg
            .chunks_exact_mut(4)
            .zip([48, 1, 1, subclass, 42, code, 2, unit])
        {
            slot.copy_from_slice(&value.to_ne_bytes());
        }
        msg[32..34].copy_from_slice(b"en");
        msg
    }

    #[test]
    fn filter_only_accepts_wifi_link_and_address_changes() {
        for (kind, code) in [(LINK, 12), (LINK, 13), (IPV4, 1), (IPV4, 2), (IPV4, 3)] {
            let mut msg = event(kind, code, 12);
            assert!(relevant(&msg, "en12"));
            for n in 0..msg.len() {
                assert!(!relevant(&msg[..n], "en12"));
            }
            assert!(!relevant(&msg, "en1"));
            assert!(!relevant(&msg, "utun12"));
            msg[4] = 9;
            assert!(!relevant(&msg, "en12"));
        }
        assert!(!relevant(&event(LINK, 20, 1), "en1"));
        assert!(!relevant(&event(IPV4, 10, 1), "en1"));
    }

    #[test]
    fn burst_cannot_postpone_checks_and_retries_end() {
        let start = Instant::now();
        let mut pending = Pending::default();
        pending.wake(start);
        assert_eq!(pending.due, Some(start));
        pending.finish(start, false);
        for ms in 1..100 {
            pending.wake(start + Duration::from_millis(ms));
        }
        assert_eq!(pending.due, Some(start + Duration::from_millis(100)));
        let mut runs = 0;
        while let Some(due) = pending.due {
            pending.finish(due, false);
            runs += 1;
            assert!(runs <= 5);
        }
        assert_eq!(runs, 5);
        let later = start + Duration::from_secs(10);
        pending.wake(later);
        assert_eq!(pending.due, Some(later));
    }

    #[test]
    fn event_socket_wakes_immediately_and_retries_without_another_packet() -> Result<()> {
        let (send, recv) = UnixDatagram::pair()?;
        let mut watch = Watch::from_socket(recv)?;
        let host = Mac::new()?;
        let mut times = Vec::new();
        let mut reports = Vec::new();
        send.send(&event(LINK, 12, 2))?;
        for _ in 0..6 {
            send.send(&event(LINK, 12, 8))?;
        }
        let start = Instant::now();
        watch.drive(
            &host,
            "en8",
            start + Duration::from_millis(900),
            || {
                times.push(start.elapsed());
                match times.len() {
                    1 => bail!("transaction busy"),
                    2 => {
                        send.send(&event(IPV4, 1, 8))?;
                        Ok(false)
                    }
                    _ => Ok(true),
                }
            },
            |msg| reports.push(msg),
        )?;
        assert_eq!(
            reports,
            [
                "Wi-Fi event verified: blocked",
                "Wi-Fi event verified: ready"
            ]
        );
        assert_eq!(times.len(), 4);
        eprintln!("simulated event dispatch: {times:?}");
        Ok(())
    }

    #[test]
    #[ignore = "read-only Darwin event filter and live media check"]
    fn installed_interface_supports_kernel_events() -> Result<()> {
        let name = crate::config::Config::load(Path::new(PROXY))?
            .foreign
            .interface;
        let fd = subscribe()?;
        let mut filter = [0u32; 3];
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), 0x400c6503, filter.as_mut_ptr()) };
        assert_eq!(rc, 0);
        assert_eq!(filter, APPLE_NETWORK);
        assert!(link_active(&name)? && Mac::new()?.wifi_ready(&name)?);
        receive(&fd, &name, Duration::from_millis(100))?;
        Ok(())
    }
}
