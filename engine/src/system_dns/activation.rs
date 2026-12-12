use super::*;
use socket2::{Socket, Type};
use std::{
    ffi::CStr,
    io, mem,
    net::SocketAddr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    ptr, slice,
};
use tokio::net::{TcpListener, UdpSocket};

pub(super) struct Networks(pub Vec<(u32, u32)>);

impl Networks {
    pub fn allows(&self, addr: SocketAddr) -> bool {
        let IpAddr::V4(ip) = addr.ip().to_canonical() else {
            return false;
        };
        self.0
            .iter()
            .any(|&(prefix, mask)| u32::from(ip) & mask == prefix)
    }
}

pub(super) fn networks() -> Result<Networks> {
    let mut head = ptr::null_mut();
    let mut allowed = vec![(0x7f000000, 0xff000000)];
    // The linked list and its sockaddr fields live until freeifaddrs.
    // Darwin may shorten a netmask by omitting trailing zero bytes.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut cur = head;
        while let Some(ifa) = cur.as_ref() {
            cur = ifa.ifa_next;
            let (addr, mask) = (ifa.ifa_addr, ifa.ifa_netmask);
            if addr.is_null()
                || mask.is_null()
                || i32::from((*addr).sa_family) != libc::AF_INET
                || usize::from((*addr).sa_len) < mem::size_of::<libc::sockaddr_in>()
            {
                continue;
            }
            let len = usize::from((*mask).sa_len).min(8);
            if len <= 4 {
                continue;
            }
            let mut bytes = [0; 4];
            bytes[..len - 4]
                .copy_from_slice(slice::from_raw_parts(mask.cast::<u8>().add(4), len - 4));
            let bits = u32::from_be_bytes(bytes);
            if bits != 0 && bits.leading_ones() + bits.trailing_zeros() == 32 {
                let ip = u32::from_be((*addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr);
                allowed.push((ip & bits, bits));
            }
        }
        libc::freeifaddrs(head);
    }
    allowed.sort_unstable();
    allowed.dedup();
    Ok(Networks(allowed))
}

unsafe extern "C" {
    fn launch_activate_socket(
        name: *const libc::c_char,
        fds: *mut *mut libc::c_int,
        count: *mut usize,
    ) -> libc::c_int;
}

fn receive(name: &CStr) -> Result<Vec<OwnedFd>> {
    let mut raw = ptr::null_mut();
    let mut count = 0;
    // launch_activate_socket transfers the descriptors and a malloc'ed
    // array. Keep the two ownership lifetimes separate on every error path.
    let err = unsafe { launch_activate_socket(name.as_ptr(), &mut raw, &mut count) };
    if err != 0 {
        return Err(io::Error::from_raw_os_error(err).into());
    }
    ensure!(!raw.is_null(), "missing launchd sockets");
    let mut fds = Vec::new();
    unsafe {
        for &fd in slice::from_raw_parts(raw, count) {
            if fd >= 3 && !fds.iter().any(|old: &OwnedFd| old.as_raw_fd() == fd) {
                fds.push(OwnedFd::from_raw_fd(fd));
            }
        }
        libc::free(raw.cast());
    }
    ensure!(
        fds.len() == count && (1..=4).contains(&count),
        "invalid launchd socket set"
    );
    Ok(fds)
}

pub(super) struct Listeners {
    pub udp: Vec<UdpSocket>,
    pub tcp: Vec<TcpListener>,
}

fn matching(policy: &Policy, fds: Vec<OwnedFd>, kind: Type) -> Result<Vec<Socket>> {
    let mut expected: HashSet<_> = policy
        .listen
        .iter()
        .map(|&ip| SocketAddrV4::new(ip, policy.port))
        .collect();
    ensure!(fds.len() == expected.len(), "DNS listener count mismatch");
    fds.into_iter()
        .map(|fd| {
            let sock = Socket::from(fd);
            ensure!(
                sock.r#type()? == kind
                    && sock
                        .local_addr()?
                        .as_socket_ipv4()
                        .is_some_and(|addr| expected.remove(&addr)),
                "DNS listener does not match policy"
            );
            if kind == Type::STREAM {
                crate::net::verify_listener(sock.as_raw_fd())?;
            } else {
                ensure!(sock.peer_addr().is_err(), "connected DNS listener");
            }
            sock.set_nonblocking(true)?;
            Ok(sock)
        })
        .collect()
}

pub(super) fn listeners(
    policy: &Policy,
    udp: Vec<OwnedFd>,
    tcp: Vec<OwnedFd>,
) -> Result<Listeners> {
    let udp = matching(policy, udp, Type::DGRAM)?
        .into_iter()
        .map(|s| UdpSocket::from_std(s.into()))
        .collect::<io::Result<_>>()?;
    let tcp = matching(policy, tcp, Type::STREAM)?
        .into_iter()
        .map(|s| TcpListener::from_std(s.into()))
        .collect::<io::Result<_>>()?;
    Ok(Listeners { udp, tcp })
}

pub(super) fn activate(policy: &Policy) -> Result<Listeners> {
    listeners(policy, receive(c"DNSUDP")?, receive(c"DNSTCP")?)
}
