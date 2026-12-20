use anyhow::{Context, Result, ensure};
use socket2::{SockRef, TcpKeepalive};
use std::{
    ffi::{CStr, CString},
    io,
    net::{SocketAddr, SocketAddrV4},
    num::NonZeroU32,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    ptr, slice,
    time::Duration,
};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};

#[derive(Eq, PartialEq)]
pub struct Interface {
    index: NonZeroU32,
    flags: u32,
    addresses: smallvec::SmallVec<[(u32, u32); 1]>,
}

pub(crate) struct BoundTcp<'a> {
    socket: TcpSocket,
    index: NonZeroU32,
    iface: &'a str,
}

fn index(name: &CStr) -> Result<NonZeroU32> {
    NonZeroU32::new(unsafe { libc::if_nametoindex(name.as_ptr()) })
        .context("no such network interface")
}

fn record<'a>(buf: &mut &'a [u8], index: NonZeroU32, kind: i32) -> Result<&'a [u8]> {
    ensure!(buf.len() >= 14, "short interface message");
    let len = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
    ensure!(
        len >= 14
            && len <= buf.len()
            && buf[2] as i32 == libc::RTM_VERSION
            && buf[3] as i32 == kind
            && u16::from_ne_bytes([buf[12], buf[13]]) as u32 == index.get(),
        "inconsistent interface snapshot"
    );
    let (item, rest) = buf.split_at(len);
    *buf = rest;
    Ok(item)
}

fn prefix(msg: &[u8]) -> Result<(u32, u32)> {
    let fields = i32::from_ne_bytes(msg[4..8].try_into()?);
    let mut rest = msg
        .get(size_of::<libc::ifa_msghdr>()..)
        .context("short address message")?;
    let (mut addr, mut mask) = (None, None);
    for field in 0..libc::RTAX_MAX {
        if fields & (1 << field) == 0 {
            continue;
        }
        let n = *rest.first().context("missing socket address")? as usize;
        let value = rest.get(..n).context("short socket address")?;
        rest = rest
            .get(n.max(1).next_multiple_of(4)..)
            .context("short address padding")?;
        match field {
            libc::RTAX_IFA => {
                ensure!(
                    n >= 8 && value[1] as i32 == libc::AF_INET,
                    "expected IPv4 interface address"
                );
                addr = Some(u32::from_be_bytes(value[4..8].try_into()?));
            }
            libc::RTAX_NETMASK => {
                let mut bytes = [0; 4];
                if n > 4 {
                    bytes[..n.min(8) - 4].copy_from_slice(&value[4..n.min(8)]);
                }
                let m = u32::from_be_bytes(bytes);
                ensure!(m.leading_ones() + m.trailing_zeros() == 32, "invalid mask");
                mask = Some(m);
            }
            _ => {}
        }
    }
    Ok((
        addr.context("missing IPv4 address")?,
        mask.context("missing IPv4 mask")?,
    ))
}

fn fetch(index: NonZeroU32, family: i32, buf: &mut [u8]) -> io::Result<usize> {
    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        family,
        libc::NET_RT_IFLIST,
        index.get() as i32,
    ];
    let mut len = buf.len();
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as u32,
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(len)
}

impl Interface {
    fn snapshot(iface: &str, index: NonZeroU32, family: i32) -> Result<Self> {
        let mut small = [0u8; 1024];
        let mut large;
        let mut data = match fetch(index, family, &mut small) {
            Ok(len) => small.get(..len),
            Err(e) if e.raw_os_error() == Some(libc::ENOMEM) => {
                large = vec![0; 65536];
                let len = fetch(index, family, &mut large)?;
                large.get(..len)
            }
            Err(e) => return Err(e.into()),
        }
        .context("invalid interface buffer length")?;
        let header = record(&mut data, index, libc::RTM_IFINFO)?;
        let fields = i32::from_ne_bytes(header[4..8].try_into()?);
        let flags = u32::from_ne_bytes(header[8..12].try_into()?);
        let link = header
            .get(size_of::<libc::if_msghdr>()..)
            .context("missing link address")?;
        ensure!(
            fields == libc::RTA_IFP
                && flags & libc::IFF_UP as u32 != 0
                && link.len() >= 8
                && link[1] as i32 == libc::AF_LINK
                && u16::from_ne_bytes([link[2], link[3]]) as u32 == index.get()
                && link[0] as usize <= link.len()
                && link[0] as usize >= 8 + link[5] as usize
                && link.get(8..8 + link[5] as usize) == Some(iface.as_bytes()),
            "egress changed or down"
        );
        let mut addresses = smallvec::SmallVec::new();
        if family == libc::AF_INET {
            while !data.is_empty() {
                addresses.push(prefix(record(&mut data, index, libc::RTM_NEWADDR)?)?);
            }
            ensure!(!addresses.is_empty(), "no active IPv4 interface");
            addresses.sort_unstable();
        }
        Ok(Self {
            index,
            flags,
            addresses,
        })
    }

    pub fn read(iface: &str) -> Result<Self> {
        Self::refresh(iface, None)
    }

    pub(crate) fn refresh(iface: &str, previous: Option<&Interface>) -> Result<Self> {
        if let Some(old) = previous
            && let Ok(snapshot) = Self::snapshot(iface, old.index, libc::AF_INET)
        {
            return Ok(snapshot);
        }
        let name = CString::new(iface)?;
        Self::snapshot(iface, index(&name)?, libc::AF_INET)
    }

    pub(crate) fn is_current(&self, iface: &str) -> bool {
        Self::snapshot(iface, self.index, libc::AF_INET).is_ok_and(|live| live == *self)
    }

    pub(crate) fn has_address(&self, ip: std::net::Ipv4Addr) -> bool {
        self.addresses.iter().any(|(a, _)| *a == u32::from(ip))
    }
    pub(crate) fn usable_ipv4(&self) -> bool {
        self.addresses.iter().any(|(addr, _)| {
            let ip = std::net::Ipv4Addr::from(*addr);
            !ip.is_unspecified() && !ip.is_link_local() && !ip.is_loopback()
        })
    }
    pub async fn datagram(&self, iface: &str, to: SocketAddrV4) -> Result<UdpSocket> {
        let socket = UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)).await?;
        let fd = SockRef::from(&socket);
        fd.bind_device_by_index_v4(Some(self.index))?;
        ensure!(
            fd.device_index_v4()? == Some(self.index),
            "UDP interface binding failed"
        );
        Self::snapshot(iface, self.index, libc::AF_LINK)?;
        socket.connect(to).await?;
        ensure!(
            fd.device_index_v4()? == Some(self.index),
            "UDP interface binding lost"
        );
        Self::snapshot(iface, self.index, libc::AF_LINK)?;
        Ok(socket)
    }

    fn bind_tcp(index: NonZeroU32, iface: &str, family: i32) -> Result<(Self, BoundTcp<'_>)> {
        let socket = TcpSocket::new_v4()?;
        let fd = SockRef::from(&socket);
        fd.bind_device_by_index_v4(Some(index))?;
        ensure!(
            fd.device_index_v4()? == Some(index),
            "interface binding failed"
        );
        let current = Self::snapshot(iface, index, family)?;
        Ok((
            current,
            BoundTcp {
                socket,
                index,
                iface,
            },
        ))
    }

    pub fn prepare<'a>(
        iface: &'a str,
        previous: Option<&Self>,
    ) -> Result<(Self, Option<BoundTcp<'a>>)> {
        let idx = match previous {
            Some(old) => old.index,
            None => index(&CString::new(iface)?)?,
        };
        if let Ok((current, socket)) = Self::bind_tcp(idx, iface, libc::AF_INET) {
            return Ok((current, Some(socket)));
        }
        Ok((Self::refresh(iface, previous)?, None))
    }

    pub async fn connect(&self, iface: &str, to: SocketAddrV4) -> Result<TcpStream> {
        Self::bind_tcp(self.index, iface, libc::AF_LINK)?
            .1
            .connect(to)
            .await
    }
}

impl BoundTcp<'_> {
    pub async fn connect(self, to: SocketAddrV4) -> Result<TcpStream> {
        let fd = SockRef::from(&self.socket);
        fd.set_tcp_keepalive(&TcpKeepalive::new().with_time(Duration::from_secs(30)))?;
        let stream = self.socket.connect(SocketAddr::V4(to)).await?;
        ensure!(
            SockRef::from(&stream).device_index_v4()? == Some(self.index),
            "interface changed during connect"
        );
        Interface::snapshot(self.iface, self.index, libc::AF_LINK)?;
        stream.set_nodelay(true)?;
        Ok(stream)
    }
}

unsafe extern "C" {
    fn launch_activate_socket(
        name: *const libc::c_char,
        fds: *mut *mut libc::c_int,
        count: *mut usize,
    ) -> libc::c_int;
}

pub(crate) fn activated_sockets(name: &CStr) -> Result<Vec<OwnedFd>> {
    let mut raw = ptr::null_mut();
    let mut count = 0;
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

pub(crate) fn activated_listener(name: &CStr, endpoint: SocketAddrV4) -> Result<TcpListener> {
    let mut sockets = activated_sockets(name)?;
    ensure!(sockets.len() == 1, "expected one TCP listener");
    let fd = sockets.remove(0);
    verify_listener(fd.as_raw_fd())?;
    adopt_listener(endpoint, fd)
}

pub async fn listener(endpoint: SocketAddrV4, inherited: Option<i32>) -> Result<TcpListener> {
    let Some(fd) = inherited else {
        return Ok(TcpListener::bind(endpoint).await?);
    };
    ensure!((3..=1024).contains(&fd), "invalid listener descriptor");
    verify_listener(fd)?;
    adopt_listener(endpoint, unsafe { OwnedFd::from_raw_fd(fd) })
}

fn adopt_listener(endpoint: SocketAddrV4, fd: OwnedFd) -> Result<TcpListener> {
    let socket = std::net::TcpListener::from(fd);
    ensure!(
        endpoint.ip().is_loopback() && socket.local_addr()? == SocketAddr::V4(endpoint),
        "inherited listener mismatch"
    );
    socket.set_nonblocking(true)?;
    Ok(TcpListener::from_std(socket)?)
}

pub(crate) fn verify_listener(fd: i32) -> Result<()> {
    const TCPS_LISTEN: u8 = 1;
    let mut info = std::mem::MaybeUninit::<libc::tcp_connection_info>::zeroed();
    let mut len = std::mem::size_of_val(&info) as libc::socklen_t;
    unsafe {
        ensure!(
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_CONNECTION_INFO,
                info.as_mut_ptr().cast(),
                &mut len
            ) == 0
                && len > 0
                && info.assume_init().tcpi_state == TCPS_LISTEN,
            "inherited descriptor is not a listening socket"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_local_address_does_not_signal_dhcp_recovery() -> Result<()> {
        let mut dev = Interface::read("lo0")?;
        dev.addresses.clear();
        for addr in [0, 0x7f000001, 0xa9fe0101] {
            dev.addresses.push((addr, 0));
            assert!(!dev.usable_ipv4());
        }
        dev.addresses.push((0xc0000202, 0));
        assert!(dev.usable_ipv4());
        Ok(())
    }

    #[tokio::test]
    async fn prepared_dial_rechecks_the_egress_and_rejects_stale_names() -> Result<()> {
        let (old, first) = Interface::prepare("lo0", None)?;
        let first = first.context("first dial was not prepared")?;
        assert_eq!(
            SockRef::from(&first.socket).device_index_v4()?,
            Some(old.index)
        );
        drop(first);
        assert!(Interface::prepare("missing-test", Some(&old)).is_err());
        let (current, next) = Interface::prepare("lo0", Some(&old))?;
        assert!(current == old);
        let socket = next.context("missing prepared socket")?;
        assert_eq!(
            SockRef::from(&socket.socket).device_index_v4()?,
            Some(current.index)
        );
        let server = TcpListener::bind("127.0.0.1:0").await?;
        let SocketAddr::V4(to) = server.local_addr()? else {
            unreachable!()
        };
        let client = socket.connect(to).await?;
        let (_, peer) = server.accept().await?;
        assert_eq!(client.local_addr()?, peer);
        assert_eq!(
            SockRef::from(&client).device_index_v4()?,
            Some(current.index)
        );
        Ok(())
    }

    #[test]
    fn reuse_rechecks_the_interface_name_flags_and_addresses() -> Result<()> {
        let mut saved = Interface::read("lo0")?;
        assert!(saved.is_current("lo0"));
        assert!(!saved.is_current("missing-test"));
        assert!(Interface::refresh("missing-test", Some(&saved)).is_err());
        saved.flags ^= libc::IFF_UP as u32;
        assert!(!saved.is_current("lo0"));
        saved.flags ^= libc::IFF_UP as u32;
        saved.addresses.clear();
        assert!(!saved.is_current("lo0"));
        let live = Interface::refresh("lo0", Some(&saved))?;
        assert!(live.is_current("lo0") && !live.addresses.is_empty());
        Ok(())
    }

    #[test]
    fn stale_index_and_truncated_interface_data_are_rejected() -> Result<()> {
        let live = Interface::read("lo0")?;
        assert!(Interface::snapshot("not-this-link", live.index, libc::AF_INET).is_err());
        let mut buf = [0; 1024];
        let n = fetch(live.index, libc::AF_INET, &mut buf)?;
        let mut tail = &buf[..n];
        let header = record(&mut tail, live.index, libc::RTM_IFINFO)?;
        let mut short = &header[..header.len() - 1];
        assert!(record(&mut short, live.index, libc::RTM_IFINFO).is_err());
        let address = record(&mut tail, live.index, libc::RTM_NEWADDR)?;
        assert!(prefix(&address[..size_of::<libc::ifa_msghdr>()]).is_err());
        assert!(live.addresses.contains(&prefix(address)?));
        Ok(())
    }
}
