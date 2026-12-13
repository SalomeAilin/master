use anyhow::{Context, Result, bail, ensure};
use libc::{self as sys, rt_msghdr as Header};
use std::{ffi::CStr, io, mem::offset_of, net::Ipv4Addr, ptr};

const REQUIRED: i32 = sys::RTF_UP | sys::RTF_REJECT;
const STATIC: i32 = REQUIRED | sys::RTF_STATIC | sys::RTF_GATEWAY;
const KNOWN: i32 = STATIC
    | sys::RTF_DONE
    | sys::RTF_PRCLONING
    | sys::RTF_CLONING
    | sys::RTF_IFREF
    | sys::RTF_GLOBAL;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Block {
    pub gateway: Ipv4Addr,
    pub interface: String,
}
pub(crate) type Blocks = [Option<Block>; 2];

fn snapshot(kind: i32, filter: i32) -> Result<Vec<u8>> {
    let mut mib = [sys::CTL_NET, sys::PF_ROUTE, 0, sys::AF_INET, kind, filter];
    let mut len = 0;
    let mut read = |buf: *mut sys::c_void, len: &mut usize| -> io::Result<()> {
        if unsafe {
            sys::sysctl(
                mib.as_mut_ptr(),
                mib.len() as u32,
                buf,
                len,
                ptr::null_mut(),
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };
    read(ptr::null_mut(), &mut len)?;
    ensure!(len <= 16 << 20, "oversized reject table");
    let mut bytes = vec![0u8; len.max(1)];
    len = bytes.len();
    read(bytes.as_mut_ptr().cast(), &mut len)?;
    ensure!(len <= bytes.len(), "incomplete reject table");
    bytes.truncate(len);
    Ok(bytes)
}

fn interface(index: u16) -> Result<String> {
    let mut name = [0; sys::IF_NAMESIZE];
    let written = unsafe { sys::if_indextoname(index.into(), name.as_mut_ptr()) };
    ensure!(!written.is_null(), "unknown route interface");
    Ok(unsafe { CStr::from_ptr(written) }.to_str()?.to_owned())
}

fn address(raw: &[u8]) -> Result<Ipv4Addr> {
    ensure!(
        raw.len() >= 8 && raw[1] as i32 == sys::AF_INET,
        "invalid IPv4 reject address"
    );
    Ok(Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]))
}

struct RibEntry<'a> {
    flags: i32,
    index: u16,
    fields: i32,
    values: [&'a [u8]; sys::RTAX_MAX as usize],
}
fn read_entry<'a>(table: &mut &'a [u8]) -> Result<RibEntry<'a>> {
    let record = *table;

    let header = record
        .get(..size_of::<Header>())
        .context("short Darwin route header")?;
    let short = |i: usize| u16::from_ne_bytes([header[i], header[i + 1]]);
    let int =
        |i: usize| i32::from_ne_bytes([header[i], header[i + 1], header[i + 2], header[i + 3]]);
    let len = short(offset_of!(Header, rtm_msglen)) as usize;
    ensure!(
        len >= header.len()
            && len <= table.len()
            && header[offset_of!(Header, rtm_version)] as i32 == sys::RTM_VERSION
            && header[offset_of!(Header, rtm_type)] as i32 == sys::RTM_GET,
        "invalid reject route record"
    );
    let error = int(offset_of!(Header, rtm_errno));
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error).into());
    }
    let flags = int(offset_of!(Header, rtm_flags));
    let mut tail = &record[header.len()..len];
    *table = &record[len..];
    let fields = int(offset_of!(Header, rtm_addrs));
    let mut values = [&[][..]; sys::RTAX_MAX as usize];
    for (i, slot) in values.iter_mut().enumerate() {
        if fields & (1 << i) == 0 {
            continue;
        }
        let size = *tail.first().context("missing sockaddr")? as usize;
        *slot = tail.get(..size).context("truncated sockaddr")?;
        tail = tail
            .get(size.max(1).next_multiple_of(4)..)
            .context("truncated sockaddr padding")?;
    }
    Ok(RibEntry {
        flags,
        index: short(offset_of!(Header, rtm_index)),
        fields,
        values,
    })
}

fn netmask(raw: &[u8]) -> Result<u32> {
    ensure!(raw.len() > 4, "missing route netmask");
    let mut octets = [0; 4];
    let n = (raw.len() - 4).min(4);
    octets[..n].copy_from_slice(&raw[4..4 + n]);
    let mask = u32::from_be_bytes(octets);
    ensure!(
        mask != 0 && mask.leading_ones() + mask.trailing_zeros() == 32,
        "invalid route mask"
    );
    Ok(mask)
}

const DST: usize = size_of::<Header>();
const IFP: usize = DST + size_of::<sys::sockaddr_in>();
const SIZE: usize = IFP + size_of::<sys::sockaddr_dl>();
pub(crate) struct RouteQueries {
    socket: Option<std::fs::File>,
    query: [u8; SIZE],
    reply: [u8; 1024],
    pid: i32,
}

impl Default for RouteQueries {
    fn default() -> Self {
        let mut query = [0u8; SIZE];
        query[..2].copy_from_slice(&(SIZE as u16).to_ne_bytes());
        query[offset_of!(Header, rtm_version)] = sys::RTM_VERSION as u8;
        query[offset_of!(Header, rtm_type)] = sys::RTM_GET as u8;
        let pid = std::process::id() as i32;
        for (offset, value) in [
            (
                offset_of!(Header, rtm_flags),
                sys::RTF_UP | sys::RTF_GATEWAY | sys::RTF_HOST,
            ),
            (offset_of!(Header, rtm_addrs), sys::RTA_DST | sys::RTA_IFP),
            (offset_of!(Header, rtm_pid), pid),
        ] {
            query[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
        }
        query[DST] = size_of::<sys::sockaddr_in>() as u8;
        query[DST + 1] = sys::AF_INET as u8;
        query[IFP] = size_of::<sys::sockaddr_dl>() as u8;
        query[IFP + 1] = sys::AF_LINK as u8;
        Self {
            socket: None,
            query,
            reply: [0; 1024],
            pid,
        }
    }
}
impl RouteQueries {
    pub(crate) fn confirms(
        &mut self,
        ip: Ipv4Addr,
        iface: &str,
        gateway: Ipv4Addr,
    ) -> Result<bool> {
        use socket2::{Domain, Socket, Type};
        use std::{
            io::{Read, Write},
            sync::atomic::{AtomicI32, Ordering},
        };
        static SEQ: AtomicI32 = AtomicI32::new(1);
        const AT: usize = offset_of!(Header, rtm_seq);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        self.query[AT..AT + 4].copy_from_slice(&seq.to_ne_bytes());
        self.query[DST + 4..DST + 8].copy_from_slice(&ip.octets());
        let mut sock = match self.socket.take() {
            Some(sock) => sock,
            None => {
                let sock =
                    Socket::new(Domain::from(sys::PF_ROUTE), Type::from(sys::SOCK_RAW), None)?;
                sock.set_nonblocking(true)?;
                std::fs::File::from(std::os::fd::OwnedFd::from(sock))
            }
        };
        ensure!(sock.write(&self.query)? == SIZE, "short route query");
        let n = sock.read(&mut self.reply)?;
        let confirmed = matches_reply(&self.reply[..n], self.pid, seq, ip, iface, gateway)?;
        if confirmed {
            self.socket = Some(sock);
        }
        Ok(confirmed)
    }
}

fn matches_reply(
    raw: &[u8],
    pid: i32,
    seq: i32,
    ip: Ipv4Addr,
    iface: &str,
    gateway: Ipv4Addr,
) -> Result<bool> {
    let mut rest = raw;
    let RibEntry {
        flags,
        index,
        fields,
        values,
    } = read_entry(&mut rest)?;
    let field = |at| i32::from_ne_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
    let required = sys::RTF_UP | sys::RTF_GATEWAY | sys::RTF_DONE;
    let allowed =
        (KNOWN & !sys::RTF_REJECT) | sys::RTF_HOST | sys::RTF_IFSCOPE | sys::RTF_WASCLONED;
    if !rest.is_empty()
        || field(offset_of!(Header, rtm_pid)) != pid
        || field(offset_of!(Header, rtm_seq)) != seq
        || flags & required != required
        || flags & !allowed != 0
        || fields
            & !(sys::RTA_DST | sys::RTA_GATEWAY | sys::RTA_NETMASK | sys::RTA_IFP | sys::RTA_IFA)
            != 0
    {
        return Ok(false);
    }
    let link = values[sys::RTAX_IFP as usize];
    if index == 0
        || link.len() < 8
        || link[1] as i32 != sys::AF_LINK
        || u16::from_ne_bytes([link[2], link[3]]) != index
        || link.get(8..8 + link[5] as usize) != Some(iface.as_bytes())
    {
        return Ok(false);
    }
    let mask = if flags & sys::RTF_HOST != 0 {
        u32::MAX
    } else {
        netmask(values[sys::RTAX_NETMASK as usize])?
    };
    Ok(
        u32::from(address(values[sys::RTAX_DST as usize])?) == u32::from(ip) & mask
            && address(values[sys::RTAX_GATEWAY as usize])? == gateway,
    )
}

pub(crate) fn wired_prefixes(
    device: &str,
    gateway: Ipv4Addr,
) -> Result<std::collections::HashMap<crate::addresses::Prefix, bool>> {
    let device = std::ffi::CString::new(device)?;
    let expected = unsafe { sys::if_nametoindex(device.as_ptr()) };
    ensure!(expected != 0, "unknown wired device");
    let buf = snapshot(sys::NET_RT_DUMP, 0)?;
    let mut table = buf.as_slice();
    let mut entries = std::collections::HashMap::new();
    while !table.is_empty() {
        let RibEntry {
            flags,
            index,
            values,
            ..
        } = read_entry(&mut table)?;
        if flags & (sys::RTF_IFSCOPE | sys::RTF_WASCLONED) != 0 || flags & sys::RTF_GATEWAY == 0 {
            continue;
        }
        let dst = u32::from(address(values[sys::RTAX_DST as usize])?);
        let mask = if flags & sys::RTF_HOST != 0 {
            u32::MAX
        } else {
            if dst == 0 {
                continue;
            }
            netmask(values[sys::RTAX_NETMASK as usize])?
        };
        let required = sys::RTF_STATIC | sys::RTF_UP | sys::RTF_GATEWAY;
        let allowed = (KNOWN & !sys::RTF_REJECT) | sys::RTF_HOST;
        let valid = flags & required == required
            && flags & !allowed == 0
            && u32::from(index) == expected
            && dst & mask == dst
            && address(values[sys::RTAX_GATEWAY as usize]).ok() == Some(gateway);
        entries
            .entry((dst & mask, dst | !mask))
            .and_modify(|v| *v = false)
            .or_insert(valid);
    }
    Ok(entries)
}

fn parse(mut table: &[u8], name: impl Fn(u16) -> Result<String>) -> Result<Blocks> {
    let mut blocks = [None, None];
    while !table.is_empty() {
        let RibEntry {
            flags,
            index,
            fields,
            values,
        } = read_entry(&mut table)?;
        if flags & REQUIRED != REQUIRED || flags & (sys::RTF_HOST | sys::RTF_IFSCOPE) != 0 {
            continue;
        }
        let dst = address(values[sys::RTAX_DST as usize])?;
        let mask = values[sys::RTAX_NETMASK as usize];
        ensure!(
            fields & sys::RTA_NETMASK != 0
                && (mask.is_empty()
                    || mask == [5, 255, 255, 255, 128]
                    || (mask.len() >= 2
                        && matches!(mask[1] as i32, sys::AF_UNSPEC | sys::AF_INET))),
            "invalid mask"
        );
        if mask.get(4) != Some(&128) || mask[5..mask.len().min(8)].iter().any(|b| *b != 0) {
            continue;
        }
        let slot = match u32::from(dst) {
            0 => 0,
            0x8000_0000 => 1,
            _ => continue,
        };
        ensure!(
            flags & STATIC == STATIC && flags & !KNOWN == 0 && blocks[slot].is_none(),
            "conflicting reject route for {dst}/1"
        );
        if index == 0 {
            bail!("missing reject route interface");
        }
        blocks[slot] = Some(Block {
            gateway: address(values[sys::RTAX_GATEWAY as usize])?,
            interface: name(index)?,
        });
    }
    Ok(blocks)
}

pub(crate) fn blocks() -> Result<Blocks> {
    parse(&snapshot(sys::NET_RT_FLAGS, sys::RTF_REJECT)?, interface)
}
pub fn inspect() -> Result<()> {
    let blocks = blocks()?;
    for (network, block) in ["0.0.0.0/1", "128.0.0.0/1"].into_iter().zip(blocks) {
        match block {
            None => println!("{network} absent"),
            Some(r) if r.interface == "lo0" && r.gateway == Ipv4Addr::LOCALHOST => {
                println!("{network} reject loopback")
            }
            Some(r) => println!("{network} reject via {}", r.interface),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(upper: bool, index: u16, flags: i32, usage: i32) -> Vec<u8> {
        let mut buf = vec![0; size_of::<Header>()];
        buf[2] = sys::RTM_VERSION as u8;
        buf[3] = sys::RTM_GET as u8;
        buf[4..6].copy_from_slice(&index.to_ne_bytes());
        buf[8..12].copy_from_slice(&flags.to_ne_bytes());
        buf[12..16]
            .copy_from_slice(&(sys::RTA_DST | sys::RTA_GATEWAY | sys::RTA_NETMASK).to_ne_bytes());
        buf[28..32].copy_from_slice(&usage.to_ne_bytes());
        let dst = if upper { [128, 0, 0, 0] } else { [0; 4] };
        let gw = if index == 1 {
            [127, 0, 0, 1]
        } else {
            [198, 51, 100, 1]
        };
        for ip in [dst, gw] {
            buf.extend_from_slice(&[16, sys::AF_INET as u8, 0, 0]);
            buf.extend_from_slice(&ip);
            buf.extend_from_slice(&[0; 8]);
        }
        buf.extend_from_slice(&[5, 0, 0, 0, 128, 0, 0, 0]);
        let len = buf.len() as u16;
        buf[..2].copy_from_slice(&len.to_ne_bytes());
        buf
    }
    fn name(i: u16) -> Result<String> {
        match i {
            1 => Ok("lo0".into()),
            7 => Ok("en1".into()),
            _ => bail!("unknown index"),
        }
    }
    fn wired_reply() -> Vec<u8> {
        let mut raw = fixture(
            false,
            7,
            sys::RTF_UP | sys::RTF_GATEWAY | sys::RTF_DONE,
            402,
        );
        raw[12] |= sys::RTA_IFP as u8;
        raw[16..20].copy_from_slice(&123i32.to_ne_bytes());
        raw[20..24].copy_from_slice(&45i32.to_ne_bytes());
        raw.extend_from_slice(&[
            12,
            sys::AF_LINK as u8,
            7,
            0,
            0,
            3,
            0,
            0,
            b'e',
            b'n',
            b'1',
            0,
        ]);
        let len = raw.len() as u16;
        raw[..2].copy_from_slice(&len.to_ne_bytes());
        raw
    }
    #[test]
    fn route_socket_reuse_requires_a_new_reply_even_for_the_same_prefix() -> Result<()> {
        use std::{
            os::{fd::OwnedFd, unix::net::UnixDatagram},
            time::Duration,
        };
        let (client, kernel) = UnixDatagram::pair()?;
        let limit = Some(Duration::from_secs(2));
        client.set_read_timeout(limit)?;
        kernel.set_read_timeout(limit)?;
        let mut queries = RouteQueries {
            socket: Some(std::fs::File::from(OwnedFd::from(client))),
            ..Default::default()
        };
        let ips = [Ipv4Addr::new(12, 1, 2, 3), Ipv4Addr::new(12, 1, 2, 4)];
        let worker = std::thread::spawn(move || -> Result<()> {
            let mut request = [0; SIZE];
            let mut reply = wired_reply();
            ensure!(kernel.recv(&mut request)? == SIZE);
            assert_eq!(request[DST + 4..DST + 8], ips[0].octets());
            reply[16..24].copy_from_slice(&request[16..24]);
            kernel.send(&reply)?;
            ensure!(kernel.recv(&mut request)? == SIZE);
            assert_eq!(request[DST + 4..DST + 8], ips[1].octets());
            assert_ne!(request[20..24], reply[20..24]);
            kernel.send(&reply)?;
            Ok(())
        });
        let gateway = Ipv4Addr::new(198, 51, 100, 1);
        assert!(queries.confirms(ips[0], "en1", gateway)?);
        assert!(queries.socket.is_some());
        assert!(!queries.confirms(ips[1], "en1", gateway)?);
        assert!(queries.socket.is_none());
        worker.join().unwrap()
    }
    #[test]
    fn confirmation_requires_the_same_request_and_usable_path() {
        let mut raw = wired_reply();
        let ok = |buf: &[u8]| {
            matches_reply(
                buf,
                123,
                45,
                Ipv4Addr::new(12, 1, 2, 3),
                "en1",
                Ipv4Addr::new(198, 51, 100, 1),
            )
            .unwrap_or(false)
        };
        assert!(ok(&raw));
        for n in 0..raw.len() {
            assert!(!ok(&raw[..n]));
        }
        for i in [
            2,
            3,
            4,
            8,
            16,
            20,
            24,
            size_of::<Header>() + 4,
            size_of::<Header>() + 20,
            raw.len() - 10,
            raw.len() - 3,
        ] {
            let mut other = raw.clone();
            other[i] ^= 1;
            assert!(!ok(&other), "changed byte {i}");
        }
        raw[8] |= sys::RTF_REJECT as u8;
        assert!(!ok(&raw));
    }
    #[test]
    fn darwin_compact_masks_with_trailing_interface_address() -> Result<()> {
        for index in [1, 7] {
            let mut table = Vec::new();
            for upper in [false, true] {
                let flags = STATIC | sys::RTF_PRCLONING | if upper { 0 } else { sys::RTF_GLOBAL };
                let mut row = fixture(upper, index, flags, 402);
                row[12] |= sys::RTA_IFA as u8;
                let offset = row.len() - 8;
                row[offset..].copy_from_slice(&[5, 255, 255, 255, 128, 0, 0, 0]);
                row.extend_from_slice(&[16, 2, 0, 0, 198, 51, 100, 2, 0, 0, 0, 0, 0, 0, 0, 0]);
                let len = row.len() as u16;
                row[..2].copy_from_slice(&len.to_ne_bytes());
                table.extend_from_slice(&row);
                row[offset + 2] = 0;
                assert!(parse(&row, name).is_err());
            }
            let expected = Block {
                gateway: if index == 1 {
                    Ipv4Addr::LOCALHOST
                } else {
                    Ipv4Addr::new(198, 51, 100, 1)
                },
                interface: name(index)?,
            };
            assert_eq!(
                parse(&table, name)?,
                [Some(expected.clone()), Some(expected)]
            );
            assert!(parse(&table[..table.len() - 1], name).is_err());
        }
        Ok(())
    }
    #[test]
    fn reconnected_route_and_usage_402_are_not_a_kernel_error() -> Result<()> {
        for usage in [0, 2, 5, 8, 150, 402] {
            let mut buf = fixture(false, 1, STATIC, usage);
            buf.extend(fixture(
                true,
                7,
                STATIC | sys::RTF_PRCLONING | sys::RTF_GLOBAL,
                usage + 1,
            ));
            let [a, b] = parse(&buf, name)?;
            assert_eq!(
                a.unwrap(),
                Block {
                    gateway: Ipv4Addr::LOCALHOST,
                    interface: "lo0".into()
                }
            );
            assert_eq!(
                b.unwrap(),
                Block {
                    gateway: Ipv4Addr::new(198, 51, 100, 1),
                    interface: "en1".into()
                }
            );
            buf[24..28].copy_from_slice(&sys::EIO.to_ne_bytes());
            let e = parse(&buf, name).unwrap_err();
            assert_eq!(
                e.downcast_ref::<io::Error>().unwrap().raw_os_error(),
                Some(sys::EIO)
            );
        }
        Ok(())
    }
    #[test]
    fn rejects_conflicts_truncated_records_and_scoped_lookalikes() -> Result<()> {
        let mut buf = fixture(false, 1, STATIC, 0);
        for flags in [
            STATIC | sys::RTF_IFSCOPE,
            STATIC | sys::RTF_HOST,
            STATIC & !sys::RTF_REJECT,
        ] {
            buf.extend(fixture(true, 7, flags, 0));
        }
        let mut other = fixture(true, 7, STATIC, 0);
        let i = other.len() - 4;
        other[i] = 255;
        buf.extend(other);
        let [a, b] = parse(&buf, name)?;
        assert!(a.is_some() && b.is_none());
        for bad in [
            STATIC | sys::RTF_PROTO1,
            STATIC | sys::RTF_BLACKHOLE,
            STATIC & !sys::RTF_STATIC,
        ] {
            assert!(parse(&fixture(true, 7, bad, 0), name).is_err());
        }
        assert!(parse(&buf[..buf.len() - 1], name).is_err());
        buf.extend(fixture(false, 7, STATIC, 0));
        assert!(parse(&buf, name).is_err());
        let mut full = fixture(true, 7, STATIC, 0);
        full.truncate(full.len() - 8);
        full.extend_from_slice(&[
            16,
            sys::AF_INET as u8,
            0,
            0,
            128,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ]);
        let n = full.len() as u16;
        full[..2].copy_from_slice(&n.to_ne_bytes());
        assert!(parse(&full, name)?[1].is_some());
        for n in 1..full.len() {
            assert!(parse(&full[..n], name).is_err());
        }
        Ok(())
    }
}
