//! Read the two IPv4 reject prefixes directly from Darwin's routing table.
//! A host lookup alone can hide a /1 behind a more specific route.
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
    // Both sysctl calls have a null newp. The size can change between
    // queries, in which case we reject the partial result.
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
    // The buffer holds IF_NAMESIZE chars and if_indextoname terminates it.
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
    // rtm_use immediately follows rtm_errno. Usage can be nonzero on
    // a healthy route, including after the gateway moves on reconnect.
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
            fields,
            values,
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
            let mask = values[sys::RTAX_NETMASK as usize];
            ensure!(
                fields & sys::RTA_NETMASK != 0 && mask.len() > 4,
                "missing route netmask"
            );
            let mut raw = [0; 4];
            let n = (mask.len() - 4).min(4);
            raw[..n].copy_from_slice(&mask[4..4 + n]);
            let mask = u32::from_be_bytes(raw);
            ensure!(
                mask != 0 && mask.leading_ones() + mask.trailing_zeros() == 32,
                "invalid route mask"
            );
            mask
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
                    || (mask.len() >= 2
                        && matches!(mask[1] as i32, sys::AF_UNSPEC | sys::AF_INET))),
            "invalid mask"
        );
        // Darwin omits trailing zero mask bytes. A /1 can be just five bytes.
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
