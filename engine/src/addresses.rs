//! Compute the domestic route delta in memory. This module never writes routes.
use crate::rules::{Ranges, network, read};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
};

pub(crate) const REFERENCE_LIMIT: usize = 512 << 10;
pub(crate) const GUARDED: &str = "# require IPv4 cross-check v1\n";

// A pair stores the inclusive endpoints of one canonical IPv4 prefix.
pub(crate) type Prefix = (u32, u32);
pub(crate) const GUARD: Ipv4Addr = Ipv4Addr::new(163, 181, 253, 200);
pub(crate) const HEALTH: [Ipv4Addr; 5] = [
    Ipv4Addr::new(223, 5, 5, 5),
    Ipv4Addr::new(119, 29, 29, 29),
    Ipv4Addr::new(124, 237, 177, 164),
    Ipv4Addr::new(139, 159, 241, 37),
    Ipv4Addr::new(8, 134, 50, 24),
];
pub(crate) const WIFI: [Ipv4Addr; 3] = [
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(208, 67, 222, 222),
];

const fn prefix(ip: [u8; 4], bits: u32) -> Prefix {
    let lo = u32::from_be_bytes(ip);
    let mask = if bits == 32 { 0 } else { u32::MAX >> bits };
    (lo, lo | mask)
}

// Check the whole interval. Both endpoints alone can be routable while
// the interval spans private or reserved addresses.
const RESERVED: [Prefix; 14] = [
    prefix([0, 0, 0, 0], 8),
    prefix([10, 0, 0, 0], 8),
    prefix([100, 64, 0, 0], 10),
    prefix([127, 0, 0, 0], 8),
    prefix([169, 254, 0, 0], 16),
    prefix([172, 16, 0, 0], 12),
    prefix([192, 0, 0, 0], 24),
    prefix([192, 0, 2, 0], 24),
    prefix([192, 168, 0, 0], 16),
    prefix([198, 18, 0, 0], 15),
    prefix([198, 51, 100, 0], 24),
    prefix([203, 0, 113, 0], 24),
    prefix([224, 0, 0, 0], 4),
    prefix([240, 0, 0, 0], 4),
];

pub fn public_network(ip: Ipv4Addr, bits: u32) -> bool {
    if bits == 32 && matches!(ip.octets(), [192, 0, 0, 9 | 10]) {
        return true;
    }
    let (lo, hi) = prefix(ip.octets(), bits);
    let i = RESERVED.partition_point(|r| r.1 < lo);
    RESERVED.get(i).is_none_or(|r| r.0 > hi)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u8,
    rules: Vec<Entry>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    ip_cidr: Vec<String>,
}

fn count(r: &Ranges) -> u64 {
    r.0.iter()
        .map(|&(lo, hi)| u64::from(hi) - u64::from(lo) + 1)
        .sum()
}

fn target(data: &[u8]) -> Result<Ranges> {
    ensure!(data.len() <= 4 << 20, "oversized address update");
    let doc: Document = serde_json::from_slice(data)?;
    ensure!(
        (1..=3).contains(&doc.version),
        "invalid address rule version"
    );
    validate(doc.rules.into_iter().flat_map(|v| v.ip_cidr), true)
}

fn reference(data: &[u8]) -> Result<Ranges> {
    ensure!(data.len() <= REFERENCE_LIMIT, "oversized address reference");
    validate(std::str::from_utf8(data)?.lines(), false)
}

fn validate(entries: impl Iterator<Item = impl AsRef<str>>, allow_v6: bool) -> Result<Ranges> {
    let mut ranges = Ranges::default();
    for entry in entries {
        let raw = entry.as_ref();
        let (addr, mask) = raw.split_once('/').context("missing address prefix")?;
        ensure!(mask.bytes().all(|x| x.is_ascii_digit()), "invalid prefix");
        let bits = mask.parse::<u32>()?;
        if addr.contains(':') {
            let ip = addr.parse::<Ipv6Addr>()?;
            ensure!(
                allow_v6
                    && bits <= 128
                    && ip.to_ipv4_mapped().is_none()
                    && u128::from(ip) & u128::MAX.checked_shr(bits).unwrap_or(0) == 0,
                "invalid IPv6 rule"
            );
            continue;
        }
        let (ip, _) = network(raw, true)?.context("IPv4 required")?;
        ensure!(
            bits >= 8 && ranges.0.len() < 32768 && public_network(ip, bits),
            "unsafe IPv4 address set"
        );
        ranges.0.push(prefix(ip.octets(), bits));
    }
    let size = count(&ranges);
    ranges.merge();
    ensure!(
        size > 0 && size == count(&ranges),
        "empty or overlapping address ranges"
    );
    ensure!(
        HEALTH.into_iter().all(|ip| ranges.contains(ip)),
        "missing wired health target"
    );
    ensure!(
        WIFI.into_iter().all(|ip| !ranges.contains(ip)),
        "unexpected Wi-Fi reference"
    );
    if !ranges.contains(GUARD) {
        ranges.0.push(prefix(GUARD.octets(), 32));
        ranges.merge();
    }
    Ok(ranges)
}

pub(crate) fn prefixes(data: &[u8]) -> Result<Vec<Prefix>> {
    let mut list = Vec::new();
    for line in std::str::from_utf8(data)?.lines() {
        let text = line.split('#').next().unwrap_or("").trim();
        if !text.is_empty() {
            let (ip, bits) = network(text, true)?.context("IPv4 required")?;
            list.push(prefix(ip.octets(), bits));
        }
    }
    list.sort_unstable();
    list.dedup();
    Ok(list)
}

fn gaps(out: &mut Vec<Prefix>, mut start: u64, end: u64) {
    while start < end {
        // Use the largest aligned prefix fitting the remaining gap, with
        // a u64 exclusive upper bound so the /0 boundary cannot wrap.
        let bits = start.trailing_zeros().min((end - start).ilog2());
        let after = start + (1u64 << bits);
        out.push((start as u32, (after - 1) as u32));
        start = after;
    }
}

fn retain(old: &[Prefix], target: &Ranges) -> Vec<Prefix> {
    let mut next = Vec::with_capacity(old.len());
    let mut candidates = old.iter().copied().peekable();
    for &(lo, hi) in &target.0 {
        let mut cursor = u64::from(lo);
        while let Some((start, end)) = candidates.next_if(|r| r.0 <= hi) {
            if u64::from(start) < cursor || end > hi {
                continue;
            }
            gaps(&mut next, cursor, u64::from(start));
            next.push((start, end));
            cursor = u64::from(end) + 1;
        }
        gaps(&mut next, cursor, u64::from(hi) + 1);
    }
    next
}

// Both input lists are sorted and unique. Scan the two exclusion lists
// monotonically, without allocating a hash table of all installed routes.
fn diff(from: &[Prefix], existing: &[Prefix], extra: &[Prefix]) -> Vec<Prefix> {
    let mut existing = existing.iter().peekable();
    let mut extra = extra.iter().peekable();
    let mut out = Vec::new();
    for p in from {
        while existing.next_if(|&v| v < p).is_some() {}
        while extra.next_if(|&v| v < p).is_some() {}
        if existing.peek().copied() != Some(p) && extra.peek().copied() != Some(p) {
            out.push(*p);
        }
    }
    out
}

pub(crate) struct Plan {
    pub next: Vec<Prefix>,
    pub add: Vec<Prefix>,
    pub retire: Vec<Prefix>,
    pub changed: u64,
    pub held: u64,
}

// Each merged range contributes just two events. Consume coincident boundaries
// together, including the exclusive endpoint just beyond u32::MAX.
fn sweep<const N: usize>(sets: [&Ranges; N], mut visit: impl FnMut(u64, u64, [bool; N])) {
    let mut edges = sets.map(|r| {
        r.0.iter()
            .flat_map(|&(lo, hi)| [u64::from(lo), u64::from(hi) + 1])
            .peekable()
    });
    let mut inside = [false; N];
    let mut start = 0;
    while let Some(end) = edges.iter_mut().filter_map(|it| it.peek().copied()).min() {
        if start < end {
            visit(start, end, inside);
        }
        for (it, bit) in edges.iter_mut().zip(&mut inside) {
            if it.next_if_eq(&end).is_some() {
                *bit = !*bit;
            }
        }
        start = end;
    }
}

fn difference(a: &Ranges, b: &Ranges) -> u64 {
    let mut changed = 0;
    sweep([a, b], |lo, end, [left, right]| {
        if left != right {
            changed += end - lo;
        }
    });
    changed
}

fn reconcile(old: &Ranges, primary: &Ranges, other: &Ranges) -> Ranges {
    let mut result = Ranges::default();
    sweep([old, primary, other], |lo, end, [prior, a, b]| {
        let keep = if a == b { a } else { prior };
        if keep {
            let hi = (end - 1) as u32;
            if let Some(last) = result.0.last_mut()
                && u64::from(last.1) + 1 == lo
            {
                last.1 = hi;
            } else {
                result.0.push((lo as u32, hi));
            }
        }
    });
    result
}

pub(crate) fn plan(
    base: &[u8],
    extra: &[u8],
    source: &[u8],
    confirm: impl FnOnce() -> Result<bytes::Bytes>,
) -> Result<Plan> {
    let old = prefixes(base)?;
    let extra = prefixes(extra)?;
    let primary = target(source)?;
    let mut current = Ranges(old.clone());
    current.merge();
    let before = count(&current);
    ensure!(before > 0, "empty current address policy");
    let requested = difference(&current, &primary);
    let within_limit = |n: u64| n * 100 <= 2 * before;
    // A partial commit can leave less than 2% disputed. Require agreement
    // again until the primary actually matches the verified coverage.
    let guarded = base
        .strip_prefix(crate::rules::VERIFIED.as_bytes())
        .is_some_and(|body| body.starts_with(GUARDED.as_bytes()));
    let (target, changed) = if !within_limit(requested) || (guarded && requested != 0) {
        let other = reference(&confirm()?)?;
        ensure!(
            within_limit(difference(&current, &other)),
            "reference change exceeds two percent"
        );
        let agreed = reconcile(&current, &primary, &other);
        let changed = difference(&current, &agreed);
        ensure!(
            within_limit(changed) && changed <= requested,
            "unsafe reconciled address change"
        );
        (agreed, changed)
    } else {
        (primary, requested)
    };
    let next = retain(&old, &target);
    let add = diff(&next, &old, &extra);
    let retire = diff(&old, &next, &extra);
    ensure!(
        add.len() + retire.len() <= 2048 && next.len() <= 32768,
        "excessive route changes"
    );
    let mut verify = Ranges(next.clone());
    verify.merge();
    ensure!(verify.0 == target.0, "inconsistent route plan");
    Ok(Plan {
        next,
        add,
        retire,
        changed,
        held: requested - changed,
    })
}

pub fn check(files: &[String]) -> Result<()> {
    ensure!(
        (3..=4).contains(&files.len()),
        "check-addresses BASE EXTRA SOURCE [REFERENCE]"
    );
    let get = |i: usize| read(Path::new(&files[i]));
    let p = plan(&get(0)?, &get(1)?, &get(2)?, || {
        ensure!(
            files.len() == 4,
            "address change requires cross-check, supply REFERENCE"
        );
        Ok(get(3)?.into())
    })?;
    println!(
        "prefixes={} add={} retire={} changed_addresses={} held_addresses={}",
        p.next.len(),
        p.add.len(),
        p.retire.len(),
        p.changed,
        p.held
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> (String, String) {
        let mut names: Vec<_> = HEALTH.into_iter().map(|v| format!("{v}/32")).collect();
        names.push("101.0.0.0/16".into());
        let base = format!("{}\n{GUARD}/32\n102.0.0.0/24\n", names.join("\n"));
        names.extend(["103.0.0.0/24".to_owned(), "2001:db8::/32".to_owned()]);
        (
            base,
            json!({"version":2,"rules":[{"ip_cidr":names}]}).to_string(),
        )
    }

    #[test]
    fn agreement_preserves_every_disputed_span_even_at_ipv4_boundaries() {
        let table = |mask: u8| {
            let mut r = Ranges::default();
            for (i, ip) in [0, 1, u32::MAX - 1, u32::MAX].into_iter().enumerate() {
                if mask & (1 << i) != 0 {
                    r.0.push((ip, ip));
                }
            }
            r.merge();
            r
        };
        for old in 0..16u8 {
            for first in 0..16u8 {
                assert_eq!(
                    difference(&table(old), &table(first)),
                    u64::from((old ^ first).count_ones())
                );
                for other in 0..16u8 {
                    let wanted = (old & (first ^ other)) | (first & other);
                    let got = reconcile(&table(old), &table(first), &table(other));
                    assert_eq!(got.0, table(wanted).0);
                }
            }
        }
    }

    #[test]
    fn neither_bad_source_can_substitute_for_the_other() -> Result<()> {
        let (base, source) = fixture();
        let large = source.replace("103.0.0.0/24", "103.0.0.0/16");
        let bad = large.replace("223.5.5.5", "1.1.1.1");
        assert!(
            plan(base.as_bytes(), b"", bad.as_bytes(), || panic!(
                "invalid primary"
            ))
            .is_err()
        );
        assert!(
            plan(base.as_bytes(), b"", large.as_bytes(), || anyhow::bail!(
                "offline"
            ))
            .is_err()
        );
        for entry in [
            "10.0.0.0/8",
            "8.8.8.8/32",
            "2001:db8::/32",
            "103.1.1.1/16",
            "101.0.0.0/24",
            "103.0.0.0/16",
            "not a prefix",
        ] {
            let other = format!("{base}{entry}\n");
            assert!(
                plan(base.as_bytes(), b"", large.as_bytes(), || Ok(other.into())).is_err(),
                "{entry}"
            );
        }
        assert!(reference(b"103.0.0.0/24\n").is_err());
        assert!(reference(&vec![0; REFERENCE_LIMIT + 1]).is_err());
        let p = plan(base.as_bytes(), b"", large.as_bytes(), || {
            Ok(base.clone().into())
        })?;
        assert_eq!((p.changed, p.held), (0, 65536 + 256));
        assert!(p.add.is_empty() && p.retire.is_empty());
        Ok(())
    }

    #[test]
    fn route_budget_still_applies_to_corroborated_changes() -> Result<()> {
        let mut rows: Vec<_> = HEALTH.into_iter().map(|ip| format!("{ip}/32")).collect();
        rows.extend([format!("{GUARD}/32"), "101.0.0.0/8".to_string()]);
        let base = rows.join("\n");
        rows.extend((0..2048).map(|i| format!("{}/32", Ipv4Addr::from(0x66000000u32 + i * 2))));
        let mut other = rows.join("\n");
        rows.extend(["102.1.0.0/32".to_string(), "103.0.0.0/13".to_string()]);
        let source = json!({"version":2,"rules":[{"ip_cidr":rows}]}).to_string();
        let check = |s: &str| {
            plan(base.as_bytes(), b"", source.as_bytes(), || {
                Ok(s.to_owned().into())
            })
        };
        assert_eq!(check(&other)?.add.len(), 2048);
        other.push_str("\n102.1.0.0/32");
        assert!(
            check(&other)
                .err()
                .unwrap()
                .to_string()
                .contains("excessive route changes")
        );
        Ok(())
    }

    #[test]
    fn pinned_extra_and_guard_are_not_retired() -> Result<()> {
        let (base, source) = fixture();
        let p = plan(
            base.as_bytes(),
            b"102.0.0.0/24\n102.0.0.5/32",
            source.as_bytes(),
            || panic!("unexpected cross-check"),
        )?;
        assert_eq!(p.add, vec![prefix([103, 0, 0, 0], 24)]);
        assert!(p.retire.is_empty());
        assert_eq!(p.changed, 512);
        assert!(p.next.contains(&prefix(GUARD.octets(), 32)));
        Ok(())
    }

    #[test]
    fn reject_malformed_overlapping_unsafe_or_excessive_changes() {
        let (base, source) = fixture();
        let bad = |data: &str| {
            assert!(
                plan(base.as_bytes(), b"", data.as_bytes(), || anyhow::bail!(
                    "no reference"
                ))
                .is_err(),
                "{data}"
            )
        };
        for s in [
            "0.0.0.0/0",
            "10.0.0.0/8",
            "127.0.0.0/24",
            "192.0.0.0/8",
            "198.18.0.0/15",
            "103.0.0.1/24",
            "8.8.8.0/24",
            "1.1.1.0/24",
            "101.0.0.0/24",
            "103.0.0.0/8",
            "::ffff:10.0.0.1/128",
            "2001:db8::1/32",
            "100.64.0.1/32",
            "224.0.0.0/4",
            "192.0.0.8/31",
        ] {
            bad(&source.replace("103.0.0.0/24", s));
        }
        bad(&source.replace("223.5.5.5", "103.0.1.1"));
        bad(&source.replace("ip_cidr", "domain"));
        bad(&format!("{source} {{}}"));
        assert!(public_network(Ipv4Addr::new(192, 0, 0, 9), 32));
        assert!(!public_network(Ipv4Addr::new(192, 0, 0, 8), 32));
    }

    #[test]
    fn keep_both_existing_halves_when_upstream_coalesces() -> Result<()> {
        let old = prefixes(b"103.0.0.0/25\n103.0.0.128/25\n101.0.0.0/24\n")?;
        let desired = Ranges(prefixes(b"103.0.0.0/24\n101.0.0.0/26\n101.0.0.128/25\n")?);
        let next = retain(&old, &desired);
        assert_eq!(diff(&old, &next, &[]), [prefix([101, 0, 0, 0], 24)]);
        assert_eq!(
            diff(&next, &old, &[]),
            [prefix([101, 0, 0, 0], 26), prefix([101, 0, 0, 128], 25)]
        );
        let mut full = Vec::new();
        gaps(&mut full, 0, 1 << 32);
        assert_eq!(full, [(0, u32::MAX)]);
        Ok(())
    }
}
