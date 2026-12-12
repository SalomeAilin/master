use super::*;
use crate::lru::Lru;
use std::collections::BTreeSet;
use std::time::Instant;

// A DNS name takes at most 255 bytes on the wire, including its root.
// The suffix adds two four-digit fields and one digit of request flags.
pub(super) const KEY_LIMIT: usize = 255 + 9;

pub(super) fn key<'a>(q: &Message, bytes: &'a mut [u8; KEY_LIMIT]) -> Option<&'a str> {
    if !q.recursion_desired() || !q.signature().is_empty() || !q.additionals().is_empty() {
        return None;
    }
    let query = &q.queries()[0];
    let mut flags = u8::from(q.checking_disabled()) | (u8::from(q.authentic_data()) << 1);
    if let Some(opt) = q.extensions() {
        if opt.version() != 0
            || !opt.options().as_ref().is_empty()
            || opt.flags().z != 0
            || opt.rcode_high() != 0
        {
            return None;
        }
        flags |= 4 | (u8::from(opt.flags().dnssec_ok) << 3);
    }
    // Lengths distinguish a literal dot in a label from a label separator.
    // Binary labels are forwarded without caching.
    let mut len = 0;
    for label in query.name().iter() {
        if label.len() > 63 || !label.is_ascii() {
            return None;
        }
        let end = len + 1 + label.len();
        let out = bytes.get_mut(len..end)?;
        out[0] = label.len() as u8;
        out[1..].copy_from_slice(label);
        len = end;
    }
    bytes[..len].make_ascii_lowercase();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digits = |n: u16| [12, 8, 4, 0].map(|shift| HEX[usize::from((n >> shift) & 15)]);
    let suffix = bytes.get_mut(len..len + 10)?;
    suffix[0] = 0;
    suffix[1..5].copy_from_slice(&digits(query.query_type().into()));
    suffix[5..9].copy_from_slice(&digits(query.query_class().into()));
    suffix[9] = HEX[usize::from(flags)];
    std::str::from_utf8(&bytes[..len + 10]).ok()
}

pub(super) enum Lookup {
    Bypass,
    Hit(Answer),
    Miss(String),
}

pub(super) const BUDGET: usize = 32 << 20;
struct Entry {
    value: Rc<Packet>,
    stored: Instant,
    expires: Instant,
    cost: usize,
}

#[derive(Default)]
pub(super) struct Cache {
    entries: Lru<str, Entry>,
    by_expiry: BTreeSet<(Instant, Rc<str>)>,
    bytes: usize,
}

impl Cache {
    fn remove(&mut self, k: &str) {
        if let Some((key, entry)) = self.entries.remove(k) {
            self.by_expiry.remove(&(entry.expires, key));
            self.bytes -= entry.cost;
        }
    }
    pub fn next_expiry(&self) -> Option<Instant> {
        self.by_expiry.first().map(|e| e.0)
    }
    pub fn reclaim(&mut self, now: Instant) {
        // Bound work per wakeup, including after a long sleep.
        for _ in 0..64 {
            let Some((expiry, k)) = self.by_expiry.first() else {
                break;
            };
            if *expiry > now {
                break;
            }
            self.remove(&k.clone());
        }
    }
    // Only a miss needs to own the key across an upstream request.
    pub fn lookup(&mut self, q: &Message, now: Instant) -> Lookup {
        let mut scratch = [0; KEY_LIMIT];
        let Some(key) = key(q, &mut scratch) else {
            return Lookup::Bypass;
        };
        match self.get(key, now) {
            Some(answer) => Lookup::Hit(answer),
            None => Lookup::Miss(key.to_owned()),
        }
    }

    pub fn get(&mut self, key: &str, now: Instant) -> Option<Answer> {
        let e = self.entries.get_mut(key)?;
        if now >= e.expires {
            self.remove(key);
            return None;
        }
        Some(Answer {
            packet: e.value.clone(),
            cached: true,
            age: now.saturating_duration_since(e.stored).as_secs() as u32,
        })
    }
    pub fn insert(&mut self, key: &str, value: Rc<Packet>, policy: &Policy, now: Instant) {
        let ttl = value.ttl.min(policy.cache_ttl);
        // Count the shared key once, plus index nodes and reference counts.
        let cost = value.bytes() + key.len() + 512;
        let limit = policy.cache_entries as usize;
        if ttl == 0 || limit == 0 || cost > BUDGET {
            return;
        }
        self.remove(key);
        while self.entries.len() >= limit || self.bytes + cost > BUDGET {
            let Some(k) = self.entries.oldest() else {
                return;
            };
            self.remove(&k.clone());
        }
        let expires = now + Duration::from_secs(ttl.into());
        let k: Rc<str> = key.into();
        self.by_expiry.insert((expires, k.clone()));
        self.entries.insert_new(
            k,
            Entry {
                value,
                stored: now,
                expires,
                cost,
            },
        );
        self.bytes += cost;
    }

    #[cfg(test)]
    pub fn capacity(&self) -> usize {
        self.entries.capacity()
    }

    #[cfg(test)]
    pub fn accounting(&self) -> (usize, usize, usize, usize) {
        (
            self.entries.len(),
            self.entries.indexed(),
            self.by_expiry.len(),
            self.bytes,
        )
    }
}
