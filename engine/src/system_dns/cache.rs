use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

pub(super) fn key(q: &Message) -> Option<String> {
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
    let mut key = String::with_capacity(10 + query.name().len());
    for label in query.name().iter() {
        if !label.is_ascii() {
            return None;
        }
        key.push(label.len() as u8 as char);
        key.push_str(std::str::from_utf8(label).ok()?);
    }
    key.make_ascii_lowercase();
    use std::fmt::Write;
    write!(
        key,
        "\0{:04x}{:04x}{:x}",
        u16::from(query.query_type()),
        u16::from(query.query_class()),
        flags
    )
    .ok()?;
    Some(key)
}

pub(super) const BUDGET: usize = 32 << 20;
struct Entry {
    value: Rc<Packet>,
    stored: Instant,
    expires: Instant,
    last: u64,
    cost: usize,
}

#[derive(Default)]
pub(super) struct Cache {
    by_key: HashMap<Rc<str>, Entry>,
    by_use: BTreeMap<u64, Rc<str>>,
    by_expiry: BTreeSet<(Instant, Rc<str>)>,
    bytes: usize,
    serial: u64,
}

impl Cache {
    fn remove(&mut self, k: &str) {
        if let Some((key, entry)) = self.by_key.remove_entry(k) {
            self.by_use.remove(&entry.last);
            self.by_expiry.remove(&(entry.expires, key));
            self.bytes -= entry.cost;
        }
        // Drop the hash table left by a burst, but keep small tables for
        // clients that repeatedly request a few short-lived records.
        if self.by_key.is_empty() && self.by_key.capacity() > 64 {
            self.by_key = HashMap::new();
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
    pub fn get(&mut self, key: &str, now: Instant) -> Option<Answer> {
        let e = self.by_key.get_mut(key)?;
        if now >= e.expires {
            self.remove(key);
            return None;
        }
        self.serial += 1;
        let k = self.by_use.remove(&e.last)?;
        e.last = self.serial;
        self.by_use.insert(e.last, k);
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
        while self.by_key.len() >= limit || self.bytes + cost > BUDGET {
            let Some((_, k)) = self.by_use.first_key_value() else {
                return;
            };
            self.remove(&k.clone());
        }
        self.serial += 1;
        let expires = now + Duration::from_secs(ttl.into());
        let k: Rc<str> = key.into();
        self.by_use.insert(self.serial, k.clone());
        self.by_expiry.insert((expires, k.clone()));
        self.by_key.insert(
            k,
            Entry {
                value,
                stored: now,
                expires,
                last: self.serial,
                cost,
            },
        );
        self.bytes += cost;
    }

    #[cfg(test)]
    pub fn capacity(&self) -> usize {
        self.by_key.capacity()
    }

    #[cfg(test)]
    pub fn accounting(&self) -> (usize, usize, usize, usize) {
        (
            self.by_key.len(),
            self.by_use.len(),
            self.by_expiry.len(),
            self.bytes,
        )
    }
}
