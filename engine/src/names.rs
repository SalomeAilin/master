use crate::config::{Line, checked};
use anyhow::{Result, ensure};
use std::hash::{BuildHasher, RandomState};

// A rule set is immutable between updates. Pack its ASCII names into one arena.
// Zero means an empty slot. Other slots point just past a one-byte length.
#[derive(Default)]
pub(super) struct Names {
    hash: RandomState,
    slots: Box<[u32]>,
    bytes: Vec<u8>,
}

impl Names {
    pub fn build(mut names: Vec<String>) -> Result<Self> {
        if names.is_empty() {
            return Ok(Self::default());
        }
        let total: usize = names.iter().map(|s| s.len() + 1).sum();
        ensure!(u32::try_from(total).is_ok(), "name table too large");
        let mut table = Self {
            hash: RandomState::new(),
            slots: vec![0; names.len() + names.len().div_ceil(3)].into_boxed_slice(),
            bytes: Vec::with_capacity(total),
        };
        for raw in &mut names {
            raw.make_ascii_lowercase();
            let name = checked(raw)?;
            let slot = table.slot(name);
            if table.slots[slot] == 0 {
                table.bytes.push(name.len() as u8);
                table.slots[slot] = table.bytes.len() as u32;
                table.bytes.extend_from_slice(name.as_bytes());
            }
        }
        table.bytes.shrink_to_fit();
        Ok(table)
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub fn contains(&self, name: &str) -> bool {
        !self.is_empty() && self.slots[self.slot(name)] != 0
    }

    fn slot(&self, name: &str) -> usize {
        let mut i = self.hash.hash_one(name) as usize % self.slots.len();
        // The load factor never exceeds 3/4, so every probe finds an empty
        // slot or a full byte match, including when two names hash alike.
        while self.slots[i] != 0 {
            let start = self.slots[i] as usize;
            let len = self.bytes[start - 1] as usize;
            if self.bytes[start..start + len] == *name.as_bytes() {
                break;
            }
            i += 1;
            if i == self.slots.len() {
                i = 0;
            }
        }
        i
    }
}

type Cached = (Box<str>, Option<Line>);

// Each bucket keeps its two most recently used decisions, including misses.
pub(super) struct Decisions {
    hash: RandomState,
    buckets: Box<[[Option<Cached>; 2]]>,
}

impl Default for Decisions {
    fn default() -> Self {
        Self {
            hash: RandomState::new(),
            buckets: vec![[None, None]; 256].into_boxed_slice(),
        }
    }
}

impl Decisions {
    pub fn clear(&mut self) {
        self.buckets.fill([None, None]);
    }
    pub fn resolve(&mut self, name: &str, lookup: impl FnOnce() -> Option<Line>) -> Option<Line> {
        let i = self.hash.hash_one(name) as u8 as usize;
        let pair = &mut self.buckets[i];
        if let Some((key, line)) = &pair[0]
            && key.as_ref() == name
        {
            return *line;
        }
        if let Some((key, line)) = &pair[1]
            && key.as_ref() == name
        {
            let hit = *line;
            pair.swap(0, 1);
            return hit;
        }
        let decision = lookup();
        pair[1] = pair[0].replace((name.into(), decision));
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_matches_full_name_and_validates_before_publish() -> Result<()> {
        let mut list: Vec<_> = (0..32_768).map(|n| format!("Edge-{n}.Example.")).collect();
        list.push("edge-0.example".into());
        let table = Names::build(list)?;
        for n in 0..32_768 {
            assert!(table.contains(&format!("edge-{n}.example")));
            assert!(!table.contains(&format!("other-{n}.example")));
        }
        assert!(!table.contains("example"));
        assert!(Names::build(vec!["ok.test".into(), "a..test".into()]).is_err());
        assert!(!Names::default().contains("x"));
        Ok(())
    }

    #[test]
    fn collisions_keep_the_hot_name_and_clear_invalidates_misses() {
        let mut cache = Decisions::default();
        let keys: Vec<_> = (0..)
            .map(|i| format!("key{i}"))
            .filter(|k| cache.hash.hash_one(k) as u8 == 0)
            .take(3)
            .collect();
        let f = Some(Line::Foreign);
        let d = Some(Line::Domestic);
        assert_eq!(cache.resolve(&keys[0], || f), f);
        assert_eq!(cache.resolve(&keys[1], || d), d);
        assert_eq!(cache.resolve(&keys[0], || panic!()), f);
        assert_eq!(cache.resolve(&keys[2], || None), None);
        assert_eq!(cache.resolve(&keys[0], || panic!()), f);
        assert_eq!(cache.resolve(&keys[2], || panic!()), None);
        cache.clear();
        assert_eq!(cache.resolve(&keys[2], || d), d);
    }
}
