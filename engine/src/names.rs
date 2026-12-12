use crate::config::{Line, ParseText, checked};
use anyhow::{Result, ensure};
use serde::{Deserialize, Deserializer, de};
use std::hash::{BuildHasher, RandomState};

#[derive(Default)]
pub(crate) struct NameList {
    count: usize,
    bytes: Vec<u8>,
}

impl NameList {
    fn push(&mut self, value: &str) -> Result<()> {
        let name = checked(value)?;
        self.bytes.push(name.len() as u8);
        let start = self.bytes.len();
        self.bytes.extend_from_slice(name.as_bytes());
        self.bytes[start..].make_ascii_lowercase();
        self.count += 1;
        Ok(())
    }

    pub fn append(&mut self, other: Self) {
        if self.count == 0 {
            *self = other;
        } else {
            self.bytes.extend_from_slice(&other.bytes);
            self.count += other.count;
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    #[cfg(test)]
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        let mut rest = self.bytes.as_slice();
        std::iter::from_fn(move || {
            let (&len, bytes) = rest.split_first()?;
            let (s, tail) = bytes.split_at(len.into());
            rest = tail;
            Some(std::str::from_utf8(s).unwrap())
        })
    }
}

impl<'de> Deserialize<'de> for NameList {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct List;
        impl<'de> de::Visitor<'de> for List {
            type Value = NameList;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a list of domain names")
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<NameList, A::Error> {
                let mut names = NameList::default();
                while seq
                    .next_element_seed(ParseText(|s: &str| names.push(s)))?
                    .is_some()
                {}
                Ok(names)
            }
        }
        d.deserialize_seq(List)
    }
}

#[derive(Default)]
pub(super) struct Names {
    hash: RandomState,
    slots: Box<[u32]>,
    bytes: Vec<u8>,
}

impl Names {
    pub fn build(NameList { count, bytes }: NameList) -> Result<Self> {
        if count == 0 {
            return Ok(Self::default());
        }
        ensure!(u32::try_from(bytes.len()).is_ok(), "name table too large");
        let mut table = Self {
            hash: RandomState::new(),
            slots: vec![0; count + count.div_ceil(3)].into_boxed_slice(),
            bytes,
        };
        let (mut read, mut write) = (0, 0);
        while read < table.bytes.len() {
            let end = read + 1 + usize::from(table.bytes[read]);
            let slot = table.slot(&table.bytes[read + 1..end]);
            if table.slots[slot] == 0 {
                if read != write {
                    table.bytes.copy_within(read..end, write);
                }
                table.slots[slot] = (write + 1) as u32;
                write += end - read;
            }
            read = end;
        }
        table.bytes.truncate(write);
        table.bytes.shrink_to_fit();
        Ok(table)
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub fn contains(&self, name: &str) -> bool {
        !self.is_empty() && self.slots[self.slot(name.as_bytes())] != 0
    }

    fn slot(&self, name: &[u8]) -> usize {
        let mut i = self.hash.hash_one(name) as usize % self.slots.len();
        while self.slots[i] != 0 {
            let start = self.slots[i] as usize;
            let len = self.bytes[start - 1] as usize;
            if self.bytes[start..start + len] == *name {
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
    fn compacted_entries_survive_overlapping_moves_and_adjacent_lists() -> Result<()> {
        let mut names: NameList = serde_json::from_str(r#"["a.","A","Long\u002eExample."]"#)?;
        names.append(serde_json::from_str(r#"["long.example","b","b","C"]"#)?);
        let longest = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        names.push(&longest)?;
        assert!(names.push(&format!("{longest}e")).is_err());
        let table = Names::build(names)?;
        let expected = ["a", "long.example", "b", "c", &longest];
        assert_eq!(
            table.bytes.len(),
            expected.iter().map(|s| s.len() + 1).sum::<usize>()
        );
        for name in expected {
            assert!(table.contains(name));
        }
        assert!(!table.contains("example"));
        Ok(())
    }

    #[test]
    fn packed_matches_full_name_and_validates_before_publish() -> Result<()> {
        let mut list: Vec<_> = (0..32_768).map(|n| format!("Edge-{n}.Example.")).collect();
        list.push("edge-0.example".into());
        let mut input = NameList::default();
        for name in &list {
            input.push(name)?;
        }
        let table = Names::build(input)?;
        for n in 0..32_768 {
            assert!(table.contains(&format!("edge-{n}.example")));
            assert!(!table.contains(&format!("other-{n}.example")));
        }
        assert!(!table.contains("example"));
        assert!(serde_json::from_str::<NameList>(r#"["ok.test", "a..test"]"#).is_err());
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
