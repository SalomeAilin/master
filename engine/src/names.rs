use crate::config::{Line, ParseText, checked};
use anyhow::{Result, ensure};
use serde::{Deserialize, Deserializer, de};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::LazyLock;

#[derive(Default)]
pub(crate) struct NameList {
    count: usize,
    bytes: Vec<u8>,
}

impl NameList {
    pub(crate) fn push(&mut self, value: &str) -> Result<()> {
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

static HASH: LazyLock<RandomState> = LazyLock::new(RandomState::new);

#[inline]
fn digest(state: &RandomState, bytes: &[u8]) -> usize {
    let mut hasher = state.build_hasher();
    hasher.write(bytes);
    hasher.finish() as usize
}

#[derive(Clone, Copy)]
pub(super) struct NameKey<'a> {
    bytes: &'a [u8],
    hash: usize,
}

impl<'a> NameKey<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            hash: digest(&HASH, bytes),
        }
    }
}

#[derive(Default)]
pub(super) struct Names {
    slots: Box<[[u8; 3]]>,
    bytes: Vec<u8>,
    lengths: u64,
}

impl Names {
    fn length_bit(len: usize) -> u64 {
        1u64.wrapping_shl(len as u32)
    }

    pub fn build(NameList { count, bytes }: NameList) -> Result<Self> {
        if count == 0 {
            return Ok(Self::default());
        }
        ensure!(bytes.len() <= 1 << 24, "name table too large");
        let mut table = Self {
            slots: vec![[0; 3]; count + count.div_ceil(3)].into_boxed_slice(),
            bytes,
            lengths: 0,
        };
        let (mut read, mut write) = (0, 0);
        while read < table.bytes.len() {
            let len = usize::from(table.bytes[read]);
            let end = read + 1 + len;
            table.lengths |= Self::length_bit(len);
            let slot = table.slot(NameKey::new(&table.bytes[read + 1..end]));
            if table.slots[slot] == [0; 3] {
                if read != write {
                    table.bytes.copy_within(read..end, write);
                }
                table.slots[slot].copy_from_slice(&(write + 1).to_le_bytes()[..3]);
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
        self.lengths & Self::length_bit(name.len()) != 0
            && self.slots[self.slot(NameKey::new(name.as_bytes()))] != [0; 3]
    }

    pub fn len(&self) -> usize {
        self.slots.iter().filter(|&&s| s != [0; 3]).count()
    }

    pub fn has(&self, key: NameKey<'_>) -> bool {
        self.lengths & Self::length_bit(key.bytes.len()) != 0
            && self.slots[self.slot(key)] != [0; 3]
    }

    fn slot(&self, key: NameKey<'_>) -> usize {
        let mut i = key.hash % self.slots.len();
        while self.slots[i] != [0; 3] {
            let [a, b, c] = self.slots[i];
            let start = u32::from_le_bytes([a, b, c, 0]) as usize;
            let len = self.bytes[start - 1] as usize;
            if self.bytes[start..start + len] == *key.bytes {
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
            hash: HASH.clone(),
            buckets: vec![[None, None]; 256].into_boxed_slice(),
        }
    }
}

impl Decisions {
    pub fn clear(&mut self) {
        self.buckets.fill([None, None]);
    }
    pub fn resolve(
        &mut self,
        name: &str,
        lookup: impl FnOnce(NameKey<'_>) -> Option<Line>,
    ) -> Option<Line> {
        let bytes = name.as_bytes();
        let hash = digest(&self.hash, bytes);
        let pair = &mut self.buckets[hash & 255];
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
        let decision = lookup(NameKey { bytes, hash });
        pair[1] = pair[0].replace((name.into(), decision));
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_length_bits_still_require_the_whole_domain() -> Result<()> {
        let long = format!("{}.x", "a".repeat(63));
        let mut input = NameList::default();
        input.push("x")?;
        input.push(&long)?;
        let table = Names::build(input)?;
        assert_eq!(table.lengths.count_ones(), 1);
        for (name, expected) in [
            ("x", true),
            ("a", false),
            (&long, true),
            (&long[2..], false),
        ] {
            assert_eq!(table.contains(name), expected);
            assert_eq!(table.has(NameKey::new(name.as_bytes())), expected);
        }
        Ok(())
    }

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
            .filter(|k| NameKey::new(k.as_bytes()).hash as u8 == 0)
            .take(3)
            .collect();
        let f = Some(Line::Foreign);
        let d = Some(Line::Domestic);
        assert_eq!(cache.resolve(&keys[0], |_| f), f);
        assert_eq!(cache.resolve(&keys[1], |_| d), d);
        assert_eq!(cache.resolve(&keys[0], |_| panic!()), f);
        assert_eq!(cache.resolve(&keys[2], |_| None), None);
        assert_eq!(cache.resolve(&keys[0], |_| panic!()), f);
        assert_eq!(cache.resolve(&keys[2], |_| panic!()), None);
        cache.clear();
        assert_eq!(cache.resolve(&keys[2], |_| d), d);
    }
}
