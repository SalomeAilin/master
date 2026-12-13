use std::{collections::HashMap, hash::Hash, rc::Rc};

const END: usize = usize::MAX;

struct Entry<K: ?Sized, V> {
    key: Rc<K>,
    value: V,
    older: usize,
    newer: usize,
}

pub(crate) struct Lru<K: ?Sized, V> {
    index: HashMap<Rc<K>, usize>,
    entries: Vec<Entry<K, V>>,
    first: usize,
    last: usize,
}

impl<K: ?Sized, V> Default for Lru<K, V> {
    fn default() -> Self {
        Self {
            index: HashMap::new(),
            entries: Vec::new(),
            first: END,
            last: END,
        }
    }
}

impl<K: Eq + Hash + ?Sized, V> Lru<K, V> {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn oldest(&self) -> Option<&Rc<K>> {
        self.entries.get(self.first).map(|e| &e.key)
    }

    pub fn expire_oldest(&mut self, expired: impl FnOnce(&V) -> bool) -> bool {
        let Some(e) = self.entries.get(self.first).filter(|e| expired(&e.value)) else {
            return false;
        };
        let removed = self.remove(&e.key.clone()).is_some();
        let capacity = self.entries.capacity();
        if capacity >= 512 && self.entries.len() <= capacity / 8 {
            let target = (self.entries.len() * 2).max(128);
            self.entries.shrink_to(target);
            self.index.shrink_to(target);
        }
        removed
    }

    fn link(&mut self, older: usize, newer: usize) {
        if older == END {
            self.first = newer;
        } else {
            self.entries[older].newer = newer;
        }
        if newer == END {
            self.last = older;
        } else {
            self.entries[newer].older = older;
        }
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        if self.last != END && self.entries[self.last].key.as_ref() == key {
            return Some(&mut self.entries[self.last].value);
        }
        let i = *self.index.get(key)?;
        let item = &self.entries[i];
        self.link(item.older, item.newer);
        self.link(self.last, i);
        self.link(i, END);
        Some(&mut self.entries[i].value)
    }

    pub fn insert_new(&mut self, key: Rc<K>, value: V) -> &mut V {
        let i = self.entries.len();
        assert!(self.index.insert(key.clone(), i).is_none());
        self.entries.push(Entry {
            key,
            value,
            older: self.last,
            newer: END,
        });
        self.link(self.last, i);
        self.last = i;
        &mut self.entries[i].value
    }

    pub fn remove(&mut self, key: &K) -> Option<(Rc<K>, V)> {
        let i = self.index.remove(key)?;
        let item = &self.entries[i];
        self.link(item.older, item.newer);
        let removed = self.entries.swap_remove(i);
        if let Some(moved) = self.entries.get(i) {
            *self.index.get_mut(&moved.key).expect("indexed entry") = i;
            let (older, newer) = (moved.older, moved.newer);
            self.link(older, i);
            self.link(i, newer);
        }
        if self.entries.is_empty() && self.index.capacity() > 64 {
            *self = Self::default();
        }
        Some((removed.key, removed.value))
    }

    #[cfg(test)]
    pub fn indexed(&self) -> usize {
        self.index.len()
    }

    #[cfg(test)]
    pub fn capacity(&self) -> usize {
        self.index.capacity().max(self.entries.capacity())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn move_and_remove_match_a_reference_queue() {
        let mut cache = Lru::<u16, u32>::default();
        let mut order: Vec<(u16, u32)> = Vec::new();
        let mut state = 19u32;
        for step in 0..20_000 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let key = ((state >> 16) % 79) as u16;
            let pos = order.iter().position(|item| item.0 == key);
            if state & 3 == 0 {
                let got = cache.remove(&key).map(|(k, v)| (*k, v));
                assert_eq!(got, pos.map(|p| order.remove(p)));
            } else if let Some(i) = pos {
                let item = order.remove(i);
                assert_eq!(cache.get_mut(&key).copied(), Some(item.1));
                order.push(item);
            } else {
                assert!(cache.get_mut(&key).is_none());
                if order.len() == 47 {
                    let (k, v) = order.remove(0);
                    assert_eq!(cache.remove(&k).unwrap().1, v);
                }
                cache.insert_new(Rc::new(key), step);
                order.push((key, step));
            }
            assert_eq!(cache.len(), order.len());
            assert_eq!(cache.indexed(), order.len());
            let mut i = cache.first;
            let mut prev = END;
            for &(k, v) in &order {
                let e = &cache.entries[i];
                assert_eq!((*e.key, e.value, e.older), (k, v, prev));
                assert_eq!(cache.index[&k], i);
                prev = i;
                i = e.newer;
            }
            assert_eq!((prev, i), (cache.last, END));
        }
    }

    #[test]
    fn draining_a_burst_releases_both_tables() {
        let mut cache = Lru::<usize, usize>::default();
        for i in 0..1024 {
            cache.insert_new(Rc::new(i), i);
        }
        for i in 0..1024 {
            assert_eq!(cache.oldest().map(|key| **key), Some(i));
            assert_eq!(cache.remove(&i).unwrap().1, i);
        }
        assert!(cache.oldest().is_none());
        assert_eq!(cache.capacity(), 0);
        cache.insert_new(Rc::new(7), 42);
        assert_eq!(cache.get_mut(&7).copied(), Some(42));
    }
}
