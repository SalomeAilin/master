use std::{
    hash::{BuildHasher, Hash, RandomState},
    rc::Rc,
};

const END: u32 = u32::MAX;

struct Entry<K: ?Sized, V> {
    key: Rc<K>,
    value: V,
    older: u32,
    newer: u32,
    chain: u32,
}

pub(crate) struct Lru<K: ?Sized, V> {
    hash: RandomState,
    buckets: Vec<u32>,
    entries: Vec<Entry<K, V>>,
    first: u32,
    last: u32,
}

impl<K: ?Sized, V> Default for Lru<K, V> {
    fn default() -> Self {
        Self {
            hash: RandomState::new(),
            buckets: Vec::new(),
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

    fn bucket(&self, key: &K) -> usize {
        self.hash.hash_one(key) as usize & (self.buckets.len() - 1)
    }

    fn reindex(&mut self, size: usize) {
        let mut buckets = vec![END; size];
        for (i, e) in self.entries.iter_mut().enumerate() {
            let bucket = self.hash.hash_one(e.key.as_ref()) as usize & (size - 1);
            e.chain = std::mem::replace(&mut buckets[bucket], i as u32);
        }
        self.buckets = buckets;
    }

    fn find(&self, key: &K) -> Option<u32> {
        if self.last == END {
            return None;
        }
        if self.entries[self.last as usize].key.as_ref() == key {
            return Some(self.last);
        }
        let mut i = self.buckets[self.bucket(key)];
        while i != END {
            let e = &self.entries[i as usize];
            if e.key.as_ref() == key {
                return Some(i);
            }
            i = e.chain;
        }
        None
    }

    pub fn peek(&self, key: &K) -> Option<&V> {
        Some(&self.entries[self.find(key)? as usize].value)
    }

    pub fn oldest(&self) -> Option<&Rc<K>> {
        self.entries.get(self.first as usize).map(|e| &e.key)
    }

    pub fn expire_oldest(&mut self, expired: impl FnOnce(&V) -> bool) -> bool {
        if let Some(e) = self.entries.get(self.first as usize)
            && expired(&e.value)
        {
            self.remove_at(self.first);
            return true;
        }
        false
    }

    fn link(&mut self, older: u32, newer: u32) {
        if older == END {
            self.first = newer;
        } else {
            self.entries[older as usize].newer = newer;
        }
        if newer == END {
            self.last = older;
        } else {
            self.entries[newer as usize].older = older;
        }
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let i = self.find(key)?;
        if i != self.last {
            let item = &self.entries[i as usize];
            self.link(item.older, item.newer);
            self.link(self.last, i);
            self.link(i, END);
        }
        Some(&mut self.entries[i as usize].value)
    }

    pub fn insert_new(&mut self, key: Rc<K>, value: V) -> &mut V {
        let i = self.entries.len();
        assert!(i < END as usize);
        assert!(self.find(&key).is_none());
        if i == self.buckets.len() {
            self.reindex((i * 2).max(8));
        }
        let bucket = self.bucket(&key);
        let chain = std::mem::replace(&mut self.buckets[bucket], i as u32);
        self.entries.push(Entry {
            key,
            value,
            older: self.last,
            newer: END,
            chain,
        });
        self.link(self.last, i as u32);
        self.last = i as u32;
        &mut self.entries[i].value
    }

    fn redirect(&mut self, from: u32, to: u32) {
        let bucket = self.bucket(&self.entries[from as usize].key);
        let mut at = self.buckets[bucket];
        if at == from {
            self.buckets[bucket] = to;
            return;
        }
        while self.entries[at as usize].chain != from {
            at = self.entries[at as usize].chain;
        }
        self.entries[at as usize].chain = to;
    }

    pub fn remove(&mut self, key: &K) -> Option<(Rc<K>, V)> {
        Some(self.remove_at(self.find(key)?))
    }

    fn remove_at(&mut self, i: u32) -> (Rc<K>, V) {
        let item = &self.entries[i as usize];
        let chain = item.chain;
        self.link(item.older, item.newer);
        self.redirect(i, chain);
        let tail = (self.entries.len() - 1) as u32;
        if i != tail {
            self.redirect(tail, i);
        }
        let removed = self.entries.swap_remove(i as usize);
        if let Some(moved) = self.entries.get(i as usize) {
            let (older, newer) = (moved.older, moved.newer);
            self.link(older, i);
            self.link(i, newer);
        }
        if self.entries.is_empty() && self.buckets.len() > 64 {
            *self = Self::default();
        } else if self.buckets.len() >= 512 && self.len() <= self.buckets.len() / 8 {
            let target = (self.len() * 2).max(128).next_power_of_two();
            self.entries.shrink_to(target);
            self.reindex(target);
        }
        (removed.key, removed.value)
    }

    #[cfg(test)]
    pub fn indexed(&self) -> usize {
        let mut count = 0;
        for &head in &self.buckets {
            let mut i = head;
            while i != END {
                count += 1;
                assert!(count <= self.entries.len());
                i = self.entries[i as usize].chain;
            }
        }
        count
    }

    #[cfg(test)]
    pub fn capacity(&self) -> usize {
        self.buckets.len().max(self.entries.capacity())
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
                let e = &cache.entries[i as usize];
                assert_eq!((*e.key, e.value, e.older), (k, v, prev));
                assert_eq!(cache.find(&k), Some(i));
                prev = i;
                i = e.newer;
            }
            assert_eq!((prev, i), (cache.last, END));
        }
    }

    #[test]
    fn colliding_keys_survive_moves_eviction_and_resize() {
        #[derive(PartialEq, Eq)]
        struct Key(u32);
        impl Hash for Key {
            fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
                0u8.hash(h);
            }
        }
        let mut cache = Lru::default();
        for i in 0..512 {
            cache.insert_new(Rc::new(Key(i)), i);
        }
        for i in (0..512).step_by(2) {
            assert_eq!(cache.get_mut(&Key(i)).copied(), Some(i));
        }
        for i in (1..512).step_by(2).chain((0..512).step_by(2)) {
            assert_eq!(cache.peek(&Key(510)), Some(&510));
            assert_eq!(cache.oldest().unwrap().0, i);
            assert!(cache.expire_oldest(|value| *value == i));
            assert_eq!(cache.peek(&Key(i)), None);
            assert_eq!(cache.indexed(), cache.len());
        }
        assert_eq!(cache.capacity(), 0);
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
