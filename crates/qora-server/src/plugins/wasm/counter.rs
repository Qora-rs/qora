use anyhow::{ensure, Context};
use http::HeaderName;
use serde::Deserialize;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    header: String,
    group: Option<String>,
    ttl_secs: u64,
    max_keys: usize,
}

type Key = (String, Vec<u8>);
type Entries = HashMap<Key, (Instant, u64)>;
pub struct Counter {
    pub header: HeaderName,
    grouped: bool,
    ttl: Duration,
    capacity: usize,
    entries: Mutex<Entries>,
}
#[derive(Default)]
pub struct Groups(HashMap<(String, String), Weak<Counter>>);

impl Groups {
    pub fn bind(&mut self, hash: String, opts: Options) -> anyhow::Result<Arc<Counter>> {
        ensure!(
            (1..=86400).contains(&opts.ttl_secs) && (1..=4096).contains(&opts.max_keys),
            "invalid counter bounds"
        );
        let counter = Arc::new(Counter {
            header: opts.header.parse()?,
            grouped: opts.group.is_some(),
            ttl: Duration::from_secs(opts.ttl_secs),
            capacity: opts.max_keys,
            entries: Mutex::default(),
        });
        if let Some(group) = opts.group {
            ensure!(!group.is_empty() && group.len() <= 128, "invalid group");
            let key = (hash, group);
            if let Some(existing) = self.0.get(&key).and_then(Weak::upgrade) {
                ensure!(
                    existing.header == counter.header
                        && existing.ttl == counter.ttl
                        && existing.capacity == counter.capacity,
                    "conflicting group settings"
                );
                return Ok(existing);
            }
            self.0.retain(|_, v| v.strong_count() > 0);
            self.0.insert(key, Arc::downgrade(&counter));
        }
        Ok(counter)
    }
}
impl Counter {
    pub fn increment(&self, route: Option<&str>, value: &[u8]) -> anyhow::Result<u64> {
        ensure!(value.len() <= 128, "counter key too long");
        let scope = if self.grouped {
            ""
        } else {
            route.context("missing counter route")?
        };
        let key = (scope.to_owned(), value.to_vec());
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if map.len() >= self.capacity && !map.contains_key(&key) {
            map.retain(|_, (until, _)| *until > now);
            ensure!(map.len() < self.capacity, "counter full");
        }
        let entry = map.entry(key).or_insert((now, 0));
        if entry.0 <= now {
            *entry = (now + self.ttl, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        Ok(entry.1)
    }
}

#[test]
fn capacity_expiry_and_group_isolation() {
    let mut groups = Groups::default();
    let opts = || Options {
        header: "x-id".into(),
        group: Some("demo".into()),
        ttl_secs: 2,
        max_keys: 1,
    };
    let a = groups.bind("a".into(), opts()).unwrap();
    let b = groups.bind("a".into(), opts()).unwrap();
    let other = groups.bind("b".into(), opts()).unwrap();
    assert_eq!(a.increment(Some("/a"), b"1").unwrap(), 1);
    assert_eq!(b.increment(Some("/b"), b"1").unwrap(), 2);
    assert_eq!(other.increment(Some("/a"), b"1").unwrap(), 1);
    assert!(a.increment(None, b"2").is_err());
    a.entries.lock().unwrap().values_mut().next().unwrap().0 = Instant::now();
    assert_eq!(b.increment(None, b"2").unwrap(), 1);
    assert!(a.increment(None, &[0; 129]).is_err());
}
