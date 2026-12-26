//! Compiled path matcher: direct comparison, flat radix tree or hash table.
//!
//! Paths are matched after the query string has been stripped by the caller
//! (both front-ends use `Uri::path()`). Matching does not allocate and does not
//! parse the path per request.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;

use crate::config::MatchKind;
use crate::route::CompiledRoute;

const NO_ID: u32 = u32::MAX;
const LINEAR_EDGE_LIMIT: usize = 16;

#[derive(Debug)]
struct Child {
    first: u8,
    index: u32,
}

#[derive(Debug)]
struct BuildNode {
    label: Box<[u8]>,
    children: Vec<Child>,
    exact: u32,
    prefix: u32,
}

/// Shared immutable radix tree used by ordinary and conditional path indexes.
/// Labels and child edges live in contiguous arenas; a node stores only
/// offsets and route/bucket ids. Child first bytes and target indices are
/// parallel arrays, avoiding the padding of a `(u8, u32)` struct.
#[derive(Debug)]
pub(super) struct FlatTrie {
    nodes: Box<[FlatNode]>,
    labels: Box<[u8]>,
    edge_bytes: Box<[u8]>,
    edge_targets: Box<[u32]>,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct FlatNode {
    label_start: u32,
    label_len: u32,
    edge_start: u32,
    edge_count: u32,
    exact: u32,
    prefix: u32,
}

impl FlatTrie {
    #[inline]
    fn child(&self, node: &FlatNode, byte: u8) -> u32 {
        let start = node.edge_start as usize;
        let count = node.edge_count as usize;
        if count == 0 {
            return NO_ID;
        }
        let keys = &self.edge_bytes[start..start + count];
        let offset = if count <= LINEAR_EDGE_LIMIT {
            let mut index = 0;
            loop {
                if index == count {
                    return NO_ID;
                }
                if keys[index] == byte {
                    break index;
                }
                index += 1;
            }
        } else {
            match keys.binary_search(&byte) {
                Ok(index) => index,
                Err(_) => return NO_ID,
            }
        };
        self.edge_targets[start + offset]
    }

    /// Resolve an exact path first, otherwise the longest matching prefix.
    #[inline]
    pub(super) fn lookup_route(&self, path: &str) -> Option<u32> {
        // Traversal visits shorter prefixes first and the exact match last.
        let mut best = None;
        self.visit_buckets(path, |id| best = Some(id));
        best
    }

    /// Visit every exact or prefix bucket matching `path`.
    #[inline]
    pub(super) fn visit_buckets(&self, path: &str, mut visit: impl FnMut(u32)) {
        let bytes = path.as_bytes();
        let mut node_id = 0usize;
        let mut pos = 0usize;
        loop {
            let node = &self.nodes[node_id];
            let start = node.label_start as usize;
            let end = start + node.label_len as usize;
            let label = &self.labels[start..end];
            if !bytes[pos..].starts_with(label) {
                break;
            }
            pos += label.len();
            if node.prefix != NO_ID && (node_id == 0 || boundary_at(bytes, pos)) {
                visit(node.prefix);
            }
            if pos == bytes.len() {
                if node.exact != NO_ID {
                    visit(node.exact);
                }
                break;
            }
            let child = self.child(node, bytes[pos]);
            if child == NO_ID {
                break;
            }
            node_id = child as usize;
        }
    }
}

/// Mutable radix-tree builder, frozen into a [`FlatTrie`] after compilation.
#[derive(Debug)]
pub(super) struct TrieBuilder {
    nodes: Vec<BuildNode>,
}

impl Default for TrieBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl TrieBuilder {
    pub(super) fn new() -> Self {
        Self {
            nodes: vec![BuildNode {
                label: Box::default(),
                children: Vec::new(),
                exact: NO_ID,
                prefix: NO_ID,
            }],
        }
    }

    fn find_child(&self, node: usize, first: u8) -> Option<usize> {
        let children = &self.nodes[node].children;
        children
            .binary_search_by_key(&first, |child| child.first)
            .ok()
            .map(|idx| children[idx].index as usize)
    }

    fn add_child(&mut self, node: usize, path: &[u8], kind: MatchKind, id: u32) {
        debug_assert!(!path.is_empty());
        let index = self.nodes.len() as u32;
        let mut exact = NO_ID;
        let mut prefix = NO_ID;
        match kind {
            MatchKind::Exact => exact = id,
            MatchKind::Prefix => prefix = id,
        }
        self.nodes.push(BuildNode {
            label: path.to_vec().into_boxed_slice(),
            children: Vec::new(),
            exact,
            prefix,
        });
        let children = &mut self.nodes[node].children;
        let pos = children
            .binary_search_by_key(&path[0], |child| child.first)
            .unwrap_or_else(|pos| pos);
        children.insert(
            pos,
            Child {
                first: path[0],
                index,
            },
        );
    }

    fn split(&mut self, node: usize, common: usize) {
        let old_label = std::mem::take(&mut self.nodes[node].label);
        let old_children = std::mem::take(&mut self.nodes[node].children);
        let exact = std::mem::replace(&mut self.nodes[node].exact, NO_ID);
        let prefix = std::mem::replace(&mut self.nodes[node].prefix, NO_ID);
        let suffix = old_label[common..].to_vec().into_boxed_slice();
        let index = self.nodes.len() as u32;
        let first = suffix[0];
        self.nodes.push(BuildNode {
            label: suffix,
            children: old_children,
            exact,
            prefix,
        });
        self.nodes[node].label = old_label[..common].to_vec().into_boxed_slice();
        self.nodes[node].children = vec![Child { first, index }];
    }

    /// Only the `/` prefix maps to the empty root, where it matches
    /// every path.
    pub(super) fn insert(&mut self, path: &str, kind: MatchKind, id: u32) {
        debug_assert!(path.starts_with('/'));
        if path == "/" && kind == MatchKind::Prefix {
            self.nodes[0].prefix = id;
            return;
        }
        let mut rest = path.as_bytes();
        let mut node = 0usize;
        loop {
            let label = &self.nodes[node].label;
            let common = common_prefix(label, rest);
            if common == label.len() {
                rest = &rest[common..];
                if rest.is_empty() {
                    match kind {
                        MatchKind::Exact => self.nodes[node].exact = id,
                        MatchKind::Prefix => self.nodes[node].prefix = id,
                    }
                    return;
                }
                match self.find_child(node, rest[0]) {
                    Some(child) => node = child,
                    None => {
                        self.add_child(node, rest, kind, id);
                        return;
                    }
                }
            } else {
                // The split only happens below the root; the root label is
                // empty so `common == label.len()` above always holds there.
                self.split(node, common);
                rest = &rest[common..];
                if rest.is_empty() {
                    match kind {
                        MatchKind::Exact => self.nodes[node].exact = id,
                        MatchKind::Prefix => self.nodes[node].prefix = id,
                    }
                } else {
                    self.add_child(node, rest, kind, id);
                }
                return;
            }
        }
    }

    pub(super) fn freeze(self) -> FlatTrie {
        let mut nodes = Vec::with_capacity(self.nodes.len());
        let mut labels = Vec::new();
        let mut edge_bytes = Vec::new();
        let mut edge_targets = Vec::new();
        for node in self.nodes {
            let label_start = u32::try_from(labels.len()).expect("route label arena too large");
            let label_len = u32::try_from(node.label.len()).expect("route label too long");
            labels.extend_from_slice(&node.label);
            let edge_start = u32::try_from(edge_bytes.len()).expect("route edge arena too large");
            let edge_count = u32::try_from(node.children.len()).expect("too many route edges");
            for child in node.children {
                edge_bytes.push(child.first);
                edge_targets.push(child.index);
            }
            nodes.push(FlatNode {
                label_start,
                label_len,
                edge_start,
                edge_count,
                exact: node.exact,
                prefix: node.prefix,
            });
        }
        FlatTrie {
            nodes: nodes.into_boxed_slice(),
            labels: labels.into_boxed_slice(),
            edge_bytes: edge_bytes.into_boxed_slice(),
            edge_targets: edge_targets.into_boxed_slice(),
        }
    }
}

const INLINE_KEY: usize = 16;
const ENTRY_MASK: u32 = 0x00FF_FFFF;

/// Frozen open-addressed path index. Each `u32` slot packs an 8-bit
/// fingerprint and a 24-bit entry index, so an empty slot is zero and a probe
/// touches one slot cache line instead of separate tag/index arrays.
/// Short keys are inlined into a 32-byte aligned entry; longer keys spill to a
/// shared byte arena.
#[derive(Debug)]
pub(super) struct HashIndex {
    slots: Box<[u32]>,
    entries: Box<[HashEntry]>,
    keys: Box<[u8]>,
    key_lengths: Box<[u64]>,
    /// Distinct non-root prefix lengths, longest first.
    prefix_lengths: Box<[usize]>,
    root: u32,
    seed: u64,
    mask: usize,
}

/// Slot selection only; a hit always requires a full key comparison.
#[inline]
fn hash_path(bytes: &[u8], seed: u64) -> u64 {
    let mut hash = seed.wrapping_add((bytes.len() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let (chunks, remainder) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_ne_bytes(*chunk);
        hash = (hash ^ word)
            .wrapping_mul(0x517C_C1B7_2722_0A95)
            .rotate_left(31);
    }
    if !remainder.is_empty() {
        let mut tail = [0u8; 8];
        tail[..remainder.len()].copy_from_slice(remainder);
        hash = (hash ^ u64::from_ne_bytes(tail))
            .wrapping_mul(0x517C_C1B7_2722_0A95)
            .rotate_left(31);
    }
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xC4CE_B9FE_1A85_EC53);
    hash ^ (hash >> 33)
}

#[repr(C, align(32))]
#[derive(Clone, Copy, Debug)]
struct HashEntry {
    exact: u32,
    prefix: u32,
    key_len: u32,
    key_offset: u32,
    inline: [u8; INLINE_KEY],
}

#[inline]
fn bit_contains(bits: &[u64], value: usize) -> bool {
    bits.get(value >> 6)
        .is_some_and(|word| word & (1u64 << (value & 63)) != 0)
}

fn set_bit(bits: &mut [u64], value: usize) {
    bits[value >> 6] |= 1u64 << (value & 63);
}

#[derive(Debug)]
pub(super) enum PathTable {
    Trie(FlatTrie),
    Hash(HashIndex),
}

impl PathTable {
    pub(super) fn build<'a>(
        paths: impl ExactSizeIterator<Item = (&'a str, MatchKind, u32)> + Clone,
    ) -> Self {
        // Bound repeated hashing on deep paths. A trie walks the input once.
        let mut lengths = Vec::new();
        let mut root = NO_ID;
        for (path, kind, id) in paths.clone() {
            if kind == MatchKind::Prefix {
                if path == "/" {
                    root = id;
                } else if !lengths.contains(&path.len()) {
                    lengths.push(path.len());
                    if lengths.len() > 32 {
                        break;
                    }
                }
            }
        }
        let limit = if lengths.is_empty() { 16 } else { 64 };
        if paths.len() <= limit || lengths.len() > 32 || paths.len() > ENTRY_MASK as usize + 1 {
            let mut trie = TrieBuilder::new();
            for (path, kind, id) in paths {
                trie.insert(path, kind, id);
            }
            return Self::Trie(trie.freeze());
        }
        lengths.sort_unstable_by(|a, b| b.cmp(a));
        let mut entries = HashMap::with_capacity(paths.len());
        for (path, kind, id) in paths {
            let pair = entries.entry(path.as_bytes()).or_insert((NO_ID, NO_ID));
            match kind {
                MatchKind::Exact => pair.0 = id,
                MatchKind::Prefix => pair.1 = id,
            }
        }
        Self::Hash(HashIndex::new(entries, lengths, root))
    }

    #[inline]
    pub(super) fn visit_buckets(&self, path: &str, visit: impl FnMut(u32)) {
        match self {
            Self::Trie(trie) => trie.visit_buckets(path, visit),
            Self::Hash(hash) => hash.visit_buckets(path, visit),
        }
    }
}

impl HashIndex {
    fn new(paths: HashMap<&[u8], (u32, u32)>, lengths: Vec<usize>, root: u32) -> Self {
        let seed = RandomState::new().hash_one(0x514f_5241_524f_5554u64);
        let slot_count = (paths.len() * 3 / 2 + 1).next_power_of_two();
        let mask = slot_count - 1;
        let mut slots = vec![0u32; slot_count];
        let mut entries = Vec::with_capacity(paths.len());
        let mut keys = Vec::new();
        let max_len = paths.keys().map(|key| key.len()).max().unwrap_or(0);
        let mut key_lengths = vec![0u64; max_len / 64 + 1];
        for (key, (exact, prefix)) in paths {
            let key_len = u32::try_from(key.len()).expect("route key too long");
            let hash = hash_path(key, seed);
            // Tag is never zero, so an occupied slot is never confused with
            // the empty sentinel even when the entry index is zero.
            let tag = ((hash >> 56) as u8).max(1);
            let entry_index = entries.len() as u32; // bounded by PathTable::build
            let mut position = (hash as usize) & mask;
            while slots[position] != 0 {
                position = (position + 1) & mask;
            }
            slots[position] = (u32::from(tag) << 24) | entry_index;
            let mut inline = [0u8; INLINE_KEY];
            let key_offset = if key.len() <= INLINE_KEY {
                inline[..key.len()].copy_from_slice(key);
                0
            } else {
                let offset = u32::try_from(keys.len()).expect("route key arena too large");
                keys.extend_from_slice(key);
                offset
            };
            set_bit(&mut key_lengths, key.len());
            entries.push(HashEntry {
                exact,
                prefix,
                key_len,
                key_offset,
                inline,
            });
        }
        HashIndex {
            slots: slots.into_boxed_slice(),
            entries: entries.into_boxed_slice(),
            keys: keys.into_boxed_slice(),
            key_lengths: key_lengths.into_boxed_slice(),
            prefix_lengths: lengths.into_boxed_slice(),
            root,
            seed,
            mask,
        }
    }

    #[inline]
    fn get(&self, bytes: &[u8]) -> Option<(u32, u32)> {
        let hash = hash_path(bytes, self.seed);
        let tag = ((hash >> 56) as u8).max(1);
        let mut position = (hash as usize) & self.mask;
        loop {
            let found = self.slots[position];
            if found == 0 {
                return None;
            }
            if (found >> 24) as u8 == tag {
                let entry = &self.entries[(found & ENTRY_MASK) as usize];
                if entry.key_len as usize == bytes.len() {
                    let stored = if bytes.len() <= INLINE_KEY {
                        &entry.inline[..bytes.len()]
                    } else {
                        let start = entry.key_offset as usize;
                        &self.keys[start..start + bytes.len()]
                    };
                    if stored == bytes {
                        return Some((entry.exact, entry.prefix));
                    }
                }
            }
            position = (position + 1) & self.mask;
        }
    }

    #[inline]
    fn prefixes<'a>(&'a self, path: &'a [u8]) -> impl Iterator<Item = u32> + 'a {
        self.prefix_lengths
            .iter()
            .filter_map(move |&len| {
                if path.get(len) != Some(&b'/') {
                    return None;
                }
                let (_, prefix) = self.get(&path[..len])?;
                (prefix != NO_ID).then_some(prefix)
            })
            .chain((self.root != NO_ID && path != b"/").then_some(self.root))
    }

    #[inline]
    fn full(&self, path: &[u8]) -> Option<(u32, u32)> {
        bit_contains(&self.key_lengths, path.len())
            .then(|| self.get(path))
            .flatten()
    }

    #[inline]
    fn lookup_route(&self, path: &str) -> Option<u32> {
        let path = path.as_bytes();
        if let Some((exact, prefix)) = self.full(path) {
            return Some(if exact != NO_ID { exact } else { prefix });
        }
        self.prefixes(path).next()
    }

    #[inline]
    fn visit_buckets(&self, path: &str, mut visit: impl FnMut(u32)) {
        let path = path.as_bytes();
        if let Some((exact, prefix)) = self.full(path) {
            if exact != NO_ID {
                visit(exact);
            }
            if prefix != NO_ID {
                visit(prefix);
            }
        }
        self.prefixes(path).for_each(visit);
    }
}

#[inline]
fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    let max = a.len().min(b.len());
    let mut idx = 0;
    while idx < max && a[idx] == b[idx] {
        idx += 1;
    }
    idx
}

#[inline]
fn boundary_at(bytes: &[u8], pos: usize) -> bool {
    pos == bytes.len() || bytes[pos] == b'/'
}

/// Immutable per-host path matcher.
#[derive(Debug)]
pub struct PathRouter {
    index: PathIndex,
}

#[derive(Debug)]
enum PathIndex {
    Empty,
    SingleExact {
        path: Box<[u8]>,
        route: Arc<CompiledRoute>,
    },
    SinglePrefix {
        prefix: Box<[u8]>,
        route: Arc<CompiledRoute>,
    },
    Indexed {
        table: Box<PathTable>,
        routes: Box<[Arc<CompiledRoute>]>,
    },
}

impl Default for PathRouter {
    fn default() -> Self {
        Self {
            index: PathIndex::Empty,
        }
    }
}

impl PathRouter {
    #[inline]
    pub fn lookup(&self, path: &str) -> Option<Arc<CompiledRoute>> {
        match &self.index {
            PathIndex::Empty => None,
            PathIndex::SingleExact {
                path: expected,
                route,
            } => (expected.as_ref() == path.as_bytes()).then(|| route.clone()),
            PathIndex::SinglePrefix { prefix, route } => {
                let prefix = prefix.as_ref();
                let bytes = path.as_bytes();
                let matched = prefix == b"/"
                    || (bytes.starts_with(prefix) && boundary_at(bytes, prefix.len()));
                matched.then(|| route.clone())
            }
            PathIndex::Indexed { table, routes } => {
                let id = match table.as_ref() {
                    PathTable::Trie(trie) => trie.lookup_route(path),
                    PathTable::Hash(hash) => hash.lookup_route(path),
                }?;
                Some(routes[id as usize].clone())
            }
        }
    }
}

/// Delay index selection until all paths for this host are known.
#[derive(Debug, Default)]
pub struct PathRouterBuilder {
    paths: Vec<(Box<str>, MatchKind)>,
    routes: Vec<Arc<CompiledRoute>>,
}

impl PathRouterBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, path: &str, kind: MatchKind, route: Arc<CompiledRoute>) {
        self.paths.push((path.into(), kind));
        self.routes.push(route);
    }

    pub fn build(mut self) -> PathRouter {
        let index = match self.paths.len() {
            0 => PathIndex::Empty,
            1 => {
                let (path, kind) = self.paths.pop().unwrap();
                let path = path.into_boxed_bytes();
                let route = self.routes.pop().unwrap();
                match kind {
                    MatchKind::Exact => PathIndex::SingleExact { path, route },
                    MatchKind::Prefix => PathIndex::SinglePrefix {
                        prefix: path,
                        route,
                    },
                }
            }
            _ => {
                let paths = self.paths.iter().enumerate().map(|(id, (path, kind))| {
                    (
                        path.as_ref(),
                        *kind,
                        u32::try_from(id).expect("too many routes"),
                    )
                });
                PathIndex::Indexed {
                    table: Box::new(PathTable::build(paths)),
                    routes: self.routes.into_boxed_slice(),
                }
            }
        };
        PathRouter { index }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    use crate::route::upstream::{Endpoint, Upstream};

    fn route(id: &str) -> Arc<CompiledRoute> {
        Arc::new(CompiledRoute {
            id: Arc::from(id),
            origin: Arc::from("test"),
            upstream: Upstream::new(
                vec![Endpoint {
                    host: "127.0.0.1".into(),
                    port: 1,
                    authority: "127.0.0.1:1".into(),
                    uri_authority: "127.0.0.1:1".parse().unwrap(),
                    ip: Some("127.0.0.1".parse().unwrap()),
                    healthy: true.into(),
                    cookie_id: "test".into(),
                    latency_us: 0.into(),
                }],
                false,
                None,
            ),
            strip_prefix: None,
            middlewares: Arc::from(Vec::new().into_boxed_slice()),
            plan: Default::default(),
            compression: None,
            timeout: Duration::from_secs(1),
            health_check: None,
            rewrite: None,
            access: None,
            sticky_cookie: None,
            in_flight: None,
            circuit: None,
            pass_host_header: true,
        })
    }

    fn build(routes: &[(&str, MatchKind, &str)]) -> PathRouter {
        let mut builder = PathRouterBuilder::new();
        for (path, kind, id) in routes {
            builder.insert(path, *kind, route(id));
        }
        builder.build()
    }

    #[test]
    fn indexes_agree_on_root_boundaries_and_utf8() {
        for extra in [0, 70] {
            let mut paths = vec![
                ("/", MatchKind::Prefix, 0),
                ("/", MatchKind::Exact, 1),
                ("/a", MatchKind::Prefix, 2),
                ("/abc", MatchKind::Prefix, 3),
            ];
            let padding: Vec<_> = (0..extra).map(|i| format!("/p{i}")).collect();
            paths.extend(padding.iter().map(|p| (p.as_str(), MatchKind::Exact, 4)));
            let table = PathTable::build(paths.iter().copied());
            for (path, expected) in [
                ("/", &[0, 1][..]),
                ("//a", &[0]),
                ("/a//b", &[0, 2]),
                ("/a/é", &[0, 2]),
                ("/a%2Fb", &[0]),
                ("*", &[0]),
            ] {
                let mut ids = Vec::new();
                table.visit_buckets(path, |id| ids.push(id));
                ids.sort_unstable();
                assert_eq!(ids, expected, "{path}");
            }
        }
    }

    #[test]
    fn prefix_respects_segment_boundary() {
        let router = build(&[("/api", MatchKind::Prefix, "api")]);
        assert_eq!(router.lookup("/api").unwrap().id.as_ref(), "api");
        assert_eq!(router.lookup("/api/users").unwrap().id.as_ref(), "api");
        assert!(router.lookup("/apix").is_none());
        assert!(router.lookup("/").is_none());
    }

    #[test]
    fn longest_prefix_wins_and_root_is_fallback() {
        let router = build(&[
            ("/", MatchKind::Prefix, "root"),
            ("/api", MatchKind::Prefix, "api"),
            ("/api/v2", MatchKind::Prefix, "v2"),
        ]);
        assert_eq!(router.lookup("/").unwrap().id.as_ref(), "root");
        assert_eq!(router.lookup("/x/y").unwrap().id.as_ref(), "root");
        assert_eq!(router.lookup("/api/x").unwrap().id.as_ref(), "api");
        assert_eq!(router.lookup("/api/v2/x").unwrap().id.as_ref(), "v2");
        assert_eq!(router.lookup("/api/v2x").unwrap().id.as_ref(), "api");
    }

    #[test]
    fn exact_beats_prefix() {
        let router = build(&[
            ("/api", MatchKind::Prefix, "prefix"),
            ("/api", MatchKind::Exact, "exact"),
            ("/api/x", MatchKind::Exact, "exact-x"),
        ]);
        assert_eq!(router.lookup("/api").unwrap().id.as_ref(), "exact");
        assert_eq!(router.lookup("/api/x").unwrap().id.as_ref(), "exact-x");
        assert_eq!(router.lookup("/api/y").unwrap().id.as_ref(), "prefix");
    }

    #[test]
    fn insertion_is_order_independent() {
        let a = build(&[
            ("/a/b", MatchKind::Prefix, "ab"),
            ("/a", MatchKind::Prefix, "a"),
            ("/abc", MatchKind::Prefix, "abc"),
            ("/", MatchKind::Prefix, "root"),
        ]);
        let b = build(&[
            ("/", MatchKind::Prefix, "root"),
            ("/abc", MatchKind::Prefix, "abc"),
            ("/a", MatchKind::Prefix, "a"),
            ("/a/b", MatchKind::Prefix, "ab"),
        ]);
        for path in ["/", "/a", "/a/b", "/a/b/c", "/abc", "/abcd", "/z"] {
            assert_eq!(
                a.lookup(path).map(|r| r.id.to_string()),
                b.lookup(path).map(|r| r.id.to_string())
            );
        }
    }

    #[test]
    fn exact_only_many_routes_match_and_miss() {
        let mut builder = PathRouterBuilder::new();
        for index in 0..1000 {
            builder.insert(
                &format!("/p/{index:04}"),
                MatchKind::Exact,
                route(&format!("r{index}")),
            );
        }
        let router = builder.build();
        for index in 0..1000 {
            let found = router.lookup(&format!("/p/{index:04}")).unwrap();
            assert_eq!(found.id.as_ref(), format!("r{index}"));
        }
        assert!(router.lookup("/p/9999").is_none());
        assert!(router.lookup("/p/000").is_none());
        assert!(router.lookup("/p/00000").is_none());
    }

    #[test]
    fn hashed_exact_handles_misses_and_long_keys() {
        let mut builder = PathRouterBuilder::new();
        for index in 0..100 {
            builder.insert(
                &format!("/e/{index:04}"),
                MatchKind::Exact,
                route(&format!("e{index}")),
            );
        }
        let long = "/a/very/long/path/that/spills/into/the/key/arena";
        builder.insert(long, MatchKind::Exact, route("long"));
        let router = builder.build();
        for index in 0..100 {
            let path = format!("/e/{index:04}");
            assert_eq!(
                router.lookup(&path).unwrap().id.as_ref(),
                format!("e{index}")
            );
            assert!(router.lookup(&format!("/x/{index:04}")).is_none());
        }
        assert_eq!(router.lookup(long).unwrap().id.as_ref(), "long");
        assert!(router
            .lookup("/a/very/long/path/that/spills/into/the/key/arenX")
            .is_none());
    }

    #[test]
    fn hashed_prefix_uses_longest_boundary_match() {
        let mut builder = PathRouterBuilder::new();
        builder.insert("/", MatchKind::Prefix, route("root"));
        builder.insert("/api", MatchKind::Prefix, route("api"));
        builder.insert("/api/v2", MatchKind::Prefix, route("v2"));
        builder.insert(
            "/very/long/prefix/that/uses/the/key/arena",
            MatchKind::Prefix,
            route("long"),
        );
        for index in 0..100 {
            builder.insert(
                &format!("/p/{index:04}"),
                MatchKind::Prefix,
                route(&format!("p{index}")),
            );
        }
        let router = builder.build();
        assert_eq!(router.lookup("/api").unwrap().id.as_ref(), "api");
        assert_eq!(router.lookup("/api/").unwrap().id.as_ref(), "api");
        assert_eq!(router.lookup("/api/x").unwrap().id.as_ref(), "api");
        assert_eq!(router.lookup("/api/v2/x").unwrap().id.as_ref(), "v2");
        assert_eq!(router.lookup("/apix").unwrap().id.as_ref(), "root");
        assert_eq!(router.lookup("/").unwrap().id.as_ref(), "root");
        assert_eq!(
            router
                .lookup("/very/long/prefix/that/uses/the/key/arena/x")
                .unwrap()
                .id
                .as_ref(),
            "long"
        );
        for index in 0..100 {
            let path = format!("/p/{index:04}/item");
            assert_eq!(
                router.lookup(&path).unwrap().id.as_ref(),
                format!("p{index}")
            );
        }
        assert_eq!(router.lookup("/p/9999/item").unwrap().id.as_ref(), "root");
        assert_eq!(router.lookup("/none/item").unwrap().id.as_ref(), "root");
    }

    #[test]
    fn hashed_mixed_index_prefers_exact_over_prefix() {
        let mut builder = PathRouterBuilder::new();
        builder.insert("/", MatchKind::Prefix, route("root"));
        builder.insert("/api", MatchKind::Prefix, route("prefix"));
        builder.insert("/api", MatchKind::Exact, route("exact"));
        for index in 0..100 {
            builder.insert(
                &format!("/p/{index:04}"),
                MatchKind::Prefix,
                route(&format!("p{index}")),
            );
        }
        let router = builder.build();
        assert_eq!(router.lookup("/api").unwrap().id.as_ref(), "exact");
        assert_eq!(router.lookup("/api/x").unwrap().id.as_ref(), "prefix");
        assert_eq!(router.lookup("/").unwrap().id.as_ref(), "root");
        assert_eq!(router.lookup("/missing").unwrap().id.as_ref(), "root");
    }
}
