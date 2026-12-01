//! Compiled path matcher: exact hash map plus a byte radix tree for prefixes.
//!
//! Paths are matched after the query string has been stripped by the caller
//! (both front-ends use `Uri::path()`). Matching does not allocate and does not
//! parse the path per request.

use std::collections::HashMap;
use std::sync::Arc;

use crate::config::MatchKind;
use crate::route::CompiledRoute;

#[derive(Debug)]
struct Child {
    first: u8,
    index: u32,
}

#[derive(Debug)]
struct Node<T> {
    label: Box<[u8]>,
    children: Vec<Child>,
    value: Option<T>,
}

/// Byte radix tree of path prefixes.
#[derive(Debug)]
pub(super) struct PrefixTrie<T> {
    nodes: Vec<Node<T>>,
}

impl<T> Default for PrefixTrie<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> PrefixTrie<T> {
    fn new() -> Self {
        Self {
            nodes: vec![Node {
                label: Box::default(),
                children: Vec::new(),
                value: None,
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

    fn add_child(&mut self, node: usize, path: &[u8], value: T) {
        debug_assert!(!path.is_empty());
        let index = self.nodes.len() as u32;
        self.nodes.push(Node {
            label: path.to_vec().into_boxed_slice(),
            children: Vec::new(),
            value: Some(value),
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
        let value = self.nodes[node].value.take();
        let suffix = old_label[common..].to_vec().into_boxed_slice();
        let index = self.nodes.len() as u32;
        self.nodes.push(Node {
            label: suffix,
            children: old_children,
            value,
        });
        self.nodes[node].label = old_label[..common].to_vec().into_boxed_slice();
        self.nodes[node].children = vec![Child {
            first: self.nodes[index as usize].label[0],
            index,
        }];
    }

    /// Insert a normalized prefix. `/` maps to the root, whose route matches
    /// every path.
    pub(super) fn insert(&mut self, path: &str, value: T) {
        debug_assert!(path.starts_with('/'));
        if path == "/" {
            self.nodes[0].value = Some(value);
            return;
        }
        let mut rest = path.as_bytes();
        let mut node = 0usize;
        loop {
            let label = self.nodes[node].label.clone();
            let common = common_prefix(&label, rest);
            if common == label.len() {
                rest = &rest[common..];
                if rest.is_empty() {
                    self.nodes[node].value = Some(value);
                    return;
                }
                match self.find_child(node, rest[0]) {
                    Some(child) => {
                        node = child;
                    }
                    None => {
                        self.add_child(node, rest, value);
                        return;
                    }
                }
            } else {
                // The split only happens below the root; the root label is
                // empty so `common == label.len()` above always holds there.
                self.split(node, common);
                rest = &rest[common..];
                if rest.is_empty() {
                    self.nodes[node].value = Some(value);
                } else {
                    self.add_child(node, rest, value);
                }
                return;
            }
        }
    }

    #[inline]
    pub(super) fn visit_matches<'a>(&'a self, path: &str, mut visit: impl FnMut(&'a T)) {
        let bytes = path.as_bytes();
        let mut node = 0usize;
        let mut pos = 0usize;
        loop {
            let current = &self.nodes[node];
            if !bytes[pos..].starts_with(&current.label) {
                break;
            }
            pos += current.label.len();
            if let Some(value) = &current.value {
                if node == 0 || boundary_at(bytes, pos) {
                    visit(value);
                }
            }
            if pos == bytes.len() {
                break;
            }
            match self.find_child(node, bytes[pos]) {
                Some(child) => node = child,
                None => break,
            }
        }
    }

    #[inline]
    fn lookup(&self, path: &str) -> Option<&T> {
        let mut best = None;
        self.visit_matches(path, |value| best = Some(value));
        best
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
#[derive(Debug, Default)]
pub struct PathRouter {
    exact: HashMap<Box<str>, Arc<CompiledRoute>>,
    prefixes: PrefixTrie<Arc<CompiledRoute>>,
}

impl PathRouter {
    #[inline]
    pub fn lookup(&self, path: &str) -> Option<Arc<CompiledRoute>> {
        if let Some(route) = self.exact.get(path) {
            return Some(route.clone());
        }
        self.prefixes.lookup(path).cloned()
    }
}

/// Mutable builder used while compiling a configuration snapshot.
#[derive(Debug, Default)]
pub struct PathRouterBuilder {
    exact: HashMap<Box<str>, Arc<CompiledRoute>>,
    prefixes: PrefixTrie<Arc<CompiledRoute>>,
}

impl PathRouterBuilder {
    pub fn new() -> Self {
        Self {
            exact: HashMap::new(),
            prefixes: PrefixTrie::new(),
        }
    }

    pub fn insert(&mut self, path: &str, kind: MatchKind, route: Arc<CompiledRoute>) {
        match kind {
            MatchKind::Exact => {
                self.exact.insert(path.into(), route);
            }
            MatchKind::Prefix => self.prefixes.insert(path, route),
        }
    }

    pub fn build(self) -> PathRouter {
        PathRouter {
            exact: self.exact,
            prefixes: self.prefixes,
        }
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
                    healthy: true.into(),
                    cookie_id: "test".into(),
                    latency_us: 0.into(),
                }],
                false,
                None,
            ),
            strip_prefix: None,
            middlewares: Arc::from(Vec::new().into_boxed_slice()),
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
}
