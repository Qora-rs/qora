//! Compiled once per route. Native code is trusted; transport adapters also
//! enforce the declared wire capabilities before applying guest output.
use super::Middleware;
use crate::{HeaderView, HeaderViewMut};
use http::{HeaderName, HeaderValue};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Read {
    Method,
    Path,
    Ip,
    Protocol,
    Route,
    Headers,
    Origin,
    Status,
    Context,
    Config,
    Data,
    Counter,
    Body,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Write {
    Headers,
    Respond,
    Status,
    Rewrite,
    Reroute,
    Context,
    Body,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyMode {
    #[default]
    None,
    Buffered,
    Stream,
}

pub const MAX_BODY: usize = 1024 * 1024;
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Contract {
    pub reads: Vec<Read>,
    pub writes: Vec<Write>,
    pub body: BodyMode,
    pub limit: usize,
}
impl Default for Contract {
    fn default() -> Self {
        Self {
            reads: vec![],
            writes: vec![],
            body: BodyMode::None,
            limit: MAX_BODY,
        }
    }
}
impl Contract {
    pub fn new(reads: &[Read], writes: &[Write]) -> Self {
        Self {
            reads: reads.into(),
            writes: writes.into(),
            ..Self::default()
        }
    }
    pub fn validate(&self, request: bool) -> Result<(), String> {
        let body = self.body != BodyMode::None;
        if body != self.reads.contains(&Read::Body)
            || (!body && self.writes.contains(&Write::Body))
            || !(1..=MAX_BODY).contains(&self.limit)
        {
            return Err(
                "body requires reads: [body], buffered or stream mode and limit 1..=1048576".into(),
            );
        }
        if self.writes.iter().any(|w| match w {
            Write::Respond | Write::Rewrite | Write::Reroute | Write::Context => !request,
            Write::Status => request,
            _ => false,
        }) || self.reads.iter().any(|r| match r {
            Read::Method | Read::Path | Read::Ip | Read::Counter => !request,
            Read::Status | Read::Origin => request,
            _ => false,
        }) {
            return Err("invalid middleware field for phase".into());
        }
        Ok(())
    }
}

/// Native hooks borrow the original map. Denied writes never reach the
/// transport, including when a filter ignores the return value.
pub(super) struct Headers<'a> {
    inner: &'a mut dyn HeaderViewMut,
    read: bool,
    write: bool,
    pub denied: bool,
}
impl<'a> Headers<'a> {
    pub fn new(inner: &'a mut dyn HeaderViewMut, c: &Contract) -> Self {
        Self {
            inner,
            read: c.reads.contains(&Read::Headers) || c.reads.contains(&Read::Counter),
            write: c.writes.contains(&Write::Headers),
            denied: false,
        }
    }
}
impl HeaderView for Headers<'_> {
    fn header(&self, name: &str) -> Option<&HeaderValue> {
        if self.read {
            self.inner.header(name)
        } else {
            None
        }
    }
}
impl HeaderViewMut for Headers<'_> {
    fn set_header(&mut self, name: HeaderName, value: HeaderValue) -> Option<HeaderValue> {
        if !self.write {
            self.denied = true;
            return None;
        }
        let old = self.inner.set_header(name, value);
        if self.read {
            old
        } else {
            None
        }
    }
    fn remove_header(&mut self, name: &str) {
        if self.write {
            self.inner.remove_header(name);
        } else {
            self.denied = true;
        }
    }
}

#[derive(Default)]
pub struct PhasePlan {
    pub hooks: Vec<(usize, Contract)>,
    pub bodies: Vec<(usize, bool)>,
    pub mode: BodyMode,
    pub limit: usize,
}

#[derive(Default)]
pub struct Plan {
    pub path: bool,
    pub method: bool,
    pub reroute: bool,
    pub request: PhasePlan,
    pub response: PhasePlan,
    pub origin: bool,
    pub route: bool,
}
impl Plan {
    pub fn compile(chain: &[Arc<dyn Middleware>]) -> Result<Self, String> {
        let mut plan = Plan::default();
        for (i, mw) in chain.iter().enumerate() {
            for (request, phase) in [(true, &mut plan.request), (false, &mut plan.response)] {
                let Some(c) = mw.contract(request) else {
                    continue;
                };
                c.validate(request)
                    .map_err(|e| format!("{}: {e}", mw.name()))?;
                plan.origin |= c.reads.contains(&Read::Origin);
                plan.method |=
                    c.reads.contains(&Read::Method) || c.writes.contains(&Write::Respond);
                plan.path |= c.reads.contains(&Read::Path);
                plan.reroute |= c.writes.contains(&Write::Reroute);
                plan.route |= c.reads.contains(&Read::Route) || c.reads.contains(&Read::Counter);
                if c.body != BodyMode::None {
                    if phase.mode != BodyMode::None && phase.mode != c.body {
                        return Err("cannot mix buffered and streaming filters in one phase".into());
                    }
                    phase.mode = c.body;
                    phase.limit = if phase.limit == 0 {
                        c.limit
                    } else {
                        phase.limit.min(c.limit)
                    };
                    phase.bodies.push((i, c.writes.contains(&Write::Body)));
                }
                if c.reads.iter().any(|r| *r != Read::Body)
                    || c.writes.iter().any(|w| *w != Write::Body)
                {
                    phase.hooks.push((i, c));
                }
            }
        }
        Ok(plan)
    }
    pub fn has_body(&self) -> bool {
        self.request.mode != BodyMode::None || self.response.mode != BodyMode::None
    }
}
