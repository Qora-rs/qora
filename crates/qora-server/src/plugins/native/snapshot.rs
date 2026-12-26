use super::super::Phase;
use http::{HeaderName, HeaderValue};
use qora_core::middleware::v1::*;
use std::sync::Arc;

pub(in crate::plugins) struct SnapshotHeader {
    pub header: HeaderName,
    pub phase: Phase,
    pub data: Arc<Snapshot<HeaderValue>>,
}

impl Middleware for SnapshotHeader {
    fn contract(&self, request: bool) -> Option<Contract> {
        match (self.phase, request) {
            (Phase::Response, true) | (Phase::Request, false) => None,
            (Phase::Both, true) => Some(Contract::new(&[], &[Write::Headers, Write::Context])),
            (Phase::Both, false) => Some(Contract::new(&[Read::Context], &[Write::Headers])),
            _ => Some(Contract::new(&[], &[Write::Headers])),
        }
    }
    fn name(&self) -> &'static str {
        "snapshot_header"
    }
    fn request<'a>(
        &'a self,
        req: &'a mut RequestView<'_>,
        ctx: &'a mut Context,
    ) -> Hook<'a, Decision> {
        let value = self.data.load();
        req.headers
            .set_header(self.header.clone(), (*value).clone());
        if self.phase == Phase::Both {
            ctx.set(value);
        }
        Hook::Ready(Decision::Continue)
    }
    fn response<'a>(
        &'a self,
        resp: &'a mut ResponseView<'_>,
        ctx: &'a mut Context,
    ) -> Hook<'a, Result<(), MiddlewareError>> {
        let value = ctx
            .get::<Arc<HeaderValue>>()
            .cloned()
            .unwrap_or_else(|| self.data.load());
        resp.headers
            .set_header(self.header.clone(), (*value).clone());
        Hook::Ready(Ok(()))
    }
}
