//! One bounded counter for requests carrying x-plan: trial.
use qora_core::middleware::v1::*;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

#[derive(Default)]
struct Trial(AtomicU64);

impl Middleware for Trial {
    fn name(&self) -> &'static str {
        "trial"
    }
    fn contract(&self, request: bool) -> Option<Contract> {
        request.then(|| Contract::new(&[Read::Headers], &[Write::Headers, Write::Respond]))
    }
    fn on_request(&self, req: &mut RequestView<'_>) -> Decision {
        if req.headers.header("x-plan").is_some_and(|v| v == "trial") {
            let count = self.0.fetch_add(1, Ordering::Relaxed);
            if count >= 3 {
                return Decision::Respond(ImmediateResponse::new(
                    http::StatusCode::TOO_MANY_REQUESTS,
                ));
            }
            req.headers.set_header(
                http::HeaderName::from_static("x-trial-use"),
                (count + 1).into(),
            );
        }
        Decision::Continue
    }
}

pub fn register(registry: &mut MiddlewareRegistry) {
    registry.register("trial", Box::new(|_| Ok(Arc::new(Trial::default()))));
}
