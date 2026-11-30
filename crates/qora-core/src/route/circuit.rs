use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config::CircuitBreakerSpec;

#[derive(Debug)]
pub struct CircuitBreaker {
    threshold: u32,
    cooldown: Duration,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    failures: u32,
    reopen_at: Option<Instant>,
    probing: bool,
    generation: u64,
}

impl CircuitBreaker {
    pub(super) fn new(spec: &CircuitBreakerSpec) -> Self {
        Self {
            threshold: spec.consecutive_failures,
            cooldown: Duration::from_millis(spec.open_ms),
            state: Mutex::new(State::default()),
        }
    }

    pub fn try_request(self: &Arc<Self>) -> Option<CircuitRequest> {
        let mut state = self.state.lock().expect("circuit state");
        if state.probing || state.reopen_at.is_some_and(|until| Instant::now() < until) {
            return None;
        }
        let probe = state.reopen_at.is_some();
        state.probing = probe;
        Some(CircuitRequest {
            circuit: self.clone(),
            probe,
            generation: state.generation,
        })
    }
}

pub struct CircuitRequest {
    circuit: Arc<CircuitBreaker>,
    probe: bool,
    generation: u64,
}

impl CircuitRequest {
    pub fn complete(self, success: bool) {
        let mut state = self.circuit.state.lock().expect("circuit state");
        if state.generation != self.generation {
            return;
        }
        if success {
            state.failures = 0;
            state.reopen_at = None;
        } else {
            state.failures = state.failures.saturating_add(1);
            if self.probe || state.failures >= self.circuit.threshold {
                state.reopen_at = Some(Instant::now() + self.circuit.cooldown);
                state.generation = state.generation.wrapping_add(1);
            }
        }
        if self.probe {
            state.probing = false;
        }
    }
}

impl Drop for CircuitRequest {
    fn drop(&mut self) {
        if self.probe {
            let mut state = self.circuit.state.lock().expect("circuit state");
            if state.generation == self.generation {
                state.probing = false;
            }
        }
    }
}
