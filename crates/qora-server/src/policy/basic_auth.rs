//! Process-wide bcrypt admission and successful credential cache.
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use qora_core::config::BasicAuthConfig;
use ring::{hmac, rand::SystemRandom};
use tokio::sync::{watch, Semaphore};

type Key = [u8; 32];

#[derive(Default)]
struct State {
    pending: HashMap<Key, watch::Receiver<bool>>,
    cached: HashSet<Key>,
    // Fixed TTL, so insertion order is also expiry order.
    order: VecDeque<(Instant, Key)>,
    hits: u64,
    misses: u64,
    joined: u64,
    rejected: u64,
    checks: u64,
    elapsed: Duration,
}

pub struct BasicAuth {
    secret: hmac::Key,
    config: BasicAuthConfig,
    workers: Arc<Semaphore>,
    queue: Arc<Semaphore>,
    state: Mutex<State>,
}

impl BasicAuth {
    pub fn new(config: &BasicAuthConfig) -> anyhow::Result<Arc<Self>> {
        let workers = if config.workers == 0 {
            std::thread::available_parallelism().map_or(1, usize::from)
        } else {
            config.workers
        };
        Ok(Arc::new(Self {
            secret: hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
                .map_err(|_| anyhow::anyhow!("could not generate Basic Auth cache key"))?,
            config: config.clone(),
            workers: Arc::new(Semaphore::new(workers)),
            queue: Arc::new(Semaphore::new(config.queue_size)),
            state: Mutex::default(),
        }))
    }

    // The current user lookup happens before this call. Including the loaded
    // hash prevents a cached or in-flight success surviving password rotation.
    fn key(&self, user: &str, password: &[u8], hash: &str) -> Key {
        let mut mac = hmac::Context::with_key(&self.secret);
        for field in [user.as_bytes(), password, hash.as_bytes()] {
            mac.update(&field.len().to_be_bytes());
            mac.update(field);
        }
        mac.sign().as_ref().try_into().expect("SHA-256 length")
    }

    /// None means admission failed or the job stopped without a verdict.
    pub async fn verify(
        self: &Arc<Self>,
        user: &str,
        password: Vec<u8>,
        hash: &str,
    ) -> Option<bool> {
        let password = zeroize::Zeroizing::new(password);
        let key = self.key(user, &password, hash);
        let (mut result, _waiting) = {
            let mut state = self.state.lock().unwrap();
            let ttl = Duration::from_secs(self.config.cache_ttl_secs);
            while state.order.front().is_some_and(|(t, _)| t.elapsed() >= ttl) {
                let (_, old) = state.order.pop_front().unwrap();
                state.cached.remove(&old);
            }
            if state.cached.contains(&key) {
                state.hits += 1;
                return Some(true);
            }
            state.misses += 1;
            if let Some(rx) = state.pending.get(&key).cloned() {
                let Ok(slot) = self.queue.clone().try_acquire_owned() else {
                    state.rejected += 1;
                    return None;
                };
                state.joined += 1;
                drop(password);
                (rx, Some(slot))
            } else {
                let worker = self.workers.clone().try_acquire_owned().ok();
                let queued = if worker.is_none() {
                    let Ok(slot) = self.queue.clone().try_acquire_owned() else {
                        state.rejected += 1;
                        return None;
                    };
                    Some(slot)
                } else {
                    None
                };
                let (tx, rx) = watch::channel(false);
                state.pending.insert(key, rx.clone());
                drop(state);
                let job = Job {
                    pool: self.clone(),
                    key,
                    tx,
                    finished: false,
                };
                let hash = hash.to_owned();
                // The first HTTP request can disconnect while others still need the result.
                tokio::spawn(async move {
                    let permit = match worker {
                        Some(worker) => worker,
                        None => {
                            let timeout = Duration::from_millis(job.pool.config.queue_timeout_ms);
                            let acquire = job.pool.workers.clone().acquire_owned();
                            let Ok(Ok(worker)) = tokio::time::timeout(timeout, acquire).await
                            else {
                                return;
                            };
                            worker
                        }
                    };
                    drop(queued);
                    tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        let start = Instant::now();
                        let valid = bcrypt::non_truncating_verify(password.as_slice(), &hash)
                            .unwrap_or(false);
                        drop(password);
                        job.finish(valid, start.elapsed());
                    });
                });
                (rx, None)
            }
        };
        result.changed().await.ok()?;
        let valid = *result.borrow();
        Some(valid)
    }

    pub fn render(&self, body: &mut String) {
        let state = self.state.lock().unwrap();
        for (name, value) in [
            ("cache_hits", state.hits),
            ("cache_misses", state.misses),
            ("joined", state.joined),
            ("rejected", state.rejected),
            ("checks", state.checks),
        ] {
            let _ = writeln!(
                body,
                "# TYPE qora_basic_auth_{name}_total counter\nqora_basic_auth_{name}_total {value}"
            );
        }
        let _ = writeln!(body, "# TYPE qora_basic_auth_bcrypt_seconds_total counter\nqora_basic_auth_bcrypt_seconds_total {}", state.elapsed.as_secs_f64());
        let _ = writeln!(
            body,
            "# TYPE qora_basic_auth_queued gauge\nqora_basic_auth_queued {}",
            self.config.queue_size - self.queue.available_permits()
        );
    }
}

struct Job {
    pool: Arc<BasicAuth>,
    key: Key,
    tx: watch::Sender<bool>,
    finished: bool,
}

impl Job {
    fn finish(mut self, valid: bool, elapsed: Duration) {
        let mut state = self.pool.state.lock().unwrap();
        state.checks += 1;
        state.elapsed += elapsed;
        let config = &self.pool.config;
        if valid && config.cache_ttl_secs > 0 && config.cache_capacity > 0 {
            if state.order.len() == config.cache_capacity {
                let (_, old) = state.order.pop_front().unwrap();
                state.cached.remove(&old);
            }
            state.cached.insert(self.key);
            state.order.push_back((Instant::now(), self.key));
        }
        state.pending.remove(&self.key);
        self.finished = true;
        drop(state);
        let _ = self.tx.send(valid);
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        // Also remove unfinished jobs on timeout or runtime shutdown. Dropping
        // the sender wakes all remaining waiters without a successful verdict.
        if !self.finished {
            let mut state = self.pool.state.lock().unwrap();
            state.pending.remove(&self.key);
            state.rejected += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn concurrent_checks_share_work_even_without_cache() {
        let pool = BasicAuth::new(&BasicAuthConfig {
            workers: 1,
            queue_size: 99,
            cache_ttl_secs: 0,
            ..Default::default()
        })
        .unwrap();
        let hash = bcrypt::hash("test", 4).unwrap();
        let results = futures_util::future::join_all(
            (0..100).map(|_| pool.verify("alice", b"test".to_vec(), &hash)),
        )
        .await;
        assert_eq!(results, vec![Some(true); 100]);
        let state = pool.state.lock().unwrap();
        assert_eq!((state.checks, state.joined), (1, 99));
        assert!(state.cached.is_empty());
    }

    #[tokio::test]
    async fn cache_is_bounded_expires_and_never_accepts_changed_credentials() {
        let pool = BasicAuth::new(&BasicAuthConfig {
            cache_capacity: 1,
            ..Default::default()
        })
        .unwrap();
        let hash = bcrypt::hash("test", 4).unwrap();
        let rotated = bcrypt::hash("new", 4).unwrap();
        for _ in 0..2 {
            assert_eq!(
                pool.verify("alice", b"test".to_vec(), &hash).await,
                Some(true)
            );
        }
        pool.state.lock().unwrap().order.front_mut().unwrap().0 -= Duration::from_secs(61);
        assert_eq!(
            pool.verify("alice", b"test".to_vec(), &hash).await,
            Some(true)
        );
        assert_eq!(
            pool.verify("alice", b"wrong".to_vec(), &hash).await,
            Some(false)
        );
        assert_eq!(
            pool.verify("alice", b"test".to_vec(), &rotated).await,
            Some(false)
        );
        assert_eq!(
            pool.verify("bob", b"test".to_vec(), &hash).await,
            Some(true)
        );
        let state = pool.state.lock().unwrap();
        assert_eq!((state.hits, state.checks), (1, 5));
        assert_eq!(state.cached.len(), 1);
        assert!(state.cached.contains(&pool.key("bob", b"test", &hash)));
    }

    #[tokio::test]
    async fn bounded_queue_rejects_overflow_and_recovers_after_timeout() {
        let pool = BasicAuth::new(&BasicAuthConfig {
            workers: 1,
            queue_size: 1,
            queue_timeout_ms: 20,
            ..Default::default()
        })
        .unwrap();
        let hash = bcrypt::hash("test", 4).unwrap();
        let busy = pool.workers.try_acquire().unwrap();
        let mut queued = std::pin::pin!(pool.verify("alice", b"test".to_vec(), &hash));
        assert!(futures_util::poll!(&mut queued).is_pending());
        assert_eq!(pool.verify("alice", b"test".to_vec(), &hash).await, None);
        assert_eq!(pool.verify("bob", b"test".to_vec(), &hash).await, None);
        assert_eq!(queued.await, None);
        assert_eq!(pool.state.lock().unwrap().rejected, 3);
        drop(busy);
        assert_eq!(
            pool.verify("alice", b"test".to_vec(), &hash).await,
            Some(true)
        );
    }
}
