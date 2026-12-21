//! Short-lived replay inside the attested process. A reconnect subscribes to
//! the same execution; it never resubmits inference or weakens its terminal.
use anyhow::{Result, ensure};
use serde_json::Value;
use std::sync::{
    Arc, Mutex as SyncMutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

pub const MAX_SLOTS: usize = 128;
pub const MAX_GLOBAL_BYTES: usize = 64 * 1024 * 1024;
const MAX_BYTES: usize = 4 * 1024 * 1024;
const GRACE: std::time::Duration = std::time::Duration::from_secs(30);
const DELIVERED_GRACE_SECONDS: u64 = 5;

pub struct ReplayPool {
    slots: Arc<Semaphore>,
    global_bytes: AtomicUsize,
    max_global_bytes: usize,
}

impl Default for ReplayPool {
    fn default() -> Self {
        Self::new(MAX_SLOTS, MAX_GLOBAL_BYTES)
    }
}

impl ReplayPool {
    pub fn new(slots: usize, max_global_bytes: usize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(slots)),
            global_bytes: AtomicUsize::new(0),
            max_global_bytes,
        }
    }

    fn try_reserve_bytes(&self, len: usize) -> bool {
        let mut current = self.global_bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = current
                .checked_add(len)
                .filter(|&next| next <= self.max_global_bytes)
            else {
                return false;
            };
            match self.global_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    fn release_bytes(&self, len: usize) {
        if len > 0 {
            self.global_bytes.fetch_sub(len, Ordering::AcqRel);
        }
    }

    #[cfg(test)]
    pub fn global_bytes(&self) -> usize {
        self.global_bytes.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub fn available_slots(&self) -> usize {
        self.slots.available_permits()
    }
}

#[cfg(test)]
fn default_pool() -> &'static Arc<ReplayPool> {
    static DEFAULT_POOL: std::sync::OnceLock<Arc<ReplayPool>> = std::sync::OnceLock::new();
    DEFAULT_POOL.get_or_init(|| Arc::new(ReplayPool::default()))
}

struct Frames {
    pool: Arc<ReplayPool>,
    values: Vec<Zeroizing<Vec<u8>>>,
    bytes: usize,
    finished: bool,
    unavailable: bool,
}

impl Frames {
    fn new(pool: Arc<ReplayPool>) -> Self {
        Self {
            pool,
            values: Vec::new(),
            bytes: 0,
            finished: false,
            unavailable: false,
        }
    }

    fn clear_frames(&mut self) {
        self.values.clear();
        self.pool.release_bytes(self.bytes);
        self.bytes = 0;
    }
}

impl Drop for Frames {
    fn drop(&mut self) {
        self.clear_frames();
    }
}

pub struct Replay {
    frames: Mutex<Frames>,
    pub changed: Notify,
    subscribers: SyncMutex<(usize, Option<tokio::time::Instant>)>,
    expires: AtomicU64,
    finished: AtomicBool,
    delivered: AtomicBool,
    initial_detached: AtomicBool,
    _capacity: OwnedSemaphorePermit,
}

impl Replay {
    #[cfg(test)]
    pub fn new() -> Option<Arc<Self>> {
        Self::new_in(default_pool())
    }

    pub fn new_in(pool: &Arc<ReplayPool>) -> Option<Arc<Self>> {
        let capacity = pool.slots.clone().try_acquire_owned().ok()?;
        Some(Arc::new(Self {
            frames: Mutex::new(Frames::new(Arc::clone(pool))),
            changed: Notify::new(),
            subscribers: SyncMutex::new((1, None)),
            expires: AtomicU64::new(crate::now() + 660),
            finished: AtomicBool::new(false),
            delivered: AtomicBool::new(false),
            initial_detached: AtomicBool::new(false),
            _capacity: capacity,
        }))
    }
    pub fn expired(&self) -> bool {
        self.expires.load(Ordering::SeqCst) <= crate::now()
    }
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
    pub fn is_delivered(&self) -> bool {
        self.delivered.load(Ordering::Acquire)
    }
    pub fn expires_at(&self) -> u64 {
        self.expires.load(Ordering::Acquire)
    }
    pub fn mark_delivered(&self) {
        self.delivered.store(true, Ordering::Release);
        if self.is_finished() {
            self.expires
                .fetch_min(crate::now() + DELIVERED_GRACE_SECONDS, Ordering::AcqRel);
        }
    }
    pub fn attach(self: &Arc<Self>) -> Subscriber {
        {
            let mut state = self.subscribers.lock().expect("subscriber lock");
            state.0 += 1;
            state.1 = None;
        }
        self.changed.notify_waiters();
        Subscriber(Arc::clone(self))
    }
    pub fn initial_detached(&self) -> bool {
        self.initial_detached.load(Ordering::Acquire)
    }
    pub fn detach_initial(&self) {
        if !self.initial_detached.swap(true, Ordering::AcqRel) {
            self.detach();
        }
    }
    pub async fn replayable(&self) -> bool {
        !self.expired() && !self.frames.lock().await.unavailable
    }
    fn detach(&self) {
        {
            let mut state = self.subscribers.lock().expect("subscriber lock");
            state.0 -= 1;
            if state.0 == 0 {
                state.1 = Some(tokio::time::Instant::now() + GRACE);
            }
        }
        self.changed.notify_waiters();
    }
    pub async fn append(&self, frame: &Value) -> Result<()> {
        let bytes = Zeroizing::new(serde_json::to_vec(frame)?);
        let mut state = self.frames.lock().await;
        let len = bytes.len();
        if state.bytes.saturating_add(len) > MAX_BYTES {
            // Large replies continue normally without a replay buffer.
            state.unavailable = true;
            state.clear_frames();
        }
        if !state.unavailable {
            if state.pool.try_reserve_bytes(len) {
                state.bytes += len;
                state.values.push(bytes);
            } else {
                state.unavailable = true;
                state.clear_frames();
            }
        }
        if frame["kind"] == "terminal" {
            state.finished = true;
            self.finished.store(true, Ordering::Release);
            let grace = if self.delivered.load(Ordering::Acquire) {
                DELIVERED_GRACE_SECONDS
            } else {
                60
            };
            self.expires
                .fetch_min(crate::now() + grace, Ordering::AcqRel);
        }
        drop(state);
        self.changed.notify_waiters();
        Ok(())
    }
    pub async fn frame(&self, index: usize) -> Result<(Option<Value>, bool)> {
        ensure!(!self.expired(), "response recovery expired");
        let state = self.frames.lock().await;
        ensure!(!state.unavailable, "response exceeds replay limit");
        Ok((
            state
                .values
                .get(index)
                .map(|bytes| serde_json::from_slice(bytes))
                .transpose()?,
            state.finished,
        ))
    }
    pub async fn abandoned(&self) {
        loop {
            let changed = self.changed.notified();
            let deadline = self.subscribers.lock().expect("subscriber lock").1;
            if let Some(deadline) = deadline {
                tokio::select! {
                    () = tokio::time::sleep_until(deadline) => {
                        let current = self.subscribers.lock().expect("subscriber lock");
                        if current.0 == 0 && current.1.is_some_and(|at| at <= tokio::time::Instant::now()) { return; }
                    }
                    () = changed => {}
                }
            } else {
                changed.await;
            }
        }
    }
}

pub struct Subscriber(Arc<Replay>);
impl Drop for Subscriber {
    fn drop(&mut self) {
        self.0.detach();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn replays_the_same_bound_frames_and_terminal() {
        let log = Replay::new().unwrap();
        let frame = serde_json::json!({"kind":"text_delta","request_id":"owned","sequence":0,"data":{"text":"private"}});
        log.append(&frame).await.unwrap();
        log.detach();
        let reader = log.attach();
        assert_eq!(log.frame(0).await.unwrap(), (Some(frame), false));
        log.append(&serde_json::json!({"kind":"terminal","sequence":1}))
            .await
            .unwrap();
        assert!(log.frame(2).await.unwrap().1);
        drop(reader);
    }
    #[tokio::test(start_paused = true)]
    async fn output_during_disconnect_does_not_extend_the_subscriber_grace() {
        let log = Replay::new().unwrap();
        log.detach();
        let waiting = log.clone();
        let task = tokio::spawn(async move {
            waiting.abandoned().await;
        });
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(29)).await;
        log.append(&serde_json::json!({"kind":"text_delta","data":{"text":"still running"}}))
            .await
            .unwrap();
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        tokio::time::advance(std::time::Duration::from_secs(2)).await;
        task.await.unwrap();
    }
    #[tokio::test(start_paused = true)]
    async fn a_new_subscriber_cancels_the_old_grace_and_gets_a_fresh_detach_deadline() {
        let log = Replay::new().unwrap();
        log.detach();
        let waiting = log.clone();
        let task = tokio::spawn(async move {
            waiting.abandoned().await;
        });
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(29)).await;
        let subscriber = log.attach();
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(10)).await;
        assert!(!task.is_finished());
        drop(subscriber);
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(29)).await;
        assert!(!task.is_finished());
        tokio::time::advance(std::time::Duration::from_secs(2)).await;
        task.await.unwrap();
    }
    #[tokio::test]
    async fn oversized_buffers_are_erased_and_cannot_be_resumed() {
        let log = Replay::new().unwrap();
        log.append(&serde_json::json!({"kind":"text_delta","data":"x".repeat(MAX_BYTES)}))
            .await
            .unwrap();
        assert!(log.frame(0).await.is_err());
        assert_eq!(
            log.frames.lock().await.values,
            Vec::<Zeroizing<Vec<u8>>>::new()
        );
    }

    #[tokio::test]
    async fn replay_pool_scales_to_128_enforces_global_bytes_and_reclaims_delivered_grace() {
        let pool = Arc::new(ReplayPool::default());
        assert_eq!(pool.available_slots(), 128);
        let mut active = Vec::new();
        for _ in 0..128 {
            active.push(Replay::new_in(&pool).unwrap());
        }
        assert!(Replay::new_in(&pool).is_none());
        active.pop();
        assert!(Replay::new_in(&pool).is_some());
        drop(active);
        assert_eq!(pool.available_slots(), 128);

        let small_pool = Arc::new(ReplayPool::new(4, 200));
        let log = Replay::new_in(&small_pool).unwrap();
        let frame = serde_json::json!({"kind":"text_delta","data":{"text":"within-cap"}});
        log.append(&frame).await.unwrap();
        assert!(small_pool.global_bytes() > 0 && small_pool.global_bytes() <= 200);
        // Oversized append pushing past global byte cap clears the buffer and frees bytes.
        log.append(&serde_json::json!({"kind":"text_delta","data":{"text":"x".repeat(250)}}))
            .await
            .unwrap();
        assert!(log.frame(0).await.is_err());
        assert_eq!(small_pool.global_bytes(), 0);
        drop(log);
        assert_eq!(small_pool.global_bytes(), 0);

        let log = Replay::new_in(&pool).unwrap();
        log.append(&serde_json::json!({"kind":"terminal","sequence":0}))
            .await
            .unwrap();
        assert!(log.is_finished() && !log.is_delivered());
        let undelivered_expiry = log.expires_at();
        log.mark_delivered();
        assert!(log.is_delivered());
        assert!(log.expires_at() < undelivered_expiry || log.expires_at() <= crate::now() + 5);
    }
}
