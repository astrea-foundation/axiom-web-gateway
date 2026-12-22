//! Stores the encrypted copy of a finished result and reports how a durable
//! job ended.
//!
//! A connected reader receives the result without waiting for this work. The
//! sealed copy stays in memory, within one limit for the whole process, until
//! the backend confirms it, the owner no longer needs it, or the time to store
//! it runs out. Nothing here ever starts another generation.

use crate::{
    durable::{self, DeliveryConfig, MediaJob, SealedArtifact},
    service::State,
};
use anyhow::Result;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::{future::Future, sync::Arc, time::Duration};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, sleep, sleep_until, timeout},
};

/// All sealed copies that wait for storage, together.
const MAX_WAITING_BYTES: usize = 256 * 1024 * 1024;
const MAX_TASKS: u32 = 4096;
/// Covers a lease renewal as well as the request itself.
const CALL_TIMEOUT: Duration = Duration::from_secs(150);
/// Look again at storage after this many unsuccessful completion calls.
const COMPLETIONS_PER_UPLOAD: u32 = 3;

/// How long delivery work goes on and how often it is repeated.
pub(crate) struct Schedule {
    pub first_retry: Duration,
    pub max_retry: Duration,
    /// For storing one copy.
    pub store: Duration,
    /// For reporting one outcome.
    pub report: Duration,
    /// For storing copies once the process is shutting down.
    pub shutdown: Duration,
}

impl Default for Schedule {
    fn default() -> Self {
        Self {
            first_retry: Duration::from_secs(1),
            max_retry: Duration::from_secs(60),
            store: Duration::from_secs(30 * 60),
            report: Duration::from_secs(10 * 60),
            shutdown: Duration::from_secs(6),
        }
    }
}

/// Delivery work of this process: the memory it may hold and its open tasks.
pub struct Deliveries {
    waiting: Arc<Semaphore>,
    tasks: Arc<Semaphore>,
    pub(crate) schedule: Schedule,
}

impl Default for Deliveries {
    fn default() -> Self {
        Self::new(MAX_WAITING_BYTES, Schedule::default())
    }
}

impl Deliveries {
    pub(crate) fn new(waiting_bytes: usize, schedule: Schedule) -> Self {
        Self {
            waiting: Arc::new(Semaphore::new(kib(waiting_bytes) as usize)),
            tasks: Arc::new(Semaphore::new(MAX_TASKS as usize)),
            schedule,
        }
    }

    /// Run work that a shutdown should wait for.
    pub(crate) fn spawn(&self, work: impl Future<Output = ()> + Send + 'static) {
        let open = Arc::clone(&self.tasks).try_acquire_owned().ok();
        tokio::spawn(async move {
            let _open = open;
            work.await;
        });
    }

    /// Give open work a bounded chance to finish after a shutdown started.
    pub(crate) async fn finish(&self) {
        // Store within the schedule, then report what could not be stored.
        let limit = self.schedule.shutdown + Duration::from_secs(3);
        let _ = timeout(limit, self.tasks.acquire_many(MAX_TASKS)).await;
    }

    async fn reserve(&self, state: &State, bytes: usize) -> Option<OwnedSemaphorePermit> {
        let waiting = Arc::clone(&self.waiting);
        if let Ok(permit) = Arc::clone(&waiting).try_acquire_many_owned(kib(bytes)) {
            return Some(permit);
        }
        if !state.media_jobs.lock().await.displace_copies(bytes) {
            return None;
        }
        timeout(
            Duration::from_secs(5),
            waiting.acquire_many_owned(kib(bytes)),
        )
        .await
        .ok()?
        .ok()
    }
}

fn kib(bytes: usize) -> u32 {
    u32::try_from(bytes.div_ceil(1024)).unwrap_or(u32::MAX)
}

fn status(error: &anyhow::Error) -> Option<StatusCode> {
    error
        .downcast_ref::<reqwest::Error>()
        .and_then(reqwest::Error::status)
}

enum Verdict {
    /// Try again after a pause.
    Later,
    /// Try again at once, with what the answer changed.
    Now,
    /// The job has ended, or its owner has acknowledged or cancelled it.
    Settled,
    /// The backend will never accept this request.
    Refused,
}

/// The provider attempt named to the backend. A backend that does not know the
/// field refuses the request, which is then repeated without it.
struct Attempt<'a>(Option<&'a str>);

impl Attempt<'_> {
    async fn judge(&mut self, state: &State, error: &anyhow::Error) -> Verdict {
        match status(error) {
            Some(StatusCode::UNAUTHORIZED) => {
                // Either the lease or the job was rejected.
                if state.renew_lease().await {
                    Verdict::Now
                } else {
                    Verdict::Settled
                }
            }
            Some(StatusCode::CONFLICT) => Verdict::Settled,
            Some(StatusCode::BAD_REQUEST) if self.0.take().is_some() => Verdict::Now,
            Some(StatusCode::BAD_REQUEST | StatusCode::PAYLOAD_TOO_LARGE) => Verdict::Refused,
            _ => Verdict::Later,
        }
    }
}

async fn call<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    timeout(CALL_TIMEOUT, work).await?
}

struct Pause {
    next: Duration,
    max: Duration,
}

impl Pause {
    fn new(schedule: &Schedule) -> Self {
        Self {
            next: schedule.first_retry,
            max: schedule.max_retry,
        }
    }

    async fn wait(&mut self, state: &State) {
        let pause = self.next.mul_f64(rand::random_range(0.75..1.25));
        self.next = (self.next * 2).min(self.max);
        if state.shutdown.is_cancelled() {
            sleep(pause.min(Duration::from_secs(1))).await;
            return;
        }
        tokio::select! {
            () = sleep(pause) => {}
            () = state.shutdown.cancelled() => {}
        }
    }
}

enum Stored {
    Yes,
    /// The backend no longer needs the copy.
    Settled,
    /// There will be no copy.
    No,
    /// The owner stopped the job.
    Stopped,
}

async fn store(
    state: &State,
    job: &MediaJob,
    delivery: &DeliveryConfig,
    sealed: &SealedArtifact,
    attempt: Option<&str>,
) -> Stored {
    let schedule = &state.deliveries.schedule;
    let limit = Instant::now() + schedule.store;
    let expired = async {
        tokio::select! {
            () = sleep_until(limit) => {}
            () = async {
                state.shutdown.cancelled().await;
                sleep(schedule.shutdown).await;
            } => {}
        }
    };
    let work = async {
        let mut attempt = Attempt(attempt);
        let mut pause = Pause::new(schedule);
        let mut completions_left = 0;
        loop {
            let step = async {
                if completions_left == 0 {
                    let request = durable::request_upload(
                        state,
                        &job.job_id,
                        &delivery.job_token,
                        sealed,
                        attempt.0,
                    );
                    let Some(url) = call(request).await? else {
                        return Ok(false);
                    };
                    // The storage status says nothing about the job itself.
                    call(durable::upload(state, url, sealed))
                        .await
                        .map_err(|_| anyhow::anyhow!("upload failed"))?;
                    completions_left = COMPLETIONS_PER_UPLOAD;
                }
                completions_left -= 1;
                let request =
                    durable::complete_upload(state, &job.job_id, &delivery.job_token, sealed);
                call(request).await?;
                Ok(true)
            }
            .await;
            let error = match step {
                Ok(true) => return Stored::Yes,
                Ok(false) => return Stored::No,
                Err(error) => error,
            };
            if status(&error) == Some(StatusCode::UNPROCESSABLE_ENTITY) {
                // The upload that arrived is not the sealed copy.
                completions_left = 0;
            }
            match attempt.judge(state, &error).await {
                Verdict::Now => {}
                Verdict::Later => pause.wait(state).await,
                Verdict::Settled => return Stored::Settled,
                Verdict::Refused => return Stored::No,
            }
        }
    };
    tokio::select! {
        biased;
        () = job.released.cancelled() => {
            if job.is_stopped() { Stored::Stopped } else { Stored::No }
        }
        stored = work => stored,
        () = expired => Stored::No,
    }
}

/// Report a failure until the backend has it.
pub(crate) async fn report(
    state: &State,
    job_id: &str,
    job_token: &str,
    failure: &Value,
    attempt: Option<&str>,
) {
    let schedule = &state.deliveries.schedule;
    let mut attempt = Attempt(attempt);
    let mut pause = Pause::new(schedule);
    let _ = timeout(schedule.report, async {
        loop {
            let request = durable::report_failure(state, job_id, job_token, failure, attempt.0);
            let Err(error) = call(request).await else {
                return;
            };
            match attempt.judge(state, &error).await {
                Verdict::Now => {}
                Verdict::Later => pause.wait(state).await,
                Verdict::Settled | Verdict::Refused => return,
            }
        }
    })
    .await;
}

/// Tell the backend before the reader hears about the failure, so that both
/// give the same answer. An unavailable backend does not hold up the reader.
pub(crate) async fn report_first(
    state: &Arc<State>,
    job_id: &str,
    job_token: &str,
    failure: &Value,
    attempt: Option<&str>,
) {
    let request = durable::report_failure(state, job_id, job_token, failure, attempt);
    if timeout(Duration::from_secs(5), request)
        .await
        .is_ok_and(|result| result.is_ok())
    {
        return;
    }
    let (owned, job_id, token, failure, attempt) = (
        Arc::clone(state),
        job_id.to_owned(),
        zeroize::Zeroizing::new(job_token.to_owned()),
        failure.clone(),
        attempt.map(str::to_owned),
    );
    state.deliveries.spawn(async move {
        report(&owned, &job_id, &token, &failure, attempt.as_deref()).await;
    });
}

/// Store the copy of a completed job, or report that it cannot be delivered.
pub(crate) async fn deliver(
    state: &State,
    job: &MediaJob,
    delivery: &DeliveryConfig,
    sealed: SealedArtifact,
    attempt: Option<&str>,
) {
    let waiting = state
        .deliveries
        .reserve(state, sealed.ciphertext_size)
        .await;
    let stored = if waiting.is_some() {
        store(state, job, delivery, &sealed, attempt).await
    } else {
        Stored::No
    };
    drop((sealed, waiting));
    job.settle_copy(matches!(stored, Stored::Yes));
    let failure = match stored {
        Stored::Yes | Stored::Settled => return,
        Stored::Stopped => {
            job.withdraw();
            json!({"code": "CANCELLED"})
        }
        Stored::No => {
            // A reader can still take the live copy. Decide only once it has
            // expired and nobody can receive the result any more.
            if let Some(live) = job.live_until() {
                tokio::select! {
                    () = sleep_until(live.into()) => {}
                    () = job.released.cancelled(), if !job.released.is_cancelled() => {}
                    () = state.shutdown.cancelled() => {}
                }
            }
            let sent = job.withdraw();
            if job.is_stopped() {
                json!({"code": "CANCELLED"})
            } else {
                json!({
                    "code": "DELIVERY_FAILED",
                    "stage": if sent { "delivery_sent" } else { "delivery" },
                })
            }
        }
    };
    report(state, &job.job_id, &delivery.job_token, &failure, attempt).await;
}
