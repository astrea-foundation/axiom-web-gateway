//! Delivery of finished results through storage and backend outages.

use super::*;
use crate::{
    delivery::{Deliveries, Schedule},
    durable::{
        DeliveryConfig, MediaJob,
        tests::{
            decrypt_frames, fixture_backend_state, sample_mp4, sample_video_result, test_output,
        },
    },
};
use axum::{extract::Path, extract::State as Shared, routing::put};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::sync::{
    Mutex as StdMutex,
    atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering},
};

const TOKEN: &str = "axj_0123456789abcdef0123456789abcdef0123456789a";

#[derive(Default)]
struct Backend {
    origin: String,
    /// Uploads that still fail.
    outage: AtomicUsize,
    uploads: AtomicUsize,
    completed: AtomicUsize,
    /// Status of the completion call, unless it is zero.
    completion: AtomicU16,
    /// Status of the upload permission call, unless it is zero.
    permission: AtomicU16,
    /// Refuses fields it does not know, like an earlier release.
    strict: AtomicBool,
    attempts: StdMutex<Vec<Value>>,
    failures: StdMutex<Vec<Value>>,
}

fn answer(status: &AtomicU16, value: Value) -> Response {
    match status.load(Ordering::SeqCst) {
        0 => Json(value).into_response(),
        code => StatusCode::from_u16(code).unwrap().into_response(),
    }
}

async fn backend(outage: usize) -> Arc<Backend> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = Arc::new(Backend {
        origin: format!("http://{}", listener.local_addr().unwrap()),
        outage: AtomicUsize::new(outage),
        ..Backend::default()
    });
    let app = Router::new()
        .route(
            "/api/v1/web-gateway/jobs/{id}/{action}",
            post(
                |Shared(s): Shared<Arc<Backend>>,
                 Path((_, action)): Path<(String, String)>,
                 Json(body): Json<Value>| async move {
                    if s.strict.load(Ordering::SeqCst) && body.get("request_id").is_some() {
                        return StatusCode::BAD_REQUEST.into_response();
                    }
                    match action.as_str() {
                        "upload-grant" => {
                            s.attempts.lock().unwrap().push(body["request_id"].clone());
                            answer(
                                &s.permission,
                                json!({"storage_enabled":true,"url":format!("{}/put", s.origin)}),
                            )
                        }
                        "complete" => {
                            let result = answer(&s.completion, json!({"status":"completed"}));
                            if result.status().is_success() {
                                s.completed.fetch_add(1, Ordering::SeqCst);
                            }
                            result
                        }
                        "fail" => {
                            s.failures.lock().unwrap().push(body);
                            Json(json!({"status":"failed"})).into_response()
                        }
                        _ => Json(json!({"status":"running","cancelled":false})).into_response(),
                    }
                },
            ),
        )
        .route(
            "/put",
            put(|Shared(s): Shared<Arc<Backend>>, _body: Bytes| async move {
                s.uploads.fetch_add(1, Ordering::SeqCst);
                let failing = s
                    .outage
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
                if failing.is_ok() {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::OK
                }
            }),
        )
        .with_state(Arc::clone(&backend));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    backend
}

fn gateway(backend: &Backend, waiting_bytes: usize, store: Duration) -> Arc<State> {
    let mut state = fixture_backend_state(
        backend.origin.clone(),
        ed25519_dalek::SigningKey::from_bytes(&[9; 32]),
    );
    state.deliveries = Deliveries::new(
        waiting_bytes,
        Schedule {
            first_retry: Duration::from_millis(5),
            max_retry: Duration::from_millis(20),
            store,
            report: Duration::from_secs(5),
            shutdown: Duration::from_millis(300),
        },
    );
    Arc::new(state)
}

fn delivery() -> DeliveryConfig {
    DeliveryConfig {
        job_token: Zeroizing::new(TOKEN.into()),
        delivery_key: Zeroizing::new([5; 32]),
    }
}

fn media(attempt: &str) -> GeneratedMedia {
    let raw = sample_mp4();
    GeneratedMedia {
        chunk_kind: "video_chunk",
        result: sample_video_result(attempt, &hex::encode(Sha256::digest(&raw))),
        media_b64: Arc::new(Zeroizing::new(STANDARD.encode(&raw))),
        mime_type: "video/mp4",
    }
}

async fn job(state: &State, id: u8) -> Arc<MediaJob> {
    state
        .media_jobs
        .lock()
        .await
        .insert(
            "account",
            &format!("{id:032x}"),
            "video",
            state.shutdown.child_token(),
        )
        .unwrap()
}

/// Finish a generation as the job runner does.
fn finish(state: &Arc<State>, job: &Arc<MediaJob>) -> tokio::task::JoinHandle<()> {
    let (state, job) = (Arc::clone(state), Arc::clone(job));
    tokio::spawn(async move {
        finish_media(&state, &job, Some(&delivery()), media(&"cd".repeat(16)), ()).await;
    })
}

async fn read(job: &MediaJob) -> Vec<Value> {
    let (mut output, mut receiver, material) = test_output();
    crate::durable::stream_media_job(job, &mut output, &CancellationToken::new(), false)
        .await
        .unwrap();
    drop(output);
    let mut frames = Vec::new();
    while let Some(frame) = receiver.recv().await {
        frames.push(frame.unwrap().to_vec());
    }
    decrypt_frames(frames, &material)
}

async fn eventually(condition: impl Fn() -> bool) {
    for _ in 0..500 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition not reached");
}

#[tokio::test]
async fn a_result_survives_an_outage_longer_than_a_few_attempts() {
    let backend = backend(12).await;
    let state = gateway(&backend, 1 << 20, Duration::from_secs(20));
    let job = job(&state, 1).await;
    finish(&state, &job).await.unwrap();
    assert_eq!(backend.uploads.load(Ordering::SeqCst), 13);
    assert_eq!(backend.completed.load(Ordering::SeqCst), 1);
    assert!(backend.failures.lock().unwrap().is_empty());
    // The backend learns which attempt the result belongs to.
    assert_eq!(backend.attempts.lock().unwrap()[0], "cd".repeat(16));
    job.expire_live();
    let frames = read(&job).await;
    assert_eq!(frames[0]["data"]["result"]["durable_dropbox_ready"], true);
}

#[tokio::test]
async fn a_connected_reader_and_the_next_generation_do_not_wait_for_storage() {
    let backend = backend(usize::MAX).await;
    let state = gateway(&backend, 1 << 20, Duration::from_secs(20));
    let job = job(&state, 1).await;
    let slots = Arc::new(Semaphore::new(1));
    let slot = Arc::clone(&slots).acquire_owned().await.unwrap();
    let work = tokio::spawn({
        let (state, job) = (Arc::clone(&state), Arc::clone(&job));
        async move {
            finish_media(
                &state,
                &job,
                Some(&delivery()),
                media(&"cd".repeat(16)),
                slot,
            )
            .await;
        }
    });
    let frames = read(&job).await;
    assert_eq!(frames[0]["kind"], "video_chunk");
    assert_eq!(frames[1]["data"]["success"], true);
    drop(slots.acquire().await.unwrap());
    assert!(!work.is_finished());
    // A later reader follows the durable job once the live copy is gone.
    job.expire_live();
    let frames = read(&job).await;
    assert_eq!(frames[0]["data"]["result"]["durable_dropbox_ready"], true);

    // Stopping discards the result and the waiting copy.
    job.stop();
    work.await.unwrap();
    assert_eq!(backend.completed.load(Ordering::SeqCst), 0);
    assert_eq!(backend.failures.lock().unwrap()[0]["code"], "CANCELLED");
    assert_eq!(read(&job).await[0]["data"]["success"], false);
}

#[tokio::test]
async fn a_result_that_cannot_be_stored_is_a_definite_failure() {
    for received in [false, true] {
        let backend = backend(usize::MAX).await;
        let state = gateway(&backend, 1 << 20, Duration::from_millis(200));
        let job = job(&state, 1).await;
        let work = finish(&state, &job);
        eventually(|| backend.uploads.load(Ordering::SeqCst) > 3).await;
        if received {
            assert_eq!(read(&job).await.last().unwrap()["data"]["success"], true);
        }
        job.expire_live();
        work.await.unwrap();
        let failures = backend.failures.lock().unwrap().clone();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0]["code"], "DELIVERY_FAILED");
        assert_eq!(
            failures[0]["stage"],
            if received {
                "delivery_sent"
            } else {
                "delivery"
            }
        );
        assert_eq!(failures[0]["request_id"], "cd".repeat(16));
        assert_eq!(read(&job).await[0]["data"]["success"], false);
    }
}

#[tokio::test]
async fn a_finished_result_that_fails_verification_is_never_delivered() {
    for stopped in [false, true] {
        let backend = backend(0).await;
        let state = gateway(&backend, 1 << 20, Duration::from_secs(20));
        let job = job(&state, 1).await;
        let mut changed = media(&"cd".repeat(16));
        changed.media_b64 = Arc::new(Zeroizing::new(STANDARD.encode(b"changed")));
        if stopped {
            job.stop();
        }
        finish_media(&state, &job, Some(&delivery()), changed, ()).await;
        let failures = backend.failures.lock().unwrap().clone();
        let expected = if stopped {
            json!(["CANCELLED", null])
        } else {
            json!(["DELIVERY_FAILED", "delivery"])
        };
        assert_eq!(json!([failures[0]["code"], failures[0]["stage"]]), expected);
        assert_eq!(backend.uploads.load(Ordering::SeqCst), 0);
        assert_eq!(read(&job).await[0]["data"]["success"], false);
    }
}

#[tokio::test]
async fn an_undecided_result_is_not_reported_while_a_reader_can_take_it() {
    let backend = backend(usize::MAX).await;
    let state = gateway(&backend, 1 << 20, Duration::from_millis(50));
    let job = job(&state, 1).await;
    let work = finish(&state, &job);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!work.is_finished());
    assert!(backend.failures.lock().unwrap().is_empty());
    assert_eq!(read(&job).await.last().unwrap()["data"]["success"], true);
    work.abort();
}

#[tokio::test]
async fn an_earlier_backend_release_still_receives_copies_and_failures() {
    let backend = backend(0).await;
    backend.strict.store(true, Ordering::SeqCst);
    let state = gateway(&backend, 1 << 20, Duration::from_secs(20));
    let first = job(&state, 1).await;
    finish(&state, &first).await.unwrap();
    assert_eq!(backend.completed.load(Ordering::SeqCst), 1);
    assert_eq!(*backend.attempts.lock().unwrap(), [Value::Null]);

    backend.completion.store(400, Ordering::SeqCst);
    let second = job(&state, 2).await;
    let work = finish(&state, &second);
    eventually(|| backend.uploads.load(Ordering::SeqCst) == 2).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    // A permanent refusal ends the attempts, not the live window.
    assert_eq!(backend.uploads.load(Ordering::SeqCst), 2);
    state.shutdown.cancel();
    work.await.unwrap();
    let failures = backend.failures.lock().unwrap().clone();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0]["code"], "DELIVERY_FAILED");
    assert!(failures[0].get("request_id").is_none());
}

#[tokio::test]
async fn an_ended_job_needs_no_copy_and_no_report() {
    for status in [409, 401] {
        let backend = backend(0).await;
        backend.completion.store(status, Ordering::SeqCst);
        let state = gateway(&backend, 1 << 20, Duration::from_secs(20));
        // The lease is recent, so its age does not explain the rejection.
        state.lease.lock().await.as_mut().unwrap().expires_at = now() + 239;
        let job = job(&state, 1).await;
        finish(&state, &job).await.unwrap();
        assert_eq!(backend.uploads.load(Ordering::SeqCst), 1);
        assert!(backend.failures.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_lost_or_corrupt_upload_is_sent_again() {
    for status in [422, 503] {
        let backend = backend(0).await;
        backend.completion.store(status, Ordering::SeqCst);
        let state = gateway(&backend, 1 << 20, Duration::from_secs(20));
        let job = job(&state, 1).await;
        let work = finish(&state, &job);
        eventually(|| backend.uploads.load(Ordering::SeqCst) >= 3).await;
        backend.completion.store(0, Ordering::SeqCst);
        work.await.unwrap();
        assert_eq!(backend.completed.load(Ordering::SeqCst), 1);
        assert!(backend.failures.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_shutdown_stores_finished_results_or_reports_them() {
    // Storage recovers while the process is shutting down.
    let backend = backend(3).await;
    let state = gateway(&backend, 1 << 20, Duration::from_secs(20));
    let first = job(&state, 1).await;
    state.deliveries.spawn({
        let (state, job) = (Arc::clone(&state), Arc::clone(&first));
        async move {
            state.shutdown.cancel();
            finish_media(&state, &job, Some(&delivery()), media(&"cd".repeat(16)), ()).await;
        }
    });
    tokio::task::yield_now().await;
    state.deliveries.finish().await;
    assert_eq!(backend.completed.load(Ordering::SeqCst), 1);
    assert!(backend.failures.lock().unwrap().is_empty());

    // Storage stays unavailable.
    backend.outage.store(usize::MAX, Ordering::SeqCst);
    let second = job(&state, 2).await;
    state.deliveries.spawn({
        let (state, job) = (Arc::clone(&state), Arc::clone(&second));
        async move {
            finish_media(&state, &job, Some(&delivery()), media(&"cd".repeat(16)), ()).await;
        }
    });
    tokio::task::yield_now().await;
    let started = std::time::Instant::now();
    state.deliveries.finish().await;
    assert!(started.elapsed() < Duration::from_secs(3));
    let failures = backend.failures.lock().unwrap().clone();
    assert_eq!(failures[0]["code"], "DELIVERY_FAILED");
    assert_eq!(failures[0]["stage"], "delivery");
}

#[tokio::test]
async fn waiting_copies_stay_within_one_memory_limit() {
    let backend = backend(usize::MAX).await;
    // Room for one small copy at a time.
    let state = gateway(&backend, 3 << 10, Duration::from_secs(20));
    let first = job(&state, 1).await;
    let first_work = finish(&state, &first);
    eventually(|| backend.uploads.load(Ordering::SeqCst) > 0).await;

    // Nobody has received the first result, so it keeps its place.
    let second = job(&state, 2).await;
    let second_work = finish(&state, &second);
    assert_eq!(read(&second).await.last().unwrap()["data"]["success"], true);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!first.released.is_cancelled());

    // Once received, its copy makes room for a result that was not.
    read(&first).await;
    let third = job(&state, 3).await;
    let third_work = finish(&state, &third);
    eventually(|| first.released.is_cancelled()).await;
    backend.outage.store(0, Ordering::SeqCst);
    third_work.await.unwrap();
    assert_eq!(backend.completed.load(Ordering::SeqCst), 1);
    assert!(!first_work.is_finished() && !second_work.is_finished());
    first_work.abort();
    second_work.abort();
}

async fn refuse(state: &Arc<State>, session: &Arc<Session>, id: u8, prompt: &str) {
    let payload = serde_json::from_value::<RpcPayload>(json!({
        "request_id": format!("{id:032x}"), "op": "image", "model": "fixture", "prompt": prompt,
        "references": [{"id": "missing", "upload_id": "00".repeat(16)}],
        "delivery": {"job_token": TOKEN, "delivery_key_b64": "A".repeat(43)},
    }))
    .unwrap();
    let (output, _receiver, _material) = test_output();
    let response = media_rpc_response(
        state,
        session,
        payload,
        output.reply,
        session.activity.pin(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_refused_request_ends_its_durable_job() {
    let backend = backend(0).await;
    let state = gateway(&backend, 1 << 20, Duration::from_secs(20));
    let session = super::tests::fixture_session(1, "account", now());
    // Refused before admission, then while its uploads are bound.
    refuse(&state, &session, 1, "").await;
    refuse(&state, &session, 2, "A quiet lake").await;
    {
        let failures = backend.failures.lock().unwrap();
        assert_eq!(failures.len(), 2);
        assert_eq!(failures[0]["job_token"], TOKEN);
        assert_eq!(failures[0]["code"], "REQUEST_FAILED");
        assert_eq!(failures[1]["stage"], "upload_binding");
    }
    // Repeating either request does not report again or start it.
    refuse(&state, &session, 1, "A quiet lake").await;
    refuse(&state, &session, 2, "").await;
    assert_eq!(backend.failures.lock().unwrap().len(), 2);

    // A repeated request must not end the job that is still running or was
    // admitted earlier in this session.
    let running = job(&state, 3).await;
    refuse(&state, &session, 3, "").await;
    session
        .requests
        .lock()
        .await
        .insert(format!("{:032x}", 4), now() + 60);
    refuse(&state, &session, 4, "A quiet lake").await;
    assert_eq!(backend.failures.lock().unwrap().len(), 2);
    assert!(!running.is_finished());
}
