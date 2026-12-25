//! Decoupled durable media execution and end-to-end encrypted drop-box sealing.
//!
//! Plaintext prompts, job parameters, decryption keys, and raw media bytes never
//! leave the attested gateway enclave unencrypted. The drop-box only stores
//! AES-256-GCM ciphertext whose inner payload is signed by this gateway's
//! attested Ed25519 `authorization_key`.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{AeadInPlace as _, KeyInit as _},
};
use anyhow::{Context, Result, ensure};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ed25519_dalek::{Signer as _, SigningKey};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

pub const PROTOCOL: &str = "axiom-durable-job-v1";
pub const MAGIC: &[u8; 4] = b"AXDJ";
pub const VERSION: u8 = 1;
pub const AAD_PREFIX: &[u8] = b"axiom-durable-job-v1\0";
pub const SIG_DOMAIN: &[u8] = b"axiom-durable-job-result-v1\0";
pub const REQUEST_SIG_DOMAIN: &[u8] = b"axiom-gateway-job-v1\0";
pub const MAX_META_JSON_BYTES: usize = 256 * 1024;
pub const MAX_RAW_MEDIA_BYTES: usize = 40 * 1024 * 1024;
pub const MAX_DURABLE_ARTIFACT_BYTES: usize = 42 * 1024 * 1024;
const MAX_JOBS_PER_ACCOUNT: usize = 16;
const MAX_CACHED_MEDIA_BYTES: usize = 128 * 1024 * 1024;
const COMPLETED_RETENTION: Duration = Duration::from_secs(300);

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliverySpec {
    pub job_token: String,
    pub delivery_key_b64: String,
}

impl DeliverySpec {
    pub fn valid_job_token(&self) -> bool {
        self.job_token.len() == 47
            && self.job_token.starts_with("axj_")
            && self.job_token[4..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    }
}

pub struct DeliveryConfig {
    pub job_token: Zeroizing<String>,
    pub delivery_key: Zeroizing<[u8; 32]>,
}

impl DeliveryConfig {
    pub fn parse(spec: DeliverySpec) -> Result<Self> {
        ensure!(spec.valid_job_token(), "invalid durable job token");
        let decoded = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(&spec.delivery_key_b64)
                .context("invalid durable delivery key")?,
        );
        let key: [u8; 32] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("durable delivery key must be 32 bytes"))?;
        Ok(Self {
            job_token: Zeroizing::new(spec.job_token),
            delivery_key: Zeroizing::new(key),
        })
    }
}

pub struct SealInput<'a> {
    pub job_id: &'a str,
    pub kind: &'a str,
    pub result: &'a Value,
    pub media_mime_type: &'a str,
    pub raw_media_bytes: &'a [u8],
    pub delivery_key: &'a [u8; 32],
    pub authorization_key: &'a SigningKey,
    pub created_at: u64,
}

pub struct SealedArtifact {
    pub ciphertext: axum::body::Bytes,
    pub ciphertext_size: usize,
    pub ciphertext_sha256: String,
}

pub fn valid_job_id(job_id: &str) -> bool {
    job_id.len() == 32
        && job_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn artifact_aad(job_id: &str, kind: &str, auth_key_hex: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        AAD_PREFIX.len() + job_id.len() + 1 + kind.len() + 1 + auth_key_hex.len(),
    );
    aad.extend_from_slice(AAD_PREFIX);
    aad.extend_from_slice(job_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(kind.as_bytes());
    aad.push(0);
    aad.extend_from_slice(auth_key_hex.as_bytes());
    aad
}

fn signature_message(meta_bytes: &[u8], media_digest: &[u8]) -> [u8; 92] {
    // Prefix ("axiom-durable-job-result-v1\0", 28 bytes) + SHA-256(meta) (32) + SHA-256(media) (32).
    let mut out = [0_u8; 92];
    let meta_digest = Sha256::digest(meta_bytes);
    out[..SIG_DOMAIN.len()].copy_from_slice(SIG_DOMAIN);
    out[SIG_DOMAIN.len()..SIG_DOMAIN.len() + 32].copy_from_slice(&meta_digest);
    out[SIG_DOMAIN.len() + 32..].copy_from_slice(media_digest);
    out
}

pub fn seal_durable_artifact(input: &SealInput<'_>) -> Result<SealedArtifact> {
    seal_durable_artifact_with_nonce(input, rand::random())
}

pub fn seal_durable_artifact_with_nonce(
    input: &SealInput<'_>,
    nonce: [u8; 12],
) -> Result<SealedArtifact> {
    ensure!(valid_job_id(input.job_id), "invalid durable job identity");
    ensure!(
        matches!(
            (input.kind, input.media_mime_type),
            ("video", "video/mp4") | ("image", "image/png" | "image/jpeg")
        ),
        "unsupported durable media kind"
    );
    ensure!(
        !input.raw_media_bytes.is_empty() && input.raw_media_bytes.len() <= MAX_RAW_MEDIA_BYTES,
        "durable media exceeds size limit"
    );
    ensure!(
        input.result["upstream_response_verified"].as_bool() == Some(true),
        "upstream response authentication required"
    );
    let media_meta = &input.result[input.kind];
    let media_digest = Sha256::digest(input.raw_media_bytes);
    let media_sha256 = hex::encode(media_digest);
    ensure!(
        media_meta["sha256"].as_str() == Some(media_sha256.as_str())
            && media_meta["usage"]["responseVerified"].as_bool() == Some(true)
            && media_meta["usage"]["settled"].is_boolean(),
        "durable media result authentication missing"
    );

    let auth_key_hex = hex::encode(input.authorization_key.verifying_key().as_bytes());
    let metadata = json!({
        "protocol": PROTOCOL,
        "job_id": input.job_id,
        "kind": input.kind,
        "result": input.result,
        "media_mime_type": input.media_mime_type,
        "media_length": input.raw_media_bytes.len(),
        "media_sha256": media_sha256,
        "gateway_authorization_key": auth_key_hex,
        "created_at": input.created_at,
    });
    let meta_bytes = Zeroizing::new(serde_json::to_vec(&metadata)?);
    ensure!(
        !meta_bytes.is_empty() && meta_bytes.len() <= MAX_META_JSON_BYTES,
        "durable metadata exceeds limit"
    );

    let sig_msg = signature_message(&meta_bytes, &media_digest);
    let signature = input.authorization_key.sign(&sig_msg);

    // Keep the plaintext zeroizing until the entire payload is encrypted.
    // The unencrypted header and trailing tag retain the v1 wire layout.
    let mut buffer = Zeroizing::new(Vec::with_capacity(
        MAGIC.len()
            + 1
            + nonce.len()
            + 4
            + meta_bytes.len()
            + 64
            + input.raw_media_bytes.len()
            + 16,
    ));
    buffer.extend_from_slice(MAGIC);
    buffer.push(VERSION);
    buffer.extend_from_slice(&nonce);
    let header_len = buffer.len();
    buffer.extend_from_slice(&u32::try_from(meta_bytes.len())?.to_be_bytes());
    buffer.extend_from_slice(&meta_bytes);
    buffer.extend_from_slice(&signature.to_bytes());
    buffer.extend_from_slice(input.raw_media_bytes);
    let aad = artifact_aad(input.job_id, input.kind, &auth_key_hex);
    let cipher = Aes256Gcm::new_from_slice(input.delivery_key)
        .map_err(|_| anyhow::anyhow!("invalid delivery key"))?;
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut buffer[header_len..])
        .map_err(|_| anyhow::anyhow!("durable artifact encryption failed"))?;
    buffer.extend_from_slice(&tag);
    let ciphertext = axum::body::Bytes::from(std::mem::take(&mut *buffer));
    ensure!(
        ciphertext.len() <= MAX_DURABLE_ARTIFACT_BYTES,
        "durable artifact ciphertext exceeds limit"
    );
    let ciphertext_size = ciphertext.len();
    let ciphertext_sha256 = hex::encode(Sha256::digest(&ciphertext));
    Ok(SealedArtifact {
        ciphertext,
        ciphertext_size,
        ciphertext_sha256,
    })
}

pub fn decode_base64_media(b64: &str) -> Result<Zeroizing<Vec<u8>>> {
    let raw = Zeroizing::new(
        STANDARD
            .decode(b64)
            .context("invalid base64 media payload")?,
    );
    ensure!(
        !raw.is_empty() && raw.len() <= MAX_RAW_MEDIA_BYTES,
        "decoded media exceeds size limit"
    );
    Ok(raw)
}

#[must_use]
pub fn sign_job_request(key: &SigningKey, method: &str, path: &str, body: &[u8]) -> String {
    let mut payload = Vec::with_capacity(
        REQUEST_SIG_DOMAIN.len() + method.len() + 1 + path.len() + 1 + body.len(),
    );
    payload.extend_from_slice(REQUEST_SIG_DOMAIN);
    payload.extend_from_slice(method.as_bytes());
    payload.push(0);
    payload.extend_from_slice(path.as_bytes());
    payload.push(0);
    payload.extend_from_slice(body);
    hex::encode(key.sign(&payload).to_bytes())
}

fn validate_upload_url(raw: &str) -> Result<url::Url> {
    ensure!(
        !raw.bytes().any(|b| b < 0x20 || b == 0x7f),
        "invalid upload grant URL"
    );
    let url = url::Url::parse(raw).context("invalid upload grant URL")?;
    #[cfg(not(test))]
    let scheme_ok = url.scheme() == "https";
    #[cfg(test)]
    let scheme_ok = url.scheme() == "https"
        || (url.scheme() == "http" && matches!(url.host_str(), Some("127.0.0.1" | "localhost")));
    ensure!(
        scheme_ok
            && url.username().is_empty()
            && url.password().is_none()
            && url.host_str().is_some_and(|h| !h.is_empty()),
        "invalid upload grant target"
    );
    Ok(url)
}

async fn post_signed_json(
    state: &crate::service::State,
    path: &str,
    body: &Value,
    timeout: Duration,
) -> Result<Value> {
    let lease = state.lease().await?;
    let raw = Zeroizing::new(serde_json::to_vec(body)?);
    let sig = sign_job_request(&state.authorization_key, "POST", path, &raw);
    let mut response = state
        .http
        .post(format!("{}{path}", state.config.backend_origin))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header("x-gateway-lease", lease.as_str())
        .header("x-gateway-signature", sig)
        .timeout(timeout)
        .body(raw.to_vec())
        .send()
        .await?
        .error_for_status()?;
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes.len() + chunk.len() <= 32 * 1024,
            "durable job backend response exceeds limit"
        );
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).context("invalid durable job backend response")
}

pub async fn report_status(
    state: &crate::service::State,
    job_id: &str,
    job_token: &str,
    relay_token_hash: Option<&str>,
    progress: Option<&Value>,
) -> Result<bool> {
    ensure!(valid_job_id(job_id), "invalid job id");
    let path = format!("/api/v1/web-gateway/jobs/{job_id}/status");
    let mut body = json!({ "job_token": job_token });
    if let Some(hash) = relay_token_hash {
        body["relay_token_hash"] = json!(hash);
    }
    if let Some(p) = progress {
        body["progress"] = p.clone();
    }
    let resp = post_signed_json(state, &path, &body, Duration::from_secs(5)).await?;
    Ok(resp["cancelled"].as_bool() == Some(true))
}

/// Ask for permission to upload a sealed artifact. `None` means that the
/// backend keeps no copies.
pub async fn request_upload(
    state: &crate::service::State,
    job_id: &str,
    job_token: &str,
    sealed: &SealedArtifact,
    attempt: Option<&str>,
) -> Result<Option<url::Url>> {
    ensure!(valid_job_id(job_id), "invalid job id");
    let mut body = json!({
        "job_token": job_token,
        "ciphertext_size": sealed.ciphertext_size,
        "ciphertext_sha256": sealed.ciphertext_sha256,
    });
    if let Some(attempt) = attempt {
        body["request_id"] = json!(attempt);
    }
    let path = format!("/api/v1/web-gateway/jobs/{job_id}/upload-grant");
    let grant = post_signed_json(state, &path, &body, Duration::from_secs(30)).await?;
    if grant["storage_enabled"].as_bool() == Some(false) {
        return Ok(None);
    }
    let url = grant["url"]
        .as_str()
        .context("missing durable upload URL")?;
    validate_upload_url(url).map(Some)
}

pub async fn upload(
    state: &crate::service::State,
    url: url::Url,
    sealed: &SealedArtifact,
) -> Result<()> {
    state
        .http
        .put(url)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .header(reqwest::header::CONTENT_LENGTH, sealed.ciphertext_size)
        .timeout(Duration::from_secs(120))
        .body(sealed.ciphertext.clone())
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

pub async fn complete_upload(
    state: &crate::service::State,
    job_id: &str,
    job_token: &str,
    sealed: &SealedArtifact,
) -> Result<()> {
    ensure!(valid_job_id(job_id), "invalid job id");
    let path = format!("/api/v1/web-gateway/jobs/{job_id}/complete");
    let body = json!({
        "job_token": job_token,
        "ciphertext_size": sealed.ciphertext_size,
        "ciphertext_sha256": sealed.ciphertext_sha256,
    });
    post_signed_json(state, &path, &body, Duration::from_secs(30)).await?;
    Ok(())
}

pub async fn report_failure(
    state: &crate::service::State,
    job_id: &str,
    job_token: &str,
    failure: &Value,
    attempt: Option<&str>,
) -> Result<()> {
    ensure!(valid_job_id(job_id), "invalid job id");
    let path = format!("/api/v1/web-gateway/jobs/{job_id}/fail");
    let code = failure["code"].as_str().unwrap_or("REQUEST_FAILED");
    let mut body = json!({
        "job_token": job_token,
        "code": code,
    });
    if let Some(stage) = failure["stage"].as_str() {
        body["stage"] = json!(stage);
    }
    if let Some(retry_at) = failure["retry_at"].as_u64() {
        body["retry_at"] = json!(retry_at);
    }
    if let Some(attempt) = attempt {
        body["request_id"] = json!(attempt);
    }
    let _ = post_signed_json(state, &path, &body, Duration::from_secs(5)).await?;
    Ok(())
}

// ---- Decoupled MediaJob & In-Memory Cache (Layer 1) ----

/// The encrypted copy of a completed result.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BackupCopy {
    /// No copy exists and none will be stored.
    None,
    /// A sealed copy of this many bytes is waiting to be stored.
    Pending(usize),
    Stored,
}

enum MediaJobState {
    Declined {
        finished_at: Instant,
    },
    Running {
        progress_kind: &'static str,
        latest_progress: Option<Value>,
        progress_seq: u64,
    },
    Completed {
        chunk_kind: &'static str,
        result: Value,
        media_b64: Option<Arc<Zeroizing<String>>>,
        copy: BackupCopy,
        /// Some of the media has been handed to a reader.
        sent: bool,
        finished_at: Instant,
    },
    Failed {
        failure: Value,
        finished_at: Instant,
    },
}

pub struct MediaJob {
    pub job_id: String,
    pub kind: &'static str,
    /// Ends the generation. A process shutdown cancels it as well.
    pub cancellation: CancellationToken,
    /// Ends the work on the encrypted copy. A process shutdown does not.
    pub released: CancellationToken,
    stopped: AtomicBool,
    /// A reader took the whole result, including its terminal frame.
    received: AtomicBool,
    state: StdMutex<MediaJobState>,
    version: watch::Sender<u64>,
}

impl MediaJob {
    /// Owned only by the running producer and its original reader unless
    /// explicitly registered for delivery or reconnection.
    pub(crate) fn live(
        job_id: &str,
        kind: &'static str,
        cancellation: CancellationToken,
    ) -> Arc<Self> {
        let progress_kind = if kind == "video" {
            "video_progress"
        } else {
            "image_progress"
        };
        let (version, _) = watch::channel(0_u64);
        Arc::new(Self {
            job_id: job_id.to_owned(),
            kind,
            cancellation,
            released: CancellationToken::new(),
            stopped: AtomicBool::new(false),
            received: AtomicBool::new(false),
            state: StdMutex::new(MediaJobState::Running {
                progress_kind,
                latest_progress: None,
                progress_seq: 0,
            }),
            version,
        })
    }

    /// The owner no longer wants the result.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.cancellation.cancel();
        self.released.cancel();
    }

    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// Record how the work on the encrypted copy ended.
    pub fn settle_copy(&self, stored: bool) {
        if let Ok(mut guard) = self.state.lock()
            && let MediaJobState::Completed {
                copy,
                media_b64,
                finished_at,
                ..
            } = &mut *guard
        {
            *copy = if stored {
                BackupCopy::Stored
            } else {
                BackupCopy::None
            };
            if media_b64.is_none() {
                // Late readers still need the outcome.
                *finished_at = Instant::now();
            }
        }
    }

    /// When the live copy of a completed result expires.
    #[must_use]
    pub fn live_until(&self) -> Option<Instant> {
        match &*self.state.lock().ok()? {
            MediaJobState::Completed {
                media_b64: Some(_),
                finished_at,
                ..
            } => Some(*finished_at + COMPLETED_RETENTION),
            _ => None,
        }
    }

    /// Take the result away from later readers. Returns whether any of the
    /// media has already been handed to one.
    pub fn withdraw(&self) -> bool {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &mut *guard {
            MediaJobState::Completed {
                media_b64,
                copy,
                sent,
                ..
            } => {
                *media_b64 = None;
                *copy = BackupCopy::None;
                *sent
            }
            _ => false,
        }
    }

    /// End the live window early.
    #[cfg(test)]
    pub fn expire_live(&self) {
        if let MediaJobState::Completed { media_b64, .. } = &mut *self.state.lock().unwrap() {
            *media_b64 = None;
        }
    }

    fn finished_at(&self) -> Option<(bool, Instant)> {
        match &*self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            MediaJobState::Running { .. } => None,
            MediaJobState::Completed {
                copy, finished_at, ..
            } => Some((matches!(copy, BackupCopy::Pending(_)), *finished_at)),
            MediaJobState::Declined { finished_at } | MediaJobState::Failed { finished_at, .. } => {
                Some((false, *finished_at))
            }
        }
    }

    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.version.subscribe()
    }

    pub fn set_progress(&self, progress: Value) {
        if let Ok(mut guard) = self.state.lock()
            && let MediaJobState::Running {
                latest_progress,
                progress_seq,
                ..
            } = &mut *guard
        {
            *latest_progress = Some(progress);
            *progress_seq = progress_seq.saturating_add(1);
            let next = *self.version.borrow() + 1;
            let _ = self.version.send(next);
        }
    }

    pub fn decline(&self) {
        if let Ok(mut guard) = self.state.lock() {
            *guard = MediaJobState::Declined {
                finished_at: Instant::now(),
            };
            self.version.send_modify(|v| *v += 1);
        }
    }

    #[cfg(test)]
    pub fn is_declined(&self) -> bool {
        matches!(*self.state.lock().unwrap(), MediaJobState::Declined { .. })
    }

    pub fn complete(
        &self,
        chunk_kind: &'static str,
        result: Value,
        media_b64: Arc<Zeroizing<String>>,
        copy: BackupCopy,
    ) {
        if let Ok(mut guard) = self.state.lock() {
            *guard = MediaJobState::Completed {
                chunk_kind,
                result,
                media_b64: Some(media_b64),
                copy,
                sent: false,
                finished_at: Instant::now(),
            };
            let next = *self.version.borrow() + 1;
            let _ = self.version.send(next);
        }
    }

    pub fn fail(&self, failure: Value) {
        if let Ok(mut guard) = self.state.lock() {
            *guard = MediaJobState::Failed {
                failure,
                finished_at: Instant::now(),
            };
            let next = *self.version.borrow() + 1;
            let _ = self.version.send(next);
        }
    }

    #[cfg(test)]
    pub fn is_finished(&self) -> bool {
        self.state.lock().is_ok_and(|g| {
            matches!(
                *g,
                MediaJobState::Declined { .. }
                    | MediaJobState::Completed { .. }
                    | MediaJobState::Failed { .. }
            )
        })
    }
}

#[derive(Default)]
pub struct MediaJobRegistry {
    jobs: BTreeMap<(String, String), Arc<MediaJob>>,
}

impl MediaJobRegistry {
    pub fn insert(
        &mut self,
        account: &str,
        job_id: &str,
        kind: &'static str,
        cancellation: CancellationToken,
    ) -> Result<Arc<MediaJob>> {
        self.prune();
        let key = (account.to_owned(), job_id.to_owned());
        ensure!(
            !self.jobs.contains_key(&key),
            "duplicate media job identity"
        );
        let count = self.jobs.keys().filter(|(acct, _)| acct == account).count();
        if count >= MAX_JOBS_PER_ACCOUNT {
            // Evict oldest finished job for this account before rejecting. One
            // that still waits for its encrypted copy goes last.
            let evict_key = self
                .jobs
                .iter()
                .filter(|((acct, _), _)| acct == account)
                .filter_map(|(key, job)| job.finished_at().map(|order| (order, key)))
                .min_by_key(|(order, _)| *order)
                .map(|(_, key)| key.clone());
            if let Some(evict) = evict_key {
                self.jobs.remove(&evict);
            } else {
                anyhow::bail!("media job capacity reached");
            }
        }
        let job = MediaJob::live(job_id, kind, cancellation);
        self.jobs.insert(key, Arc::clone(&job));
        Ok(job)
    }

    #[must_use]
    pub fn get(&self, account: &str, job_id: &str) -> Option<Arc<MediaJob>> {
        self.jobs
            .get(&(account.to_owned(), job_id.to_owned()))
            .cloned()
    }

    /// Bind an identity to a refusal, unless a job already uses it.
    pub fn refuse(
        &mut self,
        account: &str,
        job_id: &str,
        kind: &'static str,
        failure: Value,
    ) -> bool {
        self.prune();
        if self.get(account, job_id).is_some() {
            return false;
        }
        // A refusal never displaces a result that can still be read.
        if self.jobs.keys().filter(|(acct, _)| acct == account).count() < MAX_JOBS_PER_ACCOUNT
            && let Ok(job) = self.insert(account, job_id, kind, CancellationToken::new())
        {
            job.fail(failure);
        }
        true
    }

    /// Give up waiting copies whose results were already received, oldest
    /// first, until `bytes` are on their way back. Returns whether any were.
    pub fn displace_copies(&self, bytes: usize) -> bool {
        let mut received: Vec<_> = self
            .jobs
            .values()
            .filter(|job| job.received.load(Ordering::Acquire) && !job.released.is_cancelled())
            .filter_map(|job| match *job.state.lock().ok()? {
                MediaJobState::Completed {
                    copy: BackupCopy::Pending(size),
                    finished_at,
                    ..
                } => Some((finished_at, size, job)),
                _ => None,
            })
            .collect();
        received.sort_by_key(|(finished_at, ..)| *finished_at);
        let mut released = 0;
        for (_, size, job) in received {
            if released >= bytes {
                break;
            }
            job.released.cancel();
            released += size;
        }
        released > 0
    }

    pub fn remove(&mut self, account: &str, job_id: &str) {
        self.jobs.remove(&(account.to_owned(), job_id.to_owned()));
    }

    pub fn prune(&mut self) {
        let now = Instant::now();
        self.jobs.retain(|_, job| {
            let Ok(mut guard) = job.state.lock() else {
                return false;
            };
            match &mut *guard {
                MediaJobState::Running { .. } => true,
                MediaJobState::Completed {
                    copy: BackupCopy::Pending(_),
                    media_b64,
                    finished_at,
                    ..
                } => {
                    // Only the encrypted copy outlives the live window.
                    if now.saturating_duration_since(*finished_at) >= COMPLETED_RETENTION {
                        *media_b64 = None;
                    }
                    true
                }
                MediaJobState::Declined { finished_at }
                | MediaJobState::Completed { finished_at, .. }
                | MediaJobState::Failed { finished_at, .. } => {
                    now.saturating_duration_since(*finished_at) < COMPLETED_RETENTION
                }
            }
        });
        // Enforce bounded raw base64 media cache across completed jobs.
        let mut total_bytes: usize = 0;
        let mut cached: Vec<(u8, Instant, Arc<MediaJob>, usize)> = Vec::new();
        for job in self.jobs.values() {
            if let Ok(guard) = job.state.lock()
                && let MediaJobState::Completed {
                    media_b64: Some(data),
                    copy,
                    finished_at,
                    ..
                } = &*guard
            {
                let len = data.len();
                let order = match copy {
                    BackupCopy::Stored => 0,
                    BackupCopy::Pending(_) => 1,
                    BackupCopy::None => 2,
                };
                total_bytes = total_bytes.saturating_add(len);
                cached.push((order, *finished_at, Arc::clone(job), len));
            }
        }
        if total_bytes > MAX_CACHED_MEDIA_BYTES {
            // Evict payloads with a stored copy first, then those with a
            // waiting one, oldest first.
            cached.sort_by_key(|(order, finished_at, _, _)| (*order, *finished_at));
            for (_, _, job, len) in cached {
                if total_bytes <= MAX_CACHED_MEDIA_BYTES {
                    break;
                }
                if let Ok(mut guard) = job.state.lock()
                    && let MediaJobState::Completed { media_b64, .. } = &mut *guard
                    && media_b64.is_some()
                {
                    *media_b64 = None;
                    total_bytes = total_bytes.saturating_sub(len);
                }
            }
        }
    }
}

enum JobSnapshot {
    Declined,
    Running {
        progress_kind: &'static str,
        progress: Option<Value>,
        progress_seq: u64,
    },
    Completed {
        chunk_kind: &'static str,
        result: Value,
        media_b64: Option<Arc<Zeroizing<String>>>,
        copy: BackupCopy,
    },
    Failed(Value),
}

/// A reader that receives media here counts as having been sent it, however
/// much of it arrives.
fn snapshot_job(job: &MediaJob, last_progress_seq: u64) -> Result<JobSnapshot> {
    let mut guard = job
        .state
        .lock()
        .map_err(|_| anyhow::anyhow!("job state poisoned"))?;
    Ok(match &mut *guard {
        MediaJobState::Declined { .. } => JobSnapshot::Declined,
        MediaJobState::Running {
            progress_kind,
            latest_progress,
            progress_seq,
        } => JobSnapshot::Running {
            progress_kind,
            progress: (*progress_seq > last_progress_seq)
                .then(|| latest_progress.clone())
                .flatten(),
            progress_seq: *progress_seq,
        },
        MediaJobState::Completed {
            chunk_kind,
            result,
            media_b64,
            copy,
            sent,
            ..
        } => {
            *sent |= media_b64.is_some();
            JobSnapshot::Completed {
                chunk_kind,
                result: result.clone(),
                media_b64: media_b64.clone(),
                copy: *copy,
            }
        }
        MediaJobState::Failed { failure, .. } => JobSnapshot::Failed(failure.clone()),
    })
}

async fn stream_completed_job(
    job: &MediaJob,
    chunk_kind: &'static str,
    result: Value,
    media_b64: Option<Arc<Zeroizing<String>>>,
    copy: BackupCopy,
    output: &mut crate::service::Output,
    stream_disconnect: &CancellationToken,
) -> Result<()> {
    if let Some(data) = media_b64 {
        let mut offset = 0usize;
        for chunk in data.as_bytes().chunks(256 * 1024) {
            let piece = std::str::from_utf8(chunk)?;
            tokio::select! {
                biased;
                () = stream_disconnect.cancelled() => anyhow::bail!("subscriber disconnected"),
                res = output.send(chunk_kind, json!({"offset": offset, "data": piece})) => res?,
            }
            offset += chunk.len();
        }
        tokio::select! {
            biased;
            () = stream_disconnect.cancelled() => anyhow::bail!("subscriber disconnected"),
            res = output.terminal(true, result) => res?,
        }
        job.received.store(true, Ordering::Release);
        return Ok(());
    }
    // A waiting copy is reported the same way: the reader follows the durable
    // job until the backend confirms it or ends the job.
    if copy != BackupCopy::None {
        tokio::select! {
            biased;
            () = stream_disconnect.cancelled() => anyhow::bail!("subscriber disconnected"),
            res = output.terminal(
                true,
                json!({"durable_dropbox_ready": true, "job_id": job.job_id}),
            ) => res?,
        }
        return Ok(());
    }
    let failure = crate::service::request_failure(None, false);
    let _ = output.terminal(false, failure).await;
    Ok(())
}

pub async fn stream_media_job(
    job: &MediaJob,
    output: &mut crate::service::Output,
    stream_disconnect: &CancellationToken,
    include_accepted: bool,
) -> Result<()> {
    if include_accepted {
        tokio::select! {
            biased;
            () = stream_disconnect.cancelled() => anyhow::bail!("subscriber disconnected"),
            res = output.send("accepted", json!({"request_id": job.job_id})) => res?,
        }
    }
    let mut watch_rx = job.subscribe();
    let mut last_progress_seq = 0_u64;
    loop {
        watch_rx.borrow_and_update();
        match snapshot_job(job, last_progress_seq)? {
            JobSnapshot::Declined => {
                return tokio::select! {
                    biased;
                    () = stream_disconnect.cancelled() => anyhow::bail!("subscriber disconnected"),
                    () = job.cancellation.cancelled() => anyhow::bail!("job cancelled"),
                    res = output.terminal(true, json!({"overflow_admitted": false})) => res,
                };
            }
            JobSnapshot::Running {
                progress_kind,
                progress,
                progress_seq,
            } => {
                if let Some(value) = progress {
                    last_progress_seq = progress_seq;
                    tokio::select! {
                        biased;
                        () = stream_disconnect.cancelled() => anyhow::bail!("subscriber disconnected"),
                        res = output.send(progress_kind, value) => res?,
                    }
                }
                tokio::select! {
                    biased;
                    () = stream_disconnect.cancelled() => anyhow::bail!("subscriber disconnected"),
                    res = watch_rx.changed() => {
                        if res.is_err() {
                            anyhow::bail!("job closed");
                        }
                    }
                }
            }
            JobSnapshot::Completed {
                chunk_kind,
                result,
                media_b64,
                copy,
            } => {
                return stream_completed_job(
                    job,
                    chunk_kind,
                    result,
                    media_b64,
                    copy,
                    output,
                    stream_disconnect,
                )
                .await;
            }
            JobSnapshot::Failed(failure) => {
                let _ = output.terminal(false, failure).await;
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{Config, now, transport::Identity};
    use aes_gcm::aead::{Aead as _, Payload};
    use axum::{
        Router,
        extract::{Path as AxumPath, State as AxumState},
        http::HeaderMap,
        routing::{post, put},
    };
    use ed25519_dalek::{Signature, VerifyingKey};
    use tokio::sync::mpsc;

    fn open_durable_artifact(
        ciphertext: &[u8],
        job_id: &str,
        kind: &str,
        delivery_key: &[u8; 32],
        expected_auth_key_hex: &str,
    ) -> Result<(Value, Vec<u8>)> {
        ensure!(ciphertext.len() >= 33, "ciphertext too short");
        ensure!(&ciphertext[..4] == MAGIC, "invalid magic");
        ensure!(ciphertext[4] == VERSION, "unsupported version");
        let nonce = Nonce::from_slice(&ciphertext[5..17]);
        let aad = artifact_aad(job_id, kind, expected_auth_key_hex);
        let cipher = Aes256Gcm::new_from_slice(delivery_key).unwrap();
        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &ciphertext[17..],
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("AEAD decryption failed"))?;
        ensure!(plaintext.len() >= 68, "truncated inner payload");
        let meta_len = usize::try_from(u32::from_be_bytes(plaintext[..4].try_into()?))?;
        ensure!(
            (1..=MAX_META_JSON_BYTES).contains(&meta_len) && 4 + meta_len + 64 < plaintext.len(),
            "invalid metadata length"
        );
        let meta_bytes = &plaintext[4..4 + meta_len];
        let sig_bytes: [u8; 64] = plaintext[4 + meta_len..4 + meta_len + 64].try_into()?;
        let raw_media = plaintext[4 + meta_len + 64..].to_vec();
        let media_digest = Sha256::digest(&raw_media);
        let key_bytes: [u8; 32] = hex::decode(expected_auth_key_hex)?.try_into().unwrap();
        let vk = VerifyingKey::from_bytes(&key_bytes)?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify_strict(&signature_message(meta_bytes, &media_digest), &sig)?;
        let meta: Value = serde_json::from_slice(meta_bytes)?;
        ensure!(
            meta["protocol"] == PROTOCOL
                && meta["job_id"] == job_id
                && meta["kind"] == kind
                && meta["gateway_authorization_key"] == expected_auth_key_hex
                && meta["media_sha256"] == hex::encode(media_digest)
                && meta["media_length"] == raw_media.len(),
            "metadata binding mismatch"
        );
        Ok((meta, raw_media))
    }

    pub(crate) fn sample_mp4() -> Vec<u8> {
        vec![
            0x00, 0x00, 0x00, 0x14, 0x66, 0x74, 0x79, 0x70, 0x69, 0x73, 0x6f, 0x6d, 0x00, 0x00,
            0x02, 0x00, 0x69, 0x73, 0x6f, 0x6d,
        ]
    }

    pub(crate) fn sample_video_result(job_id: &str, media_sha256: &str) -> Value {
        json!({
            "upstream_response_verified": true,
            "video_data_length": 28,
            "video": {
                "requestId": job_id,
                "mimeType": "video/mp4",
                "width": 768,
                "height": 768,
                "frames": 124,
                "fps": 24,
                "seed": 42,
                "sha256": media_sha256,
                "sourceImageIds": ["img_11111111111111111111111111111111"],
                "evidence": { "state": "verified" },
                "usage": {
                    "requestId": job_id,
                    "modelId": "near:test",
                    "providerId": "near",
                    "state": "completed",
                    "completeness": "final",
                    "settled": true,
                    "responseVerified": true,
                    "costMicrousd": "50000"
                }
            }
        })
    }

    #[test]
    fn seal_open_round_trip_and_tamper_matrix() {
        let signing = SigningKey::from_bytes(&[7_u8; 32]);
        let auth_hex = hex::encode(signing.verifying_key().as_bytes());
        let delivery_key = [19_u8; 32];
        let job_id = "ab".repeat(16);
        let mp4 = sample_mp4();
        let sha = hex::encode(Sha256::digest(&mp4));
        let result = sample_video_result(&job_id, &sha);

        let sealed = seal_durable_artifact(&SealInput {
            job_id: &job_id,
            kind: "video",
            result: &result,
            media_mime_type: "video/mp4",
            raw_media_bytes: &mp4,
            delivery_key: &delivery_key,
            authorization_key: &signing,
            created_at: 1_700_000_000,
        })
        .unwrap();

        let (meta, recovered) = open_durable_artifact(
            &sealed.ciphertext,
            &job_id,
            "video",
            &delivery_key,
            &auth_hex,
        )
        .unwrap();
        assert_eq!(recovered, mp4);
        assert_eq!(meta["result"], result);

        // Wrong delivery key fails AEAD.
        assert!(
            open_durable_artifact(
                &sealed.ciphertext,
                &job_id,
                "video",
                &[20_u8; 32],
                &auth_hex
            )
            .is_err()
        );
        // Wrong AAD bindings (job_id / kind / gateway auth key) fail AEAD.
        assert!(
            open_durable_artifact(
                &sealed.ciphertext,
                &"cd".repeat(16),
                "video",
                &delivery_key,
                &auth_hex
            )
            .is_err()
        );
        assert!(
            open_durable_artifact(
                &sealed.ciphertext,
                &job_id,
                "image",
                &delivery_key,
                &auth_hex
            )
            .is_err()
        );
        assert!(
            open_durable_artifact(
                &sealed.ciphertext,
                &job_id,
                "video",
                &delivery_key,
                &"00".repeat(32)
            )
            .is_err()
        );
        // Bit-flip in ciphertext fails AEAD.
        let mut flipped = sealed.ciphertext.to_vec();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        assert!(
            open_durable_artifact(&flipped, &job_id, "video", &delivery_key, &auth_hex).is_err()
        );
    }

    #[test]
    fn seal_requires_verified_response_and_boolean_settled_while_allowing_background_retry() {
        let signing = SigningKey::from_bytes(&[7_u8; 32]);
        let delivery_key = [19_u8; 32];
        let job_id = "ab".repeat(16);
        let mp4 = sample_mp4();
        let sha = hex::encode(Sha256::digest(&mp4));
        let result = sample_video_result(&job_id, &sha);

        let mut unverified = result.clone();
        unverified["video"]["usage"]["responseVerified"] = json!(false);
        assert!(
            seal_durable_artifact(&SealInput {
                job_id: &job_id,
                kind: "video",
                result: &unverified,
                media_mime_type: "video/mp4",
                raw_media_bytes: &mp4,
                delivery_key: &delivery_key,
                authorization_key: &signing,
                created_at: 1_700_000_000,
            })
            .is_err()
        );
        let mut bad_settled = result.clone();
        bad_settled["video"]["usage"]["settled"] = json!("yes");
        assert!(
            seal_durable_artifact(&SealInput {
                job_id: &job_id,
                kind: "video",
                result: &bad_settled,
                media_mime_type: "video/mp4",
                raw_media_bytes: &mp4,
                delivery_key: &delivery_key,
                authorization_key: &signing,
                created_at: 1_700_000_000,
            })
            .is_err()
        );
        // Verified upstream result with background settlement retry (settled: false) still seals.
        let mut retrying_settlement = result;
        retrying_settlement["video"]["usage"]["settled"] = json!(false);
        assert!(
            seal_durable_artifact(&SealInput {
                job_id: &job_id,
                kind: "video",
                result: &retrying_settlement,
                media_mime_type: "video/mp4",
                raw_media_bytes: &mp4,
                delivery_key: &delivery_key,
                authorization_key: &signing,
                created_at: 1_700_000_000,
            })
            .is_ok()
        );
    }

    #[test]
    fn deterministic_cross_language_vector() {
        // Fixed vector verified identically by TypeScript sdk/test/durable.test.ts.
        let signing = SigningKey::from_bytes(&[0x42_u8; 32]);
        let auth_hex = hex::encode(signing.verifying_key().as_bytes());
        let delivery_key = [0x11_u8; 32];
        let nonce = [0x22_u8; 12];
        let job_id = "ab".repeat(16);
        let mp4 = sample_mp4();
        let sha = hex::encode(Sha256::digest(&mp4));
        let result = sample_video_result(&job_id, &sha);

        let sealed = seal_durable_artifact_with_nonce(
            &SealInput {
                job_id: &job_id,
                kind: "video",
                result: &result,
                media_mime_type: "video/mp4",
                raw_media_bytes: &mp4,
                delivery_key: &delivery_key,
                authorization_key: &signing,
                created_at: 1_765_000_000,
            },
            nonce,
        )
        .unwrap();

        let (meta, recovered) = open_durable_artifact(
            &sealed.ciphertext,
            &job_id,
            "video",
            &delivery_key,
            &auth_hex,
        )
        .unwrap();
        assert_eq!(recovered, mp4);
        assert_eq!(meta["media_sha256"], sha);
        // Check stable vector values match what TypeScript test verifies.
        assert_eq!(
            sealed.ciphertext_sha256,
            "8ce2adc373edcc9f2a21ccdc6edc0d7e9b9fa29adb1841b6294e96fa915dacc1"
        );
        assert_eq!(
            auth_hex,
            "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12"
        );
        assert_eq!(
            URL_SAFE_NO_PAD.encode(delivery_key),
            "ERERERERERERERERERERERERERERERERERERERERERE"
        );
        eprintln!(
            "CROSS_LANG_VECTOR auth_key={auth_hex} sha256={} b64={}",
            sealed.ciphertext_sha256,
            STANDARD.encode(&sealed.ciphertext)
        );
    }

    pub(crate) fn test_output() -> (
        crate::service::Output,
        mpsc::Receiver<std::result::Result<axum::body::Bytes, std::io::Error>>,
        ehbp::ResponseKeyMaterial,
    ) {
        use hpke::{Deserializable as _, Serializable as _, kem::X25519HkdfSha256};
        use rand::{SeedableRng as _, rngs::StdRng};

        let identity = Identity::generate();
        let public = <X25519HkdfSha256 as hpke::kem::Kem>::PublicKey::from_bytes(
            &hex::decode(&identity.public_hex).unwrap(),
        )
        .unwrap();
        let (enc, mut context) = hpke::setup_sender::<
            hpke::aead::AesGcm256,
            hpke::kdf::HkdfSha256,
            X25519HkdfSha256,
            _,
        >(
            &hpke::OpModeS::Base,
            &public,
            ehbp::HPKE_REQUEST_INFO,
            &mut StdRng::from_os_rng(),
        )
        .unwrap();
        let sealed_req = context.seal(b"{}", &[]).unwrap();
        let mut body = u32::try_from(sealed_req.len())
            .unwrap()
            .to_be_bytes()
            .to_vec();
        body.extend(sealed_req);
        let (_, reply) = identity.open(&hex::encode(enc.to_bytes()), &body).unwrap();
        let mut secret = [0_u8; 32];
        context.export(ehbp::EXPORT_LABEL, &mut secret).unwrap();
        let material = ehbp::derive_response_keys(
            &secret,
            &enc.to_bytes(),
            &hex::decode(&reply.nonce_hex).unwrap(),
        )
        .unwrap();
        let (sender, receiver) = mpsc::channel(16);
        (
            crate::service::Output {
                replay: None,
                reply,
                sender: Some(sender),
                digest: Sha256::new(),
                request_id: "ab".repeat(16),
                sequence: 0,
            },
            receiver,
            material,
        )
    }

    pub(crate) fn decrypt_frames(
        mut frames: Vec<Vec<u8>>,
        material: &ehbp::ResponseKeyMaterial,
    ) -> Vec<Value> {
        frames
            .drain(..)
            .enumerate()
            .map(|(seq, chunk)| {
                let len = u32::from_be_bytes(chunk[..4].try_into().unwrap()) as usize;
                assert_eq!(len + 4, chunk.len());
                let nonce = ehbp::compute_nonce(&material.nonce_base, seq as u64);
                let cipher = Aes256Gcm::new_from_slice(&material.key).unwrap();
                let plain = cipher
                    .decrypt(Nonce::from_slice(&nonce), &chunk[4..])
                    .unwrap();
                serde_json::from_slice(&plain).unwrap()
            })
            .collect()
    }

    #[tokio::test]
    async fn only_explicit_decline_sends_success_without_chunks() {
        let mut registry = MediaJobRegistry::default();
        let job = registry
            .insert(
                "account",
                &"ab".repeat(16),
                "image",
                CancellationToken::new(),
            )
            .unwrap();
        job.decline();
        registry.prune();
        assert!(job.is_finished());
        for first in [true, false] {
            let (mut output, mut rx, material) = test_output();
            stream_media_job(&job, &mut output, &CancellationToken::new(), first)
                .await
                .unwrap();
            drop(output);
            let mut frames = Vec::new();
            while let Some(item) = rx.recv().await {
                frames.push(item.unwrap().to_vec());
            }
            let decrypted = decrypt_frames(frames, &material);
            assert_eq!(decrypted.len(), 1 + usize::from(first));
            let terminal = decrypted.last().unwrap();
            assert_eq!(terminal["kind"], "terminal");
            assert_eq!(terminal["data"]["success"], true);
            assert_eq!(
                terminal["data"]["result"],
                json!({"overflow_admitted":false})
            );
        }
        job.cancellation.cancel();
        let (mut output, mut rx, _) = test_output();
        assert!(
            stream_media_job(&job, &mut output, &CancellationToken::new(), false)
                .await
                .is_err()
        );
        assert!(rx.try_recv().is_err());
        let (mut output, mut rx, material) = test_output();
        stream_completed_job(
            &job,
            "image_chunk",
            json!({}),
            None,
            BackupCopy::None,
            &mut output,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        let frames = decrypt_frames(vec![rx.recv().await.unwrap().unwrap().to_vec()], &material);
        assert_eq!(frames[0]["data"]["success"], false);
    }

    #[tokio::test]
    async fn decoupled_job_survives_subscriber_disconnect_and_resumes_cleanly() {
        let mut reg = MediaJobRegistry::default();
        let job_id = "ab".repeat(16);
        let cancel = CancellationToken::new();
        let job = reg
            .insert("account", &job_id, "video", cancel.clone())
            .unwrap();

        let (mut out1, mut rx1, mat1) = test_output();
        let disconnect1 = CancellationToken::new();
        let job_stream = Arc::clone(&job);
        let disconnect_clone = disconnect1.clone();
        let h1 = tokio::spawn(async move {
            stream_media_job(&job_stream, &mut out1, &disconnect_clone, true).await
        });

        let f0 = rx1.recv().await.unwrap().unwrap().to_vec();
        job.set_progress(json!({"stage":"generating","percent":25}));
        let f1 = rx1.recv().await.unwrap().unwrap().to_vec();
        let first_frames = decrypt_frames(vec![f0, f1], &mat1);
        assert_eq!(first_frames[0]["kind"], "accepted");
        assert_eq!(first_frames[1]["kind"], "video_progress");

        // Initial browser stream disconnects! Background job MUST NOT be cancelled.
        disconnect1.cancel();
        drop(rx1);
        assert!(h1.await.unwrap().is_err());
        assert!(!cancel.is_cancelled());

        // Progress while disconnected never blocks, and completion finishes into cache.
        job.set_progress(json!({"stage":"finishing","percent":99}));
        let b64 = Zeroizing::new(STANDARD.encode(sample_mp4()));
        job.complete(
            "video_chunk",
            json!({"upstream_response_verified":true}),
            Arc::new(b64),
            BackupCopy::Stored,
        );

        // Fresh session resumes and receives chunks + signed terminal from seq 0.
        let (mut out2, mut rx2, mat2) = test_output();
        let disconnect2 = CancellationToken::new();
        stream_media_job(&job, &mut out2, &disconnect2, false)
            .await
            .unwrap();
        drop(out2);
        let mut raw_frames = Vec::new();
        while let Some(item) = rx2.recv().await {
            raw_frames.push(item.unwrap().to_vec());
        }
        let resumed = decrypt_frames(raw_frames, &mat2);
        assert_eq!(resumed[0]["kind"], "video_chunk");
        assert_eq!(resumed[1]["kind"], "terminal");
        assert_eq!(resumed[1]["data"]["success"], true);

        // Once cache is evicted while a copy is stored, resume returns durable_dropbox_ready.
        if let MediaJobState::Completed { media_b64, .. } = &mut *job.state.lock().unwrap() {
            *media_b64 = None;
        }
        let (mut out3, mut rx3, mat3) = test_output();
        stream_media_job(&job, &mut out3, &CancellationToken::new(), false)
            .await
            .unwrap();
        drop(out3);
        let ready = decrypt_frames(vec![rx3.recv().await.unwrap().unwrap().to_vec()], &mat3);
        assert_eq!(ready[0]["kind"], "terminal");
        assert_eq!(ready[0]["data"]["result"]["durable_dropbox_ready"], true);
        assert_eq!(ready[0]["data"]["result"]["job_id"], job_id);
    }

    pub(crate) fn fixture_backend_state(
        base_url: String,
        signing: SigningKey,
    ) -> crate::service::State {
        let policy_key = SigningKey::from_bytes(&[1; 32]);
        let payload = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "schema_version": 2,
                "sequence": 1,
                "issued_at": now(),
                "expires_at": now() + 3600,
                "minimum_generation": 1,
                "config_repository": "fixture"
            }))
            .unwrap(),
        );
        let raw = URL_SAFE_NO_PAD.decode(&payload).unwrap();
        let sig = hex::encode(
            policy_key
                .sign(&[b"axiom-gateway-policy-v2\0", raw.as_slice()].concat())
                .to_bytes(),
        );
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            public_origin: "https://gateway.example".into(),
            backend_origin: base_url,
            publisher_key: hex::encode(policy_key.verifying_key().as_bytes()),
            browser_origins: vec![],
            max_concurrency: 2,
            max_sessions: 4,
            attestation_socket: "/missing.sock".into(),
            encryption_key_path: "/missing.enc".into(),
            authorization_key_path: "/missing.auth".into(),
            verifier: "/bin/false".into(),
            chutes_images: None,
        };
        let collector = crate::attestation::Collector::new(
            &config,
            "00".repeat(32),
            "00".repeat(32),
            axiom_gateway_protocol::SignedDocument {
                payload: String::new(),
                signature: String::new(),
            },
            axiom_gateway_protocol::SignedDocument {
                payload,
                signature: sig,
            },
            1,
        )
        .unwrap();
        crate::service::State {
            uploads: tokio::sync::Mutex::new(crate::uploads::Uploads::default()),
            media_jobs: tokio::sync::Mutex::new(MediaJobRegistry::default()),
            deliveries: crate::delivery::Deliveries::default(),
            config,
            identity: Arc::new(Identity::generate()),
            authorization_key: signing,
            chutes_images: None,
            shared_direct_config: None,
            http: reqwest::Client::new(),
            collector: tokio::sync::RwLock::new(collector),
            sessions: tokio::sync::Mutex::new(BTreeMap::new()),
            active: tokio::sync::Mutex::new(BTreeMap::new()),
            replays: Arc::new(crate::recovery::ReplayPool::default()),
            lease: tokio::sync::Mutex::new(Some(crate::service::Lease {
                token: Zeroizing::new("axl_fixture_lease_01234567890123456789012345".into()),
                expires_at: now() + 200,
            })),
            slots: crate::admission::ExecutionSlots::new(2),
            proof_slots: Arc::new(tokio::sync::Semaphore::new(2)),
            shutdown: CancellationToken::new(),
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn gateway_backend_job_client_signs_uploads_and_detects_cancel() {
        #[derive(Clone)]
        struct MockBackend {
            base_url: String,
            auth_vk: VerifyingKey,
            uploaded: Arc<StdMutex<Option<Vec<u8>>>>,
            completed_sha: Arc<StdMutex<Option<String>>>,
            cancelled: Arc<AtomicBool>,
        }

        fn verify_sig(mock: &MockBackend, headers: &HeaderMap, path: &str, body: &[u8]) {
            assert_eq!(
                headers.get("x-gateway-lease").unwrap().to_str().unwrap(),
                "axl_fixture_lease_01234567890123456789012345"
            );
            let sig_hex = headers
                .get("x-gateway-signature")
                .unwrap()
                .to_str()
                .unwrap();
            let sig = Signature::from_slice(&hex::decode(sig_hex).unwrap()).unwrap();
            let mut msg = Vec::new();
            msg.extend_from_slice(REQUEST_SIG_DOMAIN);
            msg.extend_from_slice(b"POST\0");
            msg.extend_from_slice(path.as_bytes());
            msg.push(0);
            msg.extend_from_slice(body);
            mock.auth_vk.verify_strict(&msg, &sig).unwrap();
        }

        let signing = SigningKey::from_bytes(&[9_u8; 32]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let mock = MockBackend {
            base_url: base_url.clone(),
            auth_vk: signing.verifying_key(),
            uploaded: Arc::new(StdMutex::new(None)),
            completed_sha: Arc::new(StdMutex::new(None)),
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        let uploaded_ref = Arc::clone(&mock.uploaded);
        let completed_ref = Arc::clone(&mock.completed_sha);
        let cancelled_ref = Arc::clone(&mock.cancelled);

        let app = Router::new()
            .route(
                "/api/v1/web-gateway/jobs/{job_id}/status",
                post(|AxumState(s): AxumState<MockBackend>, AxumPath(id): AxumPath<String>, h: HeaderMap, body: axum::body::Bytes| async move {
                    let path = format!("/api/v1/web-gateway/jobs/{id}/status");
                    verify_sig(&s, &h, &path, &body);
                    axum::Json(json!({"status":"running","cancelled": s.cancelled.load(Ordering::Acquire)}))
                }),
            )
            .route(
                "/api/v1/web-gateway/jobs/{job_id}/upload-grant",
                post(|AxumState(s): AxumState<MockBackend>, AxumPath(id): AxumPath<String>, h: HeaderMap, body: axum::body::Bytes| async move {
                    let path = format!("/api/v1/web-gateway/jobs/{id}/upload-grant");
                    verify_sig(&s, &h, &path, &body);
                    axum::Json(json!({"storage_enabled":true,"url": format!("{}/put/{id}", s.base_url)}))
                }),
            )
            .route(
                "/put/{job_id}",
                put(|AxumState(s): AxumState<MockBackend>, body: axum::body::Bytes| async move {
                    *s.uploaded.lock().unwrap() = Some(body.to_vec());
                    axum::http::StatusCode::OK
                }),
            )
            .route(
                "/api/v1/web-gateway/jobs/{job_id}/complete",
                post(|AxumState(s): AxumState<MockBackend>, AxumPath(id): AxumPath<String>, h: HeaderMap, body: axum::body::Bytes| async move {
                    let path = format!("/api/v1/web-gateway/jobs/{id}/complete");
                    verify_sig(&s, &h, &path, &body);
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    *s.completed_sha.lock().unwrap() = v["ciphertext_sha256"].as_str().map(str::to_owned);
                    axum::Json(json!({"status":"completed"}))
                }),
            )
            .with_state(mock);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let state = fixture_backend_state(base_url, signing);
        let job_id = "ab".repeat(16);
        let token = "axj_0123456789abcdef0123456789abcdef0123456789a";
        assert!(
            !report_status(&state, &job_id, token, Some(&"cc".repeat(32)), None)
                .await
                .unwrap()
        );
        cancelled_ref.store(true, Ordering::Release);
        assert!(
            report_status(&state, &job_id, token, None, None)
                .await
                .unwrap()
        );

        let mp4 = sample_mp4();
        let sha = hex::encode(Sha256::digest(&mp4));
        let sealed = seal_durable_artifact(&SealInput {
            job_id: &job_id,
            kind: "video",
            result: &sample_video_result(&job_id, &sha),
            media_mime_type: "video/mp4",
            raw_media_bytes: &mp4,
            delivery_key: &[5_u8; 32],
            authorization_key: &state.authorization_key,
            created_at: now(),
        })
        .unwrap();
        let url = request_upload(&state, &job_id, token, &sealed, Some(&"cd".repeat(16)))
            .await
            .unwrap()
            .unwrap();
        upload(&state, url, &sealed).await.unwrap();
        complete_upload(&state, &job_id, token, &sealed)
            .await
            .unwrap();
        assert_eq!(
            uploaded_ref.lock().unwrap().as_ref().unwrap(),
            &sealed.ciphertext
        );
        assert_eq!(
            completed_ref.lock().unwrap().as_deref(),
            Some(sealed.ciphertext_sha256.as_str())
        );
    }

    #[test]
    fn media_job_registry_allows_max_tier_concurrent_media_and_evicts_finished() {
        let mut registry = MediaJobRegistry::default();
        for idx in 0..8 {
            registry
                .insert(
                    "acct-max",
                    &format!("a{idx:031x}"),
                    "image",
                    CancellationToken::new(),
                )
                .unwrap();
        }
        for idx in 0..7 {
            registry
                .insert(
                    "acct-max",
                    &format!("b{idx:031x}"),
                    "video",
                    CancellationToken::new(),
                )
                .unwrap();
        }
        let finished = registry
            .insert(
                "acct-max",
                &format!("c{:031x}", 0),
                "image",
                CancellationToken::new(),
            )
            .unwrap();
        assert!(
            registry
                .insert(
                    "acct-max",
                    &format!("d{:031x}", 0),
                    "image",
                    CancellationToken::new(),
                )
                .is_err()
        );
        finished.fail(json!({"code": "CANCELLED"}));
        assert!(
            registry
                .insert(
                    "acct-max",
                    &format!("d{:031x}", 0),
                    "image",
                    CancellationToken::new(),
                )
                .is_ok()
        );
        assert!(registry.get("acct-max", &format!("c{:031x}", 0)).is_none());
    }
}
