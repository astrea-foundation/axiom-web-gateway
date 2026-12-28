use crate::{
    Config,
    attestation::Collector,
    chutes_image, now,
    sessions::{Activity, HEARTBEAT_SECONDS, IDLE_SECONDS},
    transport::{Identity, Reply},
};
use anyhow::{Context, Result, ensure};
use axiom_gateway_protocol::{
    PROTOCOL,
    authorization::{self, BrowserKey},
};
use axiom_web_gateway_core::{
    inference::{
        ImageDimensions, ImageGenerationProgress, ImageGenerationRequest, ImageGenerationStage,
        ImageQuality, InferenceRequest, MAX_GENERATED_IMAGE_BYTES, MAX_GENERATED_VIDEO_BYTES,
        ProviderEvent, VideoAspectRatio, VideoGenerationRequest,
    },
    openai_compat::{ChatCompletionRequest, CompatMode},
    secure_client::{
        ApiCredential, GeneratedImage, SecureClient, SecureClientConfig, SecurityState,
        SharedDirectConfig,
    },
};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, State as ExtractState},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse as _, Response},
    routing::{get, post},
};
use ed25519_dalek::Signer as _;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::sync::{Mutex, OwnedSemaphorePermit, RwLock, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

pub struct State {
    pub uploads: Mutex<crate::uploads::Uploads>,
    pub media_jobs: Mutex<crate::durable::MediaJobRegistry>,
    pub deliveries: crate::delivery::Deliveries,
    pub config: Config,
    pub identity: Arc<Identity>,
    pub authorization_key: ed25519_dalek::SigningKey,
    pub chutes_images: Option<chutes_image::Client>,
    pub shared_direct_config: Option<Arc<SharedDirectConfig>>,
    pub http: reqwest::Client,
    pub collector: RwLock<Arc<Collector>>,
    pub sessions: Mutex<BTreeMap<String, Arc<Session>>>,
    pub active: Mutex<BTreeMap<(String, String), ActiveRequest>>,
    pub replays: Arc<crate::recovery::ReplayPool>,
    pub lease: Mutex<Option<Lease>>,
    pub(crate) slots: crate::admission::ExecutionSlots,
    pub proof_slots: Arc<Semaphore>,
    pub shutdown: CancellationToken,
}
pub struct ActiveRequest {
    owner: [u8; 16],
    cancellation: CancellationToken,
}
pub struct Lease {
    pub(crate) token: Zeroizing<String>,
    pub(crate) expires_at: u64,
}
pub struct Session {
    id: String,
    account: String,
    key: BrowserKey,
    client: Arc<SecureClient>,
    relay_token_hash: String,
    relay_authority: Zeroizing<String>,
    expires_at: u64,
    activity: Arc<Activity>,
    replays: Mutex<BTreeMap<String, u64>>,
    requests: Mutex<BTreeMap<String, u64>>,
    replies: Mutex<BTreeMap<String, Arc<crate::recovery::Replay>>>,
}

// Match the verifier's clock tolerance, without extending a local lifetime.
fn delegation_deadline(remote: u64, current: u64, lifetime: u64) -> Result<u64> {
    let limit = current.checked_add(lifetime).context("invalid expiry")?;
    ensure!(
        remote > current && remote <= limit.saturating_add(60),
        "invalid delegation expiry"
    );
    Ok(remote.min(limit))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    protocol: String,
    session_id: Option<String>,
    proof: String,
    payload: String,
    #[serde(skip)]
    binary: Option<Zeroizing<Vec<u8>>>,
}

impl Envelope {
    fn decode(plaintext: &[u8]) -> Result<Self> {
        let Some(frame) = plaintext.strip_prefix(b"AXUPLD01") else {
            return Ok(serde_json::from_slice(plaintext)?);
        };
        let (length, rest) = frame
            .split_at_checked(4)
            .context("missing binary header length")?;
        let length = usize::try_from(u32::from_be_bytes(length.try_into()?))?;
        ensure!(length <= 16_384, "upload header too large");
        let (header, raw) = rest
            .split_at_checked(length)
            .context("missing binary header")?;
        ensure!(
            (1..=crate::uploads::CHUNK).contains(&raw.len()),
            "invalid binary chunk length"
        );
        let mut envelope: Self = serde_json::from_slice(header)?;
        envelope.binary = Some(Zeroizing::new(raw.to_vec()));
        Ok(envelope)
    }
    fn rpc_payload(&mut self) -> Result<RpcPayload> {
        let mut rpc: RpcPayload = serde_json::from_str(&self.payload)?;
        if rpc.temporary {
            ensure!(
                matches!(
                    rpc.operation,
                    Operation::Infer { .. }
                        | Operation::Image { delivery: None, .. }
                        | Operation::Video { delivery: None, .. }
                ),
                "temporary requests must use live inference or media"
            );
        }
        // The signed metadata contains the chunk digest. Only this operation
        // may have a binary tail, and the digest covers the complete tail.
        if let Operation::UploadBinary {
            chunk_sha256, data, ..
        } = &mut rpc.operation
        {
            let raw = self.binary.take().context("missing binary upload")?;
            ensure!(
                hex::encode(Sha256::digest(&*raw)) == *chunk_sha256,
                "invalid upload digest"
            );
            *data = raw;
        } else {
            ensure!(self.binary.is_none(), "unexpected binary body");
        }
        Ok(rpc)
    }
}
#[cfg(test)]
pub(super) fn assert_binary_fixture(frame: &[u8]) {
    let mut envelope = Envelope::decode(frame).unwrap();
    assert_eq!(envelope.protocol, PROTOCOL);
    let payload = envelope.rpc_payload().unwrap();
    assert_eq!(payload.request_id, "11".repeat(16));
    let Operation::UploadBinary {
        data,
        offset,
        final_chunk,
        upload_id,
        ..
    } = payload.operation
    else {
        panic!("expected binary upload")
    };
    assert_eq!(upload_id, "22".repeat(16));
    assert!(final_chunk && offset == 0);
    assert_eq!(&*data, &vec![241u8; crate::uploads::CHUNK]);
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionPayload {
    grant: String,
}
#[derive(Deserialize)]
struct RpcPayload {
    request_id: String,
    #[serde(default)]
    temporary: bool,
    #[serde(flatten)]
    operation: Operation,
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    Heartbeat,
    SessionClose,
    Models,
    Resume {
        target_request_id: String,
    },
    ImageCapabilities,
    Image {
        model: String,
        prompt: String,
        #[serde(default)]
        references: Vec<crate::uploads::ImageReference>,
        dimensions: Option<ImageDimensions>,
        aspect_ratio: Option<String>,
        #[serde(default)]
        quality: Option<ImageQuality>,
        #[serde(default)]
        image_queue: bool,
        #[serde(default)]
        overflow_only: bool,
        #[serde(default)]
        disable_chutes_overflow: bool,
        #[serde(default)]
        delivery: Option<crate::durable::DeliverySpec>,
    },
    VideoCapabilities,
    Video {
        model: String,
        prompt: String,
        #[serde(default)]
        references: Vec<crate::uploads::ImageReference>,
        #[serde(default)]
        opening_reference_index: Option<u32>,
        #[serde(default)]
        aspect_ratio: VideoAspectRatio,
        #[serde(default)]
        duration_seconds: Option<u32>,
        #[serde(default)]
        video_queue: bool,
        #[serde(default)]
        delivery: Option<crate::durable::DeliverySpec>,
    },
    Infer {
        request: Box<ChatCompletionRequest>,
        #[serde(default)]
        uploads: Vec<crate::uploads::Binding>,
        active_turn_start: Option<usize>,
    },
    UploadBegin {
        upload: crate::uploads::Begin,
        #[serde(default)]
        reuse_image: bool,
        image_handle: Option<String>,
    },
    UploadBinary {
        upload_id: String,
        offset: usize,
        final_chunk: bool,
        chunk_sha256: String,
        #[serde(skip)]
        data: Zeroizing<Vec<u8>>,
    },
    UploadChunk {
        upload_id: String,
        offset: usize,
        data: String,
        final_chunk: bool,
    },
    UploadAbort {
        target_request_id: String,
    },
    Cancel {
        target_request_id: String,
    },
}

impl RpcPayload {
    fn allows_reply_replay(&self) -> bool {
        !self.temporary && matches!(self.operation, Operation::Infer { .. })
    }
}

impl Operation {
    fn job_token(&self) -> Option<Zeroizing<String>> {
        match self {
            Self::Image { delivery, .. } | Self::Video { delivery, .. } => delivery
                .as_ref()
                .filter(|spec| spec.valid_job_token())
                .map(|spec| Zeroizing::new(spec.job_token.clone())),
            _ => None,
        }
    }
    fn timeout(&self) -> Duration {
        match self {
            // Match the relay's streaming deadline. The same deadline applies
            // to an active temporary request and to a replayable one.
            Self::Infer { .. } => Duration::from_secs(900),
            Self::Video {
                video_queue: true, ..
            } => Duration::from_secs(4500),
            Self::Video { .. } => Duration::from_secs(840),
            Self::Image {
                image_queue: true, ..
            } => {
                // The queue, generation grant and verified media delivery each need time.
                Duration::from_secs(2040)
            }
            _ => Duration::from_secs(600),
        }
    }
}

#[derive(Debug)]
struct SessionCapacity;
impl std::fmt::Display for SessionCapacity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("session capacity reached")
    }
}
impl std::error::Error for SessionCapacity {}

fn prune_locked(
    sessions: &mut BTreeMap<String, Arc<Session>>,
    uploads: &mut crate::uploads::Uploads,
    current: u64,
) {
    uploads.prune(current);
    sessions.retain(|id, session| {
        if session
            .activity
            .removable(current, session.expires_at, uploads.has_session(id))
        {
            uploads.discard_session(id);
            false
        } else {
            true
        }
    });
}

pub async fn prune_sessions(state: &State) {
    let mut sessions = state.sessions.lock().await;
    let mut uploads = state.uploads.lock().await;
    prune_locked(&mut sessions, &mut uploads, now());
}

fn admit_session(
    sessions: &mut BTreeMap<String, Arc<Session>>,
    uploads: &mut crate::uploads::Uploads,
    candidate: Arc<Session>,
    maximum: usize,
    current: u64,
) -> Result<()> {
    prune_locked(sessions, uploads, current);
    if sessions
        .values()
        .filter(|session| session.account == candidate.account)
        .count()
        >= 4
    {
        // Reclaim only this account's idle session. Never displace an in-flight
        // reply, upload, or another account's live session to admit a reload.
        let oldest = sessions
            .iter()
            .filter(|(id, session)| {
                session.account == candidate.account
                    && !session.activity.busy()
                    && !uploads.has_session(id)
            })
            .min_by_key(|(_, session)| session.activity.last_used())
            .map(|(id, _)| id.clone());
        let id = oldest.ok_or(SessionCapacity)?;
        sessions.remove(&id);
        uploads.discard_session(&id);
    }
    ensure!(sessions.len() < maximum, SessionCapacity);
    sessions.insert(candidate.id.clone(), candidate);
    Ok(())
}

const MAX_ACTIVE_REQUESTS_PER_ACCOUNT: usize = 24;
const MAX_REPLAYS_PER_SESSION: usize = 9;

#[derive(Debug)]
struct AccountLimitRejection {
    code: &'static str,
}

impl std::fmt::Display for AccountLimitRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("account limit reached")
    }
}

impl std::error::Error for AccountLimitRejection {}

fn is_free_tier_limit_code(code: &str) -> bool {
    matches!(
        code,
        "FREE_LIFETIME_IMAGE_LIMIT"
            | "FREE_LIFETIME_VIDEO_LIMIT"
            | "FREE_DAILY_IMAGE_LIMIT"
            | "FREE_DAILY_VIDEO_LIMIT"
            | "FREE_CONCURRENT_CHAT_LIMIT"
            | "FREE_CONCURRENT_IMAGE_LIMIT"
            | "FREE_CONCURRENT_VIDEO_LIMIT"
            | "FREE_MEDIA_TIER_REQUIRED"
    )
}

fn account_limit_from_wire(body: &[u8]) -> Option<AccountLimitRejection> {
    let parsed = serde_json::from_slice::<Value>(body).ok()?;
    let detail = parsed.get("detail")?;
    let code = match detail.get("code").and_then(Value::as_str)? {
        "free_lifetime_image_limit" => "FREE_LIFETIME_IMAGE_LIMIT",
        "free_daily_image_limit" => "FREE_DAILY_IMAGE_LIMIT",
        "free_lifetime_video_limit" => "FREE_LIFETIME_VIDEO_LIMIT",
        "free_daily_video_limit" => "FREE_DAILY_VIDEO_LIMIT",
        "free_concurrent_chat_limit" => "FREE_CONCURRENT_CHAT_LIMIT",
        "free_concurrent_image_limit" => "FREE_CONCURRENT_IMAGE_LIMIT",
        "free_concurrent_video_limit" => "FREE_CONCURRENT_VIDEO_LIMIT",
        "free_media_tier_required" => "FREE_MEDIA_TIER_REQUIRED",
        "concurrent_stream_limit" | "concurrent_chat_limit" => "CONCURRENT_CHAT_LIMIT",
        "concurrent_image_limit" => "CONCURRENT_IMAGE_LIMIT",
        "concurrent_video_limit" => "CONCURRENT_VIDEO_LIMIT",
        _ => return None,
    };
    Some(AccountLimitRejection { code })
}

async fn parse_overflow_response(mut response: reqwest::Response) -> Result<Value> {
    if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if chunk.len() > 4096usize.saturating_sub(bytes.len()) {
                break;
            }
            bytes.extend_from_slice(&chunk);
        }
        if let Some(limit) = account_limit_from_wire(&bytes) {
            return Err(anyhow::Error::new(limit).context(RequestPhase::Capacity));
        }
        return Err(chutes_image::OverflowAccountError {
            code: axiom_web_gateway_core::secure_client::SecureErrorCode::RateLimited,
            retry_at: None,
        }
        .into());
    }
    serde_json::from_slice(&chutes_image::bounded_account(response, 4096).await?)
        .context("invalid image overflow authorization response")
}

impl State {
    pub async fn lease(&self) -> Result<Zeroizing<String>> {
        let mut lease = self.lease.lock().await;
        if let Some(current) = lease.as_ref()
            && current.expires_at > now() + 30
        {
            return Ok(current.token.clone());
        }
        let challenge: Value = self.backend("challenges", json!({}), None).await?;
        let challenge = challenge["challenge"]
            .as_str()
            .context("invalid admission challenge")?
            .to_owned();
        let collector = Arc::clone(&*self.collector.read().await);
        let evidence = collector.proof(challenge.clone()).await?;
        crate::startup::phase("backend-register");
        let signature = self.sign(b"axiom-gateway-register-v2", challenge.as_bytes());
        let value = self
            .backend(
                "register",
                json!({"evidence":evidence,"signature":signature}),
                None,
            )
            .await?;
        crate::startup::phase("backend-lease");
        let token = value["lease"]
            .as_str()
            .context("invalid gateway lease")?
            .to_owned();
        let remote_expiry = value["expires_at"]
            .as_u64()
            .context("invalid lease expiry")?;
        let current = now();
        let expires_at =
            delegation_deadline(remote_expiry, current, 240)?.min(collector.evidence_expires_at());
        ensure!(
            token.starts_with("axl_") && expires_at > current,
            "invalid gateway admission"
        );
        *lease = Some(Lease {
            token: Zeroizing::new(token.clone()),
            expires_at,
        });
        Ok(Zeroizing::new(token))
    }
    /// Drop a rejected lease so that the next call obtains another one. Returns
    /// false for a recent lease: the rejection was not about its age.
    pub async fn renew_lease(&self) -> bool {
        let mut lease = self.lease.lock().await;
        if lease
            .as_ref()
            .is_some_and(|current| current.expires_at > now() + 180)
        {
            return false;
        }
        *lease = None;
        true
    }
    fn sign(&self, domain: &[u8], body: &[u8]) -> String {
        hex::encode(
            self.authorization_key
                .sign(&[domain, &[0], body].concat())
                .to_bytes(),
        )
    }
    async fn backend(&self, endpoint: &str, payload: Value, lease: Option<&str>) -> Result<Value> {
        let raw = Zeroizing::new(serde_json::to_vec(&payload)?);
        let mut request = self
            .http
            .post(format!(
                "{}/api/v1/web-gateway/{endpoint}",
                self.config.backend_origin
            ))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(lease) = lease {
            request = request.header("x-gateway-lease", lease).header(
                "x-gateway-signature",
                self.sign(b"axiom-gateway-exchange-v2", &raw),
            );
        }
        let mut response = request
            .body(raw.to_vec())
            .send()
            .await?
            .error_for_status()?;
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                bytes.len() + chunk.len() <= 16384,
                "backend delegation response exceeds limit"
            );
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).context("invalid backend delegation response")
    }

    async fn overflow_account(&self, authority: &str, mut payload: Value) -> Result<Value> {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        let lease = self.lease().await?;
        payload["delegation"] = json!(hex::encode(Sha256::digest(authority.as_bytes())));
        let raw = serde_json::to_vec(&payload)?;
        let document = json!({
            "payload": URL_SAFE_NO_PAD.encode(&raw),
            "signature": self.sign(b"axiom-gateway-image-overflow-v1", &raw),
        });
        let response = self
            .http
            .post(format!(
                "{}/api/v1/pool/image-overflow",
                self.config.backend_origin
            ))
            .bearer_auth(authority)
            .header("x-gateway-lease", lease.as_str())
            .timeout(Duration::from_secs(8))
            .json(&document)
            .send()
            .await?;
        parse_overflow_response(response).await
    }
}

pub fn router(state: Arc<State>) -> Result<Router> {
    let origins = state
        .config
        .browser_origins
        .iter()
        .map(|v| v.parse::<HeaderValue>())
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let cors = tower_http::cors::CorsLayer::new()
        .allow_origin(origins)
        .allow_methods([axum::http::Method::POST, axum::http::Method::GET])
        .allow_headers([
            header::CONTENT_TYPE,
            axum::http::HeaderName::from_static("axiom-encapsulated-key"),
        ])
        .expose_headers([axum::http::HeaderName::from_static("axiom-response-nonce")]);
    Ok(Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/attestation", post(proof))
        .route("/v1/session", post(session))
        .route("/v1/rpc", post(rpc))
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .layer(tower::limit::ConcurrencyLimitLayer::new(128))
        .layer(cors)
        .with_state(state))
}
fn rejected(status: StatusCode) -> Response {
    (status, "gateway request rejected").into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    challenge: String,
}
async fn proof(
    ExtractState(state): ExtractState<Arc<State>>,
    Json(challenge): Json<Challenge>,
) -> Response {
    let Ok(_permit) = state.proof_slots.clone().try_acquire_owned() else {
        return rejected(StatusCode::TOO_MANY_REQUESTS);
    };
    if challenge.challenge.len() != 64
        || hex::decode(&challenge.challenge).map_or(true, |v| v.len() != 32)
    {
        return rejected(StatusCode::BAD_REQUEST);
    }
    let collector = Arc::clone(&*state.collector.read().await);
    match tokio::time::timeout(
        Duration::from_secs(30),
        collector.proof(challenge.challenge),
    )
    .await
    {
        Ok(Ok(value)) => {
            let mut response = Json(value).into_response();
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        _ => rejected(StatusCode::SERVICE_UNAVAILABLE),
    }
}

fn open(state: &State, headers: &HeaderMap, body: &[u8]) -> Result<(Envelope, Reply)> {
    ensure!(!state.shutdown.is_cancelled(), "gateway unavailable");
    ensure!(
        state
            .collector
            .try_read()
            .is_ok_and(|collector| collector.is_fresh()),
        "gateway attestation expired"
    );
    ensure!(
        !headers.contains_key(header::AUTHORIZATION) && !headers.contains_key(header::COOKIE),
        "outer credentials forbidden"
    );
    let encapsulated = headers
        .get("axiom-encapsulated-key")
        .context("encrypted request required")?
        .to_str()?;
    let (plaintext, reply) = state.identity.open(encapsulated, body)?;
    let envelope = Envelope::decode(&plaintext)?;
    ensure!(
        envelope.protocol == PROTOCOL
            && envelope.proof.len() <= 8192
            && envelope.payload.len() <= 4 * 1024 * 1024,
        "invalid encrypted envelope"
    );
    Ok((envelope, reply))
}

fn session_ready_payload(
    state: &State,
    caps: &axiom_web_gateway_core::inference::DirectMediaCapabilities,
    id: &str,
    expires_at: u64,
) -> Value {
    let video_default_duration = if caps.video_durations_seconds.contains(&5) {
        Some(5u32)
    } else {
        caps.video_durations_seconds
            .first()
            .copied()
            .or_else(|| (caps.video_aspect_ratios.len() > 1).then_some(5u32))
    };
    json!({
        "protocol": PROTOCOL,
        "session_id": id,
        "expires_at": expires_at,
        "image_queue": 1,
        "image_overflow": u8::from(state.chutes_images.is_some()),
        "image_generation": u8::from(caps.image_generation || state.chutes_images.is_some()),
        "image_quality_modes": u8::from(caps.image_quality_modes),
        "image_ultra_enabled": u8::from(caps.image_ultra_enabled),
        "image_microusd_per_megapixel_step": caps.image_microusd_per_megapixel_step,
        "video_generation": u8::from(caps.video_generation),
        "video_aspect_ratios": caps.video_aspect_ratios,
        "video_duration_seconds": video_default_duration,
        "video_durations_seconds": caps.video_durations_seconds,
        "video_price_microusd_per_second": caps.video_price_microusd_per_second,
        "durable_jobs": 1,
        "binary_upload": 1,
        "image_reuse": 1,
        "historical_previews": 1,
        "active_image_turns": 1,
        "stream_recovery": 1,
        "temporary_chat": 1,
        "session_lifecycle": {
            "version": 1,
            "heartbeat_interval_seconds": HEARTBEAT_SECONDS,
            "idle_timeout_seconds": IDLE_SECONDS,
        },
    })
}

async fn session(
    ExtractState(state): ExtractState<Arc<State>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok((envelope, mut reply)) = open(&state, &headers, &body) else {
        return rejected(StatusCode::BAD_REQUEST);
    };
    let result = async {
        ensure!(
            envelope.session_id.is_none() && envelope.binary.is_none(),
            "invalid session request"
        );
        let payload: SessionPayload = serde_json::from_str(&envelope.payload)?;
        ensure!(
            payload.grant.len() == 47 && payload.grant.starts_with("axw_"),
            "invalid grant"
        );
        let lease = state.lease().await?;
        let authority = state
            .backend(
                "exchange",
                json!({"grant":payload.grant,"proof":envelope.proof,"payload":envelope.payload}),
                Some(&lease),
            )
            .await?;
        let account = authority["account_key"]
            .as_str()
            .context("missing tenant authority")?
            .to_owned();
        let key: BrowserKey = serde_json::from_value(authority["browser_key"].clone())?;
        let remote_expiry = authority["expires_at"]
            .as_u64()
            .context("invalid delegation expiry")?;
        let expires_at = delegation_deadline(remote_expiry, now(), 900)?;
        let token = authority["relay_token"]
            .as_str()
            .context("missing relay authority")?;
        ensure!(
            expires_at > now() && token.starts_with("axg_") && account.len() == 64,
            "invalid relay authority"
        );
        authorization::verify(
            &envelope.proof,
            &key,
            &payload.grant,
            &format!("{}/v1/session", state.config.public_origin),
            &state.identity.public_hex,
            &envelope.payload,
            now(),
        )?;
        let mut client_config = SecureClientConfig::new(&state.config.backend_origin)?;
        client_config.shared_direct_config = state.shared_direct_config.clone();
        let client = Arc::new(SecureClient::new(client_config, ApiCredential::new(token))?);
        let caps = client
            .direct_capabilities(state.shutdown.child_token())
            .await
            .unwrap_or_else(|_| client.current_direct_capabilities());
        let id = hex::encode(rand::random::<[u8; 32]>());
        let candidate = Arc::new(Session {
            id: id.clone(),
            account,
            key,
            client,
            relay_token_hash: hex::encode(Sha256::digest(token.as_bytes())),
            relay_authority: Zeroizing::new(token.to_owned()),
            expires_at,
            activity: Activity::new(now()),
            replays: Mutex::new(BTreeMap::new()),
            requests: Mutex::new(BTreeMap::new()),
            replies: Mutex::new(BTreeMap::new()),
        });
        let mut sessions = state.sessions.lock().await;
        let mut uploads = state.uploads.lock().await;
        admit_session(
            &mut sessions,
            &mut uploads,
            candidate,
            state.config.max_sessions,
            now(),
        )?;
        Ok::<_, anyhow::Error>(session_ready_payload(&state, &caps, &id, expires_at))
    }
    .await;
    let payload = match result {
        Ok(value) => json!({"success":true,"data":value}),
        Err(error) => {
            json!({"success":false,"code":if error.is::<SessionCapacity>() { "session_capacity" } else { "authorization_failed" }})
        }
    };
    match reply.frame(&payload) {
        Ok(bytes) => encrypted_response(&reply.nonce_hex, Body::from(bytes)),
        Err(_) => rejected(StatusCode::BAD_REQUEST),
    }
}

fn encrypted_response(nonce: &str, body: Body) -> Response {
    // Accept ownership so callers can move the nonce out of their reply state.
    let nonce = HeaderValue::from_str(nonce).expect("nonce is hex");
    let mut response = Response::new(body);
    response.headers_mut().insert("axiom-response-nonce", nonce);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn validate_current_session(
    sessions: &BTreeMap<String, Arc<Session>>,
    session: &Arc<Session>,
    operation: &Operation,
) -> Result<()> {
    ensure!(
        sessions
            .get(&session.id)
            .is_some_and(|entry| Arc::ptr_eq(entry, session)),
        "session replaced"
    );
    ensure!(session.expires_at > now(), "session expired");
    ensure!(
        !session.activity.closing()
            || matches!(
                operation,
                Operation::SessionClose | Operation::Cancel { .. }
            ),
        "session closed"
    );
    Ok(())
}

async fn authorize_rpc(
    state: &State,
    mut envelope: Envelope,
) -> Result<(Arc<Session>, RpcPayload, crate::sessions::Use)> {
    let payload = envelope.rpc_payload()?;
    let id = envelope.session_id.as_ref().context("missing session")?;
    let session = state
        .sessions
        .lock()
        .await
        .get(id)
        .cloned()
        .context("unknown session")?;
    ensure!(
        payload.request_id.len() == 32 && hex::decode(&payload.request_id)?.len() == 16,
        "invalid request identity"
    );
    let proof = authorization::verify(
        &envelope.proof,
        &session.key,
        id,
        &format!("{}/v1/rpc", state.config.public_origin),
        &state.identity.public_hex,
        &envelope.payload,
        now(),
    )?;
    let mut replays = session.replays.lock().await;
    replays.retain(|_, expiry| *expiry > now());
    ensure!(
        replays.len() < 4096 && !replays.contains_key(&proof.jti),
        "request replay or capacity limit"
    );
    let sessions = state.sessions.lock().await;
    // Keep the upload exception under the original map -> uploads lock order.
    ensure!(
        !session.activity.expired(now(), session.expires_at)
            || session.activity.busy()
            || state.uploads.lock().await.has_session(id),
        "session idle expired"
    );
    validate_current_session(&sessions, &session, &payload.operation)?;
    ensure!(
        proof.iat.saturating_add(60) >= now(),
        "request proof expired"
    );
    replays.insert(proof.jti, proof.iat + 91);
    drop(replays);
    session.activity.touch(now());
    let activity = session.activity.pin();
    drop(sessions);
    Ok::<_, anyhow::Error>((session, payload, activity))
}

async fn rpc(
    ExtractState(state): ExtractState<Arc<State>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok((envelope, reply)) = open(&state, &headers, &body) else {
        return rejected(StatusCode::BAD_REQUEST);
    };
    let result = authorize_rpc(&state, envelope).await;
    let Ok((session, payload, activity)) = result else {
        let mut reply = reply;
        return match reply.frame(&json!({"success":false,"code":"authorization_failed"})) {
            Ok(bytes) => encrypted_response(&reply.nonce_hex, Body::from(bytes)),
            Err(_) => rejected(StatusCode::BAD_REQUEST),
        };
    };
    // Reclaim terminal buffers on every RPC; memory is globally bounded even
    // when tabs disappear without closing their sessions.
    let sessions_snapshot: Vec<Arc<Session>> =
        state.sessions.lock().await.values().cloned().collect();
    for entry in &sessions_snapshot {
        entry
            .replies
            .lock()
            .await
            .retain(|_, value| !value.expired());
    }
    if let Operation::Resume { target_request_id } = &payload.operation {
        return resume_response(&state, &session, target_request_id, reply, activity).await;
    }
    if matches!(
        payload.operation,
        Operation::Video { .. } | Operation::Image { .. }
    ) {
        return media_rpc_response(&state, &session, payload, reply, activity).await;
    }
    standard_rpc_response(
        &state,
        &session,
        &sessions_snapshot,
        payload,
        reply,
        activity,
    )
    .await
}

async fn standard_rpc_response(
    state: &Arc<State>,
    session: &Arc<Session>,
    sessions_snapshot: &[Arc<Session>],
    payload: RpcPayload,
    reply: Reply,
    activity: crate::sessions::Use,
) -> Response {
    let buffer = if payload.allows_reply_replay() {
        acquire_replay(state, session, sessions_snapshot, &payload.request_id).await
    } else {
        None
    };
    let stream_replay = buffer.clone();
    let producer_replay = buffer.clone();
    let nonce = reply.nonce_hex.clone();
    let (sender, receiver) = mpsc::channel(16);
    let cancellation = state.shutdown.child_token();
    let stream_cancel = cancellation.clone();
    let state = Arc::clone(state);
    let session = Arc::clone(session);
    tokio::spawn(async move {
        let _activity = activity;
        let active_key = (session.account.clone(), payload.request_id.clone());
        let owner = rand::random::<[u8; 16]>();
        let mut output = Output {
            replay: buffer,
            reply,
            sender: Some(sender),
            digest: Sha256::new(),
            request_id: payload.request_id.clone(),
            sequence: 0,
        };
        let work = tokio::time::timeout(
            payload.operation.timeout(),
            execute(&state, &session, payload, &cancellation, owner, &mut output),
        );
        let result = if let Some(log) = producer_replay {
            tokio::select! {
                biased;
                () = log.abandoned() => { cancellation.cancel(); Ok(Err(anyhow::anyhow!("reply subscriber grace expired"))) }
                result = work => result,
            }
        } else {
            work.await
        };
        let mut active = state.active.lock().await;
        if active
            .get(&active_key)
            .is_some_and(|entry| entry.owner == owner)
        {
            active.remove(&active_key);
        }
        drop(active);
        match result {
            Ok(Ok(value)) if !cancellation.is_cancelled() => {
                let _ = output.terminal(true, value).await;
            }
            failure => {
                let error = match &failure {
                    Ok(Err(error)) => Some(error),
                    _ => None,
                };
                let result = request_failure(error, cancellation.is_cancelled());
                cancellation.cancel();
                let _ = output.terminal(false, result).await;
            }
        }
    });
    encrypted_response(
        &nonce,
        Body::from_stream(CancelStream {
            inner: tokio_stream::wrappers::ReceiverStream::new(receiver),
            cancellation: stream_cancel,
            replay: stream_replay,
        }),
    )
}

fn evict_finished_reply(replies: &mut BTreeMap<String, Arc<crate::recovery::Replay>>) -> bool {
    let target = replies
        .iter()
        .filter(|(_, log)| log.is_finished())
        .min_by_key(|(_, log)| (!log.is_delivered(), log.expires_at()))
        .map(|(id, _)| id.clone());
    if let Some(id) = target {
        replies.remove(&id);
        true
    } else {
        false
    }
}

async fn acquire_replay(
    state: &State,
    session: &Session,
    sessions: &[Arc<Session>],
    request_id: &str,
) -> Option<Arc<crate::recovery::Replay>> {
    {
        let mut replies = session.replies.lock().await;
        if replies.contains_key(request_id) {
            return None;
        }
        if replies.len() >= MAX_REPLAYS_PER_SESSION && !evict_finished_reply(&mut replies) {
            return None;
        }
        if let Some(log) = crate::recovery::Replay::new_in(&state.replays) {
            replies.insert(request_id.to_owned(), Arc::clone(&log));
            return Some(log);
        }
    }
    let mut candidate: Option<(usize, String, bool, u64)> = None;
    for (idx, entry) in sessions.iter().enumerate() {
        let replies = entry.replies.lock().await;
        for (id, log) in replies.iter() {
            if !log.is_finished() {
                continue;
            }
            let delivered = log.is_delivered();
            let expires = log.expires_at();
            if candidate
                .as_ref()
                .is_none_or(|(_, _, d, e)| (!delivered, expires) < (!*d, *e))
            {
                candidate = Some((idx, id.clone(), delivered, expires));
            }
        }
    }
    if let Some((idx, id, _, _)) = candidate {
        let mut replies = sessions[idx].replies.lock().await;
        if replies.get(&id).is_some_and(|log| log.is_finished()) {
            replies.remove(&id);
        }
    }
    let mut replies = session.replies.lock().await;
    if replies.contains_key(request_id)
        || (replies.len() >= MAX_REPLAYS_PER_SESSION && !evict_finished_reply(&mut replies))
    {
        return None;
    }
    crate::recovery::Replay::new_in(&state.replays).inspect(|log| {
        replies.insert(request_id.to_owned(), Arc::clone(log));
    })
}

async fn resume_response(
    state: &Arc<State>,
    session: &Arc<Session>,
    target: &str,
    mut reply: Reply,
    activity: crate::sessions::Use,
) -> Response {
    let log = session.replies.lock().await.get(target).cloned();
    if let Some(log) = log.filter(|log| !log.expired()) {
        let subscriber = log.attach();
        let nonce = reply.nonce_hex.clone();
        let (sender, receiver) = mpsc::channel(16);
        let cancel = state.shutdown.child_token();
        let expires = session.expires_at;
        tokio::spawn(async move {
            let (_activity, _subscriber) = (activity, subscriber);
            let mut index = 0;
            loop {
                let changed = log.changed.notified();
                if expires <= now() {
                    break;
                }
                match log.frame(index).await {
                    Ok((Some(frame), _)) => {
                        let Ok(bytes) = reply.frame(&frame) else {
                            break;
                        };
                        let sent = tokio::select! {
                            () = cancel.cancelled() => break,
                            result = tokio::time::timeout(Duration::from_secs(30), sender.send(Ok::<_, std::io::Error>(Bytes::from(bytes)))) => result,
                        };
                        if !matches!(sent, Ok(Ok(()))) {
                            break;
                        }
                        index += 1;
                    }
                    Ok((None, true)) => {
                        log.mark_delivered();
                        return;
                    }
                    Ok((None, false)) => tokio::select! {
                        () = cancel.cancelled() => break,
                        () = sender.closed() => break,
                        () = tokio::time::sleep(Duration::from_secs(30)) => {},
                        () = changed => {},
                    },
                    Err(_) => break,
                }
            }
            let _ = sender
                .send(Err(std::io::Error::other("response recovery interrupted")))
                .await;
        });
        return encrypted_response(
            &nonce,
            Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(receiver)),
        );
    }

    let Some(job) = state.media_jobs.lock().await.get(&session.account, target) else {
        return match reply.frame(&json!({"success":false,"code":"resume_unavailable"})) {
            Ok(bytes) => encrypted_response(&reply.nonce_hex, Body::from(bytes)),
            Err(_) => rejected(StatusCode::BAD_REQUEST),
        };
    };
    let reply = reply
        .with_image_limit(job.kind == "image")
        .with_video_limit(job.kind == "video");
    let nonce = reply.nonce_hex.clone();
    let (sender, receiver) = mpsc::channel(16);
    let stream_disconnect = state.shutdown.child_token();
    let stream_cancel = stream_disconnect.clone();
    let target_id = job.job_id.clone();
    tokio::spawn(async move {
        let _activity = activity;
        let mut output = Output {
            replay: None,
            reply,
            sender: Some(sender),
            digest: Sha256::new(),
            request_id: target_id,
            sequence: 0,
        };
        let _ =
            crate::durable::stream_media_job(&job, &mut output, &stream_disconnect, false).await;
    });
    encrypted_response(
        &nonce,
        Body::from_stream(CancelStream {
            inner: tokio_stream::wrappers::ReceiverStream::new(receiver),
            cancellation: stream_cancel,
            replay: None,
        }),
    )
}

struct CancelStream {
    inner: tokio_stream::wrappers::ReceiverStream<std::result::Result<Bytes, std::io::Error>>,
    cancellation: CancellationToken,
    replay: Option<Arc<crate::recovery::Replay>>,
}
impl futures_util::Stream for CancelStream {
    type Item = std::result::Result<Bytes, std::io::Error>;
    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let poll = std::pin::Pin::new(&mut self.inner).poll_next(context);
        if matches!(poll, std::task::Poll::Ready(None))
            && let Some(log) = &self.replay
            && log.is_finished()
            && !log.initial_detached()
        {
            log.mark_delivered();
        }
        poll
    }
}
impl Drop for CancelStream {
    fn drop(&mut self) {
        if let Some(log) = &self.replay {
            log.detach_initial();
        } else {
            self.cancellation.cancel();
        }
    }
}

pub(crate) struct Output {
    pub(crate) replay: Option<Arc<crate::recovery::Replay>>,
    pub(crate) reply: Reply,
    pub(crate) sender: Option<mpsc::Sender<std::result::Result<Bytes, std::io::Error>>>,
    pub(crate) digest: Sha256,
    pub(crate) request_id: String,
    pub(crate) sequence: u64,
}
impl Output {
    pub(crate) async fn send(&mut self, kind: &str, data: Value) -> Result<()> {
        let frame = json!({"protocol":PROTOCOL,"request_id":self.request_id,"sequence":self.sequence,"kind":kind,"data":data});
        let mut plaintext = Zeroizing::new(serde_json::to_vec(&frame)?);
        plaintext.push(b'\n');
        self.digest.update(&plaintext);
        let bytes = self.reply.frame(&frame)?;
        if let Some(log) = &self.replay {
            log.append(&frame).await?;
        }
        self.sequence += 1;
        if let Some(sender) = &self.sender {
            let sent =
                tokio::time::timeout(Duration::from_secs(30), sender.send(Ok(Bytes::from(bytes))))
                    .await;
            if matches!(sent, Ok(Ok(()))) {
                return Ok(());
            }
        }
        // The original stream must end without a terminal. Only the retained
        // transcript can continue, and only while every frame remains available.
        let log = self
            .replay
            .as_ref()
            .context("browser disconnected or stalled")?;
        ensure!(log.replayable().await, "response recovery unavailable");
        log.detach_initial();
        self.sender = None;
        Ok(())
    }
    pub(crate) async fn terminal(&mut self, success: bool, result: Value) -> Result<()> {
        let digest = hex::encode(self.digest.clone().finalize());
        self.send(
            "terminal",
            json!({"success":success,"transcript_sha256":digest,"result":result}),
        )
        .await
    }
}

async fn cancel_owned(state: &State, session: &Session, target_request_id: &str) -> Result<Value> {
    ensure!(target_request_id.len() == 32, "invalid cancellation target");
    let active = state.active.lock().await;
    let mut cancelled = false;
    if let Some(target) = active.get(&(session.account.clone(), target_request_id.to_owned())) {
        target.cancellation.cancel();
        cancelled = true;
    }
    drop(active);
    if let Some(job) = state
        .media_jobs
        .lock()
        .await
        .get(&session.account, target_request_id)
    {
        job.stop();
        cancelled = true;
    }
    if !cancelled {
        // Completion can race cancellation. Only this session's admission journal
        // permits success after the active operation has finished.
        ensure!(
            session
                .requests
                .lock()
                .await
                .get(target_request_id)
                .is_some_and(|expiry| *expiry > now()),
            "request not owned by account"
        );
    }
    Ok(json!({"cancelled": true}))
}

async fn discard_uploads(state: &State, session: &Session, target: &str) -> Result<Value> {
    state
        .uploads
        .lock()
        .await
        .discard(&session.account, &session.id, target);
    Ok(json!({"discarded": true}))
}

#[allow(clippy::too_many_lines)] // Keep the bounded authenticated operation dispatch together.
async fn execute(
    state: &Arc<State>,
    session: &Arc<Session>,
    payload: RpcPayload,
    cancellation: &CancellationToken,
    owner: [u8; 16],
    output: &mut Output,
) -> Result<Value> {
    match payload.operation {
        Operation::Resume { .. } => anyhow::bail!("resume must attach to its original execution"),
        Operation::Heartbeat => {
            session.activity.heartbeat(now());
            Ok(json!({"alive":true,"expires_at":session.expires_at}))
        }
        Operation::SessionClose => {
            let _sessions = state.sessions.lock().await;
            session.activity.close();
            state.uploads.lock().await.discard_session(&session.id);
            Ok(json!({"closed":true}))
        }
        Operation::UploadBegin {
            upload,
            reuse_image,
            image_handle,
        } => {
            ensure!(!reuse_image || upload.kind == "image", "images only");
            ensure!(
                image_handle
                    .as_ref()
                    .is_none_or(|h| reuse_image && h.len() == 32 && hex::decode(h).is_ok()),
                "invalid image handle"
            );
            let mut uploads = state.uploads.lock().await;
            ensure!(!session.activity.closing(), "session closed");
            let id = uploads.begin(
                &session.account,
                &session.id,
                upload,
                now(),
                session.expires_at,
            )?;
            if reuse_image {
                let (handle, reused) = uploads.offer_image(&id, image_handle.as_deref())?;
                return Ok(json!({"upload_id":id,"image_handle":handle,"reused":reused}));
            }
            Ok(json!({"upload_id": id}))
        }
        Operation::UploadBinary {
            upload_id,
            offset,
            data,
            final_chunk,
            ..
        } => {
            state.uploads.lock().await.append(
                &session.account,
                &session.id,
                &upload_id,
                offset,
                &data,
                final_chunk,
                now(),
            )?;
            Ok(json!({"stored": true}))
        }
        Operation::UploadChunk {
            upload_id,
            offset,
            data,
            final_chunk,
        } => {
            state.uploads.lock().await.chunk(
                &session.account,
                &session.id,
                &upload_id,
                offset,
                &data,
                final_chunk,
                now(),
            )?;
            Ok(json!({"stored": true}))
        }
        Operation::UploadAbort { target_request_id } => {
            discard_uploads(state, session, &target_request_id).await
        }
        Operation::Models => {
            let models = session.client.models(cancellation.clone()).await?;
            output.send("models", serde_json::to_value(models)?).await?;
            let caps = session.client.current_direct_capabilities();
            let video_default_duration = if caps.video_durations_seconds.contains(&5) {
                Some(5u32)
            } else {
                caps.video_durations_seconds
                    .first()
                    .copied()
                    .or_else(|| (caps.video_aspect_ratios.len() > 1).then_some(5u32))
            };
            Ok(json!({
                "image_generation": caps.image_generation || state.chutes_images.is_some(),
                "image_price_microusd": caps.image_price_microusd,
                "image_quality_modes": caps.image_quality_modes,
                "image_ultra_enabled": caps.image_ultra_enabled,
                "image_microusd_per_megapixel_step": caps.image_microusd_per_megapixel_step,
                "video_generation": caps.video_generation,
                "video_aspect_ratios": caps.video_aspect_ratios,
                "video_duration_seconds": video_default_duration,
                "video_durations_seconds": caps.video_durations_seconds,
                "video_price_microusd": caps.video_price_microusd,
                "video_price_microusd_per_second": caps.video_price_microusd_per_second,
            }))
        }
        Operation::ImageCapabilities => {
            let runtime = session
                .client
                .image_capabilities(cancellation.clone())
                .await
                .context(RequestPhase::UpstreamAttestation)?;
            Ok(json!({"capabilities":runtime}))
        }
        Operation::VideoCapabilities => {
            let runtime = session
                .client
                .video_capabilities(cancellation.clone())
                .await
                .context(RequestPhase::UpstreamAttestation)?;
            Ok(json!({"capabilities":runtime}))
        }
        Operation::Video { .. } | Operation::Image { .. } => {
            anyhow::bail!("media operations execute via decoupled job runner")
        }
        Operation::Cancel { target_request_id } => {
            cancel_owned(state, session, &target_request_id).await
        }
        Operation::Infer {
            request,
            uploads,
            active_turn_start,
        } => {
            let mut request = (*request).into_domain(CompatMode::Strict)?.request;
            let attached = state.uploads.lock().await.attach(
                &session.account,
                &session.id,
                &payload.request_id,
                &uploads,
                &mut request,
                now(),
            )?;
            let _permit = admit_execution(
                state,
                session,
                &payload.request_id,
                owner,
                cancellation,
                output,
            )
            .await?;
            infer(
                session,
                request,
                &attached.previews,
                active_turn_start,
                &payload.request_id,
                cancellation,
                output,
            )
            .await
        }
    }
}

#[derive(Debug)]
enum RequestPhase {
    RequestValidation,
    ModelCatalog,
    ModelSelection,
    TrustPolicy,
    UpstreamAttestation,
    UpstreamExchange,
    UploadBinding,
    Capacity,
}
impl std::fmt::Display for RequestPhase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::RequestValidation => "request_validation",
            Self::ModelCatalog => "model_catalog",
            Self::ModelSelection => "model_selection",
            Self::TrustPolicy => "trust_policy",
            Self::UpstreamAttestation => "upstream_attestation",
            Self::UpstreamExchange => "upstream_exchange",
            Self::UploadBinding => "upload_binding",
            Self::Capacity => "capacity",
        })
    }
}
impl std::error::Error for RequestPhase {}

async fn resolve_aspect_ratio(
    session: &Session,
    aspect: &str,
    quality: Option<ImageQuality>,
    overflow_only: bool,
    cancellation: &CancellationToken,
) -> Result<ImageDimensions> {
    ensure!(aspect.len() <= 16, "invalid image aspect ratio");
    let caps = session.client.current_direct_capabilities();
    let effective_quality = if quality.is_some() {
        quality
    } else if caps.image_quality_modes {
        Some(ImageQuality::Fast)
    } else {
        None
    };
    let default_policy = axiom_web_gateway_core::inference::ImageRuntimePolicy::default();
    let default_dims = match effective_quality {
        Some(q) => default_policy.dimensions_for_quality(aspect, q),
        None => default_policy.generation_dimensions(aspect),
    };
    if let Ok(dims) = default_dims {
        return Ok(dims);
    }
    ensure!(!overflow_only, "Unsupported image aspect ratio.");
    let runtime = session
        .client
        .image_capabilities(cancellation.clone())
        .await
        .context(RequestPhase::UpstreamAttestation)?;
    match effective_quality {
        Some(q) => runtime.dimensions_for_quality(aspect, q),
        None => runtime.generation_dimensions(aspect),
    }
    .map_err(anyhow::Error::msg)
}

enum PreparedMedia {
    Video {
        model: String,
        prompt: String,
        references: crate::uploads::ImageReferences,
        opening_reference_index: Option<u32>,
        aspect_ratio: VideoAspectRatio,
        duration_seconds: Option<u32>,
        video_queue: bool,
    },
    Image {
        model: String,
        prompt: String,
        references: crate::uploads::ImageReferences,
        dimensions: Option<ImageDimensions>,
        aspect_ratio: Option<String>,
        quality: Option<ImageQuality>,
        image_queue: bool,
        overflow_only: bool,
        disable_chutes_overflow: bool,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MediaRetention {
    LiveOnly,
    Recoverable,
}

struct AdmittedMedia {
    permit: OwnedSemaphorePermit,
    owner: [u8; 16],
    job: Arc<crate::durable::MediaJob>,
    delivery: Option<crate::durable::DeliveryConfig>,
    prepared: PreparedMedia,
    timeout: Duration,
}

#[allow(clippy::too_many_arguments)]
async fn reserve_media_execution(
    state: &State,
    session: &Session,
    request_id: &str,
    owner: [u8; 16],
    kind: &'static str,
    retention: MediaRetention,
    cancellation: &CancellationToken,
    timeout: Duration,
) -> Result<(OwnedSemaphorePermit, Arc<crate::durable::MediaJob>)> {
    let permit = state
        .slots
        .acquire(
            &state.http,
            &state.config.backend_origin,
            &session.relay_authority,
            cancellation,
        )
        .await;
    let active_key = (session.account.clone(), request_id.to_owned());
    let mut active = state.active.lock().await;
    ensure!(
        !active.contains_key(&active_key),
        "account concurrency reached"
    );
    if active
        .keys()
        .filter(|(account, _)| account == &session.account)
        .count()
        >= MAX_ACTIVE_REQUESTS_PER_ACCOUNT
    {
        let code = if kind == "video" {
            "CONCURRENT_VIDEO_LIMIT"
        } else {
            "CONCURRENT_IMAGE_LIMIT"
        };
        return Err(
            anyhow::Error::new(AccountLimitRejection { code }).context(RequestPhase::Capacity)
        );
    }
    let permit = permit.context(RequestPhase::Capacity)?;
    let mut requests = session.requests.lock().await;
    requests.retain(|_, expiry| *expiry > now());
    ensure!(
        requests.len() < 4096 && !requests.contains_key(request_id),
        "request already admitted"
    );
    let job = if retention == MediaRetention::LiveOnly {
        // Normal admission, accounting and cancellation still apply. Only the
        // producer and its original reader can hold the live media.
        ensure!(
            state
                .media_jobs
                .lock()
                .await
                .get(&session.account, request_id)
                .is_none(),
            "duplicate media job identity"
        );
        crate::durable::MediaJob::live(request_id, kind, cancellation.clone())
    } else {
        state.media_jobs.lock().await.insert(
            &session.account,
            request_id,
            kind,
            cancellation.clone(),
        )?
    };
    let expiry = session.expires_at.max(now() + timeout.as_secs());
    requests.insert(request_id.to_owned(), expiry);
    active.insert(
        active_key,
        ActiveRequest {
            owner,
            cancellation: cancellation.clone(),
        },
    );
    Ok((permit, job))
}

async fn release_active(state: &State, account: &str, request_id: &str, owner: [u8; 16]) {
    let mut active = state.active.lock().await;
    let key = (account.to_owned(), request_id.to_owned());
    if active.get(&key).is_some_and(|entry| entry.owner == owner) {
        active.remove(&key);
    }
}

async fn take_media_uploads(
    state: &State,
    session: &Session,
    request_id: &str,
    model: &str,
    references: &[crate::uploads::ImageReference],
    owner: [u8; 16],
) -> Result<crate::uploads::ImageReferences> {
    match state.uploads.lock().await.image_references(
        &session.account,
        &session.id,
        request_id,
        model,
        references,
        now(),
    ) {
        Ok(v) => Ok(v),
        Err(err) => {
            release_active(state, &session.account, request_id, owner).await;
            state
                .media_jobs
                .lock()
                .await
                .remove(&session.account, request_id);
            Err(err).context(RequestPhase::UploadBinding)
        }
    }
}

async fn prepare_media(
    state: &State,
    session: &Session,
    payload: RpcPayload,
    owner: [u8; 16],
    stream_disconnect: &CancellationToken,
) -> Result<AdmittedMedia> {
    let request_id = payload.request_id;
    let timeout = payload.operation.timeout();
    // A disconnect stops live work. Stopping the work on a provider error
    // must leave the reader connected to receive the authenticated failure.
    let (retention, job_cancellation) = if payload.temporary {
        (MediaRetention::LiveOnly, stream_disconnect.child_token())
    } else {
        (MediaRetention::Recoverable, state.shutdown.child_token())
    };
    match payload.operation {
        Operation::Video {
            model,
            prompt,
            references,
            opening_reference_index,
            aspect_ratio,
            duration_seconds,
            video_queue,
            delivery,
        } => {
            prepare_video_media(
                state,
                session,
                &request_id,
                owner,
                &job_cancellation,
                timeout,
                retention,
                model,
                prompt,
                references,
                opening_reference_index,
                aspect_ratio,
                duration_seconds,
                video_queue,
                delivery,
            )
            .await
        }
        Operation::Image {
            model,
            prompt,
            references,
            dimensions,
            aspect_ratio,
            quality,
            image_queue,
            overflow_only,
            disable_chutes_overflow,
            delivery,
        } => {
            prepare_image_media(
                state,
                session,
                &request_id,
                owner,
                &job_cancellation,
                timeout,
                retention,
                model,
                prompt,
                references,
                dimensions,
                aspect_ratio,
                quality,
                image_queue,
                overflow_only,
                disable_chutes_overflow,
                delivery,
            )
            .await
        }
        _ => anyhow::bail!("expected media operation"),
    }
}

#[allow(clippy::too_many_arguments)]
async fn prepare_video_media(
    state: &State,
    session: &Session,
    request_id: &str,
    owner: [u8; 16],
    job_cancellation: &CancellationToken,
    timeout: Duration,
    retention: MediaRetention,
    model: String,
    prompt: String,
    references: Vec<crate::uploads::ImageReference>,
    opening_reference_index: Option<u32>,
    aspect_ratio: VideoAspectRatio,
    duration_seconds: Option<u32>,
    video_queue: bool,
    delivery: Option<crate::durable::DeliverySpec>,
) -> Result<AdmittedMedia> {
    let delivery = delivery
        .map(crate::durable::DeliveryConfig::parse)
        .transpose()
        .context(RequestPhase::RequestValidation)?;
    ensure!(
        !prompt.trim().is_empty()
            && prompt.len() <= 8192
            && !references.is_empty()
            && references.len() <= 2,
        "invalid video request"
    );
    if let Some(index) = opening_reference_index {
        ensure!(
            (index as usize) < references.len(),
            "opening reference index out of range"
        );
    }
    let (permit, job) = reserve_media_execution(
        state,
        session,
        request_id,
        owner,
        "video",
        retention,
        job_cancellation,
        timeout,
    )
    .await?;
    let uploads =
        take_media_uploads(state, session, request_id, &model, &references, owner).await?;
    Ok(AdmittedMedia {
        permit,
        owner,
        job,
        delivery,
        prepared: PreparedMedia::Video {
            model,
            prompt,
            references: uploads,
            opening_reference_index,
            aspect_ratio,
            duration_seconds,
            video_queue,
        },
        timeout,
    })
}

#[allow(clippy::too_many_arguments)]
async fn prepare_image_media(
    state: &State,
    session: &Session,
    request_id: &str,
    owner: [u8; 16],
    job_cancellation: &CancellationToken,
    timeout: Duration,
    retention: MediaRetention,
    model: String,
    prompt: String,
    references: Vec<crate::uploads::ImageReference>,
    dimensions: Option<ImageDimensions>,
    aspect_ratio: Option<String>,
    quality: Option<ImageQuality>,
    image_queue: bool,
    overflow_only: bool,
    disable_chutes_overflow: bool,
    delivery: Option<crate::durable::DeliverySpec>,
) -> Result<AdmittedMedia> {
    let delivery = delivery
        .map(crate::durable::DeliveryConfig::parse)
        .transpose()
        .context(RequestPhase::RequestValidation)?;
    ensure!(
        !prompt.trim().is_empty() && prompt.len() <= 8192,
        "invalid image prompt"
    );
    ensure!(
        dimensions.is_none() || aspect_ratio.is_none(),
        "choose dimensions or aspect ratio"
    );
    ensure!(
        !overflow_only
            || (!disable_chutes_overflow
                && image_queue
                && (dimensions.is_some() || aspect_ratio.is_some())
                && references.is_empty()),
        "overflow-only images require the queue, explicit dimensions or aspect ratio, and no references"
    );
    let (permit, job) = reserve_media_execution(
        state,
        session,
        request_id,
        owner,
        "image",
        retention,
        job_cancellation,
        timeout,
    )
    .await?;
    let uploads =
        take_media_uploads(state, session, request_id, &model, &references, owner).await?;
    Ok(AdmittedMedia {
        permit,
        owner,
        job,
        delivery,
        prepared: PreparedMedia::Image {
            model,
            prompt,
            references: uploads,
            dimensions,
            aspect_ratio,
            quality,
            image_queue,
            overflow_only,
            disable_chutes_overflow,
        },
        timeout,
    })
}

fn durable_progress_payload(value: &Value) -> Value {
    let Some(obj) = value.as_object() else {
        return value.clone();
    };
    let mut out = serde_json::Map::new();
    for (key, field) in obj {
        if !matches!(key.as_str(), "queue" | "eta_seconds" | "queue_position") {
            out.insert(key.clone(), field.clone());
        }
    }
    if obj.get("stage").and_then(Value::as_str) == Some("queued")
        && let Some(queue) = obj.get("queue").and_then(Value::as_object)
    {
        let position = queue
            .get("position")
            .and_then(Value::as_u64)
            .filter(|n| *n > 0);
        let eta = queue
            .get("estimatedWaitSeconds")
            .and_then(Value::as_u64)
            .filter(|n| *n > 0);
        let mut clean_queue = serde_json::Map::new();
        if let Some(pos) = position {
            clean_queue.insert("position".into(), json!(pos));
            out.insert("queue_position".into(), json!(pos));
        }
        if let Some(seconds) = eta {
            clean_queue.insert("estimatedWaitSeconds".into(), json!(seconds));
            out.insert("eta_seconds".into(), json!(seconds));
        }
        if !clean_queue.is_empty() {
            out.insert("queue".into(), Value::Object(clean_queue));
        }
    }
    Value::Object(out)
}

fn should_report_durable_progress(
    last_stage: Option<&str>,
    last_eta: Option<u64>,
    next_stage: Option<&str>,
    next_eta: Option<u64>,
    elapsed: Duration,
) -> bool {
    next_stage != last_stage
        || next_eta.map(|eta| eta > 150) != last_eta.map(|eta| eta > 150)
        || elapsed >= Duration::from_secs(2)
}

async fn drive_media_future<T, P, Fut>(
    state: &Arc<State>,
    session: &Session,
    job: &crate::durable::MediaJob,
    delivery: Option<&crate::durable::DeliveryConfig>,
    mut receiver: mpsc::Receiver<P>,
    future: Fut,
) -> Result<T>
where
    P: serde::Serialize,
    Fut: std::future::Future<Output = Result<T>>,
{
    if let Some(del) = delivery
        && crate::durable::report_status(
            state,
            &job.job_id,
            &del.job_token,
            Some(&session.relay_token_hash),
            None,
        )
        .await
        .unwrap_or(false)
    {
        job.stop();
        anyhow::bail!("media request cancelled");
    }
    tokio::pin!(future);
    let mut last_report = std::time::Instant::now()
        .checked_sub(Duration::from_secs(5))
        .unwrap_or_else(std::time::Instant::now);
    let mut last_stage: Option<String> = None;
    let mut last_eta: Option<u64> = None;
    let mut heartbeat = tokio::time::interval(Duration::from_secs(15));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.tick().await;
    loop {
        tokio::select! {
            biased;
            () = job.cancellation.cancelled() => break,
            result = &mut future => return result.context(RequestPhase::UpstreamExchange),
            Some(progress) = receiver.recv() => {
                let value = serde_json::to_value(progress)?;
                job.set_progress(value.clone());
                let durable_value = durable_progress_payload(&value);
                let progress_stage = durable_value["stage"].as_str().map(str::to_owned);
                let progress_eta = durable_value["eta_seconds"].as_u64();
                if let Some(del) = delivery
                    && should_report_durable_progress(
                        last_stage.as_deref(),
                        last_eta,
                        progress_stage.as_deref(),
                        progress_eta,
                        last_report.elapsed(),
                    )
                {
                    last_stage = progress_stage;
                    last_eta = progress_eta;
                    last_report = std::time::Instant::now();
                    if crate::durable::report_status(
                        state,
                        &job.job_id,
                        &del.job_token,
                        Some(&session.relay_token_hash),
                        Some(&durable_value),
                    )
                    .await
                    .unwrap_or(false)
                    {
                        job.stop();
                        break;
                    }
                }
            }
            _ = heartbeat.tick(), if delivery.is_some() => {
                if let Some(del) = delivery
                    && crate::durable::report_status(
                        state,
                        &job.job_id,
                        &del.job_token,
                        Some(&session.relay_token_hash),
                        None,
                    )
                    .await
                    .unwrap_or(false)
                {
                    job.stop();
                    break;
                }
            }
        }
    }
    // The pool client owns the reservation ID. Give both queued and already
    // dispatched calls a chance to send their authenticated control request.
    drain_cancelled_media(receiver, &mut future).await
}

async fn drain_cancelled_media<T, P>(
    mut receiver: mpsc::Receiver<P>,
    future: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    receiver.close();
    let _ = tokio::time::timeout(Duration::from_secs(5), future).await;
    anyhow::bail!("media request cancelled")
}

enum CompletedMedia {
    Declined,
    Generated(GeneratedMedia),
}

struct GeneratedMedia {
    chunk_kind: &'static str,
    result: Value,
    media_b64: Arc<Zeroizing<String>>,
    mime_type: &'static str,
}

async fn execute_prepared_media(
    state: &Arc<State>,
    session: &Arc<Session>,
    job: &crate::durable::MediaJob,
    delivery: Option<&crate::durable::DeliveryConfig>,
    prepared: PreparedMedia,
) -> Result<CompletedMedia> {
    match prepared {
        PreparedMedia::Video { .. } => {
            Box::pin(execute_video_media(state, session, job, delivery, prepared)).await
        }
        PreparedMedia::Image { .. } => {
            Box::pin(execute_image_media(state, session, job, delivery, prepared)).await
        }
    }
}

async fn execute_video_media(
    state: &Arc<State>,
    session: &Arc<Session>,
    job: &crate::durable::MediaJob,
    delivery: Option<&crate::durable::DeliveryConfig>,
    prepared: PreparedMedia,
) -> Result<CompletedMedia> {
    let PreparedMedia::Video {
        model,
        prompt,
        references,
        opening_reference_index,
        aspect_ratio,
        duration_seconds,
        video_queue,
    } = prepared
    else {
        anyhow::bail!("expected video media");
    };
    let sources = references
        .images
        .iter()
        .map(|(id, image)| (id.as_str(), image))
        .collect::<Vec<_>>();
    let request = VideoGenerationRequest {
        aspect_ratio,
        duration_seconds,
        chat_model_id: &model,
        prompt: &prompt,
        references: &sources,
        opening_reference_index,
        seed: None,
        allow_long_queue: video_queue,
    };
    let (sender, receiver) = mpsc::channel(32);
    let future =
        session
            .client
            .video_request_with_progress(request, sender, job.cancellation.clone());
    let mut video = Box::pin(drive_media_future(
        state,
        session,
        job,
        delivery,
        receiver,
        async move { future.await.map_err(anyhow::Error::from) },
    ))
    .await?;
    ensure!(
        video.evidence.state == SecurityState::Verified && video.usage.response_verified,
        "video response authentication missing"
    );
    let data = Zeroizing::new(std::mem::take(&mut video.data));
    ensure!(
        !data.is_empty() && data.len() <= MAX_GENERATED_VIDEO_BYTES.div_ceil(3) * 4,
        "video response exceeds limit"
    );
    let length = data.len();
    let mut metadata = serde_json::to_value(video)?;
    metadata
        .as_object_mut()
        .context("invalid video metadata")?
        .remove("data");
    Ok(CompletedMedia::Generated(GeneratedMedia {
        chunk_kind: "video_chunk",
        result: json!({"upstream_response_verified":true,"video":metadata,"video_data_length":length}),
        media_b64: Arc::new(data),
        mime_type: "video/mp4",
    }))
}

fn finalize_image_media(mut image: GeneratedImage) -> Result<CompletedMedia> {
    ensure!(
        image.evidence.state == SecurityState::Verified && image.usage.response_verified,
        "image response authentication missing"
    );
    let mime = match image.mime_type.as_str() {
        "image/png" => "image/png",
        "image/jpeg" => "image/jpeg",
        _ => anyhow::bail!("unsupported generated image type"),
    };
    let data = Zeroizing::new(std::mem::take(&mut image.data));
    ensure!(
        !data.is_empty() && data.len() <= MAX_GENERATED_IMAGE_BYTES.div_ceil(3) * 4,
        "image response exceeds limit"
    );
    let length = data.len();
    let mut metadata = serde_json::to_value(image)?;
    metadata
        .as_object_mut()
        .context("invalid image metadata")?
        .remove("data");
    Ok(CompletedMedia::Generated(GeneratedMedia {
        chunk_kind: "image_chunk",
        result: json!({"upstream_response_verified":true,"image":metadata,"image_data_length":length}),
        media_b64: Arc::new(data),
        mime_type: mime,
    }))
}

async fn execute_image_media(
    state: &Arc<State>,
    session: &Arc<Session>,
    job: &crate::durable::MediaJob,
    delivery: Option<&crate::durable::DeliveryConfig>,
    prepared: PreparedMedia,
) -> Result<CompletedMedia> {
    let PreparedMedia::Image {
        model,
        prompt,
        references,
        dimensions,
        aspect_ratio,
        quality,
        image_queue,
        overflow_only,
        disable_chutes_overflow,
    } = prepared
    else {
        anyhow::bail!("expected image media");
    };
    let dimensions = if let Some(aspect) = aspect_ratio {
        Some(
            resolve_aspect_ratio(session, &aspect, quality, overflow_only, &job.cancellation)
                .await?,
        )
    } else {
        dimensions
    };
    let sources = references
        .images
        .iter()
        .map(|(id, image)| (id.as_str(), image))
        .collect::<Vec<_>>();
    let request = ImageGenerationRequest {
        chat_model_id: &model,
        prompt: &prompt,
        references: &sources,
        dimensions,
        quality,
        allow_long_queue: image_queue,
    };
    let (sender, receiver) = mpsc::channel(16);
    let future = async {
        if !disable_chutes_overflow
            && let Some(image) = Box::pin(try_chutes_image(
                state,
                session,
                &job.job_id,
                &request,
                &job.cancellation,
                &sender,
            ))
            .await?
        {
            return finalize_image_media(image);
        }
        ensure!(!job.cancellation.is_cancelled(), "image request cancelled");
        if overflow_only {
            return Ok(CompletedMedia::Declined);
        }
        finalize_image_media(
            session
                .client
                .image_request_with_progress(request, sender, job.cancellation.clone())
                .await?,
        )
    };
    Box::pin(drive_media_future(
        state, session, job, delivery, receiver, future,
    ))
    .await
}

// One maximum-size decode and seal at a time per process. The blocking
// task owns the permit even after cancellation drops its async waiter.
async fn seal_job(
    state: &Arc<State>,
    job: &Arc<crate::durable::MediaJob>,
    delivery: &crate::durable::DeliveryConfig,
    media: &GeneratedMedia,
) -> Result<crate::durable::SealedArtifact> {
    static SLOTS: Semaphore = Semaphore::const_new(1);
    let permit = SLOTS.acquire().await?;
    let state = Arc::clone(state);
    let job = Arc::clone(job);
    let key = delivery.delivery_key.clone();
    let result = media.result.clone();
    let mime = media.mime_type;
    let encoded = Arc::clone(&media.media_b64);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        ensure!(!job.is_stopped(), "media cancelled");
        let raw = crate::durable::decode_base64_media(&encoded)?;
        ensure!(!job.is_stopped(), "media cancelled");
        crate::durable::seal_durable_artifact(&crate::durable::SealInput {
            job_id: &job.job_id,
            kind: job.kind,
            result: &result,
            media_mime_type: mime,
            raw_media_bytes: &raw,
            delivery_key: &key,
            authorization_key: &state.authorization_key,
            created_at: now(),
        })
    })
    .await?
}

async fn run_media_job(
    state: Arc<State>,
    session: Arc<Session>,
    activity: crate::sessions::Use,
    admitted: AdmittedMedia,
) {
    let AdmittedMedia {
        permit,
        owner,
        job,
        delivery,
        prepared,
        timeout,
    } = admitted;
    let work = Box::pin(tokio::time::timeout(
        timeout,
        execute_prepared_media(&state, &session, &job, delivery.as_ref(), prepared),
    ))
    .await;
    release_active(&state, &session.account, &job.job_id, owner).await;
    let slot = (permit, activity);
    match work {
        Ok(Ok(CompletedMedia::Generated(media))) => {
            finish_media(&state, &job, delivery.as_ref(), media, slot).await;
        }
        Ok(Ok(CompletedMedia::Declined)) if !job.cancellation.is_cancelled() => {
            if let Some(del) = delivery.as_ref() {
                let failure = json!({"code": "OVERFLOW_DECLINED", "stage": "capacity"});
                crate::delivery::report_first(&state, &job.job_id, &del.job_token, &failure, None)
                    .await;
            }
            job.decline();
            state.media_jobs.lock().await.prune();
        }
        failure => {
            let error = failure.ok().and_then(Result::err);
            fail_media(&state, &job, delivery.as_ref(), error.as_ref(), None).await;
        }
    }
}

async fn fail_media(
    state: &Arc<State>,
    job: &crate::durable::MediaJob,
    delivery: Option<&crate::durable::DeliveryConfig>,
    error: Option<&anyhow::Error>,
    attempt: Option<&str>,
) {
    let result = request_failure(error, job.cancellation.is_cancelled());
    job.cancellation.cancel();
    if let Some(del) = delivery {
        // With an attempt the generation has finished, and no reader has seen
        // its result.
        let undelivered = json!({"code": "DELIVERY_FAILED", "stage": "delivery"});
        let failure = if attempt.is_some() && !job.is_stopped() {
            &undelivered
        } else {
            &result
        };
        crate::delivery::report_first(state, &job.job_id, &del.job_token, failure, attempt).await;
    }
    job.fail(result);
    state.media_jobs.lock().await.prune();
}

/// Hand a generated result to connected readers, then store its encrypted
/// copy. A shutdown ends generations, but not the delivery of finished ones.
async fn finish_media<S>(
    state: &Arc<State>,
    job: &Arc<crate::durable::MediaJob>,
    delivery: Option<&crate::durable::DeliveryConfig>,
    media: GeneratedMedia,
    slot: S,
) {
    use crate::durable::BackupCopy;
    let attempt = media.result[job.kind]["usage"]["requestId"]
        .as_str()
        .filter(|id| crate::durable::valid_job_id(id))
        .map(str::to_owned);
    // Sealing also verifies the result, so it comes before any delivery.
    let sealed = match delivery {
        Some(del) => tokio::select! {
            biased;
            () = job.released.cancelled() => Err(anyhow::anyhow!("media cancelled")),
            sealed = seal_job(state, job, del, &media) => sealed.map(Some),
        },
        None => Ok(None),
    };
    let sealed = match sealed {
        Ok(sealed) if !job.is_stopped() => sealed,
        other => {
            fail_media(
                state,
                job,
                delivery,
                other.err().as_ref(),
                attempt.as_deref(),
            )
            .await;
            return;
        }
    };
    let copy = sealed.as_ref().map_or(BackupCopy::None, |sealed| {
        BackupCopy::Pending(sealed.ciphertext_size)
    });
    job.complete(media.chunk_kind, media.result, media.media_b64, copy);
    drop(slot);
    state.media_jobs.lock().await.prune();
    if let (Some(del), Some(sealed)) = (delivery, sealed) {
        crate::delivery::deliver(state, job, del, sealed, attempt.as_deref()).await;
    }
}

/// Whether a refused request leaves its durable job without an owner here. A
/// repeated request must never end the job that already uses its identity.
async fn refuse_durable_job(
    state: &State,
    session: &Session,
    request_id: &str,
    kind: &'static str,
    error: &anyhow::Error,
    failure: &Value,
) -> bool {
    if !crate::durable::valid_job_id(request_id) {
        return false;
    }
    // Only a failed upload binding undoes an admission of this same request.
    if !matches!(
        error.downcast_ref::<RequestPhase>(),
        Some(RequestPhase::UploadBinding)
    ) && session.requests.lock().await.contains_key(request_id)
    {
        return false;
    }
    state
        .media_jobs
        .lock()
        .await
        .refuse(&session.account, request_id, kind, failure.clone())
}

async fn media_rpc_response(
    state: &Arc<State>,
    session: &Arc<Session>,
    payload: RpcPayload,
    reply: Reply,
    activity: crate::sessions::Use,
) -> Response {
    let kind = if matches!(payload.operation, Operation::Video { .. }) {
        "video"
    } else {
        "image"
    };
    let reply = reply
        .with_image_limit(kind == "image")
        .with_video_limit(kind == "video");
    let nonce = reply.nonce_hex.clone();
    let request_id = payload.request_id.clone();
    let owner = rand::random::<[u8; 16]>();
    let stream_disconnect = state.shutdown.child_token();
    let job_token = payload.operation.job_token();
    let admitted = match prepare_media(state, session, payload, owner, &stream_disconnect).await {
        Ok(v) => v,
        Err(error) => {
            let failure = request_failure(Some(&error), false);
            if let Some(token) = job_token
                && refuse_durable_job(state, session, &request_id, kind, &error, &failure).await
            {
                crate::delivery::report_first(state, &request_id, &token, &failure, None).await;
            }
            let (sender, receiver) = mpsc::channel(2);
            let mut output = Output {
                replay: None,
                reply,
                sender: Some(sender),
                digest: Sha256::new(),
                request_id,
                sequence: 0,
            };
            let _ = output.terminal(false, failure).await;
            return encrypted_response(
                &nonce,
                Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(receiver)),
            );
        }
    };

    let job = Arc::clone(&admitted.job);
    let stream_activity = session.activity.pin();
    state.deliveries.spawn(run_media_job(
        Arc::clone(state),
        Arc::clone(session),
        activity,
        admitted,
    ));

    let (sender, receiver) = mpsc::channel(16);
    let stream_cancel = stream_disconnect.clone();
    tokio::spawn(async move {
        let _activity = stream_activity;
        let mut output = Output {
            replay: None,
            reply,
            sender: Some(sender),
            digest: Sha256::new(),
            request_id,
            sequence: 0,
        };
        let _ = crate::durable::stream_media_job(&job, &mut output, &stream_disconnect, true).await;
    });
    encrypted_response(
        &nonce,
        Body::from_stream(CancelStream {
            inner: tokio_stream::wrappers::ReceiverStream::new(receiver),
            cancellation: stream_cancel,
            replay: None,
        }),
    )
}

pub(crate) fn request_failure(error: Option<&anyhow::Error>, cancelled: bool) -> Value {
    let secure = error
        .and_then(|e| e.downcast_ref::<axiom_web_gateway_core::secure_client::SecureClientError>());
    let limit = error.and_then(|e| e.downcast_ref::<AccountLimitRejection>());
    let overflow = error.and_then(|e| e.downcast_ref::<chutes_image::OverflowAccountError>());
    let code = if cancelled {
        "CANCELLED"
    } else if let Some(limit) = limit {
        limit.code
    } else if let Some(secure) = secure {
        secure.code().as_str()
    } else if let Some(overflow) = overflow {
        overflow.code.as_str()
    } else {
        "REQUEST_FAILED"
    };
    let retry_at = if limit.is_some() || is_free_tier_limit_code(code) {
        None
    } else {
        secure
            .and_then(axiom_web_gateway_core::secure_client::SecureClientError::retry_at)
            .or_else(|| overflow.and_then(|e| e.retry_at))
    };
    json!({
        "code": code,
        "stage": error.and_then(|e| e.downcast_ref::<RequestPhase>()).map(ToString::to_string),
        "retry_at": retry_at,
        // A measured local overflow before dispatch or an authenticated
        // pre-generation provider rejection. Generic failures stay terminal.
        "pre_generation": !cancelled && secure.is_some_and(|e| e.code().as_str() == "CONTEXT_LENGTH_EXCEEDED"),
    })
}

async fn admit_execution(
    state: &State,
    session: &Session,
    request_id: &str,
    owner: [u8; 16],
    cancellation: &CancellationToken,
    output: &mut Output,
) -> Result<OwnedSemaphorePermit> {
    let permit = state
        .slots
        .acquire(
            &state.http,
            &state.config.backend_origin,
            &session.relay_authority,
            cancellation,
        )
        .await;
    let active_key = (session.account.clone(), request_id.to_owned());
    let mut active = state.active.lock().await;
    ensure!(
        !active.contains_key(&active_key),
        "account concurrency reached"
    );
    if active
        .keys()
        .filter(|(account, _)| account == &session.account)
        .count()
        >= MAX_ACTIVE_REQUESTS_PER_ACCOUNT
    {
        return Err(anyhow::Error::new(AccountLimitRejection {
            code: "CONCURRENT_CHAT_LIMIT",
        })
        .context(RequestPhase::Capacity));
    }
    let permit = permit.context(RequestPhase::Capacity)?;
    let mut requests = session.requests.lock().await;
    requests.retain(|_, expiry| *expiry > now());
    ensure!(
        requests.len() < 4096 && !requests.contains_key(request_id),
        "request already admitted"
    );
    requests.insert(request_id.to_owned(), session.expires_at);
    active.insert(
        active_key,
        ActiveRequest {
            owner,
            cancellation: cancellation.clone(),
        },
    );
    drop(requests);
    drop(active);
    output
        .send("accepted", json!({"request_id":request_id}))
        .await?;
    Ok(permit)
}

fn overflow_progress(stage: ImageGenerationStage, percent: u8) -> ImageGenerationProgress {
    ImageGenerationProgress {
        stage,
        percent,
        queue: None,
    }
}

async fn try_chutes_image(
    state: &State,
    session: &Session,
    request_id: &str,
    request: &ImageGenerationRequest<'_>,
    cancellation: &CancellationToken,
    progress: &mpsc::Sender<ImageGenerationProgress>,
) -> Result<Option<GeneratedImage>> {
    let authority = session.relay_authority.as_str();
    let (Some(client), Some(size)) = (&state.chutes_images, chutes_image::eligible_size(request))
    else {
        return Ok(None);
    };
    let start = now();
    let prepared = tokio::select! {
        biased;
        () = cancellation.cancelled() => anyhow::bail!("image request cancelled"),
        prepared = async {
            let status = state.overflow_account(authority, json!({"op":"check","not_after":now()+30})).await?;
            ensure!(status["available"].as_bool() == Some(true), "image overflow is unavailable");
            client.prepare(request.prompt, size).await
        } => match prepared {
            Ok(value) => value,
            Err(error) => {
                if error.downcast_ref::<AccountLimitRejection>().is_some()
                    || error
                        .downcast_ref::<chutes_image::OverflowAccountError>()
                        .is_some_and(|e| {
                            matches!(
                                e.code,
                                axiom_web_gateway_core::secure_client::SecureErrorCode::InsufficientCredit
                                    | axiom_web_gateway_core::secure_client::SecureErrorCode::Authentication
                                    | axiom_web_gateway_core::secure_client::SecureErrorCode::TrialCapacity
                            )
                        })
                {
                    return Err(error);
                }
                // No prompt or grant has been sent. Use ordinary AstreaAI admission.
                return Ok(None);
            }
        },
    };
    let wire_sha256 = prepared.wire_sha256.clone();
    ensure!(!cancellation.is_cancelled(), "image request cancelled");
    let admission = state.overflow_account(authority, json!({
        "op": "reserve", "not_after": now()+30, "request_id": request_id, "wire_sha256": wire_sha256,
        "width": size.width, "height": size.height, "chute_id": chutes_image::CHUTE_ID,
    })).await?;
    let reservation = admission
        .get("reservation")
        .context("missing image overflow admission")?;
    if reservation.is_null() {
        return Ok(None);
    }
    let reservation_id = reservation["reservation_id"]
        .as_str()
        .context("missing image overflow reservation")?;
    let maximum = reservation["charge_microusd"]
        .as_u64()
        .context("missing image overflow price")?;
    ensure!(!cancellation.is_cancelled(), "image request cancelled");
    progress
        .send(overflow_progress(ImageGenerationStage::Generating, 1))
        .await?;
    // After dispatch, execution is potentially billable and the one-use nonce
    // is spent. Transport or authentication failures cannot switch providers.
    let (png, evidence) = tokio::select! {
        biased;
        () = cancellation.cancelled() => anyhow::bail!("image request cancelled"),
        result = client.invoke(prepared, size) => result?,
    };
    let completed_at = now();
    progress
        .send(overflow_progress(ImageGenerationStage::Finishing, 99))
        .await?;
    let receipt = json!({
        "op": "settle", "reservation_id": reservation_id, "request_id": request_id,
        "wire_sha256": wire_sha256, "completed_at": completed_at,
    });
    let settlement = match state.overflow_account(authority, receipt.clone()).await {
        Ok(settlement) => settlement,
        // An acknowledgement can be lost after commit. Resubmit only the
        // exact signed settlement; the provider invocation is never repeated.
        Err(_) => state.overflow_account(authority, receipt).await?,
    };
    ensure!(
        settlement["charge_microusd"].as_u64() == Some(maximum)
            && evidence
                .hard_expires_at_unix_seconds
                .is_some_and(|deadline| deadline > now()),
        "image overflow completion or settlement rejected",
    );
    Ok(Some(chutes_image::verified_image(
        request_id,
        request.chat_model_id,
        size,
        &png,
        evidence,
        maximum,
        start,
    )))
}

// The browser counts decoded uploads. Only the shared client knows the size
// of NEAR's prepared, encrypted JSON. Measure it before opening an upstream
// exchange so the browser can safely leave optional older pixels out.
async fn prepare_vision_input(
    client: &SecureClient,
    model: &axiom_web_gateway_core::inference::ModelInfo,
    request: InferenceRequest,
    previews: &[crate::uploads::Preview],
    active_turn_start: Option<usize>,
    cancellation: &CancellationToken,
) -> Result<InferenceRequest> {
    use axiom_web_gateway_core::{
        inference::ProviderFailureKind,
        secure_client::{
            NEAR_REQUEST_BUDGET_BYTES, SecureClientError, SecureErrorCode, near_request_bytes,
        },
    };
    if !model.supports_images || !request.messages.iter().any(|m| !m.images.is_empty()) {
        return Ok(request);
    }
    // Only NEAR has the lower, hex-expanded JSON budget. Tinfoil measures
    // serialized EHBP input against its own relay limit in the pinned adapter.
    // Direct owns its own image format and worker bounds.
    if model.provider_id != "near" {
        return Ok(request);
    }
    let mut prepared = if let Some(start) = active_turn_start {
        ensure!(
            request
                .messages
                .get(start)
                .is_some_and(|m| m.role == axiom_web_gateway_core::inference::ChatRole::User)
                && previews.iter().all(|p| p.message < start),
            "invalid active image turn"
        );
        client
            .prepare_turn_vision_request(model, request, start, cancellation)
            .await?
    } else {
        client
            .prepare_vision_request(model, request, cancellation)
            .await?
    };
    if near_request_bytes(model, &prepared)? <= NEAR_REQUEST_BUDGET_BYTES {
        return Ok(prepared);
    }
    prepared = crate::previews::fit_history(model, prepared, previews, cancellation).await?;
    if near_request_bytes(model, &prepared)? > NEAR_REQUEST_BUDGET_BYTES {
        return Err(SecureClientError::with_code(
            ProviderFailureKind::InvalidRequest,
            SecureErrorCode::ContextLengthExceeded,
            "Prepared image context exceeds the provider request budget.",
            false,
        )
        .into());
    }
    Ok(prepared)
}

async fn infer(
    session: &Session,
    mut request: InferenceRequest,
    previews: &[crate::uploads::Preview],
    active_turn_start: Option<usize>,
    id: &str,
    cancellation: &CancellationToken,
    output: &mut Output,
) -> Result<Value> {
    request.request_id = Some(id.into());
    request.stream = true;
    request
        .validate()
        .context(RequestPhase::RequestValidation)?;
    let models = session
        .client
        .models(cancellation.clone())
        .await
        .context(RequestPhase::ModelCatalog)?;
    let model = models
        .iter()
        .find(|m| m.id == request.model)
        .context(RequestPhase::ModelSelection)?;
    let request = prepare_vision_input(
        &session.client,
        model,
        request,
        previews,
        active_turn_start,
        cancellation,
    )
    .await
    .context(RequestPhase::RequestValidation)?;
    let policy = session
        .client
        .trust_policy(cancellation.clone())
        .await
        .context(RequestPhase::TrustPolicy)?;
    ensure!(
        policy.accepted_intel_statuses == ["UpToDate"],
        "weak upstream trust policy"
    );
    let mut upstream = session
        .client
        .establish(model, &policy, cancellation.clone())
        .await
        .context(RequestPhase::UpstreamAttestation)?;
    ensure!(
        upstream.evidence().state == SecurityState::Verified,
        "upstream attestation rejected"
    );
    output
        .send("upstream_proof", serde_json::to_value(upstream.evidence())?)
        .await?;
    let (sender, mut receiver) = mpsc::channel(16);
    let result = bridge(
        async {
            upstream
                .stream(request, sender, cancellation.clone())
                .await
                .map_err(Into::into)
        },
        &mut receiver,
        cancellation,
        output,
    )
    .await
    .context(RequestPhase::UpstreamExchange)?;
    Ok(
        json!({"response":{"assistant":{"text":result.assistant.text,"reasoning":result.assistant.reasoning,"tool_calls":result.assistant.tool_calls},"refusal":result.refusal,"usage":result.usage,"finish_reason":result.finish_reason},"upstream_response_verified":true}),
    )
}

async fn bridge<T>(
    future: impl std::future::Future<Output = Result<T>>,
    receiver: &mut mpsc::Receiver<ProviderEvent>,
    cancellation: &CancellationToken,
    output: &mut Output,
) -> Result<T> {
    let mut verified = false;
    let mut ended = false;
    let result = {
        tokio::pin!(future);
        loop {
            tokio::select! {
                () = cancellation.cancelled() => anyhow::bail!("request cancelled"),
                result = &mut future => break result,
                event = receiver.recv(), if !ended => {
                    if let Some(event) = event { forward(event, output, &mut verified).await?; } else { ended = true; }
                },
            }
        }
    }?;
    while let Some(event) = receiver.recv().await {
        forward(event, output, &mut verified).await?;
    }
    ensure!(
        verified && !cancellation.is_cancelled(),
        "upstream terminal authentication missing"
    );
    Ok(result)
}

async fn forward(event: ProviderEvent, output: &mut Output, verified: &mut bool) -> Result<()> {
    match event {
        ProviderEvent::ResponseVerified => { *verified = true; },
        ProviderEvent::TextDelta(value) => output.send("text_delta", json!({"text":value,"provisional":true})).await?,
        ProviderEvent::ReasoningDelta(value) => output.send("reasoning_delta", json!({"text":value,"provisional":true})).await?,
        ProviderEvent::RefusalDelta(value) => output.send("refusal_delta", json!({"text":value,"provisional":true})).await?,
        ProviderEvent::ToolCallStarted => output.send("tool_call_started", json!({})).await?,
        ProviderEvent::ToolCallDelta(value) => output.send("tool_call_delta", json!({"index":value.index,"id":value.id,"name":value.name,"arguments":value.arguments})).await?,
        ProviderEvent::Usage { input_tokens, output_tokens } => output.send("usage", json!({"input_tokens":input_tokens,"output_tokens":output_tokens})).await?,
        ProviderEvent::Accounting(value) => output.send("accounting", serde_json::to_value(value)?).await?,
        ProviderEvent::SecurityEvidence(value) => {
            ensure!(value.state == SecurityState::Verified, "upstream evidence became unverified");
            output.send("upstream_proof", serde_json::to_value(value)?).await?;
        },
        ProviderEvent::Finished(_) | ProviderEvent::SecurityState(_) | ProviderEvent::Status { .. } => {},
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stop_drives_controller_cleanup_without_publishing_a_late_result() {
        let (progress, receiver) = mpsc::channel(1);
        progress.send(1).await.unwrap();
        let mut settled = false;
        let result = drain_cancelled_media(receiver, async {
            // Pending updates must unblock before the provider can send control.
            assert!(progress.send(2).await.is_err());
            tokio::task::yield_now().await;
            settled = true;
            Ok("late output")
        })
        .await;
        assert!(settled);
        assert!(result.is_err());
    }

    #[test]
    fn image_queue_requires_an_explicit_rpc_opt_in() {
        let mut payload = json!({"op": "image", "model": "fixture", "prompt": "A quiet lake"});
        let legacy: Operation = serde_json::from_value(payload.clone()).unwrap();
        assert!(matches!(
            legacy,
            Operation::Image {
                image_queue: false,
                overflow_only: false,
                ..
            }
        ));
        assert_eq!(legacy.timeout(), Duration::from_secs(600));
        payload["disable_chutes_overflow"] = json!(true);
        assert!(matches!(
            serde_json::from_value::<Operation>(payload.clone()).unwrap(),
            Operation::Image {
                disable_chutes_overflow: true,
                ..
            }
        ));
        payload
            .as_object_mut()
            .unwrap()
            .remove("disable_chutes_overflow");
        payload["image_queue"] = json!(true);
        let queued: Operation = serde_json::from_value(payload.clone()).unwrap();
        assert!(matches!(
            queued,
            Operation::Image {
                image_queue: true,
                ..
            }
        ));
        assert_eq!(queued.timeout(), Duration::from_secs(2040));
        payload["overflow_only"] = json!(true);
        assert!(matches!(
            serde_json::from_value::<Operation>(payload.clone()).unwrap(),
            Operation::Image {
                image_queue: true,
                overflow_only: true,
                quality: None,
                ..
            }
        ));
        payload["quality"] = json!("quality");
        assert!(matches!(
            serde_json::from_value::<Operation>(payload.clone()).unwrap(),
            Operation::Image {
                quality: Some(ImageQuality::Quality),
                ..
            }
        ));
        payload["quality"] = json!("ultra");
        assert!(matches!(
            serde_json::from_value::<Operation>(payload.clone()).unwrap(),
            Operation::Image {
                quality: Some(ImageQuality::Ultra),
                ..
            }
        ));
        payload["quality"] = json!("bogus");
        assert!(serde_json::from_value::<Operation>(payload.clone()).is_err());
        payload["quality"] = json!("fast");
        payload["image_queue"] = json!("true");
        assert!(serde_json::from_value::<Operation>(payload).is_err());
    }

    #[test]
    fn video_rpc_options_parse_strictly() {
        let video_caps: Operation =
            serde_json::from_value(json!({"op": "video_capabilities"})).unwrap();
        assert!(matches!(video_caps, Operation::VideoCapabilities));
        let video: Operation = serde_json::from_value(json!({
            "op": "video",
            "model": "near-model",
            "prompt": "animate <Picture 1>",
            "references": [],
            "opening_reference_index": 0,
            "video_queue": true
        }))
        .unwrap();
        assert!(matches!(
            video,
            Operation::Video {
                video_queue: true,
                opening_reference_index: Some(0),
                aspect_ratio: VideoAspectRatio::Square,
                duration_seconds: None,
                ..
            }
        ));
        assert_eq!(video.timeout(), Duration::from_secs(4500));

        let wide_video: Operation = serde_json::from_value(json!({
            "op": "video",
            "model": "near-model",
            "prompt": "animate <Picture 1>",
            "references": [],
            "aspect_ratio": "16:9",
            "duration_seconds": 5,
            "video_queue": true
        }))
        .unwrap();
        assert!(matches!(
            wide_video,
            Operation::Video {
                aspect_ratio: VideoAspectRatio::Landscape,
                duration_seconds: Some(5),
                ..
            }
        ));
        assert!(
            serde_json::from_value::<Operation>(json!({
                "op": "video",
                "model": "near-model",
                "prompt": "animate <Picture 1>",
                "references": [],
                "aspect_ratio": "21:9"
            }))
            .is_err()
        );
    }

    #[test]
    fn durable_media_delivery_contract_parses_strictly() {
        let durable_video: Operation = serde_json::from_value(json!({
            "op": "video",
            "model": "near-model",
            "prompt": "animate <Picture 1>",
            "references": [],
            "delivery": {
                "job_token": "axj_0123456789abcdef0123456789abcdef0123456789a",
                "delivery_key_b64": "ERERERERERERERERERERERERERERERERERERERERERE"
            }
        }))
        .unwrap();
        let Operation::Video { delivery, .. } = durable_video else {
            panic!("expected video operation");
        };
        assert!(crate::durable::DeliveryConfig::parse(delivery.unwrap()).is_ok());
        assert!(
            serde_json::from_value::<Operation>(json!({
                "op": "image",
                "model": "near-model",
                "prompt": "sky",
                "delivery": {
                    "job_token": "axj_0123456789abcdef0123456789abcdef0123456789a",
                    "delivery_key_b64": "ERERERERERERERERERERERERERERERERERERERERERE",
                    "extra": true
                }
            }))
            .is_err()
        );
    }

    pub(super) fn fixture_session(id: u8, account: &str, current: u64) -> Arc<Session> {
        Arc::new(Session {
            id: format!("{id:064x}"),
            account: account.into(),
            key: BrowserKey {
                kty: "EC".into(),
                crv: "P-256".into(),
                x: String::new(),
                y: String::new(),
            },
            client: Arc::new(
                SecureClient::new(
                    SecureClientConfig::new("https://backend.example").unwrap(),
                    ApiCredential::new("synthetic-registry-fixture"),
                )
                .unwrap(),
            ),
            relay_token_hash: "00".repeat(32),
            relay_authority: Zeroizing::new(String::new()),
            expires_at: current + 900,
            activity: Activity::new(current),
            replays: Mutex::new(BTreeMap::new()),
            requests: Mutex::new(BTreeMap::new()),
            replies: Mutex::new(BTreeMap::new()),
        })
    }

    #[test]
    fn late_authorization_rejects_replacement_and_close() {
        let session = fixture_session(1, "original", now());
        let mut sessions = BTreeMap::from([(session.id.clone(), session.clone())]);
        validate_current_session(&sessions, &session, &Operation::Heartbeat).unwrap();
        sessions.insert(session.id.clone(), fixture_session(1, "other", now()));
        assert!(validate_current_session(&sessions, &session, &Operation::Heartbeat).is_err());
        sessions.insert(session.id.clone(), session.clone());
        session.activity.close();
        assert!(validate_current_session(&sessions, &session, &Operation::Heartbeat).is_err());
        validate_current_session(&sessions, &session, &Operation::SessionClose).unwrap();
    }

    #[test]
    fn repeated_reload_admission_preserves_a_reply_and_its_pending_upload() {
        let current = now();
        let mut sessions = BTreeMap::new();
        let mut uploads = crate::uploads::Uploads::default();
        let reply = fixture_session(1, "account", current);
        let upload = fixture_session(2, "account", current);
        let _reply = reply.activity.pin();
        uploads
            .begin(
                "account",
                &upload.id,
                crate::uploads::Begin {
                    target_request_id: "ab".repeat(16),
                    model: "fixture-model".into(),
                    kind: "image".into(),
                    name: "fixture.png".into(),
                    mime_type: "image/png".into(),
                    length: 1,
                    sha256: hex::encode(Sha256::digest([1_u8])),
                },
                current,
                upload.expires_at,
            )
            .unwrap();
        admit_session(&mut sessions, &mut uploads, Arc::clone(&reply), 32, current).unwrap();
        admit_session(
            &mut sessions,
            &mut uploads,
            Arc::clone(&upload),
            32,
            current,
        )
        .unwrap();
        for id in 3..25 {
            admit_session(
                &mut sessions,
                &mut uploads,
                fixture_session(id, "account", current + u64::from(id)),
                32,
                current,
            )
            .unwrap();
            assert!(sessions.len() <= 4);
            assert!(sessions.contains_key(&reply.id));
            assert!(sessions.contains_key(&upload.id));
            assert!(uploads.has_session(&upload.id));
        }
    }

    #[test]
    fn capacity_errors_never_displace_active_operations_or_other_accounts() {
        let current = now();
        let mut sessions = BTreeMap::new();
        let mut uploads = crate::uploads::Uploads::default();
        let mut pins = Vec::new();
        for id in 0..4 {
            let session = fixture_session(id, "account", current);
            pins.push(session.activity.pin());
            admit_session(&mut sessions, &mut uploads, session, 8, current).unwrap();
        }
        let error = admit_session(
            &mut sessions,
            &mut uploads,
            fixture_session(9, "account", current),
            8,
            current,
        )
        .unwrap_err();
        assert!(error.is::<SessionCapacity>());
        assert_eq!(sessions.len(), 4);
        let error = admit_session(
            &mut sessions,
            &mut uploads,
            fixture_session(10, "other", current),
            4,
            current,
        )
        .unwrap_err();
        assert!(error.is::<SessionCapacity>());
        assert_eq!(sessions.len(), 4);
    }

    #[test]
    fn explicit_release_is_reclaimed_only_after_the_last_response_finishes() {
        let current = now();
        let session = fixture_session(1, "account", current);
        let active = session.activity.pin();
        let mut sessions = BTreeMap::from([(session.id.clone(), Arc::clone(&session))]);
        let mut uploads = crate::uploads::Uploads::default();
        session.activity.close();
        prune_locked(&mut sessions, &mut uploads, current);
        assert_eq!(sessions.len(), 1);
        drop(active);
        prune_locked(&mut sessions, &mut uploads, current);
        assert!(sessions.is_empty());
    }

    #[test]
    fn cross_clock_delegation_never_extends_the_local_lifetime() {
        assert_eq!(delegation_deadline(1242, 1000, 240).unwrap(), 1240);
        assert_eq!(delegation_deadline(1238, 1000, 240).unwrap(), 1238);
        for expiry in [999, 1000, 1301, u64::MAX] {
            assert!(delegation_deadline(expiry, 1000, 240).is_err());
        }
    }
    use hpke::{Deserializable as _, Serializable as _, kem::X25519HkdfSha256};
    use rand::{SeedableRng as _, rngs::StdRng};

    pub(super) fn output() -> (
        Output,
        mpsc::Receiver<std::result::Result<Bytes, std::io::Error>>,
    ) {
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
        let ciphertext = context.seal(b"{}", &[]).unwrap();
        let mut body = u32::try_from(ciphertext.len())
            .unwrap()
            .to_be_bytes()
            .to_vec();
        body.extend(ciphertext);
        let (_, reply) = identity.open(&hex::encode(enc.to_bytes()), &body).unwrap();
        let (sender, receiver) = mpsc::channel(16);
        (
            Output {
                replay: None,
                reply,
                sender: Some(sender),
                digest: Sha256::new(),
                request_id: "ab".repeat(16),
                sequence: 0,
            },
            receiver,
        )
    }

    #[test]
    fn temporary_operations_exclude_reply_replay_and_durable_media() {
        let parse = |mut value: Value| {
            value["request_id"] = json!("55".repeat(16));
            Envelope {
                protocol: PROTOCOL.into(),
                session_id: None,
                proof: String::new(),
                payload: value.to_string(),
                binary: None,
            }
            .rpc_payload()
        };
        let mut infer = json!({"op":"infer","request":{"model":"test","messages":[{"role":"user","content":"Hello"}],"stream":true}});
        let saved = parse(infer.clone()).unwrap();
        assert!(saved.allows_reply_replay());
        assert_eq!(saved.operation.timeout(), Duration::from_secs(900));
        infer["temporary"] = json!(true);
        let temporary = parse(infer).unwrap();
        assert!(!temporary.allows_reply_replay());
        assert_eq!(temporary.operation.timeout(), saved.operation.timeout());
        let mut image = json!({"op":"image","temporary":true,"model":"test","prompt":"test"});
        assert!(parse(image.clone()).is_ok());
        image["delivery"] = json!({"job_token":"test","delivery_key_b64":"test"});
        assert!(parse(image).is_err());
        assert!(
            parse(json!({"op":"resume","temporary":true,"target_request_id":"aa".repeat(16)}))
                .is_err()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn timed_out_subscriber_detaches_once_and_replays_in_order() {
        let (mut out, receiver) = output();
        let log = crate::recovery::Replay::new().unwrap();
        out.replay = Some(log.clone());
        let stream = CancelStream {
            inner: tokio_stream::wrappers::ReceiverStream::new(receiver),
            cancellation: CancellationToken::new(),
            replay: Some(log.clone()),
        };
        for n in 0..17 {
            out.send("text_delta", json!(n)).await.unwrap();
        }
        assert!(out.sender.is_none());
        let subscriber = log.attach();
        drop(stream);
        assert!(!log.is_delivered());
        assert!(
            tokio::time::timeout(Duration::from_secs(31), log.abandoned())
                .await
                .is_err()
        );
        out.terminal(true, json!({})).await.unwrap();
        for n in 0..18 {
            let frame = log.frame(n).await.unwrap().0.unwrap();
            assert_eq!(frame["sequence"], n);
            if n < 17 {
                assert_eq!(frame["data"], n);
            } else {
                assert_eq!(frame["data"]["success"], true);
            }
        }
        drop(subscriber);
        tokio::time::timeout(Duration::from_secs(31), log.abandoned())
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn timed_out_unrecoverable_subscriber_fails() {
        let (mut out, _rx) = output();
        let pool = Arc::new(crate::recovery::ReplayPool::new(1, 1));
        let log = crate::recovery::Replay::new_in(&pool).unwrap();
        out.replay = Some(log.clone());
        for n in 0..16 {
            out.send("text_delta", json!(n)).await.unwrap();
        }
        assert!(out.send("text_delta", json!(16)).await.is_err());
        assert!(!log.initial_detached());
        assert!(log.frame(0).await.is_err());
    }

    #[tokio::test]
    async fn upstream_success_requires_authenticated_completion() {
        for verified in [false, true] {
            let (sender, mut events) = mpsc::channel(4);
            let future = async move {
                sender
                    .send(ProviderEvent::TextDelta("provisional fixture".into()))
                    .await
                    .unwrap();
                if verified {
                    sender.send(ProviderEvent::ResponseVerified).await.unwrap();
                }
                Ok::<_, anyhow::Error>(())
            };
            let (mut output, _receiver) = output();
            let result = bridge(future, &mut events, &CancellationToken::new(), &mut output).await;
            assert_eq!(result.is_ok(), verified);
            assert_eq!(output.sequence, 1);
        }
    }

    #[tokio::test]
    async fn authenticated_delta_cannot_turn_provider_failure_or_cancel_into_success() {
        let (sender, mut events) = mpsc::channel(4);
        let future = async move {
            sender.send(ProviderEvent::ResponseVerified).await.unwrap();
            Err::<(), _>(anyhow::anyhow!("provider completion failed"))
        };
        let (mut output, _receiver) = output();
        assert!(
            bridge(future, &mut events, &CancellationToken::new(), &mut output)
                .await
                .is_err()
        );
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let (_, mut events) = mpsc::channel(4);
        assert!(
            bridge(
                std::future::pending::<Result<()>>(),
                &mut events,
                &cancellation,
                &mut output
            )
            .await
            .is_err()
        );
    }
}

#[cfg(test)]
mod failure_tests {
    use super::*;
    use axiom_web_gateway_core::{
        inference::ProviderFailureKind,
        secure_client::{SecureClientError, SecureErrorCode},
    };
    pub(super) fn vision_fixture() -> (
        SecureClient,
        axiom_web_gateway_core::inference::ModelInfo,
        InferenceRequest,
    ) {
        use axiom_web_gateway_core::inference::{ChatMessage, ChatRole, ImageContent, ModelInfo};
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use image::{ExtendedColorType, ImageEncoder as _, codecs::png::PngEncoder};
        use rand::{Rng, SeedableRng};

        let client = SecureClient::new(
            SecureClientConfig::new("https://fixture.invalid").unwrap(),
            ApiCredential::new("fixture"),
        )
        .unwrap();
        let model = ModelInfo {
            id: "near:vision".into(),
            provider_id: "near".into(),
            upstream_model: "vision".into(),
            supports_images: true,
            ..Default::default()
        };
        let mut pixels = vec![0u8; 768 * 768 * 3];
        rand::rngs::StdRng::seed_from_u64(221).fill(&mut pixels[..]);
        let mut png = Vec::new();
        PngEncoder::new(&mut png)
            .write_image(&pixels, 768, 768, ExtendedColorType::Rgb8)
            .unwrap();
        assert!(png.len() * 10 < 24 * 1024 * 1024);
        let photo = ImageContent {
            mime_type: "image/png".into(),
            data: STANDARD.encode(png),
        };
        let mut older = ChatMessage::text(ChatRole::User, "Previous references");
        older.images = vec![photo.clone(); 4];
        let mut current = ChatMessage::text(ChatRole::User, "Compare new images");
        current.images = vec![photo.clone(); 6];
        let request = InferenceRequest::streaming(&model.id, vec![older, current], vec![]);
        request.validate().unwrap();
        (client, model, request)
    }

    #[tokio::test]
    async fn active_turn_keeps_photos_through_an_inspection_and_continuation() {
        for count in 8..=10 {
            verify_active_turn(count).await;
        }
    }

    async fn verify_active_turn(count: usize) {
        use axiom_web_gateway_core::{
            inference::{ChatMessage, ChatRole},
            secure_client::{NEAR_REQUEST_BUDGET_BYTES, near_request_bytes},
        };
        let (client, model, mut request) = vision_fixture();
        let cancel = CancellationToken::new();
        let photo = request.messages[0].images[0].clone();
        request.messages[0].images.clear();
        request.messages[1].images = vec![photo.clone(); count];
        let first = prepare_vision_input(&client, &model, request.clone(), &[], Some(1), &cancel)
            .await
            .unwrap();
        request.messages.push(ChatMessage::text(
            ChatRole::Assistant,
            "I will inspect the old photo.",
        ));
        request
            .messages
            .push(ChatMessage::text(ChatRole::User, "Continue."));
        let follow = prepare_vision_input(&client, &model, request.clone(), &[], Some(1), &cancel)
            .await
            .unwrap();
        assert_eq!(first.messages[1].images, follow.messages[1].images);
        let mut view = ChatMessage::text(ChatRole::User, "Earlier photograph");
        view.images.push(photo);
        request.messages.push(view);
        let inspected =
            prepare_vision_input(&client, &model, request.clone(), &[], Some(1), &cancel)
                .await
                .unwrap();
        assert_eq!(inspected.messages[1].images.len(), count);
        assert_eq!(inspected.messages[4].images.len(), 1);
        let sizes = [&first, &follow, &inspected].map(|r| near_request_bytes(&model, r).unwrap());
        assert!(sizes.iter().all(|size| *size <= NEAR_REQUEST_BUDGET_BYTES));
        println!("{count} photos, NEAR bytes for initial, continuation and inspection {sizes:?}");
        if count == 10 {
            let mut longer = request.clone();
            longer.messages[1].content.push_str(&"x".repeat(64 * 1024));
            let padded = prepare_vision_input(&client, &model, longer, &[], Some(1), &cancel)
                .await
                .unwrap();
            assert_eq!(padded.messages[1].images.len(), count);
            assert_eq!(padded.messages[4].images.len(), 1);
            assert!(near_request_bytes(&model, &padded).unwrap() <= NEAR_REQUEST_BUDGET_BYTES);
        }
        let protected = [crate::uploads::Preview {
            message: 1,
            image: 0,
            rank: 0,
        }];
        assert!(
            prepare_vision_input(&client, &model, request, &protected, Some(1), &cancel)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn near_adapts_only_optional_previews_under_byte_pressure() {
        use axiom_web_gateway_core::{
            inference::ModelInfo,
            secure_client::{NEAR_REQUEST_BUDGET_BYTES, near_request_bytes},
        };
        let (client, model, request) = vision_fixture();
        let cancel = CancellationToken::new();
        let photo = request.messages[0].images[0].clone();
        let previews = (0..4u16)
            .map(|rank| crate::uploads::Preview {
                message: 0,
                image: usize::from(rank),
                rank,
            })
            .collect::<Vec<_>>();
        let normal = client
            .prepare_vision_request(&model, request.clone(), &cancel)
            .await
            .unwrap();
        let before = near_request_bytes(&model, &normal).unwrap();
        let adaptive =
            prepare_vision_input(&client, &model, request.clone(), &previews, None, &cancel)
                .await
                .unwrap();
        let after = near_request_bytes(&model, &adaptive).unwrap();
        println!("NEAR preflight, four historical and six current: {before} -> {after} bytes");
        assert!(before > NEAR_REQUEST_BUDGET_BYTES && after <= NEAR_REQUEST_BUDGET_BYTES);
        assert_eq!(adaptive.messages[0].images.len(), 4);
        assert_eq!(adaptive.messages[1].images, normal.messages[1].images);
        assert_eq!(adaptive.messages[0].content, normal.messages[0].content);
        assert!(
            adaptive.messages[0].images[3].data.len() < normal.messages[0].images[3].data.len()
        );
        let again = client
            .prepare_vision_request(&model, adaptive.clone(), &cancel)
            .await
            .unwrap();
        assert_eq!(again.messages[0].images, adaptive.messages[0].images);

        // These adapters use different encodings and their own hard limits.
        for provider in ["tinfoil", "axiom-direct"] {
            let other = ModelInfo {
                provider_id: provider.into(),
                ..model.clone()
            };
            let unchanged =
                prepare_vision_input(&client, &other, request.clone(), &previews, None, &cancel)
                    .await
                    .unwrap();
            assert_eq!(unchanged.messages[0].images, request.messages[0].images);
            assert_eq!(unchanged.messages[1].images, request.messages[1].images);
        }
        let mut fits = request.clone();
        fits.messages[1].images.truncate(1);
        let retained = prepare_vision_input(&client, &model, fits, &previews, None, &cancel)
            .await
            .unwrap();
        assert_eq!(retained.messages[0].images, normal.messages[0].images);
        let mut missing_space = request.clone();
        missing_space.messages[0].images = vec![photo.clone(); 9];
        let bad_rank = [crate::uploads::Preview {
            message: 1,
            image: 0,
            rank: 0,
        }];
        assert!(
            prepare_vision_input(&client, &model, missing_space, &bad_rank, None, &cancel)
                .await
                .is_err()
        );
        let stopped = CancellationToken::new();
        stopped.cancel();
        assert!(
            crate::previews::fit_history(&model, normal, &previews, &stopped)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn near_mixed_image_overflow_is_recoverable_before_dispatch() {
        use axiom_web_gateway_core::secure_client::{
            NEAR_REQUEST_BUDGET_BYTES, near_request_bytes,
        };
        let (client, model, mut request) = vision_fixture();
        let photo = request.messages[0].images[0].clone();
        let cancel = CancellationToken::new();
        let rejected = prepare_vision_input(&client, &model, request.clone(), &[], None, &cancel)
            .await
            .context(RequestPhase::RequestValidation)
            .unwrap_err();
        let terminal = request_failure(Some(&rejected), false);
        assert_eq!(terminal["stage"], "request_validation");
        assert_eq!(terminal["code"], "CONTEXT_LENGTH_EXCEEDED");
        assert_eq!(terminal["pre_generation"], true);
        assert_eq!(
            request_failure(Some(&rejected), true)["pre_generation"],
            false
        );

        request.messages[0].images.clear();
        let smaller = prepare_vision_input(&client, &model, request.clone(), &[], None, &cancel)
            .await
            .unwrap();
        assert_eq!(smaller.messages[1].images.len(), 6);
        assert!(near_request_bytes(&model, &smaller).unwrap() <= NEAR_REQUEST_BUDGET_BYTES);

        // The same number of fresh images has its own preparation policy.
        request.messages.remove(0);
        request.messages[0].images = vec![photo; 10];
        let fresh = prepare_vision_input(&client, &model, request, &[], None, &cancel)
            .await
            .unwrap();
        assert_eq!(fresh.messages[0].images.len(), 10);
        assert!(near_request_bytes(&model, &fresh).unwrap() <= NEAR_REQUEST_BUDGET_BYTES);
        let second = client
            .prepare_vision_request(&model, fresh.clone(), &cancel)
            .await
            .unwrap();
        assert_eq!(second.messages[0].images, fresh.messages[0].images);
    }

    #[test]
    fn encrypted_failure_metadata_never_echoes_errors_or_payload_text() {
        let error = anyhow::anyhow!("private prompt and credentials")
            .context(RequestPhase::UpstreamExchange);
        let value = request_failure(Some(&error), false);
        assert_eq!(value["stage"], "upstream_exchange");
        assert_eq!(value["code"], "REQUEST_FAILED");
        assert_eq!(value["pre_generation"], false);
        assert!(!value.to_string().contains("private"));
        assert_eq!(request_failure(Some(&error), true)["code"], "CANCELLED");
    }

    #[test]
    fn context_recovery_permission_uses_only_the_explicit_authenticated_code() {
        let error = anyhow::Error::new(SecureClientError::with_code(
            ProviderFailureKind::InvalidRequest,
            SecureErrorCode::ContextLengthExceeded,
            "Safe pre-generation rejection",
            false,
        ))
        .context(RequestPhase::UpstreamExchange);
        let value = request_failure(Some(&error), false);
        assert_eq!(value["code"], "CONTEXT_LENGTH_EXCEEDED");
        assert_eq!(value["pre_generation"], true);
        assert_eq!(value["stage"], "upstream_exchange");
        assert!(!value.to_string().contains("Safe"));
        assert_eq!(request_failure(Some(&error), true)["pre_generation"], false);

        let generic = anyhow::Error::new(SecureClientError::new(
            ProviderFailureKind::InvalidRequest,
            "Private provider text context_length_exceeded",
        ))
        .context(RequestPhase::UpstreamExchange);
        assert_eq!(
            request_failure(Some(&generic), false)["pre_generation"],
            false
        );
        assert!(
            !request_failure(Some(&generic), false)
                .to_string()
                .contains("Private")
        );
    }

    #[test]
    fn overflow_account_errors_emit_typed_codes_and_retry_at() {
        let credit = anyhow::Error::new(chutes_image::OverflowAccountError {
            code: SecureErrorCode::InsufficientCredit,
            retry_at: None,
        })
        .context(RequestPhase::UpstreamExchange);
        let value = request_failure(Some(&credit), false);
        assert_eq!(value["code"], "INSUFFICIENT_CREDIT");
        assert_eq!(value["stage"], "upstream_exchange");
        assert_eq!(value["pre_generation"], false);

        let trial = anyhow::Error::new(chutes_image::OverflowAccountError {
            code: SecureErrorCode::TrialCapacity,
            retry_at: Some(1_800_000_555),
        })
        .context(RequestPhase::UpstreamExchange);
        let value = request_failure(Some(&trial), false);
        assert_eq!(value["code"], "TRIAL_CAPACITY");
        assert_eq!(value["retry_at"], 1_800_000_555);

        let limited = anyhow::Error::new(chutes_image::OverflowAccountError {
            code: SecureErrorCode::RateLimited,
            retry_at: None,
        });
        assert_eq!(
            request_failure(Some(&limited), false)["code"],
            "RATE_LIMITED"
        );
    }

    #[tokio::test]
    async fn standard_aspect_ratios_resolve_to_1536_chutes_eligible_dimensions_without_worker() {
        let session = Arc::new(Session {
            id: "01".repeat(32),
            account: "acct".into(),
            key: BrowserKey {
                kty: "EC".into(),
                crv: "P-256".into(),
                x: String::new(),
                y: String::new(),
            },
            client: Arc::new(
                SecureClient::new(
                    SecureClientConfig::new("https://backend.invalid").unwrap(),
                    ApiCredential::new("synthetic"),
                )
                .unwrap(),
            ),
            relay_token_hash: "00".repeat(32),
            relay_authority: Zeroizing::new(String::new()),
            expires_at: now() + 900,
            activity: Activity::new(now()),
            replays: Mutex::new(BTreeMap::new()),
            requests: Mutex::new(BTreeMap::new()),
            replies: Mutex::new(BTreeMap::new()),
        });
        let policy = axiom_web_gateway_core::inference::ImageRuntimePolicy::default();
        let mut chutes_eligible_count = 0usize;
        for ratio in &policy.image.aspect_ratios {
            let dims = resolve_aspect_ratio(&session, ratio, None, true, &CancellationToken::new())
                .await
                .unwrap();
            assert_eq!(dims, policy.generation_dimensions(ratio).unwrap());
            assert!(
                u64::from(dims.width) * u64::from(dims.height) <= 1536 * 1536,
                "{ratio} exceeded 1.5K cap: {dims:?}"
            );
            let req = ImageGenerationRequest {
                chat_model_id: "fixture-model",
                prompt: "A quiet lake",
                references: &[],
                dimensions: Some(dims),
                quality: None,
                allow_long_queue: true,
            };
            if dims.width <= 2048 && dims.height <= 2048 {
                assert_eq!(chutes_image::eligible_size(&req), Some(dims), "{ratio}");
                chutes_eligible_count += 1;
            } else {
                assert_eq!(chutes_image::eligible_size(&req), None, "{ratio}");
            }
        }
        assert!(chutes_eligible_count >= 7);
        assert!(
            resolve_aspect_ratio(&session, "99:1", None, true, &CancellationToken::new())
                .await
                .is_err()
        );
    }

    fn test_config() -> crate::Config {
        crate::Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            public_origin: "https://gateway.invalid".into(),
            backend_origin: "https://backend.invalid".into(),
            publisher_key: "11".repeat(32),
            browser_origins: vec!["https://chat.invalid".into()],
            max_concurrency: 4,
            max_sessions: 8,
            attestation_socket: "/unused".into(),
            encryption_key_path: "/unused".into(),
            authorization_key_path: "/unused".into(),
            verifier: "/unused".into(),
            chutes_images: None,
        }
    }

    fn test_state(
        identity: Arc<Identity>,
        replays: Arc<crate::recovery::ReplayPool>,
    ) -> Arc<State> {
        let auth_key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let config = test_config();
        let collector = crate::attestation::Collector::test_fixture();
        Arc::new(State {
            uploads: Mutex::new(crate::uploads::Uploads::default()),
            media_jobs: Mutex::new(crate::durable::MediaJobRegistry::default()),
            deliveries: crate::delivery::Deliveries::default(),
            config,
            identity,
            authorization_key: auth_key,
            chutes_images: None,
            shared_direct_config: None,
            http: reqwest::Client::new(),
            collector: RwLock::new(collector),
            sessions: Mutex::new(BTreeMap::new()),
            active: Mutex::new(BTreeMap::new()),
            replays,
            lease: Mutex::new(None),
            slots: crate::admission::ExecutionSlots::new(4),
            proof_slots: Arc::new(Semaphore::new(2)),
            shutdown: CancellationToken::new(),
        })
    }

    #[tokio::test]
    async fn temporary_media_delivers_limit_failure_to_the_connected_reader() {
        let state = test_state(
            Arc::new(Identity::generate()),
            Arc::new(crate::recovery::ReplayPool::default()),
        );
        let session = tests::fixture_session(1, "account", now());
        let disconnect = state.shutdown.child_token();
        let request = serde_json::from_value(json!({
            "request_id": "ab".repeat(16), "op": "image", "temporary": true,
            "model": "fixture", "prompt": "A quiet lake", "image_queue": true,
        }))
        .unwrap();
        let admitted = prepare_media(&state, &session, request, [1; 16], &disconnect)
            .await
            .unwrap();
        let job = &admitted.job;
        let (mut output, mut rx, material) = crate::durable::tests::test_output();
        let mut reader = std::pin::pin!(crate::durable::stream_media_job(
            job,
            &mut output,
            &disconnect,
            true
        ));
        // Poll through acceptance so the reader is waiting when the queue refuses the job.
        assert!(futures_util::poll!(reader.as_mut()).is_pending());
        let accepted = rx.try_recv().unwrap().unwrap().to_vec();
        let error = anyhow::Error::new(AccountLimitRejection {
            code: "FREE_LIFETIME_IMAGE_LIMIT",
        })
        .context(RequestPhase::UpstreamExchange);
        fail_media(&state, job, None, Some(&error), None).await;
        assert!(job.cancellation.is_cancelled());
        tokio::time::timeout(Duration::from_secs(1), reader)
            .await
            .unwrap()
            .unwrap();
        let terminal = rx.try_recv().unwrap().unwrap().to_vec();
        let frames = crate::durable::tests::decrypt_frames(vec![accepted, terminal], &material);
        assert_eq!(frames[0]["kind"], "accepted");
        assert_eq!(frames[1]["kind"], "terminal");
        assert_eq!(frames[1]["data"]["success"], false);
        assert_eq!(
            frames[1]["data"]["result"]["code"],
            "FREE_LIFETIME_IMAGE_LIMIT"
        );
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn reader_disconnect_cancels_only_temporary_media() {
        for temporary in [true, false] {
            let state = test_state(
                Arc::new(Identity::generate()),
                Arc::new(crate::recovery::ReplayPool::default()),
            );
            let session = tests::fixture_session(1, "account", now());
            let disconnect = state.shutdown.child_token();
            let request = serde_json::from_value(json!({
                "request_id": "ab".repeat(16), "op": "image", "temporary": temporary,
                "model": "fixture", "prompt": "A quiet lake",
            }))
            .unwrap();
            let admitted = prepare_media(&state, &session, request, [1; 16], &disconnect)
                .await
                .unwrap();
            assert!(!admitted.job.cancellation.is_cancelled());
            disconnect.cancel();
            assert_eq!(admitted.job.cancellation.is_cancelled(), temporary);
            state.shutdown.cancel();
            assert!(admitted.job.cancellation.is_cancelled());
        }
    }

    #[tokio::test]
    async fn overflow_only_images_decline_only_before_dispatch() {
        let state = test_state(
            Arc::new(Identity::generate()),
            Arc::new(crate::recovery::ReplayPool::default()),
        );
        let session = tests::fixture_session(1, "account", now());
        let request = |id: u8, opt_out: bool| {
            serde_json::from_value::<RpcPayload>(json!({
                "request_id": format!("{id:032x}"), "op": "image", "model": "fixture",
                "prompt": "A quiet lake", "dimensions": {"width": 1024, "height": 1024},
                "image_queue": true, "overflow_only": true, "disable_chutes_overflow": opt_out,
            }))
            .unwrap()
        };
        let disconnect = state.shutdown.child_token();
        assert!(
            prepare_media(&state, &session, request(1, true), [1; 16], &disconnect)
                .await
                .is_err()
        );
        assert!(state.active.lock().await.is_empty());
        for (id, stopped) in [(2, false), (3, true)] {
            let admitted =
                prepare_media(&state, &session, request(id, false), [id; 16], &disconnect)
                    .await
                    .unwrap();
            let job = Arc::clone(&admitted.job);
            if stopped {
                job.cancellation.cancel();
            }
            run_media_job(
                Arc::clone(&state),
                Arc::clone(&session),
                session.activity.pin(),
                admitted,
            )
            .await;
            assert!(job.is_finished());
            assert_eq!(job.is_declined(), !stopped);
            assert!(state.active.lock().await.is_empty());
            // The identity stays bound to its first outcome.
            assert!(
                prepare_media(&state, &session, request(id, false), [id; 16], &disconnect)
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn sealing_rejects_unverified_media_and_stopped_jobs() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let state = test_state(
            Arc::new(Identity::generate()),
            Arc::new(crate::recovery::ReplayPool::default()),
        );
        let delivery = crate::durable::DeliveryConfig {
            job_token: Zeroizing::new(String::new()),
            delivery_key: Zeroizing::new([7; 32]),
        };
        let mut registry = crate::durable::MediaJobRegistry::default();
        let job = registry
            .insert(
                "account",
                &"ab".repeat(16),
                "image",
                CancellationToken::new(),
            )
            .unwrap();
        let mut media = GeneratedMedia {
            chunk_kind: "image_chunk",
            result: json!({"upstream_response_verified":true,"image":{
                "sha256":hex::encode(Sha256::digest(b"fixture")),
                "usage":{"responseVerified":true,"settled":true}}}),
            media_b64: Arc::new(Zeroizing::new(STANDARD.encode(b"fixture"))),
            mime_type: "image/png",
        };
        seal_job(&state, &job, &delivery, &media).await.unwrap();
        media.media_b64 = Arc::new(Zeroizing::new(STANDARD.encode(b"changed")));
        assert!(seal_job(&state, &job, &delivery, &media).await.is_err());
        media.media_b64 = Arc::new(Zeroizing::new(STANDARD.encode(b"fixture")));
        job.stop();
        assert!(seal_job(&state, &job, &delivery, &media).await.is_err());
    }

    #[tokio::test]
    #[ignore = "local scheduling and memory measurement with synthetic maximum-size media"]
    async fn profile_media_sealing() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let state = test_state(
            Arc::new(Identity::generate()),
            Arc::new(crate::recovery::ReplayPool::default()),
        );
        let session = tests::fixture_session(1, "account", now());
        state
            .sessions
            .lock()
            .await
            .insert(session.id.clone(), session.clone());
        let delivery = crate::durable::DeliveryConfig {
            job_token: Zeroizing::new(String::new()),
            delivery_key: Zeroizing::new([7; 32]),
        };
        for (kind, mime_type, bytes) in [
            ("image", "image/png", MAX_GENERATED_IMAGE_BYTES),
            ("video", "video/mp4", MAX_GENERATED_VIDEO_BYTES),
        ] {
            let mut registry = crate::durable::MediaJobRegistry::default();
            let job = registry
                .insert("account", &"ab".repeat(16), kind, CancellationToken::new())
                .unwrap();
            let raw = Zeroizing::new(vec![7u8; bytes]);
            let media = GeneratedMedia {
                chunk_kind: "fixture",
                result: json!({"upstream_response_verified":true,(kind):{"sha256":hex::encode(Sha256::digest(&raw)),"usage":{"responseVerified":true,"settled":true}}}),
                media_b64: Arc::new(Zeroizing::new(STANDARD.encode(&raw))),
                mime_type,
            };
            drop(raw);
            let start = std::time::Instant::now();
            let mut worst_tick = Duration::ZERO;
            let mut worst_lock = Duration::ZERO;
            let mut ticks = 0;
            let mut seal = std::pin::pin!(seal_job(&state, &job, &delivery, &media));
            loop {
                let before = std::time::Instant::now();
                tokio::select! {
                    result = &mut seal => { assert!(result.unwrap().ciphertext_size > bytes); break; }
                    () = tokio::time::sleep(Duration::from_millis(5)) => {
                        let sessions = state.sessions.lock().await;
                        let locked = std::time::Instant::now();
                        validate_current_session(&sessions, &session, &Operation::Heartbeat).unwrap();
                        let activity = session.activity.pin();
                        drop(sessions);
                        worst_lock = worst_lock.max(locked.elapsed());
                        drop(activity);
                        worst_tick = worst_tick.max(before.elapsed());
                        ticks += 1;
                    }
                }
            }
            eprintln!(
                "{kind} bytes={bytes} elapsed={:?} ticks={ticks} longest_tick={worst_tick:?} longest_lock={worst_lock:?}",
                start.elapsed()
            );
            assert!(ticks > 0);
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn missing_resume_returns_encrypted_resume_unavailable_instead_of_410() {
        use axum::body::to_bytes;
        use hpke::{Deserializable as _, Serializable as _, kem::X25519HkdfSha256};
        use rand::{SeedableRng as _, rngs::StdRng};

        let identity = Arc::new(Identity::generate());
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
        let ciphertext = context.seal(b"{}", &[]).unwrap();
        let mut body = u32::try_from(ciphertext.len())
            .unwrap()
            .to_be_bytes()
            .to_vec();
        body.extend(ciphertext);
        let (_, reply) = identity.open(&hex::encode(enc.to_bytes()), &body).unwrap();

        let state = test_state(
            Arc::clone(&identity),
            Arc::new(crate::recovery::ReplayPool::new(1, 1024)),
        );
        let session = Arc::new(Session {
            id: "01".repeat(32),
            account: "acct".into(),
            key: BrowserKey {
                kty: "EC".into(),
                crv: "P-256".into(),
                x: String::new(),
                y: String::new(),
            },
            client: Arc::new(
                SecureClient::new(
                    SecureClientConfig::new("https://backend.invalid").unwrap(),
                    ApiCredential::new("synthetic"),
                )
                .unwrap(),
            ),
            relay_token_hash: "00".repeat(32),
            relay_authority: Zeroizing::new(String::new()),
            expires_at: now() + 900,
            activity: Activity::new(now()),
            replays: Mutex::new(BTreeMap::new()),
            requests: Mutex::new(BTreeMap::new()),
            replies: Mutex::new(BTreeMap::new()),
        });
        let pin = session.activity.pin();
        let response = resume_response(&state, &session, &"cd".repeat(16), reply, pin).await;
        assert_eq!(response.status(), StatusCode::OK);
        let nonce_hex = response.headers()["axiom-response-nonce"]
            .to_str()
            .unwrap()
            .to_owned();
        let mut secret = [0_u8; 32];
        context.export(ehbp::EXPORT_LABEL, &mut secret).unwrap();
        let material =
            ehbp::derive_response_keys(&secret, &enc.to_bytes(), &hex::decode(&nonce_hex).unwrap())
                .unwrap();
        let cipher =
            <aes_gcm::Aes256Gcm as aes_gcm::KeyInit>::new_from_slice(&material.key).unwrap();
        let encrypted = to_bytes(response.into_body(), 4096).await.unwrap();
        let nonce = ehbp::compute_nonce(&material.nonce_base, 0);
        let plaintext = <aes_gcm::Aes256Gcm as aes_gcm::aead::Aead>::decrypt(
            &cipher,
            aes_gcm::Nonce::from_slice(&nonce),
            &encrypted[4..],
        )
        .unwrap();
        let parsed: Value = serde_json::from_slice(&plaintext).unwrap();
        assert_eq!(parsed, json!({"success":false,"code":"resume_unavailable"}));

        // Verify acquire_replay evicts finished/delivered entries when global 1-slot pool is exhausted.
        let s1 = acquire_replay(
            &state,
            &session,
            std::slice::from_ref(&session),
            &"01".repeat(16),
        )
        .await
        .unwrap();
        assert!(
            acquire_replay(
                &state,
                &session,
                std::slice::from_ref(&session),
                &"02".repeat(16)
            )
            .await
            .is_none()
        );
        s1.append(&json!({"kind":"terminal"})).await.unwrap();
        s1.mark_delivered();
        drop(s1);
        assert!(
            acquire_replay(
                &state,
                &session,
                std::slice::from_ref(&session),
                &"02".repeat(16)
            )
            .await
            .is_some()
        );
    }

    #[test]
    fn account_limit_wire_codes_map_safely_in_overflow_and_request_failure() {
        for (wire, expected) in [
            ("free_lifetime_image_limit", "FREE_LIFETIME_IMAGE_LIMIT"),
            ("free_daily_image_limit", "FREE_DAILY_IMAGE_LIMIT"),
            ("free_lifetime_video_limit", "FREE_LIFETIME_VIDEO_LIMIT"),
            ("free_daily_video_limit", "FREE_DAILY_VIDEO_LIMIT"),
            ("free_concurrent_chat_limit", "FREE_CONCURRENT_CHAT_LIMIT"),
            ("free_concurrent_image_limit", "FREE_CONCURRENT_IMAGE_LIMIT"),
            ("free_concurrent_video_limit", "FREE_CONCURRENT_VIDEO_LIMIT"),
            ("free_media_tier_required", "FREE_MEDIA_TIER_REQUIRED"),
            ("concurrent_stream_limit", "CONCURRENT_CHAT_LIMIT"),
            ("concurrent_chat_limit", "CONCURRENT_CHAT_LIMIT"),
            ("concurrent_image_limit", "CONCURRENT_IMAGE_LIMIT"),
            ("concurrent_video_limit", "CONCURRENT_VIDEO_LIMIT"),
        ] {
            let body = format!(
                r#"{{"detail":{{"code":"{wire}","message":"private diagnostic","retry_at_unix_seconds":1791849600}}}}"#
            );
            let parsed = account_limit_from_wire(body.as_bytes()).unwrap();
            let err = anyhow::Error::new(parsed).context(RequestPhase::Capacity);
            let failure = request_failure(Some(&err), false);
            assert_eq!(failure["code"], expected);
            assert_eq!(failure["stage"], "capacity");
            assert!(failure["retry_at"].is_null());
            assert_eq!(failure["pre_generation"], false);
            assert!(!failure.to_string().contains("private"));
        }
        assert!(account_limit_from_wire(br#"{"detail":{"code":"other"}}"#).is_none());
    }

    async fn try_admit(
        state: &State,
        id: u8,
        kind: &'static str,
        relay: &str,
    ) -> Result<OwnedSemaphorePermit> {
        let mut session = super::tests::fixture_session(id, &format!("acct-{id}"), now());
        Arc::get_mut(&mut session).unwrap().relay_authority = Zeroizing::new(relay.to_owned());
        let request = format!("{id:032x}");
        let cancel = CancellationToken::new();
        if kind == "chat" {
            let (mut out, _rx) = super::tests::output();
            admit_execution(state, &session, &request, [id; 16], &cancel, &mut out).await
        } else {
            reserve_media_execution(
                state,
                &session,
                &request,
                [id; 16],
                kind,
                MediaRetention::Recoverable,
                &cancel,
                Duration::from_secs(2040),
            )
            .await
            .map(|(permit, _)| permit)
        }
    }

    #[tokio::test]
    async fn free_saturation_preserves_paid_chat_image_and_video_admission() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        let api = Router::new().route(
            "/api/v1/web-gateway/admission",
            get(move |headers: HeaderMap| async move {
                count.fetch_add(1, Ordering::SeqCst);
                let paid = headers[header::AUTHORIZATION] == "Bearer paid";
                Json(json!({"paid": paid}))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, api).await.unwrap() });
        let mut state = test_state(
            Arc::new(Identity::generate()),
            Arc::new(crate::recovery::ReplayPool::default()),
        );
        let s = Arc::get_mut(&mut state).unwrap();
        s.config.backend_origin = origin;
        s.config.max_concurrency = 64;
        s.slots = crate::admission::ExecutionSlots::new(s.config.max_concurrency);
        let mut held = Vec::new();
        for id in 0..48 {
            let kind = match id {
                0..30 => "image",
                30..45 => "video",
                _ => "chat",
            };
            held.push(try_admit(&state, id, kind, "free").await.unwrap());
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        for kind in ["chat", "image", "video"] {
            let err = try_admit(&state, 49, kind, "free").await.unwrap_err();
            assert_eq!(request_failure(Some(&err), false)["stage"], "capacity");
        }
        assert_eq!(state.active.lock().await.len(), 48);
        for id in 49..65 {
            let kind = ["image", "video", "chat"][usize::from(id) % 3];
            held.push(try_admit(&state, id, kind, "paid").await.unwrap());
        }
        assert_eq!(state.active.lock().await.len(), 64);
        assert!(try_admit(&state, 65, "image", "paid").await.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 19);
        release_active(&state, "acct-64", &format!("{:032x}", 64), [64; 16]).await;
        held.pop();
        assert!(try_admit(&state, 66, "chat", "free").await.is_err());
        let _paid = try_admit(&state, 66, "chat", "paid").await.unwrap();
        release_active(&state, "acct-0", &format!("{:032x}", 0), [0; 16]).await;
        drop(held.remove(0));
        let _free = try_admit(&state, 67, "video", "free").await.unwrap();
        server.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn gateway_admits_max_tier_active_concurrency_and_session_replays() {
        let identity = Arc::new(Identity::generate());
        let auth_key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let state = Arc::new(State {
            uploads: Mutex::new(crate::uploads::Uploads::default()),
            media_jobs: Mutex::new(crate::durable::MediaJobRegistry::default()),
            deliveries: crate::delivery::Deliveries::default(),
            config: test_config(),
            identity,
            authorization_key: auth_key,
            chutes_images: None,
            shared_direct_config: None,
            http: reqwest::Client::new(),
            collector: RwLock::new(crate::attestation::Collector::test_fixture()),
            sessions: Mutex::new(BTreeMap::new()),
            active: Mutex::new(BTreeMap::new()),
            replays: Arc::new(crate::recovery::ReplayPool::new(16, 1024)),
            lease: Mutex::new(None),
            slots: crate::admission::ExecutionSlots::new(32),
            proof_slots: Arc::new(Semaphore::new(2)),
            shutdown: CancellationToken::new(),
        });
        let session = Arc::new(Session {
            id: "01".repeat(32),
            account: "max-acct".into(),
            key: BrowserKey {
                kty: "EC".into(),
                crv: "P-256".into(),
                x: String::new(),
                y: String::new(),
            },
            client: Arc::new(
                SecureClient::new(
                    SecureClientConfig::new("https://backend.invalid").unwrap(),
                    ApiCredential::new("synthetic"),
                )
                .unwrap(),
            ),
            relay_token_hash: "00".repeat(32),
            relay_authority: Zeroizing::new(String::new()),
            expires_at: now() + 900,
            activity: Activity::new(now()),
            replays: Mutex::new(BTreeMap::new()),
            requests: Mutex::new(BTreeMap::new()),
            replies: Mutex::new(BTreeMap::new()),
        });

        let mut replay_logs = Vec::new();
        for idx in 0..MAX_REPLAYS_PER_SESSION {
            let log = acquire_replay(
                &state,
                &session,
                std::slice::from_ref(&session),
                &format!("{idx:032x}"),
            )
            .await;
            assert!(log.is_some(), "expected replay slot {idx} to succeed");
            replay_logs.push(log.unwrap());
        }
        assert!(
            acquire_replay(
                &state,
                &session,
                std::slice::from_ref(&session),
                &format!("{MAX_REPLAYS_PER_SESSION:032x}"),
            )
            .await
            .is_none()
        );
        drop(replay_logs);

        let mut chat_permits = Vec::new();
        for idx in 0..9 {
            let (mut out, _rx) = super::tests::output();
            let permit = admit_execution(
                &state,
                &session,
                &format!("c{idx:031x}"),
                [1; 16],
                &CancellationToken::new(),
                &mut out,
            )
            .await
            .unwrap();
            chat_permits.push(permit);
        }
        let mut media_permits = Vec::new();
        for idx in 0..8 {
            media_permits.push(
                reserve_media_execution(
                    &state,
                    &session,
                    &format!("i{idx:031x}"),
                    [2; 16],
                    "image",
                    if idx == 0 {
                        MediaRetention::LiveOnly
                    } else {
                        MediaRetention::Recoverable
                    },
                    &CancellationToken::new(),
                    Duration::from_secs(60),
                )
                .await
                .unwrap(),
            );
        }
        {
            let jobs = state.media_jobs.lock().await;
            assert!(
                jobs.get(&session.account, &format!("i{:031x}", 0))
                    .is_none()
            );
            assert!(
                jobs.get(&session.account, &format!("i{:031x}", 1))
                    .is_some()
            );
        }
        for idx in 0..7 {
            media_permits.push(
                reserve_media_execution(
                    &state,
                    &session,
                    &format!("v{idx:031x}"),
                    [3; 16],
                    "video",
                    MediaRetention::Recoverable,
                    &CancellationToken::new(),
                    Duration::from_secs(60),
                )
                .await
                .unwrap(),
            );
        }
        assert_eq!(
            state.active.lock().await.len(),
            MAX_ACTIVE_REQUESTS_PER_ACCOUNT
        );

        let (mut out, _rx) = super::tests::output();
        let chat_err = admit_execution(
            &state,
            &session,
            &"f".repeat(32),
            [4; 16],
            &CancellationToken::new(),
            &mut out,
        )
        .await
        .unwrap_err();
        let chat_failure = request_failure(Some(&chat_err), false);
        assert_eq!(chat_failure["code"], "CONCURRENT_CHAT_LIMIT");
        assert_eq!(chat_failure["stage"], "capacity");

        let Err(video_err) = reserve_media_execution(
            &state,
            &session,
            &"e".repeat(32),
            [5; 16],
            "video",
            MediaRetention::Recoverable,
            &CancellationToken::new(),
            Duration::from_secs(60),
        )
        .await
        else {
            panic!("expected 25th request to hit capacity");
        };
        let video_failure = request_failure(Some(&video_err), false);
        assert_eq!(video_failure["code"], "CONCURRENT_VIDEO_LIMIT");
        assert_eq!(video_failure["stage"], "capacity");
        drop(chat_permits);
        drop(media_permits);
    }

    #[test]
    fn durable_progress_payload_propagates_eta_and_clears_when_generating() {
        for eta in [25_u64, 150, 180] {
            let queued = json!({
                "stage": "queued",
                "percent": 0,
                "queue": { "position": 3, "estimatedWaitSeconds": eta }
            });
            let durable = durable_progress_payload(&queued);
            assert_eq!(durable["stage"], "queued");
            assert_eq!(durable["eta_seconds"], eta);
            assert_eq!(durable["queue_position"], 3);
            assert_eq!(durable["queue"]["estimatedWaitSeconds"], eta);
        }

        let invalid = json!({
            "stage": "queued",
            "percent": 0,
            "queue": { "position": 0, "estimatedWaitSeconds": 0 }
        });
        let cleaned = durable_progress_payload(&invalid);
        assert!(cleaned.get("eta_seconds").is_none());
        assert!(cleaned.get("queue_position").is_none());
        assert!(cleaned.get("queue").is_none());

        let generating = json!({
            "stage": "generating",
            "percent": 40,
            "eta_seconds": 30,
            "queue_position": 1,
            "queue": { "position": 1, "estimatedWaitSeconds": 30 }
        });
        let running = durable_progress_payload(&generating);
        assert_eq!(running, json!({ "stage": "generating", "percent": 40 }));
    }

    #[test]
    fn durable_progress_reporting_flushes_first_eta_and_stage_transitions() {
        assert!(should_report_durable_progress(
            None,
            None,
            Some("queued"),
            None,
            Duration::from_millis(0),
        ));
        assert!(should_report_durable_progress(
            Some("queued"),
            None,
            Some("queued"),
            Some(45),
            Duration::from_millis(100),
        ));
        assert!(should_report_durable_progress(
            Some("queued"),
            Some(45),
            Some("queued"),
            None,
            Duration::from_millis(100),
        ));
        for (previous, next) in [(150, 151), (151, 150)] {
            assert!(should_report_durable_progress(
                Some("queued"),
                Some(previous),
                Some("queued"),
                Some(next),
                Duration::from_millis(100),
            ));
        }
        assert!(!should_report_durable_progress(
            Some("queued"),
            Some(45),
            Some("queued"),
            Some(40),
            Duration::from_millis(500),
        ));
        assert!(should_report_durable_progress(
            Some("queued"),
            Some(45),
            Some("queued"),
            Some(40),
            Duration::from_secs(2),
        ));
        assert!(should_report_durable_progress(
            Some("queued"),
            Some(45),
            Some("generating"),
            None,
            Duration::from_millis(50),
        ));
    }
}

#[cfg(test)]
mod media_delivery;
#[cfg(test)]
mod upload_interop;
