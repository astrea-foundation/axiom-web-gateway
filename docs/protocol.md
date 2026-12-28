# Browser protocol and SDK

The implemented contract is `axiom-gateway-v2` for Tinfoil AMD SEV-SNP and Intel TDX.
Azure v1 proofs and signature domains are rejected. Only nonce-bound v3
documents with the complete supported vendor verification chain are accepted.

## Proof and admission

`POST /v1/attestation` accepts only a random 32-byte lowercase-hex `challenge`.
The gateway asks `/tinfoil/attestation.sock` for
`GET /.well-known/tinfoil-attestation/v3?nonce=<challenge>` and returns the public
v3 document plus signed Astrea AI workload manifest and policy. Only the random nonce
reaches the attestation service, never user identity, prompts, files or credentials.

Policy schema 2 has sequence, issued/expiry (at most 24 hours), minimum generation
and authenticated config-release publisher `owner/repo`. The workload manifest
binds the immutable Tinfoil deployment artifact digest and measured register set
to image digest, source revision, build recipe, Cargo/Go locks and canonical HTTPS
origin. Manifest lookup uses `manifests/<config_digest>.json`. Values are derived
from a Sigstore-authenticated build artifact, never observed quote measurements.

The browser pins the Astrea AI publisher independently, fetches current policy from
the platform and locally runs the packaged native-equivalent verifier. Its own
nonce, origin, clock and remembered policy sequence are verifier context. The
verifier checks Tinfoil's nonce/report-data binding, CPU signature, strict vendor
policy/debug rejection, vendor revocation, measured code/platform, release
provenance/freshness, and exact endorsed SPKI boot keys `axiom-encryption`
(X25519) and `axiom-authorization` (Ed25519). Evidence cannot choose trust roots. SNP requires the endorsed launch/firmware
floors, VMPL 0, disabled debug and migration, and fully committed firmware
TCB/build/API versions. TDX additionally requires a non-debug guest and
UpToDate Intel collateral status.

The application's policy checkpoint must advance atomically across tabs and
connections. `rememberPolicySequence` may return a promise; the SDK waits for
that commit and rejects a failed checkpoint before granting or encrypting a
request. Reject a candidate below the latest committed sequence even when its
signature and lifetime remain valid. Concurrent RPCs share one verification
refresh, and a refresh cannot replace an already accepted higher sequence.

The backend invokes the separately packaged static verifier with the current
first-party policy and a single-use, 60-second admission challenge. Possession
signatures use `axiom-gateway-register-v2\0 || challenge`. Admission expires at
the earliest of 240 seconds, witness expiry and policy expiry. Exchange signatures
use `axiom-gateway-exchange-v2\0 || exact_body`. Grant and relay scopes remain
account-specific; see [platform delegation](https://github.com/astrea-foundation/axiom-platform/blob/dev/docs/api/web-gateway.md).

## Encrypted requests and completion

| Route | Body |
| --- | --- |
| `GET /healthz` | Public readiness only, available after admission |
| `POST /v1/attestation` | Public nonce-bound evidence |
| `POST /v1/session` | One complete EHBP frame containing grant and P-256 DPoP |
| `POST /v1/rpc` | One EHBP frame containing `models`, strict `infer`, owned `cancel`, a bounded upload operation, or negotiated `heartbeat`/`session_close` |

EHBP uses its published X25519/HKDF-SHA256/AES-256-GCM suite and response exporter.
`Axiom-Encapsulated-Key` and `Axiom-Response-Nonce` carry the normal EHBP values.
The custom header names keep Tinfoil's shim from decrypting the application body
or stripping its response nonce. The shim's private hop forwards ciphertext;
Rust alone decrypts it with the attested application key. SDK uses the upstream
Identity encryption/decryption functions and maps headers, without global fetch
patches or a second cipher design. Ordinary HTTP bodies, incomplete/multiple
request frames, Authorization/Cookie headers and failed AEAD are rejected.

The inner envelope binds protocol, session, DPoP and exact serialized payload.
DPoP binds POST URI, token hash, accepted encryption key, payload hash, timestamp
and one-use replay ID. Grants last 120 seconds; sessions at most 15 minutes.
Absolute delegation expiries allow the verifier's 60-second clock tolerance,
but are capped at the local 240-second admission or 900-second session deadline.
Expired or excessively future claims are rejected; admission also ends at the
locally verified evidence expiry, including its vendor witness and policy bounds.
The gateway retains the earliest verified evidence deadline for each local epoch;
new requests fail at that deadline even if the 240-second epoch has time left.
An epoch cannot admit requests before its initial hardware verification succeeds.
Cryptographic freshness checks are unchanged.
Fresh proof is required every 240 seconds; SDK refreshes it before new RPCs and
requires reconnect after boot-key rotation. Gateway policy refresh failure
cancels active work. Account/session quotas, body limits, cancellation and stream
backpressure remain enforced.

## Session lifecycle

SDK 0.2.3 negotiates lifecycle version 1 in the authenticated session response.
Its `session_lifecycle` contains a sixty-second heartbeat interval and a
180-second idle timeout. The first authenticated heartbeat enables the shorter
idle lease; older SDKs retain their existing absolute session lifetime and do
not need to send unsupported operations. All traffic uses the same attested
EHBP key, session DPoP and replay checks. Heartbeats do not extend the fifteen-minute
delegation, attestation, witness or policy expiry.

An authenticated RPC pins its session through response production, including
terminal output. Cleanup sweeps every ten seconds and removes expired idle
sessions. Live RPCs and unexpired pending uploads are protected. Once an account
has four sessions, a new admitted session replaces its oldest idle session
without pending uploads. Another account's live session is never displaced;
when all four sessions are protected, admission returns the encrypted bounded
`session_capacity` code. The configured global session bound still applies.

`GatewayClient.retain()` holds the original client across a whole reply, including
uploads and web-tool rounds; its returned callback releases that hold exactly
once. `close()` is idempotent and defers authenticated `session_close` until
local RPCs and retained work finish. The gateway stops admitting new work to a
closing session while allowing owned cancellation, and removes it only after
its response producers finish. Explicit close also clears leftover session uploads.
Abrupt browser exits rely on server cleanup rather than an unload notification.
Heartbeat failures never interrupt an already authenticated active stream.

The SDK also tracks a conservative local idle deadline from successful
authenticated activity. A sleeping/background tab reconnects before new work
instead of waiting for its resumed heartbeat to discover an expired server
session. Receiving a slow response does not extend the locally assumed lease.

`available` reports whether the client can accept a new owner; `verify()` refreshes
fresh evidence while preserving its accepted boot keys and account session.
Verified key rotation raises `GatewayRestartedError` and requires a new locally
verified connection. Account grant failures and authenticated session rejection
have distinct SDK error types; they are not reported as TEE rejection. RPC
admission errors remain failures even when delivered over successful HTTP/EHBP.

Inference emits an authenticated `accepted` event after validated admission and
ownership registration. The image size check can still reject the input before
generation. Browser queues keep the original upload editable through that check.
Admitted request IDs cannot be reused in the same session. Cancellation
is idempotent for that session's admitted requests when completion races the
cancel; unknown or other-account targets still fail.

## Original-file uploads

SDK 0.2.18 negotiates four independent session capabilities in the authenticated
session response. A value of 1 enables the named feature. Older clients can keep
using JSON chunks. New clients use the existing format when a capability is
absent. An error during a transfer never switches formats or replays inference.

* `binary_upload` enables `upload_binary`. One encrypted EHBP frame contains
  the eight ASCII bytes `AXUPLD01`, the unsigned four-byte big-endian header
  length, the ordinary UTF-8 JSON envelope (at most 16 KiB), and 1–262,144 raw
  bytes. Its signed payload includes the request ID, operation, upload ID,
  offset, final flag and `chunk_sha256`, the lowercase hex SHA-256 of that tail.
  The receiver checks the digest and permits a tail only for this operation.
  The original `upload_chunk` carries canonical Base64 for the same byte limit.
* `image_reuse` lets chat images opt in through `reuse_image: true` on
  `upload_begin`. The browser can offer an opaque `image_handle` alongside
  the normal upload metadata. A hit returns `reused: true` and a fresh sealed
  upload ID. A miss returns `reused: false`, a fresh handle and an empty upload
  to fill. No second inference or new provider request is involved.
* `historical_previews` allows an optional `preview_rank` on image bindings.
  Higher ranks can lose detail first. See the request validation rules below.
* `active_image_turns` allows `infer.active_turn_start` for NEAR vision.
  It is the zero-based index of the current user request in the final message
  array, including system rows. Inspection results and continuation notes
  leave this index unchanged. The index must point to a user row and all
  ranked previews must precede it. The field stays outside provider JSON.

Both chunk formats require the exact next offset. Only a final chunk at the
declared length with the declared SHA-256 seals an upload. The gateway accepts
images up to 20 MiB and supported files up to 10 MiB. Limits are 64 pending
handles and 128 MiB per account, with a 256 MiB global reservation pool held
through inference. Upload IDs expire within five minutes or at session expiry.
Each `infer.uploads` entry consumes one sealed ID bound to the account, browser
session, model, request and a user-message position. The gateway rechecks domain
and provider capabilities. No extraction or OCR occurs.

Image handles are distinct from those single-use IDs. When an opted-in chat
image is attached, the gateway can retain an AES-256-GCM encrypted copy in
enclave memory. It checks account, session, model, digest, MIME type and length
on reuse. Each copy has its own random key and nonce, with the handle bound as
authenticated data. The key and retained buffer are zeroized on drop. A handle
expires at the original upload deadline. A hit never refreshes that deadline.
The cache holds up to 16 images or 24 MiB per session and 256 images or 64 MiB
globally, charged against the same upload capacity. Active uploads can evict
copies. An idle cache cannot keep a session alive. Close, eviction and expiry
release its entries. Aborting a request discards its pending IDs only.

The browser keeps originals in its encrypted vault. The client retains up to
16 opaque image handles per verified session in memory. Files and generation
references retain the original upload flow. The ordinary account API and edge
never receive plaintext media. Unsupported media stays unavailable.

Response frames bind protocol, request ID, ordered sequence, kind and data. Each
frame is AEAD-authenticated. Deltas are provisional until encrypted terminal
completion authenticates the transcript digest and upstream verified completion,
then EOF confirms no suffix/truncated AEAD frame. A missing terminal, provider
failure, cancellation, reordered frames, digest substitution or AEAD failure
cannot produce success or a persisted verified response.

The gateway requires both the shared client's `ResponseVerified` event and a
successful `VerifiedSession::stream` return. Tinfoil emits that event only after
ordered EHBP authentication, its authenticated terminal fields and matching final
accounting have passed. A successful native result without this event cannot
authorize a gateway completion; all shared dependency pins must include the
adapter's completion notification.

NEAR emits the same signal after verifying its worker-signed request/response
transcript, terminal run completion and transport EOF. A valid NEAR receipt alone
does not release the signal. Missing or invalid receipts, cancelled requests and
truncated streams still fail before authenticated gateway completion.

## SDK use

```ts
import { GatewayClient, browserGrant } from '@axiom/web-gateway';
const gateway = await GatewayClient.connect({
  publisherKey: installedPublisherKey,
  gatewayOrigin: 'https://gateway.example',
  backendOrigin: 'https://api.example',
  minimumPolicySequence: storedSequence,
  rememberPolicySequence: saveSequence,
  grant: browserGrant('https://api.example'),
});
const release = gateway.retain();
try {
  const result = await gateway.rpc({
    op: 'infer', request: { model: selectedModel, messages, stream: true },
  }, renderProvisional, { signal: abortController.signal });
  saveVerifiedCompletion(result);
} finally { release(); }
await gateway.close();
```

Serve the SDK and its module worker (which bundles the pinned offline
`@tinfoilsh/verifier` package) as one reviewed bundle. No attester-supplied
executable or Go WASM binary is loaded. Website code
integrity, search-query privacy and original-file capability checks remain
separate responsibilities.

## Image and video operations

The encrypted RPC supports `image_capabilities`, `image`, `video_capabilities`, and `video`
alongside chat. Authenticated `/v1/session` responses advertise explicit `image_generation: 1`,
`video_generation: 1`, `video_aspect_ratios`, and `video_duration_seconds` fields, and `models`
returns live `image_generation`, `video_generation`, `video_aspect_ratios`,
`video_duration_seconds`, and `video_price_microusd` in its authenticated terminal result so browser
clients do not infer media support from the presence of a direct chat model.

Image requests use the same account-scoped gateway session, request journal,
cancellation and bounded execution capacity. At most five sealed image uploads
may be bound to a request; account, session, target request, model, source IDs
and order are checked before any upload is consumed. Upload bytes stay in
expiring enclave memory. The shared secure client independently verifies the
worker and authenticates image responses and billing receipts. Omitted dimensions
use that worker's signed default, currently 2048 by 2048 for AstreaAI.

Each chat or media operation holds one execution permit, including while
queued. A media operation returns its permit once the result is sealed and
available to connected readers. The controller enforces plan limits and the
gateway also limits each account to 24 active operations. The instance's
`max_concurrency` remains a hard cap. One quarter of its permits (rounded up, leaving at least one
shared permit) are reserved for paid accounts. At 64, all accounts can
use the first 48 and only paid accounts can use the other 16.

When the shared pool is full and a reserved permit is available, the
gateway calls `GET /api/v1/web-gateway/admission` on the configured backend
with the current account's delegated relay credential. Only a successful
`{"paid":true}` response grants access to the reserve. The gateway never
uses a browser-supplied tier or caches eligibility. Checks have a two-second
deadline and consume no execution permits. The API must support this endpoint
before switching gateway versions. In a mixed rollout an unavailable lookup
leaves shared slots usable and the reserve closed. Global controller queue
limits of 100 images and 60 videos are independent of gateway instance
capacity. Test chat, long media waits, cancellation and paid admission
together when qualifying a measured deployment.

Video requests (`op: "video"`) require one or two sealed image uploads bound to
the same account, session, target request and model (with optional
`opening_reference_index`, `aspect_ratio` in `"1:1" | "16:9" | "9:16" | "4:3" | "3:4" | "3:2" | "2:3"`, and
`duration_seconds`), stream bounded `video_progress` (including optional `queue`
position and wait estimate while queued) and `video_chunk` frames, and receive a
dedicated response budget covering the base64 expansion of 40 MiB plus 1 MiB of
framing and metadata. `video_queue: true` opts into the extended video queue
deadline.

The authenticated session advertises `image_queue: 1` when the gateway supports
the long wait. Image requests stream bounded `image_progress` (including optional
`queue` wait estimate while queued) and `image_chunk` frames. Durable job status
reports propagate queued wait estimates (`eta_seconds` alongside `queue`) while
queued and omit them once execution or finishing begins. The SDK includes `image_queue: true` on an image RPC only when
the gateway advertised support and the delegation has at least 830 seconds left.
It can acquire a fresh verified session for image upload and execution. Older
SDKs, older gateways and accounts outside the API rollout use the worker's
short wait. Queued image RPCs allow 30 minutes to wait and four for generation
and delivery. Queued video RPCs allow 70 minutes to wait and five for generation
and delivery. The SDK adds ten seconds for transport. These are upper bounds.
Session, delegation, and attestation expiry still apply independently, so a
shorter credential lifetime can end the wait earlier. When
a queued image is stopped, the gateway allows time for the shared client to
release the queue position.

When the Chutes pilot is enabled, a queue-capable session can use Qwen Image
2512 during primary backpressure for text-only requests with explicit
dimensions supported by both routes. The gateway makes the choice before
dispatch and keeps the existing encrypted image response. Requests with
references, wider dimensions and old short-wait sessions use AstreaAI.
Chutes completions carry the actual provider evidence and settle at the
AstreaAI image price. See [pilot configuration](development.md#chutes-image-overflow).

The authenticated session advertises `image_overflow: 1` when the gateway can
prepare Chutes overflow. Desktop uses `overflow_only: true` on the encrypted
image RPC with `image_queue: true`, explicit dimensions and zero references.
An authenticated terminal result of `{"overflow_admitted":false}` lets Desktop
continue with direct AstreaAI admission. A reserved overflow attempt stays on
its original route through completion or recovery.

The gateway records that decline as its own terminal state and sends no progress
or image frames with it. Cancelled jobs, missing cached output and ambiguous
provider results end in a failure or no terminal at all, so none of them can
authorize a second generation.

Generated bytes use ordered bounded `image_chunk` frames. The SDK withholds
the image until the authenticated terminal and EOF, then checks its byte digest,
ordered source identities and settled usage. Both gateway and SDK accept the
shared provider's complete 20 MiB decoded output limit, including its base64
expansion. Only authenticated image RPCs receive a response budget of the maximum
base64 length plus 1 MiB for framing, progress and metadata. Other RPCs retain
their 16 MiB response budget, and every encrypted frame remains limited to 1 MiB.
The SDK also checks the decoded length at the boundary. Upload cleanup
uses a separate five-second deadline so cancelling an upload cannot wait for the
ordinary ten-minute inference timeout. Cleanup failure never authorizes a replay.
A failed terminal exposes only finite operational
codes and phases, after transcript and EOF authentication; provider error text,
prompts, credentials and image bytes never enter diagnostics. The SDK does not
automatically replay failed requests.

The gateway can return `CONTEXT_LENGTH_EXCEEDED` with `pre_generation:true`
in two cases. During `request_validation`, it prepares NEAR vision copies
using the pinned client. With an active turn index, the client shares the
image allowance across the current request and all later visual results,
reserving space for system instructions, tool calls and continuation text.
It retains smaller copies that fit their share. Clients without the new field
keep the previous last-row behavior. The gateway then measures the entire
encrypted request with `near_request_bytes`. Above 10 MiB, it tries lower-priority
historical previews at 7/8, 3/4 and 1/2 of the prepared width and height.
Each attempt starts with the same prepared copy, skips candidates below
384 × 384 pixels in area and keeps only smaller encodings. The gateway
remeasures after each change and stops once the request fits. Current user
input, active inspections and specifically named comparisons receive no
historical preview rank. The gateway excludes the latest user message independently.
If the result still exceeds 10 MiB, the browser can omit optional older pixels
and resend before any upstream exchange. Tinfoil retains its own serialized
EHBP budget and Direct retains its native worker limits. The browser's decoded upload
limit and the gateway's separate 16 MiB chat reply limit still apply.
During `upstream_exchange`, the shared provider client classifies only an
authenticated rejection before any completion event and after clean
provider EOF. Ordinary HTTP errors, relay diagnostics, generic
`INVALID_REQUEST` failures and ambiguous disconnects grant no replay permission.
The SDK exposes `GatewayRequestError.preGeneration` only after gateway terminal
transcript binding and authenticated EOF, in `request_validation` or
`upstream_exchange`, and withholds it if generation or unknown frames preceded
the terminal. A client may use this narrow condition for bounded local
compaction followed by a fresh encrypted request. Tools and ambiguous requests
must never be replayed as context recovery.

## Temporary chats

An authenticated session advertises `temporary_chat: 1`. For these chats the
browser sends `temporary: true` in the signed payload of every `infer`, `image`
and `video` RPC, including titles and compaction. The client refuses temporary
requests on older sessions. Uploads use single-request bindings without image
reuse. Temporary inference has no reply replay buffer. Temporary media has
only its producer and connected reader, with no registry entry or encrypted
delivery. Disconnecting cancels the work. If a job fails while the browser
is connected, the gateway sends an authenticated failure terminal with the
reason, including any media quota rejection. The SDK does not resume
interrupted temporary streams. The gateway rejects a delivery spec with the temporary flag.
Account admission, request identity checks, verification and metering apply
as usual.

## Reattaching an interrupted reply

A session advertises optional `stream_recovery: 1`. For inference only, the SDK
can issue two `resume` RPCs after transport interruption, with roughly one and
three seconds of abortable backoff and jitter. Each resume uses a fresh request
identity/DPoP proof and binds `target_request_id` to the original execution. It
must use the same authenticated account session. Resumption never dispatches
another model request, upload, image job or tool action.

The attested process keeps a zeroizing replay buffer: at most 4 MiB per reply,
four replies per session and sixteen buffers globally. A larger response proceeds
without caching; it cannot resume. Buffers expire sixty seconds after terminal
completion and are reclaimed on subsequent RPCs/session release. A disconnected
producer waits at most thirty seconds for a subscriber; after that it cancels.
Inference has a 900-second execution deadline, matching the streaming relay.
The SDK allows 910 seconds for the original call and all resumptions combined
so the terminal can arrive. Temporary inference uses the same deadlines.
Other ordinary operations retain their 600-second execution deadline. Session
expiry, proof and shutdown limits remain binding. Explicit Cancel bypasses
the subscriber grace period.

A connected reader that accepts nothing for thirty seconds is detached once, but
only while every frame of its reply is still buffered. The original stream then
ends without a terminal, and a `resume` inside the usual grace period receives
the same ordered frames. If the reply is no longer replayable, it fails and the
upstream request is cancelled.

A resumed connection encrypts the original ordered frames under its fresh EHBP
context. The SDK rechecks the entire transcript from sequence zero, request
binding, terminal and authenticated EOF. It also compares the replayed prefix to
already accepted frames before suppressing duplicate display updates. A changed
prefix, invalid tag, order/digest substitution or missing final authentication
cannot produce success or authorize fresh inference. Reconnects preserve the
original deadline; older gateways receive no resume operations.

Typed upstream failures are returned normally after recovery. A fresh generation
requires a separate account-authorized backend recovery grant that reconciles
its predecessor's charge; the gateway never blindly resends provider ciphertext.

### Durable media preparation

The SDK sends queue options only when it submits a new media job. Recovery
uses a fresh request ID and sends `op: "resume"` with the original
`target_request_id`. All attempts share the original operation's deadline and
caller cancellation signal. Starting a resume cannot extend or shorten the
media budget. Session, delegation and evidence expiry still apply.

For durable image and video requests the SDK reports a
`GatewayMediaPreparationError` when the job never started: session preparation
or a reference upload failed, the session expired before the generation RPC was
sent, or the gateway answered that RPC by refusing the session. The caller can
retire that unused reservation. An interruption after the RPC is sent can leave
a live job, and so can a refusal while reattaching. Recover it using its original
request identity and delivery key without dispatching it again.

`onDispatch` runs once, after the uploads and just before the generation RPC is
sent. A caller that keeps a record of unsent jobs clears it there. If the hook
throws, the RPC is not sent.

A connected reader receives the finished result as soon as it is sealed. The
gateway stores the encrypted copy in the background. A reader that arrives
after the live copy has expired receives `durable_dropbox_ready` and follows the
job through the account API, which reports `running` until the copy is stored.

The signed job calls to the account API carry `request_id`, the authenticated
provider attempt of the result, in `upload-grant` and `fail`. A backend that
answers 400 receives the same call without the field. The other answers mean:

| Answer | Gateway |
| --- | --- |
| 409 | The job has ended. Stop without a report |
| 401 | Renew a lease older than one minute and repeat. With a recent lease, treat the job as ended |
| 422 on `complete` | Upload the sealed copy again |
| 400, 413 | Stop and report the failure |
| Anything else, or none | Repeat with increasing pauses |

A finished result that cannot be stored, or that fails verification before it is
sealed, is reported as `DELIVERY_FAILED`. Its stage is `delivery` when no part
of the media was sent to a reader and `delivery_sent` otherwise. The gateway
reports it only after the live copy has been withdrawn, so that no reader can
receive the result later. The account API may rely on `delivery` to return the
charge, so it is never sent for a stopped job. A request refused before the
generation starts ends its durable job with the refusal code. A repeated request
never ends the job that already uses its identity.

The optional image creation flag `disable_chutes_overflow: true`
(`ImageOptions.disableChutesOverflow`) excludes the Chutes pilot before
admission. It cannot be combined with `overflow_only`. A gateway that does
not understand this field rejects the request. Never retry without the flag.
The authenticated image usage field `providerId` identifies the provider.
This opt-out makes no independent claim about other providers' weights.

Overlapping SDK media operations on the same client share a verified replacement
when its policy floor and remaining session lifetime permit. The last owner
closes a temporary connection. Each proof waiter can cancel independently.

### Browser interruption observations

The SDK attaches a bounded observation to transport interruptions. It distinguishes
a failed fetch, HTTP error, read failure, truncated frame and missing terminal
frame. The phase records whether acceptance, a provisional delta or the terminal
frame was seen. A failed fetch leaves server receipt unknown. Seeing a terminal
frame without authenticated EOF still fails verification. The observation grants
no permission to replay or regenerate, and aborted operations remain separate.
