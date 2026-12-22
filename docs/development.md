# Development

Use `~/sync2/work/axiom-web-gateway`. Required tools: Rust 1.90+, Go 1.27.2,
Node 24+, pnpm 11.22, OpenSSL and Podman or Docker for packaging. `Cargo.lock`,
`verifier/go.mod`, `verifier/go.sum` and `pnpm-lock.yaml` pin dependencies.
No Desktop checkout is required. The official Tinfoil verifier is pinned to
`31c57af7d7b4fedf1724cb3552924dc6ecebf109`; both upstream replacements in
`go.mod` are required for its portable dependency graph.

The container publication workflow pins its GitHub Actions to commit IDs and
discards checkout credentials before running the build. Security updates to TLS,
certificate roots, resolver or verifier dependencies require a new measured
gateway build. Rebuild the native verifier from the same reviewed source.

```sh
pnpm install --frozen-lockfile
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
(cd verifier && go test ./... && go vet ./...)
python3 -m unittest discover -s scripts/tests
pnpm build && pnpm typecheck && pnpm test
cargo test -p axiom-web-gateway --locked -- --ignored
sh scripts/build-container.sh
```

The ignored interoperability tests use the published EHBP JavaScript
implementation and the SDK transport against Rust. The upload test exchanges
encrypted frames over subprocess pipes and checks the original bytes after
binary upload, reuse, expiry and legacy fallback. It also checks cancellation.
The concurrency test uses four synthetic sessions and the same shared upload
mutex as the service. For local timings after building the SDK, run
`cargo test --locked --release -p axiom-web-gateway upload_interop -- --ignored --test-threads=1 --nocapture`.
These times cover upload admission through binding. They exclude network and
provider latency. The normal suite checks NEAR preparation for eight to ten
photos through continuation and inspection, including an extra 64 KiB of
text with ten photos. All fixtures use synthetic data. Policy tests
inject hardware facts only into an unexported test helper. Production verifiers
always use the official embedded trust roots and never conformance trust overrides.

`pnpm build` creates `out/axiom-gateway-verify` (native Go verifier) and SDK
ESM/types. The browser SDK uses the pinned official offline TypeScript/WebCrypto
verifier (`@tinfoilsh/verifier`) inside a module worker, started alongside the
evidence and trust-policy reads. Verification runs off the UI thread and must
finish before session admission. Bundle the worker and SDK together and cache
immutable assets; no Go WASM binary, remote executable imports, or eval are required.

Container builds vendor locked Cargo dependencies on the build
host, then build offline. Go public dependencies use their lockfile. No GitHub
credential is passed through build arguments or layers. Outputs:
`axiom-web-gateway:dev`, `axiom-gateway-verifier:dev` and `out/build-record.json`. The latter contains a
CGO-disabled static executable for independently built backend images.
Runtime bases are digest-pinned. Package installation is not claimed to be
byte-for-byte reproducible; the measured immutable image covers installed bytes.

The shared client pin also supplies its owned SNP/NVIDIA verifier source bundle.
Keep all three shared crate revisions synchronized. The shared client rejects
blank image and video prompts and prompts larger than 8,192 UTF-8 bytes before
reserving a job. The current stack uses
AstreaAI for image generation and selects its image adapter from the selected
chat model's curated `uncensored` tag. Updating the source pin takes effect in
the running gateway only after a separately qualified measured release.
`scripts/prepare-direct-verifier.py` resolves that bundle from Cargo's locked
remote dependency and checks every file against its provenance manifest.
No neighboring checkout or private inference repository is a build input.
The build host vendors both locked Rust dependency graphs, and the container
compiles the native `axiom-direct-verify` binary offline. No Python or OpenSSL
runtime is needed for AstreaAI verification. The image binds its actual executable digest into both
installed AstreaAI environment configurations (`deploy/astreaai-staging.json` and
`deploy/astreaai-production.json`) via `scripts/pin-direct-configs.py`. Each file is
private to runtime UID 10001 and contains public pins, prices, a spending ceiling, and
an `account.origin` pin (`https://api-staging.ai.astrea.systems` for staging;
`https://api.ai.astrea.systems` for production); account authority always comes from each
browser session's delegated credential.

Both `--astreaai-staging` and `--astreaai-production` activate this provider in the
measured container by setting `AXIOM_DIRECT_CLIENT_CONFIG_FILE` to
`/etc/axiom/astreaai-staging.json` or `/etc/axiom/astreaai-production.json`. Because
`SecureClientConfig` enforces exact equality between `backend_origin` and the installed
`account.origin`, `prepare-tinfoil.py` requires canonical `https://api-staging.ai.astrea.systems`
(staging) or `https://api.ai.astrea.systems` (production) and rejects legacy
`https://api*.axiom.stream` as `backend_origin`; legacy browsers still connect via
`https://api*.axiom.stream` against shared platform state while the enclave gateway talks
to the canonical backend. Both direct environments require the matching frozen gateway
origin (`https://axiom-gateway-staging.axiomai.containers.tinfoil.dev` or
`https://axiom-gateway.axiomai.containers.tinfoil.dev`), a nonempty subset of the four
environment browser origins (canonical `{chat,auth}*.ai.astrea.systems` and legacy
`{chat,auth}*.axiom.stream` recovery origins), and allow egress to canonical and legacy
API, worker, and media DNS names (`api-staging.ai.astrea.systems`,
`api-staging.axiom.stream`, `worker-staging.ai.astrea.systems`,
`worker-staging.axiom.stream`, `media-staging.ai.astrea.systems`, and
`media-staging.axiom.stream` for staging; `api.ai.astrea.systems`, `api.axiom.stream`,
`worker.ai.astrea.systems`, `worker.axiom.stream`, `media.ai.astrea.systems`, and
`media.axiom.stream` for production, alongside optional repeatable
`--direct-worker-host`) plus the NVIDIA appraisal endpoint.

`deploy/astreaai-staging.json` binds `origin` to
`https://worker-staging.ai.astrea.systems:8443` with `connect_ip: "95.133.254.84"`
(replacing the earlier `axiom-worker.invalid:8443` placeholder). Because hosted
`axiom-platform` staging was retired, live staging direct-inference qualification requires
an external or temporary staging backend and worker attested for
`worker-staging.ai.astrea.systems:8443` (or publishing signed
`axiom-direct-client-config-v1` updates via `GET /api/v1/pool/direct-config` to rotate to
another attested worker origin permitted by `--direct-worker-host`).

At runtime, the gateway keeps one process-wide shared direct-worker configuration
that refreshes publisher-signed `axiom-direct-client-config-v1` documents from
`GET /api/v1/pool/direct-config` on the configured account API. Updates must pass
Ed25519 signature verification against the pinned `verifier.publisher_key`,
monotonic sequence rollback/equivocation checks, and immutability checks (never
altering `publisher_key`, verifier binary digest, `account.origin`, or
`account.issuer_key`, and never lowering `minimum_policy_sequence`). Accepted
updates immediately rotate the gateway's worker origin, policy floor, and
model/media capabilities (such as retiring a direct chat model while retaining
image generation and enabling video) without redeploying the gateway image; every
worker connection still performs full SNP/NVIDIA attestation via `axiom-direct-verify`.

Both Git and the container context exclude `.env`, `.env.*`, private PEM files
and key files. Keep credentials outside the checkout and build context; an
untracked file is not automatically excluded from a container build. The
recursive environment-file rules also cover nested directories; see Docker's
[ignore matching rules](https://docs.docker.com/build/concepts/context/#matching).

An ordinary host cannot open the gateway listener: it lacks fresh valid Tinfoil
supported CPU evidence, granted keys, signed provenance and backend admission. There is no
debug/plaintext fallback. Measured Tinfoil config supplies
`AXIOM_GATEWAY_CONFIG_JSON`; a CLI JSON path is also accepted for diagnostics,
with identical mandatory attestation checks.

Development PRs target `dev`. CI runs required checks only and never deploys,
bumps Desktop versions, or publishes installers. A separately dispatched
`container-artifacts.yml` builds images, a build record and browser SDK; it does
not deploy or run on pushes. This public repository also owns the root measured
`tinfoil-config.yml` and Tinfoil's pinned, manually dispatched release workflows.
Staging uses `dev` and distinct prerelease tags. Production `main` promotion and
production deployment require explicit authorization.

The shared NEAR client also supports exact client-authenticated request bytes
and raw streaming wire version 1. The enclave receives and decrypts bounded raw
provider chunks provisionally, then verifies the selected worker receipt against
the complete ordered bytes, model and request before emitting authenticated
gateway completion. Account authorization and backend billing admission remain
independent. The gateway's shared inference/openai-compat/secure-client revisions
must advance together to the tested remotely published Desktop commit.

The shared pin enables `near-snp-nvidia-gateway-v1` exclusively for
`deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated`. The enclave verifies
the Intel gateway and each AMD SEV-SNP worker independently, including
dstack launch, measured service identity, NVIDIA evidence and the signed
response transcript. The API relays untrusted AMD certificates and CRL data.
The enclave performs offline AMD appraisal using installed roots. Intel
`OutOfDate` consent stays disabled. The 1017 offering retains its TDX
contracts. Use a new measured image to qualify both models through browser
chat before rollout. See [NEAR worker contracts](https://github.com/astrea-foundation/axiom-desktop/blob/dev/docs/protocols/near-v3.md#near-1214-worker-group).

The current pin also prepares lossy WebP vision copies with a useful quality
floor, bounds account-local variant caches, and budgets NEAR's encrypted provider
request at 10 MiB. When the relay lease advertises `relay_request_wire_versions:
[2]`, the client sends the exact encrypted request once using the versioned
binary NEAR route. Otherwise it selects the legacy JSON route before dispatch;
an inference failure never authorizes replay through another format. Request
hashing, local TEE verification, worker/session ownership and authenticated stream
completion are unchanged. Deploy the compatible platform relay first, then
qualify a new measured gateway build before browser rollout. Updating this source
pin alone does not change a running enclave or the browser's history planner.

### Qualifying a larger NEAR chat budget

The [Cloud API chat handler](https://github.com/nearai/cloud-api/blob/985241d41cfbaff5a642cf365d7029b76b3b4b92/crates/api/src/lib.rs#L844-L857)
sets a 25 MiB ceiling. The [model proxy chat handler](https://github.com/nearai/inference-proxy/blob/452b779b2cd29a5a6453d92ba7cc1dd580e977de/src/routes/chat.rs#L45)
uses a [configurable 10 MiB default](https://github.com/nearai/inference-proxy/blob/452b779b2cd29a5a6453d92ba7cc1dd580e977de/src/config.rs#L856-L857).
The 50 MiB setting applies to image routes. Web chat keeps the pinned client's
10 MiB NEAR budget. [Tinfoil's router](https://github.com/tinfoilsh/confidential-model-router/blob/13f871a16e5f93dddef14f82e3c9b6843b424db6/main.go#L41)
has a separate 64 MiB body cap. The pinned Tinfoil adapter serializes against
its configured relay bound and reserves space for EHBP framing.

Before raising the NEAR budget, obtain an effective limit for the entire
selected route, including all eligible model workers. Check current provider
documentation and deployment evidence. Missing settings cannot establish
a higher allowance. Qualify the intended allowance with synthetic media
through the normal verified client and confirm authenticated completion
and usage. Keep size results separate from any model context rejection.
Never send customer media for qualification. Update the shared planner in
its owning repository and repin the shared crates together. Rebuild the
measured gateway before relying on a changed budget.

### Durable media sealing

Decoding and sealing a finished artifact runs as blocking work, one artifact at
a time per process, so large media does not stall other requests. The payload
is encrypted in place without changing the v1 artifact format. If the artifact
fails its digest or metadata checks, the job fails instead of completing with
unverified media.

After sealing, connected readers receive the result and the execution permit
is returned. `delivery.rs` then stores the sealed copy. It repeats failed calls
with pauses of up to one minute for 30 minutes and uploads the same sealed bytes
each time. It never repeats the generation. Waiting copies of the whole process
share 256 MiB. When that is used up, a copy whose result a reader has already
received gives way first. Without one, the new result stays available to live
readers for five minutes and has no copy.

If no copy can be stored, the gateway withdraws the result and reports the
[delivery failure](protocol.md#durable-media-preparation) for up to ten minutes.
An explicit stop during sealing or upload discards the result. A shutdown ends
running generations. Finished results have six seconds to be stored, and
the process then has three more seconds to report the others.

To measure scheduling with synthetic payloads at both decoded size limits, run

```sh
cargo test --offline --locked -p axiom-web-gateway profile_media_sealing -- --ignored --nocapture
```

The fixture validates and pins a session every 5 ms on a single runtime thread
while sealing runs. For peak memory, run the test binary directly under
`/usr/bin/time -l` on macOS. It does not measure provider generation, network
upload or production throughput.

### Media progress

The shared client also accepts authenticated AstreaAI image-progress frames. The
ordinary image API drains updates when its caller has no progress consumer, so
workers that report progress remain compatible with gateway image requests.
Progress never replaces request binding or authenticated stream completion.

Explicit stops from live sessions and durable status reports drive the same
bounded provider cleanup so the client can send controller cancellation.
A subscriber disconnect alone does not cancel a durable job.

The 2048² development image profile accepts 20 MiB image uploads/outputs and a
128 MiB per-account upload pool so five full-size RGBA references fit. Ordinary
files retain their 10 MiB bound. The SDK accepts the matching image area/byte
bounds and a bounded 64 MiB reply stream.
The server separately bounds image responses to the base64 expansion of 20 MiB
plus 1 MiB of framing, progress and metadata; other responses retain 16 MiB.
Shared inference dependencies must
advance together to the Desktop commit that contains the separate reference
normalizer and larger signed image grants; coordinate with the worker and API
rollout and the encrypted-file size migration before enabling 2K clients.

## Chutes image overflow

The gateway reuses the encrypted `image` operation for the local overflow
pilot. It can consider Qwen Image 2512 for text-only image requests when the
account controller reports backpressure. Requests need queue negotiation and
explicit dimensions on the existing 32-pixel grid, within 2048 pixels per
side and the normal 1536² area budget. The account controller authorizes and
settles these jobs at the configured AstreaAI image price. The Desktop staging
preview uses the same measured gateway for overflow and direct AstreaAI
admission for its primary path.

The pilot is opt-in. Create the `CHUTES_API_KEY` project secret in Tinfoil and
generate the measured config with `--chutes-image-overflow` and the matching
AstreaAI environment. The generator declares the secret by name and adds
Chutes egress. Tinfoil injects the credential at runtime, and the gateway reads
it with this configuration.

```json
{
  "chutes_images": {
    "api_key_env": "CHUTES_API_KEY"
  }
}
```

For deployments that mount secrets as files, set `api_key_file` to the absolute
mount path. The companion Platform pool configuration enables
`chutes_image_overflow` for explicit pilot accounts.
The measured gateway and controller revisions must agree on the signed
reservation's `chute_id` field.
Allow egress to `api.chutes.ai`, `api.trustedservices.intel.com`,
`certificates.trustedservices.intel.com`, and `nras.attestation.nvidia.com`
in the measured configuration for the pilot. The gateway keeps one overflow
attempt active at a time.

Chutes manages the serving build and loaded weights for the fixed
`Qwen-Image-TEE` route `c5cbd4df-7460-502b-a9f1-01071c670692`. Compatible
updates on that route can take effect without a new Astrea AI gateway build or model
pin. The evidence returned to the browser identifies the accepted TEE,
worker key, and Chutes route. Build and weight provenance is provider-managed.

For each attempt the gateway discovers a worker for that route, then verifies
a fresh Intel TDX quote with Intel collateral. It requires `UpToDate`, debug
disabled, and a match against all five measurements in a published Chutes
guest baseline. The quote must bind the fresh nonce, exact ML-KEM key, and
evidence signing key. The gateway verifies the signed evidence body and the
NVIDIA overall and per-device verdicts for the same challenge. A verification
failure before reservation returns the request to AstreaAI admission.
[Chutes evidence guide](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/docs/tee-verification.md)

Once verified, the gateway encrypts to that worker and invokes
`POST /e2e/invoke` using one of its single-use nonces. The adapter
authenticates the complete encrypted response and checks the exact
requested dimensions before converting the JPEG to PNG in the gateway.
Customer completion requires account settlement. Retrying the same
settlement can recover a lost acknowledgement. An uncertain provider
dispatch ends the attempt.

Keep the pilot restricted to existing eligible accounts. The web option
`disableChutesOverflow` prevents the attempt before provider discovery, and a
gateway that cannot honor it rejects the operation. Display the authenticated
provider from the completed image's `usage.providerId`. For Chutes, identify
hardware and recipient key verification separately from provider-managed serving
builds and loaded weights. Independent approval of those builds and weights
would require additional evidence before expansion.
