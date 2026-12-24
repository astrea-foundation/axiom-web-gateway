# Tinfoil deployment

The implemented target is a non-debug, CPU-only AMD SEV-SNP or Intel TDX Tinfoil Container using
CVM 0.14.13 or a subsequently qualified version with nonce-bound v3 local
attestation and boot key grants. The public `astrea-foundation/axiom-web-gateway`
repository owns source, root `tinfoil-config.yml` and both measured release
workflows. No second configuration repository is needed. Credentials and
publisher private keys remain outside Git.

## Build and prepare

Build from a clean committed revision locally or in an authorized development runner:

```sh
sh scripts/build-container.sh
podman tag axiom-web-gateway:dev ghcr.io/astrea-foundation/axiom-web-gateway:dev
# Authenticate to the registry, then push the immutable build.
podman push ghcr.io/astrea-foundation/axiom-web-gateway:dev
```

Alternatively, manually dispatch `container-artifacts.yml` on `dev` to build
GHCR runtime/verifier images, immutable pushed digests, a build record and browser
SDK. It has no push/schedule trigger and deploys nothing. Set the two packages
to Public in their GitHub package settings once, then confirm an anonymous digest
pull before releasing configuration; public repository visibility does not make
GHCR packages public automatically. Production artifacts must use an explicitly
promoted `main` revision. Astrea AI's offline release authority signs the trusted
build record; the same repository's Tinfoil workflow provides independently
verified Sigstore measurement evidence.

For a release that enables Telegram, append a fifth `--browser-origin` to the
matching example below. Staging accepts `https://tg-staging.ai.astrea.systems`
and production accepts `https://tg.ai.astrea.systems`. Both require the four
existing origins. The runtime and shim share the measured list. This option
requires a new measured deployment and signed documents. Existing configurations
do not gain access automatically.

Use the pushed manifest digest, independently pinned publisher key, frozen gateway
hostname, canonical backend origin, all four environment browser origins (both
canonical `*.ai.astrea.systems` and legacy `*.axiom.stream` origins for zero-downtime
cutover and `?legacy=1` vault recovery), and the matching `--astreaai-staging` or
`--astreaai-production` provider activation flag. Generate the measured config into this
checkout. The two pinned release workflows already live in `.github/workflows`;
generation publishes nothing and creates no cloud resources:

```sh
# Staging cutover example (uses frozen staging gateway origin and 4 staging browser origins):
python3 scripts/prepare-tinfoil.py \
  --image ghcr.io/astrea-foundation/axiom-web-gateway@sha256:ACTUAL_DIGEST \
  --cvm-version 0.14.13 \
  --gateway-origin https://axiom-gateway-staging.axiomai.containers.tinfoil.dev \
  --backend-origin https://api-staging.ai.astrea.systems \
  --browser-origin https://chat-staging.ai.astrea.systems \
  --browser-origin https://auth-staging.ai.astrea.systems \
  --browser-origin https://chat-staging.axiom.stream \
  --browser-origin https://auth-staging.axiom.stream \
  --astreaai-staging \
  --publisher-key PINNED_PUBLIC_KEY_HEX \
  --output .

# Production cutover example (uses frozen production gateway origin and 4 production browser origins):
python3 scripts/prepare-tinfoil.py \
  --image ghcr.io/astrea-foundation/axiom-web-gateway@sha256:ACTUAL_DIGEST \
  --cvm-version 0.14.13 \
  --gateway-origin https://axiom-gateway.axiomai.containers.tinfoil.dev \
  --backend-origin https://api.ai.astrea.systems \
  --browser-origin https://chat.ai.astrea.systems \
  --browser-origin https://auth.ai.astrea.systems \
  --browser-origin https://chat.axiom.stream \
  --browser-origin https://auth.axiom.stream \
  --astreaai-production \
  --concurrency 64 \
  --sessions 512 \
  --publisher-key PINNED_PUBLIC_KEY_HEX \
  --output .
```

`deploy/config.example.json` is an intentionally domain-neutral base runtime template
(`*.example.com`) whose origin, browser, and publisher-key fields are always overwritten by
`scripts/prepare-tinfoil.py`. `deploy/tinfoil/tinfoil-config.example.yml` has dummy
image/key values for schema tests and must not be deployed.
`deploy/tinfoil/reviewed-options.json` explicitly declares any reviewed optional flags
(`direct_worker_host`, `chutes_image_overflow`) expected on the checked-in root
`tinfoil-config.yml` so CI continues to reject unreviewed egress additions. Update
`deploy/tinfoil/reviewed-options.json` alongside `tinfoil-config.yml` when enabling
either option, and pass the same flags to `scripts/publish-documents.py workload` when
signing. The generator rejects mutable
image tags, invalid keys, noncanonical origins, and legacy `api*.axiom.stream` as
`backend_origin` in direct mode (since the baked `deploy/astreaai-*.json` account
authority is pinned to `api*.ai.astrea.systems`; legacy browsers still talk to
`api*.axiom.stream` against shared platform state). The measured release action is
pinned to v0.13.2, which supports both boot key grants and container attestation
access in the reviewed v0.1.14 configuration schema. Earlier v0.11.0 rejects
this configuration and must not be used. Validate the generated file with
Tinfoil's canonical parser, pinned to the reviewed schema revision:

```sh
go run github.com/tinfoilsh/tinfoil-config/cmd/tinfoil-config@70d5811ce0f931e4c9a0605a0c479eba94001c74 \
  tinfoil-config.yml
```

The single container runs as 10001:10001 with a read-only filesystem, no public
application port, no GPU/admin/SSH/persistent volume or billable API secret.
Only it receives `/tinfoil/attestation.sock` and its two read-only key mounts.
Runtime configuration is a measured environment value. Egress is allowlisted to
the configured platform and public provenance/collateral endpoints. Reassess the
list on upstream dependency changes; never switch it to open to mask failures.
The pinned Tinfoil Rust verifier uses `github-proxy.tinfoil.sh` for public release
evidence and `kds-proxy.tinfoil.sh` for AMD certificates. Both must be reachable;
direct GitHub/AMD hosts do not replace these configured proxy destinations.
NEAR's Intel verification also fetches the root CRL from
`certificates.trustedservices.intel.com`, as specified by Intel's root
certificate, alongside PCS data from `api.trustedservices.intel.com`.
Both hosts and `nras.attestation.nvidia.com` belong in the shared provider
allowlist even when AstreaAI is disabled. These bounded public collateral
requests retain certificate, revocation, signature, nonce and policy checks.
Inference ciphertext continues through the account-scoped platform relay.
The shim forwards only readiness, evidence, session and RPC paths and configured
browser origins. The Rust listener is opened only after self-verification and
backend admission, not merely when the container starts.

The production configuration for `v0.1.13` selects the immutable runtime
image `sha256:19f7f4085ae44c40897a09da6c265364ad569f5bab9cd1136415ab77687fc4aa` built from promoted source
`d4eea15dd75e34ecea838e1352c13bfc5ed3fec4`. The gateway supports the ten-minute image queue
for updated SDKs and continues to accept the existing image request format.
Request binding, strict TEE verification, and authenticated stream completion
remain required. Retain the matching verifier image and clean build record with
the release.

## Release and staged startup

Before creating anything, install the current Tinfoil CLI, run `tinfoil login`
with the organization admin key interactively and confirm `tinfoil whoami`.
Google OAuth signs into the dashboard; CLI management needs a separately created
organization admin key. Keep that key in the protected CLI credential file. The
organization must have the Containers product enabled before creating instances.
Connect the Tinfoil GitHub App to this repository. Commit the generated root
configuration through a `dev` PR and dispatch its measured release workflow.
Staging tags keep the `-staging.N` suffix and staging-only runtime settings.
They require a fresh endorsement for their exact deployment artifact. Preserve
the production GitHub latest selection when qualifying a staging release in
this shared gateway repository. These releases are unrelated to Desktop
releases or platform production promotion:

```sh
tinfoil repo build run astrea-foundation/axiom-web-gateway --version v0.0.1-staging.1
tinfoil repo build status astrea-foundation/axiom-web-gateway --version v0.0.1-staging.1
```

Wait for both release workflows and the published `tinfoil-deployment.json`/
`tinfoil.hash` assets, not just a queued build or tag. Download the artifact:

```sh
gh release download v0.0.1-staging.1 --repo astrea-foundation/axiom-web-gateway \
  --pattern tinfoil-deployment.json --dir out/tinfoil-release
```

Check out the exact clean source revision in the build record before signing,
even if a later config-only commit in this same repository selected the image.
An updated publisher can select that checkout with `--build-source /path/to/source`.
Build records and publication compare the SHA-256 of the exported image
configuration bytes. This retains the same identity across classic Docker and
containerd image stores, where the displayed image ID can instead be a manifest.
From that source revision, sign Astrea AI's mapping and
short-lived policy using the separately managed offline Ed25519 authority. The offline publisher is a trusted release authority; keep its key separate from
the builder and runtime. `out/build-record.json` records immutable image content
IDs, clean source revision and lock/recipe hashes. Never accept a record from an
untrusted builder. Dirty development builds are useful for testing but cannot be
signed. The workload command checks the published image against that record and
first verifies the GitHub/Sigstore release workflow identity (pass matching
`--direct-worker-host` and/or `--chutes-image-overflow` flags if the generated
configuration used them):

```sh
python3 scripts/publish-documents.py workload --key /protected/publisher.pem \
  --config-repository astrea-foundation/axiom-web-gateway --generation 1 \
  --deployment out/tinfoil-release/tinfoil-deployment.json \
  --build-record out/build-record.json --output out/documents
python3 scripts/publish-documents.py policy --key /protected/publisher.pem \
  --config-repository astrea-foundation/axiom-web-gateway --generation 1 \
  --sequence 1 --output out/documents
```

The account-service verifier must come from the matching reviewed gateway build.
A successful enclave self-check cannot compensate for an older verifier rejecting
registration at the account service. Keep the immutable verifier artifact and its
source record with the release; swap it through the mounted tools directory.

Use the platform v2 admission implementation. Build its optional backend variant
from independently published immutable backend and gateway-verifier OCI images.
Set its canonical gateway origin, pinned publisher key, static verifier executable,
read-only signed documents directory and approved chat origins. The API serves
`trust-policy.json` and `manifests/<config_digest>.json`. Publish these before
starting the gateway to avoid a bootstrap loop. Renew policy before its 24-hour
expiry, increasing sequence; supported releases get signed build provenance
without end-user commit approval. Development artifacts never authorize prod.
For an unchanged qualified build, publish a new policy sequence with the same
minimum generation; renewal requires no image rebuild or measured release.

List available hosts or use the organization default. Both AMD SEV-SNP and
Intel TDX use the complete pinned offline verifier and the same measured
boot-key/provenance contract. An empty host list can still permit automatic
placement; inspect the created instance and qualify its actual platform.
Unsupported platforms, debug mode and provisional SNP firmware are rejected.
Use the stable Tinfoil-generated gateway domain signed in the configuration
(`https://axiom-gateway-staging.axiomai.containers.tinfoil.dev` for staging, matching
`--astreaai-staging` in `scripts/prepare-tinfoil.py`). Custom domains require separate
organization/DNS verification and are not used by the `--astreaai-{staging,production}`
direct-mode contract. Create an explicitly non-debug staging instance using its
published release:

```sh
tinfoil container hosts
tinfoil container create axiom-gateway-staging \
  --repo astrea-foundation/axiom-web-gateway --tag v0.0.1-staging.1 --mark-latest=false
tinfoil container get axiom-gateway-staging
```

Confirm that the instance's Tinfoil hostname matches the signed `public_origin`
(`https://axiom-gateway-staging.axiomai.containers.tinfoil.dev`) and backend setting
before browsers connect.
A Running instance or `/healthz` response is connectivity/readiness, not proof.
The browser SDK and backend must independently accept fresh nonce-bound evidence.

See [2026-10-07 staging qualification](qa-2026-10-07.md) for the actual AMD
deployment and tested browser/inference scope. Those results do not qualify an
Intel deployment or production promotion.

## Live acceptance

Exercise two distinct accounts with the packaged SDK and real platform sessions:
models, attested NEAR/Tinfoil encrypted inference, cancellation, disconnect and
stream backpressure. The upstream client must preserve strict production TCB and
protocol-specific completion checks; no native outdated-TEE consent is enabled.
Verify DPoP replay/grant expiry, logout, account isolation and billing attribution.

Tamper quote, nonce, origin, key inventory, measurements, release digest,
policy sequence/signature/expiry, source mapping and response frames. Each must
fail without exposing input or admitting credentials. Verify browser refresh,
120-second service renewal, 240-second epoch expiry, failed refresh cancellation
and boot-key rotation/reconnect. Inspect host/edge/container/backend logs and
storage for absence of plaintext messages/credentials. Load-test the bounded
concurrency/tenant budgets and measure initial verifier worker load before public service.

Keep staging failure closed. Do not enable debug mode, custom test roots, open
egress, ordinary-TLS-only inference, Azure fallback, or claim qualification from
synthetic fixtures. Production promotion/deployment remains a separate explicitly
authorized action.

Sources: [Tinfoil quickstart](https://docs.tinfoil.sh/containers/quickstart),
[boot-key configuration](https://github.com/tinfoilsh/tinfoil-config),
[offline verifier](https://github.com/tinfoilsh/tinfoil-go/tree/31c57af7d7b4fedf1724cb3552924dc6ecebf109/verify),
[release template](https://github.com/tinfoilsh/tinfoil-containers-template/tree/0eddc320b8f328d7a3c057152596934444ac2d75).


### Freshness witness publication

Tinfoil's control plane discovers active configuration repositories and owns
fresh endorsement publication and renewal. It can endorse an exact selected
release without changing GitHub latest. Latest versions renew automatically;
other selected versions need their own renewal selection and a running replica.
The dashboard can request a missing, expired or soon-expiring exact endorsement.
This provider contract supersedes the earlier latest-only staging procedure.
See the [current official contract](https://github.com/tinfoilsh/freshness-witness).

Publishing a normal staging-suffixed release and verifying its source attestation
does not alone establish a freshness witness. Preserve production latest during
staging. Request the exact version's endorsement, then wait for publication
before starting its newly measured instance. The public workload mapping and
signed trust policy must also be installed before startup.

Wait for the exact `tinfoil-deployment.json` digest to have a Sigstore freshness
witness from `tinfoilsh/freshness-witness` and for v3 proof to verify. Do not bypass
freshness, supply a replacement signer or fall back to the unversioned v2 document.
A successful VM boot or legacy quote alone cannot qualify the application.

On November 4, `v0.1.3-staging.1` had verified release provenance but no witness
for artifact digest
`cf3fd467de99e3a8b24630e1c794aa2dcf26471e99305659f9a2d950c78d8165`.
The non-debug staging candidate failed application health. A request through
the dashboard's exact-release refresh API returned HTTP 403, saying fresh
endorsements require a connected active repository, although container metadata
reported a connected installation and active repository. Reasserting that
staging connection did not resolve the refusal. The provider must accept and
publish an exact endorsement before this staging path can be qualified. The
missing witness is a concrete verification blocker; application logs from the
candidate have not established whether another startup fault remains.

### Application health and verification failures

If a failed workload healthcheck also prevents the provider's debug SSH route
from opening, use a disposable diagnostic staging release with that workload
paused and its application healthcheck omitted. This bootstraps only the debug
toolbox, with no account credentials or inference traffic. Inspect the original
entrypoint manually inside that copy. Restore the normal selected configuration
on `dev` immediately after tagging the diagnostic configuration. Do not sign an
Astrea AI admission mapping for the paused workload or use it for browser chat.

Tinfoil's instance state describes the confidential VM. A Running VM can have
an unavailable gateway process; check `/healthz` and fresh `/v1/attestation`
evidence as well. Generated configurations declare a loopback HTTP healthcheck
using the image's `curl`, with a two-minute startup grace period. The listener
opens only after mandatory self-verification and backend admission.

Every two minutes the application renews and verifies its attestation epoch.
A failed or timed-out renewal cancels the service and returns an error, producing
a nonzero process exit for the measured `restart: on-failure` policy. A later
startup must verify fresh evidence and admission again before opening a listener.
Operator termination remains a successful exit. Rejected evidence is never
accepted, and failures do not expose verifier input or credentials in logs.

On October 9, 2026, live evidence rejected by the previous verifier pinned to
`v0.17.0-rc.1` identified Tinfoil's new platform publisher:
`tinfoilsh/cvmimage/.github/workflows/platform-release.yml`, tag
`platform-v0.1.0`. The pinned official verifier now includes upstream
[publisher migration 224](https://github.com/tinfoilsh/tinfoil-go/pull/224), with
the exact workflow, immutable repository/organization identity, artifact schemas,
hardware checks and freshness authentication retained. Update the native verifier, backend verifier image and packaged browser verifier
(`@tinfoilsh/verifier`) together. Restarting
an old verifier against a new publisher cannot restore service; it must continue
to reject the unsupported signing identity.

See the [official witness control-plane contract](https://github.com/tinfoilsh/freshness-witness).

The gateway closes the verifier stdin descriptor before awaiting output. A
process-framing regression checks EOF delivery; it does not mock live hardware
qualification. Backend runtime roles also need the documented gateway table
grants before admission can succeed.

## AstreaAI production configuration

The image health helper checks the actual `/healthz` readiness response. A
failed check exposes only a finite startup phase from the container's private
RAM mount. Startup failure keeps the process alive for at most four minutes so
Docker can publish that phase through its configured health grace/retries;
inference remains unavailable throughout. A failure after readiness exits
immediately for normal restart handling. No exception text, credentials, keys,
prompts or responses are written to the startup status file or health output.

Production browser chat uses `https://chat.ai.astrea.systems`; staging uses
`https://chat-staging.ai.astrea.systems`. The measured listener and Tinfoil shim both
permit the corresponding chat and auth origins (`*.ai.astrea.systems` and legacy
`*.axiom.stream` origins for zero-downtime cutover). The matching auth and legacy
origins remain allowed for explicit old-browser recovery during the move. Account,
vault and gateway
session permissions still require their own valid credentials and origin-bound
proofs. Preparing a new measured deployment, running offline
`scripts/publish-documents.py workload` and `policy` signing (plus installing
the matching reviewed `axiom-gateway-verify` build and signed documents on the
platform backend) is required before switching the public chat route; a source
configuration edit does not update an existing gateway. Keep the current strict
attestation checks.

The runtime includes separate public AstreaAI account configurations for staging
and production. The image build binds both to the digest of its independently
built verifier. Generate a production deployment with `--astreaai-production`;
this option requires the exact frozen production gateway origin, canonical
`https://api.ai.astrea.systems` backend origin, and a nonempty subset of the four
production browser origins (and cannot be combined with `--astreaai-staging`). The
measured deployment selects `/etc/axiom/astreaai-production.json`, the production
account issuer and immutable production price versions. No grant-issuer private
key is included in the image.

> **Release gate (ASTAI-8):** `deploy/astreaai-production.json` and
> `deploy/astreaai-staging.json` are baked into the container image at build time,
> while root `tinfoil-config.yml` currently retains the pre-rebrand `containers[0].image`
> digest until the rebranded container artifacts are built. Remeasuring the old digest
> alone cannot pick up updated embedded JSON configs: rebuild the runtime/verifier images,
> repin `containers[0].image` in `tinfoil-config.yml`, re-sign `workload`/`policy`, and
> qualify live attestation before switching production traffic.

AstreaAI discovery is additive. Its measured installed configuration must retain
the validated NEAR AI and Tinfoil offerings returned by the production account
API. The shared native client pin supplies this behavior for gateway sessions;
each selected provider still establishes its own fresh attested E2EE session
and authenticates completion before browser success.

A production candidate must use an immutable image built from promoted main
source, authenticated release measurements and a publisher-signed source mapping.
Keep the previous production instance available while qualifying the candidate.
The normal latest-release publication path may request its fresh endorsement;
publication alone does not establish that the nonce-based hardware proof, key
binding, account delegation and authenticated browser inference work. Verify the
new normal instance before switching traffic. Do not accept unavailable vendor
material or legacy CPU-only evidence as a substitute for that qualification.

## Shared-chat staging workload

The staging configuration selects the immutable upload-capable runtime from
source `23ca69e60604f8cc9d7976d4c261580817b2a9a5`, built by
[container artifacts 37641794831](https://github.com/astrea-foundation/axiom-web-gateway/actions/runs/37641794831).
This update adds bounded original-file uploads and authenticated acceptance events.
It requires a newly measured staging release and publisher-signed source mapping;
the prior staging qualification does not cover this workload. Hardware, key,
freshness, stream-completion and upstream provider checks remain required.
