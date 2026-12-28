import { binaryEnvelope, chunkBytes, chunkPayload, ImageHandles, parseUpload, type BinaryChunk, type UploadBinding, type UploadFeatures } from './uploads.js';
export type { UploadBinding } from './uploads.js';
import { Identity } from 'ehbp';
import { GatewayTransport } from './transport.js';
import { prepareGatewayVerifier, verifyGateway } from './verifier.js';
import { SignJWT } from 'jose';
import { sha256 } from '@noble/hashes/sha2.js';
import { PROTOCOL, readFrames, type Frame } from './frames.js';
import { delegationDeadline } from './expiry.js';
import { ProofRefresh } from './proof.js';
import { GatewayAccountError, GatewayBadRequestError, GatewayRestartedError, GatewaySessionError, GatewayStreamInterruptedError, sessionRejection } from './errors.js';
import { SessionLifecycle } from './session-lifecycle.js';
import type { VideoAspectRatio } from './video.js';
export { GatewayAccountError, GatewaySessionError, GatewayRestartedError, GatewayRequestError, GatewayStreamInterruptedError, GatewayDurableResultReadyError, GatewayMediaPreparationError } from './errors.js';
export { requestImage, type GatewayImage, type ImageOptions, type ImageQuality, type ImageReference, type ImageProgress, type ImageQueueEstimate } from './image.js';
export { requestVideo, type DurableDelivery, type GatewayVideo, type VideoAspectRatio, type VideoOptions, type VideoProgress, type VideoQueueEstimate } from './video.js';
export { DURABLE_JOB_PROTOCOL, generateDurableDeliveryKey, openDurableImageArtifact, openDurableVideoArtifact, type OpenDurableArtifactOptions } from './durable.js';
export { type Frame } from './frames.js';

const encoder = new TextEncoder();
const hex = (bytes: Uint8Array) => Array.from(bytes, v => v.toString(16).padStart(2, '0')).join('');
const random = (length: number) => hex(crypto.getRandomValues(new Uint8Array(length)));
const b64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
const now = () => Math.floor(Date.now() / 1000);
function origin(value: string): string {
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.origin !== value || url.username || url.password) throw new Error('An HTTPS origin is required');
  return value;
}
async function boundedJson(response: Response, limit: number): Promise<any> {
  if (!response.ok || !response.body) throw new Error('Gateway request failed');
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = []; let length = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read(); if (done) break;
      length += value.length;
      if (length > limit) throw new Error('Gateway response exceeds limit');
      chunks.push(value);
    }
    const joined = new Uint8Array(length); let offset = 0;
    for (const chunk of chunks) { joined.set(chunk, offset); offset += chunk.length; }
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(joined));
  } catch (error) { await reader.cancel().catch(() => {}); throw error; }
  finally { reader.releaseLock(); }
}

export interface VerifiedGateway {
  encryption_key: string; authorization_key: string; origin: string; image_digest: string;
  source_repository: string; source_revision: string; generation: number;
  policy_sequence: number; policy_expires_at: number; evidence_expires_at: number;
  config_repository: string; config_digest: string;
}
export interface GatewayOptions {
  /** Installed application's pinned build publisher key, never supplied by the attester. */
  publisherKey: string;
  gatewayOrigin: string;
  backendOrigin: string;
  /** Persist this independently of gateway responses to prevent policy rollback. */
  minimumPolicySequence?: number;
  /** Complete an atomic monotonic update; reject if a newer policy was already accepted. */
  rememberPolicySequence?: (sequence: number) => void | Promise<void>;
  /** Allows extension cookie/session integration without putting credentials in proofs. */
  grant: (publicKey: JsonWebKey, signal?: AbortSignal) => Promise<string>;
  /** @deprecated No longer used now that verification runs in pure TypeScript via `@tinfoilsh/verifier`. */
  verifierWasm?: BufferSource;
}

async function attest(options: GatewayOptions, signal?: AbortSignal, minimumSequence = options.minimumPolicySequence ?? 0): Promise<VerifiedGateway> {
  const deadline = AbortSignal.any([AbortSignal.timeout(60_000), ...(signal ? [signal] : [])]);
    const challenge = random(32);
    const common: RequestInit = { credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error', signal: deadline };
    const [evidence, policy] = await Promise.all([
      fetch(options.gatewayOrigin + '/v1/attestation', { ...common, method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ challenge }) }).then(r => boundedJson(r, 8 * 1024 * 1024)),
      fetch(options.backendOrigin + '/api/v1/web-gateway/trust-policy', common).then(r => boundedJson(r, 128 * 1024)),
      prepareGatewayVerifier(options.verifierWasm),
    ]);
    // Current policy comes from the relying application's backend, not the attester.
    evidence.policy = policy;
    deadline.throwIfAborted();
    const proof = JSON.parse(await verifyGateway(evidence, {
      challenge, origin: options.gatewayOrigin, publisher_key: options.publisherKey,
      now: now(), minimum_policy_sequence: minimumSequence,
    }, options.verifierWasm)) as VerifiedGateway;
    await options.rememberPolicySequence?.(proof.policy_sequence);
    deadline.throwIfAborted();
    if (proof.policy_expires_at <= now() || proof.evidence_expires_at <= now()) throw new Error('Gateway attestation expired');
  return proof;
}

const RPC_TIMEOUT_MS = 610_000;
// One deadline across initial inference and any resumptions. Leave ten seconds
// for delivery of the gateway's terminal after its 900-second execution limit.
const INFERENCE_TIMEOUT_MS = 910_000;
const IMAGE_QUEUE_TIMEOUT_MS = 2_050_000;
const VIDEO_TIMEOUT_MS = 850_000;
const VIDEO_QUEUE_TIMEOUT_MS = 4_510_000;
const MIN_IMAGE_QUEUE_SESSION_SECONDS = 830;
const MIN_VIDEO_QUEUE_SESSION_SECONDS = 600;
const VIDEO_RATIOS: ReadonlySet<string> = new Set(['1:1', '16:9', '9:16', '4:3', '3:4', '3:2', '2:3']);

function parseVideoAspectRatios(value: unknown, enabled: boolean): VideoAspectRatio[] {
  if (!enabled) return [];
  if (!Array.isArray(value)) return ['1:1'];
  const parsed = value.filter((item): item is VideoAspectRatio => typeof item === 'string' && VIDEO_RATIOS.has(item));
  return parsed.length ? Array.from(new Set(parsed)) : ['1:1'];
}

function parseVideoDurations(value: unknown): number[] {
  if (!Array.isArray(value)) return [];
  const valid = value.filter((item): item is number => typeof item === 'number' && Number.isInteger(item) && item > 0 && item <= 30);
  return Array.from(new Set(valid)).sort((a, b) => a - b);
}

export class GatewayClient {
  readonly proof: VerifiedGateway;
  private readonly imageHandles = new ImageHandles();
  get activeImageTurns(): boolean { return this.uploadFeatures?.activeTurns === true; }
  get reusesImages(): boolean { return this.uploadFeatures?.reuse === true; }
  get adaptivePreviews(): boolean { return this.uploadFeatures?.previews === true; }
  readonly imageGeneration: boolean;
  readonly imageQualityModes: boolean;
  readonly imageUltraEnabled: boolean;
  readonly imageMicrousdPerMegapixelStep?: number;
  readonly videoGeneration: boolean;
  readonly videoAspectRatios: readonly VideoAspectRatio[];
  readonly videoDurationSeconds?: number;
  readonly videoDurationsSeconds: readonly number[];
  readonly videoPriceMicrousdPerSecond?: number;
  readonly durableJobs: boolean;
  readonly temporaryChat: boolean;
  private readonly proofRefresh: ProofRefresh;
  private readonly lifecycle: SessionLifecycle;
  private constructor(
    private readonly options: GatewayOptions, proof: VerifiedGateway,
    private readonly transport: GatewayTransport, private readonly key: CryptoKey,
    private readonly publicKey: JsonWebKey, private readonly session: string,
    private readonly expires: number,
    lifecycleSupported: boolean,
    private readonly resumable = false,
    private readonly longImageQueue = false,
    imageGeneration = false,
    videoGeneration = false,
    videoAspectRatios: VideoAspectRatio[] = [],
    videoDurationSeconds?: number,
    durableJobs = false,
    private readonly uploadFeatures: UploadFeatures = { binary: false, reuse: false, previews: false },
    mediaV3: {
      temporaryChat?: boolean;
      imageQualityModes?: boolean;
      imageUltraEnabled?: boolean;
      imageMicrousdPerMegapixelStep?: number;
      videoDurationsSeconds?: number[];
      videoPriceMicrousdPerSecond?: number;
    } = {},
  ) {
    this.proof = proof;
    this.imageGeneration = imageGeneration;
    this.imageQualityModes = mediaV3.imageQualityModes === true;
    this.imageUltraEnabled = mediaV3.imageUltraEnabled === true;
    if (mediaV3.imageMicrousdPerMegapixelStep !== undefined) {
      this.imageMicrousdPerMegapixelStep = mediaV3.imageMicrousdPerMegapixelStep;
    }
    this.videoGeneration = videoGeneration;
    this.videoAspectRatios = videoAspectRatios;
    this.videoDurationsSeconds = mediaV3.videoDurationsSeconds ?? (videoDurationSeconds !== undefined ? [videoDurationSeconds] : []);
    if (mediaV3.videoPriceMicrousdPerSecond !== undefined) {
      this.videoPriceMicrousdPerSecond = mediaV3.videoPriceMicrousdPerSecond;
    }
    this.durableJobs = durableJobs;
    this.temporaryChat = mediaV3.temporaryChat === true;
    if (videoDurationSeconds !== undefined) this.videoDurationSeconds = videoDurationSeconds;
    this.proofRefresh = new ProofRefresh(proof, (minimum, signal) => attest(options, signal, minimum));
    this.lifecycle = new SessionLifecycle(lifecycleSupported, () => this.expires > now() && this.proof.policy_expires_at > now(),
      op => this.requestRpc({ op }, () => {}, { signal: AbortSignal.timeout(15_000) }));
    this.lifecycle.start();
  }

  get available(): boolean { return this.lifecycle.available; }
  retain(): () => void { return this.lifecycle.retain(); }
  close(): Promise<void> { return this.lifecycle.close().finally(() => this.imageHandles.clear()); }
  async imageSession(signal?: AbortSignal): Promise<GatewayClient> {
    if (this.longImageQueue && !this.canWaitForImage()) {
      return GatewayClient.connect({
        ...this.options,
        minimumPolicySequence: Math.max(this.options.minimumPolicySequence ?? 0, this.proof.policy_sequence),
      }, signal);
    }
    return this;
  }

  async videoSession(signal?: AbortSignal): Promise<GatewayClient> {
    if (this.expires <= now() + MIN_VIDEO_QUEUE_SESSION_SECONDS) {
      return GatewayClient.connect({
        ...this.options,
        minimumPolicySequence: Math.max(this.options.minimumPolicySequence ?? 0, this.proof.policy_sequence),
      }, signal);
    }
    return this;
  }

  canReuseMediaSession(kind: 'image' | 'video', policyFloor: number): boolean {
    return this.available && this.proof.policy_sequence >= policyFloor &&
      (kind === 'image' ? !this.longImageQueue || this.canWaitForImage() : this.expires > now() + MIN_VIDEO_QUEUE_SESSION_SECONDS);
  }

  private canWaitForImage(): boolean {
    return this.longImageQueue && this.expires > now() + MIN_IMAGE_QUEUE_SESSION_SECONDS;
  }

  async verify(signal?: AbortSignal): Promise<VerifiedGateway> {
    if (!this.available) throw new GatewaySessionError('session_expired');
    try {
      await this.proofRefresh.refresh(signal);
    } catch (error) {
      if (error instanceof GatewaySessionError) {
        this.invalidateLifecycle();
      }
      throw error;
    }
    if (!this.available) throw new GatewaySessionError('session_expired');
    return this.proof;
  }

  private invalidateLifecycle(): void {
    if (typeof (this.lifecycle as { invalidate?: () => void } | undefined)?.invalidate === 'function') {
      this.lifecycle.invalidate();
    }
  }

  static async connect(options: GatewayOptions, signal?: AbortSignal): Promise<GatewayClient> {
    origin(options.gatewayOrigin); origin(options.backendOrigin);
    if (!/^[0-9a-f]{64}$/.test(options.publisherKey)) throw new Error('Invalid pinned publisher key');
    const deadline = AbortSignal.any([AbortSignal.timeout(60_000), ...(signal ? [signal] : [])]);
    const proof = await attest(options, deadline);
    const configuration = new Uint8Array(41);
    configuration.set([0, 0, 32]);
    configuration.set(Uint8Array.from(proof.encryption_key.match(/../g)!, h => parseInt(h, 16)), 3);
    configuration.set([0, 4, 0, 1, 0, 2], 35);
    // Only a locally verified key reaches the upstream EHBP implementation.
    const identity = await Identity.unmarshalPublicConfig(configuration);
    const transport = new GatewayTransport(identity, options.gatewayOrigin);
    const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
    const exported = await crypto.subtle.exportKey('jwk', keys.publicKey);
    const publicKey: JsonWebKey = { kty: 'EC', crv: 'P-256', x: exported.x!, y: exported.y! };
    let grant: string;
    try { grant = await options.grant(publicKey, deadline); }
    catch (error) { throw new GatewayAccountError(error); }
    if (!/^axw_[A-Za-z0-9_-]{43}$/.test(grant)) throw new GatewayAccountError(new Error('Invalid gateway grant'));
    const payload = JSON.stringify({ grant });
    const authorization = await GatewayClient.authorize(keys.privateKey, publicKey, grant, options.gatewayOrigin + '/v1/session', proof.encryption_key, payload);
    try {
      const response = await transport.request(options.gatewayOrigin + '/v1/session', {
        method: 'POST', body: JSON.stringify({ protocol: PROTOCOL, session_id: null, proof: authorization, payload }),
        credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error', signal: deadline,
      });
      GatewayClient.encrypted(response);
      const value = await boundedJson(response, 16_384);
      if (value.success === false) throw sessionRejection(value.code);
      if (value.success !== true || value.data?.protocol !== PROTOCOL || !/^[0-9a-f]{64}$/.test(value.data?.session_id) ||
          !Number.isSafeInteger(value.data?.expires_at)) throw new GatewaySessionError('session_rejected');
      const expires = delegationDeadline(value.data.expires_at, now(), 900);
      const lifecycle = value.data.session_lifecycle;
      if (lifecycle !== undefined && (lifecycle.version !== 1 || lifecycle.heartbeat_interval_seconds !== 60 || lifecycle.idle_timeout_seconds !== 180)) throw new GatewaySessionError('session_rejected');
      const videoEnabled = value.data.video_generation === 1;
      const videoDuration = Number.isInteger(value.data.video_duration_seconds) && value.data.video_duration_seconds > 0
        ? value.data.video_duration_seconds : undefined;
      const videoDurations = parseVideoDurations(value.data.video_durations_seconds);
      const imageMpRate = Number.isInteger(value.data.image_microusd_per_megapixel_step) && value.data.image_microusd_per_megapixel_step > 0
        ? value.data.image_microusd_per_megapixel_step : undefined;
      const videoPerSec = Number.isInteger(value.data.video_price_microusd_per_second) && value.data.video_price_microusd_per_second > 0
        ? value.data.video_price_microusd_per_second : undefined;
      return new GatewayClient(options, proof, transport, keys.privateKey, publicKey, value.data.session_id, expires,
        lifecycle !== undefined, value.data.stream_recovery === 1, value.data.image_queue === 1,
        value.data.image_generation === 1, videoEnabled,
        parseVideoAspectRatios(value.data.video_aspect_ratios, videoEnabled), videoDuration,
        value.data.durable_jobs === 1, {
          binary: value.data.binary_upload === 1, reuse: value.data.image_reuse === 1,
          previews: value.data.historical_previews === 1, activeTurns: value.data.active_image_turns === 1,
        }, {
          temporaryChat: value.data.temporary_chat === 1,
          imageQualityModes: value.data.image_quality_modes === 1 || value.data.image_quality_modes === true,
          imageUltraEnabled: value.data.image_ultra_enabled === 1 || value.data.image_ultra_enabled === true,
          ...(imageMpRate !== undefined ? { imageMicrousdPerMegapixelStep: imageMpRate } : {}),
          videoDurationsSeconds: videoDurations.length ? videoDurations : (videoDuration !== undefined ? [videoDuration] : []),
          ...(videoPerSec !== undefined ? { videoPriceMicrousdPerSecond: videoPerSec } : {}),
        });
    } catch (error) {
      if (error instanceof GatewaySessionError) throw error;
      throw new GatewaySessionError('session_rejected', { cause: error });
    }
  }

  private static encrypted(response: Response): void {
    if (!response.ok || !/^[0-9a-f]{64}$/.test(response.headers.get('ehbp-response-nonce') ?? '') || !response.body) throw new Error('Authenticated gateway response required');
  }
  private static authorize(key: CryptoKey, publicKey: JsonWebKey, token: string, uri: string, gatewayKey: string, payload: string): Promise<string> {
    return new SignJWT({ htm: 'POST', htu: uri, iat: now(), jti: random(16), ath: b64(sha256(encoder.encode(token))), gateway_key: gatewayKey, request_digest: hex(sha256(encoder.encode(payload))) })
      .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: publicKey }).sign(key);
  }

  /** Upload original bytes through attested EHBP; handles bind the session, model and next request. */
  async upload(input: { reuseImage?: boolean; bytes: Uint8Array; targetRequestId: string; model: string; kind: 'image' | 'file'; name: string; mimeType: string }, signal?: AbortSignal): Promise<string> {
    if (!input.bytes.length || input.bytes.length > (input.kind === 'image' ? 20 : 10) * 1024 * 1024) throw new Error('Attachment exceeds limit');
    const options = signal ? { signal } : {};
    const release = this.retain();
    try {
      signal?.throwIfAborted();
      const digest = hex(sha256(input.bytes));
      const reuse = input.kind === 'image' && input.reuseImage === true && this.uploadFeatures?.reuse === true;
      const key = JSON.stringify([input.model, input.mimeType, input.bytes.length, digest]);
      const offered = reuse ? this.imageHandles.get(key) : undefined;
      const result = await this.rpc({
        op: 'upload_begin', ...(reuse && { reuse_image: true }), ...(offered && { image_handle: offered }),
        upload: { target_request_id: input.targetRequestId, model: input.model, kind: input.kind, name: input.name,
          mime_type: input.mimeType, length: input.bytes.length, sha256: digest },
      }, undefined, options);
      const { id: uploadId, reused, handle } = parseUpload(result, reuse, offered);
      signal?.throwIfAborted();
      if (!reused) for (let offset = 0; offset < input.bytes.length; offset += chunkBytes) {
        const bytes = input.bytes.subarray(offset, offset + chunkBytes);
        const metadata = { upload_id: uploadId, offset, final_chunk: offset + bytes.length === input.bytes.length };
        if (this.uploadFeatures?.binary) {
          await this.rpc({ op: 'upload_binary', ...metadata, bytes }, undefined, options);
        } else {
          let binary = '';
          for (let at = 0; at < bytes.length; at += 16384) binary += String.fromCharCode(...bytes.subarray(at, at + 16384));
          await this.rpc({ op: 'upload_chunk', ...metadata, data: btoa(binary) }, undefined, options);
        }
        signal?.throwIfAborted();
      }
      if (handle) this.imageHandles.remember(key, handle);
      return uploadId;
    } catch (error) {
      await this.rpc({ op: 'upload_abort', target_request_id: input.targetRequestId }, () => {}, { signal: AbortSignal.timeout(5000) }).catch(() => {});
      throw error;
    } finally { release(); }
  }
  async rpc(operation: { op: 'models' } | { op: 'infer'; temporary?: boolean; request: Record<string, unknown>; uploads?: UploadBinding[]; active_turn_start?: number } | { op: 'cancel'; target_request_id: string }
    | { op: 'image_capabilities' } | { op: 'image'; temporary?: boolean; model: string; prompt: string; references?: Array<{id:string;upload_id:string}>; disable_chutes_overflow?: boolean; dimensions?:{width:number;height:number}; aspect_ratio?:string; quality?: 'fast' | 'quality' | 'ultra'; delivery?: { job_token: string; delivery_key_b64: string } }
    | { op: 'video_capabilities' } | { op: 'video'; temporary?: boolean; model: string; prompt: string; references: Array<{id:string;upload_id:string}>; opening_reference_index?: number; aspect_ratio?: VideoAspectRatio; duration_seconds?: number; video_queue?: boolean; delivery?: { job_token: string; delivery_key_b64: string } }
    | BinaryChunk
    | { op: 'upload_begin'; reuse_image?: boolean; image_handle?: string; upload: { target_request_id: string; model: string; kind: 'image' | 'file'; name: string; mime_type: string; length: number; sha256: string } }
    | { op: 'upload_chunk'; upload_id: string; offset: number; data: string; final_chunk: boolean } | { op: 'upload_abort'; target_request_id: string },
    onProvisional: (frame: Frame) => void = () => {}, options: { signal?: AbortSignal; requestId?: string; onRecovery?: (attempt: number) => void; onResumeReset?: () => void; onDispatch?: () => void } = {}): Promise<unknown> {
    const leave = this.lifecycle.enter();
    try {
      const temporary = 'temporary' in operation && operation.temporary === true;
      if (temporary && !this.temporaryChat) throw new Error('This connection does not support temporary chats.');
      if (temporary && 'delivery' in operation && operation.delivery) throw new Error('Temporary chats require live media.');
      const requestId = options.requestId ?? random(16);
      const imageQueue = operation.op === 'image' && this.canWaitForImage();
      // Queue admission belongs to the first operation. Recovery shares its deadline only.
      const initial = imageQueue ? { ...operation, image_queue: true } : operation;
      let timeout = RPC_TIMEOUT_MS;
      if (operation.op === 'infer') timeout = INFERENCE_TIMEOUT_MS;
      else if (operation.op === 'video') timeout = operation.video_queue ? VIDEO_QUEUE_TIMEOUT_MS : VIDEO_TIMEOUT_MS;
      else if (imageQueue) timeout = IMAGE_QUEUE_TIMEOUT_MS;
      const signal = AbortSignal.any([AbortSignal.timeout(timeout), ...(options.signal ? [options.signal] : [])]);
      const isMedia = operation.op === 'video' || operation.op === 'image';
      const maxRecoveryAttempts = isMedia ? 3 : 2;
      let seen = -1;
      const acceptedDigest = sha256.create();
      let streamReachedServer = false;
      // Every replay is authenticated and hashed from sequence zero. Only
      // already-delivered display frames are suppressed for infer; media resume
      // restarts cleanly from sequence zero via onResumeReset.
      for (let attempt = 0; ; attempt++) {
        signal.throwIfAborted();
        if (attempt > 0 && isMedia) {
          seen = -1;
          options.onResumeReset?.();
        }
        const previousSeen = seen, previousDigest = hex(acceptedDigest.clone().digest());
        const replayDigest = sha256.create();
        let prefixMatched = previousSeen < 0;
        const deliver = (frame: Frame) => {
          streamReachedServer = true;
          const bytes = encoder.encode(JSON.stringify(frame));
          replayDigest.update(bytes);
          if (frame.sequence <= previousSeen) {
            if (frame.sequence === previousSeen) {
              if (hex(replayDigest.clone().digest()) !== previousDigest) throw new Error('Gateway replay changed an accepted frame');
              prefixMatched = true;
            }
            return;
          }
          if (!prefixMatched) throw new Error('Gateway replay omitted accepted frames');
          onProvisional(frame); acceptedDigest.update(bytes); seen = frame.sequence;
        };
        try {
          const result = await this.requestRpc(attempt === 0 ? initial : { op: 'resume', target_request_id: requestId }, deliver,
            {
              signal,
              requestId: attempt === 0 ? requestId : random(16),
              onResponse: () => { streamReachedServer = true; },
              ...(attempt ? { responseRequestId: requestId } : options.onDispatch ? { onDispatch: options.onDispatch } : {}),
            });
          if (!prefixMatched) throw new Error('Gateway replay omitted accepted frames');
          return result;
        } catch (error) {
          signal.throwIfAborted();
          if (error instanceof GatewayStreamInterruptedError && error.reachedServer) {
            streamReachedServer = true;
          }
          const canResume = !temporary && (isMedia ? this.durableJobs : operation.op === 'infer' && this.resumable);
          if (
            !canResume ||
            attempt >= maxRecoveryAttempts ||
            !(error instanceof GatewayStreamInterruptedError) ||
            !streamReachedServer
          ) {
            throw error;
          }
          options.onRecovery?.(attempt + 1);
          await recoveryDelay(attempt + 1, signal);
        }
      }
    }
    finally { leave(); }
  }

  private async requestRpc(operation: Parameters<GatewayClient['rpc']>[0] | { op: 'heartbeat' | 'session_close' } | { op: 'resume'; target_request_id: string },
    onProvisional: (frame: Frame) => void, options: { signal: AbortSignal; requestId?: string; responseRequestId?: string; onResponse?: () => void; onDispatch?: () => void }): Promise<unknown> {
    const started = Date.now();
    const { signal } = options;
    signal.throwIfAborted();
    try {
      if (this.expires <= now() || this.proof.policy_expires_at <= now()) throw new GatewaySessionError('session_expired');
      if (this.proof.evidence_expires_at <= now() + 30) {
        await this.proofRefresh.refresh(signal);
      }
      signal.throwIfAborted();
      if (this.expires <= now() || this.proof.policy_expires_at <= now() || this.proof.evidence_expires_at <= now()) throw new GatewaySessionError('session_expired');
      const requestId = options.requestId ?? random(16);
      if (!/^[0-9a-f]{32}$/.test(requestId)) throw new Error('Invalid request identity');
      if (operation.op === 'upload_binary' && !this.uploadFeatures?.binary) throw new Error('Binary uploads unavailable');
      const payload = operation.op === 'upload_binary' ? chunkPayload(requestId, operation) : JSON.stringify({ request_id: requestId, ...operation });
      if (encoder.encode(payload).length > 3 * 1024 * 1024) throw new Error('Gateway request exceeds limit');
      const proof = await GatewayClient.authorize(this.key, this.publicKey, this.session, this.options.gatewayOrigin + '/v1/rpc', this.proof.encryption_key, payload);
      signal.throwIfAborted();
      const envelope = JSON.stringify({ protocol: PROTOCOL, session_id: this.session, proof, payload });
      options.onDispatch?.();
      const response = await this.transport.request(this.options.gatewayOrigin + '/v1/rpc', {
        method: 'POST', body: operation.op === 'upload_binary' ? binaryEnvelope(envelope, operation.bytes) : envelope,
        credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error', signal,
      });
      signal.throwIfAborted();
      GatewayClient.encrypted(response);
      options.onResponse?.();
      const result = (await readFrames(response.body!, options.responseRequestId ?? requestId, frame => {
        signal.throwIfAborted();
        onProvisional(frame);
        signal.throwIfAborted();
      })).result;
      signal.throwIfAborted();
      // Start time is conservative: receiving a slow reply must not extend a
      // server idle lease after that server has finished producing its response.
      this.lifecycle.acknowledge(started);
      return result;
    } catch (error) {
      // Buffered authenticated responses can finish after caller cancellation.
      // Cancellation must never be translated into permission to replay.
      signal.throwIfAborted();
      if (error instanceof GatewayBadRequestError && this.proofRefresh) {
        const probeSignal = AbortSignal.any([AbortSignal.timeout(15_000), signal]);
        let restarted = false;
        try {
          await this.proofRefresh.refresh(probeSignal);
        } catch (refreshError) {
          if (refreshError instanceof GatewayRestartedError) {
            restarted = true;
            this.invalidateLifecycle();
            throw refreshError;
          }
        }
        if (!restarted) {
          throw error;
        }
      }
      if (error instanceof GatewaySessionError) {
        this.invalidateLifecycle();
      }
      throw error;
    }
  }
}

function recoveryDelay(attempt: number, signal: AbortSignal): Promise<void> {
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    const abort = () => { clearTimeout(timer); signal.removeEventListener('abort', abort); reject(signal.reason); };
    const timer = setTimeout(() => { signal.removeEventListener('abort', abort); resolve(); },
      (attempt === 1 ? 1000 : 3000) + Math.floor(Math.random() * 250));
    signal.addEventListener('abort', abort, { once: true });
    if (signal.aborted) abort();
  });
}

/** Uses existing HttpOnly account session + CSRF; account credentials never go to the gateway. */
export function browserGrant(backendOrigin: string, csrf?: () => string): GatewayOptions['grant'] {
  origin(backendOrigin);
  return async (publicKey, signal) => {
    // The existing session endpoint returns CSRF for approved first-party
    // origins, including a chat origin that cannot read the API host's cookie.
    const csrfToken = csrf ? csrf() : (await boundedJson(await fetch(backendOrigin + '/api/v1/auth/session', {
      credentials: 'include', referrerPolicy: 'no-referrer', redirect: 'error', ...(signal ? { signal } : {}),
    }), 16_384)).csrf_token;
    if (typeof csrfToken !== 'string' || csrfToken.length === 0 || csrfToken.length > 512) throw new Error('An authenticated account session is required');
    const value = await boundedJson(await fetch(backendOrigin + '/api/v1/web-gateway/grants', {
      method: 'POST', credentials: 'include', referrerPolicy: 'no-referrer', redirect: 'error',
      headers: { 'content-type': 'application/json', 'x-csrf-token': csrfToken }, body: JSON.stringify({ browser_key: publicKey }),
      ...(signal ? { signal } : {}),
    }), 16_384);
    return value.grant;
  };
}
