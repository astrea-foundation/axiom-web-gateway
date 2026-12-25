import { acquireMediaSession } from './media-session.js';
import { sha256 } from '@noble/hashes/sha2.js';
import type { GatewayClient } from './index.js';
import type { ImageReference } from './image.js';
import { GatewayDurableResultReadyError, GatewayMediaPreparationError, GatewaySessionError } from './errors.js';

export type VideoAspectRatio = '1:1' | '16:9' | '9:16' | '4:3' | '3:4' | '3:2' | '2:3';
export interface VideoQueueEstimate { position?: number; estimatedWaitSeconds?: number }
export interface VideoProgress { stage: 'queued' | 'generating' | 'finishing'; percent: number; queue?: VideoQueueEstimate }
export interface GatewayVideo {
  request_id: string; data: string; mime_type: 'video/mp4';
  width: number; height: number; frames: number; fps: number; seed: number; sha256: string;
  source_image_ids: string[]; opening_reference_id?: string; chat_model_id?: string;
  evidence: Record<string, unknown>; usage: Record<string, unknown>;
}
export interface DurableDelivery {
  jobToken: string;
  deliveryKeyBase64Url: string;
}
export interface VideoOptions {
  model: string; prompt: string; references: ImageReference[];
  openingReferenceIndex?: number; aspectRatio?: VideoAspectRatio; durationSeconds?: number;
  videoQueue?: boolean;
  requestId?: string;
  delivery?: DurableDelivery;
  temporary?: boolean;
  onRecovery?: (attempt: number) => void;
  /** Runs once, just before the generation request is sent. Throwing here keeps it from being sent. */
  onDispatch?: () => void;
}

const RATIOS: ReadonlySet<string> = new Set(['1:1', '16:9', '9:16', '4:3', '3:4', '3:2', '2:3']);
const STAGES = ['queued', 'generating', 'finishing'] as const;
const MAX_VIDEO_BYTES = 40 * 1024 * 1024;
const MAX_DATA = 4 * Math.ceil(MAX_VIDEO_BYTES / 3);
const hex = (value: Uint8Array) => Array.from(value, b => b.toString(16).padStart(2, '0')).join('');

export function validMp4Header(bytes: Uint8Array): boolean {
  if (bytes.length < 12 || bytes.length > MAX_VIDEO_BYTES) return false;
  if (bytes[4] !== 0x66 || bytes[5] !== 0x74 || bytes[6] !== 0x79 || bytes[7] !== 0x70) return false;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const boxSize = view.getUint32(0, false);
  return boxSize >= 12 && boxSize <= bytes.length;
}

export function validQueueEstimate(queue: unknown): queue is VideoQueueEstimate {
  if (!queue || typeof queue !== 'object' || Array.isArray(queue)) return false;
  const record = queue as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (key !== 'position' && key !== 'estimatedWaitSeconds') return false;
  }
  const { position, estimatedWaitSeconds } = record;
  if (position !== undefined && (typeof position !== 'number' || !Number.isInteger(position) || position <= 0)) {
    return false;
  }
  if (
    estimatedWaitSeconds !== undefined
    && (typeof estimatedWaitSeconds !== 'number' || !Number.isInteger(estimatedWaitSeconds) || estimatedWaitSeconds <= 0)
  ) {
    return false;
  }
  return position !== undefined || estimatedWaitSeconds !== undefined;
}

function validVideoProgress(next: VideoProgress, previous?: VideoProgress): boolean {
  if (!next || typeof next !== 'object') return false;
  const stageIndex = STAGES.indexOf(next.stage);
  if (stageIndex < 0 || !Number.isInteger(next.percent) || next.percent < 0 || next.percent > 99) return false;
  if (next.stage === 'queued' && next.percent !== 0) return false;
  if (next.stage === 'finishing' && next.percent !== 99) return false;
  if (previous && (stageIndex < STAGES.indexOf(previous.stage) || next.percent < previous.percent)) return false;
  if (next.queue !== undefined) {
    if (next.stage !== 'queued' || !validQueueEstimate(next.queue)) return false;
  }
  return true;
}

export function validateDurableDelivery(delivery: DurableDelivery): { job_token: string; delivery_key_b64: string } {
  if (!/^axj_[A-Za-z0-9_-]{43}$/.test(delivery.jobToken)) {
    throw new Error('Invalid durable job token');
  }
  if (!/^[A-Za-z0-9_-]{43}$/.test(delivery.deliveryKeyBase64Url)) {
    throw new Error('Invalid durable delivery key');
  }
  return {
    job_token: delivery.jobToken,
    delivery_key_b64: delivery.deliveryKeyBase64Url,
  };
}

export function validateVideoPayload(
  rawValue: unknown,
  bytes: Uint8Array,
  expectedSourceIds?: string[],
  expectedOpeningId?: string,
  expectedBase64Length?: number,
): Omit<GatewayVideo, 'data'> {
  const value = (rawValue && typeof rawValue === 'object' ? rawValue : {}) as {
    upstream_response_verified?: boolean;
    video?: {
      requestId: string; mimeType: string; width: number; height: number;
      frames: number; fps: number; seed: number; sha256: string;
      sourceImageIds?: string[]; openingReferenceId?: string; chatModelId?: string;
      evidence: Record<string, unknown>; usage: Record<string, unknown>;
    };
    video_data_length?: number;
  };
  const wire = value.video;
  const video = wire ? {
    request_id: wire.requestId,
    mime_type: wire.mimeType as 'video/mp4',
    width: wire.width,
    height: wire.height,
    frames: wire.frames,
    fps: wire.fps,
    seed: wire.seed,
    sha256: wire.sha256,
    source_image_ids: wire.sourceImageIds ?? [],
    ...(wire.openingReferenceId ? { opening_reference_id: wire.openingReferenceId } : {}),
    ...(wire.chatModelId ? { chat_model_id: wire.chatModelId } : {}),
    evidence: wire.evidence,
    usage: wire.usage,
  } : undefined;
  const base64Length = expectedBase64Length ?? (Math.ceil(bytes.length / 3) * 4);
  if (value.upstream_response_verified !== true || !video || !bytes.length
      || (value.video_data_length !== undefined && value.video_data_length !== base64Length)
      || video.mime_type !== 'video/mp4' || !/^[a-f0-9]{64}$/.test(video.sha256)
      || !/^[a-f0-9]{32}$/.test(video.request_id)
      || !Number.isInteger(video.width) || !Number.isInteger(video.height) || video.width <= 0 || video.height <= 0
      || !Number.isInteger(video.frames) || video.frames <= 0 || !Number.isInteger(video.fps) || video.fps <= 0
      || !Number.isInteger(video.seed) || video.seed < 0
      || (expectedSourceIds !== undefined && JSON.stringify(video.source_image_ids) !== JSON.stringify(expectedSourceIds))
      || (expectedOpeningId !== undefined && video.opening_reference_id !== expectedOpeningId)
      || video.usage?.responseVerified !== true || typeof video.usage?.settled !== 'boolean' || video.usage?.requestId !== video.request_id) {
    throw new Error('Generated video binding failed');
  }
  if (!validMp4Header(bytes) || hex(sha256(bytes)) !== video.sha256) {
    throw new Error('Generated video content digest or container failed');
  }
  return video;
}

/** Uploads and generated MP4 bytes stay in the browser and the attested endpoints.
 * Videos are returned only after authenticated terminal/EOF and content binding. */
export async function requestVideo(
  client: GatewayClient,
  options: VideoOptions,
  progress?: (value: VideoProgress) => void,
  signal?: AbortSignal,
): Promise<GatewayVideo> {
  const references = options.references;
  if (!options.model || !options.prompt.trim() || new TextEncoder().encode(options.prompt).length > 8192
      || !Array.isArray(references) || references.length < 1 || references.length > 2
      || new Set(references.map(r => r.id)).size !== references.length
      || references.some(r => !r.id || r.id.length > 128 || /[\u0000-\u001f\u007f]/.test(r.id))
      || (options.openingReferenceIndex !== undefined && (!Number.isInteger(options.openingReferenceIndex) || options.openingReferenceIndex < 0 || options.openingReferenceIndex >= references.length))
      || (options.aspectRatio !== undefined && !RATIOS.has(options.aspectRatio))
      || (options.durationSeconds !== undefined && (!Number.isInteger(options.durationSeconds) || options.durationSeconds <= 0))) {
    throw new Error('Provide a prompt and 1 or 2 ordered reference images');
  }
  const requestId = options.requestId ?? crypto.randomUUID().replaceAll('-', '');
  if (!/^[0-9a-f]{32}$/.test(requestId)) {
    throw new Error('Invalid request identity');
  }
  const wireDelivery = options.delivery ? validateDurableDelivery(options.delivery) : undefined;
  const { session: videoSession, releaseSession } = await acquireMediaSession(client, 'video', signal).catch(error => {
    if (wireDelivery && !signal?.aborted) throw new GatewayMediaPreparationError(error);
    throw error;
  });
  let release: (() => void) | undefined;
  let dispatched = false, recovering = false;
  try {
    if (options.temporary && (!videoSession.temporaryChat || wireDelivery)) throw new Error('Temporary chats require live media on a compatible connection.');
    if (wireDelivery && videoSession.durableJobs === false) {
      throw new Error('Gateway does not support durable job delivery');
    }
    release = videoSession.retain();
    const bindings: Array<{ id: string; upload_id: string }> = [];
    for (const [i, reference] of references.entries()) {
      const upload = await videoSession.upload({
        bytes: reference.bytes, targetRequestId: requestId, model: options.model,
        kind: 'image', name: reference.name ?? `reference-${i + 1}.png`, mimeType: reference.mimeType,
      }, signal);
      bindings.push({ id: reference.id, upload_id: upload });
    }
    const chunks: string[] = [];
    let length = 0;
    let previous: VideoProgress | undefined;
    const value = await videoSession.rpc({
      op: 'video',
      ...(options.temporary && { temporary: true }),
      model: options.model,
      prompt: options.prompt,
      references: bindings,
      ...(options.openingReferenceIndex !== undefined ? { opening_reference_index: options.openingReferenceIndex } : {}),
      ...(options.aspectRatio ? { aspect_ratio: options.aspectRatio } : {}),
      ...(options.durationSeconds !== undefined ? { duration_seconds: options.durationSeconds } : {}),
      video_queue: options.videoQueue ?? true,
      ...(wireDelivery ? { delivery: wireDelivery } : {}),
    }, frame => {
      if (frame.kind === 'video_chunk') {
        const chunk = frame.data as { offset?: unknown; data?: unknown };
        if (chunk.offset !== length || typeof chunk.data !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(chunk.data)
            || chunk.data.length % 4 || length + chunk.data.length > MAX_DATA) {
          throw new Error('Invalid generated video chunk');
        }
        chunks.push(chunk.data);
        length += chunk.data.length;
      } else if (frame.kind === 'video_progress') {
        const next = frame.data as VideoProgress;
        if (!validVideoProgress(next, previous)) throw new Error('Invalid video progress');
        previous = next;
        progress?.(next);
      }
    }, {
      ...(signal ? { signal } : {}),
      requestId,
      onResumeReset: () => { chunks.length = 0; length = 0; },
      onRecovery: attempt => { recovering = true; options.onRecovery?.(attempt); },
      onDispatch: () => { options.onDispatch?.(); dispatched = true; },
    }) as Record<string, unknown>;
    if (value?.durable_dropbox_ready === true) {
      throw new GatewayDurableResultReadyError(requestId);
    }
    if (!length) throw new Error('Generated video binding failed');
    const data = chunks.join('');
    const bytes = Uint8Array.from(atob(data), char => char.charCodeAt(0));
    try {
      const expectedOpening = options.openingReferenceIndex !== undefined ? references[options.openingReferenceIndex]?.id : undefined;
      const video = validateVideoPayload(value, bytes, references.map(r => r.id), expectedOpening, length);
      return { ...video, data };
    } finally { bytes.fill(0); }
  } catch (error) {
    if (dispatched && (!options.delivery || signal?.aborted === true)) {
      await videoSession.rpc({ op: 'cancel', target_request_id: requestId }, () => {}, { signal: AbortSignal.timeout(5000) }).catch(() => {});
    }
    if (release && (!dispatched || !options.delivery || signal?.aborted === true)) {
      await videoSession.rpc({ op: 'upload_abort', target_request_id: requestId }, () => {}, { signal: AbortSignal.timeout(5000) }).catch(() => {});
    }
    // A refusal of the first request comes before acceptance. While reattaching, the
    // same refusal says nothing about the job that was already sent.
    const refused = error instanceof GatewaySessionError && !recovering;
    if (wireDelivery && !signal?.aborted && (!dispatched || refused)) throw new GatewayMediaPreparationError(error);
    throw error;
  } finally {
    release?.();
    releaseSession();
  }
}
