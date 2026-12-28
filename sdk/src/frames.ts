import { sha256 } from '@noble/hashes/sha2.js';
import { ProtocolError } from 'ehbp';
import { GatewayRequestError, GatewaySessionError, GatewayStreamInterruptedError, sessionRejection, requestFailure } from './errors.js';

export const PROTOCOL = 'axiom-gateway-v2';
const MAX_FRAME = 1024 * 1024;
const MAX_RESPONSE = 64 * 1024 * 1024;
const hex = (bytes: Uint8Array) => Array.from(bytes, v => v.toString(16).padStart(2, '0')).join('');

export interface Frame {
  protocol: typeof PROTOCOL;
  request_id: string;
  sequence: number;
  kind: string;
  data: unknown;
}
export interface Terminal { success: true; transcript_sha256: string; result: unknown }
interface FailureTerminal { success: false; transcript_sha256: string; result: unknown }

/** Input must already be AEAD-authenticated by EHBP. Deltas remain provisional;
 * success is returned only after terminal binding AND authenticated EOF. */
export async function readFrames(
  stream: ReadableStream<Uint8Array>, requestId: string,
  onProvisional: (frame: Frame) => void,
): Promise<Terminal> {
  const reader = stream.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const digest = sha256.create();
  let pending = new Uint8Array(0);
  let total = 0, sequence = 0;
  let terminal: Terminal | FailureTerminal | undefined;
  let rejected: GatewaySessionError | GatewayRequestError | undefined;
  let generationObserved = false;
  let phase: 'before_accept' | 'accepted' | 'after_delta' | 'after_terminal' = 'before_accept';
  const interrupted = (reason: 'read_error' | 'truncated_frame' | 'early_eof', cause?: unknown) =>
    new GatewayStreamInterruptedError({ cause, observation: `${phase}.${reason}` });
  try {
    for (;;) {
      const { done, value } = await reader.read().catch(error => {
        if (
          error instanceof TypeError ||
          (error instanceof ProtocolError && error.message === 'truncated encrypted response chunk')
        ) {
          throw interrupted(error instanceof ProtocolError ? 'truncated_frame' : 'read_error', error);
        }
        throw error;
      });
      if (done) break;
      total += value.byteLength;
      if (total > MAX_RESPONSE) throw new Error('Gateway response exceeds limit');
      const joined = new Uint8Array(pending.length + value.length);
      joined.set(pending); joined.set(value, pending.length);
      let start = 0;
      for (let end = 0; end < joined.length; end++) {
        if (joined[end] !== 10) continue;
        if (end - start > MAX_FRAME || terminal || rejected) throw new Error('Invalid gateway framing');
        const line = joined.subarray(start, end + 1);
        const frame = JSON.parse(decoder.decode(line)) as Frame;
        // RPC admission failures are encrypted to this exact EHBP request.
        // They never contain model output or authorize a successful completion.
        if (sequence === 0 && Object.keys(frame).length === 2 && (frame as unknown as { success?: boolean }).success === false && Object.hasOwn(frame, 'code')) {
          const code = (frame as unknown as { code: unknown }).code;
          rejected = code === 'resume_unavailable'
            ? new GatewayRequestError('STREAM_INTERRUPTED')
            : sessionRejection(code);
          start = end + 1;
          continue;
        }
        if (frame.protocol !== PROTOCOL || frame.request_id !== requestId || frame.sequence !== sequence++ ||
            typeof frame.kind !== 'string' || !Object.hasOwn(frame, 'data')) throw new Error('Gateway stream binding failed');
        if (frame.kind === 'terminal') {
          const data = frame.data as Terminal | FailureTerminal;
          if ((data?.success !== true && data?.success !== false) || data.transcript_sha256 !== hex(digest.digest())) throw new Error('Gateway completion failed');
          terminal = data;
          phase = 'after_terminal';
        } else {
          digest.update(line);
          // Only known operational frames may precede a retry-safe rejection.
          // Unknown future frames conservatively withhold replay permission.
          if (!['accepted', 'upstream_proof'].includes(frame.kind)) generationObserved = true;
          if (frame.kind === 'accepted' && phase === 'before_accept') phase = 'accepted';
          if (['text_delta', 'reasoning_delta', 'tool_call_started', 'tool_call_delta'].includes(frame.kind)) phase = 'after_delta';
          onProvisional(frame);
        }
        start = end + 1;
      }
      pending = joined.slice(start);
      if (pending.length > MAX_FRAME) throw new Error('Gateway frame exceeds limit');
    }
    if (pending.length) throw interrupted('truncated_frame');
    if (rejected) throw rejected;
    if (!terminal) throw interrupted('early_eof');
    if (!terminal.success) {
      const result = terminal.result && typeof terminal.result === 'object'
        ? { ...terminal.result, ...(generationObserved ? { pre_generation: false } : {}) }
        : terminal.result;
      throw requestFailure(result);
    }
    return terminal;
  } catch (error) {
    await reader.cancel().catch(() => {});
    throw error;
  } finally { reader.releaseLock(); }
}
