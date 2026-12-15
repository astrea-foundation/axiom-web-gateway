import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';

export const chunkBytes = 256 * 1024;
export type BinaryChunk = {
  op: 'upload_binary';
  upload_id: string;
  offset: number;
  final_chunk: boolean;
  bytes: Uint8Array;
};
export type UploadBinding = { upload_id: string; message_index: number; preview_rank?: number };
export type UploadFeatures = {
  binary: boolean;
  reuse: boolean;
  previews: boolean;
  activeTurns?: boolean;
};

const encoder = new TextEncoder();
const marker = encoder.encode('AXUPLD01');

// The ordinary signed request digest covers the metadata, including a digest
// of this exact chunk. The entire envelope and chunk share one EHBP frame.
export function chunkPayload(requestId: string, chunk: BinaryChunk): string {
  if (!chunk.bytes.length || chunk.bytes.length > chunkBytes) throw new Error('Invalid binary upload length');
  return JSON.stringify({
    request_id: requestId, op: chunk.op, upload_id: chunk.upload_id, offset: chunk.offset,
    final_chunk: chunk.final_chunk, chunk_sha256: bytesToHex(sha256(chunk.bytes)),
  });
}

export function binaryEnvelope(envelope: string, bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const header = encoder.encode(envelope);
  if (header.length > 16_384 || !bytes.length || bytes.length > chunkBytes) throw new Error('Invalid binary upload');
  const output = new Uint8Array(12 + header.length + bytes.length);
  output.set(marker);
  new DataView(output.buffer).setUint32(8, header.length);
  output.set(header, 12);
  output.set(bytes, 12 + header.length);
  return output;
}

export function parseUpload(value: unknown, reuse: boolean, offered: string | undefined) {
  if (!value || typeof value !== 'object' || !('upload_id' in value) ||
      typeof value.upload_id !== 'string' || !/^[0-9a-f]{32}$/.test(value.upload_id)) {
    throw new Error('Invalid upload handle');
  }
  if (!reuse) return { id: value.upload_id, reused: false };
  if (!('image_handle' in value) || typeof value.image_handle !== 'string' || !/^[0-9a-f]{32}$/.test(value.image_handle)
      || !('reused' in value) || typeof value.reused !== 'boolean' || (value.reused && value.image_handle !== offered)) {
    throw new Error('Invalid image reuse result');
  }
  return { id: value.upload_id, reused: value.reused, handle: value.image_handle };
}

// Scoped to one verified GatewayClient. The server owns lifetime and eviction.
// The browser keeps no bytes here, and a stale handle costs no extra round trip.
export class ImageHandles {
  private readonly entries = new Map<string, string>();
  get(key: string) { return this.entries.get(key); }
  remember(key: string, handle: string) {
    this.entries.delete(key);
    this.entries.set(key, handle);
    if (this.entries.size > 16) {
      const first = this.entries.keys().next();
      if (!first.done) this.entries.delete(first.value);
    }
  }
  clear() { this.entries.clear(); }
}
