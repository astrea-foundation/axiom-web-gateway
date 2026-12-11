import { sha256 } from '@noble/hashes/sha2.js';
import { validateImagePayload, type GatewayImage } from './image.js';
import { validateVideoPayload, type GatewayVideo } from './video.js';

export const DURABLE_JOB_PROTOCOL = 'axiom-durable-job-v1';
const MAGIC = [0x41, 0x58, 0x44, 0x4a]; // "AXDJ"
const VERSION = 1;
const MAX_META_JSON_BYTES = 256 * 1024;
const MAX_DURABLE_ARTIFACT_BYTES = 42 * 1024 * 1024;
const AAD_PREFIX = new TextEncoder().encode('axiom-durable-job-v1\0');
const SIG_DOMAIN = new TextEncoder().encode('axiom-durable-job-result-v1\0');
const encoder = new TextEncoder();

export interface OpenDurableArtifactOptions {
  ciphertext: Uint8Array;
  expectedSha256: string;
  jobId: string;
  kind: 'video' | 'image';
  deliveryKeyBase64Url: string;
  expectedGatewayAuthKey: string;
  expectedSourceImageIds?: string[];
  expectedOpeningReferenceId?: string;
}

const hex = (bytes: Uint8Array) => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');

function hexToBytes(value: string, expectedBytes: number, label: string): Uint8Array<ArrayBuffer> {
  if (!new RegExp(`^[0-9a-f]{${expectedBytes * 2}}$`).test(value)) {
    throw new Error(`Invalid ${label}`);
  }
  const out = new Uint8Array(expectedBytes);
  for (let i = 0; i < expectedBytes; i++) {
    out[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function base64UrlDecode(value: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]{43}$/.test(value)) {
    throw new Error('Invalid durable delivery key');
  }
  const padded = value.replaceAll('-', '+').replaceAll('_', '/') + '=';
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  if (out.byteLength !== 32) {
    out.fill(0);
    throw new Error('Invalid durable delivery key length');
  }
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  const parts: string[] = [];
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    parts.push(String.fromCharCode(...bytes.subarray(offset, offset + 0x8000)));
  }
  return btoa(parts.join(''));
}

export function generateDurableDeliveryKey(): string {
  const key = crypto.getRandomValues(new Uint8Array(32));
  try {
    return bytesToBase64(key).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
  } finally {
    key.fill(0);
  }
}

async function decryptAndVerifyDurableArtifact(options: OpenDurableArtifactOptions): Promise<{
  result: unknown;
  rawMediaBytes: Uint8Array<ArrayBuffer>;
  mediaMimeType: string;
}> {
  const { ciphertext, expectedSha256, jobId, kind, deliveryKeyBase64Url, expectedGatewayAuthKey } = options;
  if (!/^[0-9a-f]{32}$/.test(jobId)) throw new Error('Invalid durable job identity');
  if (!/^[0-9a-f]{64}$/.test(expectedSha256)) throw new Error('Invalid durable artifact digest');
  const authKeyBytes = hexToBytes(expectedGatewayAuthKey, 32, 'gateway authorization key');
  if (ciphertext.byteLength < 33 || ciphertext.byteLength > MAX_DURABLE_ARTIFACT_BYTES) {
    throw new Error('Durable artifact size out of bounds');
  }
  if (hex(sha256(ciphertext)) !== expectedSha256) {
    throw new Error('Durable artifact digest mismatch');
  }
  if (
    ciphertext[0] !== MAGIC[0]
    || ciphertext[1] !== MAGIC[1]
    || ciphertext[2] !== MAGIC[2]
    || ciphertext[3] !== MAGIC[3]
    || ciphertext[4] !== VERSION
  ) {
    throw new Error('Unsupported durable artifact format');
  }

  const keyBytes = base64UrlDecode(deliveryKeyBase64Url);
  let plaintext: Uint8Array<ArrayBuffer> | undefined;
  try {
    const iv = new Uint8Array(ciphertext.subarray(5, 17));
    const sealedBody = new Uint8Array(ciphertext.subarray(17));
    const aadSuffix = encoder.encode(`${jobId}\0${kind}\0${expectedGatewayAuthKey}`);
    const aad = new Uint8Array(AAD_PREFIX.length + aadSuffix.length);
    aad.set(AAD_PREFIX, 0);
    aad.set(aadSuffix, AAD_PREFIX.length);
    const aesKey = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
    plaintext = new Uint8Array(
      await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, sealedBody),
    );
    if (plaintext.byteLength < 69) throw new Error('Truncated durable payload');
    const metaLen = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength).getUint32(0, false);
    if (metaLen < 1 || metaLen > MAX_META_JSON_BYTES || 4 + metaLen + 64 >= plaintext.byteLength) {
      throw new Error('Invalid durable payload framing');
    }
    const metaBytes = new Uint8Array(plaintext.subarray(4, 4 + metaLen));
    const sigBytes = new Uint8Array(plaintext.subarray(4 + metaLen, 4 + metaLen + 64));
    const rawMediaBytes = new Uint8Array(plaintext.subarray(4 + metaLen + 64));

    const metaDigest = sha256(metaBytes);
    const mediaDigest = sha256(rawMediaBytes);
    const sigMsg = new Uint8Array(SIG_DOMAIN.length + 32 + 32);
    sigMsg.set(SIG_DOMAIN, 0);
    sigMsg.set(metaDigest, SIG_DOMAIN.length);
    sigMsg.set(mediaDigest, SIG_DOMAIN.length + 32);

    const verifyKey = await crypto.subtle.importKey('raw', authKeyBytes, 'Ed25519', false, ['verify']);
    const verified = await crypto.subtle.verify('Ed25519', verifyKey, sigBytes, sigMsg);
    if (!verified) {
      rawMediaBytes.fill(0);
      throw new Error('Durable artifact gateway signature invalid');
    }

    const meta = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(metaBytes)) as Record<string, unknown>;
    if (
      meta.protocol !== DURABLE_JOB_PROTOCOL
      || meta.job_id !== jobId
      || meta.kind !== kind
      || meta.gateway_authorization_key !== expectedGatewayAuthKey
      || meta.media_length !== rawMediaBytes.byteLength
      || meta.media_sha256 !== hex(mediaDigest)
      || typeof meta.media_mime_type !== 'string'
    ) {
      rawMediaBytes.fill(0);
      throw new Error('Durable artifact metadata binding mismatch');
    }
    return { result: meta.result, rawMediaBytes, mediaMimeType: meta.media_mime_type };
  } finally {
    keyBytes.fill(0);
    plaintext?.fill(0);
  }
}

export async function openDurableVideoArtifact(options: OpenDurableArtifactOptions): Promise<GatewayVideo> {
  if (options.kind !== 'video') throw new Error('Expected video durable artifact');
  const { result, rawMediaBytes, mediaMimeType } = await decryptAndVerifyDurableArtifact(options);
  try {
    if (mediaMimeType !== 'video/mp4') throw new Error('Unexpected durable video MIME type');
    const validated = validateVideoPayload(
      result,
      rawMediaBytes,
      options.expectedSourceImageIds,
      options.expectedOpeningReferenceId,
    );
    return { ...validated, data: bytesToBase64(rawMediaBytes) };
  } finally {
    rawMediaBytes.fill(0);
  }
}

export async function openDurableImageArtifact(options: OpenDurableArtifactOptions): Promise<GatewayImage> {
  if (options.kind !== 'image') throw new Error('Expected image durable artifact');
  const { result, rawMediaBytes, mediaMimeType } = await decryptAndVerifyDurableArtifact(options);
  try {
    if (mediaMimeType !== 'image/png' && mediaMimeType !== 'image/jpeg') {
      throw new Error('Unexpected durable image MIME type');
    }
    const validated = validateImagePayload(
      result,
      rawMediaBytes,
      options.expectedSourceImageIds,
    );
    return { ...validated, data: bytesToBase64(rawMediaBytes) };
  } finally {
    rawMediaBytes.fill(0);
  }
}
