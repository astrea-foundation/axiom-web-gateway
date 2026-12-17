// Packaged official offline Tinfoil TypeScript verifier + Astrea AI policy checks;
// zero network I/O, zero WASM binary download, embedded production trust roots.
import { ed25519 } from '@noble/curves/ed25519.js';
import {
  KEY_SPKI_V1_FORMAT,
  SEV_SNP_REPORT_V1_FORMAT,
  TDX_QUOTE_V1_FORMAT,
  Verifier,
  fromHex,
  parseReference,
  toHex,
  type VerifiedFacts,
} from '@tinfoilsh/verifier';

export const PROTOCOL = 'axiom-gateway-v2';
export const MAX_INPUT = 8 * 1024 * 1024;
const MAX_SIGNED_PAYLOAD = 128 * 1024;
const MAX_JSON_DEPTH = 64;
const SOURCE_REPOSITORY = 'https://github.com/astrea-foundation/axiom-web-gateway';
const MULTIPLATFORM_PREDICATE = 'https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1';
const X25519_SPKI_PREFIX = '302a300506032b656e032100';
const ED25519_SPKI_PREFIX = '302a300506032b6570032100';

const HEX32 = /^[0-9a-f]{64}$/;
const HEX48 = /^[0-9a-f]{96}$/;
const SHA256_DIGEST = /^sha256:[0-9a-f]{64}$/;
const GIT_REVISION = /^[0-9a-f]{40}$/;

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

class Rejection extends Error {
  constructor() { super('gateway attestation failed'); }
}
function fail(): never { throw new Rejection(); }

type JsonObj = Record<string, unknown>;

const INPUT_KEYS = new Set(['evidence', 'context']);
const EVIDENCE_KEYS = new Set(['protocol', 'challenge', 'origin', 'encryption_key', 'authorization_key', 'document', 'manifest', 'policy']);
const CONTEXT_KEYS = new Set(['challenge', 'origin', 'publisher_key', 'now', 'minimum_policy_sequence']);
const SIGNED_KEYS = new Set(['payload', 'signature']);
const POLICY_KEYS = new Set(['schema_version', 'sequence', 'issued_at', 'expires_at', 'minimum_generation', 'config_repository']);
const MANIFEST_KEYS = new Set([
  'schema_version', 'generation', 'source_repository', 'source_revision',
  'build_recipe_sha256', 'cargo_lock_sha256', 'verifier_lock_sha256',
  'gateway_image_digest', 'config_repository', 'config_digest',
  'code_measurement', 'public_origin',
]);
const MEASUREMENT_KEYS = new Set(['type', 'registers']);

/** Strict RFC 8259 JSON parser: rejects duplicate keys, trailing data, and excessive nesting. */
function strictJsonParse(text: string, captureDocumentSlice?: { raw?: string }): unknown {
  let i = 0;
  const n = text.length;
  const skipWs = () => {
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else break;
    }
  };
  const parseString = (): string => {
    if (text.charCodeAt(i) !== 0x22) fail();
    const start = i++;
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x22) {
        i++;
        return JSON.parse(text.slice(start, i)) as string;
      }
      if (c === 0x5c) {
        i++;
        if (i >= n) fail();
        const esc = text.charCodeAt(i);
        if (esc === 0x75) {
          if (i + 4 >= n) fail();
          for (let k = 1; k <= 4; k++) {
            const h = text.charCodeAt(i + k);
            const hex = (h >= 0x30 && h <= 0x39) || (h >= 0x41 && h <= 0x46) || (h >= 0x61 && h <= 0x66);
            if (!hex) fail();
          }
          i += 5;
        } else if (esc === 0x22 || esc === 0x5c || esc === 0x2f || esc === 0x62 || esc === 0x66 || esc === 0x6e || esc === 0x72 || esc === 0x74) {
          i++;
        } else {
          fail();
        }
      } else if (c < 0x20) {
        fail();
      } else {
        i++;
      }
    }
    return fail();
  };
  const parseNumber = (): number => {
    const start = i;
    if (text.charCodeAt(i) === 0x2d) i++;
    if (i >= n) fail();
    if (text.charCodeAt(i) === 0x30) {
      i++;
    } else if (text.charCodeAt(i) >= 0x31 && text.charCodeAt(i) <= 0x39) {
      while (i < n && text.charCodeAt(i) >= 0x30 && text.charCodeAt(i) <= 0x39) i++;
    } else {
      fail();
    }
    if (i < n && text.charCodeAt(i) === 0x2e) {
      i++;
      const fracStart = i;
      while (i < n && text.charCodeAt(i) >= 0x30 && text.charCodeAt(i) <= 0x39) i++;
      if (i === fracStart) fail();
    }
    if (i < n && (text.charCodeAt(i) === 0x65 || text.charCodeAt(i) === 0x45)) {
      i++;
      if (i < n && (text.charCodeAt(i) === 0x2b || text.charCodeAt(i) === 0x2d)) i++;
      const expStart = i;
      while (i < n && text.charCodeAt(i) >= 0x30 && text.charCodeAt(i) <= 0x39) i++;
      if (i === expStart) fail();
    }
    const value = Number(text.slice(start, i));
    if (!Number.isFinite(value)) fail();
    return value;
  };
  const parseValue = (depth: number, captureEvidenceDoc: boolean): unknown => {
    if (depth > MAX_JSON_DEPTH) fail();
    skipWs();
    if (i >= n) fail();
    const c = text.charCodeAt(i);
    if (c === 0x7b) {
      i++;
      const obj = Object.create(null) as JsonObj;
      const seen = new Set<string>();
      skipWs();
      if (i < n && text.charCodeAt(i) === 0x7d) { i++; return obj; }
      for (;;) {
        skipWs();
        const key = parseString();
        if (seen.has(key)) fail();
        seen.add(key);
        skipWs();
        if (i >= n || text.charCodeAt(i) !== 0x3a) fail();
        i++;
        skipWs();
        const valStart = i;
        const val = parseValue(depth + 1, depth === 0 && key === 'evidence');
        if (captureEvidenceDoc && key === 'document' && captureDocumentSlice) {
          captureDocumentSlice.raw = text.slice(valStart, i);
        }
        Object.defineProperty(obj, key, { value: val, enumerable: true, writable: true, configurable: true });
        skipWs();
        if (i >= n) fail();
        const next = text.charCodeAt(i);
        if (next === 0x2c) { i++; continue; }
        if (next === 0x7d) { i++; return obj; }
        fail();
      }
    }
    if (c === 0x5b) {
      i++;
      const arr: unknown[] = [];
      skipWs();
      if (i < n && text.charCodeAt(i) === 0x5d) { i++; return arr; }
      for (;;) {
        arr.push(parseValue(depth + 1, false));
        skipWs();
        if (i >= n) fail();
        const next = text.charCodeAt(i);
        if (next === 0x2c) { i++; continue; }
        if (next === 0x5d) { i++; return arr; }
        fail();
      }
    }
    if (c === 0x22) return parseString();
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) return parseNumber();
    if (text.startsWith('true', i)) { i += 4; return true; }
    if (text.startsWith('false', i)) { i += 5; return false; }
    if (text.startsWith('null', i)) { i += 4; return null; }
    return fail();
  };
  const result = parseValue(0, false);
  skipWs();
  if (i !== n) fail();
  return result;
}

function asObject(value: unknown, allowed: ReadonlySet<string>): JsonObj {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail();
  const obj = value as JsonObj;
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) fail();
  }
  return obj;
}

function reqString(obj: JsonObj, key: string): string {
  const v = obj[key];
  if (typeof v !== 'string') fail();
  return v;
}

function reqSafeInt(obj: JsonObj, key: string): number {
  const v = obj[key];
  if (typeof v !== 'number' || !Number.isSafeInteger(v)) fail();
  return v;
}

const B64URL_VAL = new Int8Array(128).fill(-1);
for (let i = 0; i < 26; i++) { B64URL_VAL[65 + i] = i; B64URL_VAL[97 + i] = 26 + i; }
for (let i = 0; i < 10; i++) B64URL_VAL[48 + i] = 52 + i;
B64URL_VAL[45] = 62; // '-'
B64URL_VAL[95] = 63; // '_'

/** Strict unpadded Base64URL (matching Go's base64.RawURLEncoding.Strict). */
function decodeBase64UrlStrict(value: string): Uint8Array {
  const rem = value.length % 4;
  if (rem === 1) fail();
  const out = new Uint8Array(Math.floor(value.length / 4) * 3 + (rem === 0 ? 0 : rem - 1));
  let o = 0;
  const full = value.length - rem;
  const at = (idx: number): number => {
    const code = value.charCodeAt(idx);
    if (code >= 128) fail();
    const v = B64URL_VAL[code]!;
    if (v < 0) fail();
    return v;
  };
  for (let i = 0; i < full; i += 4) {
    const v = (at(i) << 18) | (at(i + 1) << 12) | (at(i + 2) << 6) | at(i + 3);
    out[o++] = (v >>> 16) & 0xff;
    out[o++] = (v >>> 8) & 0xff;
    out[o++] = v & 0xff;
  }
  if (rem === 2) {
    const a = at(full), b = at(full + 1);
    if ((b & 0x0f) !== 0) fail();
    out[o++] = (a << 2) | (b >>> 4);
  } else if (rem === 3) {
    const a = at(full), b = at(full + 1), c = at(full + 2);
    if ((c & 0x03) !== 0) fail();
    out[o++] = (a << 2) | (b >>> 4);
    out[o++] = ((b & 0x0f) << 4) | (c >>> 2);
  }
  return out;
}

function decodeBase64Standard(value: string): Uint8Array {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) fail();
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function decodeHexExact(value: string, expectedBytes: number): Uint8Array {
  if (value.length !== expectedBytes * 2 || !/^[0-9a-f]+$/.test(value)) fail();
  return fromHex(value);
}

function httpsOrigin(s: string): boolean {
  if (s.length > 512) return false;
  try {
    const u = new URL(s);
    return u.protocol === 'https:' && u.host !== '' && u.username === '' && u.password === ''
      && u.search === '' && u.hash === '' && u.pathname === '/' && s === 'https://' + u.host;
  } catch {
    return false;
  }
}

function verifySignedDocument(rawDoc: unknown, key: Uint8Array, domain: string, allowedKeys: ReadonlySet<string>): JsonObj {
  const doc = asObject(rawDoc, SIGNED_KEYS);
  const payload = reqString(doc, 'payload');
  const signature = reqString(doc, 'signature');
  if (payload.length > MAX_SIGNED_PAYLOAD) fail();
  const raw = decodeBase64UrlStrict(payload);
  const sig = decodeHexExact(signature, 64);
  const prefix = encoder.encode(domain + '\x00');
  const msg = new Uint8Array(prefix.length + raw.length);
  msg.set(prefix);
  msg.set(raw, prefix.length);
  if (!ed25519.verify(sig, msg, key, { zip215: false })) fail();
  return asObject(strictJsonParse(decoder.decode(raw)), allowedKeys);
}

/** Astrea AI's strict AMD SEV-SNP check: rejects debug, migration, non-zero VMPL, and provisional firmware. */
export function verifyStrictSnpReport(bytes: Uint8Array): void {
  if (bytes.length !== 1184) fail();
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const policy = view.getBigUint64(0x08, true);
  // Bit 17 is reserved-must-be-1; bits 63:26 are reserved-must-be-0.
  if (((policy >> 17n) & 1n) !== 1n || (policy >> 26n) !== 0n) fail();
  const migrateMa = ((policy >> 18n) & 1n) === 1n;
  const debug = ((policy >> 19n) & 1n) === 1n;
  const vmpl = view.getUint32(0x30, true);
  const currentTcb = view.getBigUint64(0x38, true);
  const committedTcb = view.getBigUint64(0x1e0, true);
  const currentBuild = bytes[0x1e8];
  const currentMinor = bytes[0x1e9];
  const currentMajor = bytes[0x1ea];
  const committedBuild = bytes[0x1ec];
  const committedMinor = bytes[0x1ed];
  const committedMajor = bytes[0x1ee];
  if (
    debug || migrateMa || vmpl !== 0
    || currentTcb !== committedTcb
    || currentBuild !== committedBuild
    || currentMajor !== committedMajor
    || currentMinor !== committedMinor
  ) {
    fail();
  }
}

/** Astrea AI's strict Intel TDX Quote v4 check: rejects non-v4, non-TDX, or debuggable TDs. */
export function verifyStrictTdxQuote(bytes: Uint8Array): void {
  if (bytes.length < 0x3fc) fail();
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const version = view.getUint16(0, true);
  const teeType = view.getUint32(4, true);
  if (version !== 4 || teeType !== 0x00000081) fail();
  const tdAttributes = view.getBigUint64(48 + 0x78, true);
  if ((tdAttributes & 1n) !== 0n) fail();
}

function verifyStrictCpuEvidence(docValue: unknown, expectedPlatform: 'sev-snp' | 'tdx'): void {
  if (!docValue || typeof docValue !== 'object' || Array.isArray(docValue)) fail();
  const cpu = (docValue as JsonObj)['cpu_evidence'];
  if (!cpu || typeof cpu !== 'object' || Array.isArray(cpu)) fail();
  const format = (cpu as JsonObj)['format'];
  const reportBase64 = (cpu as JsonObj)['report_base64'];
  if (typeof format !== 'string' || typeof reportBase64 !== 'string') fail();
  const report = decodeBase64Standard(reportBase64);
  if (format === SEV_SNP_REPORT_V1_FORMAT && expectedPlatform === 'sev-snp') {
    verifyStrictSnpReport(report);
  } else if (format === TDX_QUOTE_V1_FORMAT && expectedPlatform === 'tdx') {
    verifyStrictTdxQuote(report);
  } else {
    fail();
  }
}

export interface HardwareFacts {
  readonly configRepo: string;
  readonly codeDigest: string;
  readonly enclavePlatform: 'sev-snp' | 'tdx';
  readonly codeMeasurement:
    | { readonly platform: 'sev-snp'; readonly launch?: Uint8Array | undefined }
    | { readonly platform: 'tdx'; readonly rtmr1?: Uint8Array | undefined; readonly rtmr2?: Uint8Array | undefined };
  readonly freshnessExpiresAt?: Date | undefined;
  cryptoMaterialData(id: string, format: string): string | undefined;
}

export type HardwareVerifier = (docBytes: Uint8Array, docValue: unknown, nonce: Uint8Array, repo: string) => Promise<HardwareFacts>;

let verifierPromise: Promise<Verifier> | undefined;

export function initialize(_bytes?: BufferSource): Promise<void> {
  return getVerifier().then(() => {});
}

function getVerifier(): Promise<Verifier> {
  return verifierPromise ??= Verifier.create().catch(error => {
    verifierPromise = undefined;
    throw error;
  });
}

function toHardwareFacts(facts: VerifiedFacts): HardwareFacts {
  return {
    configRepo: facts.configRepo,
    codeDigest: facts.codeDigest,
    enclavePlatform: facts.enclaveMeasurement.platform,
    codeMeasurement: facts.codeMeasurement,
    freshnessExpiresAt: facts.freshnessExpiresAt,
    cryptoMaterialData: (id, format) => facts.cryptoMaterialData(id, format),
  };
}

async function productionHardwareVerifier(docBytes: Uint8Array, docValue: unknown, nonce: Uint8Array, repo: string): Promise<HardwareFacts> {
  const verifier = await getVerifier();
  const report = await verifier.verifyV3(docBytes, nonce, { repo });
  const facts = report.verifiedFacts;
  if (!facts) fail();
  const platform = facts.enclaveMeasurement.platform;
  if (platform !== 'sev-snp' && platform !== 'tdx') fail();
  // Endorsements authenticate the fleet policy. Astrea AI additionally rejects
  // debug/migration capabilities, non-zero VMPL, and provisional SNP firmware
  // even if a future endorsed development policy were to permit them.
  verifyStrictCpuEvidence(docValue, platform);
  return toHardwareFacts(facts);
}

/**
 * Unexported test-injectable core (matches Go's verifyInput).
 * Production always calls verifyLocally -> productionHardwareVerifier.
 */
export async function verifyInputWithHardware(input: string, hardware: HardwareVerifier): Promise<string> {
  try {
    if (typeof input !== 'string') fail();
    const rawBytes = encoder.encode(input);
    if (rawBytes.length > MAX_INPUT) fail();
    const docSlice: { raw?: string } = {};
    const parsed = asObject(strictJsonParse(input, docSlice), INPUT_KEYS);
    const c = asObject(parsed['context'], CONTEXT_KEYS);
    const e = asObject(parsed['evidence'], EVIDENCE_KEYS);
    if (docSlice.raw === undefined) fail();

    const cChallenge = reqString(c, 'challenge');
    const cOrigin = reqString(c, 'origin');
    const cPublisherKey = reqString(c, 'publisher_key');
    const cNow = reqSafeInt(c, 'now');
    const cMinPolicySeq = reqSafeInt(c, 'minimum_policy_sequence');

    const eProtocol = reqString(e, 'protocol');
    const eChallenge = reqString(e, 'challenge');
    const eOrigin = reqString(e, 'origin');
    const eEncKey = reqString(e, 'encryption_key');
    const eAuthKey = reqString(e, 'authorization_key');

    if (
      !HEX32.test(cChallenge) || eChallenge !== cChallenge || eProtocol !== PROTOCOL
      || eOrigin !== cOrigin || !httpsOrigin(cOrigin) || !HEX32.test(cPublisherKey)
      || cMinPolicySeq < 0
    ) {
      fail();
    }
    const current = Math.floor(Date.now() / 1000);
    if (cNow < current - 60 || cNow > current + 60) fail();

    const publisherKey = decodeHexExact(cPublisherKey, 32);
    const p = verifySignedDocument(e['policy'], publisherKey, 'axiom-gateway-policy-v2', POLICY_KEYS);
    const pSchemaVersion = reqSafeInt(p, 'schema_version');
    const pSequence = reqSafeInt(p, 'sequence');
    const pIssuedAt = reqSafeInt(p, 'issued_at');
    const pExpiresAt = reqSafeInt(p, 'expires_at');
    const pMinGeneration = reqSafeInt(p, 'minimum_generation');
    const pConfigRepo = reqString(p, 'config_repository');

    const parsedRef = parseReference(pConfigRepo);
    if (
      parsedRef.repo !== pConfigRepo || parsedRef.tag !== '' || parsedRef.digest !== ''
      || pSchemaVersion !== 2
      || pSequence < cMinPolicySeq || pSequence <= 0
      || pMinGeneration <= 0
      || pIssuedAt > cNow || pExpiresAt <= cNow || pExpiresAt <= pIssuedAt
      || pExpiresAt - pIssuedAt > 86400
    ) {
      fail();
    }

    const m = verifySignedDocument(e['manifest'], publisherKey, 'axiom-gateway-workload-v2', MANIFEST_KEYS);
    const mSchemaVersion = reqSafeInt(m, 'schema_version');
    const mGeneration = reqSafeInt(m, 'generation');
    const mSourceRepo = reqString(m, 'source_repository');
    const mSourceRev = reqString(m, 'source_revision');
    const mBuildRecipe = reqString(m, 'build_recipe_sha256');
    const mCargoLock = reqString(m, 'cargo_lock_sha256');
    const mVerifierLock = reqString(m, 'verifier_lock_sha256');
    const mImageDigest = reqString(m, 'gateway_image_digest');
    const mConfigRepo = reqString(m, 'config_repository');
    const mConfigDigest = reqString(m, 'config_digest');
    const mPublicOrigin = reqString(m, 'public_origin');
    const mCodeMeas = asObject(m['code_measurement'], MEASUREMENT_KEYS);
    const mCodeType = reqString(mCodeMeas, 'type');
    const mRegisters = mCodeMeas['registers'];
    if (
      mSchemaVersion !== 2 || mGeneration < pMinGeneration
      || mConfigRepo !== pConfigRepo || mPublicOrigin !== cOrigin
      || !SHA256_DIGEST.test(mImageDigest) || !HEX32.test(mConfigDigest)
      || !HEX32.test(mBuildRecipe) || !HEX32.test(mCargoLock) || !HEX32.test(mVerifierLock)
      || !GIT_REVISION.test(mSourceRev) || mSourceRepo !== SOURCE_REPOSITORY
      || mCodeType !== MULTIPLATFORM_PREDICATE
      || !Array.isArray(mRegisters) || mRegisters.length !== 3
      || !mRegisters.every((r): r is string => typeof r === 'string' && HEX48.test(r))
    ) {
      fail();
    }

    const nonce = decodeHexExact(cChallenge, 32);
    const docBytes = encoder.encode(docSlice.raw);
    const facts = await hardware(docBytes, e['document'], nonce, pConfigRepo);

    if (
      facts.configRepo !== pConfigRepo
      || (facts.enclavePlatform !== 'sev-snp' && facts.enclavePlatform !== 'tdx')
      || facts.codeDigest !== mConfigDigest
      || !facts.freshnessExpiresAt
    ) {
      fail();
    }
    const freshnessSec = Math.floor(facts.freshnessExpiresAt.getTime() / 1000);
    if (!Number.isSafeInteger(freshnessSec) || freshnessSec <= cNow) fail();

    if (facts.enclavePlatform === 'sev-snp') {
      if (facts.codeMeasurement.platform !== 'sev-snp' || !facts.codeMeasurement.launch || toHex(facts.codeMeasurement.launch) !== mRegisters[0]) {
        fail();
      }
    } else {
      if (
        facts.codeMeasurement.platform !== 'tdx'
        || !facts.codeMeasurement.rtmr1 || !facts.codeMeasurement.rtmr2
        || toHex(facts.codeMeasurement.rtmr1) !== mRegisters[1]
        || toHex(facts.codeMeasurement.rtmr2) !== mRegisters[2]
      ) {
        fail();
      }
    }

    const encDerHex = facts.cryptoMaterialData('axiom-encryption', KEY_SPKI_V1_FORMAT);
    const authDerHex = facts.cryptoMaterialData('axiom-authorization', KEY_SPKI_V1_FORMAT);
    if (
      !encDerHex || encDerHex.length !== 88 || !encDerHex.startsWith(X25519_SPKI_PREFIX)
      || !authDerHex || authDerHex.length !== 88 || !authDerHex.startsWith(ED25519_SPKI_PREFIX)
    ) {
      fail();
    }
    const encHex = encDerHex.slice(24);
    const authHex = authDerHex.slice(24);
    if (!HEX32.test(encHex) || !HEX32.test(authHex) || eEncKey !== encHex || eAuthKey !== authHex) {
      fail();
    }

    const evidenceExpiresAt = Math.min(cNow + 240, pExpiresAt, freshnessSec);
    return JSON.stringify({
      encryption_key: encHex,
      authorization_key: authHex,
      origin: cOrigin,
      image_digest: mImageDigest,
      source_repository: mSourceRepo,
      source_revision: mSourceRev,
      config_repository: mConfigRepo,
      config_digest: mConfigDigest,
      generation: mGeneration,
      policy_sequence: pSequence,
      policy_expires_at: pExpiresAt,
      evidence_expires_at: evidenceExpiresAt,
    });
  } catch {
    throw new Error('gateway attestation failed');
  }
}

export async function verifyLocally(input: string, _bytes?: BufferSource): Promise<string> {
  return verifyInputWithHardware(input, productionHardwareVerifier);
}
