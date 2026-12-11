import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { KEY_SPKI_V1_FORMAT, fromHex, toHex } from '@tinfoilsh/verifier';
import { GatewayClient } from '../src/index.js';
import {
  PROTOCOL,
  verifyInputWithHardware,
  verifyLocally,
  verifyStrictSnpReport,
  verifyStrictTdxQuote,
  type HardwareFacts,
} from '../src/verifier-runtime.js';

const X25519_SPKI_PREFIX = '302a300506032b656e032100';
const ED25519_SPKI_PREFIX = '302a300506032b6570032100';
const MULTIPLATFORM_PREDICATE = 'https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1';

const encoder = new TextEncoder();
const b64url = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');

function signFixture(value: unknown, priv: Uint8Array, domain: string) {
  const raw = encoder.encode(JSON.stringify(value));
  const prefix = encoder.encode(domain + '\x00');
  const msg = new Uint8Array(prefix.length + raw.length);
  msg.set(prefix);
  msg.set(raw, prefix.length);
  return { payload: b64url(raw), signature: toHex(ed25519.sign(msg, priv)) };
}

function makeFixture(platform: 'sev-snp' | 'tdx') {
  const pubPriv = ed25519.utils.randomSecretKey();
  const pubKey = ed25519.getPublicKey(pubPriv);
  const authPriv = ed25519.utils.randomSecretKey();
  const authPub = ed25519.getPublicKey(authPriv);
  const encPriv = x25519.utils.randomSecretKey();
  const encPub = x25519.getPublicKey(encPriv);
  const now = Math.floor(Date.now() / 1000);
  const snpReg = '1'.repeat(96);
  const rtmr1 = '2'.repeat(96);
  const rtmr2 = '3'.repeat(96);

  const context = {
    challenge: '01'.repeat(32),
    origin: 'https://gateway.example',
    publisher_key: toHex(pubKey),
    now,
    minimum_policy_sequence: 4,
  };
  const policy = {
    schema_version: 2,
    sequence: 4,
    issued_at: now - 10,
    expires_at: now + 3600,
    minimum_generation: 2,
    config_repository: 'astrea-foundation/axiom-web-gateway-config',
  };
  const manifest = {
    schema_version: 2,
    generation: 2,
    source_repository: 'https://github.com/astrea-foundation/axiom-web-gateway',
    source_revision: 'a'.repeat(40),
    build_recipe_sha256: 'b'.repeat(64),
    cargo_lock_sha256: 'c'.repeat(64),
    verifier_lock_sha256: 'd'.repeat(64),
    gateway_image_digest: 'sha256:' + 'e'.repeat(64),
    config_repository: policy.config_repository,
    config_digest: 'f'.repeat(64),
    code_measurement: { type: MULTIPLATFORM_PREDICATE, registers: [snpReg, rtmr1, rtmr2] },
    public_origin: context.origin,
  };
  const evidence = {
    protocol: PROTOCOL,
    challenge: context.challenge,
    origin: context.origin,
    encryption_key: toHex(encPub),
    authorization_key: toHex(authPub),
    document: { public_fixture: true },
    policy: signFixture(policy, pubPriv, 'axiom-gateway-policy-v2'),
    manifest: signFixture(manifest, pubPriv, 'axiom-gateway-workload-v2'),
  };
  const cryptoItems = [
    { id: 'axiom-encryption', format: KEY_SPKI_V1_FORMAT, data: X25519_SPKI_PREFIX + toHex(encPub) },
    { id: 'axiom-authorization', format: KEY_SPKI_V1_FORMAT, data: ED25519_SPKI_PREFIX + toHex(authPub) },
  ];
  const facts: {
    configRepo: string;
    codeDigest: string;
    enclavePlatform: 'sev-snp' | 'tdx';
    codeMeasurement: HardwareFacts['codeMeasurement'];
    freshnessExpiresAt: Date | undefined;
    items: typeof cryptoItems;
  } = {
    configRepo: policy.config_repository,
    codeDigest: manifest.config_digest,
    enclavePlatform: platform,
    codeMeasurement: platform === 'sev-snp'
      ? { platform: 'sev-snp', launch: fromHex(snpReg) }
      : { platform: 'tdx', rtmr1: fromHex(rtmr1), rtmr2: fromHex(rtmr2) },
    freshnessExpiresAt: new Date((now + 3600) * 1000),
    items: cryptoItems,
  };
  const toHardware = (): HardwareFacts => ({
    configRepo: facts.configRepo,
    codeDigest: facts.codeDigest,
    enclavePlatform: facts.enclavePlatform,
    codeMeasurement: facts.codeMeasurement,
    freshnessExpiresAt: facts.freshnessExpiresAt,
    cryptoMaterialData: (id, format) => facts.items.find(i => i.id === id && i.format === format)?.data,
  });
  return { input: { evidence, context }, pubPriv, facts, toHardware };
}

test('packaged Tinfoil browser verifier rejects malformed evidence without echoing input', async () => {
  for (const input of ['{}', '{"PRIVATE_INPUT":true}', 'broken PRIVATE_INPUT', '{"a":1,"a":2}']) {
    await assert.rejects(verifyLocally(input), { message: 'gateway attestation failed' });
  }
});

test('policy, key, measurement, and duplicate-key bindings match native verifier semantics', async () => {
  const cases: Record<string, (f: ReturnType<typeof makeFixture>) => void> = {
    valid: () => {},
    'wrong-nonce': f => { f.input.context.challenge = '02'.repeat(32); },
    'wrong-origin': f => { f.input.context.origin = 'https://attacker.example'; },
    'wrong-key': f => { f.input.evidence.encryption_key = '03'.repeat(32); },
    'wrong-auth': f => { f.input.evidence.authorization_key = '03'.repeat(32); },
    'wrong-publisher': f => { f.input.context.publisher_key = '03'.repeat(32); },
    rollback: f => { f.input.context.minimum_policy_sequence = 5; },
    legacy: f => { f.input.evidence.protocol = 'axiom-gateway-v1'; },
    'wrong-build': f => { f.facts.codeDigest = '04'.repeat(32); },
    'wrong-measurement': f => {
      f.facts.codeMeasurement = f.facts.enclavePlatform === 'sev-snp'
        ? { platform: 'sev-snp', launch: fromHex('9'.repeat(96)) }
        : { platform: 'tdx', rtmr1: fromHex('9'.repeat(96)), rtmr2: fromHex('3'.repeat(96)) };
    },
    'expired-evidence': f => { f.facts.freshnessExpiresAt = new Date(Date.now() - 60_000); },
    'missing-key': f => { f.facts.items = f.facts.items.slice(0, 1); },
    'wrong-domain': f => { f.input.evidence.policy = signFixture({ schema_version: 2 }, f.pubPriv, 'axiom-gateway-workload-v2'); },
    'tampered-policy': f => { f.input.evidence.policy.payload = b64url(encoder.encode('{"tampered":true}')); },
  };

  for (const platform of ['tdx', 'sev-snp'] as const) {
    for (const [name, mutate] of Object.entries(cases)) {
      const f = makeFixture(platform);
      mutate(f);
      const run = verifyInputWithHardware(JSON.stringify(f.input), async (_docBytes, _docVal, nonce, repo) => {
        assert.equal(nonce.length, 32);
        assert.equal(repo, f.facts.configRepo);
        return f.toHardware();
      });
      if (name === 'valid') {
        const verified = JSON.parse(await run);
        assert.equal(verified.evidence_expires_at, f.input.context.now + 240);
        assert.equal(verified.encryption_key, f.input.evidence.encryption_key);
        assert.equal(verified.authorization_key, f.input.evidence.authorization_key);
      } else {
        await assert.rejects(run, { message: 'gateway attestation failed' }, `${platform}/${name}`);
      }
    }
  }

  // Rejects fabricated hardware in production mode.
  const fabricated = makeFixture('sev-snp');
  await assert.rejects(verifyLocally(JSON.stringify(fabricated.input)), { message: 'gateway attestation failed' });

  // Rejects duplicate JSON keys in outer input.
  const valid = makeFixture('sev-snp');
  const dup = JSON.stringify(valid.input).replace('"protocol":', '"protocol":"evil","protocol":');
  await assert.rejects(verifyInputWithHardware(dup, async () => valid.toHardware()), { message: 'gateway attestation failed' });
});

test('strict SNP check rejects debug, migration, non-zero VMPL, and provisional firmware', () => {
  const validReport = () => {
    const bytes = new Uint8Array(1184);
    const view = new DataView(bytes.buffer);
    view.setBigUint64(0x08, 1n << 17n, true); // reserved bit 17 = 1, debug/migrate = 0
    return bytes;
  };
  verifyStrictSnpReport(validReport());

  const mutations: Record<string, (b: Uint8Array, v: DataView) => void> = {
    debug: (_b, v) => v.setBigUint64(0x08, (1n << 17n) | (1n << 19n), true),
    migration: (_b, v) => v.setBigUint64(0x08, (1n << 17n) | (1n << 18n), true),
    'missing-reserved-bit': (_b, v) => v.setBigUint64(0x08, 0n, true),
    vmpl: (_b, v) => v.setUint32(0x30, 1, true),
    'provisional-tcb': (_b, v) => v.setBigUint64(0x38, 1n, true),
    'provisional-build': b => { b[0x1e8] = 1; },
    'provisional-minor': b => { b[0x1e9] = 1; },
    'provisional-major': b => { b[0x1ea] = 1; },
  };
  for (const [name, mutate] of Object.entries(mutations)) {
    const b = validReport();
    mutate(b, new DataView(b.buffer));
    assert.throws(() => verifyStrictSnpReport(b), { message: 'gateway attestation failed' }, name);
  }
  assert.throws(() => verifyStrictSnpReport(new Uint8Array(100)), { message: 'gateway attestation failed' });
});

test('strict TDX check rejects debuggable TD and non-v4/non-TDX quotes', () => {
  const validQuote = () => {
    const bytes = new Uint8Array(0x3fc);
    const view = new DataView(bytes.buffer);
    view.setUint16(0, 4, true);
    view.setUint32(4, 0x00000081, true);
    return bytes;
  };
  verifyStrictTdxQuote(validQuote());

  const debugQuote = validQuote();
  new DataView(debugQuote.buffer).setBigUint64(48 + 0x78, 1n, true);
  assert.throws(() => verifyStrictTdxQuote(debugQuote), { message: 'gateway attestation failed' });

  const wrongVersion = validQuote();
  new DataView(wrongVersion.buffer).setUint16(0, 3, true);
  assert.throws(() => verifyStrictTdxQuote(wrongVersion), { message: 'gateway attestation failed' });

  const wrongTee = validQuote();
  new DataView(wrongTee.buffer).setUint32(4, 0, true);
  assert.throws(() => verifyStrictTdxQuote(wrongTee), { message: 'gateway attestation failed' });
});

test('gateway startup loads the verifier while its evidence fetch is pending', async (t) => {
  let releaseEvidence!: (response: Response) => void;
  const evidence = new Promise<Response>(resolve => { releaseEvidence = resolve; });
  const fetched = t.mock.method(globalThis, 'fetch', (url: string) => url.endsWith('/v1/attestation')
    ? evidence : Promise.resolve(Response.json({})));
  const posted: Array<string | undefined> = [];
  const originalWorker = globalThis.Worker;
  class TestWorker {
    onmessage?: (event: { data: { id: number; result?: string; error?: string } }) => void;
    postMessage({ id, input }: { id: number; input?: string }) {
      posted.push(input);
      queueMicrotask(() => this.onmessage?.({ data: input === undefined ? { id, result: '' } : { id, error: 'invalid evidence' } }));
    }
  }
  globalThis.Worker = TestWorker as unknown as typeof Worker;
  try {
    const grant = t.mock.fn();
    const connecting = GatewayClient.connect({ gatewayOrigin: 'https://gateway.example', backendOrigin: 'https://api.example',
      publisherKey: 'ab'.repeat(32), grant });
    const rejected = assert.rejects(connecting, { message: 'gateway attestation failed' });
    assert.equal(fetched.mock.callCount(), 2);
    assert.deepEqual(posted, [undefined]);
    releaseEvidence(Response.json({}));
    await rejected;
    assert.equal(typeof posted[1], 'string');
    assert.equal(grant.mock.callCount(), 0);
  } finally {
    globalThis.Worker = originalWorker;
  }
});
