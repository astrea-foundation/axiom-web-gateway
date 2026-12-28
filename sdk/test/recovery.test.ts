import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { GatewayClient } from '../src/index.js';
import { GatewayBadRequestError, GatewayRestartedError, GatewaySessionError, GatewayStreamInterruptedError } from '../src/errors.js';
import { SessionLifecycle } from '../src/session-lifecycle.js';
import { PROTOCOL } from '../src/frames.js';
import { Identity, deriveResponseKeys, encryptChunk, extractSessionRecoveryToken } from 'ehbp';

const id = 'c'.repeat(32);
const line = (sequence: number, kind: string, data: unknown) => JSON.stringify({ protocol: PROTOCOL, request_id: id, sequence, kind, data }) + '\n';
const prefix = line(0, 'text_delta', { text: 'original ' });
const complete = (start = prefix) => start + line(1, 'text_delta', { text: 'answer' }) + line(2, 'terminal', {
  success: true, transcript_sha256: createHash('sha256').update(start + line(1, 'text_delta', { text: 'answer' })).digest('hex'), result: { verified: true },
});
const response = (body: string) => new Response(body, { headers: { 'ehbp-response-nonce': 'a'.repeat(64) } });

async function fixture(transport: (operation: Record<string, unknown>) => Promise<Response>) {
  const key = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const publicKey = await crypto.subtle.exportKey('jwk', key.publicKey);
  return Object.assign(Object.create(GatewayClient.prototype), {
    options: { gatewayOrigin: 'https://gateway.invalid' },
    proof: { policy_expires_at: Date.now() / 1000 + 600, evidence_expires_at: Date.now() / 1000 + 600, encryption_key: 'a'.repeat(64) },
    expires: Date.now() / 1000 + 600, session: 'fixture', key: key.privateKey, publicKey, resumable: true,
    lifecycle: { enter: () => () => {}, acknowledge: () => {} },
    transport: { request: async (_url: string, init: RequestInit) => transport(JSON.parse(JSON.parse(init.body as string).payload)) },
  }) as GatewayClient;
}

test('temporary requests require support and never resume interrupted streams', async () => {
  const operations: Record<string, unknown>[] = [];
  const client = await fixture(async operation => { operations.push(operation); return response(prefix); });
  await assert.rejects(client.rpc({ op: 'infer', temporary: true, request: {} }), /does not support temporary/);
  assert.equal(operations.length, 0);
  Object.assign(client, { temporaryChat: true, durableJobs: true });
  await assert.rejects(client.rpc({ op: 'image', temporary: true, model: 'test', prompt: 'test',
    delivery: {job_token: 'test', delivery_key_b64: 'test'} }), /require live media/);
  const requests = [
    { op: 'infer', temporary: true, request: {} },
    { op: 'image', temporary: true, model: 'test', prompt: 'test' },
    { op: 'video', temporary: true, model: 'test', prompt: 'test', references: [] },
  ] satisfies Array<Parameters<GatewayClient['rpc']>[0]>;
  for (const request of requests) {
    await assert.rejects(client.rpc(request, () => {}, { requestId: id }), GatewayStreamInterruptedError);
  }
  assert.deepEqual(operations.map(op => [op.op, op.temporary]), [['infer', true], ['image', true], ['video', true]]);
});

test('only inference gets the longer streaming deadline, including temporary chat', async t => {
  const client = await fixture(async () => response(complete()));
  Object.assign(client, { temporaryChat: true });
  const deadlines = t.mock.method(AbortSignal, 'timeout');
  await client.rpc({ op: 'infer', temporary: true, request: { max_tokens: 131072 } }, undefined, { requestId: id });
  await client.rpc({ op: 'models' }, undefined, { requestId: id });
  assert.deepEqual(deadlines.mock.calls.map(call => call.arguments[0]), [910_000, 610_000]);
});

test('a cut stream resumes the same request and never redispatches inference or duplicate deltas', async t => {
  const operations: Record<string, unknown>[] = [], text: string[] = [];
  const client = await fixture(async operation => { operations.push(operation); return response(operations.length === 1 ? prefix : complete()); });
  const deadlines = t.mock.method(AbortSignal, 'timeout');
  assert.deepEqual(await client.rpc({ op: 'infer', request: {} }, frame => text.push((frame.data as { text: string }).text), { requestId: id }), { verified: true });
  assert.deepEqual(text, ['original ', 'answer']);
  assert.deepEqual(operations.map(op => op.op), ['infer', 'resume']);
  assert.deepEqual(deadlines.mock.calls.map(call => call.arguments[0]), [910_000]);
  assert.equal(operations[1]!.target_request_id, id);
  assert.notEqual(operations[1]!.request_id, id);
});

test('changed replay prefixes fail closed even if their new transcript digest is valid', async () => {
  let calls = 0;
  const client = await fixture(async () => response(++calls === 1 ? prefix : complete(line(0, 'text_delta', { text: 'substitution' }))));
  await assert.rejects(client.rpc({ op: 'infer', request: {} }, () => {}, { requestId: id }), /changed an accepted frame/);
  assert.equal(calls, 2);
});

test('stop in recovery cancels the delay without issuing a resume or another generation', async () => {
  let calls = 0; const controller = new AbortController();
  const client = await fixture(async () => { calls++; return response(prefix); });
  await assert.rejects(client.rpc({ op: 'infer', request: {} }, () => {}, { requestId: id, signal: controller.signal,
    onRecovery: () => controller.abort(new Error('Stopped')) }), /Stopped/);
  assert.equal(calls, 1);
});

test('authentication errors never reconnect', async () => {
  let calls = 0;
  const client = await fixture(async () => { calls++; return new Response(new ReadableStream({ start(c) { c.error(new Error('AEAD authentication failed')); } }), { headers: { 'ehbp-response-nonce': 'a'.repeat(64) } }); });
  await assert.rejects(client.rpc({ op: 'infer', request: {} }, () => {}, { requestId: id }), /AEAD authentication failed/);
  assert.equal(calls, 1);
});

test('real ehbp mid-chunk truncation resumes via op=resume while AEAD tamper never retries', async () => {
  const identity = await Identity.generate();
  const nonceBytes = new Uint8Array(32).fill(9);
  const nonceHex = Buffer.from(nonceBytes).toString('hex');
  const fullBody = complete();
  const sealFrames = async (parts: string[], ctx: NonNullable<Awaited<ReturnType<Identity['encryptRequestWithContext']>>['context']>, tamperLast = false, truncateTail = 0) => {
    const token = await extractSessionRecoveryToken(ctx);
    const km = await deriveResponseKeys(token.exportedSecret, token.requestEnc, nonceBytes);
    const encoded: Uint8Array[] = [];
    for (let i = 0; i < parts.length; i++) {
      const sealed = await encryptChunk(km, i, new TextEncoder().encode(parts[i]));
      const frame = new Uint8Array(4 + sealed.length);
      new DataView(frame.buffer).setUint32(0, sealed.length, false);
      frame.set(sealed, 4);
      encoded.push(frame);
    }
    const totalLen = encoded.reduce((sum, b) => sum + b.length, 0);
    const joined = new Uint8Array(totalLen);
    let offset = 0;
    for (const b of encoded) { joined.set(b, offset); offset += b.length; }
    if (tamperLast) joined[joined.length - 1] ^= 1;
    const sliced = truncateTail > 0 ? joined.slice(0, joined.length - truncateTail) : joined;
    return identity.decryptResponseWithContext(new Response(sliced, { headers: { 'ehbp-response-nonce': nonceHex } }), ctx);
  };

  const ops: string[] = [];
  const baseClient = await fixture(async op => op as unknown as Response);
  const key = (baseClient as unknown as { key: CryptoKey }).key;
  const publicKey = (baseClient as unknown as { publicKey: JsonWebKey }).publicKey;
  const client = Object.assign(Object.create(GatewayClient.prototype), {
    options: { gatewayOrigin: 'https://gateway.invalid' },
    proof: { policy_expires_at: Date.now() / 1000 + 600, evidence_expires_at: Date.now() / 1000 + 600, encryption_key: 'a'.repeat(64) },
    expires: Date.now() / 1000 + 600, session: 'fixture', key, publicKey, resumable: true,
    lifecycle: new SessionLifecycle(true, () => true, async () => ({ alive: true, closed: true })),
    transport: {
      request: async (url: string, init: RequestInit) => {
        const { context } = await identity.encryptRequestWithContext(new Request(url, init));
        const op = JSON.parse(JSON.parse(init.body as string).payload).op as string;
        ops.push(op);
        if (ops.length === 1) {
          return sealFrames([prefix], context!, false, 4);
        }
        return sealFrames([prefix, fullBody.slice(prefix.length)], context!);
      },
    },
  }) as GatewayClient;
  const result = await client.rpc({ op: 'infer', request: {} }, () => {}, { requestId: id });
  assert.deepEqual(result, { verified: true });
  assert.deepEqual(ops, ['infer', 'resume']);

  // AEAD tamper on attempt 0 never resumes.
  let tamperCalls = 0;
  (client as unknown as { transport: { request: (u: string, i: RequestInit) => Promise<Response> } }).transport.request = async (u, i) => {
    tamperCalls++;
    const { context } = await identity.encryptRequestWithContext(new Request(u, i));
    return sealFrames([prefix], context!, true, 0);
  };
  await assert.rejects(client.rpc({ op: 'infer', request: {} }, () => {}, { requestId: id }), /Decryption failed/);
  assert.equal(tamperCalls, 1);
});

test('pre-dispatch offline failure skips op=resume while post-start resume failure still retries', async () => {
  const ops: string[] = [];
  const client = await fixture(async op => {
    ops.push(op.op as string);
    if (ops.length === 1) throw new GatewayStreamInterruptedError({ reachedServer: false });
    return response(complete());
  });
  await assert.rejects(client.rpc({ op: 'infer', request: {} }, () => {}, { requestId: id }), GatewayStreamInterruptedError);
  assert.deepEqual(ops, ['infer']);

  // Post-start interruption reaches server on attempt 0, hits offline TypeError on attempt 1, recovers on attempt 2.
  const ops2: string[] = [];
  const client2 = await fixture(async op => {
    ops2.push(op.op as string);
    if (ops2.length === 1) return response(prefix);
    if (ops2.length === 2) throw new GatewayStreamInterruptedError({ reachedServer: false });
    return response(complete());
  });
  assert.deepEqual(await client2.rpc({ op: 'infer', request: {} }, () => {}, { requestId: id }), { verified: true });
  assert.deepEqual(ops2, ['infer', 'resume', 'resume']);
});

test('GatewaySessionError and HTTP 400 with rotated attestation key immediately invalidate SessionLifecycle', async () => {
  const key = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const publicKey = await crypto.subtle.exportKey('jwk', key.publicKey);
  const now = Math.floor(Date.now() / 1000);
  const makeClient = (transportFn: () => Promise<Response>, rotateKey: boolean) => {
    const lifecycle = new SessionLifecycle(true, () => true, async () => ({ alive: true, closed: true }));
    const proof = { policy_expires_at: now + 600, evidence_expires_at: now + 600, encryption_key: 'a'.repeat(64), authorization_key: 'b'.repeat(64), policy_sequence: 1 };
    const proofRefresh = {
      refresh: async () => {
        if (rotateKey) throw new GatewayRestartedError();
      },
    };
    return Object.assign(Object.create(GatewayClient.prototype), {
      options: { gatewayOrigin: 'https://gateway.invalid' },
      proof, proofRefresh,
      expires: now + 600, session: 'fixture', key: key.privateKey, publicKey, resumable: false,
      lifecycle,
      transport: { request: transportFn },
    }) as GatewayClient;
  };

  // GatewaySessionError invalidates lifecycle immediately.
  const sessionErrClient = makeClient(async () => response(JSON.stringify({ success: false, code: 'session_rejected' }) + '\n'), false);
  assert.equal(sessionErrClient.available, true);
  await assert.rejects(sessionErrClient.rpc({ op: 'models' }), GatewaySessionError);
  assert.equal(sessionErrClient.available, false);

  // HTTP 400 with rotated enclave key throws GatewayRestartedError and invalidates immediately.
  const restartedClient = makeClient(async () => { throw new GatewayBadRequestError(); }, true);
  assert.equal(restartedClient.available, true);
  await assert.rejects(restartedClient.rpc({ op: 'models' }), GatewayRestartedError);
  assert.equal(restartedClient.available, false);

  // HTTP 400 when keys did NOT rotate rethrows original error cleanly.
  const unchangedClient = makeClient(async () => { throw new GatewayBadRequestError(); }, false);
  await assert.rejects(unchangedClient.rpc({ op: 'models' }), GatewayBadRequestError);
  assert.equal(unchangedClient.available, true);
});
