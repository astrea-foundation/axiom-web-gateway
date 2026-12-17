import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { GatewayRequestError, requestFailure } from '../src/errors.js';
import { PROTOCOL, readFrames } from '../src/frames.js';
import { GatewayClient } from '../src/index.js';

const id = 'b'.repeat(32);
const line = (sequence: number, kind: string, data: unknown) => JSON.stringify({ protocol: PROTOCOL, request_id: id, sequence, kind, data }) + '\n';
const rejection = { code: 'CONTEXT_LENGTH_EXCEEDED', stage: 'upstream_exchange', pre_generation: true };
const failure = (prefix = '', value: unknown = rejection) => prefix + line(prefix ? 1 : 0, 'terminal', {
  success: false, transcript_sha256: createHash('sha256').update(prefix).digest('hex'), result: value,
});
const stream = (text: string) => new ReadableStream<Uint8Array>({ start(controller) { controller.enqueue(new TextEncoder().encode(text)); controller.close(); } });

test('image queue opt-in requires verified gateway support and a fresh delegation', async () => {
  const key = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const publicKey = await crypto.subtle.exportKey('jwk', key.publicKey);
  const now = Math.floor(Date.now() / 1000);
  const body = line(0, 'terminal', {
    success: true, transcript_sha256: createHash('sha256').digest('hex'), result: {},
  });
  for (const [longImageQueue, lifetime, expected] of [
    [false, 900, undefined], [true, 700, undefined], [true, 900, true],
  ] as const) {
    const client = Object.assign(Object.create(GatewayClient.prototype), {
      options: { gatewayOrigin: 'https://gateway.invalid' },
      proof: { policy_expires_at: now + 1000, evidence_expires_at: now + 600, encryption_key: 'a'.repeat(64) },
      expires: now + lifetime, session: 'fixture', key: key.privateKey, publicKey, longImageQueue,
      lifecycle: { enter: () => () => {}, acknowledge: () => {} },
      transport: { request: async (_url: string, init: RequestInit) => {
        const request = JSON.parse(JSON.parse(String(init.body)).payload);
        assert.equal(request.image_queue, expected);
        return new Response(body, { headers: { 'ehbp-response-nonce': 'a'.repeat(64) } });
      } },
    }) as GatewayClient;
    await client.rpc({ op: 'image', model: 'fixture', prompt: 'A quiet lake' }, () => {}, { requestId: id });
  }
});

test('only exact bounded context rejection metadata grants pre-generation recovery', () => {
  assert.equal(requestFailure(rejection).preGeneration, true);
  assert.equal(requestFailure({ ...rejection, stage: 'request_validation' }).preGeneration, true);
  for (const value of [
    { ...rejection, pre_generation: false }, { ...rejection, pre_generation: 'true' },
    { ...rejection, stage: 'upstream_attestation' }, { ...rejection, stage: 'private prompt' },
    { ...rejection, code: 'INVALID_REQUEST' }, { ...rejection, code: 'TRANSIENT_FAILURE' },
    { ...rejection, code: 'private provider diagnostic' }, { code: rejection.code, stage: rejection.stage },
  ]) {
    const error = requestFailure(value);
    assert.equal(error.preGeneration, false);
    assert.equal(error.message.includes('private'), false);
  }
});

test('context rejection reaches the caller only after terminal transcript binding and EOF', async () => {
  const prefix = line(0, 'accepted', { request_id: id });
  await assert.rejects(readFrames(stream(failure(prefix)), id, () => {}), error =>
    error instanceof GatewayRequestError && error.code === rejection.code && error.preGeneration);
  const text = failure(prefix);
  let controller!: ReadableStreamDefaultController<Uint8Array>;
  const pending = new ReadableStream<Uint8Array>({ start(value) { controller = value; value.enqueue(new TextEncoder().encode(text)); } });
  let settled = false;
  const reading = readFrames(pending, id, () => {}).finally(() => { settled = true; });
  await new Promise<void>(resolve => setImmediate(resolve));
  assert.equal(settled, false);
  controller.close();
  await assert.rejects(reading, error => error instanceof GatewayRequestError && error.preGeneration);
  const damaged = text.replace(createHash('sha256').update(prefix).digest('hex'), '0'.repeat(64));
  await assert.rejects(readFrames(stream(damaged), id, () => {}), error => !(error instanceof GatewayRequestError));
  const unauthenticatedEOF = new ReadableStream<Uint8Array>({
    start(value) { value.enqueue(new TextEncoder().encode(text)); },
    pull(value) { value.error(new Error('authentication failed at EOF')); },
  });
  await assert.rejects(readFrames(unauthenticatedEOF, id, () => {}), /authentication failed/);
});

test('generation or unknown frames withhold replay permission even if terminal claims pre-generation', async () => {
  for (const kind of ['text_delta', 'reasoning_delta', 'refusal_delta', 'tool_call_delta', 'image_progress', 'video_progress', 'accounting', 'future_frame']) {
    const prefix = line(0, kind, { text: 'provisional', arguments: '{}' });
    await assert.rejects(readFrames(stream(failure(prefix)), id, () => {}), error =>
      error instanceof GatewayRequestError && error.code === rejection.code && !error.preGeneration);
  }
});

test('models rpc returns explicit media capabilities from authenticated terminal', async () => {
  const key = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const publicKey = await crypto.subtle.exportKey('jwk', key.publicKey);
  const now = Math.floor(Date.now() / 1000);
  const prefix = line(0, 'models', []);
  const body = prefix + line(1, 'terminal', {
    success: true,
    transcript_sha256: createHash('sha256').update(prefix).digest('hex'),
    result: { image_generation: true, video_generation: true, video_price_microusd: 200_000 },
  });
  const client = Object.assign(Object.create(GatewayClient.prototype), {
    options: { gatewayOrigin: 'https://gateway.invalid' },
    proof: { policy_expires_at: now + 1000, evidence_expires_at: now + 600, encryption_key: 'a'.repeat(64) },
    expires: now + 900, session: 'fixture', key: key.privateKey, publicKey,
    lifecycle: { enter: () => () => {}, acknowledge: () => {} },
    transport: { request: async () => new Response(body, { headers: { 'ehbp-response-nonce': 'a'.repeat(64) } }) },
  }) as GatewayClient;
  const terminal = await client.rpc({ op: 'models' }, () => {}, { requestId: id }) as Record<string, unknown>;
  assert.equal(terminal.image_generation, true);
  assert.equal(terminal.video_generation, true);
  assert.equal(terminal.video_price_microusd, 200_000);
});

test('accounting contents never grant replay permission after a contradictory context terminal', async () => {
  for (const data of [
    { output_tokens: '1', reasoning_tokens: '1', state: 'completed', response_verified: true },
    { output_tokens: 'unknown', state: 'completed' },
    { output_tokens: '0', reasoning_tokens: '0', state: 'failed', response_verified: false },
  ]) {
    const prefix = line(0, 'accounting', data);
    await assert.rejects(readFrames(stream(failure(prefix)), id, () => {}), error =>
      error instanceof GatewayRequestError && !error.preGeneration);
  }
});

test('caller abort wins over an already buffered authenticated failure or success', async () => {
  const key = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const publicKey = await crypto.subtle.exportKey('jwk', key.publicKey);
  for (const success of [false, true]) {
    const controller = new AbortController(), reason = new Error('Caller stopped this reply');
    const prefix = line(0, 'accepted', { request_id: id });
    const body = success ? prefix + line(1, 'terminal', {
      success: true, transcript_sha256: createHash('sha256').update(prefix).digest('hex'), result: { answer: 'late' },
    }) : failure(prefix);
    let acknowledged = 0, released = 0;
    // A synthetic authenticated transport port, never a network/provider call.
    const client = Object.assign(Object.create(GatewayClient.prototype), {
      options: { gatewayOrigin: 'https://gateway.invalid' },
      proof: { policy_expires_at: Date.now() / 1000 + 600, evidence_expires_at: Date.now() / 1000 + 600, encryption_key: 'a'.repeat(64) },
      expires: Date.now() / 1000 + 600, session: 'fixture', key: key.privateKey, publicKey,
      lifecycle: { enter: () => () => { released++; }, acknowledge: () => { acknowledged++; } },
      transport: { request: async () => new Response(body, { headers: { 'ehbp-response-nonce': 'a'.repeat(64) } }) },
    }) as GatewayClient;
    await assert.rejects(client.rpc({ op: 'models' }, () => controller.abort(reason), { requestId: id, signal: controller.signal }), error => error === reason);
    assert.equal(acknowledged, 0);
    assert.equal(released, 1);
  }
});

test('free tier limit failure codes preserve typed code and clear retry timestamps without leaking diagnostics', () => {
  const retryAt = 1_791_849_600;
  for (const [code, fragment] of [
    ['FREE_LIFETIME_IMAGE_LIMIT', 'up to 10 images per free account'],
    ['FREE_DAILY_IMAGE_LIMIT', 'up to 10 images per free account'],
    ['FREE_LIFETIME_VIDEO_LIMIT', 'up to 4 videos per free account'],
    ['FREE_DAILY_VIDEO_LIMIT', 'up to 4 videos per free account'],
    ['FREE_CONCURRENT_CHAT_LIMIT', 'up to 2 concurrent chats'],
    ['FREE_CONCURRENT_IMAGE_LIMIT', 'up to 2 concurrent image generations'],
    ['FREE_CONCURRENT_VIDEO_LIMIT', 'up to 1 concurrent video generation'],
    ['FREE_MEDIA_TIER_REQUIRED', 'Free accounts are limited to Fast image generation'],
  ] as const) {
    const err = requestFailure({ code, stage: 'capacity', retry_at: retryAt, message: 'private upstream secret' });
    assert.equal(err.code, code);
    assert.equal(err.stage, 'capacity');
    assert.equal(err.retryAt, undefined);
    assert.equal(err.message.includes(fragment), true);
    assert.equal(err.message.includes('Upgrade your plan to continue') || code.includes('CONCURRENT'), true);
    assert.equal(err.message.includes('per 24 hours'), false);
    assert.equal(err.message.includes('check back'), false);
    assert.equal(err.message.includes('wait until'), false);
    assert.equal(err.message.includes('private'), false);
  }
  const trial = requestFailure({ code: 'TRIAL_CAPACITY', stage: 'capacity', retry_at: retryAt });
  assert.equal(trial.code, 'TRIAL_CAPACITY');
  assert.equal(trial.retryAt, retryAt);
});

test('paid concurrency limit failure codes preserve typed code without leaking diagnostics', () => {
  for (const [code, fragment] of [
    ['CONCURRENT_CHAT_LIMIT', 'Concurrent chat limit reached for your plan'],
    ['CONCURRENT_IMAGE_LIMIT', 'Concurrent image generation limit reached for your plan'],
    ['CONCURRENT_VIDEO_LIMIT', 'Concurrent video generation limit reached for your plan'],
  ] as const) {
    const err = requestFailure({ code, stage: 'capacity', message: 'private upstream secret' });
    assert.equal(err.code, code);
    assert.equal(err.stage, 'capacity');
    assert.equal(err.preGeneration, false);
    assert.equal(err.message.includes(fragment), true);
    assert.equal(err.message.includes('private'), false);
  }
});

test('insufficient credit error displays Astrea AI balance copy', () => {
  const err = requestFailure({ code: 'INSUFFICIENT_CREDIT', stage: 'upstream_exchange' });
  assert.equal(err.code, 'INSUFFICIENT_CREDIT');
  assert.equal(err.message, 'Insufficient balance. Top up your Astrea AI balance to continue.');
});
