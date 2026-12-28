import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { PROTOCOL, readFrames } from '../src/frames.js';
import { GatewaySessionError, GatewayRequestError, GatewayStreamInterruptedError } from '../src/errors.js';
import { Identity, deriveResponseKeys, encryptChunk, extractSessionRecoveryToken } from 'ehbp';
const id = 'a'.repeat(32);
const line = (sequence: number, kind: string, data: unknown, request_id = id) => JSON.stringify({ protocol: PROTOCOL, request_id, sequence, kind, data }) + '\n';
const first = line(0, 'text_delta', { text: 'secret', provisional: true });
const digest = createHash('sha256').update(first).digest('hex');
const terminal = line(1, 'terminal', { success: true, transcript_sha256: digest, result: { upstream_response_verified: true } });
const stream = (...chunks: string[]) => new ReadableStream<Uint8Array>({ start(controller) { for (const chunk of chunks) controller.enqueue(new TextEncoder().encode(chunk)); controller.close(); } });
test('only authenticated terminal and EOF complete a split stream', async () => {
  const seen: unknown[] = [];
  const result = await readFrames(stream(first.slice(0, 7), first.slice(7) + terminal.slice(0, 19), terminal.slice(19)), id, f => seen.push(f));
  assert.equal(seen.length, 1); assert.equal(result.success, true);
});
test('missing completion cannot promote provisional deltas', async () => {
  let deltas = 0;
  await assert.rejects(readFrames(stream(first), id, () => deltas++), /interrupted/);
  assert.equal(deltas, 1);
});
test('digest substitution, wrong request, reordering, suffix and partial EOF fail', async () => {
  for (const text of [first + terminal.replace(digest, '0'.repeat(64)), first.replace(id, 'b'.repeat(32)) + terminal, terminal + first, first + terminal + first, first + terminal.slice(0, -1), first + terminal.replace('"success":true', '"success":false')]) {
    await assert.rejects(readFrames(stream(text), id, () => {}));
  }
});
test('oversized frame fails before a listener receives it', async () => {
  let received = false;
  await assert.rejects(readFrames(stream('x'.repeat(1024 * 1024 + 1)), id, () => { received = true; }), /exceeds/);
  assert.equal(received, false);
});
test('an AEAD reader error after terminal still fails completion', async () => {
  const faulty = new ReadableStream<Uint8Array>({ start(c) { c.enqueue(new TextEncoder().encode(first + terminal)); }, pull(c) { c.error(new Error('authentication failed')); } });
  await assert.rejects(readFrames(faulty, id, () => {}), /authentication failed/);
});

test('request failures require transcript binding and authenticated EOF, with bounded metadata', async () => {
  const failure = line(1,'terminal',{success:false,transcript_sha256:digest,result:{code:'RATE_LIMITED',stage:'capacity',retry_at:123}});
  await assert.rejects(readFrames(stream(first+failure),id,()=>{}),error=>error instanceof GatewayRequestError && error.code==='RATE_LIMITED' && error.stage==='capacity');
  await assert.rejects(readFrames(stream(first+failure.replace(digest,'0'.repeat(64))),id,()=>{}),error=>!(error instanceof GatewayRequestError));
  const unknown = line(1,'terminal',{success:false,transcript_sha256:digest,result:{code:'private error text',stage:'private input text'}});
  await assert.rejects(readFrames(stream(first+unknown),id,()=>{}),error=>error instanceof GatewayRequestError && !error.message.includes('private'));
  const faulty = new ReadableStream<Uint8Array>({start(c){c.enqueue(new TextEncoder().encode(first+failure));},pull(c){c.error(new Error('authentication failed'));}});
  await assert.rejects(readFrames(faulty,id,()=>{}),/authentication failed/);
});

test('authenticated session rejection is distinct from TEE failure and cannot emit successful frames', async () => {
  let seen = false;
  const rejection = JSON.stringify({ success: false, code: 'session_capacity' }) + '\n';
  await assert.rejects(readFrames(stream(rejection), id, () => { seen = true; }), error => error instanceof GatewaySessionError && error.code === 'session_capacity');
  assert.equal(seen, false);
  await assert.rejects(readFrames(stream(rejection + terminal), id, () => {}), /Invalid gateway framing/);
  await assert.rejects(readFrames(stream(rejection.slice(0, -1)), id, () => {}), /interrupted/);
});

test('resume_unavailable maps to STREAM_INTERRUPTED GatewayRequestError without invalidating session', async () => {
  const unavailable = JSON.stringify({ success: false, code: 'resume_unavailable' }) + '\n';
  await assert.rejects(
    readFrames(stream(unavailable), id, () => {}),
    error => error instanceof GatewayRequestError && error.code === 'STREAM_INTERRUPTED' && !(error instanceof GatewaySessionError),
  );
});

test('real ehbp mid-chunk truncation triggers GatewayStreamInterruptedError while AEAD tamper stays fatal', async () => {
  const identity = await Identity.generate();
  const { context } = await identity.encryptRequestWithContext(new Request('https://gateway.invalid/v1/rpc', {
    method: 'POST', body: '{}',
  }));
  const token = await extractSessionRecoveryToken(context!);
  const nonce = new Uint8Array(32).fill(7);
  const km = await deriveResponseKeys(token.exportedSecret, token.requestEnc, nonce);
  const frameBytes = new TextEncoder().encode(first);
  const sealed = await encryptChunk(km, 0, frameBytes);
  const chunked = new Uint8Array(4 + sealed.length);
  new DataView(chunked.buffer).setUint32(0, sealed.length, false);
  chunked.set(sealed, 4);

  const decrypt = async (payload: Uint8Array) => identity.decryptResponseWithContext(
    new Response(payload, { headers: { 'ehbp-response-nonce': Buffer.from(nonce).toString('hex') } }),
    context!,
  );

  // Truncated mid-chunk -> recoverable GatewayStreamInterruptedError.
  const truncated = await decrypt(chunked.slice(0, -3));
  await assert.rejects(readFrames(truncated.body!, id, () => {}), error => error instanceof GatewayStreamInterruptedError);

  // Bit-flipped AEAD tag -> non-recoverable DecryptionError.
  const tampered = new Uint8Array(chunked);
  tampered[tampered.length - 1] ^= 1;
  const tamperedResp = await decrypt(tampered);
  await assert.rejects(readFrames(tamperedResp.body!, id, () => {}), error => !(error instanceof GatewayStreamInterruptedError));
});

test('observations identify the last authenticated phase without assuming who disconnected', async () => {
  const accepted = line(0, 'accepted', {});
  for (const [bytes, expected] of [
    ['', 'before_accept.early_eof'],
    [accepted, 'accepted.early_eof'],
    [first, 'after_delta.early_eof'],
    [first + terminal.slice(0, 12), 'after_delta.truncated_frame'],
  ] as const) {
    await assert.rejects(readFrames(stream(bytes), id, () => {}), error =>
      error instanceof GatewayStreamInterruptedError && error.observation === expected);
  }
  const faulty = new ReadableStream<Uint8Array>({
    start(c) { c.enqueue(new TextEncoder().encode(first + terminal)); },
    pull(c) { c.error(new TypeError('private transport detail')); },
  });
  await assert.rejects(readFrames(faulty, id, () => {}), error =>
    error instanceof GatewayStreamInterruptedError && error.observation === 'after_terminal.read_error');
});
