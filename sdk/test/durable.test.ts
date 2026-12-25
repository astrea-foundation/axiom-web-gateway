import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createCipheriv, createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import {
  DURABLE_JOB_PROTOCOL,
  GatewayClient,
  GatewayDurableResultReadyError,
  GatewayMediaPreparationError,
  GatewaySessionError,
  GatewayStreamInterruptedError,
  generateDurableDeliveryKey,
  openDurableImageArtifact,
  openDurableVideoArtifact,
  requestImage,
  requestVideo,
} from '../src/index.js';
import { PROTOCOL } from '../src/frames.js';

const RUST_AUTH_KEY = '2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12';
const RUST_SHA256 = '8ce2adc373edcc9f2a21ccdc6edc0d7e9b9fa29adb1841b6294e96fa915dacc1';
const RUST_B64 =
  'QVhESgEiIiIiIiIiIiIiIiIX9wTfu+3vLYpLsV8nysvvPfK1iwXsgS8nPWuKZYRIaSodhnRiitX8JDePco88aw+Rs/wD9xMYn9YViJiACo3TGu1+WTPkM3OJAFTwdYicbYefjxxoh7U3ezvz3FfGZLuqbXFsHCT+Iii+12xWLu9WF2uPxj1wtVjwSwhAYopLriHqiZnwZExRJjRwoJxjTGphYWiIxZZcd23KCSQFdUBlOUppP3SQTeSRQR1qN4a9C9Az5sdkojt1mhzCn+wBoQuK4KCgNlE+aPqpFHZfjrYdmApyIiuHhQXnZxO/euFqUhgJh5eiDg2SSbriSjVOUXMNCA5cJHk8JWsZNJum5DbP97lOht+9niJLjxtl2NSSbBRLmklVjtErGW6bgRYgXmxHHC9EgwAAX+NVzX7B5816zWTfFe/laGayYx1kCOPcncyeXfGD2I9h9+4OW+f5VUvLJFY/L8RAtAXK7qUyhtD7mRrA+ulPsnENRQ0a5qyyVtEqEtqBdTE8U32zzyDrQ2Ru8mBx2dKfqaqo4eT5WIkOxRf4RaXm9QpkH0KA8c5iVX2scYZDJPypF4rGsOfVb183ZP2cVkFabkOPZrp30XGbkgDQVQSeW7/t9W80xvr18t3AG1JHKiuxgyZimJch+b58xj9X1/1T+6mhSebKLUrJyL6H70CFs11RBgJa6qPTziStklZLqDyFO2PWKErVSl6usNamUw2TnYCl2KkKoHeVB3zW78TiFv2QGgB9tgjgdfQ4ttPDvCupW5wPo2StLhh/8nsTw8SAfQlAQuZudN6MQO6FP2YLhz3TwKq2z96oHnQVNd2gm8wmgqPzzOVYbOnKSY13slTr50zD/7OvWAHE+pHIyKbMvNwkTpOWLC3XbUoUODd7l4OWoonhkBZPr1MUtPZRvTsNa/soia6GqJ8qm7oBnncGyAvUP5pVjXjhF3T5FStFVJwq893fsBgFAoJtJ+c1rVFa/n0LKoytSFqQ1EN9dI4OH2vDFL5RqnVUED7tPCNjaY1jjUyLfuV+0OSpgzEOecXQ/3SkzYlbQZw5Rp10jw2rzfXbt10bw7oHBvaWA/naDB9+v7P7S/wCykKFQkEox9AVHCjc9gSRJMe3XolYv7vOixDEpf4brYNdqaV0IGPjIkzC5suc8mfeCL7Z8fNDLMFq+k2FG8oITPjKNZLBxC08MrXyo1EtdyiddC3ofinQrncfuGeKIjUzlAtjG1FWq6ZyPHP5O5hIflVJYc7Lc+6ZOZ2GZ67/OHwj3dKtcpohNiNXZaOdARR3quUt53fd9TTKRWN2+xycje8ea5v7Q9xMr8zZCYkwbOxkSBjbJtRjVVAFLsn4fF4lJX0DVeQJI/Q6EoTi2cKfHQ==';
const RUST_DELIVERY_KEY = Buffer.alloc(32, 0x11).toString('base64url');
const RUST_JOB_ID = 'ab'.repeat(16);

const MP4_BYTES = Buffer.from([
  0x00, 0x00, 0x00, 0x14, 0x66, 0x74, 0x79, 0x70,
  0x69, 0x73, 0x6f, 0x6d, 0x00, 0x00, 0x02, 0x00,
  0x69, 0x73, 0x6f, 0x6d,
]);
const MP4_SHA256 = createHash('sha256').update(MP4_BYTES).digest('hex');
const PNG_BYTES = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC',
  'base64',
);
const PNG_SHA256 = createHash('sha256').update(PNG_BYTES).digest('hex');

function sealNodeArtifact(params: {
  jobId: string;
  kind: 'video' | 'image';
  mimeType: string;
  rawMedia: Buffer;
  result: Record<string, unknown>;
  deliveryKeyB64u: string;
  overrideAuthHex?: string;
}) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const pubHex = params.overrideAuthHex ?? spki.subarray(spki.length - 32).toString('hex');
  const mediaDigest = createHash('sha256').update(params.rawMedia).digest();
  const meta = {
    protocol: DURABLE_JOB_PROTOCOL,
    job_id: params.jobId,
    kind: params.kind,
    result: params.result,
    media_mime_type: params.mimeType,
    media_length: params.rawMedia.length,
    media_sha256: mediaDigest.toString('hex'),
    gateway_authorization_key: pubHex,
    created_at: 1765000000,
  };
  const metaBytes = Buffer.from(JSON.stringify(meta));
  const sigInput = Buffer.concat([
    Buffer.from('axiom-durable-job-result-v1\0'),
    createHash('sha256').update(metaBytes).digest(),
    mediaDigest,
  ]);
  const sig = sign(null, sigInput, privateKey);
  const metaLen = Buffer.alloc(4);
  metaLen.writeUInt32BE(metaBytes.length, 0);
  const plaintext = Buffer.concat([metaLen, metaBytes, sig, params.rawMedia]);
  const key = Buffer.from(params.deliveryKeyB64u.replaceAll('-', '+').replaceAll('_', '/') + '=', 'base64');
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(Buffer.from(`axiom-durable-job-v1\0${params.jobId}\0${params.kind}\0${pubHex}`));
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  const ciphertext = Buffer.concat([Buffer.from('AXDJ'), Buffer.from([1]), nonce, encrypted]);
  return {
    ciphertext: new Uint8Array(ciphertext),
    sha256: createHash('sha256').update(ciphertext).digest('hex'),
    authKeyHex: spki.subarray(spki.length - 32).toString('hex'),
  };
}

test('Rust-sealed durable video drop-box vector decrypts, verifies Ed25519 signature, and binds MP4', async () => {
  const ciphertext = new Uint8Array(Buffer.from(RUST_B64, 'base64'));
  const video = await openDurableVideoArtifact({
    ciphertext,
    expectedSha256: RUST_SHA256,
    jobId: RUST_JOB_ID,
    kind: 'video',
    deliveryKeyBase64Url: RUST_DELIVERY_KEY,
    expectedGatewayAuthKey: RUST_AUTH_KEY,
    expectedSourceImageIds: ['img_' + '1'.repeat(32)],
  });
  assert.equal(video.data, MP4_BYTES.toString('base64'));
  assert.equal(video.sha256, MP4_SHA256);
  assert.equal(video.request_id, RUST_JOB_ID);
  assert.equal(video.width, 768);
  assert.equal(video.frames, 124);
  assert.equal(video.usage.settled, true);
});

test('durable drop-box verification rejects tampering, wrong keys, unverified or invalid billing, and container substitution', async () => {
  const rustCipher = new Uint8Array(Buffer.from(RUST_B64, 'base64'));
  await assert.rejects(openDurableVideoArtifact({
    ciphertext: rustCipher, expectedSha256: '0'.repeat(64), jobId: RUST_JOB_ID, kind: 'video',
    deliveryKeyBase64Url: RUST_DELIVERY_KEY, expectedGatewayAuthKey: RUST_AUTH_KEY,
  }), /digest mismatch/);
  await assert.rejects(openDurableVideoArtifact({
    ciphertext: rustCipher, expectedSha256: RUST_SHA256, jobId: RUST_JOB_ID, kind: 'video',
    deliveryKeyBase64Url: generateDurableDeliveryKey(), expectedGatewayAuthKey: RUST_AUTH_KEY,
  }));
  await assert.rejects(openDurableVideoArtifact({
    ciphertext: rustCipher, expectedSha256: RUST_SHA256, jobId: 'cd'.repeat(16), kind: 'video',
    deliveryKeyBase64Url: RUST_DELIVERY_KEY, expectedGatewayAuthKey: RUST_AUTH_KEY,
  }));
  await assert.rejects(openDurableVideoArtifact({
    ciphertext: rustCipher, expectedSha256: RUST_SHA256, jobId: RUST_JOB_ID, kind: 'video',
    deliveryKeyBase64Url: RUST_DELIVERY_KEY, expectedGatewayAuthKey: '00'.repeat(32),
  }));
  const corrupted = new Uint8Array(rustCipher);
  corrupted[corrupted.length - 1]! ^= 1;
  await assert.rejects(openDurableVideoArtifact({
    ciphertext: corrupted,
    expectedSha256: createHash('sha256').update(corrupted).digest('hex'),
    jobId: RUST_JOB_ID,
    kind: 'video',
    deliveryKeyBase64Url: RUST_DELIVERY_KEY,
    expectedGatewayAuthKey: RUST_AUTH_KEY,
  }));

  // Valid outer AES-GCM + Ed25519 signature, but unverified response or invalid settled type must still fail.
  const deliveryKey = generateDurableDeliveryKey();
  const jobId = 'de'.repeat(16);
  const reqId = 'fe'.repeat(16);
  const unverified = sealNodeArtifact({
    jobId, kind: 'video', mimeType: 'video/mp4', rawMedia: MP4_BYTES, deliveryKeyB64u: deliveryKey,
    result: {
      upstream_response_verified: true,
      video: {
        requestId: reqId, mimeType: 'video/mp4', width: 768, height: 768, frames: 124, fps: 24, seed: 1,
        sha256: MP4_SHA256, sourceImageIds: ['img_' + '2'.repeat(32)],
        evidence: { state: 'verified' }, usage: { requestId: reqId, responseVerified: false, settled: true },
      },
    },
  });
  await assert.rejects(openDurableVideoArtifact({
    ciphertext: unverified.ciphertext, expectedSha256: unverified.sha256, jobId, kind: 'video',
    deliveryKeyBase64Url: deliveryKey, expectedGatewayAuthKey: unverified.authKeyHex,
  }), /binding failed/);

  const badSettled = sealNodeArtifact({
    jobId, kind: 'video', mimeType: 'video/mp4', rawMedia: MP4_BYTES, deliveryKeyB64u: deliveryKey,
    result: {
      upstream_response_verified: true,
      video: {
        requestId: reqId, mimeType: 'video/mp4', width: 768, height: 768, frames: 124, fps: 24, seed: 1,
        sha256: MP4_SHA256, sourceImageIds: ['img_' + '2'.repeat(32)],
        evidence: { state: 'verified' }, usage: { requestId: reqId, responseVerified: true, settled: 'yes' },
      },
    },
  });
  await assert.rejects(openDurableVideoArtifact({
    ciphertext: badSettled.ciphertext, expectedSha256: badSettled.sha256, jobId, kind: 'video',
    deliveryKeyBase64Url: deliveryKey, expectedGatewayAuthKey: badSettled.authKeyHex,
  }), /binding failed/);

  // Verified video with background receipt settlement retry (settled: false) is still delivered cleanly.
  const retryingSettlement = sealNodeArtifact({
    jobId, kind: 'video', mimeType: 'video/mp4', rawMedia: MP4_BYTES, deliveryKeyB64u: deliveryKey,
    result: {
      upstream_response_verified: true,
      video: {
        requestId: reqId, mimeType: 'video/mp4', width: 768, height: 768, frames: 124, fps: 24, seed: 1,
        sha256: MP4_SHA256, sourceImageIds: ['img_' + '2'.repeat(32)],
        evidence: { state: 'verified' }, usage: { requestId: reqId, responseVerified: true, settled: false },
      },
    },
  });
  const openedRetrying = await openDurableVideoArtifact({
    ciphertext: retryingSettlement.ciphertext, expectedSha256: retryingSettlement.sha256, jobId, kind: 'video',
    deliveryKeyBase64Url: deliveryKey, expectedGatewayAuthKey: retryingSettlement.authKeyHex,
    expectedSourceImageIds: ['img_' + '2'.repeat(32)],
  });
  assert.equal(openedRetrying.usage.settled, false);

  // Valid PNG durable image succeeds, while mismatched source list rejects.
  const imgJobId = 'bc'.repeat(16);
  const imgSealed = sealNodeArtifact({
    jobId: imgJobId, kind: 'image', mimeType: 'image/png', rawMedia: PNG_BYTES, deliveryKeyB64u: deliveryKey,
    result: {
      upstream_response_verified: true,
      image: {
        requestId: reqId, mimeType: 'image/png', width: 1, height: 1, sha256: PNG_SHA256,
        sourceImageIds: ['ref-1'], evidence: { state: 'verified' },
        usage: { requestId: reqId, responseVerified: true, settled: true },
      },
    },
  });
  const openedImg = await openDurableImageArtifact({
    ciphertext: imgSealed.ciphertext, expectedSha256: imgSealed.sha256, jobId: imgJobId, kind: 'image',
    deliveryKeyBase64Url: deliveryKey, expectedGatewayAuthKey: imgSealed.authKeyHex, expectedSourceImageIds: ['ref-1'],
  });
  assert.equal(openedImg.data, PNG_BYTES.toString('base64'));
  await assert.rejects(openDurableImageArtifact({
    ciphertext: imgSealed.ciphertext, expectedSha256: imgSealed.sha256, jobId: imgJobId, kind: 'image',
    deliveryKeyBase64Url: deliveryKey, expectedGatewayAuthKey: imgSealed.authKeyHex, expectedSourceImageIds: ['wrong'],
  }));
});

const frameLine = (requestId: string, sequence: number, kind: string, data: unknown) =>
  JSON.stringify({ protocol: PROTOCOL, request_id: requestId, sequence, kind, data }) + '\n';
const completeBody = (requestId: string, lines: string[], result: unknown) => {
  const prefix = lines.join('');
  return prefix + frameLine(requestId, lines.length, 'terminal', {
    success: true,
    transcript_sha256: createHash('sha256').update(prefix).digest('hex'),
    result,
  });
};

async function mediaFixture(handler: (operation: Record<string, unknown>) => Promise<Response>, durableJobs = true, longImageQueue = false) {
  const key = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const publicKey = await crypto.subtle.exportKey('jwk', key.publicKey);
  const client = Object.assign(Object.create(GatewayClient.prototype), {
    options: { gatewayOrigin: 'https://gateway.invalid' },
    proof: { policy_expires_at: Date.now() / 1000 + 600, evidence_expires_at: Date.now() / 1000 + 600, encryption_key: 'a'.repeat(64) },
    expires: Date.now() / 1000 + (longImageQueue ? 900 : 600), session: 'fixture', key: key.privateKey, publicKey,
    resumable: true, durableJobs, longImageQueue,
    lifecycle: { enter: () => () => {}, acknowledge: () => {}, retain: () => () => {} },
    transport: { request: async (_url: string, init: RequestInit) => handler(JSON.parse(JSON.parse(init.body as string).payload)) },
  }) as GatewayClient;
  client.videoSession = async () => client;
  client.imageSession = async () => client;
  return client;
}

for (const [label, kind, queued, timeout] of [
  ['queued image', 'image', true, 2_050_000],
  ['ordinary image', 'image', false, 610_000],
  ['queued video', 'video', true, 4_510_000],
  ['ordinary video', 'video', false, 850_000],
] as const) {
  test(label + ' recovery keeps the original deadline and sends only the resume target', async t => {
    const id = '12'.repeat(16);
    const calls: Record<string, unknown>[] = [];
    const client = await mediaFixture(async operation => {
      calls.push(operation);
      const body = calls.length === 1
        ? frameLine(id, 0, kind + '_progress', { stage: 'generating', percent: 10 })
        : completeBody(id, [], { done: true });
      return new Response(body, { headers: { 'ehbp-response-nonce': 'a'.repeat(64) } });
    }, true, kind === 'image' && queued);
    const deadlines = t.mock.method(AbortSignal, 'timeout');
    const result = await client.rpc(kind === 'image'
      ? { op: 'image', model: 'test', prompt: 'landscape' }
      : { op: 'video', model: 'test', prompt: 'landscape', references: [], aspect_ratio: '1:1', video_queue: queued },
    undefined, { requestId: id });
    assert.deepEqual(result, { done: true });
    assert.equal(calls.length, 2);
    const [initial, resume] = calls;
    assert.ok(initial && resume);
    assert.equal(initial.op, kind);
    assert.equal(initial.request_id, id);
    if (kind === 'image') assert.equal(initial.image_queue, queued ? true : undefined);
    else assert.equal(initial.video_queue, queued);
    assert.notEqual(resume.request_id, id);
    assert.deepEqual(resume, { request_id: resume.request_id, op: 'resume', target_request_id: id });
    assert.deepEqual(deadlines.mock.calls.map(call => call.arguments[0]), [timeout]);
  });
}

test('Layer 1 resumes video & image streams across mid-chunk interruptions without cancelling durable work', async () => {
  const jobId = '12'.repeat(16);
  const reqId = '34'.repeat(16);
  const ops: string[] = [];
  const mp4B64 = MP4_BYTES.toString('base64');
  const half = Math.floor(mp4B64.length / 2 / 4) * 4;
  const videoResult = {
    upstream_response_verified: true,
    video_data_length: mp4B64.length,
    video: {
      requestId: reqId, mimeType: 'video/mp4', width: 768, height: 768, frames: 124, fps: 24, seed: 7,
      sha256: MP4_SHA256, sourceImageIds: ['ref-a'],
      evidence: { state: 'verified' }, usage: { requestId: reqId, responseVerified: true, settled: true },
    },
  };
  let attempt = 0;
  const client = await mediaFixture(async operation => {
    ops.push(String(operation.op));
    if (operation.op === 'upload_begin') return new Response(completeBody(String(operation.request_id), [], { upload_id: '56'.repeat(16) }), { headers: { 'ehbp-response-nonce': 'a'.repeat(64) } });
    if (operation.op === 'upload_chunk') return new Response(completeBody(String(operation.request_id), [], { stored: true }), { headers: { 'ehbp-response-nonce': 'a'.repeat(64) } });
    attempt++;
    if (attempt === 1) {
      // Interrupted right after delivering only the first half chunk!
      const partial = frameLine(jobId, 0, 'video_progress', { stage: 'generating', percent: 50 })
        + frameLine(jobId, 1, 'video_chunk', { offset: 0, data: mp4B64.slice(0, half) });
      return new Response(partial, { headers: { 'ehbp-response-nonce': 'a'.repeat(64) } });
    }
    const resumed = [
      frameLine(jobId, 0, 'video_chunk', { offset: 0, data: mp4B64 }),
    ];
    return new Response(completeBody(jobId, resumed, videoResult), { headers: { 'ehbp-response-nonce': 'a'.repeat(64) } });
  });

  const video = await requestVideo(client, {
    model: 'near:test', prompt: 'test <Picture 1>',
    references: [{ id: 'ref-a', bytes: new Uint8Array(PNG_BYTES), mimeType: 'image/png' }],
    requestId: jobId,
    delivery: { jobToken: 'axj_' + 'A'.repeat(43), deliveryKeyBase64Url: generateDurableDeliveryKey() },
  });
  assert.equal(video.data, mp4B64);
  assert.equal(ops.filter(o => o === 'video').length, 1);
  assert.equal(ops.filter(o => o === 'resume').length, 1);
  assert.equal(ops.includes('cancel'), false);
});

test('durable mode never cancels on persistent disconnect or durable_dropbox_ready, but cancels on explicit abort', async () => {
  const jobId = '78'.repeat(16);
  const ops: string[] = [];
  const client = await mediaFixture(async operation => {
    ops.push(String(operation.op));
    if (operation.op === 'cancel') return new Response(completeBody(String(operation.request_id), [], { cancelled: true }), { headers: { 'ehbp-response-nonce': 'a'.repeat(64) } });
    if (operation.op === 'resume') {
      return new Response(completeBody(jobId, [], { durable_dropbox_ready: true, job_id: jobId }), { headers: { 'ehbp-response-nonce': 'a'.repeat(64) } });
    }
    // Initial image stream cuts before completion.
    return new Response(frameLine(jobId, 0, 'image_progress', { stage: 'generating', percent: 10 }), { headers: { 'ehbp-response-nonce': 'a'.repeat(64) } });
  });

  await assert.rejects(
    requestImage(client, {
      model: 'm', prompt: 'sunset', requestId: jobId,
      delivery: { jobToken: 'axj_' + 'B'.repeat(43), deliveryKeyBase64Url: generateDurableDeliveryKey() },
    }),
    (err: unknown) => err instanceof GatewayDurableResultReadyError && err.jobId === jobId,
  );
  assert.equal(ops.includes('cancel'), false);

  // Explicit abort in durable mode MUST still send op: 'cancel'!
  const abortOps: string[] = [];
  const controller = new AbortController();
  const abortClient = await mediaFixture(async operation => {
    abortOps.push(String(operation.op));
    if (operation.op === 'image') {
      controller.abort(new Error('User stopped'));
      return new Response(frameLine(jobId, 0, 'image_progress', { stage: 'generating', percent: 10 }), { headers: { 'ehbp-response-nonce': 'a'.repeat(64) } });
    }
    return new Response(completeBody(String(operation.request_id), [], { cancelled: true }), { headers: { 'ehbp-response-nonce': 'a'.repeat(64) } });
  });
  await assert.rejects(requestImage(abortClient, {
    model: 'm', prompt: 'sunset', requestId: jobId,
    delivery: { jobToken: 'axj_' + 'C'.repeat(43), deliveryKeyBase64Url: generateDurableDeliveryKey() },
  }, undefined, controller.signal));
  assert.equal(abortOps.includes('cancel'), true);
});

test('durable image and video distinguish reference upload failure from an interrupted generation', async () => {
  const options = {
    model: 'm', prompt: 'sunset',
    references: [{ id: 'ref', mimeType: 'image/png' as const, bytes: new Uint8Array([1]) }],
    delivery: { jobToken: 'axj_' + 'C'.repeat(43), deliveryKeyBase64Url: generateDurableDeliveryKey() },
  };
  for (const request of [requestImage, requestVideo]) {
    const failure = new GatewayStreamInterruptedError();
    const client = {
      imageSession: async () => client,
      videoSession: async () => client,
      retain: () => () => {},
      upload: async () => { throw failure; },
      rpc: async ({ op }: { op: string }, _frame: unknown, options?: { onDispatch?: () => void }) => {
        if (op === 'upload_abort') return;
        options?.onDispatch?.();
        throw failure;
      },
    } as unknown as GatewayClient;
    await assert.rejects(request(client, options),
      error => error instanceof GatewayMediaPreparationError && error.cause === failure);
    client.upload = async () => '1'.repeat(32);
    await assert.rejects(request(client, options), error => error === failure);
  }
});

for (const kind of ['image', 'video'] as const) {
  const request = kind === 'image' ? requestImage : requestVideo;
  const jobId = '5a'.repeat(16);
  const reply = (body: string) => new Response(body, { headers: { 'ehbp-response-nonce': 'a'.repeat(64) } });
  const refusal = () => reply(JSON.stringify({ success: false, code: 'authorization_failed' }) + '\n');
  const options = (events: string[], onDispatch = () => { events.push('dispatch'); }) => ({
    model: 'm', prompt: 'sunset', requestId: jobId,
    references: [{ id: 'ref', mimeType: 'image/png' as const, bytes: new Uint8Array(PNG_BYTES) }],
    delivery: { jobToken: 'axj_' + 'C'.repeat(43), deliveryKeyBase64Url: generateDurableDeliveryKey() },
    onDispatch,
  });
  /** Uploads succeed; `generate` answers the generation request and any resume. */
  const fixture = (events: string[], generate: (op: string) => Response | Promise<Response>) => mediaFixture(async operation => {
    const op = String(operation.op);
    events.push(op);
    if (op === kind || op === 'resume') return generate(op);
    return reply(completeBody(String(operation.request_id), [], { upload_id: '1'.repeat(32) }));
  });
  const notStarted = (error: unknown) => error instanceof GatewayMediaPreparationError;

  test(`${kind} reports dispatch once, after its uploads and before the request`, async () => {
    const events: string[] = [];
    const client = await fixture(events, op => op === kind
      ? reply(frameLine(jobId, 0, kind + '_progress', { stage: 'generating', percent: 10 }))
      : reply(completeBody(jobId, [], { durable_dropbox_ready: true, job_id: jobId })));
    await assert.rejects(request(client, options(events)), GatewayDurableResultReadyError);
    assert.equal(events[0], 'upload_begin');
    assert.deepEqual(events.slice(-3), ['dispatch', kind, 'resume']);
    assert.equal(events.filter(event => event === 'dispatch').length, 1);
  });

  test(`${kind} never started when its session ended before the request was sent`, async () => {
    const events: string[] = [];
    const client = await fixture(events, () => { throw new Error('Must not be sent'); });
    client.upload = async () => { Object.assign(client, { expires: 0 }); return '1'.repeat(32); };
    client.invalidateLifecycle = () => {};
    await assert.rejects(request(client, options(events)),
      error => notStarted(error) && ((error as Error).cause as GatewaySessionError).code === 'session_expired');
    assert.deepEqual(events, []);
  });

  test(`${kind} never started when the gateway refuses its session, except while reattaching`, async () => {
    const events: string[] = [];
    const first = await fixture(events, refusal);
    first.invalidateLifecycle = () => {};
    await assert.rejects(request(first, options(events)), error => notStarted(error) && (error as Error).cause instanceof GatewaySessionError);
    assert.ok(!events.includes('resume') && !events.includes('cancel'));

    const later = await fixture([], op => op === kind
      ? reply(frameLine(jobId, 0, kind + '_progress', { stage: 'generating', percent: 10 })) : refusal());
    later.invalidateLifecycle = () => {};
    await assert.rejects(request(later, options([])), error => error instanceof GatewaySessionError);
  });

  test(`${kind} keeps an unanswered request uncertain`, async () => {
    const failure = new GatewayStreamInterruptedError({ reachedServer: false });
    const client = await fixture([], () => { throw failure; });
    await assert.rejects(request(client, options([])), error => error === failure);
  });

  test(`${kind} is not sent when the dispatch hook throws`, async () => {
    const events: string[] = [];
    const client = await fixture(events, () => { throw new Error('Must not be sent'); });
    const stop = new Error('Account changed');
    await assert.rejects(request(client, options(events, () => { throw stop; })), error => notStarted(error) && (error as Error).cause === stop);
    assert.ok(!events.includes(kind));
    assert.equal(events.at(-1), 'upload_abort');
  });
}

test('unsupported durable delivery closes temporary sessions exactly once and leaves the original open', async () => {
  for (const request of [requestImage, requestVideo]) {
    for (const temporary of [true, false]) {
      let closes = 0;
      const session = { durableJobs: false, close: async () => { closes++; } } as unknown as GatewayClient;
      const client = temporary ? {} as GatewayClient : session;
      client.imageSession = client.videoSession = async () => session;
      await assert.rejects(request(client, {
        model: 'm', prompt: 'test', references: [{ id: 'a', bytes: PNG_BYTES, mimeType: 'image/png' }],
        delivery: { jobToken: 'axj_' + 'C'.repeat(43), deliveryKeyBase64Url: generateDurableDeliveryKey() },
      }), error => error instanceof GatewayMediaPreparationError && String(error.cause).includes('does not support'));
      assert.equal(closes, temporary ? 1 : 0);
    }
  }
});

for (const kind of ['image', 'video'] as const) {
  test('caller cancellation stops queued ' + kind + ' during replay backoff', async t => {
    const id = '23'.repeat(16);
    const controller = new AbortController();
    const calls: string[] = [];
    const client = await mediaFixture(async operation => {
      calls.push(String(operation.op));
      return new Response(frameLine(id, 0, kind + '_progress', { stage: 'queued', percent: 0 }),
        { headers: { 'ehbp-response-nonce': 'a'.repeat(64) } });
    }, true, true);
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const task = client.rpc(kind === 'image'
      ? { op: 'image', model: 'm', prompt: 'test' }
      : { op: 'video', model: 'm', prompt: 'test', references: [], video_queue: true },
      undefined, { requestId: id, signal: controller.signal, onRecovery: () => {
        queueMicrotask(() => { t.mock.timers.tick(500); controller.abort(); });
      } });
    await assert.rejects(task, { name: 'AbortError' });
    t.mock.timers.tick(4_510_000);
    assert.deepEqual(calls, [kind]);
  });
}
