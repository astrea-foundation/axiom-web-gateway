import assert from 'node:assert/strict';
import { test } from 'node:test';
import { GatewayClient } from '../src/index.js';
import { sha256 } from '@noble/hashes/sha2.js';

import { binaryEnvelope, chunkBytes, chunkPayload, ImageHandles, parseUpload } from '../src/uploads.js';
import { bytesToHex } from '@noble/hashes/utils.js';

// Unit tests for chunk construction only. Actual RPCs always verify fresh TEE
// evidence and use EHBP; this port never opens an inference listener.
test('upload chunks preserve original bytes and bind the eventual request', async () => {
  const operations: any[] = [];
  const client = Object.create(GatewayClient.prototype) as GatewayClient;
  client.retain = () => () => {};
  client.rpc = async operation => { operations.push(operation); return operation.op === 'upload_begin' ? { upload_id: 'ab'.repeat(16) } : {}; };
  const bytes = crypto.getRandomValues(new Uint8Array(64000));
  const original = new Uint8Array(1048577); for (let i = 0; i < original.length; i++) original[i] = bytes[i % bytes.length]!;
  const result = await client.upload({ bytes: original, targetRequestId: 'cd'.repeat(16), model: 'tinfoil-model', kind: 'file', name: 'original.pdf', mimeType: 'application/pdf' });
  assert.equal(result, 'ab'.repeat(16));
  assert.equal(operations[0].upload.target_request_id, 'cd'.repeat(16));
  assert.equal(operations[0].upload.model, 'tinfoil-model');
  assert.equal(operations[0].upload.sha256, Buffer.from(sha256(original)).toString('hex'));
  const chunks = operations.slice(1); let offset = 0;
  for (const chunk of chunks) {
    assert.equal(chunk.offset, offset);
    const decoded = Buffer.from(chunk.data, 'base64');
    assert(decoded.length <= 256 * 1024);
    assert.deepEqual(decoded, Buffer.from(original.subarray(offset, offset + decoded.length)));
    offset += decoded.length; assert.equal(chunk.final_chunk, offset === original.length);
  }
  assert.equal(offset, original.length);
});
test('failed chunks discard session-owned handles and oversized files never dispatch', async () => {
  const operations: any[] = [], client = Object.create(GatewayClient.prototype) as GatewayClient;
  client.retain = () => () => {};
  client.rpc = async operation => { operations.push(operation); if (operation.op === 'upload_chunk') throw new Error('Interrupted'); return { upload_id: 'ab'.repeat(16) }; };
  const input = { bytes: new Uint8Array([1]), targetRequestId: 'cd'.repeat(16), model: 'model', kind: 'file' as const, name: 'file.txt', mimeType: 'text/plain' };
  await assert.rejects(client.upload(input), /Interrupted/);
  assert.deepEqual(operations.at(-1), { op: 'upload_abort', target_request_id: input.targetRequestId });
  const before = operations.length;
  await assert.rejects(client.upload({ ...input, bytes: new Uint8Array(10 * 1024 * 1024 + 1) }), /exceeds limit/);
  assert.equal(operations.length, before);
});
test('upload cleanup has a separate short deadline even when the upload signal is cancelled', async () => {
  const client = Object.create(GatewayClient.prototype) as GatewayClient;
  const controller = new AbortController();
  let cleanupSignal: AbortSignal | undefined;
  client.retain = () => () => {};
  client.rpc = async (operation, _frame, options) => {
    if (operation.op === 'upload_begin') return { upload_id: 'ab'.repeat(16) };
    if (operation.op === 'upload_chunk') { controller.abort(); throw new Error('Upload stopped'); }
    cleanupSignal = options?.signal;
    return {};
  };
  await assert.rejects(client.upload({ bytes: new Uint8Array([1]), targetRequestId: 'cd'.repeat(16), model: 'model', kind: 'file', name: 'test.txt', mimeType: 'text/plain' }, controller.signal), /Upload stopped/);
  assert(cleanupSignal, 'cleanup must not inherit the ten-minute RPC deadline');
  assert.notEqual(cleanupSignal, controller.signal);
  assert.equal(cleanupSignal.aborted, false, 'cleanup needs authority after local cancellation');
});

function binaryClient() {
  const client: GatewayClient = Object.create(GatewayClient.prototype);
  const handles = new ImageHandles();
  Object.assign(client, { uploadFeatures: {binary: true, reuse: true, previews: true}, imageHandles: handles });
  client.retain = () => () => {};
  return {client, handles};
}

const chatImage = {
  targetRequestId: 'cd'.repeat(16), model: 'vision', kind: 'image' as const, name: 'example.png',
  mimeType: 'image/png', bytes: new Uint8Array(chunkBytes + 7).fill(237), reuseImage: true,
};
const handle = 'ab'.repeat(16);
test('binary chunks preserve byte offsets and digests without the Base64 expansion', async () => {
  const {client} = binaryClient();
  let offset = 0;
  let count = 0;
  client.rpc = async op => {
    if (op.op === 'upload_begin') {
      assert.equal(op.reuse_image, true);
      assert.equal(op.upload.sha256, bytesToHex(sha256(chatImage.bytes)));
      return { upload_id: 'cd'.repeat(16), image_handle: handle, reused: false };
    }
    assert.equal(op.op, 'upload_binary');
    assert.equal(op.offset, offset);
    const payload = chunkPayload('11'.repeat(16), op);
    const header = JSON.stringify({payload, proof: 'fixture'});
    const frame = binaryEnvelope(header, op.bytes);
    const size = new DataView(frame.buffer).getUint32(8);
    assert.equal(new TextDecoder().decode(frame.subarray(0,8)), 'AXUPLD01');
    assert.equal(new TextDecoder().decode(frame.subarray(12,12+size)), header);
    const tail = frame.subarray(12+size);
    assert.deepEqual(tail, chatImage.bytes.subarray(offset,offset+chunkBytes));
    assert.equal(JSON.parse(payload).chunk_sha256, bytesToHex(sha256(tail)));
    assert(frame.length < chunkBytes + 512);
    offset += tail.length;
    count++;
    assert.equal(op.final_chunk, offset === chatImage.bytes.length);
    return {stored:true};
  };
  await client.upload(chatImage);
  assert.equal(offset, chatImage.bytes.length);
  assert.equal(count, 2);
});

test('same-session reuse binds a new upload before inference and refreshes evicted handles in place', async () => {
  const {client} = binaryClient();
  const nextHandle = 'fe'.repeat(16);
  const offered: Array<string | undefined> = [];
  let chunks = 0;
  client.rpc = async op => {
    if (op.op === 'upload_begin') {
      offered.push(op.image_handle);
      return {upload_id: String(offered.length).repeat(32), reused: offered.length === 2,
        image_handle: offered.length > 2 ? nextHandle : handle};
    }
    assert.equal(op.op, 'upload_binary');
    chunks++;
    return {stored:true};
  };
  assert.equal(await client.upload(chatImage), '1'.repeat(32));
  assert.equal(await client.upload({...chatImage,targetRequestId:'ab'.repeat(16)}), '2'.repeat(32));
  assert.equal(chunks, 2);
  await client.upload(chatImage);
  assert.equal(chunks, 4);
  await client.upload(chatImage);
  await client.upload({...chatImage, model:'different'});
  await client.upload({...chatImage, bytes:new Uint8Array([1])});
  assert.deepEqual(offered, [undefined,handle,handle,nextHandle,undefined,undefined]);
});

test('cache admission requires a confirmed handle and never applies to generation references', async () => {
  assert.throws(() => parseUpload({upload_id:handle,image_handle:handle,reused:true},true,undefined));
  const {client} = binaryClient();
  client.rpc = async op => {
    if (op.op === 'upload_begin') {
      assert.equal(op.reuse_image, undefined);
      return {upload_id:handle};
    }
    assert.equal(op.op, 'upload_binary');
    return {stored:true};
  };
  await client.upload({...chatImage,reuseImage:false});
  const cache = new ImageHandles();
  for(let i=0;i<17;i++) cache.remember(String(i),handle);
  assert.equal(cache.get('0'),undefined);
  cache.clear();
  assert.equal(cache.get('16'),undefined);
});

test('cancelled binary upload clears the request and does not remember an unfinished image',async () => {
  const {client} = binaryClient();
  const controller = new AbortController();
  const operations:string[] = [];
  client.rpc = async op => {
    operations.push(op.op);
    if (op.op === 'upload_begin') {
      assert.equal(op.image_handle,undefined);
      return {upload_id:'cd'.repeat(16),image_handle:handle,reused:false};
    }
    if(op.op==='upload_binary') controller.abort();
    return {};
  };
  await assert.rejects(client.upload(chatImage,controller.signal), /abort/i);
  assert.deepEqual(operations,['upload_begin','upload_binary','upload_abort']);
  await client.upload(chatImage);
});

test('the client signs the exact chunk digest and sends only the binary tail to its EHBP transport', async () => {
  const {client} = binaryClient();
  const keys = await crypto.subtle.generateKey({name:'ECDSA', namedCurve:'P-256'}, false, ['sign','verify']);
  const publicKey = await crypto.subtle.exportKey('jwk',keys.publicKey);
  const { jwtVerify } = await import('jose');
  const { PROTOCOL } = await import('../src/frames.js');
  let received = 0;
  const expiry = Date.now()/1000 + 600;
  Object.assign(client, {
    proof: {policy_expires_at:expiry,evidence_expires_at:expiry,encryption_key:'a'.repeat(64)},
    options:{gatewayOrigin:'https://gateway.invalid'},key:keys.privateKey,publicKey,expires:expiry,session:'fixture',
    lifecycle:{enter:()=>()=>{},acknowledge:()=>{}},
    transport:{request: async (_url:string, init:RequestInit) => {
      const body = init.body;
      assert(typeof body==='string' || body instanceof Uint8Array);
      const start = typeof body==='string' ? 0 : 12 + new DataView(body.buffer).getUint32(8);
      const envelope = JSON.parse(typeof body==='string' ? body : new TextDecoder().decode(body.subarray(12,start)));
      const {payload} = await jwtVerify(envelope.proof, keys.publicKey);
      assert.equal(payload.request_digest,bytesToHex(sha256(new TextEncoder().encode(envelope.payload))));
      const op = JSON.parse(envelope.payload);
      if (body instanceof Uint8Array) {
        assert.equal(op.op,'upload_binary');
        assert(!('bytes' in op) && !('data' in op));
        assert.equal(op.chunk_sha256,bytesToHex(sha256(body.subarray(start))));
        assert.equal(op.offset,received);
        received += body.length-start;
      } else assert.equal(op.op,'upload_begin');
      const result = op.op==='upload_begin' ? {upload_id:'cd'.repeat(16),image_handle:handle,reused:false} : {stored:true};
      const data = {success:true, transcript_sha256:bytesToHex(sha256(new Uint8Array())),result};
      return new Response(JSON.stringify({protocol:PROTOCOL, request_id:op.request_id,sequence:0,kind:'terminal',data})+'\n',
        {headers:{'ehbp-response-nonce':'d'.repeat(64)}});
    }},
  });
  await client.upload(chatImage);
  assert.equal(received,chatImage.bytes.length);
});

test('active turn sizing and image reuse are independent session features', () => {
  const client: GatewayClient = Object.create(GatewayClient.prototype);
  assert.equal(client.activeImageTurns, false);
  assert.equal(client.reusesImages, false);
  Object.assign(client, { uploadFeatures: { activeTurns: true, reuse: false } });
  assert.equal(client.activeImageTurns, true);
  assert.equal(client.reusesImages, false);
  Object.assign(client, { uploadFeatures: { previews: true, reuse: true } });
  assert.equal(client.activeImageTurns, false);
  assert.equal(client.reusesImages, true);
});
