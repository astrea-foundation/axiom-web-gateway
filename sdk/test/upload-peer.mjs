// The local Rust fixture owns the in-memory upload store. No gateway listener
// or live account grant is needed to exercise the upload wire format.
import assert from 'node:assert/strict';
import { createInterface } from 'node:readline';
import { Identity } from 'ehbp';
import { GatewayClient } from '../dist/index.js';
import { GatewayTransport } from '../dist/transport.js';
import { ImageHandles, binaryEnvelope, chunkPayload } from '../dist/uploads.js';

const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const photo = Buffer.from((await lines.next()).value, 'base64');
const identity = await Identity.fromPublicKeyHex(process.argv[2]);
const transport = new GatewayTransport(identity, 'https://fixture.invalid');
globalThis.fetch = async (request) => {
  const body = Buffer.from(await request.arrayBuffer()).toString('hex');
  console.log(JSON.stringify({ body, encapsulated: request.headers.get('axiom-encapsulated-key') }));
  const sealed = JSON.parse((await lines.next()).value);
  return new Response(Buffer.from(sealed.body, 'hex'), { headers: { 'axiom-response-nonce': sealed.nonce } });
};
const client = Object.create(GatewayClient.prototype);
const features = { binary: true, reuse: true, previews: true, activeTurns: true };
const cancellation = new AbortController();
let sequence = 16;
let transferred = 0;
Object.assign(client, {
  uploadFeatures: features,
  imageHandles: new ImageHandles(),
  retain: () => () => {},
  async rpc(op, _frame, options) {
    const id = options?.requestId ?? (++sequence).toString(16).padStart(32, '0');
    const binary = op.op === 'upload_binary';
    const payload = binary ? chunkPayload(id, op) : JSON.stringify({ request_id: id, ...op });
    const envelope = JSON.stringify({
      protocol: 'axiom-gateway-v2',
      session_id: 'fixture',
      proof: 'fixture',
      payload,
    });
    const body = binary ? binaryEnvelope(envelope, op.bytes) : envelope;
    const response = await transport.request('https://fixture.invalid/v1/rpc', {
      method: 'POST',
      body,
      credentials: 'omit',
    });
    const data = await response.json();
    if (binary) {
      transferred += op.bytes.length;
      if (options?.signal === cancellation.signal) cancellation.abort();
    }
    return data;
  },
});
const image = { kind: 'image', name: 'fixture.png', bytes: photo, mimeType: 'image/png', model: 'near:vision' };
for (let turn = 1; turn <= 4; turn++) {
  if (turn === 4) Object.assign(features, { binary: false, reuse: false, previews: false, activeTurns: false });
  const requestId = String(turn).repeat(32);
  const before = transferred;
  const upload_id = await client.upload({ ...image, targetRequestId: requestId, reuseImage: true });
  assert.equal(transferred - before, turn === 1 || turn === 3 ? photo.length : 0);
  const messages = [{ role: 'user', content: 'Public fixture' }];
  if (turn === 2) messages.push({ role: 'user', content: 'Compare' });
  const result = await client.rpc(
    {
      op: 'infer',
      request: { model: image.model, messages, stream: true, max_tokens: 128 },
      uploads: [{ upload_id, message_index: 0, ...(turn === 2 && { preview_rank: 0 }) }],
      ...(features.activeTurns && { active_turn_start: messages.length - 1 }),
    },
    undefined,
    { requestId },
  );
  assert.equal(result.attached, true);
}
features.binary = true;
await assert.rejects(client.upload({ ...image, targetRequestId: '5'.repeat(32) }, cancellation.signal), {
  name: 'AbortError',
});
process.stdin.destroy();
