// Public interop fixture only. No listener or plaintext inference mode.
import { createInterface } from 'node:readline';
import { Identity } from 'ehbp';
import { chunkPayload, binaryEnvelope } from '../dist/uploads.js';
import { GatewayTransport } from '../dist/transport.js';
const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const identity = await Identity.fromPublicKeyHex(process.argv[2]);
globalThis.fetch = async request => {
  if (request.headers.has('ehbp-encapsulated-key')) throw new Error('Shim would intercept application encryption');
  console.log(JSON.stringify({ encapsulated: request.headers.get('axiom-encapsulated-key'), body: Buffer.from(await request.arrayBuffer()).toString('hex') }));
  const { value } = await lines.next();
  const sealed = JSON.parse(value);
  return new Response(Buffer.from(sealed.body, 'hex'), { headers: { 'axiom-response-nonce': sealed.nonce } });
};
const bytes = new Uint8Array(256 * 1024).fill(241);
const payload = chunkPayload('11'.repeat(16), {op:'upload_binary', upload_id:'22'.repeat(16), offset:0, final_chunk:true, bytes});
const envelope = JSON.stringify({protocol:'axiom-gateway-v2',session_id:'fixture',proof:'fixture',payload});
for (const body of ['public interoperability fixture', binaryEnvelope(envelope, bytes)]) {
  const response = await new GatewayTransport(identity, 'https://gateway.example').request('https://gateway.example/v1/rpc', { method: 'POST', body, credentials: 'omit' });
  if (await response.text() !== '{"interoperable":true}\n') throw new Error('Interoperability mismatch');
}
process.exit(0);
