import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createHash} from 'node:crypto';
import {requestImage, type ImageProgress, type ImageReference} from '../src/image.js';
import type {GatewayClient} from '../src/index.js';
import type {Frame} from '../src/frames.js';

// These are post-verification transport fixtures, never hardware acceptance fixtures.
const data='iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC';
const digest=createHash('sha256').update(Buffer.from(data,'base64')).digest('hex');
const request='a'.repeat(32);
function fixture(change: (result: any)=>void=()=>{}, offset=0, progressFrames: ImageProgress[] = []) {
  const calls: string[]=[];
  const client={imageSession:async()=>client,retain:()=>()=>{},upload:async()=>{calls.push('upload');return String(calls.length);},rpc:async(payload:any,frame?:(value:Frame)=>void,options?:{requestId?:string})=>{
    calls.push(payload.op);if(payload.op!=='image') return {};
    let seq = 0;
    for (const p of progressFrames) {
      frame?.({protocol:'axiom-gateway-v2',request_id:options!.requestId!,sequence:seq++,kind:'image_progress',data:p});
    }
    frame?.({protocol:'axiom-gateway-v2',request_id:options!.requestId!,sequence:seq++,kind:'image_chunk',data:{offset,data}});
    // Exact GeneratedImage serde field names, including RequestUsage's binding.
    const result={upstream_response_verified:true,image_data_length:data.length,image:{requestId:request,mimeType:'image/png',width:1,height:1,sha256:digest,sourceImageIds:payload.references.map((r:any)=>r.id),evidence:{state:'verified'},usage:{responseVerified:true,settled:true,requestId:request}}};
    change(result);return result;
  }} as unknown as GatewayClient;
  return {client,calls};
}
const reference=(id:string):ImageReference=>({id,bytes:Uint8Array.from(Buffer.from(data,'base64')),mimeType:'image/png'});
test('five ordered references reach one request and the returned image matches its content digest',async()=>{
  const {client,calls}=fixture();const refs=['fifth','fourth','third','second','first'].map(reference);
  const image=await requestImage(client,{model:'direct:qwen3.8-27b',prompt:'synthetic',references:refs});
  assert.deepEqual(image.source_image_ids,refs.map(r=>r.id));assert.equal(image.data,data);
  assert.deepEqual(calls,['upload','upload','upload','upload','upload','image']);
});
test('six references are rejected before network work',async()=>{
  const {client,calls}=fixture();await assert.rejects(requestImage(client,{model:'model',prompt:'synthetic',references:Array.from({length:6},(_,i)=>reference(String(i)))}));assert.deepEqual(calls,[]);
});
test('wrong chunk offset, digest or source order cannot produce an accepted image',async()=>{
  for(const {client} of [fixture(()=>{},1),fixture(r=>r.image.sha256='0'.repeat(64)),fixture(r=>r.image.sourceImageIds.reverse()),fixture(r=>r.image.usage.requestId='b'.repeat(32)),fixture(r=>r.image.usage.responseVerified=false),fixture(r=>r.image.usage.settled='yes'),fixture(r=>delete r.image.usage.settled)]) {
    await assert.rejects(requestImage(client,{model:'model',prompt:'synthetic',references:[reference('one'),reference('two')]}));
  }
});
test('verified image is delivered even when receipt settlement is still retrying in the background',async()=>{
  const {client}=fixture(r=>{r.image.usage.settled=false;});
  const image=await requestImage(client,{model:'model',prompt:'synthetic',references:[reference('one')]});
  assert.equal(image.sha256,digest);
  assert.equal(image.usage.settled,false);
});
test('the complete 20 MiB output contract survives chunking, while a decoded byte over is rejected',async()=>{
  // Post-verification bytes exercise delivery, not the shared provider's PNG decoder.
  for (const size of [20*1024*1024,20*1024*1024+1]) {
    const raw=Buffer.alloc(size,42),encoded=raw.toString('base64');
    const hash=createHash('sha256').update(raw).digest('hex');
    const client={imageSession:async()=>client,retain:()=>()=>{},rpc:async(payload:any,frame?:(value:Frame)=>void,options?:{requestId?:string})=>{
      if(payload.op!=='image')return {};
      for(let offset=0;offset<encoded.length;offset+=256*1024) frame?.({protocol:'axiom-gateway-v2',request_id:options!.requestId!,sequence:offset,kind:'image_chunk',data:{offset,data:encoded.slice(offset,offset+256*1024)}});
      return {upstream_response_verified:true,image_data_length:encoded.length,image:{requestId:request,mimeType:'image/png',width:1536,height:1536,sha256:hash,sourceImageIds:[],evidence:{state:'verified'},usage:{requestId:request,responseVerified:true,settled:true}}};
    }} as unknown as GatewayClient;
    if(size===20*1024*1024)assert.equal((await requestImage(client,{model:'model',prompt:'synthetic'})).data,encoded);
    else await assert.rejects(requestImage(client,{model:'model',prompt:'synthetic'}));
  }
});
test('provisional image chunks are withheld until the RPC authenticates completion',async()=>{
  const original=fixture().client;let finish!:()=>void;let received!:()=>void;let returned=false;
  const ready=new Promise<void>(r=>{received=r;}),gate=new Promise<void>(r=>{finish=r;});
  const client={imageSession:async()=>client,retain:()=>()=>{},rpc:async(...args:Parameters<GatewayClient['rpc']>)=>{const value=await original.rpc(...args);received();await gate;return value;}} as unknown as GatewayClient;
  const result=requestImage(client,{model:'model',prompt:'synthetic'}).then(value=>{returned=true;return value;});
  await ready;assert.equal(returned,false);finish();assert.equal((await result).sha256,digest);
});
test('image progress accepts valid queued wait estimates and rejects malformed queue frames', async () => {
  for (const queuedFrame of [
    { stage: 'queued', percent: 0, queue: { position: 2, estimatedWaitSeconds: 30 } },
    { stage: 'queued', percent: 0, queue: { position: 10, estimatedWaitSeconds: 150 } },
    { stage: 'queued', percent: 0, queue: { position: 11, estimatedWaitSeconds: 165 } },
    { stage: 'queued', percent: 0, queue: { estimatedWaitSeconds: 15 } },
    { stage: 'queued', percent: 0, queue: { position: 2 } },
    { stage: 'queued', percent: 0 },
  ] as ImageProgress[]) {
    const events: ImageProgress[] = [];
    const { client } = fixture(() => {}, 0, [queuedFrame, { stage: 'generating', percent: 25 }, { stage: 'finishing', percent: 99 }]);
    await requestImage(client, { model: 'model', prompt: 'synthetic' }, p => events.push(p));
    assert.deepEqual(events[0], queuedFrame);
  }
  for (const badFrames of [
    [{ stage: 'queued', percent: 5 }],
    [{ stage: 'queued', percent: 0, queue: {} as any }],
    [{ stage: 'queued', percent: 0, queue: { position: 2, estimatedWaitSeconds: 0 } }],
    [{ stage: 'queued', percent: 0, queue: { position: 2, estimatedWaitSeconds: -1 } }],
    [{ stage: 'queued', percent: 0, queue: { position: 2, estimatedWaitSeconds: 1.5 } }],
    [{ stage: 'generating', percent: 25, queue: { position: 1, estimatedWaitSeconds: 15 } }],
    [{ stage: 'generating', percent: 25 }, { stage: 'generating', percent: 20 }],
  ] as ImageProgress[][]) {
    const { client } = fixture(() => {}, 0, badFrames);
    await assert.rejects(requestImage(client, { model: 'model', prompt: 'synthetic' }));
  }
});

test('only strict requests send the Chutes opt-out', async () => {
  for (const strict of [false, true]) {
    const { client } = fixture();
    const rpc = client.rpc;
    client.rpc = async (payload, ...rest) => {
      if (payload.op === 'image') assert.equal(payload.disable_chutes_overflow, strict || undefined);
      return rpc(payload, ...rest);
    };
    await requestImage(client, { model: 'm', prompt: 'test', disableChutesOverflow: strict });
  }
});

test('image quality option is forwarded and invalid values are rejected pre-dispatch', async () => {
  for (const quality of ['fast', 'quality', 'ultra'] as const) {
    const { client } = fixture();
    const rpc = client.rpc;
    let seen: string | undefined;
    client.rpc = async (payload, ...rest) => {
      if (payload.op === 'image') seen = payload.quality;
      return rpc(payload, ...rest);
    };
    await requestImage(client, { model: 'm', prompt: 'test', quality });
    assert.equal(seen, quality);
  }
  const { client, calls } = fixture();
  await assert.rejects(requestImage(client, { model: 'm', prompt: 'test', quality: 'bogus' as any }));
  assert.deepEqual(calls, []);
});
