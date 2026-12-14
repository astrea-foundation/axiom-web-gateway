import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { requestVideo, type VideoProgress } from '../src/video.js';
import type { ImageReference } from '../src/image.js';
import type { GatewayClient } from '../src/index.js';
import type { Frame } from '../src/frames.js';

// Minimal syntactically valid MP4 ftyp header box for transport binding tests.
const mp4Bytes = Buffer.from([
  0x00, 0x00, 0x00, 0x14, 0x66, 0x74, 0x79, 0x70,
  0x69, 0x73, 0x6f, 0x6d, 0x00, 0x00, 0x02, 0x00,
  0x69, 0x73, 0x6f, 0x6d,
]);
const mp4Base64 = mp4Bytes.toString('base64');
const mp4Digest = createHash('sha256').update(mp4Bytes).digest('hex');
const pngBytes = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC', 'base64');
const request = 'b'.repeat(32);

function fixture(change: (result: any) => void = () => {}, offset = 0, progressFrames: VideoProgress[] = []) {
  const calls: string[] = [];
  let lastPayload: any;
  const client = {
    videoSession: async () => client,
    retain: () => () => {},
    upload: async () => { calls.push('upload'); return String(calls.length); },
    rpc: async (payload: any, frame?: (value: Frame) => void, options?: { requestId?: string }) => {
      calls.push(payload.op);
      if (payload.op !== 'video') return {};
      lastPayload = payload;
      let seq = 0;
      for (const p of progressFrames) {
        frame?.({ protocol: 'axiom-gateway-v2', request_id: options!.requestId!, sequence: seq++, kind: 'video_progress', data: p });
      }
      frame?.({ protocol: 'axiom-gateway-v2', request_id: options!.requestId!, sequence: seq++, kind: 'video_chunk', data: { offset, data: mp4Base64 } });
      const result = {
        upstream_response_verified: true,
        video_data_length: mp4Base64.length,
        video: {
          requestId: request,
          mimeType: 'video/mp4',
          width: ({ '16:9': 1024, '9:16': 576, '4:3': 896, '3:4': 672, '3:2': 960, '2:3': 640 } as Record<string, number>)[payload.aspect_ratio] ?? 768,
          height: ({ '16:9': 576, '9:16': 1024, '4:3': 672, '3:4': 896, '3:2': 640, '2:3': 960 } as Record<string, number>)[payload.aspect_ratio] ?? 768,
          frames: 120,
          fps: 24,
          seed: 42,
          sha256: mp4Digest,
          sourceImageIds: payload.references.map((r: any) => r.id),
          ...(payload.opening_reference_index !== undefined ? { openingReferenceId: payload.references[payload.opening_reference_index]?.id } : {}),
          evidence: { state: 'verified' },
          usage: { responseVerified: true, settled: true, requestId: request, costMicrousd: '50000' },
        },
      };
      change(result);
      return result;
    },
  } as unknown as GatewayClient;
  return { client, calls, getPayload: () => lastPayload };
}

const reference = (id: string): ImageReference => ({ id, bytes: Uint8Array.from(pngBytes), mimeType: 'image/png' });

test('multi-aspect video request uploads references, forwards aspect ratio & duration, streams queue/progress, and verifies MP4 digest', async () => {
  const events: VideoProgress[] = [];
  const { client, calls, getPayload } = fixture(() => {}, 0, [
    { stage: 'queued', percent: 0, queue: { position: 2, estimatedWaitSeconds: 60 } },
    { stage: 'generating', percent: 50 },
    { stage: 'finishing', percent: 99 },
  ]);
  const video = await requestVideo(client, {
    model: 'near:deepseek',
    prompt: 'Wide shot of <Picture 1> and <Picture 2>',
    references: [reference('img_' + '1'.repeat(32)), reference('img_' + '2'.repeat(32))],
    openingReferenceIndex: 0,
    aspectRatio: '16:9',
    durationSeconds: 5,
  }, p => events.push(p));
  assert.deepEqual(calls, ['upload', 'upload', 'video']);
  assert.equal(getPayload().aspect_ratio, '16:9');
  assert.equal(getPayload().duration_seconds, 5);
  assert.equal(getPayload().video_queue, true);
  assert.equal(video.width, 1024);
  assert.equal(video.height, 576);
  assert.equal(video.frames, 120);
  assert.equal(video.data, mp4Base64);
  assert.equal(events.length, 3);
  assert.equal(events[0]?.queue?.position, 2);

  for (const [aspectRatio, width, height] of [
    ['4:3', 896, 672],
    ['3:4', 672, 896],
    ['3:2', 960, 640],
    ['2:3', 640, 960],
  ] as const) {
    const extra = fixture();
    const clip = await requestVideo(extra.client, {
      model: 'near:deepseek',
      prompt: 'Animate <Picture 1>',
      references: [reference('img_' + '3'.repeat(32))],
      aspectRatio,
      durationSeconds: 5,
    });
    assert.equal(extra.getPayload().aspect_ratio, aspectRatio);
    assert.equal(clip.width, width);
    assert.equal(clip.height, height);
  }
});

test('invalid references, aspect ratios, durations, progress regressions, or non-MP4 bytes are rejected', async () => {
  const { client, calls } = fixture();
  await assert.rejects(requestVideo(client, { model: 'm', prompt: 'hi', references: [] }));
  await assert.rejects(requestVideo(client, { model: 'm', prompt: 'hi', references: [reference('a'), reference('b'), reference('c')] }));
  await assert.rejects(requestVideo(client, { model: 'm', prompt: 'hi', references: [reference('a')], openingReferenceIndex: 1 }));
  await assert.rejects(requestVideo(client, { model: 'm', prompt: 'hi', references: [reference('a')], aspectRatio: '21:9' as any }));
  await assert.rejects(requestVideo(client, { model: 'm', prompt: 'hi', references: [reference('a')], durationSeconds: 0 }));
  assert.deepEqual(calls, []);

  for (const bad of [
    fixture(() => {}, 1),
    fixture(r => { r.video.sha256 = '0'.repeat(64); }),
    fixture(r => { r.video.usage.settled = 'yes'; }),
    fixture(r => { delete r.video.usage.settled; }),
    fixture(r => { r.video.usage.responseVerified = false; }),
    fixture(r => { r.video.sourceImageIds = ['wrong']; }),
    fixture(() => {}, 0, [{ stage: 'generating', percent: 50 }, { stage: 'generating', percent: 40 }]),
    fixture(() => {}, 0, [{ stage: 'generating', percent: 50, queue: { position: 1 } }]),
    fixture(() => {}, 0, [{ stage: 'queued', percent: 5 }]),
    fixture(() => {}, 0, [{ stage: 'queued', percent: 0, queue: {} as any }]),
    fixture(() => {}, 0, [{ stage: 'queued', percent: 0, queue: { position: 2, estimatedWaitSeconds: 0 } }]),
    fixture(() => {}, 0, [{ stage: 'queued', percent: 0, queue: { position: 2, estimatedWaitSeconds: -5 } }]),
    fixture(() => {}, 0, [{ stage: 'queued', percent: 0, queue: { position: 2, estimatedWaitSeconds: 12.5 } }]),
    fixture(() => {}, 0, [{ stage: 'queued', percent: 0, queue: { position: 2, estimatedWaitSeconds: '10' as any } }]),
  ]) {
    await assert.rejects(requestVideo(bad.client, { model: 'm', prompt: 'hi', references: [reference('a')] }));
  }

  for (const queuedFrame of [
    { stage: 'queued', percent: 0, queue: { position: 2, estimatedWaitSeconds: 150 } },
    { stage: 'queued', percent: 0, queue: { position: 4, estimatedWaitSeconds: 151 } },
    { stage: 'queued', percent: 0, queue: { estimatedWaitSeconds: 45 } },
    { stage: 'queued', percent: 0, queue: { position: 2 } },
    { stage: 'queued', percent: 0 },
  ] as VideoProgress[]) {
    const seen: VideoProgress[] = [];
    const { client: qClient } = fixture(() => {}, 0, [queuedFrame, { stage: 'generating', percent: 25 }]);
    await requestVideo(qClient, { model: 'm', prompt: 'hi', references: [reference('a')] }, p => seen.push(p));
    assert.deepEqual(seen[0], queuedFrame);
  }

  const { client: unsettledClient } = fixture(r => { r.video.usage.settled = false; });
  const video = await requestVideo(unsettledClient, { model: 'm', prompt: 'hi', references: [reference('a')] });
  assert.equal(video.sha256, mp4Digest);
  assert.equal(video.usage.settled, false);
});
