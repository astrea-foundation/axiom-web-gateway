import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { GatewayClient } from '../src/index.js';
import { acquireMediaSession } from '../src/media-session.js';

test('six overlapping media jobs share one replacement and release it only after the last owner', async () => {
  let connects = 0;
  const closed: number[] = [];
  let reusable = true;
  const connect = async () => {
    const id = ++connects;
    return { canReuseMediaSession: () => reusable, close: async () => { closed.push(id); } };
  };
  const client = { imageSession: connect, videoSession: connect, proof: { policy_sequence: 10 } } as unknown as GatewayClient;
  const jobs = await Promise.all(Array.from({ length: 5 }, () => acquireMediaSession(client, 'image')));
  const video = await acquireMediaSession(client, 'video');
  assert.equal(connects, 1);
  reusable = false;
  const fresh = await acquireMediaSession(client, 'image');
  assert.equal(connects, 2);
  for (const job of jobs) job.releaseSession();
  await Promise.resolve();
  assert.deepEqual(closed, []);
  video.releaseSession();
  fresh.releaseSession();
  await Promise.resolve();
  assert.deepEqual(closed, [1, 2]);
});
