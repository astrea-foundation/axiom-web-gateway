import type { GatewayClient } from './index.js';
import { observe } from './shared.js';

type MediaKind = 'image' | 'video';
interface Lease {
  work: Promise<GatewayClient>;
  controller: AbortController;
  session?: GatewayClient;
  owners: number;
}
const replacements = new WeakMap<GatewayClient, Lease>();

/** Reserve before awaiting so even simultaneous uploads share a replacement.
 * A superseded lease remains alive until its last waiter or job exits. */
export async function acquireMediaSession(client: GatewayClient, kind: MediaKind, signal?: AbortSignal) {
  signal?.throwIfAborted();
  const reuseParent = client.canReuseMediaSession?.(kind, client.proof.policy_sequence);
  if (reuseParent) return { session: client, releaseSession: () => {} };
  let lease = replacements.get(client);
  if (!lease || (lease.session && !lease.session.canReuseMediaSession(kind, client.proof.policy_sequence))) {
    const controller = new AbortController();
    const work = kind === 'image' ? client.imageSession(controller.signal) : client.videoSession(controller.signal);
    lease = { work, controller, owners: 0 };
    replacements.set(client, lease);
  }
  const current = lease;
  current.owners++;
  let released = false;
  const releaseSession = () => {
    if (released) return;
    released = true;
    if (--current.owners) return;
    if (replacements.get(client) === current) replacements.delete(client);
    if (!current.session) current.controller.abort();
    void current.work.then(session => {
      if (session !== client) return session.close();
    }).catch(() => {});
  };
  try {
    const session = await observe(current.work, signal);
    current.session = session;
    if (session === client && replacements.get(client) === current) replacements.delete(client);
    return { session, releaseSession };
  } catch (error) {
    releaseSession();
    throw error;
  }
}
