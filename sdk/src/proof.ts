import type { VerifiedGateway } from './index.js';
import { GatewayRestartedError } from './errors.js';
import { observe } from './shared.js';

/** One locally verified refresh at a time for the connection's accepted keys. */
export class ProofRefresh {
  private pending: { work: Promise<void>; controller: AbortController; waiters: number } | undefined;
  constructor(
    private readonly proof: VerifiedGateway,
    private readonly verify: (minimum: number, signal?: AbortSignal) => Promise<VerifiedGateway>,
  ) {}

  async refresh(signal?: AbortSignal): Promise<void> {
    signal?.throwIfAborted();
    if (!this.pending) {
      const controller = new AbortController();
      const work = this.verify(this.proof.policy_sequence, controller.signal).then(fresh => {
        controller.signal.throwIfAborted();
        if (fresh.policy_sequence < this.proof.policy_sequence) throw new Error('Gateway policy rollback rejected');
        if (fresh.encryption_key !== this.proof.encryption_key || fresh.authorization_key !== this.proof.authorization_key) throw new GatewayRestartedError();
        Object.assign(this.proof, fresh);
      }).finally(() => {
        if (this.pending?.controller === controller) this.pending = undefined;
      });
      this.pending = { work, controller, waiters: 0 };
    }
    const pending = this.pending;
    pending.waiters++;
    try { await observe(pending.work, signal); }
    finally {
      if (--pending.waiters === 0 && this.pending === pending) {
        this.pending = undefined;
        pending.controller.abort();
      }
    }
  }
}
