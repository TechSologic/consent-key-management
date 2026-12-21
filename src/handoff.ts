import type { SessionBootstrap, SessionBridge } from './adapters.js';
import { Attempt, Stop } from './attempt.js';
import { readGrant } from './grant.js';

export interface GrantHost {
  readonly recoveryRemoved: boolean;
  /** Bind installation and rollback to this login only. Invalidate pending imports on discard. */
  install(wrappedKey: string, signal: AbortSignal): Promise<void>;
  isCurrent(): boolean;
  discard(): void;
  readonly bridge?: SessionBridge & {
    prepare(signal: AbortSignal): Promise<SessionBootstrap>;
  };
}

type Failure = 'denied' | 'expired' | 'cancelled' | 'unavailable';
export type HandoffResult = { ok: true } | { ok: false; reason: Failure };

function clear(payload: SessionBootstrap) {
  if (payload.dataKey instanceof Uint8Array && payload.dataKey.byteLength) payload.dataKey.fill(0);
  if (payload.channelKey instanceof ArrayBuffer && payload.channelKey.byteLength) new Uint8Array(payload.channelKey).fill(0);
}

/** One terminal grant. The application owns the established session after success. */
export class GrantHandoff {
  readonly #cancel = new AbortController();
  #used = false;

  cancel(): void { this.#cancel.abort(); }

  async run(frame: unknown, host: GrantHost): Promise<HandoffResult> {
    if (this.#used) return { ok: false, reason: 'denied' };
    this.#used = true;
    const attempt = new Attempt(this.#cancel.signal);
    const { signal } = attempt;
    const { bridge } = host;
    let installing = false;
    let started = false;
    let payload: SessionBootstrap | undefined;
    const check = () => {
      attempt.check();
      if (!host.isCurrent()) throw new Stop('cancelled');
    };
    try {
      let grant;
      try { grant = readGrant(frame); } catch { throw new Stop('denied'); }
      if (grant.recoveryRemoved !== host.recoveryRemoved) throw new Stop('denied');
      attempt.grant(grant.lifetimeMs);
      check();
      installing = true;
      await attempt.wait(host.install(grant.wrappedKey, signal));
      check();
      if (bridge) {
        payload = await attempt.wait(bridge.prepare(signal), clear);
        check();
        started = true;
        await attempt.wait(bridge.startSession(payload, signal));
        clear(payload);
        payload = undefined;
        check();
        await attempt.wait(bridge.ensureReady(signal));
        check();
      }
      return { ok: true };
    } catch (error) {
      if (payload) clear(payload);
      attempt.dispose();
      let reason: Failure = error instanceof Stop ? error.reason : 'unavailable';
      // A late provider rejection must not restart or dismiss a replacement login.
      if (installing && reason === 'unavailable') {
        try { if (!host.isCurrent()) reason = 'cancelled'; } catch { /* retain failure */ }
      }
      if (installing) {
        try { host.discard(); } catch { reason = 'unavailable'; }
      }
      if (started && bridge) {
        try { await bridge.closeSession(); } catch { reason = 'unavailable'; }
      }
      return { ok: false, reason };
    } finally { attempt.finish(); }
  }
}
