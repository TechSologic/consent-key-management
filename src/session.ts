import type { ConsentTransport, SessionBridge } from './adapters.js';
import type { CloseResult, ConsentSession } from './client.js';
import { Attempt, Stop } from './attempt.js';
import { SessionKeys } from './keys.js';

type Shutdown = () => Promise<void>;

/** Owns one attempt's resources, including work that may outlive an interrupted open. */
export class SessionLifetime {
  readonly #closed = new AbortController();
  #complete!: (result: CloseResult) => void;
  readonly #cleanup = new Promise<CloseResult>(resolve => { this.#complete = resolve; });
  #channel?: ConsentTransport;
  #keys?: SessionKeys;
  #shutdown?: Shutdown;
  #bridgeWork?: Promise<void>;
  #published = false;

  constructor(private readonly attempt: Attempt, private readonly release: (retry?: Shutdown) => void) {}

  attach(channel: ConsentTransport) {
    this.#channel = channel;
    this.attempt.watch(channel.revoked, channel.closed);
    this.attempt.check();
  }

  async install(data: Uint8Array) {
    this.#keys = await SessionKeys.create(data, () => {
      if (!this.#published || this.#closed.signal.aborted) return false;
      try { this.attempt.check(); return true; } catch { return false; }
    });
  }

  async startBridge(bridge: SessionBridge, data: Uint8Array) {
    const channelKey = this.#channel?.channelKey;
    if (!channelKey) throw new Stop('denied');
    const { signal } = this.attempt;
    this.#shutdown = () => bridge.closeSession();
    try {
      this.#bridgeWork = bridge.startSession({ dataKey: data, channelKey }, signal);
      await this.attempt.wait(this.#bridgeWork);
    } finally { data.fill(0); }
    this.attempt.check();
    this.#bridgeWork = bridge.ensureReady(signal);
    await this.attempt.wait(this.#bridgeWork);
  }

  publish(): ConsentSession {
    this.attempt.check();
    if (!this.#keys) throw new Stop('denied');
    this.attempt.detachCaller();
    this.attempt.signal.addEventListener('abort', this.#onStop, { once: true });
    const session = Object.freeze({ keys: this.#keys, closed: this.#closed.signal, close: this.close });
    this.#published = true;
    return session as unknown as ConsentSession;
  }

  #onStop = () => { void this.close(); };

  close = (): Promise<CloseResult> => {
    if (this.#closed.signal.aborted) return this.#cleanup;
    this.#keys?.close();
    this.#closed.abort();
    this.attempt.signal.removeEventListener('abort', this.#onStop);
    this.attempt.dispose();
    let channelClosed = false;
    try { this.#channel?.close(); channelClosed = true; } catch { /* Report below. */ }
    const finish = (retry?: Shutdown) => {
      this.release(retry);
      this.#complete(!retry && channelClosed ? { ok: true } : { ok: false, reason: 'unavailable' });
    };
    const shutdown = this.#shutdown;
    if (!shutdown) finish();
    else {
      // Invalidate pending startup and drain it before allowing another session.
      const closing = Promise.resolve().then(shutdown);
      void Promise.allSettled([closing, this.#bridgeWork]).then(([result]) =>
        finish(result.status === 'rejected' ? shutdown : undefined));
    }
    return this.#cleanup;
  };
}
