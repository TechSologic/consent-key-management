/** Cancellation for interactive work. A submitted write still needs its authoritative result. */
export class Stop {
  constructor(readonly reason: 'denied' | 'expired' | 'cancelled' | 'unavailable') {}
}

export class Attempt {
  readonly #controller = new AbortController();
  readonly signal = this.#controller.signal;
  readonly #parent: AbortSignal;
  #revoked?: AbortSignal;
  #closed?: AbortSignal;
  #timer?: ReturnType<typeof setTimeout>;
  #deadline = Infinity;
  #cancel = () => this.#controller.abort(new Stop('cancelled'));
  #deny = () => this.#controller.abort(new Stop('denied'));
  #expire = () => this.#controller.abort(new Stop('expired'));
  #disconnect = () => {
    if (this.#closed?.reason === 'expired') this.#expire();
    else this.#controller.abort(new Stop('unavailable'));
  };

  constructor(parent: AbortSignal) {
    this.#parent = parent;
    if (parent.aborted) this.#cancel();
    else parent.addEventListener('abort', this.#cancel, { once: true });
  }

  watch(revoked?: AbortSignal, closed?: AbortSignal) {
    if (closed) {
      this.#closed = closed;
      if (closed.aborted) this.#disconnect();
      else closed.addEventListener('abort', this.#disconnect, { once: true });
    }
    if (!revoked) return;
    this.#revoked = revoked;
    if (revoked.aborted) this.#deny();
    else revoked.addEventListener('abort', this.#deny, { once: true });
  }

  // A submitted migration may settle after the caller has already cancelled.
  get outcomeUnknown() { return this.#closed?.reason === 'outcome-unknown'; }

  grant(lifetimeMs: number) {
    this.#deadline = Date.now() + lifetimeMs;
    this.#timer = setTimeout(this.#expire, lifetimeMs);
    this.#timer.unref?.();
  }

  check() {
    if (Date.now() >= this.#deadline) this.#expire();
    this.signal.throwIfAborted();
  }

  /** Stop waiting even if a platform prompt ignores cancellation. Dispose late resources. */
  wait<T>(work: Promise<T>, discard?: (value: T) => void): Promise<T> {
    return new Promise((resolve, reject) => {
      const abort = () => reject(this.signal.reason);
      if (this.signal.aborted) abort();
      else this.signal.addEventListener('abort', abort, { once: true });
      work.then(value => {
        this.signal.removeEventListener('abort', abort);
        if (this.signal.aborted) {
          try { discard?.(value); } catch { /* No late resource is returned to the caller. */ }
        } else resolve(value);
      }, error => {
        this.signal.removeEventListener('abort', abort);
        reject(error);
      });
    });
  }

  /** Once open, only revocation, expiry or session.close ends the session. */
  detachCaller() {
    this.#parent.removeEventListener('abort', this.#cancel);
  }

  finish() {
    this.detachCaller();
    this.#revoked?.removeEventListener('abort', this.#deny);
    this.#closed?.removeEventListener('abort', this.#disconnect);
    clearTimeout(this.#timer);
  }

  dispose() {
    this.finish();
    this.#cancel();
  }
}
