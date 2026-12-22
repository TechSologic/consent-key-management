import { encodeGrant } from './grant.js';
import { GrantHandoff, type GrantHost, type HandoffResult } from './handoff.js';

export type MetadataStep =
  | { ok: true; wrapper: string; migrationOffered: boolean; needsApproval: boolean }
  | { ok: false; reason: 'unexpected' | 'invalid-wrapper' | 'unsupported' };

/** One callback chain. Selection can come from the device or an identity prompt. */
export class ClientConsentAttempt {
  #phase: 'select' | 'selected' | 'opening' | 'ready' | 'finishing' | 'closed' = 'select';
  #account = '';
  readonly #handoff = new GrantHandoff();

  get awaitingSelection(): boolean { return this.#phase === 'select'; }

  select(account: string): boolean {
    if (!this.awaitingSelection || !account) return false;
    this.#account = account;
    this.#phase = 'selected';
    return true;
  }

  beginMetadata(account: string, wrapper: unknown, version?: unknown): MetadataStep {
    if (this.#phase !== 'selected' || account !== this.#account) return { ok: false, reason: 'unexpected' };
    // Reserve the step before any UI, key access or asynchronous operation.
    this.#phase = 'closed';
    if (typeof wrapper !== 'string' || !wrapper || (!wrapper.startsWith('M2:') && wrapper.includes(':'))) {
      return { ok: false, reason: 'invalid-wrapper' };
    }
    const needsApproval = !wrapper.startsWith('M2:');
    const migrationOffered = version === 'M2';
    if (needsApproval && !migrationOffered) return { ok: false, reason: 'unsupported' };
    this.#phase = 'opening';
    return { ok: true, wrapper, migrationOffered, needsApproval };
  }

  isOpening(account: string): boolean {
    return this.#phase === 'opening' && account === this.#account;
  }

  metadataOpened(account: string): boolean {
    if (!this.isOpening(account)) return false;
    this.#phase = 'ready';
    return true;
  }

  async finish(account: string, frame: unknown, host: GrantHost): Promise<HandoffResult> {
    if (this.#phase !== 'ready' || account !== this.#account) {
      this.cancel();
      return { ok: false, reason: 'denied' };
    }
    this.#phase = 'finishing';
    try { return await this.#handoff.run(frame, host); }
    finally { this.#phase = 'closed'; this.#account = ''; }
  }

  cancel(): void {
    this.#phase = 'closed';
    this.#account = '';
    this.#handoff.cancel();
  }
}

interface Binding {
  account: string;
  credential: string | undefined;
  metadata: string | undefined;
}

export type GrantResult = { ok: true; frame: string } | { ok: false; reason: 'denied' | 'expired' };

/** Only the marker crosses requests in the trusted host's existing state. */
export class ServerConsentAttempt {
  #phase: 'pending' | 'authorized' | 'closed' = 'pending';
  #wrappedKey: string | undefined;
  readonly #binding: Binding;

  private constructor(binding: Binding) { this.#binding = { ...binding }; }

  static prepare(binding: Binding): 'defer' | 'denied' {
    return binding.account && binding.credential && binding.metadata ? 'defer' : 'denied';
  }

  /** Consume the existing readiness flag even when a different flow finishes. */
  static take(state: { terminalConsent?: true }, deviceLogin: boolean, binding: Binding) {
    const pending = state.terminalConsent === true;
    delete state.terminalConsent;
    return deviceLogin && pending ? new ServerConsentAttempt(binding) : undefined;
  }

  /** Call only inside the host's admission checks, before any wrapper migration. */
  authorize(current: Binding & { wrappedKey: string | undefined }): boolean {
    if (this.#phase !== 'pending') return false;
    this.#phase = 'closed';
    const expected = this.#binding;
    if (ServerConsentAttempt.prepare(expected) !== 'defer' || !current.wrappedKey ||
        expected.account !== current.account || expected.credential !== current.credential ||
        expected.metadata !== current.metadata) return false;
    this.#wrappedKey = current.wrappedKey;
    this.#phase = 'authorized';
    return true;
  }

  /** The host supplies its final approved record after any migration. */
  issue(current: Omit<Binding, 'metadata'> & {
    wrappedKey: string | undefined; recoveryRemoved: boolean; lifetimeMs: number;
  }): GrantResult {
    const authorized = this.#phase === 'authorized';
    this.#phase = 'closed';
    const wrappedKey = this.#wrappedKey;
    this.#wrappedKey = undefined;
    if (!authorized || !wrappedKey || current.wrappedKey !== wrappedKey ||
        current.account !== this.#binding.account || current.credential !== this.#binding.credential) {
      return { ok: false, reason: 'denied' };
    }
    if (current.lifetimeMs <= 0) return { ok: false, reason: 'expired' };
    try {
      return { ok: true, frame: encodeGrant({ wrappedKey, lifetimeMs: Math.min(300000, current.lifetimeMs),
        recoveryRemoved: current.recoveryRemoved }) };
    } catch { return { ok: false, reason: 'denied' }; }
  }
}
