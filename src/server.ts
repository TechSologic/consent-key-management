import { randomBytes } from 'node:crypto';
import { encode, field, readReply, type Click, type Proof, type Response } from './protocol.js';

export interface ServerRequest {
  /** Derived from the authenticated channel, never a client-supplied body field. */
  readonly channelId: string;
  readonly bytes: Uint8Array;
}
export interface ServerResponse {
  readonly status: 'continue' | 'authorized' | 'denied';
  readonly bytes: Uint8Array;
}
export interface ConsentServer {
  start(channelId: string): Promise<ServerResponse>;
  handle(request: ServerRequest): Promise<ServerResponse>;
}
export interface CredentialRepository {
  /** Verify the registered credential, challenge, RP, origin and device policy. */
  verify(proof: Proof, expected: {
    challenge: string; relyingPartyId: string; allowedOrigins: readonly string[];
  }): Promise<{ account: string; credential: string } | null>;
}

export interface Binding {
  readonly account: string;
  readonly credentialId: string;
  readonly revision: string;
}
export interface AccessRecord extends Binding {
  readonly wrapper: string;
  readonly supportsMigration: boolean;
  /** Existing service validates the control key and applicable account policy. */
  checkMetadata(metadata: string): Promise<boolean>;
  /** The host retains the pad mapping. No raw PIN crosses this interface. */
  issuePad(): Promise<{ id: string; image: string } | null>;
  checkPad(id: string, clicks: readonly Click[]): Promise<boolean>;
  releaseWrappedKey(): Promise<string>;
}
export interface AccessRepository {
  /** Return only a current enabled record for this exact credential and account. */
  load(account: string, credentialId: string): Promise<AccessRecord | null>;
}
export interface PendingKeyUpdate {
  /** Bound to the original account, wrapper and revision. Commit atomically once. */
  commit(): Promise<'updated' | 'recovery-removed' | 'deferred' | 'conflict'>;
}
export interface AccessPolicy {
  /** Recheck authority against the current store. Never accept a replacement without a transaction. */
  finalize(channelId: string, binding: Binding, replacement?: string): Promise<
    | { readonly allowed: false }
    | { readonly allowed: true; readonly update: PendingKeyUpdate | null }
  >;
}
type Phase =
  | { next: 'proof'; challenge: string }
  | { next: 'identity'; binding: Binding }
  | { next: 'clicks'; binding: Binding; replacement?: string; padId: string }
  | { next: 'installed'; binding: Binding; replacement?: string };
export type PendingStep = Phase & { readonly expiresAt: number };

export interface SessionStore {
  /** Reserve one fresh step on this channel. Expire abandoned entries. */
  put(channelId: string, step: string, state: PendingStep): Promise<void>;
  /** Atomically remove and return this exact step once. */
  take(channelId: string, step: string): Promise<PendingStep | null>;
}
export interface ConsentServerOptions {
  readonly credentials: CredentialRepository;
  readonly access: AccessRepository;
  readonly sessions: SessionStore;
  readonly policy: AccessPolicy;
  readonly relyingPartyId: string;
  readonly allowedOrigins: readonly string[];
  readonly attemptMs?: number;
  readonly sessionMs?: number;
}

const token = () => randomBytes(32).toString('base64url');
function finish(message: Extract<Response, {type: 'granted' | 'denied' | 'expired'}>): ServerResponse {
  return { status: message.type === 'granted' ? 'authorized' : 'denied', bytes: encode('end', message) };
}
const deny = () => finish({ type: 'denied' });
const expired = () => finish({ type: 'expired' });

class Server implements ConsentServer {
  readonly #options: ConsentServerOptions;
  constructor(options: ConsentServerOptions) {
    field(options.relyingPartyId);
    if (!options.allowedOrigins.length) throw new Error('Origins required');
    for (const ms of [options.attemptMs, options.sessionMs]) {
      if (ms !== undefined && (!Number.isSafeInteger(ms) || ms <= 0 || ms > 2147483647))
        throw new Error('Invalid lifetime');
    }
    this.#options = { ...options, allowedOrigins: Object.freeze(options.allowedOrigins.map(field)) };
  }
  private async issue(channel: string, expiresAt: number, phase: Phase, message: Response): Promise<ServerResponse> {
    if (Date.now() >= expiresAt) return expired();
    const step = token();
    const bytes = encode(step, message);
    await this.#options.sessions.put(channel, step, { ...phase, expiresAt });
    return { status: 'continue', bytes };
  }
  async start(channelId: string): Promise<ServerResponse> {
    const challenge = token();
    const expiresAt = Date.now() + (this.#options.attemptMs ?? 120000);
    return this.issue(field(channelId), expiresAt, { next: 'proof', challenge },
      { type: 'device', challenge, rpId: this.#options.relyingPartyId });
  }
  async handle(request: ServerRequest): Promise<ServerResponse> {
    const channel = field(request.channelId);
    let reply: ReturnType<typeof readReply>;
    try { reply = readReply(request.bytes); } catch { return deny(); }
    const { message, step } = reply;
    const { sessions, credentials, access, policy, relyingPartyId, allowedOrigins } = this.#options;
    const state = await sessions.take(channel, step);
    if (!state || state.next !== message.type) return deny();
    const { expiresAt } = state;
    if (Date.now() >= expiresAt) return expired();

    if (state.next === 'proof') {
      if (message.type !== 'proof') return deny();
      const identity = await credentials.verify(message.proof, {
        challenge: state.challenge, relyingPartyId, allowedOrigins,
      });
      if (!identity) return deny();
      const { account, credential } = identity;
      const credentialId = message.proof.id;
      const record = await access.load(account, credentialId);
      if (!record || record.account !== account || record.credentialId !== credentialId) return deny();
      const binding = { account, credentialId, revision: field(record.revision) };
      return this.issue(channel, expiresAt, { next: 'identity', binding },
        { type: 'credential', credential, wrapper: record.wrapper, migration: record.supportsMigration });
    }

    const { binding } = state;
    const record = await access.load(binding.account, binding.credentialId);
    if (!record || record.account !== binding.account || record.credentialId !== binding.credentialId
      || record.revision !== binding.revision || Date.now() >= expiresAt) return deny();

    if (state.next === 'installed') {
      const decision = await policy.finalize(channel, binding, state.replacement);
      if (!decision.allowed || !!decision.update !== (state.replacement !== undefined)) return deny();
      if (Date.now() >= expiresAt) return expired();
      const result = await decision.update?.commit();
      if (decision.update && result !== 'updated' && result !== 'recovery-removed' && result !== 'deferred') return deny();
      return finish({ type: 'granted', recoveryRemoved: result === 'recovery-removed',
        lifetimeMs: this.#options.sessionMs ?? 300000 });
    }

    let replacement: string | undefined;
    if (state.next === 'identity') {
      if (message.type !== 'identity' || message.account !== binding.account) return deny();
      const legacy = !record.wrapper.includes(':');
      replacement = message.replacement;
      if (legacy ? (!record.supportsMigration || !replacement?.startsWith('M2:'))
        : (!record.wrapper.startsWith('M2:') || replacement !== undefined)) return deny();
      if (!await record.checkMetadata(message.metadata)) return deny();
      const pad = await record.issuePad();
      if (!pad) return deny();
      return this.issue(channel, expiresAt,
        { next: 'clicks', binding, padId: field(pad.id), ...(replacement ? { replacement } : {}) },
        { type: 'pin', image: field(pad.image) });
    }
    if (message.type !== 'clicks' || !await record.checkPad(state.padId, message.clicks)) return deny();
    replacement = state.replacement;
    if (Date.now() >= expiresAt) return expired();
    const wrappedKey = await record.releaseWrappedKey();
    return this.issue(channel, expiresAt, { next: 'installed', binding, ...(replacement ? { replacement } : {}) },
      { type: 'install', wrappedKey: field(wrappedKey) });
  }
}
export function createConsentServer(options: ConsentServerOptions): ConsentServer {
  return new Server(options);
}
