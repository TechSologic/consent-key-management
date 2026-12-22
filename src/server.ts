import { WebAuthn, type CredentialRepository, type Enrollment } from './webauthn.js';
export type { DeviceCredential, CredentialRepository, Enrollment } from './webauthn.js';
import { randomBytes } from 'node:crypto';
import { encode, field, validateLifetimeMs, readReply, type Click, type Response } from './protocol.js';

export interface ServerRequest {
  /** Derived from the authenticated channel, never a client-supplied body field. */
  readonly channelId: string;
  readonly bytes: Uint8Array;
}
export interface ServerResponse {
  readonly status: 'continue' | 'registered' | 'authorized' | 'denied';
  readonly bytes: Uint8Array;
}
export interface ConsentServer {
  startRegistration(channelId: string): Promise<ServerResponse>;
  revokeDevice(channelId: string, credentialId: string): Promise<boolean>;
  start(channelId: string): Promise<ServerResponse>;
  handle(request: ServerRequest): Promise<ServerResponse>;
}
export interface Binding {
  readonly account: string;
  readonly credentialId: string;
  readonly revision: string;
  readonly wrapper: string;
}
export type AuthorizationDecision =
  | { readonly type: 'approved' }
  | { readonly type: 'denied' }
  | { readonly type: 'pin'; readonly id: string; readonly image: string }
  | { readonly type: 'captcha'; readonly id: string; readonly image: string; readonly codeImage: string };

export interface PadAnswer {
  /** The server restores the kind and ID from its one-use session store. */
  readonly kind: 'pin' | 'captcha';
  readonly id: string;
  readonly clicks: readonly Click[];
}

export interface AccessRecord extends Binding {
  readonly supportsMigration: boolean;
  /** Existing service validates the control key and applicable account policy. */
  checkMetadata(metadata: string): Promise<boolean>;
  /** Called first with null, then once per answered prompt. Approval completes prompts only. */
  authorize(answer: PadAnswer | null): Promise<AuthorizationDecision>;
}
export interface AccessRepository {
  /** Return only a current enabled record for this exact credential and account. */
  load(account: string, credentialId: string): Promise<AccessRecord | null>;
}
export interface KeyReleaseRequest extends Binding {
  readonly channelId: string;
  readonly relyingPartyId: string;
  /** Absolute attempt deadline, in milliseconds since the epoch. */
  readonly expiresAt: number;
  readonly replacement?: string;
}
export type KeyReleaseDecision =
  | { readonly allowed: false }
  | { readonly allowed: true; readonly wrappedKey: string;
      readonly migration: 'none' | 'updated' | 'recovery-removed' | 'deferred' };

export interface AccessPolicy {
  /** Only grant enrollment on an independently authorized channel. */
  enrollment?(channelId: string): Promise<Enrollment | null>;
  revocation?(channelId: string, credentialId: string): Promise<Enrollment | null>;
  /**
   * One host transaction. Check the live channel, credential, RP, account, revision,
   * wrapper, deadline and all key-access policy. Resolve any conditional migration
   * and return the wrapped data key from that same snapshot only on success.
   * Deny on conflict. No later step can retract a returned key.
   */
  authorizeAndRelease(request: KeyReleaseRequest): Promise<KeyReleaseDecision>;
}
type Phase =
  | { next: 'attest'; challenge: string; grant: Enrollment }
  | { next: 'proof'; challenge: string }
  | { next: 'identity'; binding: Binding }
  | { next: 'clicks'; binding: Binding; replacement?: string; padId: string; kind: 'pin' | 'captcha' };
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
  /** Explicit opt-in. Supply the trusted host-derived RP for native v1 proofs. */
  readonly pairedDeviceRpId?: string;
  readonly attemptMs?: number;
  readonly sessionMs?: number;
}

const defaultAttemptMs = 120_000;
const defaultSessionMs = 300_000;
const token = () => randomBytes(32).toString('base64url');
function finish(message: Extract<Response, {type: 'granted' | 'denied' | 'expired'}>): ServerResponse {
  return { status: message.type === 'granted' ? 'authorized' : 'denied', bytes: encode('end', message) };
}
const deny = () => finish({ type: 'denied' });
const expired = () => finish({ type: 'expired' });

class Server implements ConsentServer {
  readonly #webauthn: WebAuthn;
  readonly #options: ConsentServerOptions;
  constructor(options: ConsentServerOptions) {
    field(options.relyingPartyId);
    if (options.pairedDeviceRpId !== undefined) field(options.pairedDeviceRpId);
    if (!options.allowedOrigins.length) throw new Error('Origins required');
    for (const ms of [options.attemptMs, options.sessionMs]) {
      if (ms !== undefined) validateLifetimeMs(ms);
    }
    this.#options = { ...options, allowedOrigins: Object.freeze(options.allowedOrigins.map(field)) };
    this.#webauthn = new WebAuthn(this.#options);
  }
  private challengeOptions() {
    const { relyingPartyId, pairedDeviceRpId } = this.#options;
    return { rpId: relyingPartyId, ...(pairedDeviceRpId ? { pairedDeviceKeyVersion: 1 as const } : {}) };
  }
  async startRegistration(channelId: string): Promise<ServerResponse> {
    const grant = await this.#options.policy.enrollment?.(field(channelId));
    if (!grant?.account || !grant.revision) return deny();
    const challenge = token();
    return this.issue(channelId, Date.now() + (this.#options.attemptMs ?? defaultAttemptMs),
      { next: 'attest', grant: { ...grant }, challenge },
      { type: 'enroll', account: grant.account, challenge, ...this.challengeOptions() });
  }
  async revokeDevice(channelId: string, credentialId: string): Promise<boolean> {
    const { credentials, policy, relyingPartyId } = this.#options;
    const grant = await policy.revocation?.(field(channelId), field(credentialId));
    if (!grant?.account || !grant.revision) return false;
    const device = await credentials.find(credentialId);
    if (!device || device.id !== credentialId || device.account !== grant.account ||
        device.relyingPartyId !== relyingPartyId) return false;
    return credentials.revoke(grant, device);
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
    const expiresAt = Date.now() + (this.#options.attemptMs ?? defaultAttemptMs);
    return this.issue(field(channelId), expiresAt, { next: 'proof', challenge },
      { type: 'device', challenge, ...this.challengeOptions() });
  }
  async handle(request: ServerRequest): Promise<ServerResponse> {
    const channel = field(request.channelId);
    let reply: ReturnType<typeof readReply>;
    try { reply = readReply(request.bytes); } catch { return deny(); }
    const { message, step } = reply;
    const { sessions, credentials, access, policy, relyingPartyId } = this.#options;
    const state = await sessions.take(channel, step);
    if (!state || state.next !== message.type) return deny();
    const { expiresAt } = state;
    if (Date.now() >= expiresAt) return expired();

    if (state.next === 'attest') {
      if (message.type !== 'attest') return deny();
      const { grant, challenge } = state;
      const device = await this.#webauthn.register(challenge, message.proof, grant.account, message.credential);
      if (!device) return deny();
      const current = await policy.enrollment?.(channel);
      if (!current || current.account !== grant.account || current.revision !== grant.revision) return deny();
      if (Date.now() >= expiresAt) return expired();
      if (!await credentials.insert(grant, device)) return deny();
      return { status: 'registered', bytes: encode('end', { type: 'registered' }) };
    }
    if (state.next === 'proof') {
      if (message.type !== 'proof') return deny();
      const identity = await credentials.find(message.proof.id);
      if (!identity) return deny();
      const counter = await this.#webauthn.authenticate(state.challenge, message.proof, identity);
      if (counter === null || Date.now() >= expiresAt || !await credentials.advance(identity, counter)) return deny();
      const { account, credential } = identity;
      const credentialId = message.proof.id;
      const record = await access.load(account, credentialId);
      if (!record || record.account !== account || record.credentialId !== credentialId) return deny();
      const binding = { account, credentialId, revision: field(record.revision), wrapper: field(record.wrapper) };
      return this.issue(channel, expiresAt, { next: 'identity', binding },
        { type: 'credential', credential, wrapper: binding.wrapper, migration: record.supportsMigration });
    }

    const { binding } = state;
    const active = await credentials.find(binding.credentialId);
    if (!active || active.id !== binding.credentialId || active.account !== binding.account ||
        active.relyingPartyId !== relyingPartyId) return deny();
    const record = await access.load(binding.account, binding.credentialId);
    if (!record || record.account !== binding.account || record.credentialId !== binding.credentialId
      || record.revision !== binding.revision || record.wrapper !== binding.wrapper) return deny();
    if (Date.now() >= expiresAt) return expired();

    let replacement: string | undefined;
    let answer: PadAnswer | null = null;
    if (state.next === 'identity') {
      if (message.type !== 'identity' || message.account !== binding.account) return deny();
      const legacy = !record.wrapper.includes(':');
      replacement = message.replacement;
      if (legacy ? (!record.supportsMigration || !replacement?.startsWith('M2:'))
        : (!record.wrapper.startsWith('M2:') || replacement !== undefined)) return deny();
      if (!await record.checkMetadata(message.metadata)) return deny();
    } else {
      if (message.type !== 'clicks') return deny();
      replacement = state.replacement;
      answer = { kind: state.kind, id: state.padId, clicks: message.clicks };
    }
    const decision = await record.authorize(answer);
    if (Date.now() >= expiresAt) return expired();
    const pending = { binding, ...(replacement ? { replacement } : {}) };
    switch (decision?.type) {
      case 'pin':
      case 'captcha': {
        const image = field(decision.image);
        return this.issue(channel, expiresAt,
          { next: 'clicks', ...pending, kind: decision.type, padId: field(decision.id) },
          decision.type === 'pin' ? { type: 'pin', image }
            : { type: 'captcha', image, codeImage: field(decision.codeImage) });
      }
      case 'approved': break;
      default: return deny();
    }
    // No session-store write, second key lookup or policy decision after this transaction.
    const release = await policy.authorizeAndRelease(Object.freeze({
      ...binding, channelId: channel, relyingPartyId, expiresAt,
      ...(replacement ? { replacement } : {}),
    }));
    if (Date.now() >= expiresAt) return expired();
    if (release?.allowed !== true || typeof release.wrappedKey !== 'string' || !release.wrappedKey) return deny();
    const outcome = release.migration;
    if (replacement === undefined ? outcome !== 'none'
      : outcome !== 'updated' && outcome !== 'recovery-removed' && outcome !== 'deferred') return deny();
    return finish({ type: 'granted', wrappedKey: release.wrappedKey,
      recoveryRemoved: outcome === 'recovery-removed', lifetimeMs: this.#options.sessionMs ?? defaultSessionMs });
  }
}
export function createConsentServer(options: ConsentServerOptions): ConsentServer {
  return new Server(options);
}
