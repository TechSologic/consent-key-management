
import type { PairedDeviceProof } from './protocol.js';
export type { PairedDeviceProof } from './protocol.js';

/** Trusted client integration only. The application wires these once. */
declare const request: unique symbol;
declare const reply: unique symbol;

/** Created by the client encoder. The adapter forwards the finalized bytes unchanged. */
export interface ConsentRequest {
  readonly [request]: true;
  readonly bytes: Uint8Array;
}
interface Channel {
  /** Fixed, trusted service binding. Never chosen from a server reply. */
  readonly serviceId: string;
  readonly relyingPartyId: string;
  /** Trusted native RP from the host endpoint. Omit for a browser-only connection. */
  readonly pairedDeviceRpId?: string;
  readonly revoked?: AbortSignal;
  exchange(message: ConsentRequest, signal: AbortSignal): Promise<Uint8Array>;
  /** Cancel outstanding work and retire this channel. */
  close(): void;
}

export interface ConsentTransport extends Channel {
  /** Required transport termination, separate from account revocation. Abort with
   * 'outcome-unknown' before rejecting a possibly dispatched exchange. Use
   * 'expired' for expiry and 'closed' for local close. */
  readonly closed: AbortSignal;
  readonly channelKey?: CryptoKey;
  /** Start normal access on a fresh channel. */
  start(signal: AbortSignal): Promise<Uint8Array>;
}

/** Provider-specific options and assertion stay on the device side of the boundary. */
interface DeviceOptions {
  /** Present only when the trusted endpoint and server both support pairing. */
  readonly pairedDevice?: { readonly version: 1; readonly relyingPartyId: string };
}
export interface LocalChallenge extends DeviceOptions {
  readonly [request]: 'challenge';
  readonly options: Readonly<Record<string, unknown> & {
    challenge: string;
    rpId: string;
    userVerification: 'required';
  }>;
}
export interface LocalAssertion {
  readonly [reply]: true;
}
export interface RegistrationChallenge extends DeviceOptions {
  readonly [request]: 'registration';
  readonly options: Readonly<Record<string, unknown> & {
    challenge: string;
    rp: { id: string; name: string };
    user: { id: string; name: string; displayName: string };
  }>;
}

/** One device implementation can serve both entry points. Return null on user cancellation. */
export interface DeviceAuthenticator {
  /** Invoke the platform's credential creation UI. Never log or forward the options. */
  register(challenge: RegistrationChallenge, signal: AbortSignal): Promise<{
    type: string; id: string; rawId: string;
    pairedDeviceKey?: PairedDeviceProof;
    deviceKeyOnlyVersion?: 1;
    response: { clientDataJSON: string; attestationObject: string };
  } | null>;

  authenticate(challenge: LocalChallenge, signal: AbortSignal): Promise<LocalAssertion | null>;
}

export type Authenticator = Pick<DeviceAuthenticator, 'authenticate'>;

export interface KeypadPrompt {
  readonly image: string;
  readonly codeImage?: string;
}
export interface UserInteraction {
  /** Return null to cancel without submitting clicks. */
  keypad(kind: 'pin' | 'captcha', prompt: KeypadPrompt, signal: AbortSignal):
    Promise<readonly { x: number; y: number }[] | null>;
}
/** Request approval and check consistency before upgrading a legacy metadata wrapper. */
export interface KeyMigration extends MigrationGuard {
  confirmKeyUpdate(signal: AbortSignal): Promise<boolean>;
  /** Reflect a committed service change even if local startup later fails. */
  recoveryRemoved(): Promise<void>;
}
export interface MigrationGuard {
  /** Pin the approved wrapper locally. Reject a changed wrapper or unavailable guard. */
  assertConsistent(accessId: string, wrappedKey: string): Promise<void>;
}

/** Trusted, in-process session bridge only. Never send this payload to a service. */
export interface SessionBootstrap {
  readonly dataKey: Uint8Array | CryptoKey;
  readonly channelKey: ArrayBuffer | CryptoKey;
  readonly deviceCache?: true;
}
export interface SessionBridge {
  /** Consume transient copies. Clear byte buffers even on error. */
  startSession(payload: SessionBootstrap, signal: AbortSignal): Promise<void>;
  ensureReady(signal: AbortSignal): Promise<void>;
  /** Invalidate outstanding startup work. Must be safe to retry after failure. */
  closeSession(): Promise<void>;
}

export interface ClientPlugins {
  /** Capture the trusted service binding and open a fresh transport for each attempt. */
  connect(signal: AbortSignal): Promise<ConsentTransport>;
  readonly authenticator: Authenticator;
  readonly prompts: UserInteraction;
  /** Stop before opening a legacy wrapper if this plugin is missing. */
  readonly migration?: KeyMigration;
  /** Null only when the platform has no separate session runtime. A failed bridge is an error. */
  readonly sessionBridge: SessionBridge | null;
}
export { createConsentClient } from './runtime.js';
export { readLocalAssertion } from './device.js';

export interface RegistrationTransport extends Channel {
  /** Required lifecycle signal. Abort on transport shutdown. */
  readonly closed: AbortSignal;
  startRegistration(signal: AbortSignal): Promise<Uint8Array>;
}
export interface RegistrationPlugins {
  readonly label: string;
  connect(signal: AbortSignal): Promise<RegistrationTransport>;
  /** Return a disposable copy for the independently authorized account only. */
  provision(account: string, signal: AbortSignal): Promise<Uint8Array | null>;
  readonly authenticator: Pick<DeviceAuthenticator, 'register'>;
}
export { createDeviceRegistrar } from './registration.js';
