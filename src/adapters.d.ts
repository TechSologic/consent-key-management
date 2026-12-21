import type { ConsentClient } from './client.js';

/** Trusted client integration only. The application wires these once. */
declare const request: unique symbol;
declare const reply: unique symbol;

/** Created by the client encoder. The adapter forwards the finalized bytes unchanged. */
export interface ConsentRequest {
  readonly [request]: true;
  readonly bytes: Uint8Array;
}
export interface ConsentTransport {
  /** Fixed, trusted service binding. Never chosen from a server reply. */
  readonly serviceId: string;
  readonly validationKey: string;
  /** Start normal access on a fresh channel. */
  start(signal: AbortSignal): Promise<Uint8Array>;
  exchange(message: ConsentRequest, signal: AbortSignal): Promise<Uint8Array>;
  /** Cancel outstanding work and retire this channel. */
  close(): void;
}

/** Provider-specific options and assertion stay on the device side of the boundary. */
export interface LocalChallenge {
  readonly [request]: 'challenge';
  readonly options: Readonly<Record<string, unknown>>;
}
export interface LocalAssertion {
  readonly [reply]: true;
}
export interface Authenticator {
  authenticate(challenge: LocalChallenge, signal: AbortSignal): Promise<LocalAssertion | null>;
}
/** Adapter helper. Validate the provider response and retain device-only fields locally. */
export declare function readLocalAssertion(challenge: LocalChallenge, providerResponse: unknown): LocalAssertion;

export interface KeypadPrompt {
  readonly image: string;
  readonly codeImage?: string;
}
export interface UserInteraction {
  /** Return null to cancel without submitting clicks. */
  keypad(kind: 'pin' | 'captcha', prompt: KeypadPrompt, signal: AbortSignal):
    Promise<readonly { x: number; y: number }[] | null>;
}
/** Only for services with existing wrapped keys requiring an approved upgrade. */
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
  startSession(payload: SessionBootstrap): Promise<void>;
  ensureReady(): Promise<void>;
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
export declare function createConsentClient(plugins: ClientPlugins): ConsentClient;
