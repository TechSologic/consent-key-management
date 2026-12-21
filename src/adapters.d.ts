import type { SafeAccess } from './client.js';

/** Trusted client integration only. The application wires these once. */
declare const request: unique symbol;
declare const reply: unique symbol;

/** Created by the client encoder. The adapter forwards the finalized bytes unchanged. */
export interface AccessRequest {
  readonly [request]: true;
  readonly bytes: Uint8Array;
}
export interface SafeConnection {
  /** Fixed, trusted service binding. Never chosen from a server reply. */
  readonly serviceId: string;
  readonly deployment: 'managed' | 'node';
  readonly validationKey: string;
  /** Start normal access on a fresh channel. */
  start(signal: AbortSignal): Promise<Uint8Array>;
  exchange(message: AccessRequest, signal: AbortSignal): Promise<Uint8Array>;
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
export interface SafeDevice {
  authenticate(challenge: LocalChallenge, signal: AbortSignal): Promise<LocalAssertion | null>;
}
/** Adapter helper. Validate the provider response and retain device-only fields locally. */
export declare function readLocalAssertion(challenge: LocalChallenge, providerResponse: unknown): LocalAssertion;

export interface KeypadPrompt {
  readonly image: string;
  readonly codeImage?: string;
}
export interface AccessPrompts {
  /** Return null to cancel without submitting clicks. */
  keypad(kind: 'pin' | 'captcha', prompt: KeypadPrompt, signal: AbortSignal):
    Promise<readonly { x: number; y: number }[] | null>;
  confirmKeyUpdate(signal: AbortSignal): Promise<boolean>;
  /** Reflect a committed service change even if local startup later fails. */
  recoveryRemoved(): Promise<void>;
}
export interface MigrationGuard {
  /** Pin the approved wrapper locally. Reject a changed wrapper or unavailable guard. */
  assertConsistent(accessID: string, wrappedKey: string): Promise<void>;
}

/** Trusted, in-process worker bridge only. Never send this payload to a service. */
export interface WorkerBootstrap {
  readonly ClientDataMasterKey: Uint8Array | CryptoKey;
  readonly RAWSessionKey: ArrayBuffer | CryptoKey;
  readonly deviceArchiveCache?: true;
}
export interface WorkerSession {
  /** Consume transient copies. Clear byte buffers even on error. */
  startSession(payload: WorkerBootstrap): Promise<void>;
  ensureReady(): Promise<void>;
  closeSession(): Promise<void>;
}

export interface ClientPlugins {
  /** Capture the trusted service binding and open a fresh transport for each attempt. */
  connect(signal: AbortSignal): Promise<SafeConnection>;
  readonly device: SafeDevice;
  readonly prompts: AccessPrompts;
  readonly migrationGuard: MigrationGuard;
  /** Null only when the platform has no worker support. A failed worker is an error. */
  readonly worker: WorkerSession | null;
}
export declare function createSafeAccess(plugins: ClientPlugins): SafeAccess;
