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
