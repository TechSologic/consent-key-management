import type { KeyManager } from "./keys.js";
export type { KeyManager, KeyResult } from "./keys.js";

/** Online access to a protected resource. Supplied by the application at startup. */
export interface ConsentClient {
  /** One active attempt. Expected failures and cancellation resolve to a result. */
  open(signal?: AbortSignal): Promise<ConsentResult>;
}

type ConsentFailure = { readonly ok: false; readonly reason: 'cancelled' | 'denied' | 'expired' | 'unavailable' };

export type ConsentResult =
  | { readonly ok: true; readonly session: ConsentSession }
  | ConsentFailure
  /** Reconcile a possibly committed operation with the service before retrying. */
  | { readonly ok: false; readonly reason: 'outcome-unknown' };

export type CloseResult = { readonly ok: true } | { readonly ok: false; readonly reason: 'unavailable' };

declare const liveSession: unique symbol;
export interface ConsentSession {
  readonly [liveSession]: true;
  readonly keys: KeyManager;
  /** Aborted on close, expiry or revocation. */
  readonly closed: AbortSignal;
  /** Local access ends synchronously. Repeated calls return the same cleanup promise. */
  close(): Promise<CloseResult>;
}

export type RegistrationResult = { readonly ok: true } | Extract<ConsentResult, { ok: false }>;
export interface DeviceRegistrar {
  /** Registration does not create a session. Reconcile an uncertain post-attestation result before retrying. */
  register(signal?: AbortSignal): Promise<RegistrationResult>;
}
