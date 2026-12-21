import type { KeyManager } from "./keys.js";
export type { KeyManager, KeyResult } from "./keys.js";

/** Online access to a protected resource. Supplied by the application at startup. */
export interface ConsentClient {
  /** One active attempt. Expected failures and cancellation resolve to a result. */
  open(signal?: AbortSignal): Promise<ConsentResult>;
}

export type ConsentResult =
  | { readonly ok: true; readonly session: ConsentSession }
  | { readonly ok: false; readonly reason: 'cancelled' | 'denied' | 'expired' | 'unavailable' };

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
  /** Registration does not create a session. */
  register(signal?: AbortSignal): Promise<RegistrationResult>;
}
