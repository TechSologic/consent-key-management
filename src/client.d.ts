/** Normal online Safe access. Supplied by the application at startup. */
export interface SafeAccess {
  /** One active attempt. Expected failures and cancellation resolve to a result. */
  open(signal?: AbortSignal): Promise<OpenResult>;
}

export type OpenResult =
  | { readonly ok: true; readonly session: SafeSession }
  | { readonly ok: false; readonly reason: 'cancelled' | 'denied' | 'expired' | 'unavailable' };

declare const liveSession: unique symbol;
export interface SafeSession {
  readonly [liveSession]: true;
  /** Aborted on close, expiry, replacement or revocation. */
  readonly closed: AbortSignal;
  /** Idempotent. Local access ends synchronously, even when offline. */
  close(): void;
}
