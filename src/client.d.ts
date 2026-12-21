/** Proposed @techsologic/consent-key-management/client. Normal online access only. */
import type { SafeDevice, SafeConnection } from './adapters.js';

/** Trusted platform plugins, supplied for this access attempt only. */
export interface ClientPlugins {
  readonly connection: SafeConnection;
  readonly device: SafeDevice;
  /** Return null to cancel. Coordinates are relative to the original keypad image. */
  readonly requestPin: (imageUrl: string, signal: AbortSignal) =>
    Promise<readonly { x: number; y: number }[] | null>;
  readonly requestCaptcha?: (imageUrl: string, signal: AbortSignal) =>
    Promise<readonly { x: number; y: number }[] | null>;
  /** Only for a supported legacy metadata upgrade. Missing means decline. */
  readonly confirmKeyUpdate?: (signal: AbortSignal) => Promise<boolean>;
}

export interface OpenSafeOptions extends ClientPlugins {
  readonly signal?: AbortSignal;
}

export type OpenFailure = 'cancelled' | 'denied' | 'expired' | 'update-required'
  | 'unsupported' | 'unavailable' | 'invalid-response';

export type OpenResult =
  | { readonly ok: true; readonly session: SafeSession }
  | { readonly ok: false; readonly reason: OpenFailure };

export declare function openSafe(options: OpenSafeOptions): Promise<OpenResult>;

declare const liveSession: unique symbol;
export interface SafeSession {
  readonly [liveSession]: true;
  /** Aborted on close, expiry, replacement or revocation. */
  readonly closed: AbortSignal;
  /** Idempotent. Local access ends synchronously, even when offline. */
  close(): void;
}
