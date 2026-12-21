/** Proposed @techsologic/consent-key-management/server. No DOM or client imports. */
export interface ServerRequest {
  /** From the server's authenticated channel, never from the callback body. */
  readonly channelId: string;
  readonly bytes: Uint8Array;
}
export type ServerResponse =
  | { readonly status: 'continue' | 'authorized'; readonly bytes: Uint8Array }
  | { readonly status: 'denied'; readonly bytes: Uint8Array };

export interface ConsentServer {
  start(channelId: string): Promise<ServerResponse>;
  handle(request: ServerRequest): Promise<ServerResponse>;
}

/**
 * A pending update bound to the original account, credential, wrapper and policy snapshot.
 * Created by the host only after final checks. No generic record replacement.
 */
export interface PendingKeyUpdate {
  /** Commit once, checking the original binding atomically. A conflict denies access. */
  commit(): Promise<'updated' | 'recovery-removed' | 'deferred' | 'conflict'>;
}

/** Keep the host's existing authenticated flow state and persistence boundary. */
export interface AccessPolicy {
  /** Existing deployment checks still run after the key callback. */
  finalize(channelId: string): Promise<
    | { readonly allowed: false }
    | { readonly allowed: true; readonly update: PendingKeyUpdate | null }
  >;
}

export interface ConsentServerOptions {
  readonly policy: AccessPolicy;
  readonly relyingPartyId: string;
  readonly allowedOrigins: readonly string[];
}
export declare function createConsentServer(options: ConsentServerOptions): ConsentServer;
