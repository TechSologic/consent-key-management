/** Proposed @techsologic/consent-key-management/server. No DOM or client imports. */
export interface ServerRequest {
  /** From the server's authenticated channel, never from the callback body. */
  readonly channelId: string;
  readonly bytes: Uint8Array;
}
export type ServerResponse =
  | { readonly status: 'continue' | 'authorized'; readonly bytes: Uint8Array }
  | { readonly status: 'denied'; readonly bytes: Uint8Array };

export interface AccessServer {
  start(channelId: string): Promise<ServerResponse>;
  handle(request: ServerRequest): Promise<ServerResponse>;
}

/** In-process views only. Adapters retain existing storage formats and transaction rules. */
export interface AccessRecord {
  readonly revision: string;
  readonly state: Uint8Array;
}
export interface AccessStore {
  load(accessId: string): Promise<AccessRecord | null>;
  /** Atomically check revision and consume the step. A conflict ends this request. */
  commit(accessId: string, expectedRevision: string, nextState: Uint8Array): Promise<boolean>;
}
export interface ChannelStore {
  /** Reserve a fresh step. Never reuse a consumed step ID. Expiry is Unix milliseconds. */
  create(channelId: string, stepId: string, state: Uint8Array, expiresAt: number): Promise<boolean>;
  /** Atomically consume the current step. Missing, expired or consumed steps return null. */
  consume(channelId: string, stepId: string): Promise<Uint8Array | null>;
}
export interface AccessPolicy {
  /** Deployment restrictions can veto access. They cannot grant it. */
  check(accessId: string, channelId: string): Promise<'continue' | 'deny'>;
}
/** Deployment plugins implement persistence and additional access restrictions. */
export interface ServerPlugins {
  readonly store: AccessStore;
  readonly policy: AccessPolicy;
  /** Deployment's existing channel and challenge state, including single-use consumption. */
  readonly channels: ChannelStore;
}

export interface AccessServerOptions extends ServerPlugins {
  readonly relyingPartyId: string;
  readonly allowedOrigins: readonly string[];
}
export declare function createAccessServer(options: AccessServerOptions): AccessServer;
