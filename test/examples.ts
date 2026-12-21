import { openSafe, type OpenSafeOptions } from '@techsologic/consent-key-management/client';
import { createAccessServer, type ServerRequest, type AccessStore, type AccessPolicy, type ChannelStore } from '@techsologic/consent-key-management/server';

export async function open(options: OpenSafeOptions) {
  const result = await openSafe(options);
  if (!result.ok) return { reason: result.reason };
  return { session: result.session };
}

export async function handle(request: ServerRequest, store: AccessStore, policy: AccessPolicy, channels: ChannelStore) {
  const server = createAccessServer({
    store, policy, channels, relyingPartyId: 'safe.example', allowedOrigins: ['https://safe.example']
  });
  return server.handle(request);
}
