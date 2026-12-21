import { openSafe, type OpenSafeOptions } from '@techsologic/consent-key-management/client';
import { createAccessServer, type ServerRequest, type AccessStore, type AccessPolicy, type ChannelStore } from '@techsologic/consent-key-management/server';
import type { ClientPlugins } from '@techsologic/consent-key-management/client';
import { readLocalAssertion, type SafeDevice } from '@techsologic/consent-key-management/adapters';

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

// A browser WebAuthn wrapper or native bridge returns its provider response locally.
export function devicePlugin(
  prompt: (options: Readonly<Record<string, unknown>>, signal: AbortSignal) => Promise<unknown>
): SafeDevice {
  return {
    async authenticate(challenge, signal) {
      const response = await prompt(challenge.options, signal);
      if (response === null || signal.aborted) return null;
      return readLocalAssertion(challenge, response);
    }
  };
}

export function openOnPlatform(plugins: ClientPlugins, signal: AbortSignal) {
  return openSafe({ ...plugins, signal });
}
