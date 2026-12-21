import type { SafeAccess } from '@techsologic/consent-key-management/client';
import { createAccessServer, type AccessPolicy } from '@techsologic/consent-key-management/server';
import { createSafeAccess, readLocalAssertion, type ClientPlugins, type SafeDevice } from '@techsologic/consent-key-management/adapters';

export function configureClient(plugins: ClientPlugins) {
  return createSafeAccess(plugins);
}

export async function useSafe(access: SafeAccess) {
  const result = await access.open();
  if (!result.ok) return result.reason;
  try {
    // Use result.session with the other components here.
    return 'opened';
  } finally {
    result.session.close();
  }
}

export function configureServer(policy: AccessPolicy) {
  return createAccessServer({
    policy, relyingPartyId: 'safe.example', allowedOrigins: ['https://safe.example']
  });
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
