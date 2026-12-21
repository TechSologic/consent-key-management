import type { ConsentClient } from '@techsologic/consent-key-management/client';
import { createConsentServer, type ConsentServerOptions } from '@techsologic/consent-key-management/server';
import { createDeviceRegistrar, type RegistrationPlugins, createConsentClient, readLocalAssertion, type ClientPlugins, type DeviceAuthenticator, type Authenticator } from '@techsologic/consent-key-management/adapters';

export function configureDevice(
  authenticator: DeviceAuthenticator,
  enrollment: Omit<RegistrationPlugins, 'authenticator'>,
  access: Omit<ClientPlugins, 'authenticator'>,
) {
  return {
    registrar: createDeviceRegistrar({ ...enrollment, authenticator }),
    client: createConsentClient({ ...access, authenticator }),
  };
}

export function configureEnrollment(plugins: RegistrationPlugins) {
  return createDeviceRegistrar(plugins);
}

export function configureClient(plugins: ClientPlugins) {
  return createConsentClient(plugins);
}

export async function useSession(client: ConsentClient) {
  const result = await client.open();
  if (!result.ok) return result.reason;
  try {
    // Use result.session with the other components here.
    return 'opened';
  } finally {
    await result.session.close();
  }
}

export function configureServer(plugins: Omit<ConsentServerOptions, "relyingPartyId" | "allowedOrigins">) {
  return createConsentServer({
    ...plugins, relyingPartyId: 'app.example', allowedOrigins: ['https://app.example']
  });
}

// A browser WebAuthn wrapper or native bridge returns its provider response locally.
export function authenticatorPlugin(
  prompt: (options: Readonly<Record<string, unknown>>, signal: AbortSignal) => Promise<unknown>
): Authenticator {
  return {
    async authenticate(challenge, signal) {
      const response = await prompt(challenge.options, signal);
      if (response === null || signal.aborted) return null;
      return readLocalAssertion(challenge, response);
    }
  };
}

// The same composition works with any trusted service and no worker or legacy data.
export function createEditorClient(
  connect: ClientPlugins['connect'],
  authenticator: Authenticator,
  prompts: ClientPlugins['prompts']
): ConsentClient {
  return createConsentClient({ connect, authenticator, prompts, sessionBridge: null });
}
