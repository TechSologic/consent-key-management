import type { ConsentClient, ConsentSession, ConsentResult } from '@techsologic/consent-key-management/client';
import type { ConsentTransport, LocalAssertion } from '@techsologic/consent-key-management/adapters';
import type { Authenticator } from '@techsologic/consent-key-management/adapters';

declare const result: ConsentResult, session: ConsentSession;
declare const assertion: LocalAssertion, connection: ConsentTransport, signal: AbortSignal;
// @ts-expect-error Must handle a failed attempt before using a session.
result.session.close();
// @ts-expect-error The session exposes no raw master key.
session.masterKey;
// @ts-expect-error A provider assertion isn't an encoded API callback.
connection.exchange(assertion, signal);
declare const access: ConsentClient;
// @ts-expect-error The application never supplies a credential or PIN to open.
access.open('0000');

// @ts-expect-error Provider objects must pass through the local assertion reader.
const rawDevice: Authenticator = { authenticate: async () => ({ response: {} }) };

declare const update: import('@techsologic/consent-key-management/server').PendingKeyUpdate;
// @ts-expect-error A caller cannot change the record or recovery action at commit.
update.commit('another-access');
declare const bootstrap: import('@techsologic/consent-key-management/adapters').SessionBootstrap;
// @ts-expect-error Session bootstrap material cannot be sent as a service request.
connection.exchange(bootstrap, signal);

// The transport cannot select an alternate consent path.
// @ts-expect-error Deployment is not part of the protocol.
connection.deployment;
// @ts-expect-error Identity binding is mandatory and has no host-selected mode.
connection.accountIdentification;

import type { DeviceAuthenticator, LocalChallenge, RegistrationChallenge } from '@techsologic/consent-key-management/adapters';
declare const device: DeviceAuthenticator, enrollment: RegistrationChallenge, login: LocalChallenge;
// @ts-expect-error Local creation options must stay on the registration path.
device.authenticate(enrollment, signal);
// @ts-expect-error Authentication challenges cannot initiate registration.
device.register(login, signal);
