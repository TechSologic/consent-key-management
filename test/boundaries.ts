import type { SafeAccess, SafeSession, OpenResult } from '@techsologic/consent-key-management/client';
import type { SafeConnection, LocalAssertion } from '@techsologic/consent-key-management/adapters';
import type { SafeDevice } from '@techsologic/consent-key-management/adapters';

declare const result: OpenResult, session: SafeSession;
declare const assertion: LocalAssertion, connection: SafeConnection, signal: AbortSignal;
// @ts-expect-error Must handle a failed attempt before using a session.
result.session.close();
// @ts-expect-error The session exposes no raw master key.
session.masterKey;
// @ts-expect-error A provider assertion isn't an encoded API callback.
connection.exchange(assertion, signal);
declare const access: SafeAccess;
// @ts-expect-error The application never supplies a credential or PIN to open.
access.open('0000');

// @ts-expect-error Provider objects must pass through the local assertion reader.
const rawDevice: SafeDevice = { authenticate: async () => ({ response: {} }) };

declare const update: import('@techsologic/consent-key-management/server').PendingKeyUpdate;
// @ts-expect-error A caller cannot change the record or recovery action at commit.
update.commit('another-access');
// @ts-expect-error Worker bootstrap material cannot be sent as a service request.
connection.exchange({ ClientDataMasterKey: new Uint8Array(), RAWSessionKey: new ArrayBuffer(0) }, signal);
