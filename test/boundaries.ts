import { openSafe, type SafeSession, type OpenResult } from '@techsologic/consent-key-management/client';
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
// @ts-expect-error A PIN string doesn't represent the keypad ceremony.
openSafe({ connection, device: { authenticate: async () => null }, requestPin: async () => '0000' });

// @ts-expect-error Provider objects must pass through the local assertion reader.
const rawDevice: SafeDevice = { authenticate: async () => ({ response: {} }) };

declare const record: import('@techsologic/consent-key-management/server').AccessRecord;
// @ts-expect-error The loaded record owns its identity and revision.
record.commit('another-access', 'other-revision', new Uint8Array());
