# Standalone v2 integration

[Documentation](README.md) · [Architecture](ARCHITECTURE.md)

Use the [developer guide](DEVELOPER.md#standalone-v2-pair) for client and service examples. This guide covers the v2 session lifecycle, enrollment, device providers and prompts.

## Application interface

The application receives a configured ConsentClient (`/client`) object.
Opening a session requires no knowledge of the platform, transport or key formats.

```ts
import type { ConsentClient, ConsentSession } from '@techsologic/consent-key-management/client';

export async function withSession(
  client: ConsentClient,
  useSession: (session: ConsentSession) => Promise<void>,
  showOutcome: (reason: string) => void,
) {
  const result = await client.open();
  if (!result.ok) return showOutcome(result.reason);
  try {
    await useSession(result.session);
  } finally {
    const cleanup = await result.session.close();
    if (!cleanup.ok) showOutcome(cleanup.reason);
  }
}
```

Pass an optional abort signal to cancel opening. Cancellation, denial, expiry
and unavailability are ordinary outcomes. Report unexpected defects separately
without including secrets. Closing a session is idempotent and immediately
ends local authority. The closed signal also covers expiry and transport revocation. Close the current session before opening another.

### Cancellation and cleanup

The caller’s signal applies only while opening. After success, close the returned session explicitly. Expiry starts when the grant arrives and includes worker startup time. Pending prompts stop on cancellation or revocation. Late responses cannot publish a session. If registration or final authorization was already submitted, the host must reconcile the outcome before retrying.

Use `ConsentTransport.revoked` for withdrawal of authorization and the required
`ConsentTransport.closed` signal for transport shutdown. Both invalidate an
active session immediately. During sign-in, an abort reason of `expired` on the
transport's closed signal reports expiry. An `outcome-unknown` reason reports
possible dispatch even if the caller cancelled while a migration was pending.
`RegistrationTransport.closed` is also required; closure before attestation
stops enrollment, and closure after dispatch reports `outcome-unknown`.
A failed potentially committing migration exchange, a terminal denial or
expiry after replacement submission, or local startup failure after a grant
also reports `outcome-unknown` if a JavaScript adapter omits the closed signal.
Before a potentially committing exchange, other transport closures report
unavailability. Do not retry an uncertain write.
Reconcile with the service and retrieve any committed recovery notice.

Calling `session.close()` disables retained keys and aborts `session.closed` synchronously. Await the returned promise to observe cleanup. Repeated calls return the same promise, including after expiry or revocation. A failed cleanup returns `{ ok: false, reason: 'unavailable' }`. A failed worker shutdown is retried before the next connection. An open during ongoing cleanup returns unavailable.

## Registration and credential lifecycle

The host must authorize enrollment before a device can join an account. The registration API has no authority to decide who may recover an account.

Trusted integration code configures the registrar and client once. Expose the resulting objects to application code.

```ts
import {
  createDeviceRegistrar, createConsentClient,
  type RegistrationPlugins, type ClientPlugins, type DeviceAuthenticator,
} from '@techsologic/consent-key-management/adapters';

export function configure(
  authenticator: DeviceAuthenticator,
  registration: Omit<RegistrationPlugins, 'authenticator'>,
  access: Omit<ClientPlugins, 'authenticator'>,
) {
  return {
    registrar: createDeviceRegistrar({ ...registration, authenticator }),
    client: createConsentClient({ ...access, authenticator }),
  };
}
```

Call `registrar.register(signal)` only for an authorized enrollment. Check
`result.ok`. If attestation was submitted but the reply was lost or invalid,
the result is `outcome-unknown`; read the authoritative credential record before
retrying enrollment. A received `registered`, `denied`, or `expired` reply gives
a definite result. Later, when the user requests access, call
`client.open(signal)` separately.

If a legacy metadata migration may have been submitted, `client.open()` returns
`outcome-unknown` for a lost reply, a terminal denial or expiry, or failed local
startup after a grant, even if a JavaScript transport omits its `closed` signal.
A received denial or expiry contains no wrapped key, but does not prove the
recovery configuration is unchanged. A lost reply cannot establish whether a
grant was sent. Reconcile the authoritative wrapper and recovery state before
retrying. Denial and expiry without a submitted
replacement remain definite.

Use one `DeviceAuthenticator` for both operations. Its `register` method receives local creation options and returns the platform’s JSON registration response. Its `authenticate` method passes the JSON assertion through `readLocalAssertion(challenge, response)`. Each entry point requires only its own method. The two challenges have distinct types. Never send creation options or the local assertion object over the channel.

The platform supplies credential creation and assertion prompts in WebAuthn JSON form. Map a user cancellation to null. Provisioning supplies a disposable copy of the already authorized account access key. The library generates the device key, constructs the local creation options, writes the G2 envelope, extracts the returning user handle and opens the credential. The handle and creation options stay inside the trusted device boundary.

On the server, route enrollment to `startRegistration(channelId)` and sign-in to `start(channelId)`. Both continue through `handle(request)`. Only a final authorized sign-in can create an application session. Route an authorized device removal to `revokeDevice(channelId, credentialId)`. The host must supply independent enrollment and revocation policy decisions. Missing policy methods deny those operations.

The package verifies responses using [SimpleWebAuthn](https://simplewebauthn.dev/docs/packages/server). CredentialRepository supplies find, advance, insert and revoke. Store COSE bytes losslessly, enforce the transactional conditions in the interface and propagate revocation to live channels. Supported device paths include discoverable WebAuthn passkeys, passkeys with a companion key and standalone native v1 credentials. Account creation, invitation authorization and recovery remain host responsibilities.

## Paired native devices

Pairing is opt-in. Configure `pairedDeviceRpId` on the server and on the trusted native channel. Select the native relying party from trusted endpoint configuration. Keep platform support, endpoint selection, local signing and key storage in the host. Browser-only integrations can omit the option.

The device plugin receives `challenge.pairedDevice` only when both sides support pairing. Use its version and trusted RP to select the local provider. Return the provider’s v1 proof during registration and use `readLocalAssertion` for sign-in. Never put the user handle in a service request. If pairing is required by product policy, the host must explicitly require a paired record before insertion. An ordinary passkey is still supported on a pairing-capable service.

Persist the optional `pairedDeviceKey` beside the primary COSE public key and retain `deviceKeyOnlyVersion` for newly enrolled native-only records. A companion assertion leaves the primary counter unchanged. The repository must still check the current binding and active status. See [protocol details](PROTOCOL.md#paired-device-extension).

Run `npm test` to exercise passkey, companion and native-only paths with synthetic devices.

## Server-selected prompts

The application still calls `client.open()`. The server calls `AccessRecord.authorize(null)` after checking the credential binding and metadata. On each reply it calls `authorize(answer)` with the kind and pad ID from server state and coordinates from the client.

| Host decision | Library action |
| --- | --- |
| `denied` or missing decision | Stop before releasing a wrapped key. |
| `pin` with id and image | Ask the client to display the PIN pad. |
| `captcha` with id, image and codeImage | Display the keypad and the code image. |
| `approved` | Prompts are satisfied. Invoke the final host transaction. |

The trusted host owns pad mappings, attempt limits and all required checks. Only return `approved` when account policy is satisfied, including on accounts with no PIN. Do not treat a missing configuration or an unavailable store as approval.

## Using the library in another application

Supply a transport, authenticator, prompts and any local session
bridge at configuration time. For example, a document editor can use
`client.open()` and close the session when the user closes the document.
Only the host knows which application resource the session belongs to.

Every service runs the same consent flow. The verified credential must bind
to the same account before a key can be released. The host configures the
trusted endpoint and policy, with no deployment or identity-mode flag.
Applications without legacy keys can omit the migration plugin. A required
upgrade without that plugin stops access. Applications without a separate
runtime use `sessionBridge: null`. A bridge receives only local session material.
Keep application field names in the adapter. See [data compatibility](COMPATIBILITY.md) when upgrading an integration.
