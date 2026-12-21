# Consent and Key Management

For existing WebAuthn clients, see [device credential integration](HOST-INTEGRATION.md).
The browser-only `/device` entry point requires Web Crypto and no server dependencies.


`@techsologic/consent-key-management` is a private standalone implementation of WebAuthn device registration, consent and revocation. It has no production connections. The [v2 protocol](PROTOCOL.md) describes each callback and host obligation.

## Run locally

Use Node 24 and npm in this checkout. Both tests and demo require the Chromium headless shell for the pinned Playwright version. If absent, run `npx playwright-core install chromium --only-shell` after npm ci. Browser tooling is a development dependency only.

```sh
npm ci --ignore-scripts
npm test
npm run demo
```

The demo registers a fresh virtual CTAP2 device through the Chromium WebAuthn API on a locally intercepted origin. SimpleWebAuthn verifies registration and signed assertions on the server. The account data, PIN pad, repositories and in-process transport are synthetic. It uses Web Crypto and the AWS Encryption SDK for real key handling. The Node demo supplies the browser SDK's self global before import. The library leaves host globals unchanged.

The application receives session.keys with encrypt(objectId, bytes) and decrypt(objectId, bytes). Each returns a result containing data on success or a reason on failure. Object IDs are public authenticated context. The standalone consentObject format is for the example document. Existing product record and backup codecs remain separate. Keep raw credentials and bootstrap material inside trusted plugins.

## One package for every host

Use the same version of `@techsologic/consent-key-management` for the managed
and self-hosted clients and servers. These are subpath exports of one tarball.

| Import suffix | Purpose |
| --- | --- |
| `/client` | DeviceRegistrar, ConsentClient, ConsentSession, KeyManager and results |
| `/adapters` | createDeviceRegistrar, createConsentClient and trusted client plugins |
| `/server` | createConsentServer, ConsentServer and service policy |

Keep the server entry point free of browser dependencies. Client imports must
never include a server implementation. No platform-specific package builds.

## Registration and credential lifecycle

See [Recovery boundaries](RECOVERY.md) for the managed and node state transitions, timing differences and the limits of reusing registration for account recovery.

Trusted integration code configures the registrar and client once. Expose the resulting objects to application code.

```ts
const registrar = createDeviceRegistrar({ ...registrationPlugins, authenticator });
const client = createConsentClient({ ...clientPlugins, authenticator });
const registration = await registrar.register(signal);
if (!registration.ok) return registration.reason;
// Open separately when the user requests access.
return client.open(signal);
```

Use one `DeviceAuthenticator` for both operations. Its `register` method receives local creation options and returns the platform’s JSON registration response. Its `authenticate` method passes the JSON assertion through `readLocalAssertion(challenge, response)`. Each entry point requires only its own method. The two challenges have distinct types. Never send creation options or the local assertion object over the channel.

The platform supplies credential creation and assertion prompts in WebAuthn JSON form. Map a user cancellation to null. Provisioning supplies a disposable copy of the already authorized account access key. The library generates the device key, constructs the local creation options, writes the G2 envelope, extracts the returning user handle and opens the credential. The handle and creation options stay inside the trusted device boundary.

**Upgrading from 0.1.0-alpha.4** — Deploy matching v2 clients and services and drain or discard outstanding v1 steps. There is no fallback. Replace `AccessPolicy.finalize`, `PendingKeyUpdate` and `AccessRecord.releaseWrappedKey` with one `AccessPolicy.authorizeAndRelease` transaction. Move every key-access veto into or ahead of that transaction. Only a terminal grant carries the wrapped data key. Remove the `install` and `installed` exchange. Stored credentials, key wrappers and native v1 proofs keep their existing encodings.

On the server, route enrollment to `startRegistration(channelId)` and sign-in to `start(channelId)`. Both continue through `handle(request)`. Only a final authorized sign-in can create an application session. Route an authorized device removal to `revokeDevice(channelId, credentialId)`. The host must supply independent enrollment and revocation policy decisions. Missing policy methods deny those operations.

See the [host integration guide](HOST-INTEGRATION.md) for the server WebAuthn adapter and encrypted terminal grant. The package verifies responses using [SimpleWebAuthn](https://simplewebauthn.dev/docs/packages/server). CredentialRepository supplies find, advance, insert and revoke. Store COSE bytes losslessly, enforce the transactional conditions in the interface and propagate revocation to live channels. Supported device paths include discoverable WebAuthn passkeys, passkeys with a companion key and standalone native v1 credentials. Account creation, invitation authorization and recovery remain host responsibilities.

## Paired native devices

Pairing is opt-in. Configure `pairedDeviceRpId` on the server and on the trusted native channel. Managed uses its configured relying party. A node supplies the existing native relying party derived from its service identity. Keep platform support, endpoint selection, local signing and key storage in the host. Browser-only integrations can omit the option.

The device plugin receives `challenge.pairedDevice` only when both sides support pairing. Use its version and trusted RP to select the local provider. Return the provider’s v1 proof during registration and use `readLocalAssertion` for sign-in. Never put the user handle in a service request. If pairing is required by product policy, the host must explicitly require a paired record before insertion. An ordinary passkey is still supported on a pairing-capable service.

Persist the optional `pairedDeviceKey` beside the primary COSE public key and retain `deviceKeyOnlyVersion` for newly enrolled native-only records. A companion assertion leaves the primary counter unchanged. The repository must still check the current binding and active status. See [protocol details](PROTOCOL.md#paired-device-extension) and the [architecture review](ARCHITECTURE-REVIEW.md).

Run `npm test` for isolated tests. With the sibling managed client, managed server and federated node checkouts and their dependencies present, run `npm run test:hosts` for the adapter and verifier comparisons. Neither test suite requires a live account or a production service.

## Server-selected prompts

The application still calls `client.open()`. The server calls `AccessRecord.authorize(null)` after checking the credential binding and metadata. On each reply it calls `authorize(answer)` with the kind and pad ID from server state and coordinates from the client.

| Host decision | Library action |
| --- | --- |
| `denied` or missing decision | Stop before releasing a wrapped key. |
| `pin` with id and image | Ask the client to display the PIN pad. |
| `captcha` with id, image and codeImage | Display the keypad and the code image. |
| `approved` | Prompts are satisfied. Invoke the final host transaction. |

The trusted host owns pad mappings, attempt limits and all required checks. Only return `approved` when account policy is satisfied, including on accounts with no PIN. Do not treat a missing configuration or an unavailable store as approval.

### Migrating from alpha.1

Replace the server adapter’s `issuePad` and `checkPad` with `authorize`. Existing PIN callbacks and stored credential formats are unchanged. Deploy matching clients before enabling other prompt sequences. Finish or expire outstanding attempts before switching the session store to the new pending-step shape. The service must retain the pad kind with the ID.

## Future CLI client

The planned Python client for agent-mcp will share the protocol contract.
Keep serialized messages independent of TypeScript classes, browser APIs and
npm. Before implementing that client, document the agent flow separately and
supply language-neutral synthetic fixtures for encoding, decoding and expected
outcomes. A CLI must follow its own authorization policy. The standalone runtime
covers device registration, registered-device access and revocation.

## Application interface

The application receives a configured [ConsentClient](src/client.ts) object.
Opening a session requires no knowledge of the platform, transport or key formats.

```ts
const result = await client.open();
if (!result.ok) return showOutcome(result.reason);

try {
  await useSession(result.session);
} finally {
  const cleanup = await result.session.close();
  if (!cleanup.ok) showOutcome(cleanup.reason);
}
```

Pass an optional abort signal to cancel opening. Cancellation, denial, expiry
and unavailability are ordinary outcomes. Report unexpected defects separately
without including secrets. Closing a session is idempotent and immediately
ends local authority. The closed signal also covers expiry and transport revocation. Close the current session before opening another.

### Cancellation and cleanup

The caller’s signal applies only while opening. After success, close the returned session explicitly. Expiry starts when the grant arrives and includes worker startup time. Pending prompts stop on cancellation or revocation. Late responses cannot publish a session. If registration or final authorization was already submitted, the host must reconcile the outcome before retrying.

Calling `session.close()` disables retained keys and aborts `session.closed` synchronously. Await the returned promise to observe cleanup. Repeated calls return the same promise, including after expiry or revocation. A failed cleanup returns `{ ok: false, reason: 'unavailable' }`. A failed worker shutdown is retried before the next connection. An open during ongoing cleanup returns unavailable.

### Migrating from alpha.2

Move `registrationPlugins.create` to `authenticator.register` and accept a `RegistrationChallenge`. Sign-in code can keep the existing `Authenticator` type. Worker startup and readiness now receive a signal. Invalidate pending work on shutdown, settle both operations, and make `closeSession` retryable. A plugin that never settles keeps that client unavailable. Use a single client per worker session owner. Existing callers can still close synchronously and ignore the cleanup result.

## Integration

Configure [client plugins](src/adapters.ts) once with `createConsentClient`.
Each attempt gets a fresh connection. Only trusted platform integration code
handles device responses, migration guard storage and worker bootstrap.
The [server boundary](src/server.ts) keeps the existing authorization flow
and database transaction in the host. The [implementation review](IMPLEMENTATION.md)
maps these responsibilities to managed and node sources, including open work.

## Check the public interfaces

See [examples](test/examples.ts) and [compile-time checks](test/boundaries.ts).
Run `npm ci --ignore-scripts` and `npm test` in this repository. The server
declarations also compile without browser types.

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
Product-specific field names belong in the adapter. See the
[UnoLock integration review](IMPLEMENTATION.md) for one concrete mapping.

## UnoLock data compatibility

| Data | Preserve | Reference |
| --- | --- | --- |
| Device handle | Current 43-character Base64URL path and historical nested Base64 representation. Same decoded bytes. Local only. | UserHandleConverter |
| Credential object | Legacy unprefixed Base64 with 16-byte IV and `G2:` Base64 with 12-byte IV. Preserve UTF-8 JSON field names. | decryptCredentialObject |
| Server metadata key | Unprefixed legacy and `M2:` wrappers. Preserve counter followed by ciphertext, Base64, key selection and key derivation parameters. Reject unknown prefixes. Confirmation and final server commit still govern upgrade. | Key handling, access policy |
| Client data master key | Existing Base64 AWS Encryption SDK message, key namespace `aes-namespace`, access keyring name `passphrase`, context `safeID=UnoLock` and `type=clientDataKey`. Preserve the subsequent content keyring name `clientDataKey`. | SafeCrypto |
| Existing host callbacks (outside v2) | Preserve `state`, optional `exp`, exactly one of `u` or `e`, nonce, second-based time and exact callback names including `GetWebAuthnConnectonType`. Keep bootstrap and failure handling. Encrypted actions require `G2:` even though credential objects allow a legacy reader. | DTO, decoder, transport |

The compatibility table describes existing UnoLock encodings. v2 has its own callback messages. The friendly public option names never become serialized keys. Preserve casing,
omitted fields, explicit null semantics, byte order, padding, text encoding,
context labels and authenticated bytes. Never normalize signed JSON. Preserve
existing writer choices for older data, including when an update is allowed.

Preserve existing encodings and reader rejection rules. Do not rewrite data on read. Before adopting an implementation, read historical samples with the new reader, read new outputs with supported old readers and test edit, reopen and rollback across versions. Compare recovered content and envelope rules for randomized ciphertext. Type checks alone cannot establish data compatibility.

## Origin

Extracted from the UnoLock managed client design at commit
`1726ffca037ec6f53696efd2a616294a36e98184` in `design/security-packages`.
That repository retains the managed integration tests and fixed synthetic samples.
This repository owns the standalone runtime and its public contracts.
