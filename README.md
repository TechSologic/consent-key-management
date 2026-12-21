# Consent and Key Management

`@techsologic/consent-key-management` is a private standalone implementation of registered-device consent. It has no production connections. The [v1 protocol](PROTOCOL.md) describes each callback and host obligation.

## Run locally

Use Node 24 and npm in this checkout.

```sh
npm ci --ignore-scripts
npm test
npm run demo
```

The demo uses fixed synthetic credentials, a simulated authenticator and PIN pad, in-memory repositories and an in-process transport. It uses Web Crypto and the AWS Encryption SDK for real key handling. The Node demo supplies the browser SDK's self global before import. The library leaves host globals unchanged.

The application receives session.keys with encrypt(objectId, bytes) and decrypt(objectId, bytes). Each returns a result containing data on success or a reason on failure. Object IDs are public authenticated context. The standalone consentObject format is for the example document. Existing product record and backup codecs remain separate. Keep raw credentials and bootstrap material inside trusted plugins.

## One package for every host

Use the same version of `@techsologic/consent-key-management` for the managed
and self-hosted clients and servers. These are subpath exports of one tarball.

| Import suffix | Purpose |
| --- | --- |
| `/client` | ConsentClient, ConsentSession and ConsentResult |
| `/adapters` | createConsentClient and trusted client plugins |
| `/server` | createConsentServer, ConsentServer and service policy |

Keep the server entry point free of browser dependencies. Client imports must
never include a server implementation. No platform-specific package builds.

## Future CLI client

The planned Python client for agent-mcp will share the protocol contract.
Keep serialized messages independent of TypeScript classes, browser APIs and
npm. Before implementing that client, document the agent flow separately and
supply language-neutral synthetic fixtures for encoding, decoding and expected
outcomes. A CLI must follow its own authorization policy. The standalone runtime
covers registered-device access only.

## Application interface

The application receives a configured [ConsentClient](src/client.ts) object.
Opening a session requires no knowledge of the platform, transport or key formats.

```ts
const result = await client.open();
if (!result.ok) return showOutcome(result.reason);

try {
  await useSession(result.session);
} finally {
  result.session.close();
}
```

Pass an optional abort signal to cancel opening. Cancellation, denial, expiry
and unavailability are ordinary outcomes. Report unexpected defects separately
without including secrets. Closing a session is idempotent and immediately
ends local authority. The closed signal also covers expiry and transport revocation. Close the current session before opening another.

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
| Existing host callbacks (outside v1) | Preserve `state`, optional `exp`, exactly one of `u` or `e`, nonce, second-based time and exact callback names including `GetWebAuthnConnectonType`. Keep bootstrap and failure handling. Encrypted actions require `G2:` even though credential objects allow a legacy reader. | DTO, decoder, transport |

The compatibility table describes existing UnoLock encodings. v1 has its own callback messages. The friendly public option names never become serialized keys. Preserve casing,
omitted fields, explicit null semantics, byte order, padding, text encoding,
context labels and authenticated bytes. Never normalize signed JSON. Preserve
existing writer choices for older data, including when an update is allowed.

Preserve existing encodings and reader rejection rules. Do not rewrite data on read. Before adopting an implementation, read historical samples with the new reader, read new outputs with supported old readers and test edit, reopen and rollback across versions. Compare recovered content and envelope rules for randomized ciphertext. Type checks alone cannot establish data compatibility.

## Origin

Extracted from the UnoLock managed client design at commit
`1726ffca037ec6f53696efd2a616294a36e98184` in `design/security-packages`.
That repository retains the managed integration tests and fixed synthetic samples.
This repository owns the standalone runtime and its public contracts.
