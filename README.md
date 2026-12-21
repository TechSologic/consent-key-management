# Consent and Key Management

`@techsologic/consent-key-management` is a private, type-only design draft. No runtime implementation or published release is provided.

Open a Safe with the existing owner, device and service checks. Return a session only after authorization and content key initialization. Keep credential material local. Close the session to invalidate pending work and retire the worker channel.

Use [client](src/client.d.ts) for normal access. Use [adapters](src/adapters.d.ts) for the local credential provider and transport. The [server](src/server.d.ts) entry point has no browser dependencies. Channel and state identifiers are internal views of existing service state. Do not introduce new wire fields or persisted layouts.

## Try the interface

Read the [examples](test/examples.ts) and [compile-time boundary checks](test/boundaries.ts).
Use the pinned TypeScript development dependency to check this repository independently.

```sh
npm ci --ignore-scripts
npm test
```

## Object responsibilities

The caller owns the lifetime of a Safe session. Each loaded server access record binds its own identity and expected revision. Call `record.commit(nextState)` once. The storage plugin performs the existing atomic comparison. On conflict, discard the result and stop the attempt.

## Platform plugins

Pass a fresh `ClientPlugins` object to `openSafe` for each attempt. Supply a browser or native `SafeDevice`, a service-bound `SafeConnection` and the relevant prompts. Handle provider results locally via `readLocalAssertion`. Only the package encoder builds an outbound callback. Never forward the WebAuthn user handle. Cancel outstanding work on abort and close the connection on teardown.

On the service, supply `ServerPlugins` to `createAccessServer` with trusted origin configuration. Storage plugins preserve the deployed atomic operations and data representation. Additional policy can veto an attempt. Verification, release decisions and key formats remain in the package. No global registration or runtime plugin discovery.

## Data compatibility

| Data | Preserve | Reference |
| --- | --- | --- |
| Device handle | Current 43-character Base64URL path and historical nested Base64 representation. Same decoded bytes. Local only. | UserHandleConverter |
| Credential object | Legacy unprefixed Base64 with 16-byte IV and `G2:` Base64 with 12-byte IV. Preserve UTF-8 JSON field names. | decryptCredentialObject |
| Server metadata key | Unprefixed legacy and `M2:` wrappers. Preserve counter followed by ciphertext, Base64, key selection and key derivation parameters. Reject unknown prefixes. Confirmation and final server commit still govern upgrade. | Key handling, access policy |
| Client data master key | Existing Base64 AWS Encryption SDK message, key namespace `aes-namespace`, access keyring name `passphrase`, context `safeID=UnoLock` and `type=clientDataKey`. Preserve the subsequent content keyring name `clientDataKey`. | SafeCrypto |
| Access callbacks | Preserve `state`, optional `exp`, exactly one of `u` or `e`, nonce, second-based time and exact callback names including `GetWebAuthnConnectonType`. Keep bootstrap and failure handling. Encrypted actions require `G2:` even though credential objects allow a legacy reader. | DTO, decoder, transport |

The friendly public option names never become serialized keys. Preserve casing,
omitted fields, explicit null semantics, byte order, padding, text encoding,
context labels and authenticated bytes. Never normalize signed JSON. Preserve
existing writer choices for older data, including when an update is allowed.

Preserve existing encodings and reader rejection rules. Do not rewrite data on read. Before adopting an implementation, read historical samples with the new reader, read new outputs with supported old readers and test edit, reopen and rollback across versions. Compare recovered content and envelope rules for randomized ciphertext. Type checks alone cannot establish data compatibility.

## Origin

Extracted from the UnoLock managed client design at commit
`1726ffca037ec6f53696efd2a616294a36e98184` in `design/security-packages`.
That repository retains the managed integration tests and fixed synthetic samples.
The declarations in this repository are the working design for this component.
