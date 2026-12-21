# Consent and Key Management

`@techsologic/consent-key-management` is a private, type-only design draft. No runtime implementation or published release is provided.

## Application interface

The application receives a configured [SafeAccess](src/client.d.ts) object.
Opening a Safe requires no knowledge of the platform, transport or key formats.

```ts
const result = await access.open();
if (!result.ok) return showOutcome(result.reason);

try {
  await useSafe(result.session);
} finally {
  result.session.close();
}
```

Pass an optional abort signal to cancel opening. Cancellation, denial, expiry
and unavailability are ordinary outcomes. Report unexpected defects separately
without including secrets. Closing a session is idempotent and immediately
ends local authority. The closed signal also covers expiry and replacement.

## Integration

Configure [client plugins](src/adapters.d.ts) once with `createSafeAccess`.
Each attempt gets a fresh connection. Only trusted platform integration code
handles device responses, migration guard storage and worker bootstrap.
The [server boundary](src/server.d.ts) keeps the existing authorization flow
and database transaction in the host. The [implementation review](IMPLEMENTATION.md)
maps these responsibilities to managed and node sources, including open work.

## Check the draft

See [examples](test/examples.ts) and [compile-time checks](test/boundaries.ts).
Run `npm ci --ignore-scripts` and `npm test` in this repository. The server
declarations also compile without browser types.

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
