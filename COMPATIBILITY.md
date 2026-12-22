# UnoLock data compatibility

[Documentation](README.md) · [Architecture](ARCHITECTURE.md)

Treat stored data, callback messages and package versions as separate compatibility decisions. A reader can open an old record even when its client cannot complete a newer login protocol.

## Registered-device rollout

- The existing UnoLock flow requires a client and service that both support the [terminal grant](HOST-INTEGRATION.md#terminal-grant). Earlier clients expecting an intermediate `ClientDataKey` callback need updating. Never send both forms as a fallback.
- The [standalone v2 protocol](PROTOCOL.md) replaces the earlier standalone exchange. Drain outstanding steps before changing protocols.
- Test credential envelopes and metadata wrappers independently. A legacy credential does not imply that the metadata wrapper is legacy. Recovery and backup formats have separate owners.

## Stored fields and host messages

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
