# Data formats and compatibility

[Documentation](README.md) · [Protocol](PROTOCOL.md) · [Architecture](ARCHITECTURE.md)

Version the application protocol, stored records and package APIs independently. For example, a client may read a saved credential yet still require an upgrade to understand the service's terminal grant.

## Stored data

| Material | Writer | Reader |
| --- | --- | --- |
| Device handle | Encode 32 random bytes as 43 unpadded Base64URL characters. | Also accepts a nested Base64 representation. Keep the handle on the device. |
| Credential | Seal UTF-8 JSON with fields `id` and `pass`. Write `G2:` followed by standard Base64 of a 12-byte IV, ciphertext and 16-byte authentication tag. | Also accepts unprefixed Base64 with a 16-byte IV. Select this reader independently of the handle format. |
| Metadata wrapper | Write `M2:` followed by standard Base64 of a 16-byte counter and ciphertext. | Unprefixed values use the legacy key. Reject unknown prefixes. Confirm the opened metadata with the service. |
| Client data master key | Wrap the 32-byte key with the access keyring and serialize the AWS Encryption SDK message as Base64. | Check the encryption context before installing the content keyring. |

## Interoperability constants

These strings identify formats and key purposes. They are case sensitive. Changing them for a different application can make stored data unreadable.

| Use | Literal value |
| --- | --- |
| AWS raw AES key namespace | `aes-namespace` |
| Access keyring name | `passphrase` |
| Content keyring name | `clientDataKey` |
| Wrapped master key context | `safeID=UnoLock`, `type=clientDataKey` |
| Standalone document context | `safeID=UnoLock`, `type=consentObject`, `unolockObjectVersion=1` and the public `objectId` |
| M2 HKDF salt, UTF-8 | `UnoLock SafeAccess key separation v1` |
| M2 HKDF info, UTF-8 | `server metadata AES-256-CTR wrapper M2` |

The optional [paired device extension](PROTOCOL.md#paired-device-extension) defines the native origin and signed enrollment fields. Preserve signed bytes, text encoding, padding, field casing and distinctions between missing and null values.

## Migration

Reading a credential does not authorize a rewrite. Before opening a legacy metadata wrapper, require service support, user approval and a successful consistency check. Only the service can commit a replacement. A lost response can follow a committed change. Reconcile the authoritative state before retrying.

Exercise supported readers in both directions with synthetic samples. Test edit, reopen and rollback. For randomized ciphertext compare the recovered data and envelope rules. See `test/fixtures/synthetic-formats.json` and `test/consent.test.mjs` in a source checkout.

## Upgrade notes for standalone integrations

**Upgrading from 0.1.0-alpha.4** — Deploy matching v2 clients and services and drain or discard outstanding v1 steps. There is no fallback. Replace `AccessPolicy.finalize`, `PendingKeyUpdate` and `AccessRecord.releaseWrappedKey` with one `AccessPolicy.authorizeAndRelease` transaction. Move every key-access veto into or ahead of that transaction. Only a terminal grant carries the wrapped data key. Remove the `install` and `installed` exchange. Stored credentials, key wrappers and native v1 proofs keep their existing encodings.

### Migrating from alpha.1

Replace the server adapter’s `issuePad` and `checkPad` with `authorize`. Existing PIN callbacks and stored credential formats are unchanged. Deploy matching clients before enabling other prompt sequences. Finish or expire outstanding attempts before switching the session store to the new pending-step shape. The service must retain the pad kind with the ID.

### Migrating from alpha.2

Move `registrationPlugins.create` to `authenticator.register` and accept a `RegistrationChallenge`. Sign-in code can keep the existing `Authenticator` type. Worker startup and readiness now receive a signal. Invalidate pending work on shutdown, settle both operations, and make `closeSession` retryable. A plugin that never settles keeps that client unavailable. Use a single client per worker session owner. Existing callers can still close synchronously and ignore the cleanup result.
