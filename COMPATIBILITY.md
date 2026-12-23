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

## Encryption context ordering

Raw AES keyrings order context field names by UTF-8 bytes for both wrapping and unwrapping. The wrapped master key and standalone document use the fixed names above, including the SDK's public signing key field when present. For these names, English and German collation produce the same bytes as UTF-8 ordering. Existing matching messages need no rewrite. The language of the plaintext and the values of individual fields do not determine this ordering.

Hosts that supply their own AWS keyring must set `utf8Sorting: true` at construction. For additional context schemas, compare archived messages in both directions before rollout. Mixed case or non-ASCII field names may have different historical ordering. Keep authentication and exact context checks on every read.

## Migration

Reading a credential does not authorize a rewrite. Before opening a legacy metadata wrapper, require service support, user approval and a successful consistency check. Only the service can commit a replacement. A lost response can follow a committed change. Reconcile the authoritative state before retrying.

Exercise supported readers in both directions with synthetic samples. Test edit, reopen and rollback. For randomized ciphertext compare the recovered data and envelope rules. See `test/fixtures/synthetic-formats.json` and `test/consent.test.mjs` in a source checkout.

## Standalone protocol compatibility

Use matching [protocol v2](PROTOCOL.md) peers. Finish or expire outstanding
attempts before a protocol change. Reject unsupported exchanges. Keep the
paired-device proof version independent of the application protocol version.
