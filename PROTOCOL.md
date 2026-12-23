# Registered-device consent v2

[Documentation](README.md) · [Architecture](ARCHITECTURE.md)

This is a standalone application protocol for a client and service that have already established a confidential, authenticated channel. Frames contain sensitive metadata. Never log them or send them over a bare socket. The demo passes bytes in process. The host owns service trust, channel setup, replay protection at the transport layer, rate limits, credential storage, application policy and session persistence. The package owns WebAuthn verification. Both endpoints of the standalone pair use these messages. Applications with their own [encrypted callbacks](DEVELOPER.md#encrypted-callbacks) can embed the terminal grant separately.

## Device enrollment and removal

Enrollment is a separate ceremony. The service derives an account and authorization revision from the authenticated channel. It must never trust an account supplied by the registering device. Use the same encoding and step rules as sign-in.

| Service type | Service fields | Client type | Client fields |
| --- | --- | --- | --- |
| enroll | account, challenge, rpId | attest | proof object, credential |
| registered | none | — | terminal, no session |

The trusted client confirms the relying party and obtains a disposable 32-byte access key for this authorized account. Generate 32 random device bytes locally. Use their unpadded Base64URL representation as the discoverable credential user ID. Request required user verification, resident key required, attestation none and COSE algorithms -7, -8 and -257. The display label comes from trusted local configuration.

The credential field is G2: followed by standard Base64 of a fresh 12-byte IV and AES-256-GCM ciphertext with a 16-byte tag. Use the device bytes as the key. Encode UTF-8 JSON with id equal to the account and pass equal to the standard Base64 access key. Do not include the local user ID in the callback.

The standard attestation proof contains only id, clientDataJSON and attestationObject as Base64URL strings. Require public-key type and matching id and rawId at the provider boundary. The server verifies registration against its challenge, RP, origins and user verification requirement, checks the resulting credential ID and rechecks enrollment authority. Persist the verified COSE public key, counter, ID, account, RP and opaque credential with an atomic insert conditional on the same grant. A failed or interrupted registration may leave a local authenticator entry. Reconcile with the host before retrying.

Revocation is a trusted service operation outside this exchange. Check the target ID, account and RP against independent authority. Atomically disable the credential and invalidate related sessions. Deliver revocation to connected clients and never reassign a credential ID.

## Paired device extension

Servers with pairing enabled include numeric `pairedDeviceKeyVersion: 1` on device and enroll frames. The browser RP remains in rpId. Each host supplies its own trusted native RP locally. A native channel must also opt in. Without the extension, the ordinary credential and assertion fields are unchanged.

| Operation | Additional fields in the proof | Meaning |
| --- | --- | --- |
| Companion enrollment | pairedDeviceKey | Proof for a companion of the verified passkey |
| Native-only enrollment | pairedDeviceKey and deviceKeyOnlyVersion equal to 1 | The attested public key must be the same native key |
| Native assertion | pairedDeviceKeyVersion equal to 1 | Verify with the previously stored paired key |
| Primary passkey assertion | None | Use the original primary public key and counter |

The enrollment proof carries numeric `version` 1, an uncompressed P-256 `publicKey` and a `signature`. Encode the key and signature as unpadded Base64URL. Omit `signatureFormat` for P1363 or set it to `der` for DER.

The signed enrollment message is the UTF-8 encoding of four strings joined by one LF byte (`0x0A`) in this order. There is no trailing newline.

1. The purpose string for the enrollment mode, exactly as shown below.
2. The trusted native relying party ID.
3. The registration challenge as encoded on the wire.
4. The credential ID as encoded on the wire.

| Enrollment mode | Literal v1 purpose |
| --- | --- |
| Companion | `UnoLock device key enrollment v1` |
| Native only | `UnoLock standalone device key enrollment v1` |

The purpose strings and the native origin `unolock-paired://app` are protocol constants. Use the same values in every application that implements this extension. The server also verifies the WebAuthn registration. Native-only enrollment requires a single-device credential with attestation format `none`.

The local provider returns pairing data beside the registration response. Its assertion marker lives inside the provider response alongside authenticatorData. The standalone callback encoder flattens only the fields above into the proof. The library keeps userHandle local. A native signature is verified with the dedicated v1 origin and the trusted native RP. The native origin must stay outside ordinary browser origins. Verify the current device record even when the primary sign counter has not changed. The host determines platform trust and any additional hardware attestation requirements.

## Encoding

Each frame is a UTF-8 JSON object of at most 262144 bytes. Include numeric `v` equal to 2, string `type` and string `step`. Strings in the table are nonempty. Send only named fields. Receivers extract recognized fields and reject unsupported versions, missing required fields, invalid types and unexpected steps. Preserve opaque strings verbatim. Omit absent optional fields. No JSON class tags or language-specific objects are needed.

The host calls `start` on a fresh channel. Each intermediate response supplies a random step token (32 bytes as unpadded Base64URL). Echo it exactly once on the same channel. The service obtains channel identity from trusted context. It atomically consumes each step and checks the original attempt deadline (default 120 seconds). A lost response requires a fresh attempt. Hosts must expire abandoned entries and discard state on channel closure.

| Service type | Service fields | Client type | Client fields |
| --- | --- | --- | --- |
| device | challenge, rpId | proof | proof object |
| credential | credential, wrapper, migration (boolean) | identity | account, metadata, optional replacement |
| pin | image | clicks | clicks array |
| captcha | image, codeImage | clicks | clicks array |
| granted | wrappedKey, lifetimeMs (integer), recoveryRemoved (boolean) | — | terminal |
| denied or expired | none | — | terminal |

Terminal frames use step `end`. Only the terminal authorization grant carries the wrapped client data key (CDMK). The value below is illustrative.

```json
{"v":2,"step":"end","type":"granted","wrappedKey":"opaque-value","lifetimeMs":300000,"recoveryRemoved":false}
```
```json
{"v":2,"step":"end","type":"denied"}
```

1. Match the configured relying party before prompting. The standard proof contains only `id`, `clientDataJSON`, `authenticatorData` and `signature` as provider-encoded strings. A WebAuthn adapter uses Base64URL for binary fields. Challenge bytes are supplied as unpadded Base64URL. Require user verification. The library checks the enabled credential, signed assertion, challenge, relying party, allowed origin and required user verification. Persist the returned signature counter against the original active record before releasing the credential envelope. A storage conflict stops the attempt. Hosts apply additional account policy. The local user handle stays on the client.
2. Open the credential locally. Match its account with the verified service binding. Open the metadata wrapper locally and return the resulting metadata for service validation. An unprefixed wrapper requires advertised migration support, explicit approval and a persistent, service-scoped consistency guard before opening. Include a fresh M2 replacement only in that case. Never send unwrapped device, access, channel or data keys.
3. After identity validation, the host decides whether to deny, approve or request a PIN or CAPTCHA. Approval satisfies the prompt requirement only. For a prompt, display the keypad image and, for CAPTCHA, the code image. Return 1 to 128 ordered objects with finite numeric x and y. The server binds the pad ID and kind to the one-use step. It evaluates each answer against current policy and may issue another prompt under the original deadline. A CAPTCHA answer does not establish a PIN. Cancellation closes the channel without submitting the current answer.
4. The service calls `AccessPolicy.authorizeAndRelease` with the original binding and optional confirmed replacement. In one transaction check live channel authority, active credential, relying party, account eligibility, revision, original wrapper, deadline and every other condition for releasing the CDMK. Resolve migration and select the corresponding wrapped key in that transaction. A conflict denies access. Return success only after commit. The frozen request preserves the expected values. The host must enforce these conditions against live storage.
5. Without a replacement, success requires `migration: 'none'`. With a replacement, report `updated` or `recovery-removed` for a committed change, or `deferred` to preserve the original wrapper and recovery configuration. Denial, expiry and failed storage operations must never send the key. On success the service sends the grant directly. There is no installation acknowledgement.
6. A grant specifies a positive lifetime in milliseconds up to 2147483647, default 300000. Start the local lifetime on receipt. Report committed recovery removal before local key import. Unwrap the CDMK locally. Publish a session only after any required bridge is ready. Local close, expiry and host revocation disable retained key managers and suppress late results. Hosts enforce their own absolute authorization deadlines independently.

## Local lifecycle

Registration and authentication share a device adapter. The caller’s cancellation signal ends at session publication. Revocation and the service lifetime remain active throughout worker startup and the published session. Disable local keys before waiting for shutdown. A client must drain outstanding bridge work and complete worker cleanup before starting another connection.

## Failure and compatibility

Both consent and registration transports must expose a `closed` signal. A
transport that loses a response after dispatch must abort it with
`outcome-unknown` before rejecting
the exchange promise. Once a legacy replacement has been sent, the standalone
client reports `outcome-unknown` for a lost reply, a terminal denial or expiry,
or failed local startup after a grant, even if a JavaScript adapter omits the
signal. A received denial or expiry contains no CDMK, but does not prove the
recovery configuration is unchanged. A lost reply cannot establish whether a
grant was sent. Reconcile authoritative recovery state before retrying. A
denial or expiry without a submitted replacement is
definite. Registration reports `outcome-unknown` when an attestation exchange
fails before a valid terminal reply. A received `registered`, `denied`, or
`expired` registration reply is definite. The separate `revoked` signal
continues to mean that authorization was withdrawn.

A denial or expiry can end any exchange. Cancel locally by aborting the opening operation. Plugins must honor the signal. A transport or storage failure must terminate the channel. Do not retry a pending write based on a missing acknowledgement. A migration can commit even if the grant is lost, expires in transit or local installation fails. Persist any required recovery notice with the change and reconcile with authoritative storage on reconnect. Local failure cannot undo a server commit or retract a delivered key.

Applications that use their own callback protocol define their own outer messages. Stored formats are versioned independently. See [data compatibility](COMPATIBILITY.md) for readers and migration rules.
