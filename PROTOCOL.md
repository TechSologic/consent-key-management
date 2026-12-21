# Registered-device consent v1

This is a standalone application protocol for a client and service that have already established a confidential, authenticated channel. Frames contain sensitive metadata. Never log them or send them over a bare socket. The demo passes bytes in process. The host owns service trust, channel setup, replay protection at the transport layer, rate limits, credential verification and session persistence. Both deployments use the same messages.

## Encoding

Each frame is a UTF-8 JSON object of at most 262144 bytes. Include numeric `v` equal to 1, string `type` and string `step`. Strings in the table are nonempty. Send only named fields. Receivers extract recognized fields and reject unsupported versions, missing required fields, invalid types and unexpected steps. Preserve opaque strings verbatim. Omit absent optional fields. No JSON class tags or language-specific objects are needed.

The host calls `start` on a fresh channel. Each intermediate response supplies a random step token (32 bytes as unpadded Base64URL). Echo it exactly once on the same channel. The service obtains channel identity from trusted context. It atomically consumes each step and checks the original attempt deadline (default 120 seconds). A lost response requires a fresh attempt. Hosts must expire abandoned entries and discard state on channel closure.

| Service type | Service fields | Client type | Client fields |
| --- | --- | --- | --- |
| device | challenge, rpId | proof | proof object |
| credential | credential, wrapper, migration (boolean) | identity | account, metadata, optional replacement |
| pin | image | clicks | clicks array |
| install | wrappedKey | installed | none |
| granted | lifetimeMs (integer), recoveryRemoved (boolean) | — | terminal |
| denied or expired | none | — | terminal |

Terminal frames use step `end`. For example, a successful installation acknowledgement and the following grant have these shapes. The example step is illustrative.

```json
{"v":1,"step":"example","type":"installed"}
```
```json
{"v":1,"step":"end","type":"granted","lifetimeMs":300000,"recoveryRemoved":false}
```

1. Match the configured relying party before prompting. The proof contains only `id`, `clientDataJSON`, `authenticatorData` and `signature` as provider-encoded strings. A WebAuthn adapter uses Base64URL for binary fields. Challenge bytes are supplied as unpadded Base64URL. Require user verification. The service verifier must check the registered credential, challenge, relying party, allowed origin and applicable device policy. The local user handle stays on the client.
2. Open the credential locally. Match its account with the verified service binding. Open the metadata wrapper locally and return the resulting metadata for service validation. An unprefixed wrapper requires advertised migration support, explicit approval and a persistent, service-scoped consistency guard before opening. Include a fresh M2 replacement only in that case. Never send unwrapped device, access, channel or data keys.
3. This implementation requires a PIN pad. Return 1 to 128 ordered objects with finite numeric x and y. The service owns the pad mapping. Cancellation closes the channel without submitting input. Additional production prompt variants require integration work.
4. Import the wrapped data key locally before acknowledging installation. Acknowledgement confers no application authority. The host must check current account, credential, revision and authorization before granting. A pending update must conditionally commit against that exact binding. A deferred update preserves the old wrapper and recovery configuration. A conflict denies access. Report committed recovery removal even if local startup subsequently fails.
5. A grant specifies a positive lifetime in milliseconds up to 2147483647, default 300000. Start the local lifetime on receipt. Publish a session only after any required bridge is ready. Local close, expiry and host revocation disable retained key managers and suppress late results. Hosts enforce their own absolute authorization deadlines independently.

## Failure and compatibility

A denial or expiry can end any exchange. Cancel locally by aborting the opening operation. Plugins must honor the signal. A transport or storage failure must terminate the channel. Do not retry a pending write based on a missing acknowledgement. Reconcile committed changes with authoritative storage on reconnect.

This protocol replaces the callback sequence for the standalone pair only. The managed and node wire codecs remain in their hosts. Stored data formats are versioned independently. See the README for supported readers. Agent authorization and a Python implementation are separate future work.
