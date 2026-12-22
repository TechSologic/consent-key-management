# Application example — UnoLock

[Documentation](README.md) · [Architecture](ARCHITECTURE.md)

UnoLock uses the library for registered-device access to an encrypted vault called a Safe. The managed service and the federated node both use [encrypted callbacks](DEVELOPER.md#encrypted-callbacks). Their adapters supply device prompts, storage, policy and worker startup. See [account recovery](RECOVERY.md) for decisions that stay in the application.

Use these paths to trace the callback flow in each application.

| Responsibility | Managed | Federated node |
| --- | --- | --- |
| Select account and consume the terminal grant | `client/src/app/components/auth/authz.component.ts` | `client/src/app/components/auth/authz.component.ts` |
| Scope the importer and worker to the current login | `client/src/app/components/auth/services/consent-grant-host.ts` | `client/src/app/components/auth/services/consent-grant-host.ts` |
| Defer delivery for registered devices | `safe-server/lib/Flow/modules/clientDataKeyModule.ts` | `src/authz/clientDataKeyModule.ts` |
| Authorize the record and issue the grant | `safe-server/lib/Flow/authzFlowHandler.ts` | `src/authz/authzFlowHandler.ts` |

## Registered-device callback sequence

The `/callbacks` entry point coordinates consent within UnoLock's encrypted callback channel. The application binds each step to its selected Safe and credential.

| Event | Client | Server |
| --- | --- | --- |
| Start or replace | Cancel the previous attempt and create a fresh `ClientConsentAttempt`. | Verify the credential through the device provider. |
| Account selection | Call `select` once, from the verified device record or the explicit selection callback. | Keep the verified credential and account binding in trusted flow state. |
| Metadata request | Call `beginMetadata` before asynchronous work. For legacy values require the advertised upgrade, user approval and the persistent consistency check. | Confirm the response and apply host policy, including PIN and invitation requirements. |
| Metadata reply | Call `metadataOpened` after successful unwrap and before sending the reply. Drop late results. | After checking key availability, call `ServerConsentAttempt.prepare`. Save the `terminalConsent` readiness flag alongside the trusted binding. |
| Final admission | Call `finish` once with the selected account and stripped terminal frame. | Call `take` to consume the marker. Call `authorize` with the approved record before migration, then `issue` with the final record and remaining lifetime after admission. |

A readiness marker alone never authorizes delivery. The service still owns
its transaction or lock, access checks, wrapper migration and completion
notices. Grant lifetime is capped at five minutes. Managed supplies the shorter
remaining session time when applicable. A client accepts no intermediate
data key on registered-device login. Expired account notices, creation, agent
access and recovery retain their host-specific outcomes.

## Client keyring

Use one `ClientKeyring` from `@techsologic/consent-key-management/keyring` per
client session. Both hosts extend it to retain their application methods.
The browser entry point uses Web Crypto and the AWS Encryption SDK.

1. Pass an isolated 32-byte copy to `installAccessKey`. It consumes the bytes.
   Recovery key derivation stays in the application.
2. Use `decryptServerMetadataKeyForAuth` with the host's migration decision.
   The result is unconfirmed until the service accepts it. Never persist an
   optional replacement outside the authorized migration flow.
3. After consent, use `unwrapAndSetClientDataMasterKey` with the wrapped grant.
   Creation uses `generateNewClientDataKey` and stores its returned envelope.
   A failed import must stop login. The host calls `wipe()` on teardown.
4. A plugin can open a local cache from a nonextractable derivation key.
   For worker support, implement both `prepareWorkerKey` and `clearWorkerKey`.
   The old `cacheWorkerKey` hook is rejected. During preparation, import a
   nonextractable key or wrap the borrowed bytes without publishing anything.
   Return a synchronous function that stores the prepared handle or envelope.
   The keyring calls it only while the import is current. Never retain the
   borrowed bytes or queue a later write from the commit function.
   Invalidate any separate worker operations in `clearWorkerKey` and clear
   the published value synchronously on replacement or logout.

The access and data provider names remain `passphrase` and `clientDataKey`.
The namespace, encryption context, HKDF inputs, legacy reader and M2 writer
stay compatible. Shared-space selection, worker transport, local storage,
recovery decisions and session policy remain with the host.

## Client grant handoff

Use a fresh `GrantHandoff` from `@techsologic/consent-key-management/handoff`
for each terminal device login. Bind the callback to the selected account and
remove the frame from the callback before `run(frame, host)`. The host supplies
the migration outcome and owns the key importer. The library checks the frame,
installs the key, prepares transient worker keys if a bridge exists, starts the
worker and checks readiness before returning success.

- Call `cancel()` on replacement, navigation or teardown. Discard a stale
  result without forwarding it to the next login.
- Capture the import operation before awaiting it. `discard()` must invalidate
  only that operation, including any pending import. The bridge must similarly
  scope shutdown to its own worker generation. Both callbacks must tolerate
  overlapping cancellation and late completion.
- The bridge receives temporary copies or nonextractable crypto handles.
  Consume copies during startup. The library clears byte buffers on success,
  failure and late delivery. The host releases its references to crypto handles.
- The grant deadline covers the handoff through worker readiness. Once it
  succeeds the application session owns expiry, logout and worker
  reconnection. Leaving the login view must not close that established session.
  The standalone consent client retains its own session expiry semantics.

## Client device credentials

Both clients use `DeviceCredential` from `@techsologic/consent-key-management/device`.
The browser and native plugins select the authenticator, manage platform
storage and return a WebAuthn JSON response.

1. Call `await DeviceCredential.create({ id, pass })` with the account
   identifier and Base64 access key. Give only the authenticator the returned
   `handle` as `user.id`. Store the returned `credential` in the data field.
2. Call `DeviceCredential.take(assertion.response)` before building a callback.
   It removes the local user handle in place and returns a one-use opener.
   On a null result stop and discard the assertion. Never forward it.
3. Send the stripped assertion and call `await opener.open(data)` with the
   returned credential. Discard the opener on cancellation or transport failure
   with `opener.discard()`. Failures return null. Retry with a fresh assertion.

New writes use a 43-character Base64URL handle and G2 envelope with
a 12-byte IV. Reads also support nested legacy handles and unprefixed packets
with a 16-byte IV, independently. The application controls PIN prompts,
recovery and session policy.

## Server device verification

Both host adapters use `DeviceProofVerifier` from
`@techsologic/consent-key-management/webauthn`. The adapter injects the host's
SimpleWebAuthn functions. Each host selects trusted origins and relying parties,
issues and consumes challenges, checks account and device eligibility, and
persists credentials and counters. Node administration stays in the node.

- `register(options, pairedRpId)` returns the provider result plus the verified
  optional paired public key. Omit the second argument to disable pairing.
  The managed adapter uses its configured RP. Node companion proofs use a
  device RP distinct from the browser RP. Only store a verified result.
- `authenticate(options, storedKey)` accepts the original COSE credential in
  the provider options and the optional paired key from that record. The host
  chooses the expected RP for this assertion. Paired assertions require user
  verification and preserve the primary authenticator counter. Perform the
  conditional counter write even for an unchanged value.
- The host adapter maps `InvalidDeviceProof` to its validation error. Provider
  exceptions retain their identity so the user-verification prompt
  can distinguish unavailable verification. The standalone API still returns
  its normal failure result.

## Terminal grant

The UnoLock envelope uses `state`, optional `exp`, and exactly one of `u` or `e`. Preserve the nonce, timestamps in seconds, bootstrap and failure handling, and exact callback names including `GetWebAuthnConnectonType`. Encrypted actions require `G2:` even when credential storage accepts older envelopes. These fields belong to the application transport.

For `AccessWebAuthn`, the client data key step checks readiness without a
callback. After authorization the service attaches the serialized grant as
`action.consentGrant` in encrypted `SUCCESS`. Keep it outside `action.result`,
which carries application configuration. The client consumes the grant once,
imports the key, starts the worker if present and proceeds to normal completion.
It rejects the old intermediate key callback. Upgrade both sides together.
Creation, recovery and agent callbacks keep their contracts.

The node uses its Safe access policy lock. Managed uses a transactional read
of Safe, access and registration after conditional migration. Managed migration
and the final read are separate transactions. A failed final read or interrupted
handoff can therefore follow a committed change. Reconcile persisted recovery
state before retrying. Durable replay of a missing notice remains host work.

## Local package

The optional `npm run test:hosts` command compares the managed and federated adapters using synthetic devices. It requires sibling `client`, `server` and `unolock-federated-node-public` checkouts with their dependencies installed. Run it with the same package version in all four consumer projects.

Run `npm test`, then `npm pack --pack-destination <directory>` once. Copy the same
tarball into `vendor/` under each npm project (managed client, managed
safe-server, node root and node client). Use `npm install ./vendor/<filename>`
in each project and retain the lockfile integrity. Change the prerelease version
when bytes change. Confirm that each clean build resolves the local file.
The node Docker dependency layer must copy its vendor directory before npm ci.
No npm registry publication is required.
