# Normal Safe access • implementation review

[Documentation](README.md) · [Architecture](ARCHITECTURE.md)

> Historical review. For current integration behavior see [host callbacks](HOST-INTEGRATION.md) and the [security guide](SECURITY.md).

**Decision:** keep the application API small and extract behind the existing
hosts. The standalone implementation is ready for adapter prototyping. Switching production access
requires the compatibility evidence below.

Reviewed managed client `e53d02f8`, managed safe-server `3d987757`, standalone
worker `a722dff` and Federated Node `ca6a2ae`, plus the accompanying callback
refactor and tests. Paths below are relative to each checkout. These source
references do not identify the builds deployed to users.

## UnoLock adapter mapping

The standalone package uses one contract for both hosts. A verified credential identifies the
account. Confirm that the local credential belongs to the same identity
before releasing or installing account keys. If the binding is missing or
inconsistent, stop. Neither the application nor a plugin selects a deployment
mode. The host owns routing, persistence and supplemental policy checks.

The existing GetSafeAccessID callback is a legacy transport detail. Keep
any required translation inside the corresponding legacy host integration.
The new package has one identity-binding step for both hosts. Before switching,
run identical fixtures on both services and compare decisions, prompts, key
installation and session teardown. Require identical outcomes for equivalent
policy and state.

The UnoLock session bridge translates `dataKey`, `channelKey` and the optional
`deviceCache` flag to `ClientDataMasterKey`, `RAWSessionKey` and
`deviceArchiveCache`. Preserve absent fields and the existing key objects.
This mapping is local to the worker. Never send these values to the service.

## One application operation

`ConsentClient.open()` covers registered-device online access. The application
receives a session only after final authorization and required worker readiness.
Enrollment, recovery, agent access, staging and Protected Space approvals retain
their own flows. Three-party consent describes owner intent, device participation
and server policy. It does not imply a fixed number of prompts or key shares.

| Stage | Current source | Design requirement |
| --- | --- | --- |
| Start | Both clients, `src/app/services/authz.service.ts` — `start`, `doKeyPQExchange`, `reply` | Capture trust key and service binding before starting. Keep version headers, credential scope, callback state and nonce matching in the transport and codec. |
| Device | `src/app/components/auth/services/auth-webauthn-orchestration.service.ts` — `getAuthenticatorData`, and `auth-webauthn-flow.service.ts` | The device plugin handles native and browser differences. Keep the handle local, open the credential locally, and send only the expected assertion. Preserve the paired device path. |
| Access identity | Managed `lib/Flow/flows.ts` and `modules/getSafeAccessIDModule.ts` under that directory. Node `src/authz/authzFlowHandler.ts` and `webAuthnModule.ts` | Managed uses GetSafeAccessID after WebAuthnData. Node binds the credential to access server-side and proceeds to DecodeKey. In the clients see `AuthzComponent.handleWebAuthnData` and `handleGetSafeAccessID`. Map both to the same verified credential binding in the proposed interface. |
| Metadata | `src/app/components/auth/authz.component.ts` — `handleDecodeKey`, `src/app/services/legacy-metadata-migration-guard.service.ts` | Consume the armed phase once. For an unprefixed wrapper require advertised M2 support, explicit confirmation, the same live access and a consistent pinned wrapper. Reject an unknown prefix. No silent rewrap on read. |
| Owner intent | Managed `lib/Flow/modules/authzModule.ts`, node `src/authz/authzModule.ts`, client `handleGetPinOrCaptcha` | Follow configured policy. A PIN step can be absent. If a pad is requested, pass its image and optional code image. Null cancels without a reply. Submitted positions retain their original coordinates. |
| Final authority | Managed `lib/Flow/authzFlowHandler.ts` — `flowSucceeded`, node `src/authz/authzFlowHandler.ts` — final checks and `commitServerMetadataWrapperMigration` | Managed currently performs additional deployment checks after key processing. In both v2 adapters, complete every check that can deny key access before returning the wrapped key. Revalidate against live state in the release transaction. |
| Key installation | Each service's `clientDataKeyModule.ts`, client `handleClientDataKey`, `AuthzService.unwrapAndSetClientDataKey` and `src/app/lib/safeCrypto.ts` | In v2, unwrap only from the terminal grant. Local failure closes the attempt without publishing a session. Keep existing ERROR handling on legacy transports only. |
| Worker and handoff | Client `AuthzComponent.setAuthorized`, `ensureServiceWorkerSessionReady`, `src/app/services/service-worker-session.service.ts`. Workers `src/driver.ts`, `src/nativeDriver.ts`, `src/lib/locksafeStreams.ts` | Preserve early bootstrap with key recovery disabled, final readiness and existing restart rules. Bind registration to the current session and route. A failed worker cannot be treated as an unsupported platform. Close the attempt's worker channel and invalidate late work on teardown. |

## Changes to the proposed contracts

The client interface (`/client`) exposes four expected failure outcomes.
Cancellation is a user action, denial is a service decision, expiry requires
fresh access, and unavailability covers a missing dependency or an unusable
response. Platform UI retains actionable guidance, including the existing
legacy update and recovery removal notices. Preserve exact internal reasons
for the existing host's decision logic. Do not return exceptions or callback
payloads to application code.

The worker plugin (`/adapters`) is privileged. Only the trusted local
bridge receives transient key material. Its existing byte and native key
variants must stay separate. Never route this payload to the API transport.
Ordinary app code receives no key export method.

A generic record save cannot represent the existing metadata migration.
The server contract (`/server`) passes the original binding and optional
replacement to one host transaction. Check account and invitation state,
revocation, deadline and the original revision and wrapper under the same
transaction that resolves migration and reads the wrapped data key. Return
success only after commit. Keep notices durable across lost responses.

| Final host decision for normal device access | Required behavior |
| --- | --- |
| No staged update | Finish ordinary authorization without migration. |
| Staged update, no recovery configuration | Conditionally replace the original wrapper. |
| Recovery configured, insufficient administrative authority | Defer the update and preserve the original wrapper and recovery configuration. |
| Recovery configured, eligible administrator | Replace the wrapper and remove affected recovery configuration atomically. Preserve the existing recovery removal notice through `auth-outcome.service.ts`. |
| Original binding changed or transaction failed | Stop access. Never retry the commit against a different record. |

The host derives channel identity and supplies credential, access, session and policy plugins. The standalone [protocol](PROTOCOL.md) implements one-use callback state and host-selected prompts. Both hosts can approve normal access without a PIN when their policy allows it. The library also supports the managed CAPTCHA image pair. It starts the bridge after final authorization. The production mappings above also need physical native-device testing, early worker bootstrap, host error callbacks and token issuance. Existing services retain those responsibilities until integration testing is complete.

## Device integration

The [recovery design review](RECOVERY.md) traces both host implementations through fresh sign-in and explains why recovery stays in the host.

The standard WebAuthn path now lives in src/webauthn.ts. The host repositories translate existing credential IDs, COSE public keys, counters and encrypted credential data to DeviceCredential. The registration writer in src/keys.ts follows AuthWebauthnFlowService.encryptCredentialsObjectAndUpdateRegistrationOptions. The plugin provisions the access key only after independent local account authorization. The library clears the disposable copy before prompting.

The library implements the existing v1 paired device flow in src/device.ts, src/paired.ts and src/webauthn.ts. The managed client’s design/security-packages/components/consent.contract.ts shows the adapter against both clients. The service supplies the existing trusted native RP. The platform bridge retains generation checks and key custody. Keep the iOS-specific provider and node administration in their existing hosts. See the [architecture review](ARCHITECTURE-REVIEW.md) for evidence and rollout limits.

## Adapter and session ownership

The shared DeviceAuthenticator supplies registration and sign-in. A registration challenge carries the local user ID. Authentication takes a separate challenge and returns an opaque assertion. Keep account provisioning on the registration path only.

The internal Attempt class controls caller cancellation, channel revocation and the grant deadline. SessionLifetime owns key installation, worker readiness, publication and retirement. The lifetime ends synchronously for local key access. Its cleanup promise reports plugin completion. A bridge that requires worker acknowledgement must request and verify that acknowledgement itself. The host type checks do not prove worker acknowledgement or native controller replacement behavior.

## Validation and remaining work

The managed client's `design/security-packages/components/consent.contract.ts`
compiles against both applications. It checks the local worker mapping in both
directions, worker methods, the migration guard and the keypad result type.
The package tests check examples and prohibited calls. These checks establish
type compatibility only.

Standalone runtime tests use the fixed managed synthetic samples, a Chromium virtual authenticator and an in-process server using the same SimpleWebAuthn 13.3.3 as both host checkouts. Both existing client source trees independently read package-generated device handles, G2 credentials and an M2 replacement using their SafeCrypto readers. This establishes compatibility for those samples only.

The following counts come from the earlier host source review. They are separate from the standalone tests.

| Target | Checks | Passed |
| --- | --- | ---: |
| Managed client | Access, callback format, migration, bootstrap and worker session suites | 248 |
| Bundled node client | Corresponding client suites | 224 |
| Managed server | WebAuthn, authorization, access ID, client data key, migration and challenge processing with local DynamoDB | 70 |
| Node service | WebAuthn, migration, device credential, keypad, challenge and callback suites | 58 |
| Standalone and bundled workers | Keyring lifetime, router lifetime and crypto | 32 + 41 |
| Managed design fixtures | Fixed synthetic wrapper and handle samples plus callback serialization | 11 |

Both development clients built successfully. The two client callback writers
now reuse the existing bootstrap classifier. The incoming terminal FAILED case
remains separate. The managed authorization fixture now uses the configured
local test database port. No production schema or key format changed.

Before adoption, compare independent old and new readers and writers with
supported release fixtures. Include a real browser passkey, paired native
device, worker replacement, cancellation during prompts and a final denial that sends
no wrapped data key in any response. Check administrator and deferred updates with
synthetic recovery settings. Verify that a committed recovery change remains
visible even if client handoff fails. Reopen edited Safes on the previous
supported release. These runtime checks are outstanding. No live Safe was used.
