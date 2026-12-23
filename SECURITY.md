# Security review guide

[Documentation](README.md) · [Architecture](ARCHITECTURE.md)

**Scope** — Registered-device consent and key management. This guide describes source behavior and the obligations of an integrating application. It does not certify a deployment. Start with [the flow diagram](DEVELOPER.md#encrypted-callbacks) or the [standalone wire protocol](PROTOCOL.md).

**Reporting a concern?** Go directly to [private reporting](#diagnostics-and-reporting).

## Dependency updates

Pin direct dependencies to reviewed versions. Use the committed lockfile with
`npm ci` for repeatable builds. Check for new stable releases weekly and review
security updates promptly. Review release notes, runtime requirements and
changes to transitive dependencies before updating the manifest and lockfile
together. Run the library tests and verify registration and sign-in with both
existing and new credentials before distributing a new build.

Consumers resolve their own dependency trees. Check each host lockfile for
the intended verifier version, test the packed library with the host adapters
and record the package integrity hash with the release evidence.

## What must hold

A denied registered-device attempt must never receive the wrapped client data master key (CDMK), even transiently. A client that already holds the access key may be able to unwrap it immediately. Checking only whether the UI opened a session misses this failure.

The standalone service waits for `AccessPolicy.authorizeAndRelease` before sending a grant. The regression test in `test/consent.test.mjs` checks the **entire response transcript** on final denial. For each host, also verify its own encrypted callbacks and storage decisions. Passing the standalone test alone cannot establish host behavior.

### Three roles in consent

| Role | Evidence | Limit |
| --- | --- | --- |
| Owner intent | Host policy determines the required prompts and checks the answers. | PIN requirements vary by account. CAPTCHA completion alone cannot satisfy a required PIN. |
| Device participation | A verified credential bound to the expected account and relying party (RP), plus local access to device-protected material. | User verification does not establish current account eligibility. A passkey may be synchronized. |
| Service participation | The service checks current authority and releases a matching wrapped CDMK only after admission. | The host controls policy, storage and channel authentication. The package cannot enforce a database transaction on its behalf. |

These roles can share trust dependencies. A compromised active client or privileged plugin can observe plaintext. A malicious service can deny access, observe metadata or influence web-client delivery. Protect the delivered application, endpoint configuration and native bridge separately. The package supplies neither the network channel nor an independent proof of the code running at an endpoint.

## Key and data boundaries

| Material | Where it belongs | Review requirement |
| --- | --- | --- |
| Authenticator signing key | Platform authenticator or trusted native provider | Store public verification material and counters on the service. Preserve the original credential binding for companion proofs. |
| Device secret in the WebAuthn user handle | Trusted client and credential provider | Treat the handle as secret key material. Remove it before serialization. Never forward creation options, raw assertions or their debug copies. |
| Credential envelope | Service storage and trusted client | The envelope contains the account ID and access key when opened locally. Release it only after proof verification and the required conditional counter update. It is distinct from the CDMK grant. |
| Access key | Trusted local credential opener and keyring | Use disposable copies. Never transmit it unwrapped. Reject an account mismatch before continuing. |
| Server metadata key | Client unwrap and service validation over the protected channel | This value is intentionally returned to the service. A successful unwrap alone proves neither integrity nor admission. Treat the metadata answer as sensitive. |
| Wrapped CDMK | Service storage and authorized terminal grant | Bind it to the approved record. Never place it in a prompt, intermediate response, log or application configuration. |
| Open CDMK and worker bootstrap | Trusted local runtime and any configured session bridge | Limit access to the current session. Clear transient buffers and close superseded caches. Application code using the standalone client receives a scoped key manager. |

See [format compatibility](COMPATIBILITY.md) for the exact reader families. The `G2:` credential envelope uses AES-GCM. The `M2:` metadata wrapper uses a separately derived AES-CTR key. CTR alone supplies no authentication. Preserve server-side metadata validation, wrapper consistency checks and authenticated transport. The CDMK uses the AWS Encryption SDK with the expected provider labels and encryption context. These formats serve different purposes.

## Review each authorization boundary

### 1. Identity and replay

- Paired assertions always require user presence and verification. The verifier drops advanced FIDO overrides for this path and checks the provider's verification result. Ordinary passkeys retain the host's settings.
- Configure allowed origins and RP IDs from trusted host configuration. Bind the channel to the expected service before prompting. Never take the service identity from a callback body.
- Require a fresh challenge and check the verified account and credential against current enabled storage. Keep paired-device RP selection in the trusted host. Persist the conditional counter check even when a companion proof leaves the primary counter unchanged.
- Standalone `SessionStore.take` must atomically remove a step for the exact channel. In the callback path the host protects flow state and enforces single consumption across requests and replicas. Deleting a JavaScript property protects only that object.
- Require separate policy authorization for enrollment and removal. Propagate revocation to active channels and workers. Removing a database record alone cannot stop an already running client.

### 2. Admission and key delivery

| Path | What the library checks | What the host must establish |
| --- | --- | --- |
| Standalone v2 | Checks proof, binding, metadata decision and prompt transitions. Validates the release result and migration outcome before encoding a grant. | In one `authorizeAndRelease` transaction recheck channel, RP, credential, account, revision, wrapper, deadline and all policy vetoes. Resolve migration and select the matching wrapped key. Return success only after commit. |
| Application callbacks | `prepare` checks field presence. `take` consumes the readiness marker. `authorize` compares account, credential and original metadata wrapper and captures the wrapped key. `issue` checks account, credential and wrapped key again, then limits the lifetime. | Supply original trusted state, verify live eligibility, enforce time and policy checks, validate any post-migration wrapper, and bind the final record to this attempt. Never let a failed write or admission return a frame. |

The serialized grant carries a wrapped key, relative lifetime and recovery removal flag. It has no account ID, credential ID or independent signature. Its authenticity, freshness and association with the login depend on the enclosing protected exchange. `readGrant` validates structure. It cannot establish authorization.

If the host commits a migration before its final admission check, a failed check must withhold the grant. Even a received denial or expiry after replacement submission cannot establish that recovery state is unchanged. Reconcile the stored recovery configuration on reconnect. A lost response or failed local install can also follow a committed change. The host owns recovery eligibility and notifications.

### 3. Time and teardown

- Standalone defaults are 120,000 ms for an attempt and 300,000 ms for a granted session. The service enforces absolute deadlines independently of local timers. The standalone client starts its grant timer on receipt and includes worker startup.
- `ServerConsentAttempt.issue` caps the callback grant at 300,000 ms. Supply the remaining authorized time if it is shorter. The callback handoff enforces its timer through readiness. After success the host owns ongoing expiry and logout. A relative lifetime cannot establish the age of a replayed frame.
- Cancel superseded attempts. Scope import, rollback, bridge startup and shutdown to the same login. A late result must neither publish stale authority nor clear a newer session. Test worker failure after import.
- Wipe the host keyring on teardown and await standalone session closure. Clearing owned buffers reduces exposure. JavaScript strings, provider internals, retained plaintext and other copies cannot be reliably erased by this package. Revocation cannot retract information already delivered.

## Evidence for a review

From a source checkout run `npm test`, then `npm run test:hosts` with the sibling projects installed. Use synthetic fixtures. The following files are relative to the repository root.

| Question | Source | Regression coverage |
| --- | --- | --- |
| Can denial, changed authority or replay release a key? | `src/server.ts`, `src/runtime.ts`, `src/protocol.ts` | `test/consent.test.mjs` |
| Can a different record receive the grant or a second attempt reuse it? | `src/callbacks.ts`, `src/grant.ts` | `test/callbacks.test.mjs`, `test/grant.test.mjs` |
| Can an expired or superseded import publish a worker? | `src/handoff.ts`, `src/attempt.ts`, `src/session.ts` | `test/handoff.test.mjs`, `test/consent.test.mjs` |
| Are local handles and keyring resources consumed correctly? | `src/device-credential.ts`, `src/client-keyring.ts` | `test/device-credential.test.mjs`, `test/client-keyring.test.mjs` |
| Are the proof formats accepted consistently? | `src/device-verifier.ts`, `src/paired.ts`, `src/webauthn.ts` | `test/device-verifier.test.mjs`, `test/paired.test.mjs`, `test/host-interop.mjs` |

For a host rollout, separately verify concurrent admission and revocation against real storage, device and origin configuration, physical device behavior, worker shutdown, recovery notices and compatibility with supported client versions. The adapter comparisons use shared code and synthetic devices. They are not an independent audit of those controls.

## Diagnostics and reporting

Record only the release version, integration path, coarse phase, sanitized outcome and an unrelated correlation ID. Exclude request and response bodies, credentials, identifiers, grant frames, prompt images and coordinates, metadata, worker payloads and raw provider exceptions from telemetry and crash reports.

Keep suspected security issues out of public issues, discussions and pull requests.

1. Use this repository's private vulnerability reporting option if it is available.
2. If it is unavailable, email [support@unolock.com](mailto:support@unolock.com) with the subject `Consent and Key Management security report`. Include only the package version and a request for a private reporting channel in the initial message.
3. Once a private channel is agreed, include the affected integration path, expected and observed behavior, and a minimal synthetic regression case. Never include real credentials, encryption keys, live account data or unredacted traces.

For deployment decisions, verify the exact package and host configuration in use.
