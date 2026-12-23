# Architecture of three-party consent

[Documentation](README.md) · [Developer guide](DEVELOPER.md) · [Security review](SECURITY.md)

**How can an application use a data key without asking its service to decrypt user content?** The device helps the client recover a local access key. The service holds an encrypted copy of the client data master key (CDMK). The client needs both pieces to open that copy. The service withholds its piece until it has verified the device and applied the owner's access policy.

This describes a fresh registered-device sign-in. Someone who already retained a usable key or plaintext is outside that guarantee. The design assumes trusted client code, a correctly configured authenticator and a service that enforces its policy.

[Components](#components) · [Key hierarchy](#key-hierarchy) · [Enrollment](#enrollment) · [Sign-in](#sign-in) · [Callback state](#callback-state) · [Session lifetime](#session-lifetime) · [Failure cases](#failure-cases) · [Extending the design](#extending-the-design)

## Components

Three parties participate in the decision. The **owner** acts through the configured policy and any required prompts. The **device** proves possession of a registered credential and supplies local material. The **service** checks the current binding and decides whether to release the encrypted CDMK. These are roles. There is no three-way split of a cryptographic secret. The owner and device may interact through the same client, and policy may allow access without a PIN.

```mermaid
flowchart TB
    Owner["Owner"] --> UI["Application and prompts"]
    subgraph Local["Trusted client"]
        UI --> Flow["Consent flow"]
        Flow <--> Provider["WebAuthn or native adapter"]
        Flow --> Keys["Local key management"]
        Keys --> Worker["Optional session worker"]
    end
    Provider <--> Device["Authenticator"]
    Flow <-->|Protected exchange| Service["Service flow"]
    subgraph Remote["Trusted service"]
        Service --> Proof["Proof verifier"]
        Service --> Policy["Authorization policy"]
        Service --> Steps["Pending state"]
        Proof --> Verify["Verification provider"]
        Policy --> Store["Account and credential storage"]
        Service --> Store
    end
```

Arrows show collaboration. The service receives a proof and a metadata answer during sign-in. The local worker, when present, receives privileged bootstrap material over a separate local interface. The host supplies the authenticated, confidential transport between client and service. A grant encoded as JSON has no independent channel binding.

### Two ways to use one package

| Decision | Standalone pair | Application callbacks |
| --- | --- | --- |
| Who drives the conversation? | `ConsentClient` and `ConsentServer` run the [v2 exchange](PROTOCOL.md). | The host dispatches its own encrypted callbacks. [Typed transitions](DEVELOPER.md#encrypted-callbacks) guard registered-device access. |
| Who handles the device? | `DeviceAuthenticator` supplies platform responses. The server connects `DeviceProofVerifier` to SimpleWebAuthn. | Host adapters call `DeviceCredential` and `DeviceProofVerifier`, preserving platform behavior and provider errors. |
| Who controls persistence? | Host implementations of `SessionStore`, `CredentialRepository`, `AccessRepository` and `AccessPolicy`. | The service controls its flow state, transaction or lock, and completion rules. |
| What crosses the final boundary? | A v2 `granted` message after `authorizeAndRelease`. | A serialized v2 grant inside an encrypted completion message, after host admission. |
| Who owns content access? | The application gets a `ConsentSession` with a scoped `KeyManager`. | The trusted host imports through `GrantHost` and manages its keyring and worker. |

Choose one conversation for a login. The two paths share formats and verification code but do not exchange arbitrary intermediate messages. The demo runs the full v2 exchange.

### Source map

Paths are relative to the repository. Installed packages expose declarations under `dist/`. Use the [public exports](README.md#public-exports) in application code.

| Responsibility | Implementation under `src/` | Reason for the boundary |
| --- | --- | --- |
| Application contracts and trusted plugins | `client.ts`, `adapters.ts` | Separate session use from access to raw credentials and bootstrap bytes. |
| Standalone enrollment and access | `registration.ts`, `runtime.ts`, `server.ts` | Keep message order and failure rules independent of a UI framework or database. |
| Local device material | `device.ts`, `device-credential.ts`, `device-packet.ts` | Keep the handle out of service proofs and share the stored envelope format. |
| Service proof verification | `webauthn.ts`, `device-verifier.ts`, `paired.ts` | Isolate provider calls and native proof rules from account policy. |
| Wrapping and use | `keyring-material.ts`, `keys.ts`, `client-keyring.ts` | Share wrapping primitives while exposing different levels of authority to applications and hosts. |
| Wire forms and callback transitions | `encoding.ts`, `protocol.ts`, `grant.ts`, `callbacks.ts` | Separate frame validation from trusted flow state. |
| Asynchronous lifetime | `attempt.ts`, `handoff.ts`, `session.ts` | Give cancellation, readiness, resource cleanup and publication explicit owners. |

## Key hierarchy

The authenticator's signing key proves participation. A separate random device secret protects the credential envelope. A valid signature cannot substitute for that secret. Treat the WebAuthn user handle as sensitive in this design, including in native bridge code and diagnostics.

```mermaid
flowchart TD
    SK["Authenticator signing key"] --> Proof["Signed device proof"]
    Proof --> Gate["Service verifies device and applies policy"]
    Handle["Local device secret"] --> Open["Open credential envelope"]
    Packet["Stored credential envelope"] --> Open
    Open --> Access["Access key"]
    Access --> Meta["Open metadata wrapper"]
    Meta -->|Metadata answer| Gate
    Gate -->|Admitted only| Wrapped["Wrapped CDMK"]
    Access --> Unwrap["Local CDMK unwrap"]
    Wrapped --> Unwrap
    Unwrap --> Data["Content keyring"]
    Data --> Use["Local content operations"]
```

**Read the arrows as operations.** The access key opens the CDMK envelope. It does not generate the CDMK. For new data, `ClientKeyring.generateNewClientDataKey` generates a separate random 32-byte CDMK, wraps it using the current keyring, installs it and returns the envelope. Creation and enrollment are different operations.

| Artifact | Creation or source | Consumption and lifetime |
| --- | --- | --- |
| Credential signing key | Authenticator or native provider | The verifier uses stored public material. The application does not need the signing key. |
| Device secret | 32 random bytes when sealing a new credential | Its encoded handle goes to the local provider as `user.id`. The client recovers it with an assertion and consumes it locally. |
| Credential packet | New writes seal the account ID and Base64 access key in a `G2:` envelope | The service stores the envelope. A verified client opens it and checks the account binding before proceeding. |
| Access key | Provisioned by an independently authorized host flow | Used locally to open metadata and the CDMK envelope. The host keyring changes roles on successful CDMK installation. |
| Metadata key | Supplied in wrapped form by the service | The client returns the opened value over the protected exchange for service validation. This value is intentionally visible to the service. |
| CDMK | Generated locally during creation or recovered from a terminal grant | Initializes the content keyring. A bridge may receive a temporary copy or a permitted key handle. |
| Channel key | Supplied by the configured transport when required | Used by the local bridge. It has a separate purpose and lifetime from the CDMK. |

The metadata wrapper has two readers. The legacy path uses the access key directly. The `M2:` path derives a dedicated key with HKDF. Both use AES-CTR, so an unwrap needs service validation. A legacy upgrade requires advertised support, explicit consent and a persistent consistency check. Only an authorized service decision may commit a proposed replacement. See [format compatibility](COMPATIBILITY.md) for reader and writer obligations.

## Enrollment

Enrollment adds a device to an already authorized account. Sign-in is a separate decision. This sequence shows the standalone implementation.

```mermaid
sequenceDiagram
    participant C as Registrar
    participant D as Device provider
    participant S as Consent service
    participant H as Host policy and storage
    C->>S: Start registration on a trusted channel
    S->>H: Resolve enrollment authority
    H-->>S: Account and authorization revision
    S-->>C: Account, challenge, RP and one-use step
    C->>C: Check RP and obtain disposable access key
    C->>C: Generate device secret and seal credential
    C->>D: Create credential with local handle
    D-->>C: Registration response
    C->>S: Step, attestation proof and sealed credential
    S->>S: Consume step and verify proof
    S->>H: Recheck authority and conditionally insert
    alt Committed
        S-->>C: Registered
    else Authority changed or insert refused
        S-->>C: Denied
    end
```

The relying party (RP) identifies the service for the credential. The host configures trusted origins and RP IDs. The registrar compares the server's RP with the transport's trusted RP before requesting device interaction. The service checks the account and authorization revision again after the prompt. The repository must enforce the same conditions at insertion because the earlier checks cannot reserve the account indefinitely.

**Device variants.** A primary passkey can stand alone. A companion adds a separate verified public key. A native-only registration must bind the attested public key to the native key. The service advertises capability and the trusted local channel supplies the native RP. Enabling pairing leaves ordinary passkeys available unless host policy requires a paired credential. See the [paired proof contract](PROTOCOL.md#paired-device-extension).

**Removal.** The service asks for separate revocation authority, looks up the exact credential and checks account and RP. The repository must atomically disable the credential and invalidate dependent sessions. The host must propagate that change to live channels and workers. Replacing all devices after a loss of access is an account recovery decision for the application.

## Sign-in

Follow `npm run demo` in a source checkout. It creates a synthetic account, registers a virtual authenticator and then opens a session. In this run the client sends `proof → identity → clicks`. An application can require a different prompt sequence. The [host diagram](DEVELOPER.md#encrypted-callbacks) shows the corresponding callback path.

### What the standalone service remembers

The service stores each pending step under a trusted channel ID and a fresh random token. The state describes **the next client message**. A host with multiple service instances must implement the same atomic consume operation across them. The original deadline follows the attempt across prompts.

| Pending step | Trusted state retained across requests | Next decision |
| --- | --- | --- |
| `attest` | Enrollment authority and challenge | Verify registration, recheck eligibility and conditionally insert. Return `registered` without a session. |
| `proof` | Authentication challenge | Verify the active credential and conditionally advance its counter. Load access and return the credential packet and metadata wrapper. |
| `identity` | Account, credential ID, authorization revision and original wrapper | Recheck the live binding. Compare the client's account, validate metadata and evaluate the first policy decision. |
| `clicks` | Same binding, optional proposed replacement, pad ID and prompt kind | Recheck the binding. Restore the prompt identity from service state, evaluate the answer and either prompt again, deny or proceed to release. |

1. **Proof.** `readLocalAssertion` associates an opaque object with the original challenge, proof and user handle in a local weak map. The runtime consumes that entry once. Only the selected proof fields travel to the service. An unchanged counter still requires a conditional storage operation.
2. **Identity.** The client opens the returned credential locally. The service compares the resulting account with the one established by the credential lookup. This prevents a client-selected account from replacing the authenticated binding.
3. **Prompt.** `AccessRecord.authorize(null)` can deny, request a PIN or CAPTCHA, or approve immediately. The demo requests one PIN response. Approval ends prompting. It cannot release key material on its own.
4. **Release.** `AccessPolicy.authorizeAndRelease` receives the expected binding, channel ID, RP, deadline and any replacement. The host must recheck live authority, resolve migration and select the wrapped CDMK in one transaction. A frozen request preserves expectations in memory. Only storage can establish whether they are still true.
5. **Delivery.** The service checks the deadline again, validates the decision and migration outcome, and encodes the final grant. A denial or expiry after a submitted replacement may follow a committed migration, so the client requires reconciliation. The client imports a received grant and waits for any required worker before publishing a session. There is no installation acknowledgement.

An expired, missing or mismatched step cannot advance the exchange. A storage exception may terminate the channel without a response. In either case, start a new attempt after reconciling any uncertain write. See [protocol encoding](PROTOCOL.md#encoding) for exact wire fields.

## Callback state

These two state machines apply to `ClientConsentAttempt` and `ServerConsentAttempt`. They describe a registered-device login inside a host application. The state names map to `src/callbacks.ts`. Arrows show the successful path and principal failure paths.

### Client

```mermaid
stateDiagram-v2
    [*] --> Select
    Select --> Selected: select
    Selected --> Opening: beginMetadata
    Selected --> Closed: invalid or unsupported wrapper
    Opening --> Ready: metadataOpened
    Ready --> Finishing: finish
    Finishing --> Closed: handoff settles
    Closed --> [*]
```

Use one object per attempt. Selection can come from a verified device record or an explicit account prompt. `beginMetadata` reserves the operation before the first asynchronous prompt or key access. `isOpening` and `metadataOpened` prevent late work from advancing a replaced attempt. A rejected selection or mismatched method call may leave the current phase unchanged. On abandonment call `cancel` from any phase. It closes the attempt and signals the handoff.

`finish` must receive the selected account and the frame removed from the authenticated terminal callback. It closes the attempt even when import fails. A successfully established session outlives this object.

### Service

```mermaid
stateDiagram-v2
    [*] --> Pending: take consumes valid marker
    Pending --> Authorized: authorize matches live record
    Pending --> Closed: mismatch or premature issue
    Authorized --> Closed: issue succeeds or fails
    Closed --> [*]
```

- **Before the object exists**, `prepare` checks that the account, credential and metadata wrapper are present. The host separately checks key availability and retains `terminalConsent` in trusted state. `take` deletes the marker even for a different flow. Only a marked device login gets an instance.
- **Before migration**, `authorize` compares the original account, credential and wrapper with the current eligible record and captures its wrapped CDMK. The method name refers to this local transition. Eligibility still comes from the host.
- **After admission**, `issue` requires the same account, credential and wrapped CDMK. The metadata wrapper may legitimately have changed. The host must validate that change and supply the actual recovery outcome and remaining lifetime. The instance cannot issue a second grant.

The marker alone carries no identity. A host that reconstructs two copies of the same state could create two independent objects. Prevent that at the host's replay and persistence boundary.

## Session lifetime

There are three distinct events to observe during troubleshooting. A **commit** can change durable authorization state. **Delivery** gives the client a potentially usable encrypted key. **Publication** makes local key operations available to the application. None implies the next event succeeded.

```mermaid
sequenceDiagram
    participant S as Service
    participant C as Client
    participant K as Local key owner
    participant W as Optional worker
    S-->>C: Authorized grant
    C->>C: Start grant deadline
    C->>K: Install wrapped CDMK
    opt Bridge configured
        C->>W: Start with temporary material
        C->>W: Wait for readiness
        W-->>C: Ready
    end
    alt Current and within deadline
        C->>C: Publish or hand off session
    else Cancelled, expired or failed
        C->>K: Invalidate this import
        opt Worker startup attempted
            C->>W: Shut down this worker generation
        end
    end
```

| Lifetime | Standalone pair | Application callbacks |
| --- | --- | --- |
| Before release | Default attempt deadline of 120 seconds at the service | Host controls the flow deadline and policy lock or transaction. |
| Through startup | Grant lifetime starts on receipt, default 300 seconds. | Service caps the handoff grant at 300 seconds. The host can supply less. |
| After publication | Session expiry, channel revocation or `close()` ends local authority. The opening caller's signal has detached. | Host session policy takes over, including logout, worker reconnection and revocation. The handoff timer ends. |
| Cleanup | Disable retained key operations immediately, abort `closed`, then drain worker work. Repeated close calls return the same promise. | Invalidate the specific import, close its worker and wipe session keys on teardown. A replacement login must survive late cleanup. |

The standalone client is busy during opening, use and cleanup. A failed bridge shutdown is retried before another connection. A bridge that never settles can keep the client unavailable. A timer cannot recover a key already disclosed. Enforce absolute service deadlines independently.

## Failure cases

Use these cases when reviewing a new integration. Each row identifies a point at which the user may see a failed login even though some work has completed.

| Event | Required outcome | Evidence to inspect |
| --- | --- | --- |
| A prompt succeeds while the credential is revoked | The final live check denies release. No earlier message contains the wrapped CDMK. | Entire response sequence in `test/consent.test.mjs` and the host's transaction tests |
| An account changes during a metadata prompt | Cancel or reject the old operation. Never forward an answer for the new account. | `test/callbacks.test.mjs` and the client's selection handler |
| A migration commits, then the final read fails | Withhold the grant. Reload authoritative recovery state before retrying. | Host storage tests for committed migrations and failed admission |
| The grant arrives but worker readiness times out | Suppress publication, discard the attempted import and close the worker. The service cannot undo delivery. | `test/handoff.test.mjs` |
| Cache creation completes after a new login | Close the obsolete attachment without clearing the current keyring. | `test/client-keyring.test.mjs` |
| Registration commits and the reply is lost | Reconcile registered devices before another enrollment. The local cancellation result cannot establish whether insertion occurred. | Host repository and transport integration tests |

**A useful review exercise.** Read the test named `final denial withholds the key across the entire response transcript`. Trace the return from `authorizeAndRelease` through `server.ts` to `runtime.ts`. Then repeat the exercise in the callback host, starting at `prepare` and ending where the encrypted terminal response is sent. The security question is whether a denied client could have received the key at any earlier stage.

## Extending the design

| Proposed change | First place to work | What must remain true |
| --- | --- | --- |
| New browser or native provider | `DeviceAuthenticator` or the host's device adapter | Trust the configured endpoint. Preserve challenge binding, handle isolation and user cancellation. |
| Another database or service replica | Host repositories and step store | Conditionally update active records and consume each pending step once across instances. |
| New policy prompt | Service policy and client interaction plugin | The protocol supports PIN and CAPTCHA prompts. A new wire variant needs explicit compatibility planning. |
| A worker-free application | Standalone `sessionBridge: null` | Omit a worker only when the application has no separate runtime. A configured worker failure stops publication. |
| A client in another language | [Protocol](PROTOCOL.md), synthetic fixtures and cross-language tests | Agree on authorization scope and wire version first. A CLI needs its own channel, device and authorization model. |
| Different recovery rules, backups or shared spaces | Application services | Keep product policy, backup codecs and selection of content keys outside registered-device consent. |

Continue with the [developer guide](DEVELOPER.md) to implement an adapter, the [security guide](SECURITY.md) to review one, or the [contributor guide](CONTRIBUTING.md) to change the library.
