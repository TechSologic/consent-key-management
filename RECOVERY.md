# Where account recovery belongs

[Documentation](README.md) · [Architecture](ARCHITECTURE.md)

**Design decision for the standalone library** — Keep Lockout Guard and LegacyLink in the application. Reuse device enrollment and signed WebAuthn verification where the host can preserve its existing authorization rules. Leave the public interfaces unchanged. No new recovery package is needed for this integration.

The deciding question is who may replace the existing devices. Only the host knows the current Safe membership, inactivity history, authorization revision and consequences of replacing those devices. A verified passkey establishes device participation. The host must separately authorize the change in control.

This review covers account access. Restoring a node from a backup is a separate operation. The legacy metadata wrapper reader and its migration guard handle stored formats. Neither implements LegacyLink.

## Observed state transitions

Both products use a Guard access record and an optional linked LegacyLink record. Guard is for owner lockout. LegacyLink provides delayed succession. The diagrams show normal operation outside test mode. The two links have independent identities. A recipient does not need to complete Guard recovery before using an eligible LegacyLink.

```mermaid
flowchart TD
    A[Owner activity recorded] --> B[Inactivity interval ends]
    B --> C[Warning period]
    C --> G[Guard eligible]
    G --> L[LegacyLink eligible after its delay]
    G --> P[Check the selected link and its live policy]
    L --> P
    P -->|Allowed| R[Restricted replacement setup]
    P -->|Denied| X[Stop without a normal session]
    R --> D[Register replacement and rewrap account keys]
    D --> F[Fresh WebAuthn sign-in]
    F --> V[Recheck eligibility and linked records]
    V -->|Current| T[Host commits conversion to sole device]
    V -->|Stale| X
    T --> S[Recheck final authority before ordinary access]
```

The timeline shows eligibility, not guaranteed notification delivery. Owner activity can reset the clock before conversion. Re-read policy after interruptions. An already registered credential or an already committed conversion can persist even if a later step fails.

| Transition | Managed service | Federated node |
| --- | --- | --- |
| Waiting → warning | Guard queuer schedules work. Pusher rechecks the current activity stamp before acting. | Notification scheduling and authorization share Guard timing. Notification delivery is separate from eligibility. |
| Warning → Guard | Pusher enables Guard after the interval plus warning days. | A disabled Guard can qualify at the deadline. Qualification does not enable the record. |
| Guard → LegacyLink | Requires an enabled Guard and a linked Legacy record. A later queue evaluation enables LegacyLink. | Resolves the associated Guard and checks the Legacy deadline on access. |
| Owner returns | UpdateGuardAccessTime advances the activity stamp and conditionally disables the linked records together. Guard and Legacy self-access have separate branches. | updateGuardAfterNormalAccess clears test mode, records activity and disables applicable alternative records. |
| Link accepted | The Access flow identifies the alternative access, validates metadata and applicable PIN and limits API work. Outside test mode the alternative session is read-only with additional API restrictions. | The host checks eligibility, access type and encrypted Safe membership. It rechecks the restricted session before replacement setup. |
| Replacement setup | Register a new credential and update the same access with replacement wrappers. Registration alone does not convert authority. | Prepare only the authorized record. A due but disabled record stays disabled through preparation. |
| Fresh replacement sign-in | AccessWebAuthn invokes a conditional DynamoDB conversion during token generation. The handler checks current authority again. | AccessWebAuthn rechecks policy and membership, commits conversion through the DAO, then reloads final authority. |
| Conversion committed | The replacement becomes the sole administrative device. Other linked device and alternative records are removed. | The replacement becomes the sole administrative device. Other linked device and alternative records are removed and the old notification subscription is cleared. |
| Explicit test mode | Validate the alternative link and return the test outcome without converting. A normal device visit resets test behavior. | Temporarily enable the linked alternatives. The test branch skips conversion. Normal access resets test state. |

The clients distinguish Guard and LegacyLink messages and prepare the replacement UI. They register a new device credential, rewrap the server metadata key and client data key for the same access, and save the update. Ordinary worker startup, restricted recovery setup and explicit test-mode startup take different paths. Preserve these distinctions.

## Interface boundary

| Existing interface | Appropriate use | Host obligation |
| --- | --- | --- |
| DeviceRegistrar.register and AccessPolicy.enrollment | Register a device after a separate authorization decision. The result carries no session. | Bind the channel, account and revision to the authorized operation. Check again at persistence time. |
| RegistrationPlugins.provision | Provide a disposable key copy for the authorized account. | Manage the lifetime of any material still needed for replacement rewrapping. The registrar clears its copy before the prompt. |
| CredentialRepository.insert | Persist a verified credential conditionally. | Distinguish a pending replacement from an active ordinary device in host storage. Never promote it on insertion. |
| ConsentClient.open and AccessPolicy.authorizeAndRelease | Open ordinary registered-device access and make a final host decision. | Only supply ordinary eligible records to this flow. Recheck eligibility in the release transaction. Pending or revoked replacements must never receive an ordinary grant. |
| KeyReleaseDecision and KeyMigration.recoveryRemoved | Report the outcome of an approved metadata wrapper migration. | Preserve deferred and conditional updates. Record the notice durably. On grant, report committed removal before local key import or worker handoff. Reconcile missed notices after reconnect. |

**Integration limit.** The standalone flow requires an enabled access record. Its optional prompts do not confer recovery authority. It does not expose a restricted replacement session or a transaction spanning registration, both wrapper updates and conversion. Keep the current host recovery paths intact. A host must not enable a disabled recovery record merely to satisfy the ordinary access repository.

If both host adapters need independent verification of a pending replacement, first test reuse of the existing internal WebAuthn verifier behind a narrow device-proof interface. Its result would identify the verified device only. Keep link parsing, recovery secrets, timers, test mode, notification rules, key rewrapping orchestration and the conversion transaction out of the public consent API. Do not add a generic recover method or put a recovery flag on ordinary sessions.

## Differences to resolve before switching hosts

### LegacyLink deadline

Both clients enforce a **minimum selection of one month (30 days)** for LegacyLink after the Guard interval and warning period. The selected value already includes that minimum. Do not add another month. This setting does not delay Guard recovery itself. See the LegacyLink editor and guard-limits.ts under each client’s src/app/components/config/guard directory.

Let D be interval plus warning days and M the configured delay in 30-day months. For whole-number settings, the managed production pusher compares elapsed whole months against floor(D / 30) + M once Guard is enabled. The node calculates D + 30 × M days from last activity. The managed configuration expiry check also budgets the full D + 30 × M days.

| Interval | Warning | Delay | Managed month threshold | Node deadline |
| ---: | ---: | ---: | ---: | ---: |
| 28 days | 14 days | 1 month | Day 60 | Day 72 |
| 16 days | 14 days | 1 month | Day 60 | Day 60 |

These are calculated thresholds. Actual managed activation also depends on queue scheduling and current linked state. Managed development timing is accelerated. The examples use the production branch. No deployed schedule was measured.

Recommend the full additive interval for both hosts because it matches the configuration budget and preserves the full warning period. Before changing existing schedules, decide how to handle already eligible links and pending notifications. Test just before, at and just after each threshold with a fixed clock.

### Which activity resets the clock

Managed AccessWebAuthn updates Guard after the client data key step and before later checks including expiry and token generation. Node performs its update in the completion handler before a final authority reload. Neither location alone proves that an unsuccessful attempt leaves the clock unchanged. Verify the persisted activity stamp after cancellation, a late policy denial, a failed worker handoff and two owner visits within one second. Decide explicitly which server event counts as owner activity. Preserve the existing ordering until both hosts agree.

## Integration acceptance criteria

- Exercise both link types with equivalent policy, plus ordinary device access with and without a PIN.
- Withdraw authorization during device creation, between registration and rewrapping, and before the fresh sign-in. No stale request may confer ordinary access.
- Interrupt after each durable write. Reconcile actual credential, wrapper and conversion state before retrying. A final denial must never be interpreted as proof of rollback.
- Test mode must leave existing device membership intact. A completed conversion must leave one administrative device and no second setup prompt.
- Keep metadata migration separate. Check deferred migration, committed recovery removal and the notice after local handoff failure.

## Evidence and limits

Source review used managed server 25964c2, managed client e75f4ca0, federated node and bundled client c9e9f23, and consent library 30f1bce.

- Managed paths under server/safe-server include handlers/guardQueuer.ts, handlers/guardPusher.ts, lib/Flow/flows.ts, lib/Flow/modules/{updateGuardAccessTime,getSafeAccessIDModule,generateTokenModule}.ts, lib/Flow/authzFlowHandler.ts, lib/Api/{accessLink,alternatAccessLimitLink}.ts and services/dynamoDB.ts.
- Node paths include src/authz/{guardAccess,authzFlowHandler,authzModule}.ts and the DAO conversion implementations.
- Both clients use src/app/components/auth/authz.component.ts and services/{auth-outcome,auth-webauthn-orchestration,auth-webauthn-flow}.service.ts under that component directory.
- Library contracts and execution order are in src/{adapters,registration,webauthn,server,runtime}.ts.

The focused host suites cover managed Guard queuing, updates, conversion and token issuance, node timing, preparation, conversion and notifications, and both clients’ outcomes and device orchestration. The standalone tests exercise enrollment withdrawal and fresh authorization with a virtual authenticator. These are separate test runs. An end-to-end recovery through the extracted package remains untested.
