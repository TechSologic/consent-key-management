# Developer guide

[Documentation](README.md) · [Architecture](ARCHITECTURE.md)

Use one version of `@techsologic/consent-key-management` across client and service. Import only the [public subpaths](README.md#public-exports). Each TypeScript example below is a separate module. Supply real adapters from the host. No example grants access by default.

## Existing encrypted callbacks

Use this path for UnoLock registered-device login (`AccessWebAuthn`). Keep the host's transport, prompts, persistence and session policy. Read [host integration](HOST-INTEGRATION.md) for the exact plugin calls and [security requirements](SECURITY.md) before implementing admission.

```mermaid
sequenceDiagram
    participant C as Client
    participant D as Device
    participant S as Service
    participant R as Host storage
    C->>D: Request assertion for trusted RP and challenge
    D-->>C: Assertion with local handle
    C->>S: Proof with handle removed
    S->>R: Verify binding and conditionally advance counter
    S-->>C: Credential envelope and metadata request
    C->>C: Select account and open metadata locally
    C->>S: Metadata response and optional proposed upgrade
    loop While policy requires another prompt
        S->>C: Request a policy prompt
        C->>S: Return the answer
    end
    S->>R: Check admission and resolve migration
    alt Approved and final binding still current
        S-->>C: Encrypted SUCCESS with consentGrant
        C->>C: Import CDMK and await worker if configured
    else Access denied
        S-->>C: End without a grant
    end
```

The diagram groups callbacks by purpose. A host can select the account explicitly and skip prompts when policy allows. The user's device may be a platform authenticator or a paired native provider.

### Client integration

Create one `ClientConsentAttempt` per login. Cancel the previous attempt on replacement. Use `DeviceCredential.take` **before serialization** and keep its opener local. Stop on a missing opener, failed open or mismatched identity. Install the disposable access key in a session-scoped `ClientKeyring`.

1. Call `select(account)` once. Stop on `false`. Use the same account throughout the flow.
2. Call `beginMetadata(account, wrapper, version)` before awaiting UI or crypto. If `needsApproval` is true, obtain approval and check the persistent consistency guard before opening. Recheck `isOpening(account)` after asynchronous work. The library cannot present the prompt for this host path.
3. Only after successful local unwrap call `metadataOpened(account)`. Send the metadata answer only if it returns true. The service must still validate it.
4. On authenticated terminal success consume the frame once. Never pass the full callback to application code.

```ts
import type { ClientConsentAttempt } from '@techsologic/consent-key-management/callbacks';
import type { GrantHost } from '@techsologic/consent-key-management/handoff';

export async function completeLogin(
  attempt: ClientConsentAttempt, account: string,
  action: { consentGrant?: unknown }, host: GrantHost,
) {
  const frame = action.consentGrant;
  delete action.consentGrant;
  return attempt.finish(account, frame, host);
}
```

Pass an attempt-specific `GrantHost`. Its `install` must reject on failed import. Its `discard` must invalidate even an unfinished import without clearing a newer login. Derive `recoveryRemoved` from the host's completion outcome. Check `result.ok` and that the login is still current before navigating. On failure cancel the attempt and clear its remaining local state. The established session owns logout, expiry and worker cleanup after success.

### Service integration

Use `ServerConsentAttempt.prepare(expected)` after the host verifies key availability. On `'defer'` set `state.terminalConsent = true` in trusted flow state. Keep the original account, credential and metadata wrapper in that state. A client-supplied copy cannot establish the binding.

```ts
import { ServerConsentAttempt } from '@techsologic/consent-key-management/callbacks';

type Expected = Parameters<typeof ServerConsentAttempt.take>[2];
type Current = Parameters<ServerConsentAttempt['authorize']>[0];
type Final = Parameters<ServerConsentAttempt['issue']>[0];

// Call inside the host's protected admission operation for registered-device login.
export async function releaseForDevice(
  state: { terminalConsent?: true }, expected: Expected,
  loadEligibleRecord: () => Promise<Current | null>,
  migrateAndCheckFinalAdmission: () => Promise<Final | null>,
): Promise<string | null> {
  const release = ServerConsentAttempt.take(state, true, expected);
  if (!release) return null;
  const current = await loadEligibleRecord();
  if (!current || !release.authorize(current)) return null;
  const final = await migrateAndCheckFinalAdmission();
  if (!final) return null;
  const grant = release.issue(final);
  return grant.ok ? grant.frame : null;
}
```

This example shows ordering. The host must consume the flow once across concurrent requests, enforce live authorization and prevent stale reads. On other completions call `take(state, false, expected)` to clear the marker. On null, exception or failed commit, send no grant. Only after successful admission and persistence put the frame in encrypted `action.consentGrant`. Never put it in `action.result`. The [managed and node boundaries](HOST-INTEGRATION.md#terminal-grant) differ during migration.

## Standalone v2 pair

For a new application using the full protocol, use the factories instead of translating individual callbacks. The client and service examples belong in separate bundles.

```ts
import { createConsentClient, type ClientPlugins } from '@techsologic/consent-key-management/adapters';
import type { ConsentClient } from '@techsologic/consent-key-management/client';

export function configure(plugins: ClientPlugins): ConsentClient {
  return createConsentClient(plugins);
}

export async function readDocument(
  client: ConsentClient, id: string, ciphertext: Uint8Array,
  reportCleanupFailure: () => void, signal?: AbortSignal,
) {
  const opened = await client.open(signal);
  if (!opened.ok) return opened;
  try {
    return await opened.session.keys.decrypt(id, ciphertext);
  } finally {
    const closed = await opened.session.close();
    if (!closed.ok) reportCleanupFailure();
  }
}
```

Use ciphertext created by the standalone object codec with the same public object ID. The caller owns any returned plaintext. For real product data keep the existing record and backup codecs.

```ts
import { createConsentServer, type ConsentServerOptions } from '@techsologic/consent-key-management/server';

export function configureService(options: ConsentServerOptions) {
  const server = createConsentServer(options);
  return {
    start: (channelId: string) => server.start(channelId),
    reply: (channelId: string, bytes: Uint8Array) =>
      server.handle({ channelId, bytes }),
  };
}
```

Derive `channelId` from the authenticated connection. Return `response.bytes` unchanged. Keep `status` on the service. Only `authorized` indicates a granted sign-in. Use a separate enrollment route for `startRegistration`.

| Plugin | Host implementation |
| --- | --- |
| `connect`, `authenticator`, `prompts` | Create a fresh trusted transport, invoke the platform UI, return null on user cancellation. Supply `sessionBridge: null` only if no separate runtime exists. |
| `credentials` | Look up enabled records, conditionally advance counters, insert and revoke against current enrollment authority. |
| `sessions` | Store pending steps by channel and step. Atomically take each once across all service instances. Expire abandoned steps. |
| `access` | Load the exact account and credential, check metadata, evaluate each prompt answer and throttle retries. |
| `policy` | Implement `authorizeAndRelease` as one transaction. Configure independent enrollment and revocation permissions if supported. |

See [standalone lifecycle](STANDALONE.md) and [wire messages](PROTOCOL.md). The checkout includes `demo/run.mjs` for the complete synthetic exchange and `test/examples.ts` for typed plugin composition.

## Handling failures

| Outcome | Caller action |
| --- | --- |
| `cancelled` | Drop late work. Never dismiss a replacement login. |
| `denied` | End the attempt. Give a generic refusal without exposing which account check failed. |
| `expired` | Discard this attempt and start fresh if requested. Never extend the existing grant. |
| `unavailable` | Stop, finish cleanup and reconcile any uncertain write before retrying. |

These are opening and handoff results. Lower-level APIs differ. `DeviceCredential` can return null, `readGrant` and keyring operations can throw, and provider exceptions can propagate through `DeviceProofVerifier`. Translate errors at the adapter boundary. Avoid recording raw exception payloads.

## Validate a change

From the checkout run the [local tests and demo](README.md#run-locally). Run `npm run test:hosts` with sibling checkouts and their dependencies installed for native adapter comparisons. For changes to the grant path, exercise the host login, cancellation, expiry and logout in both deployments. Review [compatibility](COMPATIBILITY.md) before changing any serialized field. Follow [local packaging](HOST-INTEGRATION.md#local-package) for distribution.
