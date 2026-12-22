# Implementation map

[Architecture](ARCHITECTURE.md) · [Review checklist](ARCHITECTURE-REVIEW.md) · [Host example](HOST-INTEGRATION.md)

Start with the operation you need to understand. Paths are relative to this
repository. The package exports are listed in the [README](README.md).

| Operation | Follow the implementation | Verify with |
| --- | --- | --- |
| Register a device | `src/registration.ts`, `src/device.ts`, `src/server.ts` | `test/consent.test.mjs` |
| Handle credentials locally | `src/device-credential.ts`, `src/device-packet.ts` | `test/device-credential.test.mjs` |
| Verify a device proof | `src/device-verifier.ts`, `src/webauthn.ts`, `src/paired.ts` | `test/device-verifier.test.mjs`, `test/paired.test.mjs` |
| Open a standalone session | `src/runtime.ts`, `src/protocol.ts`, `src/server.ts` | `test/consent.test.mjs` |
| Authorize a callback grant | `src/callbacks.ts`, `src/grant.ts` | `test/callbacks.test.mjs`, `test/grant.test.mjs` |
| Install keys and start a worker | `src/handoff.ts`, `src/client-keyring.ts` | `test/handoff.test.mjs`, `test/client-keyring.test.mjs` |
| End local access | `src/attempt.ts`, `src/session.ts`, `src/keys.ts` | `test/consent.test.mjs` |

## Where a host makes decisions

The library coordinates the steps. The host supplies trusted endpoint settings,
binding and revocation checks, durable storage, policy and worker ownership.
See [standalone integration](STANDALONE.md) for a complete exchange or
[callback integration](HOST-INTEGRATION.md) for an application with its own
transport and session lifecycle.

For a stored wrapper update, follow the [format rules](COMPATIBILITY.md).
Check the original account, credential and wrapper against the live record.
If policy defers the change, preserve the current wrapper. If the operation
commits and the response is lost, reconcile the stored state before retrying.
The host owns any recovery changes and the corresponding user notices.
