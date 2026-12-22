# Consent and Key Management

A TypeScript library for applications that need **device verification, user consent and service authorization before a client can open encrypted data**.

A document editor is a simple example. The user signs in with a registered device. The service evaluates account policy and any required prompts. Only then does it return the wrapped client data master key (CDMK). The editor can use a session to open a document locally. When the session closes, the retained key manager refuses further operations.

[Run the demo](#run-locally) · [Architecture](ARCHITECTURE.md) · [Develop](DEVELOPER.md) · [Review security](SECURITY.md) · [Contribute](CONTRIBUTING.md) · [AGPL-3.0-only](LICENSE)

**Project status** — Prerelease. The package is marked private in npm. Work from a checkout or a locally built archive. The examples use synthetic accounts and require no UnoLock service or cloud credentials.

## Run locally

From a source checkout with Node.js 24.x (tested with 24.22.0) and npm, run the following commands. Skip the Chromium install if the matching headless shell is already available.

```sh
npm ci --ignore-scripts
npx playwright-core install chromium --only-shell
npm run demo
```

The demo registers a Chromium virtual authenticator through WebAuthn at a locally intercepted origin. SimpleWebAuthn verifies the proof. The synthetic service asks for a PIN, the client opens a sample document using Web Crypto and the AWS Encryption SDK, and the demo checks access after closure.

```text
Registered a Chromium virtual authenticator.
Consent granted after proof → identity → clicks
Encrypted and reopened the sample document.
Closed the session and verified the retained key manager refused access.
```

To see a refusal, run the following after the demo builds the package.

```sh
node --test --test-name-pattern="final denial withholds" test/consent.test.mjs
```

This test forces the final policy decision to deny access. It verifies that the entire exchange ends without a wrapped CDMK. A later refusal to create a session could never recall an already delivered key.

## Find your starting point

| Goal | Guide |
| --- | --- |
| Understand the components, key hierarchy and state machines | [Architecture](ARCHITECTURE.md) |
| Integrate an existing client and service, including managed and federated UnoLock | [Developer guide](DEVELOPER.md) and [host callbacks](HOST-INTEGRATION.md) |
| Build a new client and service that speak the full v2 protocol | [Standalone integration](STANDALONE.md) and [wire specification](PROTOCOL.md) |
| Review trust boundaries, key release, failure cases and regression tests | [Security guide](SECURITY.md) |
| Run tests, build a local archive or prepare a change | [Contributing](CONTRIBUTING.md) |
| Change readers, writers or migration behavior | [Data compatibility](COMPATIBILITY.md) and [recovery boundaries](RECOVERY.md) |

UnoLock uses the same package on both sides of both deployments. Its existing encrypted callback transport carries a terminal v2 grant. The standalone pair runs the full v2 conversation. Sharing a grant format does not make the two transports interchangeable.

## Public exports

Import by subpath. There is no root export. Keep server modules out of browser bundles.

| Suffix | Consumer | Main contract |
| --- | --- | --- |
| `/callbacks` | Both hosts | `ClientConsentAttempt`, `ServerConsentAttempt` for existing callback flows |
| `/device` | Client | `DeviceCredential` for local handle and credential envelope handling |
| `/webauthn` | Service | `DeviceProofVerifier` with host-supplied verification functions |
| `/keyring` | Client | `ClientKeyring` for access keys, metadata wrappers and the CDMK |
| `/grant` | Both | `encodeGrant`, `readGrant` for the terminal frame |
| `/handoff` | Client | `GrantHandoff`, `GrantHost` for key import and optional worker readiness |
| `/client` | Standalone application | Types for registration, sessions, key operations and results |
| `/adapters` | Standalone client integration | `createDeviceRegistrar`, `createConsentClient`, `readLocalAssertion` and plugins |
| `/server` | Standalone service | `createConsentServer`, policy and repository contracts |

## Review history

[Architecture review](ARCHITECTURE-REVIEW.md) and [implementation mapping](IMPLEMENTATION.md) record earlier design decisions. Use the current guides above for integration. The repository contains the demo, source and tests. The npm archive includes the guides and compiled declarations.

## Origin

Extracted from the UnoLock managed client design at commit
`1726ffca037ec6f53696efd2a616294a36e98184` in `design/security-packages`.
That repository retains the managed integration tests and fixed synthetic samples.
This repository owns the standalone runtime and its public contracts.
