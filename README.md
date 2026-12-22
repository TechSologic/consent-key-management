# Consent and Key Management

`@techsologic/consent-key-management` is a private TypeScript package for registered-device access. It connects a user’s consent, a device credential and a service’s authorization decision. The client opens content keys locally. The service decides whether to release the wrapped client data master key (CDMK).

**Start with the integration you maintain.**

| Goal | Guide |
| --- | --- |
| Integrate an existing client and service, including managed and federated UnoLock | [Developer guide](DEVELOPER.md) and [host callbacks](HOST-INTEGRATION.md) |
| Build a new client and service that speak the full v2 protocol | [Standalone integration](STANDALONE.md) and [wire specification](PROTOCOL.md) |
| Review trust boundaries, key release, failure cases and regression tests | [Security guide](SECURITY.md) |
| Change readers, writers or migration behavior | [Data compatibility](COMPATIBILITY.md) and [recovery boundaries](RECOVERY.md) |

UnoLock uses the same package on both sides of both deployments. Its existing encrypted callback transport carries a terminal v2 grant. The standalone pair runs the full v2 conversation. Sharing a grant format does not make the two transports interchangeable.

**Release rule** — Finish all checks that can deny key access before returning the wrapped CDMK. A later refusal to create a session cannot recall a delivered key.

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

## Run locally

Use Node 24 and npm in this checkout. Both tests and demo require the Chromium headless shell for the pinned Playwright version. If absent, run `npx playwright-core install chromium --only-shell` after npm ci. Browser tooling is a development dependency only.

```sh
npm ci --ignore-scripts
npm test
npm run demo
```

The demo registers a fresh virtual CTAP2 device through the Chromium WebAuthn API on a locally intercepted origin. SimpleWebAuthn verifies registration and signed assertions on the server. The account data, PIN pad, repositories and in-process transport are synthetic. It uses Web Crypto and the AWS Encryption SDK for real key handling. The Node demo supplies the browser SDK's self global before import. The library leaves host globals unchanged.

The application receives session.keys with encrypt(objectId, bytes) and decrypt(objectId, bytes). Each returns a result containing data on success or a reason on failure. Object IDs are public authenticated context. The standalone consentObject format is for the example document. Existing product record and backup codecs remain separate. Keep raw credentials and bootstrap material inside trusted plugins.

## Review history

[Architecture review](ARCHITECTURE-REVIEW.md) and [implementation mapping](IMPLEMENTATION.md) record earlier design decisions. Use the current guides above for integration. The repository contains the demo, source and tests. The npm archive includes the guides and compiled declarations.

## Origin

Extracted from the UnoLock managed client design at commit
`1726ffca037ec6f53696efd2a616294a36e98184` in `design/security-packages`.
That repository retains the managed integration tests and fixed synthetic samples.
This repository owns the standalone runtime and its public contracts.
