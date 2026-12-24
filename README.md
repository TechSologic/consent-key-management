# Consent and Key Management

`@techsologic/consent-key-management` is a TypeScript library for applications that need **device verification, user consent and service authorization before a client can open encrypted data**.

A document editor is a simple example. The user signs in with a registered device. The service evaluates account policy and any required prompts. Only then does it return the wrapped client data master key (CDMK). The editor can use a session to open a document locally. When the session closes, the retained key manager refuses further operations.

[Run the demo](#run-locally) · [Architecture](ARCHITECTURE.md) · [Develop](DEVELOPER.md) · [Review security](SECURITY.md) · [Contribute](CONTRIBUTING.md) · [AGPL-3.0-only](LICENSE) · [Project names](TRADEMARKS.md)

The [npm package](https://www.npmjs.com/package/@techsologic/consent-key-management) publishes betas under `next`. Use an exact version in your application. Each release has a [source tag](https://github.com/TechSologic/consent-key-management/tags) named `v` followed by its package version.

```sh
npm install --save-exact @techsologic/consent-key-management@next
```

The demo runs locally with synthetic accounts. It needs no cloud account or running service.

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
| Add consent to a document editor or another application | [Developer guide](DEVELOPER.md) |
| Build a new client and service that speak the full v2 protocol | [Standalone integration](STANDALONE.md) and [wire specification](PROTOCOL.md) |
| Review trust boundaries, key release, failure cases and regression tests | [Security guide](SECURITY.md) |
| Run tests, build a local archive or prepare a change | [Contributing](CONTRIBUTING.md) |
| Embed consent in an application protocol | [Encrypted callbacks](DEVELOPER.md#encrypted-callbacks) |
| Change readers, writers or migration behavior | [Data compatibility](COMPATIBILITY.md) |

## Choose an integration

For a new application, start with `createConsentClient` and `createConsentServer`. Add `createDeviceRegistrar` for enrollment. The library coordinates these exchanges over a channel you supply. Your application controls the prompts, persistence and policy.

If your application already coordinates sign-in, use the callback components to validate transitions and deliver a terminal grant through your encrypted channel. The two integrations share a grant format. Each owns its own message sequence.

## Public exports

Import by subpath. There is no root export. Keep server modules out of browser bundles.

| Suffix | Consumer | Main contract |
| --- | --- | --- |
| `/client` | Standalone application | Types for registration, sessions, key operations and results |
| `/adapters` | Standalone client integration | `createDeviceRegistrar`, `createConsentClient`, `readLocalAssertion` and plugins |
| `/server` | Standalone service | `createConsentServer`, policy and repository contracts |
| `/callbacks` | Client and service | `ClientConsentAttempt`, `ServerConsentAttempt` for callback flows |
| `/device` | Client | `DeviceCredential` for local handle and credential envelope handling |
| `/webauthn` | Service | `DeviceProofVerifier` with host-supplied verification functions |
| `/keyring` | Client | `ClientKeyring` for access keys, metadata wrappers and the CDMK |
| `/grant` | Both | `encodeGrant`, `readGrant` for the terminal frame |
| `/handoff` | Client | `GrantHandoff`, `GrantHost` for key import and optional worker readiness |

## Application example

[UnoLock](HOST-INTEGRATION.md) uses the callback components in its managed and self-hosted services. The example shows how an application can keep its own storage, recovery rules and worker lifecycle.
