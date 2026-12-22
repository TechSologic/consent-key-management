# Architecture review of consent and device enrollment

[Documentation](README.md) · [Architecture](ARCHITECTURE.md)

> Historical review. For current integration behavior see [host callbacks](HOST-INTEGRATION.md) and the [security guide](SECURITY.md).

**Correction for 0.2.0-alpha.0** — The earlier review missed the difference between withholding a session and withholding the data key. The supplied audit identified early key delivery. The technical design puts authorization before CDMK delivery. [Protocol v2](PROTOCOL.md) now enforces that order in the standalone pair. Both hosts still need to demonstrate atomic authorization and key selection against their own storage before deployment.

**Original decision for 0.1.0-alpha.4** — Keep one package for both deployments. Proceed with host adapter trials using synthetic accounts. Production replacement still requires native hardware and persistence testing.

This is a source and interoperability review by the implementation author. The original managed and node modules provided independent comparisons before the verifier moved into the library. The current host tests exercise both adapters against a shared implementation. No external reviewer or physical device was involved.

## Responsibilities

| Boundary | Owner | Evidence |
| --- | --- | --- |
| Application | Opens and closes a session or requests registration. No deployment switch or key export. | Public interfaces in src/client.ts and compile-time checks in test/boundaries.ts |
| Device provider | Selects the current endpoint, handles native UI, protects the local key and signs through the platform. | The adapter example in the managed client’s design/security-packages/components/consent.contract.ts uses the WebAuthnService interface shared by both hosts. |
| Client runtime | Generates the local device handle, seals the credential, consumes the opaque assertion once and sends only approved fields. | src/device.ts, src/registration.ts, src/runtime.ts and src/protocol.ts |
| Server runtime | Issues one-use steps, verifies passkey and paired proofs, checks credential binding and requests final authorization. | src/server.ts, src/webauthn.ts and src/paired.ts |
| Service integrations | Own trusted RP configuration, access policy, revocation propagation, transactional storage, transport and reset of owner inactivity. | Host contracts plus the separate [recovery review](RECOVERY.md) |

The public API stays application-neutral. Existing UnoLock purpose strings and the dedicated origin are isolated compatibility constants in the server implementation. The host retains control over the native RP. A server advertisement carries only the supported version. The paired key is attached to the same credential record, so revoking the record retires both sign-in paths.

## Findings and changes

1. **One source of pairing decisions.** Enrollment and authentication initially checked capability independently. Both now call pairingOptions. The provider receives pairing instructions only with a configured local channel and a peer advertisement. Browser-only accounts continue to work on the same server.
2. **Typed device requests.** The first host compilation exposed untyped relying-party fields. Both challenge types now declare the fields that the host adapter reads. The adapter checks the selected endpoint before and after the platform call.
3. **Separate credential paths.** Companion enrollment verifies the primary registration and a separate possession proof. Native-only enrollment additionally compares the verified credential key with the paired key. An ordinary assertion uses its primary counter. A companion assertion preserves that counter while still requiring the storage transaction.
4. **Session authority.** Neither enrollment nor verification publishes a session. Prompt approval leads to one final authorization and release transaction. Only its terminal grant contains the wrapped data key. Local installation and required worker readiness precede session publication. Recovery conversion stays in the host and cannot be inferred from pairing.

## Reproducible evidence

The original comparison used managed server 25964c2 and federated node c9e9f23. Before switching hosts to alpha.3, the standalone verifier also passed the nine interoperability checks against b96468f and 6dddbab. The optional host suite now imports the installed WebAuthn adapters and the client design adapter. Run `npm run test:hosts` from the package beside the host repositories. Run `node design/security-packages/check-consent-package.mjs` from the managed client to build and type-check one tarball across all four configurations.

- The interoperability matrix covers two service verifiers, companion and native-only enrollment, and DER and P1363 enrollment signatures. Each case compares the verified credential ID, COSE public key, paired key and counter. The node case supplies a separate synthetic native RP.
- A separate test changes the native endpoint generation during registration and checks that no attestation is submitted.
- The standalone suite uses Chromium virtual passkeys and fresh software-native credentials. It checks switching between passkey and companion, reopening encrypted data, revocation, opt-in behavior, format validation, session lifetime and cancellation.
- The tests exercise the standalone callback codec and original host verifier functions. They do not run the production HTTP handlers, production data stores or native operating-system prompts.

## Before production adoption

| Required check | Acceptance criterion |
| --- | --- |
| Native platform and RP binding | On supported hardware, enroll and reopen through both deployments. Confirm the real node identity produces the same native RP on both sides. Retain platform selection, cancellation and notices when pairing is unavailable. |
| Existing records and updates | Read existing paired records without rewriting them. Test both counter paths and concurrent revocation in the real storage transactions. Verify old and new readers with release data formats using synthetic accounts. |
| Worker and endpoint replacement | Change endpoints during startup. Confirm the old worker stops before new device access starts and no old key manager remains usable. |
| Other device providers | Preserve the separate iOS provider origin policy and node administrator flow. Each needs its own integration evidence before migration. |
| Account policy | Keep existing service checks, including device support checks and recovery transactions. A valid possession proof alone does not establish hardware provenance or authorize a transfer of control. |

No production schema change, live credential operation or rollout is part of this review.

## Source provenance

The application contracts originated in the UnoLock managed client design under `design/security-packages` at `1726ffca037ec6f53696efd2a616294a36e98184`. The v1 pairing adapter in `src/paired.ts` was adapted from `lib/security/pairedDeviceKey.ts` at managed server revision `25964c2`. The synthetic native device in `test/fixtures/native-device.mjs` was adapted from the federated node fixture in `test/credentialChallengeReplay.test.ts` at `c9e9f23`.
