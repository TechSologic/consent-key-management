# Architecture review checklist

[Architecture](ARCHITECTURE.md) · [Protocol](PROTOCOL.md) · [Security](SECURITY.md) · [Implementation map](IMPLEMENTATION.md)

**When can the client first obtain a usable data key?** Trace every response
from a fresh sign-in. A client that holds the access key can open a wrapped
client data master key (CDMK) as soon as it receives it. A denied request
must never receive that envelope, even if the application refuses to display
a session.

## Follow one credential

| Check | What to verify |
| --- | --- |
| Enrollment | The host authorizes the account and revision both before prompting and at insertion. Registration creates a credential without opening a session. |
| Device binding | The provider checks the endpoint before and after the platform call. Pairing requires a trusted local channel and peer support. Companion enrollment binds the paired key to the verified credential. Native-only enrollment also matches the verified public key. |
| Sign-in | The server verifies the challenge, relying party, origin and proof. The repository enforces credential binding and counter policy. A paired assertion preserves the primary counter. Revoking the credential retires both paths. |
| Authorization | In standalone mode, `AccessPolicy.authorizeAndRelease` checks live authority and selects the wrapped CDMK in one transaction. For callbacks, inspect the host's storage and policy checks around `ServerConsentAttempt.issue`. Only the terminal grant carries the envelope. |
| Local access | Check that the grant belongs to the selected account. Install the key locally and await required worker readiness before publishing access. Invalidate pending work on cancellation, shutdown or endpoint replacement. |
| Recovery | Verify that replacing devices requires a separate host decision. Proof of possession alone cannot transfer account control. |

## Collect evidence

1. Run `npm test` with synthetic data. In `test/consent.test.mjs`, inspect the
   full response transcript on final denial. Repeat the check on the host's
   protected transport.
2. Exercise cancellation, revocation during a prompt, and worker failure after
   key import. Check both the stored result and what the client received.
   A failed local handoff can follow a committed storage update.
3. For the [host example](HOST-INTEGRATION.md#local-package), run
   `npm run test:hosts`. Compare companion and native-only proofs, both DER and
   P1363 signatures, and endpoint changes. The adapters share a verifier.
4. Test each supported device provider on hardware. Check relying-party and
   origin selection, cancellation, sign-in with saved credentials and recovery
   notices. Verify concurrent writes against the actual persistence layer.

Record the package integrity hash, host configuration, tested platforms and
unverified paths. Keep credentials, proof bytes and grants out of the report.
