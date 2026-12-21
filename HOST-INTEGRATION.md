# Registered-device integration trial

## Server device verification (0.2.0-alpha.3)

The standalone server and both host adapters use `DeviceProofVerifier` from
`@techsologic/consent-key-management/webauthn`. The adapter injects the host's
SimpleWebAuthn functions. Each host selects trusted origins and relying parties,
issues and consumes challenges, checks account and device eligibility, and
persists credentials and counters. Node administration stays in the node.

- `register(options, pairedRpId)` returns the provider result plus the verified
  optional paired public key. Omit the second argument to disable pairing.
  The managed adapter uses its configured RP. Node companion proofs use a
  device RP distinct from the browser RP. Only store a verified result.
- `authenticate(options, storedKey)` accepts the original COSE credential in
  the provider options and the optional paired key from that record. The host
  chooses the expected RP for this assertion. Paired assertions require user
  verification and preserve the primary authenticator counter. Perform the
  conditional counter write even for an unchanged value.
- The host adapter maps `InvalidDeviceProof` to its validation error. Provider
  exceptions retain their identity so the existing user-verification prompt
  can distinguish unavailable verification. The standalone API still returns
  its normal failure result.

This stage changes no callback or storage fields. Both hosts continue to own
PIN prompts, recovery and sessions. Run the adapter suite with matching
package versions in all four host projects. Existing published builds using
alpha.2 have only the grant integration below.

## Terminal grant (0.2.0-alpha.2)

Both hosts use `@techsologic/consent-key-management/grant` through their
existing encrypted callback channel.

For `AccessWebAuthn`, the client data key step checks readiness without a
callback. After authorization the service attaches the serialized grant as
`action.consentGrant` in encrypted `SUCCESS`. Keep it outside `action.result`,
which carries application configuration. The client consumes the grant once,
imports the key, starts the worker if present and proceeds to normal completion.
It rejects the old intermediate key callback. Upgrade both sides together.
Creation, recovery and agent callbacks keep their existing contracts.

The node uses its Safe access policy lock. Managed uses a transactional read
of Safe, access and registration after conditional migration. Managed migration
and the final read are separate transactions. A failed final read or interrupted
handoff can therefore follow a committed change. Reconcile persisted recovery
state before retrying. Durable replay of a missing notice remains host work.

## Local package

Run `npm test`, then `npm pack --pack-destination <directory>` once. Copy the same
tarball into `vendor/` under each npm project (managed client, managed
safe-server, node root and node client). Use `npm install ./vendor/<filename>`
in each project and retain the lockfile integrity. Change the prerelease version
when bytes change. Confirm that each clean build resolves the local file.
The node Docker dependency layer must copy its vendor directory before npm ci.
No npm registry publication is required.
