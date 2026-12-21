# Registered-device integration trial

Managed and federated node sign-in use the same locally packed
`@techsologic/consent-key-management/grant` entry point. Both hosts keep their
own WebAuthn, PIN, recovery and session implementations during this trial.
This exercises the [v2 terminal frame](PROTOCOL.md) through the existing
encrypted callback channel. It does not replace the entire host flow with
`createConsentServer` and `createConsentClient`.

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
