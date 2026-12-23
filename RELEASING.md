# Preparing a release

The intended GitHub repository is `TechSologic/consent-key-management`. Confirm the owner
and spelling before connecting a remote. Keep publishing disabled during
review. Both workflows run on GitHub-hosted Ubuntu with Node.js 24.

## Validate a candidate

1. Review the complete Git diff, license and package contents. Run the commands
   in `.github/workflows/ci.yml` from a clean checkout. The packaging script
   checks the archive contents and imports every public entry point from a fresh
   installation. The local output is `.release/package.tgz`.
2. Leave the repository variable `NPM_PUBLISH_ENABLED` unset. Run the
   **npm release** workflow manually. Inspect the `npm-package` artifact
   and compare its SHA-256 with the release job output. Manual runs only validate.
3. Check the application integration separately. The standalone workflow
   uses only this repository and synthetic examples.

## First beta publication after approval

- Confirm npm scope ownership and package availability. If npm requires a
  first release to establish ownership, use the one-time bootstrap below with
  an authorized maintainer. Keep tokens out of Git.
- Make the GitHub repository public and verify that the exact reviewed source
  is available at the `v0.2.0-beta.1` tag before publishing this beta archive.
  The packaged README points to that source; the npm archive contains built
  code and documentation, not the complete TypeScript source. The publish job
  verifies anonymous access to this exact source commit before calling npm.
- Protect the release tags and configure a GitHub environment named `npm` with
  required reviewers. Only the publish job requests an OIDC token.
- Check `repository.type` is `git` and `repository.url` is
  `git+https://github.com/TechSologic/consent-key-management.git`, and that
  the reviewed manifest has no `private: true` field. Choose an unused version,
  synchronize `package-lock.json`, rerun checks and review the archive again.
- In npm, create a granular access token that expires in one day. Under
  **Packages and scopes**, limit it to `@techsologic` and select **Read and write
  (publish and stage)**, then enable **Bypass two-factor authentication**.
  Organization permission alone does not grant package publishing. If the
  scope cannot be selected, resolve ownership before widening access. Store
  the token only as the `NPM_BOOTSTRAP_TOKEN` secret in the protected `npm`
  environment. See [npm token settings](https://docs.npmjs.com/creating-and-viewing-access-tokens/).
- Set the GitHub **repository** variables `NPM_PUBLISH_ENABLED=true` and
  `NPM_BOOTSTRAP_ENABLED=true`. After approval, push only the reviewed
  `v0.2.0-beta.1` tag. The token-free preflight requires that exact version and
  tag after the public source check, validated archive digest, and environment
  reviewers. The secret is available only in the publish step, which requests
  [npm provenance](https://docs.npmjs.com/generating-provenance-statements/).
  A missing token fails the job; it cannot silently switch to OIDC.
- Verify the published version, archive integrity, `next` dist-tag, and
  provenance before upgrading consumers. Immediately revoke the npm token,
  remove the environment secret, and unset `NPM_BOOTSTRAP_ENABLED`. Unset
  `NPM_PUBLISH_ENABLED` to suspend further releases. This direct-token path is
  one-time and time-sensitive: [npm plans to remove direct granular-token
  publishing in January 2027](https://docs.npmjs.com/about-access-tokens/).

## Later releases using OIDC

Configure [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/)
near the next release for `TechSologic/consent-key-management`, workflow
`release.yml`, environment `npm`. A new configuration expires if its first
successful publish does not occur within two days. Select **Allow npm publish**:
new trusted publisher configurations otherwise permit staging only. With
`NPM_BOOTSTRAP_ENABLED` unset or `false`,
an approved tag uses the OIDC publish step without an npm token. Keep
`NPM_PUBLISH_ENABLED=true` only for a release. Prereleases use `next`; stable
versions use `latest`. The environment reviewers, public source check, archive
digest check and disabled lifecycle scripts still apply. After an OIDC publish
succeeds, configure the package to disallow token-based publishing.
