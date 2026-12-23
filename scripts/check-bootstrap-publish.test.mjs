import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { requireBootstrapPublish } from './check-bootstrap-publish.mjs';

const manifest = {
  name: '@techsologic/consent-key-management', version: '0.2.0-beta.1',
  repository: { url: 'git+https://github.com/TechSologic/consent-key-management.git' },
};
const lock = { name: manifest.name, version: manifest.version, packages: { '': manifest } };
const release = {
  GITHUB_REPOSITORY: 'TechSologic/consent-key-management',
  GITHUB_EVENT_NAME: 'push', GITHUB_REF_TYPE: 'tag', GITHUB_REF_NAME: 'v0.2.0-beta.1',
  NPM_PUBLISH_ENABLED: 'true', NPM_BOOTSTRAP_ENABLED: 'true',
  NPM_DIST_TAG: 'next',
};

test('token-free preflight accepts only the exact first beta release', () => {
  assert.doesNotThrow(() => requireBootstrapPublish(manifest, lock, release));
  for (const changed of [
    { NPM_BOOTSTRAP_ENABLED: 'false' }, { NPM_PUBLISH_ENABLED: 'false' },
    { NPM_DIST_TAG: 'latest' }, { GITHUB_REF_NAME: 'v0.2.0-beta.2' },
    { GITHUB_REF_TYPE: 'branch' }, { GITHUB_EVENT_NAME: 'workflow_dispatch' },
    { GITHUB_REPOSITORY: 'other/consent-key-management' },
  ]) assert.throws(() => requireBootstrapPublish(manifest, lock, { ...release, ...changed }));
  const nextManifest = { ...manifest, version: '0.2.0-beta.2' };
  const nextLock = { ...lock, version: nextManifest.version,
    packages: { ...lock.packages, '': { ...lock.packages[''], version: nextManifest.version } } };
  assert.throws(() => requireBootstrapPublish(nextManifest, nextLock, {
    ...release, GITHUB_REF_NAME: 'v0.2.0-beta.2',
  }), /first beta/);
});

test('workflow gates both publish paths and keeps the secret in bootstrap only', () => {
  const workflow = readFileSync('.github/workflows/release.yml', 'utf8');
  const publish = workflow.split('\n  publish:\n')[1];
  assert.ok(publish);
  const digest = publish.indexOf('Verify downloaded package digest');
  const publicSource = publish.indexOf('Verify exact source tag is public');
  const preflightStart = publish.indexOf('Validate first beta token publishing metadata');
  const bootstrapStart = publish.indexOf('Publish first beta with one-time npm token');
  const oidcStart = publish.indexOf('Publish the validated artifact using OIDC');
  assert.ok(digest >= 0 && publicSource > digest && preflightStart > publicSource &&
    bootstrapStart > preflightStart && oidcStart > bootstrapStart);
  const preflight = publish.slice(preflightStart, bootstrapStart);
  const bootstrap = publish.slice(bootstrapStart, oidcStart);
  const oidc = publish.slice(oidcStart);
  assert.match(preflight, /if: needs\.validate\.outputs\.bootstrap == 'true'/);
  assert.match(preflight, /node scripts\/check-bootstrap-publish\.mjs/);
  assert.doesNotMatch(preflight, /NODE_AUTH_TOKEN|NPM_BOOTSTRAP_TOKEN/);
  assert.match(bootstrap, /if: needs\.validate\.outputs\.bootstrap == 'true'/);
  assert.match(oidc, /if: needs\.validate\.outputs\.bootstrap != 'true'/);
  assert.equal(workflow.match(/secrets\.NPM_BOOTSTRAP_TOKEN/g)?.length, 1);
  assert.match(bootstrap, /NODE_AUTH_TOKEN: \$\{\{ secrets\.NPM_BOOTSTRAP_TOKEN \}\}/);
  assert.doesNotMatch(oidc, /NODE_AUTH_TOKEN|NPM_BOOTSTRAP_TOKEN/);
  assert.match(bootstrap, /test -n/);
  assert.doesNotMatch(bootstrap, /node scripts\//);
  for (const step of [bootstrap, oidc]) {
    assert.match(step, /npm publish \.release\/package\.tgz/);
    assert.match(step, /--provenance/);
    assert.match(step, /--access public/);
    assert.match(step, /--ignore-scripts/);
  }
});
