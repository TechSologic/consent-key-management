import assert from 'node:assert/strict';
import test from 'node:test';
import { checkPublicSource } from './check-public-source.mjs';

const sha = 'a'.repeat(40);
const env = {
  GITHUB_REPOSITORY: 'TechSologic/consent-key-management',
  GITHUB_REF_TYPE: 'tag', GITHUB_REF_NAME: 'v0.2.0-beta.1', GITHUB_SHA: sha,
};
const version = '0.2.0-beta.1';

test('requires anonymous access to the exact public source commit', async () => {
  let called = false;
  const url = await checkPublicSource(version, env, async (requestUrl, options) => {
    called = true;
    assert.equal(requestUrl,
      'https://api.github.com/repos/TechSologic/consent-key-management/commits/v0.2.0-beta.1');
    assert.equal(options.redirect, 'error');
    assert.equal(options.signal instanceof AbortSignal, true);
    assert.deepEqual(Object.keys(options.headers).sort(), ['Accept', 'User-Agent']);
    return { status: 200, async json() { return { sha }; } };
  });
  assert.equal(called, true);
  assert.match(url, /v0\.2\.0-beta\.1$/);
});

test('private source, a redirect, or the wrong commit blocks publication', async () => {
  for (const status of [302, 404, 503]) {
    await assert.rejects(checkPublicSource(version, env, async () => ({ status })), /publicly available/);
  }
  await assert.rejects(checkPublicSource(version, env, async () => ({
    status: 200, async json() { return { sha: 'b'.repeat(40) }; },
  })), /does not match/);
});

test('a different repository, tag, or invalid SHA blocks the anonymous lookup', async () => {
  for (const changed of [
    { GITHUB_REPOSITORY: 'other/consent-key-management' },
    { GITHUB_REF_TYPE: 'branch' },
    { GITHUB_REF_NAME: 'v0.2.0-beta.2' },
    { GITHUB_SHA: 'short' },
  ]) {
    let called = false;
    await assert.rejects(checkPublicSource(version, { ...env, ...changed }, async () => {
      called = true;
    }), /official version tag/);
    assert.equal(called, false);
  }
});
