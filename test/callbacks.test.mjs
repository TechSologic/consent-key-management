import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ClientConsentAttempt, ServerConsentAttempt } from '@techsologic/consent-key-management/callbacks';
import { encodeGrant } from '@techsologic/consent-key-management/grant';

const binding = { account: 'selected', credential: 'device', metadata: 'M2:stored' };
const record = { ...binding, wrappedKey: 'wrapped' };
const approved = { ...record, recoveryRemoved: false, lifetimeMs: 300000 };
const denied = { ok: false, reason: 'denied' };
const frame = encodeGrant(approved);
function service() {
  const state = { terminalConsent: true, other: 'preserved' };
  const attempt = ServerConsentAttempt.take(state, true, binding);
  assert.deepEqual(state, { other: 'preserved' });
  assert.equal(ServerConsentAttempt.take(state, true, binding), undefined);
  return attempt;
}
function selected() {
  const attempt = new ClientConsentAttempt();
  assert.equal(attempt.select(binding.account), true);
  return attempt;
}

test('a service grant round trips through the existing v2 client handoff', async () => {
  const client = selected();
  assert.equal(client.select('other'), false);
  assert.equal(client.beginMetadata(binding.account, binding.metadata).ok, true);
  assert.equal(client.metadataOpened(binding.account), true);
  assert.equal(ServerConsentAttempt.prepare(binding), 'defer');
  const server = service();
  assert.equal(server.authorize(record), true);
  const issued = server.issue({ ...approved, lifetimeMs: 600000 });
  assert.deepEqual(issued, { ok: true, frame });
  assert.deepEqual(server.issue(approved), denied);
  const installed = [];
  const host = { recoveryRemoved: false, isCurrent: () => true,
    async install(key) { installed.push(key); }, discard() { assert.fail(); } };
  assert.deepEqual(await client.finish(binding.account, issued.frame, host), { ok: true });
  assert.deepEqual(await client.finish(binding.account, issued.frame, host), denied);
  assert.deepEqual(installed, ['wrapped']);
});

test('the legacy upgrade requires the M2 offer and a single metadata operation', () => {
  assert.deepEqual(selected().beginMetadata(binding.account, 'legacy'), { ok: false, reason: 'unsupported' });
  const attempt = selected();
  assert.deepEqual(attempt.beginMetadata(binding.account, 'legacy', 'M2'),
    { ok: true, wrapper: 'legacy', migrationOffered: true, needsApproval: true });
  assert.equal(attempt.beginMetadata(binding.account, 'legacy', 'M2').ok, false);
  assert.equal(attempt.metadataOpened('other'), false);
  attempt.cancel();
  assert.equal(attempt.metadataOpened(binding.account), false);
});

test('terminal success cannot bypass a pending metadata operation', async () => {
  const client = selected();
  client.beginMetadata(binding.account, binding.metadata);
  assert.deepEqual(await client.finish(binding.account, frame, {}), denied);
  assert.equal(client.metadataOpened(binding.account), false);
  assert.deepEqual(service().issue(approved), denied);
});

test('non-device completion discards the marker without a grant', () => {
  const state = { terminalConsent: true };
  assert.equal(ServerConsentAttempt.take(state, false, binding), undefined);
  assert.deepEqual(state, {});
  assert.equal(ServerConsentAttempt.prepare({ ...binding, credential: undefined }), 'denied');
});

for (const field of ['account', 'credential', 'metadata']) {
  test('admission remains bound to ' + field, () => {
    const server = service();
    assert.equal(server.authorize({ ...record, [field]: 'changed' }), false);
    assert.equal(server.authorize(record), false);
    assert.deepEqual(server.issue(approved), denied);
  });
}

for (const field of ['account', 'credential', 'wrappedKey']) {
  test('grant requires unchanged ' + field + ' after migration', () => {
    const server = service();
    assert.equal(server.authorize(record), true);
    assert.deepEqual(server.issue({ ...approved, [field]: 'changed' }), denied);
    assert.deepEqual(server.issue(approved), denied);
  });
}

test('managed remaining lifetime and committed migration outcome survive serialization', () => {
  const server = service();
  assert.equal(server.authorize(record), true);
  const short = { ...approved, lifetimeMs: 765, recoveryRemoved: true };
  assert.deepEqual(server.issue(short), { ok: true, frame: encodeGrant(short) });
  const expired = service();
  expired.authorize(record);
  assert.deepEqual(expired.issue({ ...approved, lifetimeMs: 0 }), { ok: false, reason: 'expired' });
});
