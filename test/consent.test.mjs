import { fixture } from '../demo/fixture.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';
import samples from './fixtures/synthetic-formats.json' with { type: 'json' };
import { deviceBytes, openCredential, openMetadata, openDataKey } from '../dist/keys.js';

const encode = obj => new TextEncoder().encode(JSON.stringify(obj));
const fail = reason => ({ ok: false, reason });
const migration = {
  async confirmKeyUpdate() { return true; },
  async assertConsistent(id, wrapper) {
    assert.equal(id, 'synthetic');
    assert.equal(wrapper, samples.oldMetadata);
  },
  async recoveryRemoved() { assert.fail('Unexpected recovery removal'); },
};

for (const legacy of [false, true]) {
  test('fixed managed format samples, legacy=' + legacy, async () => {
    const handle = legacy ? samples.oldHandle : samples.handle;
    assert.deepEqual(deviceBytes(handle), new Uint8Array(32).fill(251));
    const { account, access } = await openCredential(legacy ? samples.oldCredential : samples.credential, handle);
    assert.equal(account, 'synthetic');
    assert.deepEqual(access, new Uint8Array(32).fill(7));
    const wrapper = legacy ? samples.oldMetadata : samples.metadata;
    const result = await openMetadata(access, wrapper, legacy);
    assert.equal(result.metadata, 'synthetic server metadata');
    assert.equal(!!result.replacement, legacy);
    assert.deepEqual(await openDataKey(access, samples.clientData), new Uint8Array(32).fill(9));
  });
}

test('registered access, private fields stay local, encrypted data survives reopening', async () => {
  const { client, requests, events, pending, plugins } = fixture();
  plugins.prompts.keypad = async () => [{ x: 5, y: 7, extra: 'private' }];
  const { session } = await client.open();
  assert.deepEqual(requests.map(r => r.type), ['proof', 'identity', 'clicks', 'installed']);
  assert.deepEqual(Object.keys(requests[0].proof).sort(), ['authenticatorData','clientDataJSON','id','signature']);
  assert.deepEqual(requests[2].clicks, [{ x: 5, y: 7 }]);
  assert.equal(JSON.stringify(requests).includes(samples.handle), false);
  assert.deepEqual(events, ['release', 'finalize']);
  assert.equal(pending.size, 0);
  assert.deepEqual(await client.open(), fail('unavailable'));
  const plain = encode('hello');
  const { data } = await session.keys.encrypt('a', plain);
  assert.deepEqual(await session.keys.decrypt('b', data), fail('invalid-data'));
  const inFlight = session.keys.decrypt('a', data);
  session.close();
  session.close();
  assert.equal(session.closed.aborted, true);
  assert.deepEqual(await inFlight, fail('closed'));
  assert.deepEqual(await session.keys.encrypt('a', plain), fail('closed'));
  assert.equal(events.filter(x => x === 'close').length, 1);
  const again = await client.open();
  assert.deepEqual(await again.session.keys.decrypt('a', data), { ok: true, data: plain });
  again.session.close();
});

test('wrong pad and changed record stop before release', async () => {
  for (const change of [false, true]) {
    const f = fixture();
    f.plugins.prompts.keypad = async () => {
      if (change) f.record.revision = '2';
      return [{ x: change ? 5 : 0, y: 7 }];
    };
    assert.deepEqual(await f.client.open(), fail('denied'));
    assert.deepEqual(f.events, ['close']);
  }
});

test('cancelled prompt, aborted prompt and provider failure retire the attempt', async () => {
  for (const reason of ['cancelled', 'abort', 'unavailable']) {
    const f = fixture();
    const controller = new AbortController();
    f.plugins.prompts.keypad = async () => {
      if (reason === 'unavailable') throw new Error('provider failed');
      if (reason === 'abort') { controller.abort(); return [{ x: 5, y: 7 }]; }
      return null;
    };
    assert.deepEqual(await f.client.open(controller.signal), fail(reason === 'abort' ? 'cancelled' : reason));
    assert.equal(f.requests.length, 2);
    assert.equal(f.pending.size, 0);
  }
});

test('final denial after installation never starts the bridge or publishes a session', async () => {
  const f = fixture();
  f.plugins.sessionBridge = { async startSession() { f.events.push('bridge'); } };
  f.policy.finalize = async () => ({ allowed: false });
  assert.deepEqual(await f.client.open(), fail('denied'));
  assert.equal(f.requests.at(-1).type, 'installed');
  assert.deepEqual(f.events, ['release', 'close']);
});

test('expiry and service revocation invalidate retained keys', async () => {
  for (const revoke of [false, true]) {
    const f = fixture({ sessionMs: revoke ? 60000 : 20 });
    const { session } = await f.client.open();
    if (revoke) f.revoked.abort();
    else await delay(45);
    assert.equal(session.closed.aborted, true);
    assert.deepEqual(await session.keys.decrypt('x', encode('data')), fail('closed'));
  }
});

test('legacy migration requires advertisement, approval and a working local guard', async () => {
  for (const mode of ['absent', 'unsupported', 'declined', 'changed', 'unknown']) {
    const f = fixture({ legacy: true });
    if (mode !== 'absent') f.plugins.migration = { ...migration };
    if (mode === 'unsupported') f.record.supportsMigration = false;
    if (mode === 'declined') f.plugins.migration.confirmKeyUpdate = async () => false;
    if (mode === 'changed') f.plugins.migration.assertConsistent = async () => { throw new Error(); };
    if (mode === 'unknown') f.record.wrapper = 'M3:unsupported';
    assert.equal((await f.client.open()).ok, false);
    assert.equal(f.requests.length, 1);
    assert.deepEqual(f.events, ['close']);
  }
});

test('only an authorized update writes M2 and the next open skips migration', async () => {
  const f = fixture({ legacy: true });
  f.plugins.migration = migration;
  const result = await f.client.open();
  result.session.close();
  assert.deepEqual(f.events, ['release', 'finalize', 'commit', 'close']);
  assert.match(f.record.wrapper, /^M2:/);
  delete f.plugins.migration;
  (await f.client.open()).session.close();
  assert.equal(f.events.filter(e => e === 'commit').length, 1);
});

test('no replacement committed on conflict or denied authorization', async () => {
  for (const allowed of [true, false]) {
    const f = fixture({ legacy: true });
    f.plugins.migration = migration;
    f.policy.finalize = async () => ({ allowed, update: { async commit() { return 'conflict'; } } });
    assert.deepEqual(await f.client.open(), fail('denied'));
    assert.equal(f.record.wrapper, samples.oldMetadata);
  }
});

test('committed recovery change reported even when worker handoff fails', async () => {
  const f = fixture({ legacy: true });
  f.plugins.migration = { ...migration, async recoveryRemoved() { f.events.push('notice'); } };
  f.policy.finalize = async () => ({ allowed: true, update: { async commit() { return 'recovery-removed'; } } });
  const connect = f.plugins.connect;
  const channelKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  f.plugins.connect = async () => ({ ...await connect(), channelKey });
  let copy;
  f.plugins.sessionBridge = {
    async startSession(payload) { copy = payload.dataKey; f.events.push('bridge'); },
    async ensureReady() { throw new Error(); },
    async closeSession() { f.events.push('teardown'); },
  };
  assert.deepEqual(await f.client.open(), fail('unavailable'));
  assert.deepEqual(copy, new Uint8Array(32));
  assert.deepEqual(f.events, ['release', 'notice', 'bridge', 'close', 'teardown']);
});

test('steps are channel-bound, single use and expire', async () => {
  const f = fixture();
  const start = async () => {
    const { step, challenge } = JSON.parse(new TextDecoder().decode((await f.server.start('a')).bytes));
    return encode({ v: 1, step, type: 'proof', proof: { id: f.record.credentialId,
      clientDataJSON: challenge, authenticatorData: 'demo', signature: 'simulated' } });
  };
  const send = (bytes, channelId = 'a') => f.server.handle({ channelId, bytes });
  const bytes = await start();
  assert.equal((await send(bytes, 'b')).status, 'denied');
  const both = await Promise.all([send(bytes), send(bytes)]);
  assert.deepEqual(both.map(r => r.status).sort(), ['continue', 'denied']);
  const late = await start();
  for (const state of f.pending.values()) state.expiresAt = 0;
  assert.equal(JSON.parse(new TextDecoder().decode((await send(late)).bytes)).type, 'expired');
  for (const invalid of [new Uint8Array(), new Uint8Array(262145), encode({ v: 2, step: 'x', type: 'installed' })])
    assert.equal((await send(invalid)).status, 'denied');
});

test('deferred update opens without changing recovery or stored metadata', async () => {
  const f = fixture({ legacy: true });
  f.plugins.migration = migration;
  f.policy.finalize = async () => ({ allowed: true, update: { async commit() { return 'deferred'; } } });
  (await f.client.open()).session.close();
  assert.equal(f.record.wrapper, samples.oldMetadata);
});

test('changed relying party stops before invoking the provider', async () => {
  const f = fixture();
  const connect = f.plugins.connect;
  f.plugins.connect = async () => ({ ...await connect(), relyingPartyId: 'other.example' });
  f.plugins.authenticator.authenticate = async () => { throw new Error('unexpected prompt'); };
  assert.deepEqual(await f.client.open(), fail('denied'));
  assert.equal(f.requests.length, 0);
});

test('concurrent opens on the same client never share a channel', async () => {
  const f = fixture();
  const first = f.client.open();
  assert.deepEqual(await f.client.open(), fail('unavailable'));
  (await first).session.close();
  assert.equal(f.events.filter(v => v === 'close').length, 1);
});
