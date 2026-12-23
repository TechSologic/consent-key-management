import { fixture as setup } from '../demo/fixture.mjs';
import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';
import samples from './fixtures/synthetic-formats.json' with { type: 'json' };
import { deviceBytes, openCredential, openMetadata, openDataKey } from '../dist/keys.js';

import { readReply, readResponse } from '../dist/protocol.js';

const devices = [];
async function fixture(options) {
  const result = await setup(options);
  devices.push(result.device);
  return result;
}
afterEach(async () => { for (const device of devices.splice(0)) await device.close(); });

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
  test('credential and metadata fixtures open with the expected keys, legacy=' + legacy, async () => {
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
  const { client, requests, responses, events, pending, plugins } = await fixture();
  plugins.prompts.keypad = async () => [{ x: 5, y: 7, extra: 'private' }];
  const { session } = await client.open();
  assert.deepEqual(requests.map(r => r.type), ['proof', 'identity', 'clicks']);
  assert.deepEqual(Object.keys(requests[0].proof).sort(), ['authenticatorData','clientDataJSON','id','signature']);
  assert.deepEqual(requests[2].clicks, [{ x: 5, y: 7 }]);
  assert.deepEqual(Object.keys(requests[0]).sort(), ['proof', 'step', 'type', 'v']);
  assert.deepEqual(events, ['finalize', 'release']);
  assert.deepEqual(responses.map(r => r.type), ['device', 'credential', 'pin', 'granted']);
  assert.deepEqual(responses.filter(r => 'wrappedKey' in r).map(r => r.status), ['authorized']);
  assert.equal(responses.at(-1).wrappedKey, samples.clientData);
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

test('the same session object opens across English, German and Hawaiian collation', async t => {
  const { client } = await fixture();
  const { session } = await client.open();
  t.after(() => session.close());
  const collators = ['en', 'de', 'haw'].map(locale => new Intl.Collator(locale));
  let order = collators[0];
  t.mock.method(String.prototype, 'localeCompare', function (other) {
    return order.compare(String(this), other);
  });
  const data = encode('Grüße');
  for (const writer of collators) {
    order = writer;
    const sealed = await session.keys.encrypt('document', data);
    assert.ok(sealed.ok);
    for (const reader of collators) {
      order = reader;
      assert.deepEqual(await session.keys.decrypt('document', sealed.data), { ok: true, data });
      assert.deepEqual(await session.keys.decrypt('other', sealed.data), fail('invalid-data'));
    }
  }
});

test('wrong pad and changed record stop before release', async () => {
  for (const change of [false, true]) {
    const f = await fixture();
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
    const f = await fixture();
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

function assertWithheld(f) {
  assert.equal(f.responses.some(r => r.status === 'authorized' || r.type === 'install' ||
    r.type === 'granted' || 'wrappedKey' in r), false);
  assert.equal(JSON.stringify(f.responses).includes(samples.clientData), false);
  assert.equal(f.events.includes('release'), false);
  assert.equal(f.events.includes('bridge'), false);
  assert.equal(f.pending.size, 0);
}

test('final denial withholds the key across the entire response transcript', async () => {
  const f = await fixture();
  await withWorker(f, { async startSession() { f.events.push('bridge'); } });
  f.policy.authorizeAndRelease = async () => ({ allowed: false });
  assert.deepEqual(await f.client.open(), fail('denied'));
  assert.deepEqual(f.responses.map(r => r.type), ['device', 'credential', 'pin', 'denied']);
  assertWithheld(f);
});

test('release rechecks the live binding after prompt approval', async () => {
  for (const change of ['revision', 'wrapper', 'revocation']) {
    const f = await fixture({ legacy: true });
    f.plugins.migration = migration;
    const transaction = f.policy.authorizeAndRelease;
    f.policy.authorizeAndRelease = async request => {
      assert.ok(Object.isFrozen(request));
      assert.equal(request.wrapper, samples.oldMetadata);
      if (change === 'revision') f.record.revision = '2';
      if (change === 'wrapper') f.record.wrapper = samples.metadata;
      if (change === 'revocation') await f.server.revokeDevice('admin', request.credentialId);
      return transaction(request);
    };
    assert.deepEqual(await f.client.open(), fail('outcome-unknown'));
    assert.equal(f.responses.at(-1).type, 'denied');
    assert.equal(f.events.includes('commit'), false);
    assertWithheld(f);
  }
});

test('storage failure and inconsistent policy outcomes withhold the key', async () => {
  for (const outcome of [null, { allowed: false }, { allowed: true, migration: 'updated' }]) {
    const f = await fixture();
    let called = false;
    f.policy.authorizeAndRelease = async () => {
      called = true;
      if (!outcome) throw new Error('storage unavailable');
      return { ...outcome, wrappedKey: samples.clientData };
    };
    assert.deepEqual(await f.client.open(), fail(outcome ? 'denied' : 'unavailable'));
    assert.ok(called);
    assertWithheld(f);
  }
});

test('only a v2 terminal grant can carry the wrapped data key', () => {
  const grant = { v: 2, step: 'end', type: 'granted', wrappedKey: samples.clientData,
    lifetimeMs: 1000, recoveryRemoved: false };
  for (const bad of [{ v: 1 }, { type: 'install' }, { step: 'pending' }, { wrappedKey: '' },
    { type: 'denied' }]) assert.throws(() => readResponse(encode({ ...grant, ...bad })));
  assert.throws(() => readReply(encode({ v: 2, step: 'pending', type: 'installed' })));
});

test('expiry and service revocation invalidate retained keys', async () => {
  for (const revoke of [false, true]) {
    const f = await fixture({ sessionMs: revoke ? 60000 : 20 });
    const { session } = await f.client.open();
    if (revoke) f.revoked.abort();
    else await delay(45);
    assert.equal(session.closed.aborted, true);
    assert.deepEqual(await session.keys.decrypt('x', encode('data')), fail('closed'));
  }
});

test('legacy migration requires advertisement, approval and a working local guard', async () => {
  for (const mode of ['absent', 'unsupported', 'declined', 'changed', 'unknown']) {
    const f = await fixture({ legacy: true });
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
  const f = await fixture({ legacy: true });
  f.plugins.migration = migration;
  const result = await f.client.open();
  result.session.close();
  assert.deepEqual(f.events, ['finalize', 'commit', 'release', 'close']);
  assert.match(f.record.wrapper, /^M2:/);
  delete f.plugins.migration;
  (await f.client.open()).session.close();
  assert.equal(f.events.filter(e => e === 'commit').length, 1);
});

test('conflict or denied authorization withholds the grant and requires reconciliation', async () => {
  for (const migrationOutcome of ['conflict', 'denied']) {
    const f = await fixture({ legacy: true, migrationOutcome });
    f.plugins.migration = migration;
    if (migrationOutcome === 'denied') f.policy.authorizeAndRelease = async () => ({ allowed: false });
    assert.deepEqual(await f.client.open(), fail('outcome-unknown'));
    assert.equal(f.record.wrapper, samples.oldMetadata);
    assertWithheld(f);
  }
});

test('post-commit expiry withholds the key and requires reconciliation', async () => {
  const f = await fixture({ legacy: true });
  f.plugins.migration = migration;
  const realNow = Date.now;
  const release = f.policy.authorizeAndRelease;
  f.policy.authorizeAndRelease = async request => {
    const result = await release(request);
    assert.equal(f.events.includes('commit'), true);
    // Cross the deadline only after the host's admission transaction commits.
    Date.now = () => request.expiresAt;
    return result;
  };
  const connect = f.plugins.connect;
  f.plugins.connect = async signal => {
    const channel = await connect(signal);
    return { ...channel, async exchange(request, exchangeSignal) {
      try { return await channel.exchange(request, exchangeSignal); }
      finally { Date.now = realNow; }
    } };
  };
  try {
    assert.deepEqual(await f.client.open(), fail('outcome-unknown'));
    assert.equal(f.responses.at(-1).type, 'expired');
    assert.equal(f.responses.some(response => response.status === 'authorized' ||
      'wrappedKey' in response), false);
  } finally { Date.now = realNow; }
});

test('malformed successful release is uncertain after a committed migration', async () => {
  for (const malformed of [{ wrappedKey: '' }, { migration: 'invalid' }]) {
    const f = await fixture({ legacy: true });
    f.plugins.migration = migration;
    const release = f.policy.authorizeAndRelease;
    f.policy.authorizeAndRelease = async request => ({ ...await release(request), ...malformed });
    assert.deepEqual(await f.client.open(), fail('outcome-unknown'));
    assert.equal(f.events.filter(event => event === 'commit').length, 1);
    assert.equal(f.responses.at(-1).type, 'denied');
    assert.equal(f.responses.some(response => response.status === 'authorized' ||
      'wrappedKey' in response), false);
  }
});

test('a terminal denial after a committed migration still requires reconciliation', async () => {
  const f = await fixture({ legacy: true });
  f.plugins.migration = migration;
  const release = f.policy.authorizeAndRelease;
  f.policy.authorizeAndRelease = async request => {
    await release(request);
    assert.equal(f.events.includes('commit'), true);
    return { allowed: false };
  };
  assert.deepEqual(await f.client.open(), fail('outcome-unknown'));
  assert.equal(f.responses.at(-1).type, 'denied');
  assert.match(f.record.wrapper, /^M2:/);
  assert.equal(f.responses.some(response => response.status === 'authorized' ||
    'wrappedKey' in response), false);
});

test('committed recovery change reported even when worker handoff fails', async () => {
  const f = await fixture({ legacy: true, migrationOutcome: 'recovery-removed' });
  f.plugins.migration = { ...migration, async recoveryRemoved() { f.events.push('notice'); } };
  const connect = f.plugins.connect;
  const channelKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  f.plugins.connect = async () => ({ ...await connect(), channelKey });
  let copy;
  f.plugins.sessionBridge = {
    async startSession(payload) { copy = payload.dataKey; f.events.push('bridge'); },
    async ensureReady() { throw new Error(); },
    async closeSession() { f.events.push('teardown'); },
  };
  assert.deepEqual(await f.client.open(), fail('outcome-unknown'));
  assert.deepEqual(copy, new Uint8Array(32));
  assert.deepEqual(f.events, ['finalize', 'commit', 'release', 'notice', 'bridge', 'close', 'teardown']);
});

test('a committed recovery removal is reported even when local unwrap fails', async () => {
  const f = await fixture({ legacy: true, migrationOutcome: 'recovery-removed' });
  f.plugins.migration = { ...migration, async recoveryRemoved() { f.events.push('notice'); } };
  const transaction = f.policy.authorizeAndRelease;
  f.policy.authorizeAndRelease = async request => ({ ...await transaction(request), wrappedKey: 'invalid' });
  assert.deepEqual(await f.client.open(), fail('outcome-unknown'));
  assert.deepEqual(f.events, ['finalize', 'commit', 'release', 'notice', 'close']);
});

test('steps are channel-bound, single use and expire', async () => {
  const f = await fixture();
  const start = async () => {
    const { step, challenge } = JSON.parse(new TextDecoder().decode((await f.server.start('a')).bytes));
    const { id, response } = await f.device.get({ challenge, rpId: 'app.example', userVerification: 'required' });
    const { clientDataJSON, authenticatorData, signature } = response;
    return encode({ v: 2, step, type: 'proof', proof: { id, clientDataJSON, authenticatorData, signature } });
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
  const f = await fixture({ legacy: true, migrationOutcome: 'deferred' });
  f.plugins.migration = migration;
  (await f.client.open()).session.close();
  assert.equal(f.record.wrapper, samples.oldMetadata);
});

test('changed relying party stops before invoking the provider', async () => {
  const f = await fixture();
  const connect = f.plugins.connect;
  f.plugins.connect = async () => ({ ...await connect(), relyingPartyId: 'other.example' });
  f.plugins.authenticator.authenticate = async () => { throw new Error('unexpected prompt'); };
  assert.deepEqual(await f.client.open(), fail('denied'));
  assert.equal(f.requests.length, 0);
});

test('concurrent opens on the same client never share a channel', async () => {
  const f = await fixture();
  const first = f.client.open();
  assert.deepEqual(await f.client.open(), fail('unavailable'));
  (await first).session.close();
  assert.equal(f.events.filter(v => v === 'close').length, 1);
});

test('registration keeps handle local, wipes provisioning bytes and opens only after sign-in', async () => {
  const f = await fixture({ enroll: false });
  const access = new Uint8Array(32).fill(7);
  f.registration.provision = async () => access;
  let handle;
  f.registration.authenticator.register = async ({ options }) => {
    handle = options.user.id;
    return f.device.create(options);
  };
  assert.deepEqual(await f.registrar.register(), { ok: true });
  assert.match(handle, /^[a-zA-Z0-9_-]{43}$/);
  assert.deepEqual(access, new Uint8Array(32));
  assert.equal(f.requests.length, 1);
  const [attestation] = f.requests;
  assert.deepEqual(Object.keys(attestation.proof).sort(), ['attestationObject', 'clientDataJSON', 'id']);
  assert.equal(JSON.stringify(attestation).includes(handle), false);
  const original = await f.credentials.find(f.record.credentialId);
  assert.match(original.credential, /^G2:/);
  assert.equal(original.credential, attestation.credential);
  assert.deepEqual(f.events, ['close']);
  const { session } = await f.client.open();
  session.close();
  const current = await f.credentials.find(original.id);
  assert.ok(current.counter > original.counter);
});

test('no enrollment without authorization, including a changed grant during registration', async () => {
  const f = await fixture({ enroll: false });
  assert.equal((await f.server.startRegistration('ordinary')).status, 'denied');
  f.registration.authenticator.register = async ({ options }) => {
    f.record.revision = '2';
    return f.device.create(options);
  };
  assert.deepEqual(await f.registrar.register(), fail('denied'));
  assert.equal(f.record.credentialId, '');
  assert.equal(f.pending.size, 0);
});

test('registration rejects a response outside the configured origins', async () => {
  const f = await fixture({ enroll: false, allowedOrigins: ['https://other.example'] });
  assert.deepEqual(await f.registrar.register(), fail('denied'));
  assert.equal(f.record.credentialId, '');
});

test('cancelled creation leaves no server credential', async () => {
  const f = await fixture({ enroll: false });
  f.registration.authenticator.register = async () => null;
  assert.deepEqual(await f.registrar.register(), fail('cancelled'));
  assert.equal(f.requests.length, 0);
  assert.equal(f.pending.size, 0);
});

test('counter transaction failure stops before credential release', async () => {
  const f = await fixture();
  f.credentials.advance = async () => false;
  assert.deepEqual(await f.client.open(), fail('denied'));
  assert.deepEqual(f.requests.map(r => r.type), ['proof']);
});

test('revoking a credential ends the live session and removes the active record', async () => {
  const f = await fixture();
  const { session } = await f.client.open();
  const id = f.record.credentialId;
  assert.equal(await f.server.revokeDevice('ordinary', id), false);
  assert.equal(session.closed.aborted, false);
  assert.equal(await f.server.revokeDevice('admin', id), true);
  assert.equal(await f.credentials.find(id), null);
  assert.equal(session.closed.aborted, true);
  assert.deepEqual(await session.keys.encrypt('doc', encode('data')), fail('closed'));
  assert.equal(await f.server.revokeDevice('admin', id), false);
});

test('withdrawn enrollment authority during the device prompt prevents persistence', async () => {
  const f = await fixture({ enroll: false });
  const create = f.registration.authenticator.register;
  f.registration.authenticator.register = async (challenge, signal) => {
    const response = await create(challenge, signal);
    f.policy.enrollment = async () => null;
    return response;
  };
  assert.deepEqual(await f.registrar.register(), fail('denied'));
  assert.equal(f.record.credentialId, '');
  assert.deepEqual(f.events, ['close']);
  assert.equal(f.pending.size, 0);
});

test('a registered device still needs fresh account authorization before receiving a session', async () => {
  const f = await fixture({ enroll: false });
  const finalize = f.policy.authorizeAndRelease;
  f.policy.authorizeAndRelease = async () => ({ allowed: false });
  assert.deepEqual(await f.registrar.register(), { ok: true });
  assert.deepEqual(f.events, ['close']);
  assert.deepEqual(await f.client.open(), fail('denied'));
  assert.deepEqual(f.requests.map(r => r.type), ['attest', 'proof', 'identity', 'clicks']);
  assertWithheld(f);
  f.policy.authorizeAndRelease = finalize;
  const result = await f.client.open();
  assert.ok(result.ok);
  result.session.close();
  const proofs = f.requests.filter(r => r.type === 'proof');
  assert.equal(proofs.length, 2);
  assert.notEqual(proofs[0].proof.clientDataJSON, proofs[1].proof.clientDataJSON);
});

test('explicit approval without a PIN still requires WebAuthn and final policy', async () => {
  const f = await fixture();
  f.record.authorize = async answer => answer === null ? { type: 'approved' } : { type: 'denied' };
  f.plugins.prompts.keypad = async () => assert.fail('unexpected prompt');
  const result = await f.client.open();
  assert.ok(result.ok);
  result.session.close();
  assert.deepEqual(f.requests.map(r => r.type), ['proof', 'identity']);
  assert.deepEqual(f.events, ['finalize', 'release', 'close']);
  f.policy.authorizeAndRelease = async () => ({ allowed: false });
  assert.deepEqual(await f.client.open(), fail('denied'));
});

test('server selects CAPTCHA then PIN and preserves the staged key update', async () => {
  const f = await fixture({ legacy: true });
  f.plugins.migration = migration;
  const seen = [];
  const answers = [];
  const pinPolicy = f.record.authorize;
  f.record.authorize = async answer => {
    answers.push(answer);
    if (!answer) return { type: 'captcha', id: 'image-1', image: 'pad', codeImage: 'code' };
    if (answer.kind === 'captcha') return pinPolicy(null);
    return pinPolicy(answer);
  };
  f.plugins.prompts.keypad = async (kind, prompt) => {
    seen.push({ kind, prompt });
    return kind === 'captcha' ? [{ x: 1, y: 2 }] : [{ x: 5, y: 7 }];
  };
  const result = await f.client.open();
  assert.ok(result.ok);
  result.session.close();
  assert.deepEqual(seen, [
    { kind: 'captcha', prompt: { image: 'pad', codeImage: 'code' } },
    { kind: 'pin', prompt: { image: 'demo-image' } },
  ]);
  assert.deepEqual(answers, [null,
    { kind: 'captcha', id: 'image-1', clicks: [{ x: 1, y: 2 }] },
    { kind: 'pin', id: 'demo-pad', clicks: [{ x: 5, y: 7 }] },
  ]);
  const clicks = f.requests.filter(r => r.type === 'clicks');
  assert.equal(clicks.length, 2);
  assert.notEqual(clicks[0].step, clicks[1].step);
  for (const message of clicks) assert.deepEqual(Object.keys(message).sort(), ['clicks', 'step', 'type', 'v']);
  assert.deepEqual(f.events, ['finalize', 'commit', 'release', 'close']);
});

test('cancelling the second prompt sends no further answer or key update', async () => {
  const f = await fixture({ legacy: true });
  f.plugins.migration = migration;
  f.record.authorize = async answer => answer
    ? { type: 'captcha', id: 'second', image: 'pad', codeImage: 'code' }
    : { type: 'pin', id: 'first', image: 'pad' };
  f.plugins.prompts.keypad = async kind => kind === 'pin' ? [{ x: 5, y: 7 }] : null;
  assert.deepEqual(await f.client.open(), fail('cancelled'));
  assert.deepEqual(f.requests.map(r => r.type), ['proof', 'identity', 'clicks']);
  assert.deepEqual(f.events, ['close']);
  assert.equal(f.record.wrapper, samples.oldMetadata);
  assert.equal(f.pending.size, 0);
});

test('denial or missing policy decision never implies no PIN approval', async () => {
  const f = await fixture();
  for (const decision of [{ type: 'denied' }, null, undefined, { type: 'unknown' }]) {
    f.record.authorize = async () => decision;
    assert.deepEqual(await f.client.open(), fail('denied'));
  }
  assert.deepEqual(f.events, Array(4).fill('close'));
});

const interactive = { timeout: 10000 };

test('one device plugin registers and authenticates with separate local challenges', interactive, async () => {
  const f = await fixture({ enroll: false });
  assert.equal(f.registration.authenticator, f.plugins.authenticator);
  assert.deepEqual(await f.registrar.register(), { ok: true });
  const caller = new AbortController();
  const { session } = await f.client.open(caller.signal);
  caller.abort();
  assert.equal(session.closed.aborted, false);
  assert.deepEqual(await session.close(), { ok: true });
});

test('cancellation retires a stalled device prompt and ignores the late assertion', interactive, async () => {
  const f = await fixture();
  const controller = new AbortController();
  const prompt = Promise.withResolvers();
  const pending = Promise.withResolvers();
  const authenticate = f.plugins.authenticator.authenticate;
  f.plugins.authenticator.authenticate = async (challenge, signal) => {
    prompt.resolve(signal);
    return pending.promise;
  };
  const opening = f.client.open(controller.signal);
  const signal = await prompt.promise;
  controller.abort();
  assert.deepEqual(await opening, fail('cancelled'));
  assert.equal(signal.aborted, true);
  assert.equal(f.pending.size, 0);
  f.plugins.authenticator.authenticate = authenticate;
  const again = await f.client.open();
  assert.ok(again.ok);
  pending.resolve({});
  await delay(0);
  assert.equal(again.session.closed.aborted, false);
  assert.equal(f.requests.filter(r => r.type === 'proof').length, 1);
  await again.session.close();
});

test('late provisioning bytes and late transports are discarded after cancellation', interactive, async () => {
  const f = await fixture({ enroll: false });
  const started = Promise.withResolvers();
  const provision = Promise.withResolvers();
  const caller = new AbortController();
  f.registration.provision = () => { started.resolve(); return provision.promise; };
  const result = f.registrar.register(caller.signal);
  await started.promise;
  caller.abort();
  assert.deepEqual(await result, fail('cancelled'));
  const late = new Uint8Array(32).fill(7);
  provision.resolve(late);
  await delay(0);
  assert.deepEqual(late, new Uint8Array(32));
  assert.equal(f.requests.length, 0);
  const connecting = Promise.withResolvers();
  f.plugins.connect = () => connecting.promise;
  const cancel = new AbortController();
  const opening = f.client.open(cancel.signal);
  cancel.abort();
  assert.deepEqual(await opening, fail('cancelled'));
  connecting.resolve({ close() { f.events.push('late'); } });
  await delay(0);
  assert.deepEqual(f.events, ['close', 'late']);
});

async function withWorker(f, overrides) {
  const connect = f.plugins.connect;
  const channelKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  f.plugins.connect = async signal => ({ ...await connect(signal), channelKey });
  f.plugins.sessionBridge = {
    async startSession() {},
    async ensureReady() {},
    async closeSession() { f.events.push('teardown'); },
    ...overrides,
  };
}

test('expiry during worker readiness aborts the plugin before publishing any session', interactive, async () => {
  const f = await fixture({ sessionMs: 60 });
  let signal;
  await withWorker(f, {
    ensureReady(s) {
      signal = s;
      return new Promise(resolve => s.addEventListener('abort', resolve, { once: true }));
    },
  });
  assert.deepEqual(await f.client.open(), fail('expired'));
  assert.equal(signal.aborted, true);
  assert.deepEqual(f.events, ['finalize', 'release', 'close', 'teardown']);
});

test('revocation during worker startup invalidates the bootstrap copy and ignores late success', interactive, async () => {
  const f = await fixture();
  const starting = Promise.withResolvers();
  const release = Promise.withResolvers();
  await withWorker(f, {
    startSession(payload, signal) {
      starting.resolve({ payload, signal });
      return release.promise;
    },
    async ensureReady() { f.events.push('ready'); },
  });
  const opening = f.client.open();
  const { payload, signal } = await starting.promise;
  f.revoked.abort();
  assert.deepEqual(await opening, fail('denied'));
  assert.equal(signal.aborted, true);
  assert.deepEqual(payload.dataKey, new Uint8Array(32));
  assert.deepEqual(await f.client.open(), fail('unavailable'));
  release.resolve();
  await delay(0);
  assert.deepEqual(f.events, ['finalize', 'release', 'close', 'teardown']);
});

test('close invalidates keys immediately and waits for exactly one worker teardown', interactive, async () => {
  const f = await fixture();
  const teardown = Promise.withResolvers();
  let calls = 0;
  await withWorker(f, { closeSession() { calls++; return teardown.promise; } });
  const { session } = await f.client.open();
  const closed = session.close();
  assert.equal(session.closed.aborted, true);
  assert.equal(session.close(), closed);
  assert.deepEqual(await session.keys.encrypt('doc', encode('text')), fail('closed'));
  assert.deepEqual(await f.client.open(), fail('unavailable'));
  teardown.resolve();
  assert.deepEqual(await closed, { ok: true });
  assert.equal(calls, 1);
  const again = await f.client.open();
  assert.ok(again.ok);
  await again.session.close();
});

test('failed worker cleanup is observable and retried before connecting again', interactive, async () => {
  const f = await fixture();
  let shutdowns = 0;
  await withWorker(f, { async closeSession() {
    if (++shutdowns <= 2) throw new Error('worker unavailable');
  } });
  const { session } = await f.client.open();
  assert.deepEqual(await session.close(), fail('unavailable'));
  assert.equal(session.closed.aborted, true);
  assert.deepEqual(await f.client.open(), fail('unavailable'));
  assert.equal(f.requests.filter(r => r.type === 'proof').length, 1);
  const reopened = await f.client.open();
  assert.equal(shutdowns, 3);
  assert.ok(reopened.ok);
  await reopened.session.close();
});

test('transport closure, expiry and account revocation have distinct sign-in outcomes', async () => {
  const f = await fixture();
  const connect = f.plugins.connect;
  for (const [cause, reason] of [['expired', 'expired'], ['closed', 'unavailable'],
    ['outcome-unknown', 'outcome-unknown'], [new Error('internal'), 'unavailable']]) {
    const closure = new AbortController();
    f.plugins.connect = async signal => ({ ...await connect(signal), closed: closure.signal });
    f.plugins.authenticator.authenticate = async () => {
      closure.abort(cause);
      return null;
    };
    assert.deepEqual(await f.client.open(), fail(reason));
    assert.equal(f.pending.size, 0);
  }
  f.plugins.connect = connect;
  f.revoked.abort();
  assert.deepEqual(await f.client.open(), fail('denied'));
  assert.equal(f.events.includes('release'), false);
});

test('transport shutdown immediately retires an established session', async () => {
  const f = await fixture();
  const connect = f.plugins.connect;
  const closure = new AbortController();
  f.plugins.connect = async signal => ({ ...await connect(signal), closed: closure.signal });
  const opened = await f.client.open();
  assert.ok(opened.ok);
  const { session } = opened;
  closure.abort('expired');
  assert.equal(session.closed.aborted, true);
  assert.deepEqual(await session.keys.encrypt('document', new Uint8Array()), fail('closed'));
  assert.deepEqual(await session.close(), { ok: true });
  assert.equal(f.events.filter(event => event === 'close').length, 1);
});

test('a lost migration reply reports an uncertain outcome without a closed signal', async () => {
  const f = await fixture({ legacy: true });
  f.plugins.migration = migration;
  const connect = f.plugins.connect;
  f.plugins.connect = async signal => {
    const channel = await connect(signal);
    const { closed: _closed, ...withoutClosed } = channel;
    return { ...withoutClosed, async exchange(request, exchangeSignal) {
      const reply = await channel.exchange(request, exchangeSignal);
      if (f.events.includes('commit')) throw new Error('lost reply after migration commit');
      return reply;
    } };
  };
  assert.deepEqual(await f.client.open(), fail('outcome-unknown'));
  assert.equal(f.events.filter(event => event === 'commit').length, 1);
  assert.equal(f.record.wrapper.startsWith('M2:'), true);
});

test('transport closure retires a migration exchange that never settles', async () => {
  const f = await fixture({ legacy: true });
  f.plugins.migration = migration;
  const closure = new AbortController();
  const connect = f.plugins.connect;
  let dispatched;
  const entered = new Promise(resolve => { dispatched = resolve; });
  f.plugins.connect = async signal => {
    const channel = await connect(signal);
    return { ...channel, closed: closure.signal, exchange(request, exchangeSignal) {
      if (JSON.parse(new TextDecoder().decode(request.bytes)).type === 'identity') {
        dispatched();
        return new Promise(() => {});
      }
      return channel.exchange(request, exchangeSignal);
    } };
  };
  const opening = f.client.open();
  await entered;
  closure.abort('closed');
  assert.deepEqual(await Promise.race([opening, delay(100).then(() => fail('hung'))]),
    fail('outcome-unknown'));
});

test('a late migration grant still reports recovery removal after caller cancellation', async () => {
  const f = await fixture({ legacy: true, migrationOutcome: 'recovery-removed' });
  f.plugins.migration = { ...migration, async recoveryRemoved() { f.events.push('notice'); } };
  const caller = new AbortController();
  const connect = f.plugins.connect;
  let received;
  const committedReply = new Promise(resolve => { received = resolve; });
  let deliver;
  const held = new Promise(resolve => { deliver = resolve; });
  f.plugins.connect = async signal => {
    const channel = await connect(signal);
    return { ...channel, async exchange(request, exchangeSignal) {
      const bytes = await channel.exchange(request, exchangeSignal);
      if (f.events.includes('commit')) {
        received();
        await held;
      }
      return bytes;
    } };
  };
  const opening = f.client.open(caller.signal);
  await committedReply;
  caller.abort();
  deliver();
  assert.deepEqual(await opening, fail('outcome-unknown'));
  assert.equal(f.events.includes('notice'), true);
});

test('a lost registration reply reports uncertainty after credential insertion', async () => {
  const f = await fixture({ enroll: false });
  const connect = f.registration.connect;
  f.registration.connect = async signal => {
    const channel = await connect(signal);
    const { closed: _closed, ...withoutClosed } = channel;
    return { ...withoutClosed, async exchange(request, exchangeSignal) {
      await channel.exchange(request, exchangeSignal);
      assert.notEqual(f.record.credentialId, '');
      throw new Error('lost reply after credential insertion');
    } };
  };
  assert.deepEqual(await f.registrar.register(), fail('outcome-unknown'));
  assert.notEqual(f.record.credentialId, '');
});

test('registration transport closure stops before creating a local credential', async () => {
  const f = await fixture({ enroll: false });
  const connect = f.registration.connect;
  const register = f.registration.authenticator.register;
  let created = false;
  f.registration.authenticator = { ...f.registration.authenticator, async register(...args) {
    created = true;
    return register(...args);
  } };
  f.registration.connect = async signal => {
    const channel = await connect(signal);
    return { ...channel, async startRegistration(startSignal) {
      const response = await channel.startRegistration(startSignal);
      channel.close();
      return response;
    } };
  };
  assert.deepEqual(await f.registrar.register(), fail('unavailable'));
  assert.equal(created, false);
  assert.equal(f.record.credentialId, '');
});

test('registration transport closure retires an attestation exchange that never settles', async () => {
  const f = await fixture({ enroll: false });
  const closure = new AbortController();
  const connect = f.registration.connect;
  let dispatched;
  const entered = new Promise(resolve => { dispatched = resolve; });
  f.registration.connect = async signal => {
    const channel = await connect(signal);
    return { ...channel, closed: closure.signal, exchange() {
      dispatched();
      return new Promise(() => {});
    } };
  };
  const registering = f.registrar.register();
  await entered;
  closure.abort('closed');
  assert.deepEqual(await Promise.race([registering, delay(100).then(() => fail('hung'))]),
    fail('outcome-unknown'));
});

test('cancellation after a migration grant preserves the committed outcome', async () => {
  const f = await fixture({ legacy: true, migrationOutcome: 'recovery-removed' });
  const caller = new AbortController();
  f.plugins.migration = {
    ...migration,
    async recoveryRemoved() {
      assert.equal(f.events.includes('commit'), true);
      caller.abort();
    },
  };
  assert.deepEqual(await f.client.open(caller.signal), fail('outcome-unknown'));
  assert.equal(f.events.filter(event => event === 'commit').length, 1);
  assert.match(f.record.wrapper, /^M2:/);
});

test('non-migration denial and expiry remain definite', async () => {
  for (const type of ['denied', 'expired']) {
    const access = await fixture();
    const connect = access.plugins.connect;
    access.plugins.connect = async signal => {
      const channel = await connect(signal);
      return { ...channel, exchange(request, exchangeSignal) {
        return JSON.parse(new TextDecoder().decode(request.bytes)).type === 'identity'
          ? Promise.resolve(encode({ v: 2, step: 'end', type }))
          : channel.exchange(request, exchangeSignal);
      } };
    };
    assert.deepEqual(await access.client.open(), fail(type));
    assert.equal(access.events.includes('commit'), false);

    const enrollment = await fixture({ enroll: false });
    const register = enrollment.registration.connect;
    enrollment.registration.connect = async signal => {
      const channel = await register(signal);
      return { ...channel, async exchange() { return encode({ v: 2, step: 'end', type }); } };
    };
    assert.deepEqual(await enrollment.registrar.register(), fail(type));
    assert.equal(enrollment.record.credentialId, '');
  }
});
