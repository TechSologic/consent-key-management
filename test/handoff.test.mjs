import { test } from 'node:test';
import assert from 'node:assert/strict';
import { GrantHandoff } from '@techsologic/consent-key-management/handoff';
import { encodeGrant } from '@techsologic/consent-key-management/grant';

const frame = (lifetimeMs = 300000) => encodeGrant({ wrappedKey: 'wrapped', lifetimeMs, recoveryRemoved: false });
const fail = reason => ({ ok: false, reason });

function fixture() {
  const log = [];
  const handoff = new GrantHandoff();
  const payload = { dataKey: new Uint8Array([1]), channelKey: new Uint8Array([2]).buffer, deviceCache: true };
  const host = {
    recoveryRemoved: false,
    isCurrent: () => true,
    async install(key) { assert.equal(key, 'wrapped'); log.push('install'); },
    discard() { log.push('discard'); },
    bridge: {
      async prepare() { log.push('prepare'); return payload; },
      async startSession(value) {
        assert.equal(value, payload);
        assert.equal(value.dataKey[0], 1);
        assert.equal(new Uint8Array(value.channelKey)[0], 2);
        log.push('start');
      },
      async ensureReady() { log.push('ready'); },
      async closeSession() { log.push('close'); },
    },
  };
  function cleared() {
    assert.equal(payload.dataKey[0], 0);
    assert.equal(new Uint8Array(payload.channelKey)[0], 0);
  }
  return { handoff, host, log, payload, cleared };
}

test('single use, ordered handoff and ownership transfer', async () => {
  const { handoff, host, log, cleared } = fixture();
  const running = handoff.run(frame(), host);
  assert.deepEqual(await handoff.run(frame(), host), fail('denied'));
  assert.deepEqual(await running, { ok: true });
  handoff.cancel();
  cleared();
  assert.deepEqual(log, ['install', 'prepare', 'start', 'ready']);
});

test('a client without a worker can finish key installation', async () => {
  const { handoff, host, log } = fixture();
  delete host.bridge;
  assert.deepEqual(await handoff.run(frame(), host), { ok: true });
  assert.deepEqual(log, ['install']);
});

test('rejects absent grants, migration disagreement and pre-cancellation before import', async () => {
  const { log, host, handoff } = fixture();
  assert.deepEqual(await new GrantHandoff().run(null, host), fail('denied'));
  assert.deepEqual(await new GrantHandoff().run(frame(), { ...host, recoveryRemoved: true }), fail('denied'));
  handoff.cancel();
  assert.deepEqual(await handoff.run(frame(), host), fail('cancelled'));
  assert.deepEqual(log, []);
});

for (const stage of ['install', 'prepare', 'startSession', 'ensureReady']) {
  test('cancels pending ' + stage + ' and clears late material', async () => {
    const { handoff, host, log, payload, cleared } = fixture();
    const pending = Promise.withResolvers();
    const entered = Promise.withResolvers();
    const target = stage === 'install' ? host : host.bridge;
    target[stage] = () => { entered.resolve(); return pending.promise; };
    const result = handoff.run(frame(), host);
    await entered.promise;
    handoff.cancel();
    assert.deepEqual(await result, fail('cancelled'));
    pending.resolve(payload);
    await Promise.resolve();
    if (stage !== 'install') cleared();
    assert.equal(log.filter(e => e === 'discard').length, 1);
    assert.equal(log.includes('close'), ['startSession', 'ensureReady'].includes(stage));
    assert.ok(!log.includes('ready'));
  });
}

test('grant expires while the worker is still starting', async t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 100 });
  const { handoff, host, log, cleared } = fixture();
  const entered = Promise.withResolvers();
  host.bridge.startSession = () => { entered.resolve(); return new Promise(() => {}); };
  const result = handoff.run(frame(50), host);
  await entered.promise;
  t.mock.timers.tick(50);
  assert.deepEqual(await result, fail('expired'));
  cleared();
  assert.deepEqual(log, ['install', 'prepare', 'discard', 'close']);
});

test('failed worker readiness rolls back and returns a result', async () => {
  const { handoff, host, log, cleared } = fixture();
  host.bridge.ensureReady = async () => { throw new Error('offline'); };
  assert.deepEqual(await handoff.run(frame(), host), fail('unavailable'));
  cleared();
  assert.deepEqual(log, ['install', 'prepare', 'start', 'discard', 'close']);
});

test('replacement during preparation stops startup and drops transient bytes', async () => {
  const { handoff, host, log, cleared } = fixture();
  host.isCurrent = () => !log.includes('prepare');
  assert.deepEqual(await handoff.run(frame(), host), fail('cancelled'));
  cleared();
  assert.deepEqual(log, ['install', 'prepare', 'discard']);
});
