import '../demo/browser.mjs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ClientKeyring } from '@techsologic/consent-key-management/keyring';
import samples from './fixtures/synthetic-formats.json' with { type: 'json' };

const access = () => new Uint8Array(32).fill(7);
const data = () => new Uint8Array(32).fill(9);
const metadata = 'synthetic server metadata';

for (const hook of ['close', 'clearWorkerKey']) {
  test(`failed ${hook} during replacement revokes the old keyring`, async () => {
    let failing = false, dependentCleared = false;
    const check = name => { if (failing && hook === name) throw new Error('cleanup failed'); };
    const keys = new ClientKeyring({
      async openCache() { return { close() { check('close'); } }; },
      clearWorkerKey() { check('clearWorkerKey'); },
      clearDependentKeys() { dependentCleared = true; },
    });
    await keys.installAccessKey(access());
    await keys.unwrapAndSetClientDataMasterKey(samples.clientData);
    const wrapper = await keys.encryptServerMetadataKey(metadata);
    failing = true;
    dependentCleared = false;
    const replacement = access();
    await assert.rejects(keys.installAccessKey(replacement), /cleanup failed/);
    assert.equal(keys.initialized, false);
    assert.equal(dependentCleared, true);
    assert.ok(replacement.every(b => b === 0));
    await assert.rejects(keys.decryptServerMetadataKey(wrapper));
    await assert.rejects(keys.encryptClientDataMasterKey(data()));
  });
}

test('one access key opens both metadata formats and the wrapped data key', async () => {
  const keys = new ClientKeyring();
  const raw = access();
  await keys.installAccessKey(raw);
  assert.ok(raw.every(b => b === 0));
  for (const wrapper of [samples.oldMetadata, samples.metadata]) {
    assert.deepEqual(await keys.decryptServerMetadataKeyForAuth(wrapper, false), { key: metadata });
  }
  const upgrade = await keys.decryptServerMetadataKeyForAuth(samples.oldMetadata, true);
  assert.match(upgrade.upgradedWrappedKey, /^M2:/);
  assert.deepEqual(await keys.decryptServerMetadataKeyForAuth(upgrade.upgradedWrappedKey, true), { key: metadata });
  const opened = await keys.decryptClientDataMasterKey(samples.clientData);
  assert.deepEqual([...opened], [...data()]);
  opened.fill(0);
  keys.wipe();
  assert.equal(keys.initialized, false);
  await assert.rejects(keys.decryptServerMetadataKey(samples.metadata));
});

test('worker receives the data key during installation and its temporary copy is cleared', async () => {
  let borrowed;
  const keys = new ClientKeyring({
    async prepareWorkerKey(copy) {
      borrowed = copy;
      assert.deepEqual([...copy], [...data()]);
      return () => {};
    },
    clearWorkerKey() {},
  });
  await keys.installAccessKey(access());
  await keys.unwrapAndSetClientDataMasterKey(samples.clientData);
  assert.ok(borrowed.every(b => b === 0));
  keys.wipe();
});

test('rejects obsolete worker writers and caches without teardown', () => {
  assert.throws(() => new ClientKeyring({ async cacheWorkerKey() {} }), /prepareWorkerKey/);
  assert.throws(() => new ClientKeyring({ async prepareWorkerKey() {} }), /cleanup/);
});

for (const replace of [false, true]) {
  test(`late worker preparation cannot publish after ${replace ? 'replacement' : 'wipe'}`, async () => {
    const entered = Promise.withResolvers();
    const release = Promise.withResolvers();
    let worker, count = 0;
    const keys = new ClientKeyring({
      async prepareWorkerKey(copy) {
        const id = ++count;
        if (id === 1) {
          entered.resolve(copy);
          await release.promise;
        }
        return () => { worker = id; };
      },
      clearWorkerKey() { worker = undefined; },
    });
    await keys.installAccessKey(access());
    const old = keys.unwrapAndSetClientDataMasterKey(samples.clientData);
    const borrowed = await entered.promise;
    assert.deepEqual([...borrowed], [...data()]);
    assert.equal(Object.values(keys).includes(borrowed), false);
    if (replace) {
      await keys.installAccessKey(access());
      await keys.generateNewClientDataKey();
    } else keys.wipe();
    assert.ok(borrowed.every(b => b === 0));
    release.resolve();
    await assert.rejects(old, /cancelled/);
    assert.equal(keys.initialized, replace);
    assert.equal(worker, replace ? 2 : undefined);
    keys.wipe();
    assert.equal(worker, undefined);
  });
}

test('late cache creation closes its own attachment without touching a newer keyring', async () => {
  const started = Promise.withResolvers();
  const pending = Promise.withResolvers();
  let closed = 0;
  const keys = new ClientKeyring({
    async openCache(root) {
      assert.equal(root.extractable, false);
      started.resolve();
      return pending.promise;
    },
  });
  await keys.installAccessKey(access());
  const old = keys.unwrapAndSetClientDataMasterKey(samples.clientData);
  await started.promise;
  await keys.installAccessKey(access());
  pending.resolve({ close() { closed++; } });
  await assert.rejects(old, /cancelled/);
  assert.equal(closed, 1);
  assert.equal(await keys.decryptServerMetadataKey(samples.metadata), metadata);
  keys.wipe();
  assert.equal(closed, 1);
});

test('failed worker installation clears the data key, borrowed bytes and local cache', async () => {
  let borrowed, closed = 0;
  const keys = new ClientKeyring({
    async openCache() { return { close() { closed++; } }; },
    async prepareWorkerKey(copy) { borrowed = copy; throw new Error('worker stopped'); },
    clearWorkerKey() {},
  });
  await keys.installAccessKey(access());
  await assert.rejects(keys.unwrapAndSetClientDataMasterKey(samples.clientData), /worker stopped/);
  assert.ok(borrowed.every(b => b === 0));
  assert.equal(keys.initialized, false);
  assert.equal(closed, 1);
  await assert.rejects(keys.encryptServerMetadataKey(metadata));
});

test('unknown and noncanonical wrappers are rejected by the host compatibility reader', async () => {
  const keys = new ClientKeyring();
  await keys.installAccessKey(access());
  for (const value of ['M3:abcd', 'M2:AAAA', samples.metadata + ' ', 'M2:!']) {
    await assert.rejects(keys.decryptServerMetadataKey(value), /wrapper/);
  }
  keys.wipe();
});
