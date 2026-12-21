import { fixture } from '../demo/fixture.mjs';
import { nativeDevice } from './fixtures/native-device.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';

async function setup(t, pairedDeviceRpId) {
  const f = await fixture({ enroll: false, pairedDeviceRpId });
  t.after(() => f.device.close());
  return f;
}

for (const standalone of [false, true]) {
  for (const der of [false, true]) {
    const pairedRp = der ? 'native.example' : 'app.example';
    test((standalone ? 'native only' : 'companion') + ' with ' + (der ? 'DER' : 'P1363'), async t => {
      const f = await setup(t, pairedRp);
      const primary = f.plugins.authenticator;
      const native = nativeDevice({ standalone, der, browser: f.device });
      f.registration.authenticator = f.plugins.authenticator = native;
      assert.deepEqual(await f.registrar.register(), { ok: true });
      const current = () => f.credentials.find(f.record.credentialId);
      const saved = await current();
      assert.equal(saved.pairedDeviceKey, native.publicKey);
      assert.equal(saved.deviceKeyOnlyVersion, standalone ? 1 : undefined);
      assert.equal(saved.relyingPartyId, 'app.example');
      if (!standalone) {
        f.plugins.authenticator = primary;
        const browser = await f.client.open();
        assert.ok(browser.ok);
        await browser.session.close();
        f.plugins.authenticator = native;
      }
      const before = (await current()).counter;
      if (!standalone) assert.ok(before > 0);
      const result = await f.client.open();
      assert.ok(result.ok, result.reason);
      const sealed = await result.session.keys.encrypt('record', new Uint8Array([7]));
      assert.ok(sealed.ok);
      await result.session.close();
      assert.equal((await current()).counter, before);
      const proof = f.requests.filter(r => r.type === 'proof').at(-1).proof;
      assert.equal(proof.pairedDeviceKeyVersion, 1);
      assert.equal(proof.id, saved.id);
      assert.equal('userHandle' in proof, false);
      assert.equal('pairedDeviceKey' in proof, false);
      if (!standalone) {
        f.plugins.authenticator = primary;
        const again = await f.client.open();
        assert.ok(again.ok);
        assert.deepEqual(await again.session.keys.decrypt('record', sealed.data), { ok: true, data: new Uint8Array([7]) });
        await again.session.close();
      }
      assert.equal(await f.server.revokeDevice('admin', saved.id), true);
      assert.equal(await current(), null);
    });
  }
}

test('pairing-capable service accepts ordinary platform credentials without adding device fields', async t => {
  const f = await setup(t, 'native.example');
  assert.deepEqual(await f.registrar.register(), { ok: true });
  const result = await f.client.open();
  assert.ok(result.ok);
  await result.session.close();
  assert.equal('pairedDeviceKey' in (await f.credentials.find(f.record.credentialId)), false);
  assert.deepEqual(Object.keys(f.requests[0].proof).sort(), ['attestationObject', 'clientDataJSON', 'id']);
});

test('a local endpoint alone cannot enable pairing', async t => {
  const f = await setup(t, undefined);
  const connect = f.registration.connect;
  f.registration.connect = async signal => ({ ...await connect(signal), pairedDeviceRpId: 'native.example' });
  let challenge;
  f.registration.authenticator = { async register(request) { challenge = request; return null; } };
  assert.deepEqual(await f.registrar.register(), { ok: false, reason: 'cancelled' });
  assert.equal('pairedDevice' in challenge, false);
});

test('native enrollment requires matching endpoint configuration', async t => {
  const f = await setup(t, 'native.example');
  const connect = f.registration.connect;
  f.registration.connect = async signal => ({ ...await connect(signal), pairedDeviceRpId: 'other.example' });
  f.registration.authenticator = nativeDevice({ standalone: true, der: true });
  assert.deepEqual(await f.registrar.register(), { ok: false, reason: 'denied' });
  assert.equal(f.record.credentialId, '');
  assert.equal(f.pending.size, 0);
});

test('a browser-only endpoint never receives native signing instructions', async t => {
  const f = await setup(t, 'native.example');
  const connect = f.registration.connect;
  f.registration.connect = async signal => ({ ...await connect(signal), pairedDeviceRpId: undefined });
  let issued;
  f.registration.authenticator = { async register(request) { issued = request; return null; } };
  assert.deepEqual(await f.registrar.register(), { ok: false, reason: 'cancelled' });
  assert.equal('pairedDevice' in issued, false);
});

test('a failed native registration never falls back to storing only the primary passkey', async t => {
  const f = await setup(t, 'native.example');
  const native = nativeDevice({ standalone: false, browser: f.device });
  f.registration.authenticator = { async register(request) {
    const result = await native.register(request);
    result.pairedDeviceKey.version = 2;
    return result;
  } };
  assert.equal((await f.registrar.register()).ok, false);
  assert.equal(f.record.credentialId, '');
  assert.equal(f.requests.length, 0);
});
