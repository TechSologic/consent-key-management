import assert from 'node:assert/strict';
import { test } from 'node:test';
import { DeviceCredential } from '@techsologic/consent-key-management/device';
import samples from './fixtures/synthetic-formats.json' with { type: 'json' };

const data = { id: 'synthetic', pass: Buffer.alloc(32, 7).toString('base64') };

for (const handle of ['oldHandle', 'handle']) {
  for (const packet of ['oldCredential', 'credential']) {
    test('open fixed client formats ' + handle + ' / ' + packet, async () => {
      const response = { userHandle: samples[handle], signature: 'proof', pairedDeviceKeyVersion: 1 };
      const opener = DeviceCredential.take(response);
      assert.deepEqual(response, { signature: 'proof', pairedDeviceKeyVersion: 1 });
      assert.equal(JSON.stringify(opener), '{}');
      const first = opener.open(samples[packet]);
      assert.equal(await opener.open(samples[packet]), null);
      assert.deepEqual(await first, data);
    });
  }
}

test('new packets retain the installed client representation', async () => {
  const { handle, credential } = await DeviceCredential.create(data);
  assert.match(handle, /^[A-Za-z0-9_-]{43}$/);
  assert.match(credential, /^G2:/);
  const raw = Buffer.from(credential.slice(3), 'base64');
  const key = await crypto.subtle.importKey('raw', Buffer.from(handle, 'base64url'), 'AES-GCM', false, ['decrypt']);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.subarray(0, 12) }, key, raw.subarray(12));
  assert.equal(Buffer.from(plain).toString(), JSON.stringify(data));
});

test('discard and failed opening consume the local capability', async () => {
  for (const cancel of [true, false]) {
    const opener = DeviceCredential.take({ userHandle: samples.handle });
    if (cancel) opener.discard();
    else assert.equal(await opener.open('G2:'), null);
    assert.equal(await opener.open(samples.credential), null);
    opener.discard();
  }
});

test('missing, malformed and non-removable handles stop the callback', () => {
  assert.equal(DeviceCredential.take({}), null);
  const invalid = { userHandle: 'invalid' };
  assert.equal(DeviceCredential.take(invalid), null);
  assert.deepEqual(invalid, {});
  assert.equal(DeviceCredential.take(Object.freeze({ userHandle: samples.handle })), null);
});
