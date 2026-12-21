import assert from 'node:assert/strict';
import { fixture } from './fixture.mjs';

const { client, requests, device } = await fixture();
console.log('Registered a Chromium virtual authenticator.');
try {
  const result = await client.open();
  assert.ok(result.ok, result.reason);
  const { session } = result;
  const { keys } = session;
  try {
    console.log('Consent granted after', requests.map(r => r.type).join(' → '));
    const original = new TextEncoder().encode('standalone example');
    const encrypted = await keys.encrypt('document-1', original);
    assert.ok(encrypted.ok, encrypted.reason);
    const decrypted = await keys.decrypt('document-1', encrypted.data);
    assert.deepEqual(decrypted, { ok: true, data: original });
    console.log('Encrypted and reopened the sample document.');
  } finally { assert.deepEqual(await session.close(), { ok: true }); }
  assert.deepEqual(await keys.encrypt('document-1', new Uint8Array()), { ok: false, reason: 'closed' });
  console.log('Closed the session and verified the retained key manager refused access.');
} finally { await device.close(); }
