import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encodeGrant, readGrant } from '@techsologic/consent-key-management/grant';

test('encrypted host callbacks carry the same terminal frame as standalone consent', () => {
  const grant = { wrappedKey: 'synthetic', lifetimeMs: 300000, recoveryRemoved: false };
  assert.deepEqual(readGrant(encodeGrant(grant)), { type: 'granted', ...grant });
  assert.throws(() => encodeGrant({ ...grant, wrappedKey: '' }));
  assert.throws(() => readGrant(undefined));
  for (const bad of [{ v: 1 }, { type: 'denied' }, { step: 'other' }]) {
    assert.throws(() => readGrant(JSON.stringify({ ...JSON.parse(encodeGrant(grant)), ...bad })));
  }
});
