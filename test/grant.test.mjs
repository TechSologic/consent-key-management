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

test('v2 grant bytes match the stored compatibility example', () => {
  const frame = '{"v":2,"step":"end","type":"granted","wrappedKey":"synthetic","lifetimeMs":765,"recoveryRemoved":true}';
  const grant = { wrappedKey: 'synthetic', lifetimeMs: 765, recoveryRemoved: true };
  assert.equal(encodeGrant(grant), frame);
  assert.deepEqual(readGrant(frame), { type: 'granted', ...grant });
});

test('grant size is measured in UTF-8 bytes at the protocol boundary', () => {
  const grant = { wrappedKey: 'x', lifetimeMs: 1, recoveryRemoved: false };
  const initial = encodeGrant(grant);
  const remaining = 256 * 1024 - Buffer.byteLength(initial);
  const exact = { ...grant, wrappedKey: 'x'.repeat(remaining + 1) };
  const frame = encodeGrant(exact);
  assert.equal(Buffer.byteLength(frame), 256 * 1024);
  assert.equal(readGrant(frame).wrappedKey, exact.wrappedKey);
  // Replacing a single ASCII character keeps the string length but adds one byte.
  assert.throws(() => readGrant(frame.replace('x', 'é')), /Invalid message size/);
  assert.throws(() => encodeGrant({ ...exact, wrappedKey: exact.wrappedKey.replace('x', 'é') }), /Message too large/);
});
