import assert from 'node:assert/strict';
import { test } from 'node:test';
import { DeviceProofVerifier, InvalidDeviceProof } from '@techsologic/consent-key-management/webauthn';

const options = {
  expectedChallenge: 'challenge', expectedRPID: 'app.example',
  expectedOrigin: ['https://app.example'], requireUserVerification: false,
  response: { id: 'primary', rawId: 'primary', response: {} },
};
const companion = { ...options, response: { ...options.response, pairedDeviceKey: {} } };

test('ordinary passkeys use the configured provider and retain host preferences', async () => {
  const calls = [];
  const verifier = new DeviceProofVerifier({
    async verifyRegistrationResponse(input) { calls.push(input); return { verified: true }; },
    async verifyAuthenticationResponse(input) { calls.push(input); return { verified: true }; },
  });
  await verifier.register(options);
  await verifier.authenticate(options, 'unused');
  assert.equal(calls.length, 2);
  for (const call of calls) assert.equal(call, options);
});

test('provider errors remain identifiable to host callbacks', async () => {
  const unavailable = new Error('user verification unavailable');
  const fail = async () => { throw unavailable; };
  const verifier = new DeviceProofVerifier({ verifyRegistrationResponse: fail, verifyAuthenticationResponse: fail });
  await assert.rejects(verifier.register(options), error => error === unavailable);
  await assert.rejects(verifier.authenticate(options), error => error === unavailable);
});

test('pairing requires an explicit relying party', async () => {
  await assert.rejects(new DeviceProofVerifier({}).register(companion), InvalidDeviceProof);
});

test('unverified registration yields no companion key', async () => {
  const verifier = new DeviceProofVerifier({ async verifyRegistrationResponse() { return { verified: false }; } });
  assert.deepEqual(await verifier.register(companion, 'native.example'), { verified: false });
});

test('native assertions require the selected credential, stored key and absent user handle', async () => {
  const verifier = new DeviceProofVerifier({});
  const response = { ...options.response, response: { pairedDeviceKeyVersion: 1 } };
  const input = { ...options, response, credential: { id: 'primary' } };
  await assert.rejects(verifier.authenticate(input), InvalidDeviceProof);
  await assert.rejects(verifier.authenticate({ ...input, credential: { id: 'other' } }, 'unused'), InvalidDeviceProof);
  await assert.rejects(verifier.authenticate({ ...input, response: { ...response,
    response: { ...response.response, userHandle: null } } }, 'unused'), InvalidDeviceProof);
});
