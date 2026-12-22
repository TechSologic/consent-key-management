import assert from 'node:assert/strict';
import { test } from 'node:test';
import { verifyAuthenticationResponse } from '@simplewebauthn/server';
import { nativeDevice } from './fixtures/native-device.mjs';
import { DeviceProofVerifier, InvalidDeviceProof } from '@techsologic/consent-key-management/webauthn';

const options = {
  expectedChallenge: 'challenge', expectedRPID: 'app.example',
  expectedOrigin: ['https://app.example'], requireUserVerification: false,
  response: { id: 'primary', rawId: 'primary', response: {} },
};
const companion = { ...options, response: { ...options.response, pairedDeviceKey: {} } };

test('paired assertions require both presence and verification regardless of advanced FIDO options', async () => {
  const device = nativeDevice({ standalone: true });
  const challenge = { options: { challenge: options.expectedChallenge, user: { id: 'local' } },
    pairedDevice: { relyingPartyId: options.expectedRPID } };
  const { id } = await device.register(challenge);
  const verifier = new DeviceProofVerifier({ verifyAuthenticationResponse });
  const input = flags => {
    const response = device.assertion(challenge, flags);
    delete response.response.userHandle;
    return { ...options, response, credential: { id, counter: 37 } };
  };
  const presentOnly = input(0x01);
  const verifiedOnly = input(0x04);
  const both = input(0x05);
  for (const advancedFIDOConfig of [undefined, {}, { userVerification: 'preferred' },
    { userVerification: 'discouraged' }, { userVerification: 'required' }]) {
    const check = assertion => verifier.authenticate({ ...assertion, advancedFIDOConfig }, device.publicKey);
    const result = await check(both);
    assert.equal(result.verified, true);
    assert.equal(result.authenticationInfo.newCounter, 37);
    await assert.rejects(check(presentOnly), /verification required/i);
    await assert.rejects(check(verifiedOnly), /not present/i);
  }
  const inconsistent = new DeviceProofVerifier({
    async verifyAuthenticationResponse() { return { verified: true, authenticationInfo: { userVerified: false } }; },
  });
  await assert.rejects(inconsistent.authenticate(both, device.publicKey), InvalidDeviceProof);
});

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
