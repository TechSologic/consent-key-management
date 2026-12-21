// Optional integration check. Run from this repository with the two sibling host checkouts.
// Import the original server modules without modifying either host or starting a network service.
import { fixture } from '../demo/fixture.mjs';
import { nativeDevice } from './fixtures/native-device.mjs';
import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { copyFileSync, mkdtempDisposableSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

// Run the real host adapter example with this package's instance of the opaque assertion reader.
const scratch = mkdtempDisposableSync(join(import.meta.dirname, 'adapter-'));
after(() => scratch.remove());
const adapterFile = join(scratch.path, 'consent.contract.ts');
copyFileSync(new URL('../../client/design/security-packages/components/consent.contract.ts', import.meta.url), adapterFile);
const { nativeDeviceAuthenticator } = await import(pathToFileURL(adapterFile).href);

const primary = 'app.example';
for (const [host, source, nativeRp] of [
  ['managed', '../../server/safe-server/lib/security/pairedDeviceKey.ts', primary],
  ['node', '../../unolock-federated-node-public/src/authz/pairedDeviceKey.ts', 'native.example'],
]) {
  const module = await import(source);
  const verifier = module.default ?? module;
  for (const standalone of [false, true]) {
    for (const der of [false, true]) {
      test([host, standalone ? 'native only' : 'companion', der ? 'DER' : 'P1363'].join(' / '), async t => {
        const f = await fixture({ enroll: false, pairedDeviceRpId: nativeRp });
        t.after(() => f.device.close());
        const native = nativeDevice({ standalone, der, browser: f.device });
        const endpoint = { purpose: 'safe', generation: 'test', rpId: primary, pairedDeviceKeyVersion: 1 };
        const pairedDevice = { version: 1, relyingPartyId: nativeRp };
        const adapter = nativeDeviceAuthenticator({
          startRegistration({ optionsJSON, pairDeviceKey }) {
            assert.equal(pairDeviceKey, true);
            return native.register({ options: optionsJSON, pairedDevice });
          },
          async startAuthentication({ optionsJSON, needsHandle }) {
            assert.equal(needsHandle, true);
            return native.assertion({ options: optionsJSON, pairedDevice });
          },
        }, () => endpoint);
        f.registration.authenticator = f.plugins.authenticator = adapter;
        const challenges = new Map();
        for (const method of ['startRegistration', 'start']) {
          const start = f.server[method].bind(f.server);
          f.server[method] = async channel => {
            const frame = await start(channel);
            const { challenge, step } = JSON.parse(new TextDecoder().decode(frame.bytes));
            challenges.set(step, challenge);
            return frame;
          };
        }
        assert.deepEqual(await f.registrar.register(), { ok: true });
        const opened = await f.client.open();
        assert.ok(opened.ok);
        await opened.session.close();
        const [attest, proof] = f.requests;
        const { id, clientDataJSON, attestationObject, ...markers } = attest.proof;
        const registration = { id, rawId: id, type: 'public-key', clientExtensionResults: {},
          response: { clientDataJSON, attestationObject }, ...markers };
        const expectedChallenge = challenges.get(attest.step);
        const expectedOrigin = ['https://' + primary];
        const verified = await verifier.verifySafeRegistration({
          response: registration, expectedChallenge, expectedOrigin,
          expectedRPID: standalone ? nativeRp : primary, requireUserVerification: true,
        });
        assert.equal(verified.verified, true);
        const stored = await f.credentials.find(id);
        const credential = verified.registrationInfo.credential;
        assert.equal(credential.id, stored.id);
        assert.deepEqual(Buffer.from(credential.publicKey), Buffer.from(stored.publicKey));
        const key = verifier.verifiedPairedDeviceKey(registration, nativeRp, expectedChallenge, id);
        assert.equal(key, stored.pairedDeviceKey);
        const { id: assertionId, ...response } = proof.proof;
        const signed = await verifier.verifySafeAuthentication({
          response: { id: assertionId, rawId: assertionId, type: 'public-key', clientExtensionResults: {}, response },
          expectedChallenge: challenges.get(proof.step), expectedOrigin, expectedRPID: nativeRp,
          requireUserVerification: true, credential,
        }, key);
        assert.equal(signed.verified, true);
        assert.equal(signed.authenticationInfo.newCounter, stored.counter);
      });
    }
  }
}

test('a change of active endpoint during the native prompt stops registration', async t => {
  const f = await fixture({ enroll: false, pairedDeviceRpId: primary });
  t.after(() => f.device.close());
  let current = { purpose: 'safe', generation: 'one', rpId: primary, pairedDeviceKeyVersion: 1 };
  f.registration.authenticator = nativeDeviceAuthenticator({
    async startRegistration({ optionsJSON }) {
      const registration = await f.device.create(optionsJSON);
      current = { ...current, generation: 'two' };
      return registration;
    },
  }, () => current);
  assert.deepEqual(await f.registrar.register(), { ok: false, reason: 'unavailable' });
  assert.equal(f.requests.length, 0);
});
