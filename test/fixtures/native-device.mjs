// Synthetic device for local interoperability tests only. Adapted from the native
// fixture in the node's test/credentialChallengeReplay.test.ts (c9e9f23).
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { isoCBOR } from '@simplewebauthn/server/helpers';
import { readLocalAssertion } from '@techsologic/consent-key-management/adapters';

const hash = value => createHash('sha256').update(value).digest();
const b64 = value => Buffer.from(value).toString('base64url');
const clientData = (type, challenge) => Buffer.from(JSON.stringify({
  type, challenge, origin: 'unolock-paired://app', crossOrigin: false,
}));

export function nativeDevice({ standalone, der, browser }) {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const jwk = publicKey.export({ format: 'jwk' });
  const x = Buffer.from(jwk.x, 'base64url');
  const y = Buffer.from(jwk.y, 'base64url');
  const encoded = b64(Buffer.concat([Buffer.from([4]), x, y]));
  let handle;
  let id;
  return {
    publicKey: encoded,
    async register({ options, pairedDevice }) {
      const rp = pairedDevice.relyingPartyId;
      const challenge = options.challenge;
      handle = options.user.id;
      let registration;
      if (standalone) {
        const identifier = randomBytes(32);
        const cose = isoCBOR.encode(new Map([[1, 2], [3, -7], [-1, 1], [-2, x], [-3, y]]));
        const authData = Buffer.concat([hash(rp), Buffer.from([0x45]), Buffer.alloc(20),
          Buffer.from([0, 32]), identifier, cose]);
        id = b64(identifier);
        registration = { type: 'public-key', id, rawId: id, deviceKeyOnlyVersion: 1, response: {
          clientDataJSON: b64(clientData('webauthn.create', challenge)),
          attestationObject: b64(isoCBOR.encode(new Map([
            ['fmt', 'none'], ['attStmt', new Map()], ['authData', authData],
          ]))),
        } };
      } else {
        registration = await browser.create(options);
        id = registration.id;
      }
      const purpose = standalone ? 'UnoLock standalone device key enrollment v1' : 'UnoLock device key enrollment v1';
      const signature = sign('sha256', Buffer.from([purpose, rp, challenge, id].join('\n')),
        { key: privateKey, dsaEncoding: der ? 'der' : 'ieee-p1363' });
      return { ...registration, pairedDeviceKey: { version: 1, publicKey: encoded,
        signature: b64(signature), ...(der ? { signatureFormat: 'der' } : {}) } };
    },
    assertion(challenge) {
      const data = clientData('webauthn.get', challenge.options.challenge);
      const auth = Buffer.concat([hash(challenge.pairedDevice.relyingPartyId), Buffer.from([5]), Buffer.alloc(4)]);
      return { type: 'public-key', id, rawId: id, response: {
        userHandle: handle, pairedDeviceKeyVersion: 1,
        clientDataJSON: b64(data), authenticatorData: b64(auth),
        signature: b64(sign('sha256', Buffer.concat([auth, hash(data)]), privateKey)),
      } };
    },
    async authenticate(challenge) {
      return readLocalAssertion(challenge, this.assertion(challenge));
    },
  };
}
