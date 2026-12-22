import type { verifyRegistrationResponse, verifyAuthenticationResponse, VerifiedRegistrationResponse } from '@simplewebauthn/server';
import { InvalidDeviceProof, pairedCose, pairedOrigin, verifyPairing } from './paired.js';

export { InvalidDeviceProof } from './paired.js';

/** Host bridge. The host owns the WebAuthn provider instance and its metadata configuration. */
export interface WebAuthnProvider {
  verifyRegistrationResponse: typeof verifyRegistrationResponse;
  verifyAuthenticationResponse: typeof verifyAuthenticationResponse;
}

type Registration = Parameters<typeof verifyRegistrationResponse>[0];
type Authentication = Parameters<typeof verifyAuthenticationResponse>[0];
export type DeviceRegistration = VerifiedRegistrationResponse & { readonly pairedDeviceKey?: string };

export class DeviceProofVerifier {
  constructor(private readonly provider: WebAuthnProvider) {}

  /** The paired RP comes from trusted endpoint configuration. Omit it to disable pairing. */
  async register(options: Registration, pairedRpId?: string): Promise<DeviceRegistration> {
    const { response, expectedChallenge } = options;
    const native = 'deviceKeyOnlyVersion' in response;
    const paired = 'pairedDeviceKey' in response;
    if (!paired && !native) return this.provider.verifyRegistrationResponse(options);
    if (!paired || !pairedRpId || typeof expectedChallenge !== 'string') throw new InvalidDeviceProof();
    const proof = response.pairedDeviceKey;

    if (native) {
      if (response.deviceKeyOnlyVersion !== 1 || response.id !== response.rawId ||
          Object.hasOwn(response.response, 'userHandle')) throw new InvalidDeviceProof();
      const pairedDeviceKey = verifyPairing(proof, pairedRpId, expectedChallenge, response.id, true);
      const result = await this.provider.verifyRegistrationResponse({ ...options,
        expectedRPID: pairedRpId, expectedOrigin: pairedOrigin, requireUserVerification: true });
      const info = result.registrationInfo;
      if (!result.verified || !info || info.fmt !== 'none' || info.credentialDeviceType !== 'singleDevice' ||
          info.credential.id !== response.id || !Buffer.from(info.credential.publicKey).equals(pairedCose(pairedDeviceKey))) {
        throw new InvalidDeviceProof();
      }
      return { ...result, pairedDeviceKey };
    }

    const result = await this.provider.verifyRegistrationResponse(options);
    if (!result.verified) return result;
    // Bind the companion to the credential ID from the verified attestation.
    const pairedDeviceKey = verifyPairing(proof, pairedRpId, expectedChallenge, result.registrationInfo.credential.id, false);
    return { ...result, pairedDeviceKey };
  }

  /** The host selects the trusted RP for this assertion and persists the returned counter. */
  async authenticate(options: Authentication, storedKey?: string) {
    const { response, credential } = options;
    if (!response.response || !('pairedDeviceKeyVersion' in response.response)) {
      return this.provider.verifyAuthenticationResponse(options);
    }
    if (response.response.pairedDeviceKeyVersion !== 1 || !storedKey || response.id !== response.rawId ||
        response.id !== credential.id || Object.hasOwn(response.response, 'userHandle')) throw new InvalidDeviceProof();
    // SimpleWebAuthn's advanced rules replace the normal presence and verification checks.
    const { advancedFIDOConfig: _advanced, ...pairedOptions } = options;
    const result = await this.provider.verifyAuthenticationResponse({ ...pairedOptions,
      expectedOrigin: pairedOrigin, requireUserVerification: true,
      credential: { id: credential.id, publicKey: pairedCose(storedKey), counter: 0 } });
    if (result.verified && result.authenticationInfo?.userVerified !== true) throw new InvalidDeviceProof();
    // A native assertion must not advance or reset the primary passkey's counter.
    return { ...result, authenticationInfo: { ...result.authenticationInfo, newCounter: credential.counter } };
  }
}
