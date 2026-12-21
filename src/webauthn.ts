import { verifyAuthenticationResponse, verifyRegistrationResponse } from '@simplewebauthn/server';
import type { Attestation, Proof } from './protocol.js';

export interface DeviceCredential {
  readonly id: string;
  readonly account: string;
  readonly relyingPartyId: string;
  /** Original COSE bytes, without converting to a platform key format. */
  readonly publicKey: Uint8Array;
  readonly counter: number;
  readonly credential: string;
}

export interface Enrollment {
  readonly account: string;
  /** Host authorization revision checked again in the storage transaction. */
  readonly revision: string;
}

export interface CredentialRepository {
  /** Return an enabled record only. Credential IDs must never be reassigned. */
  find(id: string): Promise<DeviceCredential | null>;
  /** Atomically check active status and the original binding and counter, including zero. */
  advance(original: DeviceCredential, counter: number): Promise<boolean>;
  /** Insert only once, conditional on the enrollment still being valid. */
  insert(grant: Enrollment, device: DeviceCredential): Promise<boolean>;
  /** Disable the exact device and invalidate its dependent sessions atomically. */
  revoke(grant: Enrollment, device: DeviceCredential): Promise<boolean>;
}

interface Trust {
  readonly relyingPartyId: string;
  readonly allowedOrigins: readonly string[];
}

export class WebAuthn {
  constructor(private readonly trust: Trust) {}

  private expected(challenge: string) {
    return {
      expectedChallenge: challenge, expectedRPID: this.trust.relyingPartyId,
      expectedOrigin: [...this.trust.allowedOrigins], requireUserVerification: true,
    };
  }

  async register(challenge: string, proof: Attestation, account: string, credential: string) {
    const { id, clientDataJSON, attestationObject } = proof;
    // G2 plus standard Base64, a 12-byte IV, nonempty ciphertext and a 16-byte tag.
    if (!credential.startsWith('G2:')) return null;
    const bytes = Buffer.from(credential.slice(3), 'base64');
    if (bytes.length <= 28 || bytes.toString('base64') !== credential.slice(3)) return null;
    try {
      const result = await verifyRegistrationResponse({
        ...this.expected(challenge), supportedAlgorithmIDs: [-7, -8, -257],
        response: { id, rawId: id, type: 'public-key', clientExtensionResults: {},
          response: { clientDataJSON, attestationObject } },
      });
      if (!result.verified) return null;
      const key = result.registrationInfo.credential;
      if (key.id !== id) return null;
      return { id, account, relyingPartyId: this.trust.relyingPartyId,
        publicKey: Uint8Array.from(key.publicKey), counter: key.counter, credential };
    } catch { return null; }
  }

  async authenticate(challenge: string, proof: Proof, device: DeviceCredential) {
    if (device.id !== proof.id || device.relyingPartyId !== this.trust.relyingPartyId ||
        !Number.isSafeInteger(device.counter) || device.counter < 0) return null;
    const { id, clientDataJSON, authenticatorData, signature } = proof;
    try {
      const result = await verifyAuthenticationResponse({
        ...this.expected(challenge),
        credential: { id, publicKey: Uint8Array.from(device.publicKey), counter: device.counter },
        response: { id, rawId: id, type: 'public-key', clientExtensionResults: {},
          response: { clientDataJSON, authenticatorData, signature } },
      });
      return result.verified ? result.authenticationInfo.newCounter : null;
    } catch { return null; }
  }
}
