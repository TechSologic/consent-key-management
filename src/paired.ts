// Adapted from managed lib/security/pairedDeviceKey.ts (25964c2).
// The origin, v1 purpose strings and COSE encoding are existing interoperability requirements.
import { createPublicKey, verify } from 'node:crypto';
import { isoCBOR } from '@simplewebauthn/server/helpers';

export const pairedOrigin = 'unolock-paired://app';
export class InvalidDeviceProof extends Error {
  constructor() { super('Invalid paired device key'); }
}
const invalid = () => new InvalidDeviceProof();

function decode(value: unknown, min: number, max: number): Buffer {
  if (typeof value !== 'string' || value.length > Math.ceil(max * 4 / 3)) throw invalid();
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.length < min || bytes.length > max || bytes.toString('base64url') !== value) throw invalid();
  return bytes;
}

function publicKey(encoded: string) {
  const bytes = decode(encoded, 65, 65);
  if (bytes[0] !== 4) throw invalid();
  const x = bytes.subarray(1, 33), y = bytes.subarray(33);
  return { jwk: { kty: 'EC', crv: 'P-256', x: x.toString('base64url'), y: y.toString('base64url') },
    cose: new Map<number, number | Uint8Array>([[1, 2], [3, -7], [-1, 1], [-2, x], [-3, y]]) };
}

/** Verify possession and bind the device key to this RP, challenge and credential ID. */
export function verifyPairing(value: unknown, rpId: string, challenge: string, credentialId: string, native: boolean): string {
  if (native) decode(credentialId, 32, 32);
  const proof = value as { version?: unknown; publicKey?: unknown; signature?: unknown; signatureFormat?: unknown };
  if (!proof || proof.version !== 1 || typeof proof.publicKey !== 'string') throw invalid();
  const { jwk } = publicKey(proof.publicKey);
  const der = proof.signatureFormat === 'der';
  if (proof.signatureFormat !== undefined && !der) throw invalid();
  const signature = decode(proof.signature, der ? 8 : 64, der ? 72 : 64);
  try {
    const key = createPublicKey({ format: 'jwk', key: jwk });
    const purpose = native ? 'UnoLock standalone device key enrollment v1' : 'UnoLock device key enrollment v1';
    const message = [purpose, rpId, challenge, credentialId].join('\n');
    if (verify('sha256', Buffer.from(message), { key, dsaEncoding: der ? 'der' : 'ieee-p1363' }, signature)) return proof.publicKey;
  } catch { /* Return a uniform validation error for invalid keys and signatures. */ }
  throw invalid();
}

export function pairedCose(encoded: string) {
  return Uint8Array.from(isoCBOR.encode(publicKey(encoded).cose));
}
