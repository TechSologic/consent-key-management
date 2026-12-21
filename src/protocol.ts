// Internal application messages. The host provides a confidential authenticated channel.
export interface PairedDeviceProof {
  readonly version: 1;
  readonly publicKey: string;
  readonly signature: string;
  readonly signatureFormat?: 'der';
}
export interface Attestation {
  readonly pairedDeviceKey?: PairedDeviceProof;
  readonly deviceKeyOnlyVersion?: 1;
  readonly id: string;
  readonly clientDataJSON: string;
  readonly attestationObject: string;
}
export interface Proof {
  readonly pairedDeviceKeyVersion?: 1;
  readonly id: string;
  readonly clientDataJSON: string;
  readonly authenticatorData: string;
  readonly signature: string;
}
export interface Click { readonly x: number; readonly y: number }
export type Response =
  | { type: 'enroll'; account: string; challenge: string; rpId: string; pairedDeviceKeyVersion?: 1 }
  | { type: 'registered' }
  | { type: 'device'; challenge: string; rpId: string; pairedDeviceKeyVersion?: 1 }
  | { type: 'credential'; credential: string; wrapper: string; migration: boolean }
  | { type: 'pin'; image: string }
  | { type: 'captcha'; image: string; codeImage: string }
  | { type: 'granted'; wrappedKey: string; lifetimeMs: number; recoveryRemoved: boolean }
  | { type: 'denied' | 'expired' };
export type Reply =
  | { type: 'attest'; proof: Attestation; credential: string }
  | { type: 'proof'; proof: Proof }
  | { type: 'identity'; account: string; metadata: string; replacement?: string }
  | { type: 'clicks'; clicks: readonly Click[] };

const protocolVersion = 2;
const limit = 256 * 1024;
export function encode(step: string, message: Reply | Response): Uint8Array {
  const bytes = new TextEncoder().encode(JSON.stringify({ v: protocolVersion, step, ...message }));
  if (bytes.length > limit) throw new Error('Message too large');
  return bytes;
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid object');
  return value as Record<string, unknown>;
}
export function field(value: unknown): string {
  if (typeof value !== 'string' || !value) throw new Error('Invalid string');
  return value;
}
function flag(value: unknown): boolean {
  if (typeof value !== 'boolean') throw new Error('Invalid flag');
  return value;
}
function parse(bytes: Uint8Array) {
  if (!(bytes instanceof Uint8Array) || bytes.length > limit) throw new Error('Invalid message size');
  const value = object(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)));
  if (value.v !== protocolVersion) throw new Error('Unsupported message');
  return { step: field(value.step), value };
}

function version(value: unknown): 1 {
  if (value !== 1) throw new Error('Unsupported device key version');
  return value;
}

function pairingMarker(p: Record<string, unknown>) {
  return p.pairedDeviceKeyVersion === undefined ? {} :
    { pairedDeviceKeyVersion: version(p.pairedDeviceKeyVersion) };
}

/** Copy only v1 proof fields. The local device handle never enters the callback. */
export function attestationOf(value: unknown, fields: unknown): Attestation {
  const source = object(value);
  const response = object(fields);
  const proof = { id: field(source.id), clientDataJSON: field(response.clientDataJSON),
    attestationObject: field(response.attestationObject) };
  if (source.pairedDeviceKey === undefined && source.deviceKeyOnlyVersion === undefined) return proof;
  const key = object(source.pairedDeviceKey);
  if (key.signatureFormat !== undefined && key.signatureFormat !== 'der') throw new Error('Invalid signature format');
  return {
    ...proof,
    pairedDeviceKey: { version: version(key.version), publicKey: field(key.publicKey),
      signature: field(key.signature), ...(key.signatureFormat === 'der' ? { signatureFormat: 'der' } : {}) },
    ...(source.deviceKeyOnlyVersion === undefined ? {} : { deviceKeyOnlyVersion: version(source.deviceKeyOnlyVersion) }),
  };
}

// Reconstruct only protocol fields. Provider-specific data never goes to the service.
export function proofOf(id: unknown, response: unknown): Proof {
  const p = object(response);
  return { id: field(id), clientDataJSON: field(p.clientDataJSON),
    authenticatorData: field(p.authenticatorData), signature: field(p.signature), ...pairingMarker(p) };
}
export function readReply(bytes: Uint8Array): { step: string; message: Reply } {
  const { step, value: v } = parse(bytes);
  const type = v.type;
  switch (type) {
    case 'attest': {
      const p = object(v.proof);
      if ('userHandle' in p) throw new Error('Unexpected handle');
      return { step, message: { type, credential: field(v.credential),
        proof: attestationOf(p, p) } };
    }
    case 'proof': {
      const p = object(v.proof);
      if ('userHandle' in p) throw new Error('Unexpected handle');
      return { step, message: { type, proof: proofOf(p.id, p) } };
    }
    case 'identity': return { step, message: { type, account: field(v.account), metadata: field(v.metadata),
      ...(v.replacement === undefined ? {} : { replacement: field(v.replacement) }) } };
    case 'clicks': {
      if (!Array.isArray(v.clicks) || !v.clicks.length || v.clicks.length > 128) throw new Error('Invalid positions');
      const clicks = v.clicks.map(point => {
        const { x, y } = object(point);
        if (typeof x !== 'number' || typeof y !== 'number' || !Number.isFinite(x) || !Number.isFinite(y))
          throw new Error('Invalid position');
        return { x, y };
      });
      return { step, message: { type, clicks } };
    }
    default: throw new Error('Unexpected reply');
  }
}
export function readResponse(bytes: Uint8Array): { step: string; message: Response } {
  const { step, value: v } = parse(bytes);
  const type = v.type;
  if (type !== 'granted' && 'wrappedKey' in v) throw new Error('Unexpected wrapped key');
  switch (type) {
    case 'enroll': return { step, message: { type, account: field(v.account),
      challenge: field(v.challenge), rpId: field(v.rpId), ...pairingMarker(v) } };
    case 'registered': return { step, message: { type } };
    case 'device': return { step, message: { type, challenge: field(v.challenge), rpId: field(v.rpId), ...pairingMarker(v) } };
    case 'credential': return { step, message: { type, credential: field(v.credential),
      wrapper: field(v.wrapper), migration: flag(v.migration) } };
    case 'captcha': return { step, message: { type, image: field(v.image), codeImage: field(v.codeImage) } };
    case 'pin': return { step, message: { type, image: field(v.image) } };
    case 'granted': {
      if (step !== 'end') throw new Error('Nonterminal grant');
      const ms = v.lifetimeMs;
      if (typeof ms !== 'number' || !Number.isSafeInteger(ms) || ms < 1 || ms > 2147483647)
        throw new Error('Invalid lifetime');
      return { step, message: { type, wrappedKey: field(v.wrappedKey), lifetimeMs: ms, recoveryRemoved: flag(v.recoveryRemoved) } };
    }
    case 'denied': case 'expired': return { step, message: { type } };
    default: throw new Error('Unexpected response');
  }
}
