import { buildClient, CommitmentPolicy, RawAesKeyringWebCrypto as Ring,
  RawAesWrappingSuiteIdentifier } from '@aws-crypto/client-browser';
import { field } from './protocol.js';

const codec = buildClient(CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT);
const wrappingSuite = RawAesWrappingSuiteIdentifier.AES256_GCM_IV12_TAG16_NO_PADDING;
const utf8 = new TextEncoder();
const decode = (v: Uint8Array) => new TextDecoder('utf-8', { fatal: true }).decode(v);
function base64(bytes: Uint8Array): string {
  let text = '';
  for (let i = 0; i < bytes.length; i += 8192) text += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(text);
}
function bytes(s: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(s), c => c.charCodeAt(0));
}

export function deviceBytes(handle: string) {
  const raw = bytes(handle.replaceAll('-', '+').replaceAll('_', '/'));
  try {
    const key = handle.length === 43 ? raw.slice() : bytes(decode(raw));
    if (key.length !== 32) throw new Error('Invalid device material');
    return key;
  } finally { raw.fill(0); }
}

export async function openCredential(envelope: string, handle: string) {
  const device = deviceBytes(handle);
  try {
    const key = await crypto.subtle.importKey('raw', device, 'AES-GCM', false, ['decrypt']);
    const current = envelope.startsWith('G2:');
    const raw = bytes(current ? envelope.slice(3) : envelope);
    const offset = current ? 12 : 16;
    const plain = new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: raw.subarray(0, offset) }, key, raw.subarray(offset)));
    try {
      const credential = JSON.parse(decode(plain));
      const account = field(credential.id);
      const access = bytes(field(credential.pass));
      if (access.length !== 32) { access.fill(0); throw new Error("Invalid credential"); }
      return { account, access };
    } finally { plain.fill(0); }
  } finally { device.fill(0); }
}

async function metadataKey(access: Uint8Array<ArrayBuffer>, legacy: boolean) {
  if (legacy) return crypto.subtle.importKey('raw', access, 'AES-CTR', false, ['decrypt']);
  const root = await crypto.subtle.importKey('raw', access, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({
    name: 'HKDF', hash: 'SHA-256',
    salt: utf8.encode('UnoLock SafeAccess key separation v1'),
    info: utf8.encode('server metadata AES-256-CTR wrapper M2'),
  }, root, { name: 'AES-CTR', length: 256 }, false, ['encrypt', 'decrypt']);
}

// Only the service can confirm the control key. This preserves the existing wrapper formats.
export async function openMetadata(access: Uint8Array<ArrayBuffer>, wrapper: string, upgrade: boolean) {
  const legacy = !wrapper.startsWith('M2:');
  if (legacy && (!upgrade || wrapper.includes(':'))) throw new Error('Unsupported metadata');
  const raw = bytes(legacy ? wrapper : wrapper.slice(3));
  const key = await metadataKey(access, legacy);
  const plain = new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-CTR', counter: raw.subarray(0, 16), length: 64 }, key, raw.subarray(16)));
  try {
    const metadata = decode(plain);
    if (!legacy) return { metadata };
    const counter = crypto.getRandomValues(new Uint8Array(16));
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-CTR', counter, length: 64 },
      await metadataKey(access, false), plain);
    const combined = new Uint8Array(16 + ciphertext.byteLength);
    combined.set(counter);
    combined.set(new Uint8Array(ciphertext), 16);
    return { metadata, replacement: 'M2:' + base64(combined) };
  } finally { plain.fill(0); }
}

async function ring(raw: Uint8Array, keyName: string) {
  const copy = Uint8Array.from(raw);
  try {
    const masterKey = await Ring.importCryptoKey(copy, wrappingSuite);
    return new Ring({ keyName, keyNamespace: 'aes-namespace', wrappingSuite, masterKey });
  } finally { copy.fill(0); }
}
export async function openDataKey(access: Uint8Array, envelope: string) {
  const { plaintext, messageHeader } = await codec.decrypt(await ring(access, 'passphrase'), bytes(envelope));
  try {
    const ctx = messageHeader.encryptionContext;
    if (ctx.safeID !== 'UnoLock' || ctx.type !== 'clientDataKey' || plaintext.length !== 32)
      throw new Error('Unexpected data key');
    return Uint8Array.from(plaintext);
  } finally { plaintext.fill(0); }
}

export type KeyResult = { readonly ok: true; readonly data: Uint8Array }
  | { readonly ok: false; readonly reason: 'closed' | 'invalid-data' | 'unavailable' };
export interface KeyManager {
  /** The object ID is authenticated public metadata. Never use a secret as an ID. */
  encrypt(objectId: string, plaintext: Uint8Array): Promise<KeyResult>;
  decrypt(objectId: string, ciphertext: Uint8Array): Promise<KeyResult>;
}

export class SessionKeys implements KeyManager {
  #ring: Ring | null;
  #live: () => boolean;
  private constructor(key: Ring, live: () => boolean) { this.#ring = key; this.#live = live; }
  static async create(raw: Uint8Array, live: () => boolean) {
    return new SessionKeys(await ring(raw, 'clientDataKey'), live);
  }
  close() { this.#ring = null; }
  async encrypt(objectId: string, plaintext: Uint8Array): Promise<KeyResult> {
    if (!this.#live() || !this.#ring) return { ok: false, reason: 'closed' };
    if (!objectId) return { ok: false, reason: 'invalid-data' };
    const data = Uint8Array.from(plaintext);
    try {
      const { result } = await codec.encrypt(this.#ring, data, { encryptionContext: {
        safeID: 'UnoLock', unolockObjectVersion: '1', type: 'consentObject', objectId,
      } });
      return this.#live() && this.#ring ? { ok: true, data: Uint8Array.from(result) } : { ok: false, reason: 'closed' };
    } catch { return { ok: false, reason: this.#live() ? 'unavailable' : 'closed' }; }
    finally { data.fill(0); }
  }
  async decrypt(objectId: string, ciphertext: Uint8Array): Promise<KeyResult> {
    if (!this.#live() || !this.#ring) return { ok: false, reason: 'closed' };
    if (!objectId) return { ok: false, reason: 'invalid-data' };
    try {
      const { plaintext, messageHeader } = await codec.decrypt(this.#ring, Uint8Array.from(ciphertext));
      try {
        if (!this.#live() || !this.#ring) return { ok: false, reason: 'closed' };
        const ctx = messageHeader.encryptionContext;
        if (ctx.safeID !== 'UnoLock' || ctx.unolockObjectVersion !== '1'
          || ctx.type !== 'consentObject' || ctx.objectId !== objectId) return { ok: false, reason: 'invalid-data' };
        return { ok: true, data: Uint8Array.from(plaintext) };
      } finally { plaintext.fill(0); }
    } catch { return { ok: false, reason: this.#live() ? 'invalid-data' : 'closed' }; }
  }
}

/** Same G2 JSON, IV and encoding as the existing client credential writer. */
export async function sealCredential(account: string, access: Uint8Array) {
  if (access.length !== 32) throw new Error('Invalid provisioning key');
  const device = crypto.getRandomValues(new Uint8Array(32));
  const plain = utf8.encode(JSON.stringify({ id: field(account), pass: base64(access) }));
  try {
    const key = await crypto.subtle.importKey('raw', device, 'AES-GCM', false, ['encrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain);
    const payload = new Uint8Array(iv.length + ciphertext.byteLength);
    payload.set(iv);
    payload.set(new Uint8Array(ciphertext), iv.length);
    return {
      handle: base64(device).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', ''),
      credential: 'G2:' + base64(payload),
    };
  } finally { device.fill(0); plain.fill(0); }
}
