import { buildClient, CommitmentPolicy, RawAesKeyringWebCrypto as Ring,
  RawAesWrappingSuiteIdentifier } from '@aws-crypto/client-browser';
import { base64, utf8 } from './encoding.js';

export const codec = buildClient(CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT);
const wrappingSuite = RawAesWrappingSuiteIdentifier.AES256_GCM_IV12_TAG16_NO_PADDING;
export const accessLabel = 'passphrase';
export const dataLabel = 'clientDataKey';
export const dataKeyContext = Object.freeze({ safeID: 'UnoLock', type: dataLabel });

export function matchesDataKeyContext(context: Readonly<Record<string, string>>) {
  return context.safeID === dataKeyContext.safeID && context.type === dataKeyContext.type;
}

export async function ring(raw: Uint8Array, keyName: string) {
  const copy = Uint8Array.from(raw);
  try {
    const masterKey = await Ring.importCryptoKey(copy, wrappingSuite);
    // Field names are part of the authenticated bytes. Locale must never select their order.
    return new Ring({ keyName, keyNamespace: 'aes-namespace', wrappingSuite, masterKey, utf8Sorting: true });
  } finally { copy.fill(0); }
}

export function deriveMetadataKey(root: CryptoKey) {
  return crypto.subtle.deriveKey({
    name: 'HKDF', hash: 'SHA-256',
    salt: utf8.encode('UnoLock SafeAccess key separation v1'),
    info: utf8.encode('server metadata AES-256-CTR wrapper M2'),
  }, root, { name: 'AES-CTR', length: 256 }, false, ['encrypt', 'decrypt']);
}

export async function wrapMetadata(key: CryptoKey, plain: Uint8Array<ArrayBuffer>) {
  const counter = crypto.getRandomValues(new Uint8Array(16));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-CTR', counter, length: 64 }, key, plain);
  const combined = new Uint8Array(16 + ciphertext.byteLength);
  combined.set(counter);
  combined.set(new Uint8Array(ciphertext), 16);
  return 'M2:' + base64(combined);
}

export async function unwrapMetadata(key: CryptoKey, raw: Uint8Array<ArrayBuffer>) {
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-CTR', counter: raw.subarray(0, 16), length: 64 }, key, raw.subarray(16)));
}
