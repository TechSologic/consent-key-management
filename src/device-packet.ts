import { base64, bytes, decode, utf8 } from './encoding.js';

export function deviceBytes(handle: string) {
  const raw = bytes(handle.replaceAll('-', '+').replaceAll('_', '/'));
  try {
    const key = handle.length === 43 ? raw.slice() : bytes(decode(raw));
    if (key.length !== 32) { key.fill(0); throw new Error('Invalid device material'); }
    return key;
  } finally { raw.fill(0); }
}

export async function sealPacket(id: string, pass: string) {
  const device = crypto.getRandomValues(new Uint8Array(32));
  const plain = utf8.encode(JSON.stringify({ id, pass }));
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

export async function openPacket(envelope: string, device: Uint8Array<ArrayBuffer>) {
  try {
    const key = await crypto.subtle.importKey('raw', device, 'AES-GCM', false, ['decrypt']);
    const current = envelope.startsWith('G2:');
    const raw = bytes(current ? envelope.slice(3) : envelope);
    const offset = current ? 12 : 16;
    const plain = new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: raw.subarray(0, offset) }, key, raw.subarray(offset)));
    try {
      const { id, pass } = JSON.parse(decode(plain));
      if (typeof id !== 'string' || !id || typeof pass !== 'string' || !pass) throw new Error('Invalid credential');
      return { id, pass };
    } finally { plain.fill(0); }
  } finally { device.fill(0); }
}
