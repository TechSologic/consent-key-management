import { base64, bytes, utf8 } from './encoding.js';

/** Enrollment proof and recipient-bound wrapping for high-entropy invitation secrets. */
export function invitationKeys(domain: string) {
  if (!domain) throw new Error('Missing invitation domain');
  const context = (access: string, credential: string) =>
    utf8.encode(JSON.stringify([domain.toUpperCase() + '_INVITATION_V1', access, credential]));

  async function envelopeKey(access: string, secret: string) {
    const raw = utf8.encode(secret);
    try {
      const material = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveKey']);
      return await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: utf8.encode(access),
        info: utf8.encode(domain + ' invitation recipient key v1') }, material,
        { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    } finally { raw.fill(0); }
  }

  return Object.freeze({
    async proof(access: string, secret: string) {
      const input = context(access, 'proof:' + secret);
      try {
        const digest = await crypto.subtle.digest('SHA-256', input);
        return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
      } finally { input.fill(0); }
    },
    async seal(access: string, credential: string, secret: string, key: Uint8Array) {
      if (key.byteLength !== 32 || !credential) throw new Error('Invalid invitation key');
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const copy = Uint8Array.from(key);
      try {
        const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv,
          additionalData: context(access, credential) }, await envelopeKey(access, secret), copy);
        return 'I1:' + base64(Uint8Array.from([...iv, ...new Uint8Array(ciphertext)]));
      } finally { copy.fill(0); }
    },
    async open(access: string, credential: string, secret: string, envelope: string) {
      if (!/^I1:[A-Za-z0-9+/=]+$/.test(envelope) || envelope.length > 4096) throw new Error('Invalid invitation envelope');
      const packet = bytes(envelope.slice(3));
      if (packet.length !== 60) throw new Error('Invalid invitation envelope');
      return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: packet.subarray(0, 12),
        additionalData: context(access, credential) }, await envelopeKey(access, secret), packet.subarray(12)));
    },
  });
}
