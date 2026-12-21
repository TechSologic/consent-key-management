export const utf8 = new TextEncoder();
export const decode = (v: Uint8Array) => new TextDecoder('utf-8', { fatal: true }).decode(v);
export function base64(bytes: Uint8Array): string {
  let text = '';
  for (let i = 0; i < bytes.length; i += 8192) text += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(text);
}
export function bytes(s: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(s), c => c.charCodeAt(0));
}
