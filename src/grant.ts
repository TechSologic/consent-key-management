import { encode, readResponse, type Response } from './protocol.js';

export type ConsentGrant = Extract<Response, { type: 'granted' }>;

/** Terminal v2 frame for hosts that retain their existing encrypted callback envelope. */
export function encodeGrant(grant: Omit<ConsentGrant, 'type'>): string {
  const bytes = encode('end', { type: 'granted', wrappedKey: grant.wrappedKey,
    lifetimeMs: grant.lifetimeMs, recoveryRemoved: grant.recoveryRemoved });
  readResponse(new Uint8Array(bytes));
  return new TextDecoder().decode(bytes);
}

export function readGrant(frame: unknown): ConsentGrant {
  if (typeof frame !== 'string' || frame.length > 262144) throw new Error('Missing consent grant');
  const { message } = readResponse(new Uint8Array(new TextEncoder().encode(frame)));
  if (message.type !== 'granted') throw new Error('Expected terminal consent grant');
  return message;
}
