import { decode, utf8 } from './encoding.js';
import { encode, maxMessageBytes, readResponse, type Response } from './protocol.js';

export type ConsentGrant = Extract<Response, { type: 'granted' }>;

/** Terminal v2 frame for hosts that retain their existing encrypted callback envelope. */
export function encodeGrant(grant: Omit<ConsentGrant, 'type'>): string {
  const bytes = encode('end', { type: 'granted', wrappedKey: grant.wrappedKey,
    lifetimeMs: grant.lifetimeMs, recoveryRemoved: grant.recoveryRemoved });
  readResponse(bytes);
  return decode(bytes);
}

export function readGrant(frame: unknown): ConsentGrant {
  // Reject oversized strings before encoding. The parser checks the actual UTF-8 byte count.
  if (typeof frame !== 'string' || frame.length > maxMessageBytes) throw new Error('Missing consent grant');
  const { message } = readResponse(utf8.encode(frame));
  if (message.type !== 'granted') throw new Error('Expected terminal consent grant');
  return message;
}
