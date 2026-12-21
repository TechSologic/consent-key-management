import { Stop } from './attempt.js';
import type { LocalAssertion, LocalChallenge } from './adapters.js';
import { field, proofOf, type Proof } from './protocol.js';

/** The peer advertises a version. Only the local transport selects the native RP. */
export function pairingOptions(
  channel: { readonly pairedDeviceRpId?: string },
  request: { readonly pairedDeviceKeyVersion?: 1 },
) {
  if (!channel.pairedDeviceRpId || !request.pairedDeviceKeyVersion) return {};
  return { pairedDevice: Object.freeze({
    version: request.pairedDeviceKeyVersion, relyingPartyId: channel.pairedDeviceRpId,
  }) };
}

const assertions = new WeakMap<LocalAssertion, { challenge: LocalChallenge; proof: Proof; handle: string }>();

/** Accept a JSON-form assertion. Keep the device handle out of the wire proof. */
export function readLocalAssertion(challenge: LocalChallenge, providerResponse: unknown): LocalAssertion {
  const { id, rawId, type, response } = providerResponse as {
    id: unknown; rawId: unknown; type: unknown; response: { userHandle: unknown };
  };
  if (type !== 'public-key' || id !== rawId) throw new Error('Invalid provider response');
  const assertion = Object.freeze({}) as LocalAssertion;
  assertions.set(assertion, { challenge, proof: proofOf(id, response), handle: field(response.userHandle) });
  return assertion;
}

export function takeAssertion(challenge: LocalChallenge, assertion: LocalAssertion) {
  const local = assertions.get(assertion);
  assertions.delete(assertion);
  if (!local || local.challenge !== challenge) throw new Stop('denied');
  if (local.proof.pairedDeviceKeyVersion && !challenge.pairedDevice) throw new Stop('denied');
  return local;
}
