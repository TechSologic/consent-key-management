import { Attempt, Stop } from './attempt.js';
import type { ConsentRequest, RegistrationTransport, RegistrationChallenge, RegistrationPlugins } from './adapters.js';
import type { DeviceRegistrar, RegistrationResult } from './client.js';
import { pairingOptions } from './device.js';
import { sealCredential } from './keys.js';
import { attestationOf, encode, field, readResponse } from './protocol.js';

class Registrar implements DeviceRegistrar {
  #busy = false;
  readonly #plugins: RegistrationPlugins;
  constructor(plugins: RegistrationPlugins) { this.#plugins = plugins; }

  async register(caller = new AbortController().signal): Promise<RegistrationResult> {
    if (caller.aborted) return { ok: false, reason: 'cancelled' };
    if (this.#busy) return { ok: false, reason: 'unavailable' };
    this.#busy = true;
    const attempt = new Attempt(caller);
    const { signal } = attempt;
    let connection: RegistrationTransport | undefined;
    let pendingRegistration = false;
    try {
      const channel = connection = await attempt.wait(this.#plugins.connect(signal), late => late.close());
      attempt.watch(channel.revoked, channel.closed);
      const check = () => attempt.check();
      check();
      field(channel.serviceId);
      const { step, message } = readResponse(await attempt.wait(channel.startRegistration(signal)));
      check();
      if (message.type === 'expired') return { ok: false, reason: 'expired' };
      if (message.type !== 'enroll' || message.rpId !== channel.relyingPartyId)
        return { ok: false, reason: 'denied' };

      const access = await attempt.wait(this.#plugins.provision(message.account, signal), late => late?.fill(0));
      if (!access) return { ok: false, reason: 'denied' };
      let sealed;
      try { check(); sealed = await sealCredential(message.account, access); }
      finally { access.fill(0); }
      check();
      const label = field(this.#plugins.label);
      const options: RegistrationChallenge['options'] = {
        rp: { id: message.rpId, name: label },
        user: { id: sealed.handle, name: label, displayName: label },
        challenge: message.challenge, attestation: 'none',
        authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
        pubKeyCredParams: [-7, -8, -257].map(alg => ({ type: 'public-key', alg })),
      };
      const pairing = pairingOptions(channel, message);
      const challenge = Object.freeze({ options, ...pairing }) as RegistrationChallenge;
      const result = await attempt.wait(this.#plugins.authenticator.register(challenge, signal));
      check();
      if (!result) return { ok: false, reason: 'cancelled' };
      const { id, rawId, type } = result;
      if (type !== 'public-key' || id !== rawId) return { ok: false, reason: 'denied' };
      const proof = attestationOf(result, result.response);
      if (proof.pairedDeviceKey && !pairing.pairedDevice) return { ok: false, reason: 'denied' };
      const bytes = encode(step, { type: 'attest', proof, credential: sealed.credential });
      pendingRegistration = true;
      const response = readResponse(await attempt.wait(channel.exchange({ bytes } as ConsentRequest, signal)));
      const answer = response.message;
      if (response.step !== 'end' ||
        (answer.type !== 'registered' && answer.type !== 'expired' && answer.type !== 'denied')) {
        throw new Error('Unexpected registration reply');
      }
      pendingRegistration = false;
      if (answer.type === 'registered') return { ok: true };
      return { ok: false, reason: answer.type };
    } catch {
      if (pendingRegistration) return { ok: false, reason: 'outcome-unknown' };
      return { ok: false, reason: signal.reason instanceof Stop ? signal.reason.reason : 'unavailable' };
    } finally {
      attempt.dispose();
      try { connection?.close(); } catch { /* Never retry a possibly committed registration. */ }
      this.#busy = false;
    }
  }
}

export function createDeviceRegistrar(plugins: RegistrationPlugins): DeviceRegistrar {
  return new Registrar(plugins);
}
