import type { ConsentRequest, RegistrationTransport, LocalChallenge, RegistrationPlugins } from './adapters.js';
import type { DeviceRegistrar, RegistrationResult } from './client.js';
import { sealCredential } from './keys.js';
import { encode, field, readResponse } from './protocol.js';

class Registrar implements DeviceRegistrar {
  #busy = false;
  readonly #plugins: RegistrationPlugins;
  constructor(plugins: RegistrationPlugins) { this.#plugins = plugins; }

  async register(signal = new AbortController().signal): Promise<RegistrationResult> {
    if (signal.aborted) return { ok: false, reason: 'cancelled' };
    if (this.#busy) return { ok: false, reason: 'unavailable' };
    this.#busy = true;
    let connection: RegistrationTransport | undefined;
    try {
      const channel = connection = await this.#plugins.connect(signal);
      const check = () => { signal.throwIfAborted(); channel.revoked?.throwIfAborted(); };
      check();
      field(channel.serviceId);
      const { step, message } = readResponse(await channel.startRegistration(signal));
      check();
      if (message.type === 'expired') return { ok: false, reason: 'expired' };
      if (message.type !== 'enroll' || message.rpId !== channel.relyingPartyId)
        return { ok: false, reason: 'denied' };

      const access = await this.#plugins.provision(message.account, signal);
      if (!access) return { ok: false, reason: 'denied' };
      let sealed;
      try { check(); sealed = await sealCredential(message.account, access); }
      finally { access.fill(0); }
      check();
      const label = field(this.#plugins.label);
      const options = {
        rp: { id: message.rpId, name: label },
        user: { id: sealed.handle, name: label, displayName: label },
        challenge: message.challenge, attestation: 'none',
        authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
        pubKeyCredParams: [-7, -8, -257].map(alg => ({ type: 'public-key', alg })),
      };
      const result = await this.#plugins.create({ options } as unknown as LocalChallenge, signal);
      check();
      if (!result) return { ok: false, reason: 'cancelled' };
      const { id, rawId, response, type } = result;
      if (type !== 'public-key' || id !== rawId) return { ok: false, reason: 'denied' };
      const proof = { id: field(id), clientDataJSON: field(response.clientDataJSON),
        attestationObject: field(response.attestationObject) };
      const bytes = encode(step, { type: 'attest', proof, credential: sealed.credential });
      const answer = readResponse(await channel.exchange({ bytes } as ConsentRequest, signal)).message;
      if (answer.type === 'registered') return { ok: true };
      return { ok: false, reason: answer.type === 'expired' ? 'expired' : 'denied' };
    } catch {
      return { ok: false, reason: signal.aborted ? 'cancelled' : 'unavailable' };
    } finally {
      try { connection?.close(); } catch { /* Never retry a possibly committed registration. */ }
      this.#busy = false;
    }
  }
}

export function createDeviceRegistrar(plugins: RegistrationPlugins): DeviceRegistrar {
  return new Registrar(plugins);
}
