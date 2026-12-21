import { Attempt, Stop } from './attempt.js';
import type { ClientPlugins, ConsentRequest, LocalAssertion, LocalChallenge } from './adapters.js';
import type { ConsentClient, ConsentResult } from './client.js';
import { openCredential, openMetadata, openDataKey } from './keys.js';
import { SessionLifetime } from './session.js';
import { encode, readResponse, proofOf, field, type Proof, type Reply, type Response } from './protocol.js';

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

function expect<T extends Response['type']>(message: Response, type: T) {
  if (message.type === 'expired') throw new Stop('expired');
  if (message.type !== type) throw new Stop('denied');
  return message as Extract<Response, { type: T }>;
}

class Client implements ConsentClient {
  #busy = false;
  #retryCleanup: (() => Promise<void>) | undefined;
  readonly #plugins: ClientPlugins;
  constructor(plugins: ClientPlugins) { this.#plugins = plugins; }

  async open(caller = new AbortController().signal): Promise<ConsentResult> {
    if (caller.aborted) return { ok: false, reason: 'cancelled' };
    if (this.#busy) return { ok: false, reason: 'unavailable' };
    this.#busy = true;
    const { authenticator, prompts, migration, sessionBridge } = this.#plugins;
    const attempt = new Attempt(caller);
    const { signal } = attempt;
    const lifetime = new SessionLifetime(attempt, retry => {
      if (retry) this.#retryCleanup = retry;
      this.#busy = false;
    });
    let access: Uint8Array<ArrayBuffer> | undefined;
    let data: Uint8Array | undefined;
    let published = false;
    const check = () => attempt.check();
    try {
      if (this.#retryCleanup) {
        await this.#retryCleanup();
        this.#retryCleanup = undefined;
        check();
      }
      const channel = await attempt.wait(this.#plugins.connect(signal), late => late.close());
      lifetime.attach(channel);
      field(channel.serviceId);
      let frame = readResponse(await attempt.wait(channel.start(signal)));
      check();
      const reply = async (message: Reply) => {
        check();
        const request = { bytes: encode(frame.step, message) } as ConsentRequest;
        const exchange = channel.exchange(request, signal);
        // The final reply can report a committed recovery configuration change.
        frame = readResponse(await (message.type === 'installed' ? exchange : attempt.wait(exchange)));
        return frame.message;
      };

      const device = expect(frame.message, 'device');
      if (device.rpId !== channel.relyingPartyId) throw new Stop('denied');
      const challenge = Object.freeze({ options: Object.freeze({
        challenge: device.challenge, rpId: device.rpId, userVerification: 'required',
      }) }) as unknown as LocalChallenge;
      const assertion = await attempt.wait(authenticator.authenticate(challenge, signal));
      check();
      if (!assertion) throw new Stop('cancelled');
      const local = assertions.get(assertion);
      assertions.delete(assertion);
      if (!local || local.challenge !== challenge) throw new Stop('denied');
      const credential = expect(await reply({ type: 'proof', proof: local.proof }), 'credential');
      check();
      const opened = await openCredential(credential.credential, local.handle);
      access = opened.access;
      check();
      const legacy = !credential.wrapper.startsWith('M2:');
      if (legacy) {
        if (credential.wrapper.includes(':') || !migration || !credential.migration) throw new Stop('denied');
        if (!await attempt.wait(migration.confirmKeyUpdate(signal))) throw new Stop('cancelled');
        check();
        await attempt.wait(migration.assertConsistent(opened.account, credential.wrapper));
        check();
      }
      const identity = await openMetadata(access, credential.wrapper, legacy);
      let next = await reply({ type: 'identity', account: opened.account, ...identity });
      while (next.type === 'pin' || next.type === 'captcha') {
        check();
        const prompt = next.type === 'pin' ? { image: next.image }
          : { image: next.image, codeImage: next.codeImage };
        const points = await attempt.wait(prompts.keypad(next.type, prompt, signal));
        check();
        if (!points) throw new Stop('cancelled');
        next = await reply({ type: 'clicks', clicks: points.map(({ x, y }) => ({ x, y })) });
      }
      const install = expect(next, 'install');
      check();
      data = await openDataKey(access, install.wrappedKey);
      access.fill(0);
      await lifetime.install(data);
      if (!sessionBridge) data.fill(0);
      const grant = expect(await reply({ type: 'installed' }), 'granted');
      attempt.grant(grant.lifetimeMs);
      if (grant.recoveryRemoved) {
        if (!legacy || !migration) throw new Stop('denied');
        await attempt.wait(migration.recoveryRemoved());
      }
      check();
      if (sessionBridge) await lifetime.startBridge(sessionBridge, data);
      const session = lifetime.publish();
      published = true;
      return { ok: true, session };
    } catch (error) {
      const stop = signal.aborted ? signal.reason : error;
      return { ok: false, reason: stop instanceof Stop ? stop.reason : 'unavailable' };
    } finally {
      access?.fill(0);
      data?.fill(0);
      if (!published) void lifetime.close();
    }
  }
}
export function createConsentClient(plugins: ClientPlugins): ConsentClient {
  return new Client(plugins);
}
