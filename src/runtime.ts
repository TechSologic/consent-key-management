import type { ClientPlugins, ConsentRequest, ConsentTransport, LocalAssertion, LocalChallenge } from './adapters.js';
import type { ConsentClient, ConsentSession, ConsentResult } from './client.js';
import { openCredential, openMetadata, openDataKey, SessionKeys } from './keys.js';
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

class Stop {
  constructor(readonly reason: 'denied' | 'expired' | 'cancelled') {}
}
function expect<T extends Response['type']>(message: Response, type: T) {
  if (message.type === 'expired') throw new Stop('expired');
  if (message.type !== type) throw new Stop('denied');
  return message as Extract<Response, { type: T }>;
}

class Client implements ConsentClient {
  #busy = false;
  readonly #plugins: ClientPlugins;
  constructor(plugins: ClientPlugins) { this.#plugins = plugins; }

  async open(signal = new AbortController().signal): Promise<ConsentResult> {
    if (signal.aborted) return { ok: false, reason: 'cancelled' };
    if (this.#busy) return { ok: false, reason: 'unavailable' };
    this.#busy = true;
    const { authenticator, prompts, migration, sessionBridge } = this.#plugins;
    const lifetime = new AbortController();
    let connection: ConsentTransport | undefined;
    let keys: SessionKeys | undefined;
    let access: Uint8Array<ArrayBuffer> | undefined;
    let data: Uint8Array | undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let expiresAt = 0;
    let bridgeStarted = false;
    let published = false;
    const close = () => {
      if (lifetime.signal.aborted) return;
      keys?.close();
      clearTimeout(timer);
      lifetime.abort();
      connection?.revoked?.removeEventListener('abort', close);
      try { connection?.close(); } catch { /* Local authority has already ended. */ }
      if (bridgeStarted && sessionBridge) {
        void Promise.resolve().then(() => sessionBridge.closeSession()).then(
          () => { this.#busy = false; }, () => { /* Do not reuse a failed bridge. */ });
      } else this.#busy = false;
    };
    const live = () => {
      if (Date.now() >= expiresAt) close();
      return published && !lifetime.signal.aborted;
    };
    const check = () => {
      signal.throwIfAborted();
      if (connection?.revoked?.aborted) throw new Stop('denied');
    };
    try {
      const channel = connection = await this.#plugins.connect(signal);
      check();
      field(channel.serviceId);
      let frame = readResponse(await channel.start(signal));
      check();
      const reply = async (message: Reply) => {
        check();
        const request = { bytes: encode(frame.step, message) } as ConsentRequest;
        frame = readResponse(await channel.exchange(request, signal));
        return frame.message;
      };

      const device = expect(frame.message, 'device');
      if (device.rpId !== channel.relyingPartyId) throw new Stop('denied');
      const challenge = Object.freeze({ options: Object.freeze({
        challenge: device.challenge, rpId: device.rpId, userVerification: 'required',
      }) }) as unknown as LocalChallenge;
      const assertion = await authenticator.authenticate(challenge, signal);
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
        if (!await migration.confirmKeyUpdate(signal)) throw new Stop('cancelled');
        check();
        await migration.assertConsistent(opened.account, credential.wrapper);
        check();
      }
      const identity = await openMetadata(access, credential.wrapper, legacy);
      let next = await reply({ type: 'identity', account: opened.account, ...identity });
      while (next.type === 'pin' || next.type === 'captcha') {
        check();
        const prompt = next.type === 'pin' ? { image: next.image }
          : { image: next.image, codeImage: next.codeImage };
        const points = await prompts.keypad(next.type, prompt, signal);
        check();
        if (!points) throw new Stop('cancelled');
        next = await reply({ type: 'clicks', clicks: points.map(({ x, y }) => ({ x, y })) });
      }
      const install = expect(next, 'install');
      check();
      data = await openDataKey(access, install.wrappedKey);
      access.fill(0);
      keys = await SessionKeys.create(data, live);
      const grant = expect(await reply({ type: 'installed' }), 'granted');
      expiresAt = Date.now() + grant.lifetimeMs;
      if (grant.recoveryRemoved) {
        if (!legacy || !migration) throw new Stop('denied');
        await migration.recoveryRemoved();
      }
      check();
      if (sessionBridge) {
        if (!channel.channelKey) throw new Stop('denied');
        bridgeStarted = true;
        try { await sessionBridge.startSession({ dataKey: data, channelKey: channel.channelKey }); }
        finally { data.fill(0); }
        check();
        await sessionBridge.ensureReady();
        check();
      }
      const remaining = expiresAt - Date.now();
      if (remaining <= 0) throw new Stop('expired');
      timer = setTimeout(close, remaining);
      timer.unref?.();
      channel.revoked?.addEventListener('abort', close, { once: true });
      const session = Object.freeze({ keys, closed: lifetime.signal, close }) as unknown as ConsentSession;
      published = true;
      return { ok: true, session };
    } catch (error) {
      return { ok: false, reason: signal.aborted ? 'cancelled' : error instanceof Stop ? error.reason : 'unavailable' };
    } finally {
      access?.fill(0);
      data?.fill(0);
      if (!published) close();
    }
  }
}
export function createConsentClient(plugins: ClientPlugins): ConsentClient {
  return new Client(plugins);
}
