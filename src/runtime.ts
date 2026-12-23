import { Attempt, Stop } from './attempt.js';
import { pairingOptions, takeAssertion } from './device.js';
import type { ClientPlugins, ConsentRequest, LocalChallenge } from './adapters.js';
import type { ConsentClient, ConsentResult } from './client.js';
import { openCredential, openMetadata, openDataKey } from './keys.js';
import { SessionLifetime } from './session.js';
import { encode, readResponse, field, type Reply, type Response } from './protocol.js';

function expect<T extends Response['type']>(message: Response, type: T) {
  if (message.type === 'expired') throw new Stop('expired');
  if (message.type !== type) throw new Stop('denied');
  return message as Extract<Response, { type: T }>;
}

/** Keep a submitted write's late reply visible after caller cancellation, but
 * retire it if the transport closes without settling the exchange. */
function waitForCommittedExchange(exchange: Promise<Uint8Array>, closed?: AbortSignal): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const onClose = () => reject(new Error('Transport closed during exchange'));
    if (closed?.aborted) onClose();
    else closed?.addEventListener('abort', onClose, { once: true });
    exchange.then(
      bytes => { closed?.removeEventListener('abort', onClose); resolve(bytes); },
      error => { closed?.removeEventListener('abort', onClose); reject(error); },
    );
  });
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
    let pendingMigration = false;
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
      const reply = async (message: Reply, mayCommit = false) => {
        check();
        const request = { bytes: encode(frame.step, message) } as ConsentRequest;
        if (mayCommit) pendingMigration = true;
        const exchange = channel.exchange(request, signal);
        // The final reply can report a committed recovery configuration change.
        const received = readResponse(await (mayCommit
          ? waitForCommittedExchange(exchange, channel.closed) : attempt.wait(exchange)));
        if (mayCommit) {
          const { type } = received.message;
          const terminal = (type === 'granted' || type === 'denied' || type === 'expired')
            && received.step === 'end';
          const continuing = (type === 'pin' || type === 'captcha') && received.step !== 'end';
          if (!terminal && !continuing) throw new Error('Unexpected migration reply');
          // A prompt reply precedes the host commit. A terminal refusal can
          // follow a committed replacement, so retain uncertainty until the
          // local session is published.
          if (continuing) pendingMigration = false;
        }
        frame = received;
        return frame.message;
      };

      const device = expect(frame.message, 'device');
      if (device.rpId !== channel.relyingPartyId) throw new Stop('denied');
      const challenge = Object.freeze({
        ...pairingOptions(channel, device),
        options: Object.freeze({ challenge: device.challenge, rpId: device.rpId, userVerification: 'required' }),
      }) as LocalChallenge;
      const assertion = await attempt.wait(authenticator.authenticate(challenge, signal));
      check();
      if (!assertion) throw new Stop('cancelled');
      const local = takeAssertion(challenge, assertion);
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
      let next = await reply({ type: 'identity', account: opened.account, ...identity }, legacy);
      while (next.type === 'pin' || next.type === 'captcha') {
        check();
        const prompt = next.type === 'pin' ? { image: next.image }
          : { image: next.image, codeImage: next.codeImage };
        const points = await attempt.wait(prompts.keypad(next.type, prompt, signal));
        check();
        if (!points) throw new Stop('cancelled');
        next = await reply({ type: 'clicks', clicks: points.map(({ x, y }) => ({ x, y })) }, legacy);
      }
      const grant = expect(next, 'granted');
      attempt.grant(grant.lifetimeMs);
      if (grant.recoveryRemoved) {
        if (!legacy || !migration) throw new Stop('denied');
        await attempt.wait(migration.recoveryRemoved());
      }
      check();
      data = await openDataKey(access, grant.wrappedKey);
      access.fill(0);
      check();
      await lifetime.install(data);
      check();
      if (sessionBridge) await lifetime.startBridge(sessionBridge, data);
      const session = lifetime.publish();
      pendingMigration = false;
      published = true;
      return { ok: true, session };
    } catch (error) {
      if (pendingMigration || attempt.outcomeUnknown) return { ok: false, reason: 'outcome-unknown' };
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
