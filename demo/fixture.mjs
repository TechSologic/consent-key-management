import './browser.mjs';
import { virtualDevice } from './device.mjs';
import { createDeviceRegistrar, createConsentClient, readLocalAssertion } from '@techsologic/consent-key-management/adapters';
import { createConsentServer } from '@techsologic/consent-key-management/server';
import samples from '../test/fixtures/synthetic-formats.json' with { type: 'json' };

// The PIN pad, storage, authorization and transport are local test doubles.
export async function fixture({ legacy = false, sessionMs = 60000, enroll = true, allowedOrigins, pairedDeviceRpId, migrationOutcome = 'updated' } = {}) {
  const pending = new Map();
  const requests = [];
  const responses = [];
  const channels = new Set();
  function capture(frame) {
    responses.push({ status: frame.status, ...JSON.parse(new TextDecoder().decode(frame.bytes)) });
    return frame.bytes;
  }
  const events = [];
  const revoked = new AbortController();
  const rp = 'app.example';
  const origin = 'https://' + rp;
  const record = {
    account: 'synthetic', credentialId: '', revision: '1',
    wrapper: legacy ? samples.oldMetadata : samples.metadata, supportsMigration: true,
    async checkMetadata(value) { return value === 'synthetic server metadata'; },
    async authorize(answer) {
      if (answer === null) return { type: 'pin', id: 'demo-pad', image: 'demo-image' };
      const { kind, id, clicks } = answer;
      const accepted = kind === 'pin' && id === 'demo-pad' && clicks.length === 1
        && clicks[0].x === 5 && clicks[0].y === 7;
      return { type: accepted ? 'approved' : 'denied' };
    },
  };
  let stored;
  const credentials = {
    async find(id) { return stored?.id === id ? stored : null; },
    async advance(original, counter) {
      if (stored !== original) return false;
      stored = { ...original, counter };
      return true;
    },
    async insert(grant, device) {
      if (stored || grant.account !== record.account || grant.revision !== record.revision) return false;
      stored = device;
      record.credentialId = device.id;
      return true;
    },
    async revoke(grant, device) {
      if (stored !== device || grant.revision !== record.revision) return false;
      stored = undefined;
      revoked.abort();
      return true;
    },
  };
  const policy = {
    async enrollment(channel) {
      return channel === 'enrollment' ? { account: record.account, revision: record.revision } : null;
    },
    async revocation(channel) {
      return channel === 'admin' ? { account: record.account, revision: record.revision } : null;
    },
    async authorizeAndRelease(request) {
      // One synchronous critical section in this single-process fixture. A real
      // adapter must use an equivalent conditional transaction in its store.
      events.push('finalize');
      if (!channels.has(request.channelId) || revoked.signal.aborted || Date.now() >= request.expiresAt
          || !stored || stored.id !== request.credentialId || stored.account !== request.account
          || stored.relyingPartyId !== request.relyingPartyId || record.account !== request.account
          || record.credentialId !== request.credentialId || record.revision !== request.revision
          || record.wrapper !== request.wrapper) return { allowed: false };

      let migration = 'none';
      if (request.replacement !== undefined) {
        if (!record.supportsMigration || migrationOutcome === 'conflict') return { allowed: false };
        migration = migrationOutcome;
        if (migration === 'updated' || migration === 'recovery-removed') {
          record.wrapper = request.replacement;
          record.revision = String(Number(record.revision) + 1);
          events.push('commit');
        } else if (migration !== 'deferred') return { allowed: false };
      }
      events.push('release');
      return { allowed: true, wrappedKey: samples.clientData, migration };
    },
  };
  const sessions = {
    async put(channel, step, state) { pending.set(channel + '/' + step, state); },
    async take(channel, step) {
      const key = channel + '/' + step;
      const state = pending.get(key);
      pending.delete(key);
      return state ?? null;
    },
  };
  const server = createConsentServer({
    credentials, access: { async load() { return record; } }, policy, sessions,
    relyingPartyId: rp, pairedDeviceRpId, allowedOrigins: allowedOrigins ?? [origin], sessionMs,
  });
  const device = await virtualDevice();
  let sequence = 0;
  const plugins = {
    async connect(_signal, channelId = String(++sequence)) {
      channels.add(channelId);
      const closed = new AbortController();
      return {
        serviceId: origin, relyingPartyId: rp, pairedDeviceRpId, revoked: revoked.signal,
        closed: closed.signal,
        async startRegistration() { return capture(await server.startRegistration(channelId)); },
        async start() { return capture(await server.start(channelId)); },
        async exchange({ bytes }) {
          requests.push(JSON.parse(new TextDecoder().decode(bytes)));
          return capture(await server.handle({ channelId, bytes }));
        },
        close() {
          channels.delete(channelId);
          events.push('close');
          for (const key of pending.keys()) if (key.startsWith(channelId + '/')) pending.delete(key);
          closed.abort('closed');
        },
      };
    },
    authenticator: {
      register: challenge => device.create(challenge.options),
      async authenticate(challenge) {
        return readLocalAssertion(challenge, await device.get(challenge.options));
      },
    },
    prompts: { async keypad() { return [{ x: 5, y: 7 }]; } },
    sessionBridge: null,
  };
  const registration = {
    label: 'Local test',
    connect: signal => plugins.connect(signal, 'enrollment'),
    async provision(account) { return account === record.account ? new Uint8Array(32).fill(7) : null; },
    authenticator: plugins.authenticator,
  };
  const registrar = createDeviceRegistrar(registration);
  if (enroll) {
    const result = await registrar.register();
    if (!result.ok) {
      await device.close();
      throw new Error('Fixture registration failed: ' + result.reason);
    }
    requests.length = responses.length = events.length = 0;
  }
  return { client: createConsentClient(plugins), plugins, server, record, credentials, policy,
    registration, registrar, device, pending, events, requests, responses, revoked };
}
