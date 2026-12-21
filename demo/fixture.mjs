import './browser.mjs';
import { virtualDevice } from './device.mjs';
import { createDeviceRegistrar, createConsentClient, readLocalAssertion } from '@techsologic/consent-key-management/adapters';
import { createConsentServer } from '@techsologic/consent-key-management/server';
import samples from '../test/fixtures/synthetic-formats.json' with { type: 'json' };

// The PIN pad, storage, authorization and transport are local test doubles.
export async function fixture({ legacy = false, sessionMs = 60000, enroll = true, allowedOrigins, pairedDeviceRpId } = {}) {
  const pending = new Map();
  const requests = [];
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
    async releaseWrappedKey() { events.push('release'); return samples.clientData; },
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
    async finalize(channel, binding, replacement) {
      events.push('finalize');
      const current = () => binding.revision === record.revision && binding.account === record.account
        && binding.credentialId === record.credentialId;
      if (!current()) return { allowed: false };
      return { allowed: true, update: replacement ? {
        async commit() {
          if (!current()) return 'conflict';
          record.wrapper = replacement;
          record.revision = String(Number(record.revision) + 1);
          events.push('commit');
          return 'updated';
        },
      } : null };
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
      return {
        serviceId: origin, relyingPartyId: rp, pairedDeviceRpId, revoked: revoked.signal,
        async startRegistration() { return (await server.startRegistration(channelId)).bytes; },
        async start() { return (await server.start(channelId)).bytes; },
        async exchange({ bytes }) {
          requests.push(JSON.parse(new TextDecoder().decode(bytes)));
          return (await server.handle({ channelId, bytes })).bytes;
        },
        close() {
          events.push('close');
          for (const key of pending.keys()) if (key.startsWith(channelId + '/')) pending.delete(key);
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
    requests.length = events.length = 0;
  }
  return { client: createConsentClient(plugins), plugins, server, record, credentials, policy,
    registration, registrar, device, pending, events, requests, revoked };
}
