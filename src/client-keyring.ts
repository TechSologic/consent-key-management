import type { RawAesKeyringWebCrypto as Ring } from '@aws-crypto/raw-aes-keyring-browser';
import { base64, bytes, utf8 } from './encoding.js';
import {
  accessLabel, codec, dataKeyContext, dataLabel, deriveMetadataKey, matchesDataKeyContext, ring, unwrapMetadata, wrapMetadata,
} from './keyring-material.js';

export { invitationKeys } from './invitations.js';

export interface KeyringAttachment { close(): void }

/** Optional trusted host integrations. The worker receives a borrowed copy. */
export interface KeyringPlugins<T extends KeyringAttachment = KeyringAttachment> {
  openCache?(root: CryptoKey): Promise<T | undefined>;
  /** Prepare without publishing. Return a synchronous commit that stores only a protected key. */
  prepareWorkerKey?(data: Uint8Array): Promise<() => undefined>;
  clearWorkerKey?(): void;
  clearDependentKeys?(): void;
}

/** One replaceable default keyring per client session. */
export class ClientKeyring<T extends KeyringAttachment = KeyringAttachment> {
  protected keyring: Ring | undefined;
  protected keyringOperation = Symbol();
  protected attachment: T | undefined;
  private keyringMasterKey: CryptoKey | undefined;
  private serverMetadataKey: CryptoKey | undefined;
  initialized = false;

  #pendingWorkerKey: Uint8Array | undefined;

  constructor(private readonly plugins: KeyringPlugins<T> = {}) {
    if ('cacheWorkerKey' in plugins) throw new Error('Replace cacheWorkerKey with prepareWorkerKey');
    if (plugins.prepareWorkerKey && !plugins.clearWorkerKey) throw new Error('Worker key cleanup required');
  }

  private invalidateOperation(): symbol {
    if (this.#pendingWorkerKey?.byteLength) this.#pendingWorkerKey.fill(0);
    this.#pendingWorkerKey = undefined;
    this.keyringOperation = Symbol();
    return this.keyringOperation;
  }

  #closeAttachmentAndWorker(): void {
    const previous = this.attachment;
    this.attachment = undefined;
    try { previous?.close(); } finally { this.plugins.clearWorkerKey?.(); }
  }

  protected beginKeyringOperation(): symbol {
    const operation = this.invalidateOperation();
    try {
      this.#closeAttachmentAndWorker();
    } catch (error) {
      if (operation === this.keyringOperation) {
        this.forgetKeys();
        this.plugins.clearDependentKeys?.();
      }
      throw error;
    }
    return operation;
  }

  protected assertKeyringOperation(operation: symbol): void {
    if (operation !== this.keyringOperation) throw new Error('Crypto bootstrap was cancelled');
  }

  wipe(): void {
    this.invalidateOperation();
    this.clearDefault();
  }

  private forgetKeys(): void {
    this.keyring = undefined;
    this.keyringMasterKey = undefined;
    this.serverMetadataKey = undefined;
    this.initialized = false;
  }

  private clearDefault(): void {
    this.forgetKeys();
    try { this.#closeAttachmentAndWorker(); } finally { this.plugins.clearDependentKeys?.(); }
  }

  protected buildKeyring(raw: Uint8Array, name: string) { return ring(raw, name); }

  protected getDefaultKeyring(): Ring {
    if (!this.keyring) throw new Error('keyring must be initialized first');
    return this.keyring;
  }

  /** Generate independent 256-bit key material. The caller owns and clears the returned bytes. */
  static generateMasterKey() { return crypto.getRandomValues(new Uint8Array(32)); }

  static generateRecoverySecret() {
    const secret = crypto.getRandomValues(new Uint8Array(32));
    try { return base64(secret); } finally { secret.fill(0); }
  }

  static async hashAccessId(text: string): Promise<string> {
    const input = utf8.encode(text);
    try { return base64(new Uint8Array(await crypto.subtle.digest('SHA-256', input))); }
    finally { input.fill(0); }
  }

  /** A generated high-entropy recovery secret and its access binding. Never use a password here. */
  protected async installRecoveryKey(secret: string, binding: string): Promise<Uint8Array> {
    const operation = this.beginKeyringOperation();
    const input = utf8.encode(secret + binding);
    let raw: Uint8Array | undefined;
    try {
      raw = new Uint8Array(await crypto.subtle.digest('SHA-256', input));
      this.assertKeyringOperation(operation);
      await this.importAccessKey(raw.slice(), operation);
      this.assertKeyringOperation(operation);
      return raw.slice();
    } finally { input.fill(0); raw?.fill(0); }
  }

  /** Import a borrowed key for structured cloning to an authorized worker. */
  protected async workerKeyHandle(data: Uint8Array): Promise<CryptoKey> {
    const copy = Uint8Array.from(data);
    try {
      if (copy.length !== 32) throw new Error('Invalid data key');
      return await crypto.subtle.importKey('raw', copy, 'AES-GCM', false, ['encrypt', 'decrypt']);
    } finally { copy.fill(0); }
  }

  /** Consumes the supplied bytes, including on cancellation. */
  async installAccessKey(raw: Uint8Array): Promise<void> {
    try { await this.importAccessKey(raw, this.beginKeyringOperation()); }
    finally { raw.fill(0); }
  }

  protected async importAccessKey(raw: Uint8Array, operation: symbol): Promise<void> {
    await this.initKeyring(raw, accessLabel, operation);
    this.assertKeyringOperation(operation);
  }

  protected async initKeyring(raw: Uint8Array, name: string, operation = this.beginKeyringOperation()) {
    const material = Uint8Array.from(raw);
    let pending: T | undefined;
    try {
      this.assertKeyringOperation(operation);
      const next = await this.buildKeyring(raw, name);
      this.assertKeyringOperation(operation);
      const legacy = await crypto.subtle.importKey('raw', material, 'AES-CTR', false, ['encrypt', 'decrypt']);
      this.assertKeyringOperation(operation);
      const root = await crypto.subtle.importKey('raw', material, 'HKDF', false, ['deriveKey']);
      this.assertKeyringOperation(operation);
      const metadata = await deriveMetadataKey(root);
      this.assertKeyringOperation(operation);
      if (name === dataLabel && this.plugins.openCache) pending = await this.plugins.openCache(root);
      this.assertKeyringOperation(operation);
      // Publish the complete set together. Invalidate exports made during the import.
      this.keyring = next;
      this.keyringMasterKey = legacy;
      this.serverMetadataKey = metadata;
      this.attachment = pending;
      pending = undefined;
      this.plugins.clearWorkerKey?.();
      this.plugins.clearDependentKeys?.();
      this.initialized = true;
    } catch (error) {
      if (operation === this.keyringOperation) this.clearDefault();
      throw error;
    } finally {
      material.fill(0);
      raw.fill(0);
      pending?.close();
    }
  }

  async unwrapAndSetClientDataMasterKey(wrappedClientDataKey: string): Promise<void> {
    await this.installClientDataMasterKey(wrappedClientDataKey, this.beginKeyringOperation());
  }

  private async installClientDataMasterKey(wrappedClientDataKey: string, operation: symbol): Promise<void> {
    let newMasterKey: Uint8Array | undefined;
    let bootstrapCopy: Uint8Array | undefined;
    try {
      this.assertKeyringOperation(operation);
      newMasterKey = await this.decryptClientDataMasterKey(wrappedClientDataKey);
      this.assertKeyringOperation(operation);
      if (this.plugins.prepareWorkerKey) {
        bootstrapCopy = Uint8Array.from(newMasterKey);
        this.#pendingWorkerKey = bootstrapCopy;
      }
      await this.initKeyring(newMasterKey, dataLabel, operation);
      this.assertKeyringOperation(operation);
      if (bootstrapCopy) {
        const commit = await this.plugins.prepareWorkerKey!(bootstrapCopy);
        bootstrapCopy.fill(0);
        this.assertKeyringOperation(operation);
        commit();
        this.assertKeyringOperation(operation);
      }
    } catch (error) {
      // A failed worker cache must not leave a half-installed data key.
      if (operation === this.keyringOperation && this.initialized && bootstrapCopy) this.clearDefault();
      throw error;
    } finally {
      newMasterKey?.fill(0);
      if (bootstrapCopy?.byteLength) bootstrapCopy.fill(0);
      if (this.#pendingWorkerKey === bootstrapCopy) this.#pendingWorkerKey = undefined;
    }
  }

  async generateNewClientDataKey(): Promise<string> {
    this.getDefaultKeyring();
    const operation = this.beginKeyringOperation();
    const newRandomClientDataKey = ClientKeyring.generateMasterKey();
    try {
      const resultBase64 = await this.encryptClientDataMasterKey(newRandomClientDataKey);
      this.assertKeyringOperation(operation);
      await this.installClientDataMasterKey(resultBase64, operation);
      this.assertKeyringOperation(operation);
      return resultBase64;
    } finally {
      newRandomClientDataKey.fill(0);
    }
  }

  async encryptClientDataMasterKey(data: Uint8Array): Promise<string> {
    const operation = this.keyringOperation;
    const current = this.getDefaultKeyring();
    const { result } = await codec.encrypt(current, data, {
      encryptionContext: { ...dataKeyContext },
    });
    this.assertKeyringOperation(operation);
    if (current !== this.keyring) throw new Error('Crypto bootstrap was cancelled');
    return base64(result);
  }

  async decryptClientDataMasterKey(envelope: string): Promise<Uint8Array> {
    const operation = this.keyringOperation;
    const current = this.getDefaultKeyring();
    const { plaintext, messageHeader } = await codec.decrypt(current, bytes(envelope));
    try {
      this.assertKeyringOperation(operation);
      if (current !== this.keyring) throw new Error('Crypto bootstrap was cancelled');
      if (!matchesDataKeyContext(messageHeader.encryptionContext)) {
        throw new Error('Encryption Context does not match expected values');
      }
      return plaintext;
    } catch (error) {
      plaintext.fill(0);
      throw error;
    }
  }

  async encryptServerMetadataKey(value: string): Promise<string> {
    const operation = this.keyringOperation;
    const key = this.serverMetadataKey;
    if (!key) throw new Error('keyring must be initialized first');
    const plain = utf8.encode(value);
    try {
      const result = await wrapMetadata(key, plain);
      this.assertKeyringOperation(operation);
      if (key !== this.serverMetadataKey) throw new Error('Crypto bootstrap was cancelled');
      return result;
    } finally { plain.fill(0); }
  }

  /** Legacy and M2 plaintext still require online confirmation by the host. */
  async decryptServerMetadataKey(wrapper: string): Promise<string> {
    const operation = this.keyringOperation;
    const versioned = wrapper.startsWith('M2:');
    if (!versioned && wrapper.includes(':')) throw new Error('Unsupported server metadata key wrapper');
    const key = versioned ? this.serverMetadataKey : this.keyringMasterKey;
    if (!key) throw new Error('keyring must be initialized first');
    const encoded = versioned ? wrapper.slice(3) : wrapper;
    let raw;
    try { raw = bytes(encoded); } catch { throw new Error('Invalid server metadata key wrapper'); }
    if (raw.length <= 16 || base64(raw) !== encoded) throw new Error('Invalid server metadata key wrapper');
    const plain = await unwrapMetadata(key, raw);
    try {
      this.assertKeyringOperation(operation);
      if (key !== (versioned ? this.serverMetadataKey : this.keyringMasterKey)) {
        throw new Error('Crypto bootstrap was cancelled');
      }
      return new TextDecoder().decode(plain);
    } finally { plain.fill(0); }
  }

  async decryptServerMetadataKeyForAuth(
    wrappedSafeKey: string,
    upgradeLegacyWrapper: boolean,
  ): Promise<{ key: string; upgradedWrappedKey?: string }> {
    const operation = this.keyringOperation;
    const legacyWrapper = !wrappedSafeKey.startsWith('M2:');
    const key = await this.decryptServerMetadataKey(wrappedSafeKey);
    this.assertKeyringOperation(operation);
    if (!legacyWrapper || !upgradeLegacyWrapper) {
      return { key };
    }
    const upgradedWrappedKey = await this.encryptServerMetadataKey(key);
    this.assertKeyringOperation(operation);
    return { key, upgradedWrappedKey };
  }
}
