import { deviceBytes, openPacket, sealPacket } from './device-packet.js';

export interface CredentialData {
  readonly id: string;
  readonly pass: string;
}

/** Local, single-use capability for an encrypted credential returned by the host. */
export class DeviceCredential {
  #key: Uint8Array<ArrayBuffer> | undefined;

  private constructor(key: Uint8Array<ArrayBuffer>) {
    this.#key = key;
  }

  /** Only the authenticator receives the handle. Send only the credential to storage. */
  static async create(data: CredentialData) {
    try {
      if (typeof data.id !== 'string' || !data.id || typeof data.pass !== 'string' || !data.pass) return null;
      return await sealPacket(data.id, data.pass);
    } catch { return null; }
  }

  /** Consume the authenticator response in place before the host serializes it. */
  static take(response: { userHandle?: string | null | undefined }): DeviceCredential | null {
    try {
      const handle = response.userHandle;
      delete response.userHandle;
      if ('userHandle' in response || typeof handle !== 'string' || !handle) return null;
      return new DeviceCredential(deviceBytes(handle));
    } catch { return null; }
  }

  /** Success and failure both consume the key. */
  async open(credential: string): Promise<CredentialData | null> {
    const key = this.#key;
    this.#key = undefined;
    if (!key) return null;
    try { return await openPacket(credential, key); }
    catch { return null; }
  }

  discard(): void {
    this.#key?.fill(0);
    this.#key = undefined;
  }
}
