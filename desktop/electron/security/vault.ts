import { safeStorage } from 'electron';
import fs from 'node:fs';
import path from 'node:path';
import type { ImportedConfig } from '../wg/import';
import { DEFAULT_SETTINGS, type Settings, type UserInfo } from '../../shared/types';

export interface StoredTokens {
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
}

export interface StoredDevice {
  id: string;
  token: string;
  name: string;
  publicKey: string;
  /** Present only when the OS keystore is available. */
  privateKey: string | null;
}

interface VaultFile {
  version: 1;
  tokens?: StoredTokens;
  device?: StoredDevice;
  settings?: Settings;
  email?: string;
  user?: UserInfo;
  imports?: ImportedConfig[];
}

const FILE_NAME = 'vault.json';

function enc(value: string): string | null {
  if (!safeStorage.isEncryptionAvailable()) return null;
  return 'enc:' + safeStorage.encryptString(value).toString('base64');
}

function dec(value: string | undefined): string | undefined {
  if (!value) return undefined;
  if (!value.startsWith('enc:')) return undefined;
  try {
    return safeStorage.decryptString(Buffer.from(value.slice(4), 'base64'));
  } catch {
    return undefined;
  }
}

/**
 * Persists session material and device keys in the app data directory.
 * Secrets are encrypted with the OS keystore (DPAPI on Windows). The device
 * private key is never written unencrypted and never leaves this machine.
 */
export class Vault {
  private readonly file: string;
  private data: VaultFile = { version: 1 };

  constructor(userDataDir: string) {
    this.file = path.join(userDataDir, FILE_NAME);
    this.load();
  }

  private load(): void {
    let raw: string;
    try {
      raw = fs.readFileSync(this.file, 'utf8');
    } catch {
      return;
    }
    try {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      const tokens = parsed.tokens as Record<string, string> | undefined;
      const device = parsed.device as Record<string, string | null> | undefined;
      const out: VaultFile = { version: 1 };
      if (tokens) {
        const accessToken = dec(tokens.access);
        const refreshToken = dec(tokens.refresh);
        if (accessToken && refreshToken) {
          out.tokens = { accessToken, refreshToken, expiresAt: Number(tokens.expiresAt ?? 0) };
        }
      }
      if (device && device.id && device.token && device.publicKey) {
        const token = dec(device.token);
        if (token) {
          out.device = {
            id: device.id,
            token,
            name: device.name ?? 'This device',
            publicKey: device.publicKey,
            privateKey: dec(device.privateKey ?? undefined) ?? null,
          };
        }
      }
      if (parsed.settings && typeof parsed.settings === 'object') {
        out.settings = { ...DEFAULT_SETTINGS, ...(parsed.settings as Partial<Settings>) };
      }
      if (typeof parsed.email === 'string') out.email = parsed.email;
      if (parsed.user && typeof parsed.user === 'object') out.user = parsed.user as UserInfo;
      if (Array.isArray(parsed.imports)) {
        out.imports = parsed.imports.flatMap((item) => {
          const json = typeof item === 'string' ? dec(item) : undefined;
          return json ? [JSON.parse(json) as ImportedConfig] : [];
        });
      }
      this.data = out;
    } catch {
      // A corrupt vault is discarded rather than half-read.
      this.data = { version: 1 };
    }
  }

  private persist(): void {
    const device = this.data.device;
    const tokens = this.data.tokens;
    const out = {
      version: 1,
      tokens: tokens
        ? {
            access: enc(tokens.accessToken),
            refresh: enc(tokens.refreshToken),
            expiresAt: tokens.expiresAt,
          }
        : undefined,
      device: device
        ? {
            id: device.id,
            token: enc(device.token),
            name: device.name,
            publicKey: device.publicKey,
            privateKey: device.privateKey ? enc(device.privateKey) : null,
          }
        : undefined,
      settings: this.data.settings,
      email: this.data.email,
      user: this.data.user,
      // Whole entries are encrypted: they hold a private key.
      imports: this.data.imports?.map((item) => enc(JSON.stringify(item))),
    };
    const tmp = this.file + '.tmp';
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    fs.writeFileSync(tmp, JSON.stringify(out, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
  }

  get tokens(): StoredTokens | undefined {
    return this.data.tokens;
  }

  setTokens(tokens: StoredTokens | undefined): void {
    this.data.tokens = tokens;
    this.persist();
  }

  get device(): StoredDevice | undefined {
    return this.data.device;
  }

  setDevice(device: StoredDevice | undefined): void {
    this.data.device = device;
    this.persist();
  }

  get settings(): Settings {
    return this.data.settings ?? DEFAULT_SETTINGS;
  }

  setSettings(settings: Settings): void {
    this.data.settings = settings;
    this.persist();
  }

  get email(): string | undefined {
    return this.data.email;
  }

  setEmail(email: string | undefined): void {
    this.data.email = email;
    this.persist();
  }

  get user(): UserInfo | undefined {
    return this.data.user;
  }

  setUser(user: UserInfo | undefined): void {
    this.data.user = user;
    this.persist();
  }

  /** Configs the user imported; they belong to this computer, not to an account. */
  get imports(): ImportedConfig[] {
    return this.data.imports ?? [];
  }

  setImports(imports: ImportedConfig[]): void {
    this.data.imports = imports;
    this.persist();
  }

  clearSession(): void {
    this.data.tokens = undefined;
    this.data.email = undefined;
    this.data.user = undefined;
    this.persist();
  }

  keyStorageAvailable(): boolean {
    return safeStorage.isEncryptionAvailable();
  }
}
