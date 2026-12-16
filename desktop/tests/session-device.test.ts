import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('electron', () => ({ ipcMain: { handle: () => undefined } }));

import type { ApiClient } from '../electron/api/client';
import { SessionManager } from '../electron/ipc/register';
import type { StoredDevice, StoredTokens, Vault } from '../electron/security/vault';
import type { TunnelController } from '../electron/tunnel/controller';
import type { UserInfo } from '../shared/types';

const USER: UserInfo = { id: 'user-1', email: 'ana@example.com', displayName: 'Ana', role: 'user' };

class FakeVault {
  imports = [];
  tokens: StoredTokens | null = { accessToken: 'a', refreshToken: 'r', expiresAt: Date.now() + 900_000 };
  device: StoredDevice | undefined;
  email: string | null = USER.email;
  user: UserInfo | null = USER;
  settings = {};

  setDevice(device?: StoredDevice): void {
    this.device = device;
  }
  setTokens(tokens: StoredTokens | null): void {
    this.tokens = tokens;
  }
  setEmail(email: string | null): void {
    this.email = email;
  }
  setUser(user: UserInfo | null): void {
    this.user = user;
  }
  clearSession(): void {
    this.tokens = null;
    this.user = null;
  }
  setSettings(next: unknown): void {
    this.settings = next as object;
  }
}

let vault: FakeVault;
let listDevices: ReturnType<typeof vi.fn>;
let createDevice: ReturnType<typeof vi.fn>;
let session: SessionManager;

beforeEach(() => {
  vault = new FakeVault();
  vault.device = { id: 'stale-device', token: 'stale-token', name: 'PC', publicKey: 'pub', privateKey: 'priv' };
  listDevices = vi.fn(async () => [{ id: 'another-device' }]);
  createDevice = vi.fn(async () => ({ id: 'fresh-device', token: 'fresh-token' }));
  const api = {
    baseUrl: 'https://vpn.example.com/api/v1',
    login: vi.fn(async () => USER),
    listServers: vi.fn(async () => []),
    listDevices,
    createDevice,
    userInfo: vi.fn(() => vault.user),
  } as unknown as ApiClient;
  const controller = { disconnect: vi.fn(async () => undefined) } as unknown as TunnelController;
  session = new SessionManager({
    api,
    vault: vault as unknown as Vault,
    controller,
    isTrustedSender: () => true,
    broadcast: () => undefined,
  });
});

describe('device registration after sign-in', () => {
  it('replaces a stored device the account no longer owns', async () => {
    await session.login(USER.email, 'correct-horse-battery');
    expect(listDevices).toHaveBeenCalled();
    expect(createDevice).toHaveBeenCalledOnce();
    expect(vault.device?.id).toBe('fresh-device');
    expect(vault.device?.token).toBe('fresh-token');
    expect(vault.device?.privateKey).toBeTruthy();
  });

  it('keeps a device the account still owns', async () => {
    listDevices.mockResolvedValue([{ id: 'stale-device' }]);
    await session.login(USER.email, 'correct-horse-battery');
    expect(createDevice).not.toHaveBeenCalled();
    expect(vault.device?.id).toBe('stale-device');
    expect(vault.device?.privateKey).toBe('priv');
  });

  it('keeps the session when the device list cannot be read', async () => {
    listDevices.mockRejectedValue(new Error('network down'));
    await expect(session.login(USER.email, 'correct-horse-battery')).resolves.toMatchObject({
      authenticated: true,
    });
    expect(createDevice).not.toHaveBeenCalled();
    expect(vault.device?.id).toBe('stale-device');
  });
});
