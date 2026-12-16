import { describe, expect, it, vi } from 'vitest';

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
  device: StoredDevice | undefined = {
    id: 'device-1',
    token: 'device-token',
    name: 'PC',
    publicKey: 'pub',
    privateKey: 'priv',
  };
  email: string | null = USER.email;
  user: UserInfo | null = USER;
  settings = {};

  setDevice(device?: StoredDevice): void {
    this.device = device;
  }
  clearSession(): void {
    this.tokens = null;
    this.user = null;
  }
}

/** The window asks for its session while the restore is still in flight. */
describe('session restore', () => {
  it('answers the renderer only after the restore has finished', async () => {
    const vault = new FakeVault();
    let releaseServers: (rows: unknown[]) => void = () => undefined;
    const listServers = vi.fn(
      () =>
        new Promise<unknown[]>((resolve) => {
          releaseServers = resolve;
        }),
    );
    const api = {
      baseUrl: 'https://vpn.example.com/api/v1',
      listServers,
      listDevices: vi.fn(async () => [{ id: 'device-1' }]),
      userInfo: vi.fn(() => vault.user),
    } as unknown as ApiClient;
    const session = new SessionManager({
      api,
      vault: vault as unknown as Vault,
      controller: { disconnect: vi.fn(async () => undefined) } as unknown as TunnelController,
      isTrustedSender: () => true,
      broadcast: () => undefined,
    });

    const restoring = session.restore();
    const answered = session.ready();

    // The restore is still waiting on the API: nothing may be reported yet.
    let settled = false;
    void answered.then(() => {
      settled = true;
    });
    await Promise.resolve();
    expect(settled).toBe(false);

    releaseServers([]);
    await restoring;
    await expect(answered).resolves.toMatchObject({ authenticated: true, email: USER.email });
  });

  it('reports a signed-in session when restore already completed', async () => {
    const vault = new FakeVault();
    const session = new SessionManager({
      api: {
        baseUrl: 'https://vpn.example.com/api/v1',
        listServers: vi.fn(async () => []),
        listDevices: vi.fn(async () => [{ id: 'device-1' }]),
        userInfo: vi.fn(() => vault.user),
      } as unknown as ApiClient,
      vault: vault as unknown as Vault,
      controller: { disconnect: vi.fn(async () => undefined) } as unknown as TunnelController,
      isTrustedSender: () => true,
      broadcast: () => undefined,
    });

    await session.restore();
    await expect(session.ready()).resolves.toMatchObject({ authenticated: true });
  });
});
