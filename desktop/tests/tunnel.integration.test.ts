import { describe, expect, it } from 'vitest';
import { ApiClient } from '../electron/api/client';
import { TunnelController } from '../electron/tunnel/controller';
import { HelperClient } from '../electron/wg/helper';
import { generateKeypair } from '../electron/wg/keys';
import { DEFAULT_SETTINGS, type Settings, type TunnelSnapshot, type UserInfo } from '../shared/types';

// Drives the real desktop tunnel stack (API client, helper client, tunnel
// controller) against a running development stack. Off by default: it needs
// the control plane, the helper and both gateways up.
const RUN = process.env.AEGIS_STACK_TEST === '1';
const API_URL = process.env.AEGIS_API_URL ?? 'http://127.0.0.1:18080/api/v1';

interface TokenSet {
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
}

interface DeviceSet {
  id: string;
  token: string;
  name: string;
  publicKey: string;
  privateKey: string | null;
}

/** Same surface the real Vault exposes, without Electron's safeStorage. */
class MemoryVault {
  imports = [];
  tokens: TokenSet | undefined;
  device: DeviceSet | undefined;
  settings: Settings = { ...DEFAULT_SETTINGS };
  email: string | undefined;
  user: UserInfo | undefined;

  setTokens(tokens: TokenSet | undefined): void {
    this.tokens = tokens;
  }

  setDevice(device: DeviceSet | undefined): void {
    this.device = device;
  }

  setEmail(email: string | undefined): void {
    this.email = email;
  }

  setUser(user: UserInfo | undefined): void {
    this.user = user;
  }
}

async function waitForOnline<T extends { status: string }>(
  list: () => Promise<T[]>,
  timeoutMs: number,
): Promise<T[]> {
  const deadline = Date.now() + timeoutMs;
  let servers: T[] = [];
  for (;;) {
    servers = await list();
    if (servers.length > 0 && servers.every((s) => s.status === 'online')) return servers;
    if (Date.now() >= deadline) return servers;
    await new Promise((resolve) => setTimeout(resolve, 2_000));
  }
}

describe.skipIf(!RUN)('desktop tunnel against the local stack', () => {
  it(
    'registers a device, connects to Singapore, switches to the United States and disconnects',
    async () => {
      const vault = new MemoryVault();
      const api = new ApiClient(API_URL, vault as never);
      const helper = new HelperClient();
      const snapshots: TunnelSnapshot[] = [];
      const controller = new TunnelController(api, vault as never, helper, (snapshot) => snapshots.push(snapshot));

      const keys = generateKeypair();
      const stamp = Date.now();
      const email = `desktop-stack+${stamp}@aegis.local`;
      const password = 'desktop-stack-password-123';

      await api.register(email, password, 'Desktop Stack Test');
      await api.login(email, password, { name: 'Desktop stack test', platform: 'windows', public_key: keys.publicKey });
      const device = vault.device;
      expect(device?.id).toBeTruthy();
      expect(device?.token).toBeTruthy();
      // The API only ever receives the public key; the private half stays here.
      vault.setDevice({ ...(device as DeviceSet), publicKey: keys.publicKey, privateKey: keys.privateKey });

      // The control plane polls each gateway on an interval, so a freshly
      // started stack reports both as offline for a few seconds.
      const servers = await waitForOnline(() => api.listServers(), 45_000);
      const singapore = servers.find((s) => s.slug === 'singapore');
      const usa = servers.find((s) => s.slug === 'usa');
      expect(singapore?.status).toBe('online');
      expect(usa?.status).toBe('online');

      await controller.recoverOnStart();
      expect(controller.getState().simulated).toBe(true);

      const toSingapore = await controller.connect(singapore!.id);
      expect(toSingapore.error).toBeNull();
      expect(toSingapore.status).toBe('connected');
      expect(toSingapore.serverId).toBe(singapore!.id);
      expect(toSingapore.publicIp).toMatch(/^\d{1,3}(\.\d{1,3}){3}$/);
      expect(toSingapore.killSwitchArmed).toBe(true);
      expect(toSingapore.verified?.handshake).toBe(true);

      const toUsa = await controller.connect(usa!.id);
      expect(toUsa.error).toBeNull();
      expect(toUsa.status).toBe('connected');
      expect(toUsa.serverId).toBe(usa!.id);

      const stopped = await controller.disconnect();
      expect(stopped.status).toBe('disconnected');
      expect(stopped.killSwitchArmed).toBe(false);
      expect(snapshots.some((s) => s.status === 'handshake_wait')).toBe(true);
    },
    120_000,
  );
});
