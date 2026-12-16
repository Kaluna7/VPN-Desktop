import { describe, expect, it } from 'vitest';
import { TunnelController } from '../electron/tunnel/controller';
import type { ApiClient } from '../electron/api/client';
import type { Vault } from '../electron/security/vault';
import type { HelperClient, HelperStatus } from '../electron/wg/helper';

interface FakeHelper {
  client: HelperClient;
  calls: string[];
}

function fakeHelper(options: { installError?: boolean } = {}): FakeHelper {
  const calls: string[] = [];
  const status: HelperStatus = { present: false, name: 'aegis', listen_port: 0, peers: null };
  const client = {
    ping: async () => {
      calls.push('ping');
      return { version: 1, armed: false };
    },
    installTunnel: async () => {
      calls.push('tunnel.install');
      if (options.installError) throw new Error('tunnel service refused the config');
    },
    removeTunnel: async () => {
      calls.push('tunnel.remove');
    },
    tunnelStatus: async () => {
      calls.push('tunnel.status');
      return status;
    },
    armKillSwitch: async () => {
      calls.push('killswitch.arm');
    },
    disarmKillSwitch: async () => {
      calls.push('killswitch.disarm');
    },
    killSwitchStatus: async () => false,
  } as unknown as HelperClient;
  return { client, calls };
}

function fakeVault(killSwitch: boolean): Vault {
  return {
    imports: [],
    device: { id: 'device-1', privateKey: 'A'.repeat(43) + '=' },
    settings: { killSwitch, ipv6Block: false, autoReconnect: false },
  } as unknown as Vault;
}

const KEY = 'A'.repeat(43) + '=';

function fakeApi(): ApiClient {
  return {
    vpnConnect: async () => ({
      session_id: 'session-1',
      egress_ip: '134.82.69.43',
      convergence_urls: ['https://api.ipify.org'],
      server: { name: 'Singapore' },
      config: {
        private_key: KEY,
        address: '10.80.0.3/32',
        dns: ['10.80.0.1'],
        mtu: 1280,
        peer_public_key: KEY,
        preshared_key: KEY,
        endpoint: '2.25.248.184:51821',
        allowed_ips: ['0.0.0.0/0'],
        persistent_keepalive: 25,
      },
    }),
    vpnDisconnect: async () => undefined,
  } as unknown as ApiClient;
}

describe('TunnelController teardown', () => {
  it('releases the tunnel and the kill switch when the app quits', async () => {
    const helper = fakeHelper();
    const controller = new TunnelController(fakeApi(), fakeVault(true), helper.client, () => undefined);

    await controller.shutdown();

    expect(helper.calls).toContain('tunnel.remove');
    expect(helper.calls).toContain('killswitch.disarm');
    expect(controller.getState().killSwitchArmed).toBe(false);
  });

  it('disarms the kill switch when a connect attempt fails for good', async () => {
    const helper = fakeHelper({ installError: true });
    const controller = new TunnelController(fakeApi(), fakeVault(true), helper.client, () => undefined);

    await controller.connect('server-1');
    // The release runs in the background after the error state is published.
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(helper.calls).toContain('killswitch.arm');
    expect(helper.calls).toContain('killswitch.disarm');
    const state = controller.getState();
    expect(state.status).toBe('error');
    expect(state.killSwitchArmed).toBe(false);
  });
});
