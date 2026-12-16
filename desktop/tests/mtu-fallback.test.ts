import { describe, expect, it, vi } from 'vitest';

const fetchEgressIp = vi.fn();
const resolvesPublicName = vi.fn(async () => true);
vi.mock('../electron/net/probe', () => ({
  fetchEgressIp: (...args: unknown[]) => fetchEgressIp(...args),
  resolvesPublicName: () => resolvesPublicName(),
  pingHost: vi.fn(async () => 20),
  resolveHost: vi.fn(async () => '203.0.113.9'),
}));

import type { StoredDevice, Vault } from '../electron/security/vault';
import { TunnelController } from '../electron/tunnel/controller';
import { generateKeypair } from '../electron/wg/keys';

const SERVER_ID = '8392e816-e9ab-43ab-8b9b-18709fe20f12';
const local = generateKeypair();
const server = generateKeypair();
const psk = generateKeypair().publicKey;
const DEVICE: StoredDevice = {
  id: '11111111-1111-4111-8111-111111111111',
  token: 'device-token',
  name: 'PC',
  publicKey: local.publicKey,
  privateKey: local.privateKey,
};

class FakeVault {
  imports = [];
  device = DEVICE;
  settings = { killSwitch: false, ipv6Block: false };
  setDevice(next: StoredDevice): void {
    this.device = next;
  }
}

function setup() {
  const installed: string[] = [];
  const helper = {
    ping: vi.fn(async () => ({ dev: false })),
    installTunnel: vi.fn(async (_name: string, cfg: string) => {
      installed.push(cfg);
    }),
    tunnelStatus: vi.fn(async () => ({
      present: true,
      name: 'aegis',
      peers: [
        {
          public_key: 'peer-key',
          endpoint: '203.0.113.1:51821',
          latest_handshake: Math.floor(Date.now() / 1000),
          rx_bytes: 4096,
          tx_bytes: 2048,
        },
      ],
    })),
    removeTunnel: vi.fn(async () => undefined),
    disarmKillSwitch: vi.fn(async () => undefined),
    armKillSwitch: vi.fn(async () => undefined),
  };
  const api = {
    vpnConnect: vi.fn(async () => ({
      session_id: '22222222-2222-4222-8222-222222222222',
      server: { name: 'Singapore' },
      egress_ip: '',
      convergence_urls: ['https://api.ipify.org'],
      config: {
        address: '10.80.0.9/32',
        dns: ['10.80.0.1'],
        mtu: 1280,
        peer_public_key: server.publicKey,
        preshared_key: psk,
        endpoint: '203.0.113.1:51821',
        allowed_ips: ['0.0.0.0/0'],
        persistent_keepalive: 25,
      },
    })),
    vpnDisconnect: vi.fn(async () => undefined),
  };
  const controller = new TunnelController(
    api as never,
    new FakeVault() as unknown as Vault,
    helper as never,
    () => undefined,
  );
  return { controller, installed };
}

/** A chained gateway: the advertised MTU is dropped, a smaller one works. */
describe('tunnel MTU fallback', () => {
  it('reinstalls the tunnel with a smaller MTU when no data crosses the advertised one', async () => {
    // Both rounds at 1280 fail, the first round at 1220 succeeds.
    fetchEgressIp
      .mockResolvedValueOnce(null)
      .mockResolvedValueOnce(null)
      .mockResolvedValueOnce({ ip: '203.0.113.7', url: 'https://api.ipify.org' });

    const { controller, installed } = setup();
    const state = await controller.connect(SERVER_ID);

    expect(state.error).toBeNull();
    expect(installed).toHaveLength(2);
    expect(installed[0]).toContain('MTU = 1280');
    expect(installed[1]).toContain('MTU = 1220');
    expect(state.status).toBe('connected');
    expect(state.publicIp).toBe('203.0.113.7');
  });

  it('walks down the whole ladder and reports a clear failure', async () => {
    fetchEgressIp.mockResolvedValue(null);

    const { controller, installed } = setup();
    const state = await controller.connect(SERVER_ID);

    expect(installed.map((cfg) => cfg.match(/MTU = (\d+)/)?.[1])).toEqual(['1280', '1220', '1160']);
    expect(state.status).toBe('error');
    expect(state.error?.code).toBe('egress_unverified');
  });

  it('retries the DNS check while the adapter resolver settles', async () => {
    fetchEgressIp.mockResolvedValue({ ip: '203.0.113.7', url: 'https://api.ipify.org' });
    resolvesPublicName.mockClear();
    resolvesPublicName.mockResolvedValueOnce(false).mockResolvedValue(true);

    const { controller } = setup();
    const state = await controller.connect(SERVER_ID);

    expect(state.status).toBe('connected');
    expect(state.verified?.dns).toBe(true);
    expect(resolvesPublicName).toHaveBeenCalledTimes(2);
  });
});
