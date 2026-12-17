import { beforeEach, describe, expect, it, vi } from 'vitest';

const fetchEgressIp = vi.fn();
vi.mock('../electron/net/probe', () => ({
  fetchEgressIp: (...args: unknown[]) => fetchEgressIp(...args),
  resolvesPublicName: vi.fn(async () => true),
  pingHost: vi.fn(async () => 20),
  resolveHost: vi.fn(async (url: string) => (url.includes('relay.my.example') ? '203.0.113.50' : '203.0.113.9')),
}));

import type { Vault } from '../electron/security/vault';
import { TunnelController } from '../electron/tunnel/controller';
import type { KillSwitchArmParams, RelayTarget } from '../electron/wg/helper';
import { generateKeypair } from '../electron/wg/keys';

const key = generateKeypair();
const OK = { ip: '203.0.113.7', url: 'https://api.ipify.org' };

function setup(options: { relay?: boolean; rx?: number[]; gatewayRelay?: string } = {}) {
  const log: string[] = [];
  const relays: (RelayTarget | undefined)[] = [];
  const rx = options.rx ?? [92];
  const helper = {
    ping: async () => ({ version: 4, armed: false, relay: options.relay ?? true }),
    installTunnel: async (_name: string, config: string, relay?: RelayTarget) => {
      relays.push(relay);
      log.push(`install ${relay ? 'relay' : 'direct'} ${config.match(/MTU = (\d+)/)?.[1]}`);
    },
    tunnelStatus: async () => ({
      present: true,
      peers: [{ latest_handshake: Math.floor(Date.now() / 1000), rx_bytes: rx.length > 1 ? rx.shift() : rx[0], tx_bytes: 1 }],
    }),
    removeTunnel: async () => void log.push('remove'),
    armKillSwitch: async (p: KillSwitchArmParams) => {
      log.push(`arm ${p.endpoint_ip} ${p.relay_port ?? 'udp'}`);
      if (p.control_ip) log.push(`control ${p.control_ip}:${p.control_port}`);
    },
    disarmKillSwitch: async () => void log.push('disarm'),
  };
  const api = {
    baseUrl: 'https://vpn.example.com/api/v1',
    vpnConnect: async () => ({
      session_id: 's',
      server: { name: 'SG', relay_url: options.gatewayRelay },
      egress_ip: '',
      convergence_urls: [],
      config: {
        address: '10.80.0.9/32',
        dns: ['10.80.0.1'],
        mtu: 1280,
        peer_public_key: key.publicKey,
        preshared_key: key.publicKey,
        endpoint: '203.0.113.1:51821',
        allowed_ips: ['0.0.0.0/0'],
        persistent_keepalive: 25,
      },
    }),
    vpnDisconnect: async () => undefined,
    relayAccess: async (id: string, base?: string) => ({
      url: base ? `${base}/${id}` : 'https://vpn.example.com/api/v1/vpn/relay/d',
      accessToken: 'a',
      deviceToken: 't',
    }),
  };
  const vault = {
    imports: [],
    device: { id: 'd', token: 't', privateKey: key.privateKey },
    settings: { killSwitch: true, ipv6Block: false, autoReconnect: false },
  };
  const controller = new TunnelController(api as never, vault as unknown as Vault, helper as never, () => undefined);
  return { controller, log, relays };
}

describe('HTTPS relay fallback', () => {
  beforeEach(() => fetchEgressIp.mockReset());

  it('switches to the relay when nothing comes back after the handshake', async () => {
    fetchEgressIp.mockResolvedValueOnce(null).mockResolvedValue(OK);
    const t = setup();
    const state = await t.controller.connect('sg');
    expect(state.status).toBe('connected');
    expect(t.log.filter((line) => !line.startsWith('control'))).toEqual([
      'arm 203.0.113.1 udp',
      'install direct 1280',
      'remove',
      'disarm',
      'arm 203.0.113.9 443',
      'install relay 1280',
    ]);
    expect(t.relays[1]).toEqual({
      url: 'https://vpn.example.com/api/v1/vpn/relay/d',
      ip: '203.0.113.9',
      access_token: 'a',
      device_token: 't',
    });

    // The next connect goes straight to what worked.
    t.log.length = 0;
    await t.controller.connect('sg');
    expect(t.log.filter((line) => line.startsWith('install'))).toEqual(['install relay 1280']);
  });

  it("uses the gateway's own relay when the API names one", async () => {
    fetchEgressIp.mockResolvedValueOnce(null).mockResolvedValue(OK);
    const t = setup({ gatewayRelay: 'https://relay.my.example/relay' });
    const state = await t.controller.connect('my');
    expect(state.status).toBe('connected');
    expect(t.log).toContain('arm 203.0.113.50 443');
    expect(t.relays[1]).toMatchObject({ url: 'https://relay.my.example/relay/d', ip: '203.0.113.50' });
  });

  it('goes to the relay even when a few replies got through', async () => {
    // Some networks pass a few packets before they drop the rest. That looks
    // like an MTU problem but is not, and walking the MTU ladder first only
    // made the user wait.
    fetchEgressIp.mockResolvedValueOnce(null).mockResolvedValueOnce(null).mockResolvedValue(OK);
    const t = setup({ rx: [92, 400] });
    await t.controller.connect('sg');
    expect(t.log.filter((line) => line.startsWith('install'))).toEqual(['install direct 1280', 'install relay 1280']);
  });

  it('never uses the relay with a helper that has none', async () => {
    fetchEgressIp.mockResolvedValue(null);
    const t = setup({ relay: false });
    const state = await t.controller.connect('sg');
    expect(state.error?.code).toBe('egress_unverified');
    expect(t.relays.every((relay) => relay === undefined)).toBe(true);
  });

  it('gives up with a clear error when the relay does not help either', async () => {
    fetchEgressIp.mockResolvedValue(null);
    const t = setup();
    const state = await t.controller.connect('sg');
    expect(state.error?.code).toBe('egress_unverified');
    expect(t.log.filter((line) => line.startsWith('install'))).toEqual([
      'install direct 1280',
      'install relay 1280',
      'install relay 1220',
      'install relay 1160',
    ]);
  });

  it('keeps the control plane reachable while the kill switch is armed', async () => {
    // A reconnect needs a fresh token and session; without this the armed
    // switch blocked the API and every reconnect failed.
    fetchEgressIp.mockResolvedValue(OK);
    const t = setup();
    await t.controller.connect('sg');
    expect(t.log).toContain('control 203.0.113.9:443');
  });
});
