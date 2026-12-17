import { describe, expect, it, vi } from 'vitest';

const fetchEgressIp = vi.fn(async () => ({ ip: '203.0.113.50', url: 'https://api.ipify.org' }));
vi.mock('../electron/net/probe', () => ({
  fetchEgressIp: (...args: unknown[]) => fetchEgressIp(...(args as [])),
  resolvesPublicName: vi.fn(async () => true),
  pingHost: vi.fn(async () => 20),
  resolveHost: vi.fn(async () => '203.0.113.9'),
  resolveHostname: vi.fn(async () => '203.0.113.9'),
}));

import type { StoredDevice, Vault } from '../electron/security/vault';
import { TunnelController } from '../electron/tunnel/controller';
import type { HelperClient } from '../electron/wg/helper';
import type { ApiClient } from '../electron/api/client';
import { generateKeypair } from '../electron/wg/keys';

const local = generateKeypair();
const server = generateKeypair();
const DEVICE: StoredDevice = {
  id: '11111111-1111-4111-8111-111111111111',
  token: 'device-token',
  name: 'Mac',
  publicKey: local.publicKey,
  privateKey: local.privateKey,
};

function setup(handshakeAgeSeconds: () => number) {
  const helper = {
    ping: vi.fn(async () => ({ version: 99, armed: false })),
    installTunnel: vi.fn(async () => undefined),
    tunnelStatus: vi.fn(async () => ({
      present: true,
      name: 'aegis',
      listen_port: 0,
      peers: [
        {
          public_key: 'peer',
          endpoint: '203.0.113.1:51821',
          latest_handshake: Math.floor(Date.now() / 1000) - handshakeAgeSeconds(),
          rx_bytes: 4096,
          tx_bytes: 2048,
        },
      ],
    })),
    removeTunnel: vi.fn(async () => undefined),
    disarmKillSwitch: vi.fn(async () => undefined),
    armKillSwitch: vi.fn(async () => undefined),
    killSwitchStatus: vi.fn(async () => false),
  };
  const api = {
    baseUrl: 'https://api.example.test/api/v1',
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
        preshared_key: '',
        endpoint: '203.0.113.1:51821',
        allowed_ips: ['0.0.0.0/0'],
        persistent_keepalive: 25,
      },
    })),
    vpnDisconnect: vi.fn(async () => undefined),
  };
  const vault = {
    imports: [],
    device: DEVICE,
    settings: { killSwitch: false, ipv6Block: false, autoReconnect: true },
    setDevice: vi.fn(),
  };
  const controller = new TunnelController(
    api as unknown as ApiClient,
    vault as unknown as Vault,
    helper as unknown as HelperClient,
    () => undefined,
  );
  return { controller, helper };
}

describe('tunnel stability', () => {
  it('resets the reconnect budget once a connection is up', async () => {
    const { controller } = setup(() => 0);
    const state = await controller.connect('server-1');
    expect(state.status).toBe('connected');
    expect(state.attempt).toBe(0);
    expect(controller.isActive()).toBe(true);
    await controller.shutdown();
  });

  it('gives a tunnel time to handshake again after the Mac wakes up', async () => {
    let age = 0;
    const { controller, helper } = setup(() => age);
    await controller.connect('server-1');
    vi.useFakeTimers();
    try {
      controller.handleSuspend();
      // Slept for ten minutes: the last handshake is far older than the limit.
      age = 600;
      controller.handleResume();
      await vi.advanceTimersByTimeAsync(9_000);
      expect(controller.getState().status).toBe('connected');

      // Still no new handshake after the grace period: now it is really lost.
      await vi.advanceTimersByTimeAsync(45_000);
      expect(controller.getState().status).not.toBe('connected');
      expect(helper.removeTunnel).toHaveBeenCalledWith('aegis', expect.stringContaining('reconnecting'));
    } finally {
      vi.useRealTimers();
      await controller.shutdown();
    }
  });
});
