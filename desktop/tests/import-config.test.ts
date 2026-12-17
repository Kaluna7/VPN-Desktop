import { beforeEach, describe, expect, it, vi } from 'vitest';

const fetchEgressIp = vi.fn();
vi.mock('electron', () => ({ ipcMain: { handle: () => undefined } }));
vi.mock('../electron/net/probe', async (original) => ({
  ...(await original<typeof import('../electron/net/probe')>()),
  fetchEgressIp: (...args: unknown[]) => fetchEgressIp(...args),
  resolvesPublicName: vi.fn(async () => true),
  pingHost: vi.fn(async () => 41),
  resolveHost: vi.fn(async () => '203.0.113.9'),
  resolveHostname: vi.fn(async (host: string) => (host === 'sg.example.com' ? '203.0.113.5' : host)),
}));

import type { ApiClient } from '../electron/api/client';
import { SessionManager } from '../electron/ipc/register';
import type { Vault } from '../electron/security/vault';
import { TunnelController } from '../electron/tunnel/controller';
import type { KillSwitchArmParams, RelayTarget } from '../electron/wg/helper';
import { parseImportedConfig, type ImportedConfig } from '../electron/wg/import';
import { generateKeypair } from '../electron/wg/keys';

const mine = generateKeypair();
const peer = generateKeypair();
const ID = '3f0c3c5e-7a55-4c9c-9f3e-0f6a2b1c4d5e';

function proton(extra = '', endpoint = '203.0.113.1:51820', key = mine.privateKey): string {
  return [
    '[Interface]',
    '# Key for laptop',
    '# NetShield = 0',
    `PrivateKey = ${key}`,
    'Address = 10.2.0.2/32, 2a07:b944::2:2/128',
    'DNS = 10.2.0.1, 2a07:b944::2:1',
    '',
    '[Peer]',
    '# SG#12',
    `PublicKey = ${peer.publicKey}`,
    'AllowedIPs = 0.0.0.0/0, ::/0',
    `Endpoint = ${endpoint}`,
    'PersistentKeepalive = 25',
    extra,
  ].join('\r\n');
}

describe('parseImportedConfig', () => {
  it('reads a Proton config and keeps its IPv4 part', () => {
    expect(parseImportedConfig(proton(), 'laptop.conf', ID)).toEqual({
      id: ID,
      name: 'Singapore (direct)',
      countryCode: 'SG',
      privateKey: mine.privateKey,
      address: '10.2.0.2/32',
      dns: ['10.2.0.1'],
      mtu: 1420,
      peerPublicKey: peer.publicKey,
      presharedKey: '',
      endpointHost: '203.0.113.1',
      endpointPort: 51820,
      keepalive: 25,
    });
  });

  it('falls back to the file name', () => {
    const plain = proton().replace('# SG#12', '');
    expect(parseImportedConfig(plain, 'wg-JP-7.conf', ID).countryCode).toBe('JP');
    expect(parseImportedConfig(plain, 'home.conf', ID).name).toBe('home');
  });

  it.each([
    ['not a config', 'hello'],
    ['a bad key', proton('', undefined, 'abc')],
    ['a split tunnel', proton().replace('0.0.0.0/0, ::/0', '10.0.0.0/8')],
    ['a second peer', proton('[Peer]')],
    ['an IPv6 endpoint', proton('', '[2001:db8::1]:51820')],
    ['a bad port', proton('', '203.0.113.1:99999')],
    ['a bad address', proton('', '999.0.113.1:51820')],
  ])('rejects %s', (_label, text) => {
    expect(() => parseImportedConfig(text, 'a.conf', ID)).toThrow();
  });

  it('drops commands instead of passing them on', () => {
    const text = proton().replace('[Interface]', '[Interface]\r\nPostUp = rm -rf /');
    expect(JSON.stringify(parseImportedConfig(text, 'a.conf', ID))).not.toContain('rm -rf');
  });
});

function setup(endpoint?: string, rx: number[] = [92]) {
  const log: string[] = [];
  const configs: string[] = [];
  const api = {
    baseUrl: 'https://vpn.example.com/api/v1',
    vpnConnect: vi.fn(),
    vpnDisconnect: vi.fn(),
    relayAccess: vi.fn(),
    listServers: vi.fn(async (): Promise<unknown[]> => {
      throw new Error('offline');
    }),
    personalConfigs: vi.fn(async () => [] as { name: string; text: string }[]),
    deleteDevice: vi.fn(),
  };
  const helper = {
    ping: async () => ({ version: 4, armed: false, relay: true }),
    installTunnel: async (_name: string, config: string, relay?: RelayTarget) => {
      configs.push(config);
      log.push(relay ? 'install relay' : 'install');
    },
    tunnelStatus: async () => ({
      present: true,
      peers: [{ latest_handshake: Math.floor(Date.now() / 1000), rx_bytes: rx.length > 1 ? rx.shift() : rx[0], tx_bytes: 1 }],
    }),
    removeTunnel: async (_name: string, reason?: string) => void log.push(`remove: ${reason}`),
    armKillSwitch: async (p: KillSwitchArmParams) => void log.push(`arm ${p.endpoint_ip}:${p.endpoint_port}`),
    disarmKillSwitch: async () => void log.push('disarm'),
  };
  const vault = {
    tokens: { accessToken: 'a', refreshToken: 'r', expiresAt: 0 },
    device: undefined,
    settings: { killSwitch: true, ipv6Block: true, autoReconnect: false, directFallback: false },
    imports: [] as ImportedConfig[],
    setImports(next: ImportedConfig[]) {
      this.imports = next;
    },
    keyStorageAvailable: () => true,
    clearSession: () => undefined,
    setDevice: () => undefined,
  };
  const controller = new TunnelController(api as never, vault as unknown as Vault, helper as never, () => undefined);
  controller.directDataTimeoutMs = 0;
  const picked = { name: 'laptop.conf', text: proton('', endpoint) };
  const session = new SessionManager({
    api: api as unknown as ApiClient,
    vault: vault as unknown as Vault,
    controller,
    isTrustedSender: () => true,
    broadcast: () => undefined,
    pickConfig: async () => picked,
  });
  return { api, vault, controller, session, log, configs, picked };
}

describe('connecting with an imported config', () => {
  beforeEach(() => fetchEgressIp.mockReset());

  it('never involves the API and arms the kill switch for its endpoint', async () => {
    fetchEgressIp.mockResolvedValue({ ip: '203.0.113.7', url: 'https://api.ipify.org' });
    const t = setup('sg.example.com:51820');
    const added = await t.session.importConfig();
    const state = await t.controller.connect(added!.id);
    expect(state).toMatchObject({ status: 'connected', serverName: 'Singapore (direct)', publicIp: '203.0.113.7', latencyMs: 41 });
    expect(t.log.filter((l) => !l.startsWith('remove'))).toEqual(['arm 203.0.113.5:51820', 'install']);
    expect(t.configs[0]).toContain('Endpoint = 203.0.113.5:51820');
    expect(t.configs[0]).toContain('AllowedIPs = 0.0.0.0/0\n');
    expect(t.configs[0]).not.toContain('PresharedKey');
    await t.controller.disconnect();
    expect(t.api.vpnConnect).not.toHaveBeenCalled();
    expect(t.api.vpnDisconnect).not.toHaveBeenCalled();
  });

  it('says "handshake OK but no data" when only the handshake came back, and releases the kill switch', async () => {
    fetchEgressIp.mockResolvedValue(null);
    const t = setup();
    const added = await t.session.importConfig();
    const state = await t.controller.connect(added!.id);
    expect(state.error?.code).toBe('no_data');
    expect(state.error?.message).toMatch(/Handshake OK, but no data came back/);
    expect(state.error?.message).toMatch(/did not switch to another server/);
    expect(t.log).toEqual([
      'arm 203.0.113.1:51820',
      'install',
      'remove: connect failed: handshake OK but no data came back from 203.0.113.1 within 0s (received 92 bytes, handshake only)',
      'disarm',
    ]);
    expect(t.api.relayAccess).not.toHaveBeenCalled();
  });

  it('keeps the address, DNS and MTU of the selected config', async () => {
    fetchEgressIp.mockResolvedValue({ ip: '203.0.113.7', url: 'https://api.ipify.org' });
    const t = setup();
    const added = await t.session.importConfig();
    await t.controller.connect(added!.id);
    expect(t.configs[0]).toContain('Address = 10.2.0.2/32\n');
    expect(t.configs[0]).toContain('DNS = 10.2.0.1\n');
    expect(t.configs[0]).toContain('MTU = 1420\n');
    expect(t.configs[0]).not.toContain('10.80.0.');
  });

  it('waits for data on a direct server before giving up', async () => {
    fetchEgressIp.mockResolvedValueOnce(null).mockResolvedValueOnce(null).mockResolvedValue({ ip: '203.0.113.7', url: 'https://api.ipify.org' });
    const t = setup(undefined, [92, 92, 92, 5000]);
    t.controller.directDataTimeoutMs = 10_000;
    const added = await t.session.importConfig();
    const state = await t.controller.connect(added!.id);
    expect(state).toMatchObject({ status: 'connected', publicIp: '203.0.113.7' });
    expect(fetchEgressIp).toHaveBeenCalledTimes(3);
  });

  it('lists imported configs while the API is down and replaces a repeated import', async () => {
    const t = setup();
    const first = await t.session.importConfig();
    const again = await t.session.importConfig();
    expect(again?.id).toBe(first?.id);
    const list = await t.session.servers();
    expect(list).toHaveLength(1);
    expect(list[0]).toMatchObject({ name: 'Singapore (direct)', imported: true, removable: true });
    expect(JSON.stringify(list)).not.toContain(mine.privateKey);
    await t.session.removeImported(first!.id);
    expect(t.vault.imports).toEqual([]);
  });

  it('offers the configs of the account after sign-in and drops them on sign-out', async () => {
    const t = setup();
    const second = generateKeypair();
    t.api.listServers.mockResolvedValue([]);
    t.api.personalConfigs.mockResolvedValue([
      { name: 'wg-SG-FREE-27.conf', text: proton() },
      { name: 'broken.conf', text: 'nonsense' },
      { name: 'wg-SG-FREE-3.conf', text: proton('', undefined, second.privateKey) },
    ]);
    const list = await t.session.servers();
    expect(list.map((s) => s.name)).toEqual(['Singapore (direct)', 'Singapore (direct) 2']);
    expect(list.every((s) => s.imported && !s.removable)).toBe(true);
    const again = await t.session.servers();
    expect(again.map((s) => s.id)).toEqual(list.map((s) => s.id));
    t.api.personalConfigs.mockRejectedValue(new Error('404'));
    expect(await t.session.servers()).toHaveLength(2);
    await t.session.logout();
    expect(t.vault.imports).toEqual([]);
  });

  it('never switches a failed direct config to our gateway by default', async () => {
    const t = setup();
    const gateway = { id: 'sg-gateway', country_code: 'SG', status: 'online', capacity: {} };
    t.api.listServers.mockResolvedValue([gateway]);
    t.api.personalConfigs.mockResolvedValue([{ name: 'a.conf', text: proton() }]);
    const [direct] = await t.session.servers();
    const connect = vi.spyOn(t.controller, 'connect');
    fetchEgressIp.mockResolvedValue(null);
    const state = await t.session.connect(direct.id);
    expect(connect.mock.calls.map(([id]) => id)).toEqual([direct.id]);
    expect(state.error?.code).toBe('no_data');
    expect(t.api.vpnConnect).not.toHaveBeenCalled();
  });

  it('falls back to our gateway in the same country only when the user turned that on', async () => {
    const t = setup();
    t.vault.settings.directFallback = true;
    const gateway = { id: 'sg-gateway', country_code: 'SG', status: 'online', capacity: {} };
    t.api.listServers.mockResolvedValue([{ ...gateway, id: 'us', country_code: 'US' }, gateway]);
    t.api.personalConfigs.mockResolvedValue([{ name: 'a.conf', text: proton() }]);
    const [direct] = await t.session.servers();
    const connect = vi.spyOn(t.controller, 'connect');
    fetchEgressIp.mockResolvedValue(null);
    await t.session.connect(direct.id);
    expect(connect.mock.calls.map(([id]) => id)).toEqual([direct.id, 'sg-gateway']);
  });
});
