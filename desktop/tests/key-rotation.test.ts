import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '../electron/api/client';
import type { Vault } from '../electron/security/vault';
import type { StoredDevice } from '../electron/security/vault';
import { TunnelController } from '../electron/tunnel/controller';

const SERVER_ID = '8392e816-e9ab-43ab-8b9b-18709fe20f12';
const OLD_DEVICE: StoredDevice = {
  id: '11111111-1111-4111-8111-111111111111',
  token: 'old-token',
  name: 'PC',
  publicKey: 'old-pub',
  privateKey: 'old-priv',
};
const NEW_DEVICE = { id: '22222222-2222-4222-8222-222222222222', token: 'fresh-token' };

class FakeVault {
  imports = [];
  device = OLD_DEVICE;
  settings = { killSwitch: false, ipv6Block: false };
  setDevice(next: StoredDevice): void {
    this.device = next;
  }
}

function build(connect: ReturnType<typeof vi.fn>, createDevice: ReturnType<typeof vi.fn>) {
  const vault = new FakeVault();
  const api = { vpnConnect: connect, createDevice, vpnDisconnect: vi.fn(async () => undefined) };
  const helper = {
    ping: vi.fn(async () => ({ dev: false })),
    removeTunnel: vi.fn(async () => undefined),
    disarmKillSwitch: vi.fn(async () => undefined),
  };
  const controller = new TunnelController(
    api as never,
    vault as unknown as Vault,
    helper as never,
    () => undefined,
  );
  return { vault, controller };
}

describe('device key rotation on connect', () => {
  it('registers a fresh keypair and retries when the server says another account owns the key', async () => {
    const connect = vi
      .fn()
      .mockRejectedValueOnce(new ApiError('device_key_in_use', 'key belongs to another account', 409))
      .mockRejectedValueOnce(new Error('network down'));
    const createDevice = vi.fn(async () => NEW_DEVICE);
    const { vault, controller } = build(connect, createDevice);

    const state = await controller.connect(SERVER_ID);

    expect(createDevice).toHaveBeenCalledOnce();
    expect(vault.device.id).toBe(NEW_DEVICE.id);
    expect(vault.device.token).toBe(NEW_DEVICE.token);
    expect(vault.device.privateKey).not.toBe(OLD_DEVICE.privateKey);
    expect(connect).toHaveBeenNthCalledWith(2, NEW_DEVICE.id, SERVER_ID);
    expect(state.status).toBe('error');
    expect(state.error?.message).toBe('network down');
  });

  it('surfaces the registration failure instead of looping', async () => {
    const connect = vi
      .fn()
      .mockRejectedValue(new ApiError('device_key_in_use', 'key belongs to another account', 409));
    const createDevice = vi.fn(async () => {
      throw new ApiError('register_failed', 'the service is unavailable', 503);
    });
    const { vault, controller } = build(connect, createDevice);

    const state = await controller.connect(SERVER_ID);

    expect(connect).toHaveBeenCalledOnce();
    expect(vault.device.id).toBe(OLD_DEVICE.id);
    expect(state.status).toBe('error');
    expect(state.error?.message).toBe('the service is unavailable');
  });

  it('does not rotate the key for unrelated failures', async () => {
    const connect = vi
      .fn()
      .mockRejectedValue(new ApiError('gateway_unavailable', 'gateway offline', 503));
    const createDevice = vi.fn(async () => NEW_DEVICE);
    const { vault, controller } = build(connect, createDevice);

    const state = await controller.connect(SERVER_ID);

    expect(createDevice).not.toHaveBeenCalled();
    expect(vault.device.id).toBe(OLD_DEVICE.id);
    expect(state.error?.message).toBe('gateway offline');
  });
});
