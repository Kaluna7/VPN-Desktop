import { describe, expect, it } from 'vitest';
import type { ApiClient } from '../electron/api/client';
import type { Vault } from '../electron/security/vault';
import { TunnelController } from '../electron/tunnel/controller';
import { HelperError, type HelperClient } from '../electron/wg/helper';
import { installBundledHelper } from '../electron/wg/install';

function setup(firstPing: () => { version: number; armed: boolean }, repair?: () => Promise<void>) {
  let pings = 0;
  let apiCalls = 0;
  const helper = {
    ping: async () => (pings++ === 0 ? firstPing() : { version: 4, armed: false }),
    removeTunnel: async () => undefined,
    disarmKillSwitch: async () => undefined,
  } as unknown as HelperClient;
  const api = {
    vpnConnect: async () => {
      apiCalls += 1;
      throw new Error('stop here');
    },
  } as unknown as ApiClient;
  const vault = {
    imports: [],
    device: { id: 'device-1', privateKey: 'key' },
    settings: { killSwitch: false, ipv6Block: false, autoReconnect: false },
  } as unknown as Vault;
  return { controller: new TunnelController(api, vault, helper, () => undefined, repair), apiCalls: () => apiCalls };
}

const missing = () => {
  throw new HelperError('helper_unavailable', 'not running');
};

describe('helper self-repair', () => {
  it('installs a missing helper and carries on connecting', async () => {
    let installs = 0;
    const t = setup(missing, async () => void (installs += 1));
    await t.controller.connect('server-1');
    expect(installs).toBe(1);
    expect(t.apiCalls()).toBe(1);
  });

  it('replaces a helper older than this app', async () => {
    let installs = 0;
    const t = setup(() => ({ version: 1, armed: false }), async () => void (installs += 1));
    await t.controller.connect('server-1');
    expect(installs).toBe(1);
    expect(t.apiCalls()).toBe(1);
  });

  it('reports the missing helper where it cannot be installed', async () => {
    const t = setup(missing);
    const state = await t.controller.connect('server-1');
    expect(state.error?.code).toBe('helper_unavailable');
    expect(t.apiCalls()).toBe(0);
  });

  it('stops with the reason when the install fails', async () => {
    const t = setup(missing, async () => {
      throw new HelperError('helper_install_cancelled', 'cancelled');
    });
    const state = await t.controller.connect('server-1');
    expect(state.error?.code).toBe('helper_install_cancelled');
    expect(t.apiCalls()).toBe(0);
  });
});

describe('installBundledHelper', () => {
  it('passes the script path as an argument, never inside the AppleScript', async () => {
    let seen: string[] = [];
    await installBundledHelper('/Apps/x"; INJECTED', async (_file, args) => void (seen = args));
    const script = seen[seen.length - 2];
    expect(script).toContain('install-helper.sh');
    expect(seen.slice(0, -2).join(' ')).not.toContain('INJECTED');
  });

  it('tells a cancelled password prompt from a failed install', async () => {
    const failing = (message: string) => installBundledHelper('/r', async () => Promise.reject(new Error(message)));
    await expect(failing('execution error: User canceled. (-128)')).rejects.toMatchObject({ code: 'helper_install_cancelled' });
    await expect(failing('load LaunchDaemon: exit status 5')).rejects.toMatchObject({ code: 'helper_install_failed' });
  });
});
