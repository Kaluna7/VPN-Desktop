import { ipcMain, type BrowserWindow, type IpcMainInvokeEvent } from 'electron';
import { hostname } from 'node:os';
import { DEFAULT_SETTINGS, type ServerInfo, type SessionInfo, type Settings, type TunnelSnapshot, type UserInfo } from '../../shared/types';
import { apiPlatform } from '../../shared/platform';
import { ApiError } from '../api/client';
import type { ApiClient, ServerRow } from '../api/client';
import type { Vault } from '../security/vault';
import type { TunnelController } from '../tunnel/controller';
import { generateKeypair } from '../wg/keys';
import { pingHost } from '../net/probe';
import { loginSchema, registerSchema, serverIdSchema, settingsPatchSchema } from './schemas';

export interface IpcContext {
  api: ApiClient;
  vault: Vault;
  controller: TunnelController;
  isTrustedSender: (event: IpcMainInvokeEvent) => boolean;
  broadcast: (channel: string, payload: unknown) => void;
}

function toServerInfo(row: ServerRow, ping: number | null): ServerInfo {
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    countryCode: row.country_code,
    city: row.city,
    status: row.status,
    loadPercent: row.load_percent,
    latencyMs: row.latency_ms,
    capacity: { maxPeers: row.capacity.max_peers, activePeers: row.capacity.active_peers },
    lastHealthAt: row.last_health_at,
    clientPingMs: ping,
  };
}

/** True only when the API answered and refused the stored credentials. */
function sessionRejected(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 401 || error.status === 403);
}

export class SessionManager {
  private user: UserInfo | null = null;
  private serverRows: ServerRow[] = [];
  private pings = new Map<string, number | null>();

  constructor(private readonly ctx: IpcContext) {}

  private restoreTask: Promise<SessionInfo> | null = null;

  /** Restores the stored session once; callers arriving mid-flight wait for it. */
  restore(): Promise<SessionInfo> {
    this.restoreTask ??= this.runRestore();
    return this.restoreTask;
  }

  /**
   * Session info after the startup restore has settled. The window asks for its
   * session while the restore is still talking to the API, so answering before
   * it finishes would show the sign-in screen to a signed-in user.
   */
  async ready(): Promise<SessionInfo> {
    if (this.restoreTask) await this.restoreTask;
    return this.info();
  }

  private async runRestore(): Promise<SessionInfo> {
    const tokens = this.ctx.vault.tokens;
    if (!tokens) return this.info();
    try {
      this.serverRows = await this.ctx.api.listServers();
      this.user = this.ctx.api.userInfo();
    } catch (error) {
      if (sessionRejected(error)) {
        this.user = null;
        this.ctx.vault.clearSession();
        return this.info();
      }
      // The API is unreachable or slow, not the credentials: keep the session
      // so a restart during an outage does not sign the user out.
      this.user = this.ctx.api.userInfo();
      return this.info();
    }
    if (!this.user) {
      this.ctx.vault.clearSession();
      return this.info();
    }
    try {
      // A previous run may have signed in but failed before this device was
      // registered; finish that here instead of leaving a broken session.
      await this.ensureDevice();
    } catch {
      this.ctx.vault.clearSession();
      this.user = null;
    }
    return this.info();
  }

  info(): SessionInfo {
    return {
      authenticated: Boolean(this.user && this.ctx.vault.tokens),
      user: this.user,
      apiUrl: this.ctx.api.baseUrl,
      email: this.ctx.vault.email ?? null,
    };
  }

  async register(email: string, password: string, displayName: string): Promise<SessionInfo> {
    this.user = await this.ctx.api.register(email, password, displayName);
    await this.ensureDevice();
    await this.refreshServers();
    return this.info();
  }

  async login(email: string, password: string): Promise<SessionInfo> {
    const existing = this.ctx.vault.device;
    const devicePayload = existing?.publicKey
      ? { name: existing.name || hostname(), platform: apiPlatform(process.platform), public_key: existing.publicKey }
      : undefined;
    this.user = await this.ctx.api.login(email, password, devicePayload);
    await this.ensureDevice();
    await this.refreshServers();
    return this.info();
  }

  async logout(): Promise<void> {
    await this.ctx.controller.disconnect();
    const device = this.ctx.vault.device;
    if (device) {
      try {
        await this.ctx.api.deleteDevice(device.id);
      } catch {
        // Even if the server cannot be told, local credentials are removed.
      }
    }
    this.ctx.vault.clearSession();
    this.ctx.vault.setDevice(undefined);
    this.user = null;
    this.serverRows = [];
    this.pings.clear();
    this.ctx.broadcast('vpn:servers-changed', [] as ServerInfo[]);
  }

  /** Creates the device keypair once and registers its public half. */
  private async ensureDevice(): Promise<void> {
    const stored = this.ctx.vault.device;
    if (stored && stored.publicKey && stored.privateKey && stored.id && stored.token) {
      // The vault outlives accounts and deployments, so a stored device can
      // belong to a previous user or an earlier server. Only the API knows:
      // an unknown device makes every VPN call answer "device not found".
      if (await this.deviceIsRegistered(stored.id)) return;
    }
    const keys = generateKeypair();
    const created = await this.ctx.api.createDevice(hostname() || 'This device', apiPlatform(process.platform), keys.publicKey);
    this.ctx.vault.setDevice({
      id: created.id,
      token: created.token,
      name: hostname() || 'This device',
      publicKey: keys.publicKey,
      privateKey: keys.privateKey,
    });
  }

  /** True when the signed-in account still owns that device on this server. */
  private async deviceIsRegistered(deviceId: string): Promise<boolean> {
    try {
      const devices = await this.ctx.api.listDevices();
      return devices.some((device) => device.id === deviceId);
    } catch {
      // The check is not the operation: an unreachable API must not sign the
      // session out. A stale id then fails at connect, where the error is shown.
      return true;
    }
  }

  async refreshServers(): Promise<ServerInfo[]> {
    this.serverRows = await this.ctx.api.listServers();
    const list = this.serverRows.map((row) => toServerInfo(row, this.pings.get(row.id) ?? null));
    this.ctx.broadcast('vpn:servers-changed', list);
    return list;
  }

  async servers(): Promise<ServerInfo[]> {
    if (!this.ctx.vault.tokens) return [];
    return this.refreshServers();
  }

  async measurePing(serverId: string): Promise<number | null> {
    let row = this.serverRows.find((s) => s.id === serverId);
    if (!row) {
      await this.refreshServers();
      row = this.serverRows.find((s) => s.id === serverId);
    }
    if (!row) return null;
    const ping = await pingHost(row.endpoint);
    this.pings.set(serverId, ping);
    this.ctx.broadcast('vpn:servers-changed', this.serverRows.map((r) => toServerInfo(r, this.pings.get(r.id) ?? null)));
    return ping;
  }

  settings(): Settings {
    return { ...DEFAULT_SETTINGS, ...this.ctx.vault.settings };
  }

  updateSettings(patch: Partial<Settings>): Settings {
    const next = { ...this.settings(), ...patch };
    this.ctx.vault.setSettings(next);
    return next;
  }

  connect(serverId: string): Promise<TunnelSnapshot> {
    return this.ctx.controller.connect(serverId);
  }

  disconnect(): Promise<TunnelSnapshot> {
    return this.ctx.controller.disconnect();
  }
}

export function registerIpc(ctx: IpcContext, session: SessionManager): void {
  const handle = <T>(channel: string, fn: (event: IpcMainInvokeEvent, payload: unknown) => Promise<T> | T): void => {
    ipcMain.handle(channel, async (event, payload) => {
      if (!ctx.isTrustedSender(event)) throw new Error('Rejected a request from an untrusted frame.');
      return fn(event, payload);
    });
  };

  handle('vpn:state', () => ctx.controller.getState());
  handle('vpn:connect', (_e, payload) => session.connect(serverIdSchema.parse(payload).serverId));
  handle('vpn:disconnect', () => session.disconnect());
  handle('vpn:dismissError', () => ctx.controller.dismissError());
  handle('vpn:servers', () => session.servers());
  handle('vpn:ping', (_e, payload) => session.measurePing(serverIdSchema.parse(payload).serverId));

  handle('auth:session', () => session.ready());
  handle('auth:login', async (_e, payload) => {
    const input = loginSchema.parse(payload);
    return session.login(input.email, input.password);
  });
  handle('auth:register', async (_e, payload) => {
    const input = registerSchema.parse(payload);
    return session.register(input.email, input.password, input.displayName);
  });
  handle('auth:logout', () => session.logout());

  handle('settings:get', () => session.settings());
  handle('settings:update', (_e, payload) => session.updateSettings(settingsPatchSchema.parse(payload)));
}

export function sendToWindow(window: BrowserWindow | null, channel: string, payload: unknown): void {
  if (!window || window.isDestroyed()) return;
  window.webContents.send(channel, payload);
}
