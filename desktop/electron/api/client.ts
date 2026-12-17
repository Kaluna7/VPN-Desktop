import type { Vault } from '../security/vault';
import type { UserInfo } from '../../shared/types';

export class ApiError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

export interface AuthResponse {
  user: { id: string; email: string; display_name: string; role: 'user' | 'admin' };
  access_token: string;
  refresh_token: string;
  expires_in: number;
  device_id?: string;
  device_token?: string;
}

export interface ServerRow {
  id: string;
  slug: string;
  name: string;
  country_code: string;
  city: string;
  endpoint: string;
  port: number;
  status: 'online' | 'degraded' | 'offline' | 'maintenance';
  load_percent: number;
  latency_ms: number | null;
  capacity: { max_peers: number; active_peers: number };
  last_health_at: string | null;
}

export interface ConfigEnvelope {
  address: string;
  dns: string[];
  mtu: number;
  peer_public_key: string;
  preshared_key: string;
  endpoint: string;
  allowed_ips: string[];
  persistent_keepalive: number;
}

export interface ConnectResponse {
  session_id: string;
  server: {
    id: string;
    name: string;
    country_code: string;
    city: string;
    endpoint: string;
    port: number;
    /** HTTPS relay next to the gateway; absent means the API relays. */
    relay_url?: string;
  };
  config: ConfigEnvelope;
  egress_ip: string;
  convergence_urls: string[];
}

interface ErrorEnvelope {
  error?: { code?: string; message?: string };
}

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

function validateBaseUrl(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error('AEGIS_API_URL is not a valid URL');
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && LOCAL_HOSTS.has(url.hostname))) {
    throw new Error('AEGIS_API_URL must use https (plain http is allowed only for localhost)');
  }
  return url.toString().replace(/\/+$/, '');
}

export class ApiClient {
  readonly baseUrl: string;

  constructor(
    rawBaseUrl: string,
    private readonly vault: Vault,
  ) {
    this.baseUrl = validateBaseUrl(rawBaseUrl);
  }

  userInfo(): UserInfo | null {
    return this.vault.user ?? null;
  }

  private async raw(
    method: string,
    path: string,
    body: unknown,
    headers: Record<string, string>,
    timeoutMs = 20_000,
  ): Promise<{ status: number; json: unknown }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers: { 'Content-Type': 'application/json', ...headers },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: controller.signal,
      });
      const text = await res.text();
      let json: unknown = undefined;
      if (text) {
        try {
          json = JSON.parse(text);
        } catch {
          throw new ApiError('bad_response', 'The server sent a response we could not read.', res.status);
        }
      }
      if (!res.ok) {
        const env = (json ?? {}) as ErrorEnvelope;
        throw new ApiError(env.error?.code ?? 'request_failed', env.error?.message ?? `Request failed (HTTP ${res.status}).`, res.status);
      }
      return { status: res.status, json };
    } catch (error) {
      if (error instanceof ApiError) throw error;
      if (error instanceof Error && error.name === 'AbortError') {
        throw new ApiError('timeout', 'The server did not respond in time.', 0);
      }
      throw new ApiError('network_error', 'Could not reach the Aegis VPN service. Check your connection.', 0);
    } finally {
      clearTimeout(timer);
    }
  }

  private applyAuth(res: AuthResponse): void {
    this.vault.setTokens({
      accessToken: res.access_token,
      refreshToken: res.refresh_token,
      expiresAt: Date.now() + res.expires_in * 1000,
    });
    if (res.device_id && res.device_token) {
      const existing = this.vault.device;
      this.vault.setDevice({
        id: res.device_id,
        token: res.device_token,
        name: existing?.name ?? 'This device',
        publicKey: existing?.publicKey ?? '',
        privateKey: existing?.privateKey ?? null,
      });
    }
    this.vault.setEmail(res.user.email);
    this.vault.setUser({
      id: res.user.id,
      email: res.user.email,
      displayName: res.user.display_name,
      role: res.user.role,
    });
  }

  async register(email: string, password: string, displayName: string): Promise<UserInfo> {
    const { json } = await this.raw('POST', '/auth/register', { email, password, display_name: displayName }, {});
    this.applyAuth(json as AuthResponse);
    return this.vault.user as UserInfo;
  }

  async login(email: string, password: string, device?: { name: string; platform: string; public_key: string }): Promise<UserInfo> {
    const { json } = await this.raw('POST', '/auth/login', { email, password, device }, {});
    this.applyAuth(json as AuthResponse);
    return this.vault.user as UserInfo;
  }

  private async refreshTokens(): Promise<void> {
    const tokens = this.vault.tokens;
    if (!tokens) throw new ApiError('unauthorized', 'Sign in to continue.', 401);
    const { json } = await this.raw('POST', '/auth/refresh', { refresh_token: tokens.refreshToken }, {});
    this.applyAuth(json as AuthResponse);
  }

  private async authed(
    method: string,
    path: string,
    body?: unknown,
    extraHeaders: Record<string, string> = {},
  ): Promise<unknown> {
    const tokens = this.vault.tokens;
    if (!tokens) throw new ApiError('unauthorized', 'Sign in to continue.', 401);
    if (tokens.expiresAt - Date.now() < 30_000) {
      await this.refreshTokens();
    }
    const send = async () => {
      const current = this.vault.tokens;
      if (!current) throw new ApiError('unauthorized', 'Sign in to continue.', 401);
      return this.raw(method, path, body, { Authorization: `Bearer ${current.accessToken}`, ...extraHeaders });
    };
    try {
      return (await send()).json;
    } catch (error) {
      if (error instanceof ApiError && error.status === 401 && error.code !== 'device_revoked') {
        await this.refreshTokens();
        return (await send()).json;
      }
      throw error;
    }
  }

  async listServers(): Promise<ServerRow[]> {
    const json = (await this.authed('GET', '/servers')) as { servers?: ServerRow[] };
    return json.servers ?? [];
  }

  /** WireGuard configs the operator stored for this account. */
  async personalConfigs(): Promise<{ name: string; text: string }[]> {
    const json = (await this.authed('GET', '/configs')) as { configs?: { name: string; text: string }[] };
    return json.configs ?? [];
  }

  async listDevices(): Promise<{ id: string }[]> {
    const json = (await this.authed('GET', '/devices')) as { devices?: { id: string }[] };
    return json.devices ?? [];
  }

  async createDevice(name: string, platform: string, publicKey: string): Promise<{ id: string; token: string }> {
    const json = (await this.authed('POST', '/devices', { name, platform, public_key: publicKey })) as {
      device?: { id: string };
      device_token?: string;
    };
    if (!json.device?.id || !json.device_token) {
      throw new ApiError('bad_response', 'The server did not return a device credential.', 200);
    }
    return { id: json.device.id, token: json.device_token };
  }

  async deleteDevice(deviceId: string): Promise<void> {
    await this.authed('DELETE', `/devices/${encodeURIComponent(deviceId)}`);
  }

  private deviceHeaders(): Record<string, string> {
    const device = this.vault.device;
    if (!device) throw new ApiError('no_device', 'This device is not registered yet.', 400);
    return { 'X-Device-Token': device.token };
  }

  async vpnConnect(deviceId: string, serverId: string): Promise<ConnectResponse> {
    const json = await this.sendWithDevice('POST', '/vpn/connect', { device_id: deviceId, server_id: serverId });
    return json as ConnectResponse;
  }

  async vpnDisconnect(deviceId: string, sessionId: string): Promise<void> {
    await this.sendWithDevice('POST', '/vpn/disconnect', { device_id: deviceId, session_id: sessionId });
  }

  /**
   * Where the HTTPS relay for this device is and the credentials to open it.
   * relayBase is the gateway's own relay when it has one; otherwise the API's.
   */
  async relayAccess(deviceId: string, relayBase?: string): Promise<{ url: string; accessToken: string; deviceToken: string }> {
    const current = this.vault.tokens;
    if (current && current.expiresAt - Date.now() < 30_000) await this.refreshTokens();
    const tokens = this.vault.tokens;
    const device = this.vault.device;
    if (!tokens || !device) throw new ApiError('unauthorized', 'Sign in to continue.', 401);
    return {
      url: relayBase
        ? `${relayBase.replace(/\/+$/, '')}/${encodeURIComponent(deviceId)}`
        : `${this.baseUrl}/vpn/relay/${encodeURIComponent(deviceId)}`,
      accessToken: tokens.accessToken,
      deviceToken: device.token,
    };
  }

  async vpnConfig(deviceId: string): Promise<ConnectResponse> {
    const json = await this.sendWithDevice('GET', `/vpn/config/${encodeURIComponent(deviceId)}`, undefined);
    return json as ConnectResponse;
  }

  private async sendWithDevice(method: string, path: string, body?: unknown): Promise<unknown> {
    // Same refresh-and-retry path as the plain authenticated calls: a VPN call
    // made with an expired access token must recover, not fail the connect.
    return this.authed(method, path, body, this.deviceHeaders());
  }
}
