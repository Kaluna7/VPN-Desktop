// Shared contract between Electron main/preload and the renderer.

export type TunnelStatus =
  | 'disconnected'
  | 'provisioning'
  | 'starting'
  | 'handshake_wait'
  | 'connected'
  | 'reconnecting'
  | 'disconnecting'
  | 'error';

export interface TunnelError {
  code: string;
  message: string;
}

export interface TunnelSnapshot {
  status: TunnelStatus;
  /** True while the app wants a tunnel up (kill switch stays armed until cleared). */
  desired: boolean;
  killSwitchArmed: boolean;
  serverId: string | null;
  serverName: string | null;
  /** ISO timestamp set only after the tunnel was verified end to end. */
  connectedAt: string | null;
  /** Verified egress IP, probed through the tunnel. */
  publicIp: string | null;
  latencyMs: number | null;
  downloadBps: number | null;
  uploadBps: number | null;
  lastHandshakeAt: string | null;
  error: TunnelError | null;
  attempt: number;
  /** True when the helper runs its development dataplane: nothing is tunnelled. */
  simulated: boolean;
  verified: {
    handshake: boolean;
    egress: boolean;
    dns: boolean;
    killSwitch: boolean;
  } | null;
}

export interface ServerInfo {
  id: string;
  slug: string;
  name: string;
  countryCode: string;
  city: string;
  status: 'online' | 'degraded' | 'offline' | 'maintenance';
  loadPercent: number;
  latencyMs: number | null;
  capacity: { maxPeers: number; activePeers: number };
  lastHealthAt: string | null;
  /** Ping measured by the desktop client, not the backend. */
  clientPingMs: number | null;
  /** A config imported on this computer: connects without an Aegis gateway. */
  imported: boolean;
  /** False for a config that came with the account. */
  removable: boolean;
}

export interface UserInfo {
  id: string;
  email: string;
  displayName: string;
  role: 'user' | 'admin';
}

export interface SessionInfo {
  authenticated: boolean;
  user: UserInfo | null;
  apiUrl: string;
  email: string | null;
}

export interface Settings {
  killSwitch: boolean;
  autoReconnect: boolean;
  dnsLeakProtection: boolean;
  ipv6Block: boolean;
  /**
   * When a direct config (for example Proton) fails, try our own gateway in
   * the same country instead. Off by default: the user picked that server, so
   * a failure is shown rather than silently connecting somewhere else.
   */
  directFallback: boolean;
  preferredServerId: string | null;
}

export interface Credentials {
  email: string;
  password: string;
}

export interface RegisterInput extends Credentials {
  displayName: string;
}

export interface BridgeResult<T> {
  ok: boolean;
  value?: T;
  error?: TunnelError;
}

export const EMPTY_TUNNEL: TunnelSnapshot = {
  status: 'disconnected',
  desired: false,
  killSwitchArmed: false,
  serverId: null,
  serverName: null,
  connectedAt: null,
  publicIp: null,
  latencyMs: null,
  downloadBps: null,
  uploadBps: null,
  lastHandshakeAt: null,
  error: null,
  attempt: 0,
  simulated: false,
  verified: null,
};

export const DEFAULT_SETTINGS: Settings = {
  killSwitch: true,
  autoReconnect: true,
  dnsLeakProtection: true,
  ipv6Block: true,
  directFallback: false,
  preferredServerId: null,
};

export interface VpnBridge {
  platform: string;
  getTunnelState(): Promise<TunnelSnapshot>;
  connect(serverId: string): Promise<TunnelSnapshot>;
  disconnect(): Promise<TunnelSnapshot>;
  dismissError(): Promise<TunnelSnapshot>;
  listServers(): Promise<ServerInfo[]>;
  measurePing(serverId: string): Promise<number | null>;
  /** Asks for a .conf file; null when the user closed the dialog. */
  importConfig(): Promise<ServerInfo | null>;
  removeImported(serverId: string): Promise<void>;
  getSession(): Promise<SessionInfo>;
  login(input: Credentials): Promise<SessionInfo>;
  register(input: RegisterInput): Promise<SessionInfo>;
  logout(): Promise<void>;
  getSettings(): Promise<Settings>;
  updateSettings(patch: Partial<Settings>): Promise<Settings>;
  onTunnelState(listener: (snapshot: TunnelSnapshot) => void): () => void;
  onServers(listener: (servers: ServerInfo[]) => void): () => void;
}
