import { contextBridge, ipcRenderer } from 'electron';
import type {
  Credentials,
  RegisterInput,
  ServerInfo,
  SessionInfo,
  Settings,
  TunnelSnapshot,
  VpnBridge,
} from '../shared/types';

/** Strips Electron's IPC wrapper so the renderer sees the real message. */
function cleanIpcMessage(raw: string): string {
  let text = raw;
  if (text.startsWith('Error invoking remote method ')) {
    const idx = text.indexOf('Error: ');
    text = idx >= 0 ? text.slice(idx) : text;
  }
  if (text.startsWith('Error: ')) text = text.slice(7);
  return text;
}

async function invoke<T>(channel: string, payload?: unknown): Promise<T> {
  try {
    return (await ipcRenderer.invoke(channel, payload)) as T;
  } catch (error) {
    const raw = error instanceof Error ? error.message : String(error);
    throw new Error(cleanIpcMessage(raw));
  }
}

const api: VpnBridge = {
  platform: process.platform,
  getTunnelState: () => invoke<TunnelSnapshot>('vpn:state'),
  connect: (serverId: string) => invoke<TunnelSnapshot>('vpn:connect', { serverId }),
  disconnect: () => invoke<TunnelSnapshot>('vpn:disconnect'),
  dismissError: () => invoke<TunnelSnapshot>('vpn:dismissError'),
  listServers: () => invoke<ServerInfo[]>('vpn:servers'),
  measurePing: (serverId: string) => invoke<number | null>('vpn:ping', { serverId }),
  importConfig: () => invoke<ServerInfo | null>('vpn:import'),
  removeImported: (serverId: string) => invoke<void>('vpn:removeImported', { serverId }),
  getSession: () => invoke<SessionInfo>('auth:session'),
  login: (input: Credentials) => invoke<SessionInfo>('auth:login', input),
  register: (input: RegisterInput) => invoke<SessionInfo>('auth:register', input),
  logout: () => invoke<void>('auth:logout'),
  getSettings: () => invoke<Settings>('settings:get'),
  updateSettings: (patch: Partial<Settings>) => invoke<Settings>('settings:update', patch),
  onTunnelState: (listener: (snapshot: TunnelSnapshot) => void) => {
    const handler = (_event: Electron.IpcRendererEvent, snapshot: TunnelSnapshot) => listener(snapshot);
    ipcRenderer.on('vpn:state-changed', handler);
    return () => ipcRenderer.removeListener('vpn:state-changed', handler);
  },
  onServers: (listener: (servers: ServerInfo[]) => void) => {
    const handler = (_event: Electron.IpcRendererEvent, servers: ServerInfo[]) => listener(servers);
    ipcRenderer.on('vpn:servers-changed', handler);
    return () => ipcRenderer.removeListener('vpn:servers-changed', handler);
  },
};

contextBridge.exposeInMainWorld('vpn', api);
