import {
  DEFAULT_SETTINGS,
  EMPTY_TUNNEL,
  type Credentials,
  type RegisterInput,
  type SessionInfo,
  type Settings,
  type VpnBridge,
} from '@shared/types';

declare global {
  interface Window {
    vpn?: VpnBridge;
  }
}

export class BridgeError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'BridgeError';
    this.code = code;
  }
}

const UNAVAILABLE_MESSAGE = 'The desktop bridge is not available. Open Aegis VPN in the desktop app.';

/** Used only when the renderer runs outside Electron (plain browser preview). */
const unavailableBridge: VpnBridge = {
  platform: 'browser',
  getTunnelState: async () => EMPTY_TUNNEL,
  connect: async () => {
    throw new BridgeError('bridge_unavailable', UNAVAILABLE_MESSAGE);
  },
  disconnect: async () => {
    throw new BridgeError('bridge_unavailable', UNAVAILABLE_MESSAGE);
  },
  dismissError: async () => EMPTY_TUNNEL,
  listServers: async () => [],
  measurePing: async () => null,
  importConfig: async () => {
    throw new BridgeError('bridge_unavailable', UNAVAILABLE_MESSAGE);
  },
  removeImported: async () => {
    throw new BridgeError('bridge_unavailable', UNAVAILABLE_MESSAGE);
  },
  getSession: async (): Promise<SessionInfo> => ({
    authenticated: false,
    user: null,
    apiUrl: '',
    email: null,
  }),
  login: async (_input: Credentials) => {
    throw new BridgeError('bridge_unavailable', UNAVAILABLE_MESSAGE);
  },
  register: async (_input: RegisterInput) => {
    throw new BridgeError('bridge_unavailable', UNAVAILABLE_MESSAGE);
  },
  logout: async () => {
    throw new BridgeError('bridge_unavailable', UNAVAILABLE_MESSAGE);
  },
  getSettings: async (): Promise<Settings> => DEFAULT_SETTINGS,
  updateSettings: async () => {
    throw new BridgeError('bridge_unavailable', UNAVAILABLE_MESSAGE);
  },
  onTunnelState: () => () => {},
  onServers: () => () => {},
};

export function bridge(): VpnBridge {
  return window.vpn ?? unavailableBridge;
}

export const bridgeAvailable = typeof window !== 'undefined' && Boolean(window.vpn);

// Electron wraps errors thrown in the main process as
// "Error invoking remote method 'vpn:connect': Error: <message>".
const IPC_PREFIX = /^Error invoking remote method '[^']+': (?:[A-Za-z]*Error: )?/;

export function describeError(error: unknown): string {
  const raw =
    error instanceof BridgeError || error instanceof Error
      ? error.message
      : typeof error === 'string'
        ? error
        : 'Unexpected error';
  return raw.replace(IPC_PREFIX, '');
}
