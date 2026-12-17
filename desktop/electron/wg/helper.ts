import net from 'node:net';
import crypto from 'node:crypto';

const BS = String.fromCharCode(92);
// Windows uses a named pipe, macOS a unix socket of the same protocol.
const HELPER_PATH =
  process.platform === 'darwin' ? '/var/run/aegis-vpn-helper.sock' : `${BS}${BS}.${BS}pipe${BS}aegis-vpn-helper`;

export interface HelperPeer {
  public_key: string;
  endpoint: string;
  latest_handshake: number;
  rx_bytes: number;
  tx_bytes: number;
}

export interface HelperStatus {
  present: boolean;
  name: string;
  listen_port: number;
  peers: HelperPeer[] | null;
}

export interface KillSwitchArmParams {
  endpoint_ip: string;
  endpoint_port: number;
  tunnel_name: string;
  /** TCP port of the HTTPS relay on endpoint_ip, when the tunnel uses one. */
  relay_port?: number;
  /** The control plane, reachable over HTTPS while armed (macOS helper 6+). */
  control_ip?: string;
  control_port?: number;
}

/** The HTTPS relay a tunnel runs through; the helper connects to it itself. */
export interface RelayTarget {
  url: string;
  ip: string;
  access_token: string;
  device_token: string;
}

export interface HelperPong {
  version: number;
  armed: boolean;
  dev?: boolean;
  relay?: boolean;
}

export class HelperError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

interface RawResponse {
  id: string;
  ok: boolean;
  result?: unknown;
  error?: string;
}

/**
 * Speaks to the privileged helper service over its restricted named pipe.
 * The helper accepts a fixed operation list; nothing here can run a command.
 */
export class HelperClient {
  constructor(private readonly timeoutMs = 60_000) {}

  private call<T>(op: string, params: object = {}): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const id = crypto.randomUUID();
      const socket = net.connect(HELPER_PATH);
      let buffer = '';
      let settled = false;
      const settle = (fn: () => void) => {
        if (settled) return;
        settled = true;
        socket.destroy();
        fn();
      };
      socket.setTimeout(this.timeoutMs);
      socket.on('connect', () => {
        socket.write(JSON.stringify({ id, op, params }) + String.fromCharCode(10));
      });
      socket.on('data', (chunk) => {
        buffer += chunk.toString('utf8');
        const nl = buffer.indexOf(String.fromCharCode(10));
        if (nl < 0) return;
        let parsed: RawResponse;
        try {
          parsed = JSON.parse(buffer.slice(0, nl)) as RawResponse;
        } catch {
          settle(() => reject(new HelperError('helper_protocol', 'The VPN helper sent an unreadable reply.')));
          return;
        }
        if (parsed.id !== id) {
          settle(() => reject(new HelperError('helper_protocol', 'The VPN helper replied to a different request.')));
          return;
        }
        if (!parsed.ok) {
          const message = parsed.error ?? 'The VPN helper refused the operation.';
          const code = /WireGuard for Windows is not installed|wireguard-go is not installed/.test(message)
            ? 'wireguard_missing'
            : 'helper_error';
          settle(() => reject(new HelperError(code, message)));
          return;
        }
        settle(() => resolve(parsed.result as T));
      });
      socket.on('timeout', () => {
        settle(() => reject(new HelperError('helper_timeout', 'The VPN helper did not answer in time.')));
      });
      socket.on('error', (err: NodeJS.ErrnoException) => {
        if (err.code === 'ENOENT' || err.code === 'ECONNREFUSED') {
          settle(() =>
            reject(
              new HelperError(
                'helper_unavailable',
                'The Aegis VPN Helper service is not running. Reinstall Aegis VPN as administrator to restore it.',
              ),
            ),
          );
          return;
        }
        settle(() => reject(new HelperError('helper_error', `VPN helper connection failed: ${err.message}`)));
      });
      socket.on('close', () => {
        if (!settled) {
          settle(() => reject(new HelperError('helper_closed', 'The VPN helper closed the connection.')));
        }
      });
    });
  }

  async ping(): Promise<HelperPong> {
    return this.call<HelperPong>('ping');
  }

  async installTunnel(name: string, config: string, relay?: RelayTarget): Promise<void> {
    await this.call<{ installed: boolean }>('tunnel.install', { name, config, relay });
  }

  /** reason only goes to the helper log, to tell why a tunnel was closed. */
  async removeTunnel(name: string, reason?: string): Promise<void> {
    await this.call<{ removed: boolean }>('tunnel.remove', { name, reason });
  }

  async tunnelStatus(name: string): Promise<HelperStatus> {
    return this.call<HelperStatus>('tunnel.status', { name });
  }

  async armKillSwitch(params: KillSwitchArmParams): Promise<void> {
    await this.call<{ armed: boolean }>('killswitch.arm', params);
  }

  async disarmKillSwitch(): Promise<void> {
    await this.call<{ armed: boolean }>('killswitch.disarm');
  }

  async killSwitchStatus(): Promise<boolean> {
    const res = await this.call<{ armed: boolean }>('killswitch.status');
    return res.armed;
  }
}
