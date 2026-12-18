import { EMPTY_TUNNEL, type TunnelSnapshot } from '../../shared/types';
import type { ApiClient, ConnectResponse } from '../api/client';
import type { StoredDevice, Vault } from '../security/vault';
import { HelperClient, HelperError, type HelperPong, type HelperStatus, type RelayTarget } from '../wg/helper';
import { renderConfig, endpointHost } from '../wg/config';
import type { ImportedConfig } from '../wg/import';
import { generateKeypair } from '../wg/keys';
import { apiPlatform } from '../../shared/platform';
import { hostname } from 'node:os';
import { fetchEgressIp, resolveHost, resolveHostname, resolvesPublicName, pingHost } from '../net/probe';

const TUNNEL_NAME = 'aegis';
// The helper this app was built with; an older one is replaced where possible.
const HELPER_VERSION = 7;
// A gateway that is itself tunnelled outward loses room to the outer
// encapsulation, and how much depends on its own uplink. The handshake only
// exchanges tiny packets, so a bad MTU shows up later as "connected but no
// traffic"; these are the fallbacks tried before reporting a failure.
const MTU_LADDER = [1220, 1160];
const MIN_MTU = 1100;
const HANDSHAKE_TIMEOUT_MS = 25_000;
const HANDSHAKE_STALE_MS = 200_000;
const MONITOR_INTERVAL_MS = 3_000;
const EGRESS_CHECK_EVERY = 4;
// Consecutive failed exit checks, with nothing received in between, before a
// connected tunnel counts as lost: 3 x 4 x 3 s, so never less than 30 s.
const EGRESS_FAILS_BEFORE_LOST = 3;
// How long a direct config (Proton and the like) gets to show that data comes
// back after the handshake before the attempt is reported as failed.
const DIRECT_DATA_TIMEOUT_MS = 30_000;
const MAX_RECONNECT = 5;
// After the Mac wakes up, WireGuard needs a moment (Wi-Fi rejoins, then a new
// handshake) before the old handshake time is meaningful again. Judging the
// tunnel right away tore down connections that would have recovered alone.
const RESUME_GRACE_MS = 45_000;
const BACKOFF_MS = [1_000, 2_000, 4_000, 8_000, 15_000];

/** One way to bring the tunnel up: an MTU, directly or through the relay. */
interface Attempt {
  mtu: number;
  relayed: boolean;
}

const WIREGUARD_BLOCKED =
  'This network blocks WireGuard, which an imported config needs. Choose another location or another network.';

type Emit = (snapshot: TunnelSnapshot) => void;

/** A device registered during this attempt; its private key is always local. */
interface RotatedDevice extends StoredDevice {
  privateKey: string;
}

interface Session {
  serverId: string;
  serverName: string;
  sessionId: string;
  egressIp: string;
  convergenceUrls: string[];
  endpointIp: string;
  endpointPort: number;
}

/**
 * MTUs to try for one session, highest first: the advertised value, then the
 * ladder of conservative ceilings below it.
 */
function mtuPlanFor(advertised: number): number[] {
  return [...new Set([advertised, ...MTU_LADDER])]
    .filter((mtu) => mtu >= MIN_MTU && mtu <= advertised)
    .sort((a, b) => b - a);
}

/** An imported config in the shape the API answers with, but without a session. */
function importedEnvelope(config: ImportedConfig, endpointIp: string): ConnectResponse {
  return {
    session_id: '',
    server: {
      id: config.id,
      name: config.name,
      country_code: config.countryCode,
      city: '',
      endpoint: endpointIp,
      port: config.endpointPort,
    },
    config: {
      address: config.address,
      dns: config.dns,
      mtu: config.mtu,
      peer_public_key: config.peerPublicKey,
      preshared_key: config.presharedKey,
      endpoint: `${endpointIp}:${config.endpointPort}`,
      allowed_ips: ['0.0.0.0/0'],
      persistent_keepalive: config.keepalive,
    },
    egress_ip: '',
    convergence_urls: [],
  };
}

function relayPort(url: string): number {
  return Number(new URL(url).port) || 443;
}

/** The gateway's own relay, when the API names a valid https one. */
function gatewayRelay(raw: string | undefined): string | null {
  if (!raw) return null;
  try {
    const url = new URL(raw);
    return url.protocol === 'https:' && url.hostname ? url.toString().replace(/\/+$/, '') : null;
  } catch {
    return null;
  }
}

export class TunnelController {
  private snapshot: TunnelSnapshot = { ...EMPTY_TUNNEL };
  private session: Session | null = null;
  private queue: Promise<unknown> = Promise.resolve();
  private monitorTimer: NodeJS.Timeout | null = null;
  private reconnectTimer: NodeJS.Timeout | null = null;
  private lastBytes = { rx: 0, tx: 0, at: 0 };
  private tick = 0;
  private egressFailStreak = 0;
  private peerMissingStreak = 0;
  // Addresses resolved while DNS still worked. A reconnect runs with the kill
  // switch armed, which blocks DNS outside the tunnel, so it reuses these.
  private knownHosts = new Map<string, string>();
  private lastEgressRx = 0;
  /** Exposed for tests; see DIRECT_DATA_TIMEOUT_MS. */
  directDataTimeoutMs = DIRECT_DATA_TIMEOUT_MS;
  private helperRelays = false;
  // The relay that worked last in this run, so a connect through the same one
  // does not wait for the direct tunnel to fail again first.
  private preferRelay: string | null = null;
  // Until this time the monitor does not count a stale handshake or a failed
  // exit check against the tunnel; see RESUME_GRACE_MS.
  private graceUntil = 0;

  constructor(
    private readonly api: ApiClient,
    private readonly vault: Vault,
    private readonly helper: HelperClient,
    private readonly emit: Emit,
    /** Installs the bundled helper; only given where the app can do that. */
    private readonly installHelper?: () => Promise<void>,
  ) {}

  /** True while the user wants the tunnel up, including while it reconnects. */
  isActive(): boolean {
    return this.snapshot.desired || this.snapshot.status === 'reconnecting';
  }

  /** The machine is going to sleep: nothing can be judged until it wakes. */
  handleSuspend(): void {
    this.stopMonitor();
  }

  /**
   * The machine woke up. A connected tunnel gets a grace period to handshake
   * again on its own instead of being declared lost by its old counters; a
   * pending reconnect is retried now rather than on its old schedule.
   */
  handleResume(): void {
    if (this.snapshot.status === 'connected' && this.session) {
      this.graceUntil = Date.now() + RESUME_GRACE_MS;
      this.egressFailStreak = 0;
      this.peerMissingStreak = 0;
      this.lastBytes = { ...this.lastBytes, at: Date.now() };
      this.startMonitor();
      return;
    }
    if (this.snapshot.status === 'reconnecting' && this.session && this.reconnectTimer) {
      this.scheduleReconnect(this.session.serverId, 3_000);
    }
  }

  getState(): TunnelSnapshot {
    return { ...this.snapshot };
  }

  private update(patch: Partial<TunnelSnapshot>): void {
    this.snapshot = { ...this.snapshot, ...patch };
    this.emit(this.getState());
  }

  private enqueue<T>(task: () => Promise<T>): Promise<T> {
    const run = this.queue.then(task, task);
    this.queue = run.catch(() => undefined);
    return run;
  }

  /** Clears anything a previous run of the app left behind. */
  async recoverOnStart(): Promise<void> {
    let simulated = false;
    try {
      // The helper reports whether it runs the development dataplane, so the
      // window can say so before anything is connected.
      const pong = await this.helper.ping();
      simulated = pong.dev === true;
    } catch {
      // The helper may not be installed yet; nothing to clean in that case.
    }
    try {
      await this.helper.removeTunnel(TUNNEL_NAME, 'app start: clearing a tunnel left by a previous run');
    } catch {
      // A missing tunnel is already torn down.
    }
    try {
      if (await this.helper.killSwitchStatus()) {
        await this.helper.disarmKillSwitch();
      }
    } catch {
      // Same: only disarm when the helper answers.
    }
    this.update({ ...EMPTY_TUNNEL, simulated });
  }

  connect(serverId: string): Promise<TunnelSnapshot> {
    return this.enqueue(async () => {
      this.cancelReconnect();
      this.stopMonitor();
      const active = this.snapshot.status === 'connected' || this.snapshot.status === 'reconnecting' || this.snapshot.status === 'handshake_wait';
      if (active || this.snapshot.killSwitchArmed) {
        await this.teardownTunnel(`user chose another connection (${serverId})`);
        if (this.session) await this.revokeSession();
      }
      this.session = null;
      this.snapshot = {
        ...EMPTY_TUNNEL,
        status: 'provisioning',
        desired: true,
        killSwitchArmed: this.snapshot.killSwitchArmed,
        simulated: this.snapshot.simulated,
        serverId,
        attempt: 1,
      };
      this.emit(this.getState());
      try {
        await this.establish(serverId, false);
      } catch {
        // establish already recorded the error and cleaned up.
      }
      return this.getState();
    });
  }

  disconnect(): Promise<TunnelSnapshot> {
    return this.enqueue(async () => {
      this.cancelReconnect();
      this.stopMonitor();
      this.update({ status: 'disconnecting', desired: false });
      await this.teardownTunnel('user disconnected');
      const released = await this.disarmKillSwitch();
      await this.revokeSession();
      this.session = null;
      this.update({
        ...EMPTY_TUNNEL,
        status: released ? 'disconnected' : 'error',
        killSwitchArmed: !released,
        simulated: this.snapshot.simulated,
        ...(released
          ? {}
          : {
              error: {
                code: 'kill_switch_failed',
                message:
                  'The kill switch could not be turned off, so the internet stays blocked. Restart the Mac, or quit and reopen Aegis VPN to try again.',
              },
            }),
      });
      return this.getState();
    });
  }

  /** Releases the kill switch; true once it is off. One retry, since a
   * switch left armed keeps the whole machine offline after a disconnect. */
  private async disarmKillSwitch(): Promise<boolean> {
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        await this.helper.disarmKillSwitch();
        this.update({ killSwitchArmed: false });
        return true;
      } catch {
        if (attempt === 0) await new Promise((resolve) => setTimeout(resolve, 1000));
      }
    }
    this.update({ killSwitchArmed: true });
    return false;
  }

  private async teardownTunnel(reason: string): Promise<void> {
    try {
      await this.helper.removeTunnel(TUNNEL_NAME, reason);
    } catch {
      // A missing tunnel is already torn down.
    }
  }

  private async revokeSession(): Promise<void> {
    const session = this.session;
    const device = this.vault.device;
    // An imported config has no session on the server.
    if (!session?.sessionId || !device) return;
    try {
      await this.api.vpnDisconnect(device.id, session.sessionId);
    } catch {
      // The server keeps the peer disabled on its own timeout; local teardown
      // is what protects the user, so a failed revoke must not block it.
    }
  }

  /**
   * Tears the tunnel down and releases the kill switch when the app exits.
   * Only the local helper is called: the machine must be usable again even
   * when the API is unreachable, so nothing here waits for the network.
   */
  async shutdown(): Promise<void> {
    this.cancelReconnect();
    this.stopMonitor();
    await this.teardownTunnel('app is quitting');
    await this.disarmKillSwitch();
  }

  private fail(code: string, message: string): void {
    this.stopMonitor();
    this.update({ status: 'error', desired: false, error: { code, message } });
    // "error" is terminal: the tunnel is gone, so a kill switch left armed
    // would keep the machine offline with nothing to escape through.
    if (this.snapshot.killSwitchArmed) void this.disarmKillSwitch();
  }
  /** Clears a terminal error the user acknowledged, back to the idle state. */
  dismissError(): TunnelSnapshot {
    if (this.snapshot.status === 'error') {
      this.update({ status: 'disconnected', error: null, desired: false });
    }
    return this.getState();
  }

  private async establish(serverId: string, keepArmedOnFailure: boolean): Promise<void> {
    const imported = this.vault.imports.find((c) => c.id === serverId);
    const device = this.vault.device;
    if (!imported && !device?.privateKey) {
      this.fail('no_device', 'This device has no local WireGuard key yet. Sign out and sign in again on this computer.');
      return;
    }
    try {
      // A background reconnect must never pop up a password prompt.
      await this.assertHelperReady(!keepArmedOnFailure);
    } catch (error) {
      this.fail(codeFor(error), describe(error, 'The Aegis VPN Helper service is not available.'));
      return;
    }

    this.update({ status: 'provisioning', error: null, serverId, desired: true });
    let privateKey: string;
    let envelope: ConnectResponse;
    try {
      ({ privateKey, envelope } = imported
        ? await this.provisionImported(imported)
        : await this.provision(device as StoredDevice, serverId));
    } catch (error) {
      this.handleFailure(error);
      return;
    }

    const endpointIp = endpointHost(envelope.config.endpoint);
    const port = Number(envelope.config.endpoint.split(':').pop());
    this.session = {
      serverId,
      serverName: envelope.server.name,
      sessionId: envelope.session_id,
      egressIp: envelope.egress_ip,
      convergenceUrls: envelope.convergence_urls,
      endpointIp,
      endpointPort: port,
    };
    this.update({ serverName: envelope.server.name, serverId });

    // Resolved up front: later the kill switch or the tunnel owns DNS.
    // The relay only reaches our own gateways, never an imported endpoint.
    // A gateway with a relay of its own is reached through it in one hop;
    // otherwise the API relays.
    const relayBase = gatewayRelay(envelope.server.relay_url);
    const relayHost = relayBase ?? this.api.baseUrl;
    const relayIp = this.helperRelays && !imported ? await this.resolveKnown(relayHost) : null;
    // The app must reach its control plane while armed: a reconnect needs a
    // fresh access token (they last minutes) and a session.
    const controlIp = !imported && this.vault.settings.killSwitch ? await this.resolveKnown(this.api.baseUrl) : null;
    const arm = async (relayed: boolean): Promise<boolean> => {
      try {
        await this.helper.armKillSwitch({
          endpoint_ip: relayed && relayIp ? relayIp : endpointIp,
          endpoint_port: port,
          tunnel_name: TUNNEL_NAME,
          relay_port: relayed ? relayPort(relayHost) : undefined,
          ...(controlIp ? { control_ip: controlIp, control_port: relayPort(this.api.baseUrl) } : {}),
        });
        this.update({ killSwitchArmed: true });
        return true;
      } catch (error) {
        this.update({ killSwitchArmed: false });
        await this.revokeSession();
        this.fail('kill_switch_failed', describe(error, 'The kill switch could not be enabled, so the connection was stopped.'));
        return false;
      }
    };
    let relayed = relayIp !== null && this.preferRelay === relayHost;
    if (this.vault.settings.killSwitch) {
      if (!(await arm(relayed))) return;
    } else if (this.snapshot.killSwitchArmed) {
      await this.disarmKillSwitch();
    }

    // A gateway that sits behind another tunnel (double encapsulation) can
    // advertise an MTU its path does not really carry: the handshake still
    // works, then every larger packet vanishes. Try the advertised value first
    // and fall back step by step before declaring failure.
    const plan = (viaRelay: boolean): Attempt[] =>
      mtuPlanFor(envelope.config.mtu).map((mtu) => ({ mtu, relayed: viaRelay }));
    const attempts = plan(relayed);
    // Some networks pass the handshake and drop everything after it, or drop
    // WireGuard altogether. Lowering the MTU cannot help there; HTTPS does.
    const useRelayNext = () => {
      attempts.length = 0;
      attempts.push(...plan(true));
    };
    let handshake: { rx: number; tx: number; handshakeAt: number } | null = null;
    let egress: { ip: string; url: string } | null = null;

    for (let attempt = attempts.shift(); attempt; attempt = attempts.shift()) {
      const { mtu } = attempt;
      const canRelay = relayIp !== null && !attempt.relayed;
      let relay: RelayTarget | undefined;
      if (attempt.relayed && relayIp) {
        if (!relayed && this.vault.settings.killSwitch) {
          // The loaded rules only let the direct tunnel out.
          await this.disarmKillSwitch();
        }
        try {
          const access = await this.api.relayAccess((this.vault.device ?? (device as StoredDevice)).id, relayBase ?? undefined);
          relay = { url: access.url, ip: relayIp, access_token: access.accessToken, device_token: access.deviceToken };
        } catch (error) {
          await this.abortAttempt(keepArmedOnFailure, 'the HTTPS relay could not be opened');
          this.handleFailure(error);
          return;
        }
        if (!relayed && this.vault.settings.killSwitch && !(await arm(true))) return;
        relayed = true;
      }
      let configText: string;
      try {
        configText = renderConfig(
          {
            privateKey,
            address: envelope.config.address,
            dns: envelope.config.dns,
            mtu,
            peerPublicKey: envelope.config.peer_public_key,
            presharedKey: envelope.config.preshared_key,
            endpoint: envelope.config.endpoint,
            allowedIps: envelope.config.allowed_ips,
            keepalive: envelope.config.persistent_keepalive,
          },
          this.vault.settings.ipv6Block,
        );
      } catch (error) {
        await this.abortAttempt(keepArmedOnFailure, 'the config was rejected');
        this.fail('bad_config', `The VPN configuration was rejected: ${describe(error, 'invalid values')}.`);
        return;
      }

      this.update({ status: 'starting' });
      try {
        await this.helper.installTunnel(TUNNEL_NAME, configText, relay);
      } catch (error) {
        this.preferRelay = null;
        await this.abortAttempt(keepArmedOnFailure, `the helper could not start the tunnel: ${describe(error, 'unknown error')}`);
        this.fail(codeFor(error), describe(error, 'The WireGuard tunnel could not be started.'));
        return;
      }

      this.update({ status: 'handshake_wait' });
      handshake = await this.waitForHandshake();
      if (!handshake && canRelay && this.snapshot.status === 'handshake_wait') {
        await this.teardownTunnel(`no handshake with ${endpointIp} within ${HANDSHAKE_TIMEOUT_MS / 1000}s at MTU ${mtu}; trying the HTTPS relay`);
        useRelayNext();
        continue;
      }
      if (!handshake) {
        this.preferRelay = null;
        await this.abortAttempt(keepArmedOnFailure, `no handshake with ${endpointIp} within ${HANDSHAKE_TIMEOUT_MS / 1000}s`);
        this.fail('handshake_timeout', imported ? `The VPN server did not answer. ${WIREGUARD_BLOCKED}` : 'The tunnel did not complete a handshake with the server. Nothing is being sent in the clear.');
        return;
      }

      if (imported) {
        // A direct server (Proton and the like) is the one the user picked: it
        // gets up to 30 s to show that data comes back, checked against public
        // IP echo services through the tunnel, and is never swapped for
        // another server here.
        const waited = await this.waitForData(handshake.rx, envelope.convergence_urls);
        egress = waited.egress;
        if (egress) break;
        const seconds = Math.round(this.directDataTimeoutMs / 1000);
        if (waited.received && attempts.length > 0) {
          await this.teardownTunnel(`data came back from ${endpointIp} but no IP echo answered at MTU ${mtu}; trying a lower MTU`);
          continue;
        }
        if (waited.received) {
          await this.abortAttempt(keepArmedOnFailure, `data came back from ${endpointIp} but the exit address could not be verified`);
          this.fail('egress_unverified', `Connected to ${envelope.server.name}, but no public IP check answered through it within ${seconds} seconds. The tunnel was stopped.`);
          return;
        }
        await this.abortAttempt(
          keepArmedOnFailure,
          `handshake OK but no data came back from ${endpointIp} within ${seconds}s (received ${waited.rx} bytes, handshake only)`,
        );
        this.fail(
          'no_data',
          `Handshake OK, but no data came back from ${envelope.server.name} (${endpointIp}) within ${seconds} seconds. ` +
            'The server accepted the key and drops the traffic: download a fresh config for this device, or try another network. ' +
            'The app did not switch to another server.',
        );
        return;
      }

      // One retry: a freshly installed tunnel drops the first packets while
      // Windows finishes binding routes, which is not a real MTU problem.
      egress = await fetchEgressIp(envelope.convergence_urls);
      // Where the relay is available, a direct tunnel whose data does not get
      // through goes to the relay at once: some networks let a few packets
      // pass before they drop the rest, which looks like an MTU problem but is
      // not. The relay tries the smaller MTUs itself.
      const blocked = !egress && canRelay;
      if (!egress && !blocked) egress = await fetchEgressIp(envelope.convergence_urls);
      if (egress) break;
      // Data does not cross the tunnel at this MTU; drop it before retrying.
      await this.teardownTunnel(
        blocked
          ? `handshake OK but data did not get through ${endpointIp} at MTU ${mtu}; trying the HTTPS relay`
          : `no IP echo answered through ${endpointIp} at MTU ${mtu}`,
      );
      if (blocked || (canRelay && attempts.length === 0)) useRelayNext();
    }
    if (!imported) this.preferRelay = relayed && egress !== null ? relayHost : null;

    if (!egress || !handshake) {
      await this.abortAttempt(keepArmedOnFailure, 'every MTU tried, the exit address was never verified');
      this.fail('egress_unverified', 'The tunnel came up but the exit address could not be verified.');
      return;
    }
    if (envelope.egress_ip && egress.ip !== envelope.egress_ip) {
      await this.abortAttempt(keepArmedOnFailure, `traffic left from ${egress.ip} instead of ${envelope.egress_ip}`);
      this.fail('egress_mismatch', `Traffic left from ${egress.ip} instead of ${envelope.egress_ip}. The tunnel was stopped.`);
      return;
    }
    const dnsOk = await this.verifyDns();
    const latency = await pingHost(endpointIp);
    this.egressFailStreak = 0;
    this.lastEgressRx = 0;
    this.peerMissingStreak = 0;
    this.graceUntil = 0;
    this.lastBytes = { rx: handshake.rx, tx: handshake.tx, at: Date.now() };
    this.update({
      status: 'connected',
      desired: true,
      error: null,
      // A connection that came back is healthy again: later drops get the full
      // number of reconnect attempts instead of sharing the old budget, which
      // after a few Wi-Fi hiccups left the tunnel down for good.
      attempt: 0,
      connectedAt: new Date().toISOString(),
      publicIp: egress.ip,
      latencyMs: latency,
      lastHandshakeAt: new Date(handshake.handshakeAt).toISOString(),
      downloadBps: 0,
      uploadBps: 0,
      verified: {
        handshake: true,
        egress: true,
        dns: dnsOk,
        killSwitch: this.vault.settings.killSwitch ? this.snapshot.killSwitchArmed : true,
      },
    });
    this.startMonitor();
  }

  /** Asks the API for a tunnel on one of our gateways. */
  private async provision(device: StoredDevice, serverId: string): Promise<{ privateKey: string; envelope: ConnectResponse }> {
    try {
      return { privateKey: device.privateKey ?? '', envelope: await this.api.vpnConnect(device.id, serverId) };
    } catch (error) {
      if (errorCode(error) !== 'device_key_in_use') throw error;
      // The stored keypair is also registered to another account (the vault
      // outlives accounts). Only a fresh pair can connect, so register one and
      // retry once before reporting a failure.
      const rotated = await this.rotateDevice(device);
      return { privateKey: rotated.privateKey, envelope: await this.api.vpnConnect(rotated.id, serverId) };
    }
  }

  /** An imported config needs no server of ours, only the endpoint's address. */
  private async provisionImported(config: ImportedConfig): Promise<{ privateKey: string; envelope: ConnectResponse }> {
    // While reconnecting, the kill switch may block DNS: keep the known address.
    const known = this.session?.serverId === config.id ? this.session.endpointIp : null;
    const ip = known ?? (await resolveHostname(config.endpointHost));
    if (!ip) throw new HelperError('endpoint_unresolved', `The address of ${config.endpointHost} could not be found. Check the internet connection.`);
    return { privateKey: config.privateKey, envelope: importedEnvelope(config, ip) };
  }

  /**
   * Resolves a public name through the tunnel. The adapter's DNS servers are
   * bound while the tunnel comes up, so the first lookup can still hit the
   * previous resolver (blocked by the kill switch); retry before reporting a
   * failed DNS check.
   */
  private async verifyDns(): Promise<boolean> {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      if (await resolvesPublicName()) return true;
      if (attempt < 2) await new Promise((resolve) => setTimeout(resolve, 700));
    }
    return false;
  }

  /**
   * Registers a brand new keypair for this machine and stores it, replacing a
   * device whose key the server rejected. The old device row is left to the
   * server's own cleanup: it can no longer hold a peer once the key moved on.
   */
  private async rotateDevice(previous: StoredDevice): Promise<RotatedDevice> {
    const keys = generateKeypair();
    const name = previous.name || hostname() || 'This device';
    const created = await this.api.createDevice(name, apiPlatform(process.platform), keys.publicKey);
    const rotated: RotatedDevice = {
      id: created.id,
      token: created.token,
      name,
      publicKey: keys.publicKey,
      privateKey: keys.privateKey,
    };
    this.vault.setDevice(rotated);
    return rotated;
  }

  private async assertHelperReady(mayInstall: boolean): Promise<void> {
    try {
      const pong = await this.pingOrInstall(mayInstall ? this.installHelper : undefined);
      this.helperRelays = pong.relay === true;
      this.update({ simulated: pong.dev === true });
    } catch (error) {
      throw new HelperError(codeFor(error), describe(error, 'The Aegis VPN Helper service is not available.'));
    }
  }

  private async pingOrInstall(install?: () => Promise<void>): Promise<HelperPong> {
    try {
      const pong = await this.helper.ping();
      if (!install || pong.dev || pong.version >= HELPER_VERSION) return pong;
    } catch (error) {
      if (!install || errorCode(error) !== 'helper_unavailable') throw error;
    }
    await install();
    return this.helper.ping();
  }

  private handleFailure(error: unknown): void {
    const code = errorCode(error);
    const message = describe(error, 'The VPN service refused the connection.');
    if (code === 'helper_unavailable' || code === 'wireguard_missing' || code === 'kill_switch_failed') {
      this.fail(code, message);
      return;
    }
    this.fail(code, message);
    // fail already released the kill switch: nothing is left to escape through.
  }

  private async abortAttempt(keepArmed: boolean, reason: string): Promise<void> {
    await this.teardownTunnel(`connect failed: ${reason}`);
    // Released first: while armed it also blocks the API call that revokes.
    if (!keepArmed) await this.disarmKillSwitch();
    await this.revokeSession();
    this.session = null;
  }

  private async waitForHandshake(): Promise<{ rx: number; tx: number; handshakeAt: number } | null> {
    const deadline = Date.now() + HANDSHAKE_TIMEOUT_MS;
    while (Date.now() < deadline) {
      if (this.snapshot.status !== 'handshake_wait') return null;
      try {
        const status = await this.helper.tunnelStatus(TUNNEL_NAME);
        const peer = status.present ? status.peers?.[0] : undefined;
        if (peer && peer.latest_handshake > 0 && peer.rx_bytes > 0) {
          const handshakeAt = peer.latest_handshake * 1000;
          if (Date.now() - handshakeAt < HANDSHAKE_STALE_MS) {
            return { rx: peer.rx_bytes, tx: peer.tx_bytes, handshakeAt };
          }
        }
      } catch {
        // Transient helper error while the adapter is being created.
      }
      await delay(1000);
    }
    return null;
  }

  /**
   * Waits for proof that a direct tunnel carries data: an IP echo answer
   * through it. Also reports whether anything at all came back after the
   * handshake, which tells "server drops our data" from "slow echo service".
   */
  private async waitForData(
    rxAtHandshake: number,
    urls: string[],
  ): Promise<{ egress: { ip: string; url: string } | null; received: boolean; rx: number }> {
    const deadline = Date.now() + this.directDataTimeoutMs;
    let rx = rxAtHandshake;
    for (;;) {
      const egress = await fetchEgressIp(urls);
      rx = await this.currentRx(rx);
      if (egress) return { egress, received: rx > rxAtHandshake, rx };
      if (Date.now() >= deadline || this.snapshot.status !== 'handshake_wait') break;
      await delay(1000);
    }
    return { egress: null, received: rx > rxAtHandshake, rx };
  }

  /** Resolves a URL's host, falling back to what it resolved to before. */
  private async resolveKnown(url: string | undefined): Promise<string | null> {
    let host: string;
    try {
      host = new URL(url ?? '').hostname;
    } catch {
      return null;
    }
    const ip = await resolveHost(url as string).catch(() => null);
    if (ip) {
      this.knownHosts.set(host, ip);
      return ip;
    }
    return this.knownHosts.get(host) ?? null;
  }

  private async currentRx(fallback: number): Promise<number> {
    try {
      const status = await this.helper.tunnelStatus(TUNNEL_NAME);
      return status.peers?.[0]?.rx_bytes ?? fallback;
    } catch {
      return fallback;
    }
  }

  private startMonitor(): void {
    this.stopMonitor();
    this.tick = 0;
    this.monitorTimer = setInterval(() => {
      void this.monitorOnce();
    }, MONITOR_INTERVAL_MS);
  }

  private stopMonitor(): void {
    if (this.monitorTimer) clearInterval(this.monitorTimer);
    this.monitorTimer = null;
  }

  private cancelReconnect(): void {
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = null;
  }

  private async monitorOnce(): Promise<void> {
    if (this.snapshot.status !== 'connected' || !this.session) return;
    this.tick++;
    let status: HelperStatus;
    try {
      status = await this.helper.tunnelStatus(TUNNEL_NAME);
    } catch {
      return;
    }
    if (!status.present) {
      this.tunnelLost('tunnel_removed', 'The WireGuard tunnel disappeared.');
      return;
    }
    const peer = status.peers?.[0];
    if (!peer) {
      // Once can be a status read caught mid-change; twice in a row is real.
      this.peerMissingStreak++;
      if (this.peerMissingStreak >= 2) this.tunnelLost('peer_missing', 'The tunnel has no active peer.');
      return;
    }
    this.peerMissingStreak = 0;
    const now = Date.now();
    const elapsed = Math.max(1, now - this.lastBytes.at) / 1000;
    const rxDelta = Math.max(0, peer.rx_bytes - this.lastBytes.rx);
    const txDelta = Math.max(0, peer.tx_bytes - this.lastBytes.tx);
    this.lastBytes = { rx: peer.rx_bytes, tx: peer.tx_bytes, at: now };
    this.update({
      downloadBps: rxDelta / elapsed,
      uploadBps: txDelta / elapsed,
      lastHandshakeAt: peer.latest_handshake > 0 ? new Date(peer.latest_handshake * 1000).toISOString() : this.snapshot.lastHandshakeAt,
    });

    const inGrace = now < this.graceUntil;
    if (!inGrace && peer.latest_handshake > 0 && now - peer.latest_handshake * 1000 > HANDSHAKE_STALE_MS) {
      this.tunnelLost('handshake_stale', 'The server stopped answering handshakes.');
      return;
    }

    if (this.tick % EGRESS_CHECK_EVERY === 0) {
      const probe = await fetchEgressIp(this.session.convergenceUrls, 4000);
      const expected = this.session.egressIp;
      // A slow echo service is not a dead tunnel: while data keeps coming
      // back, a missing answer does not count against the connection.
      const receiving = peer.rx_bytes > this.lastEgressRx;
      this.lastEgressRx = peer.rx_bytes;
      if (probe && expected && probe.ip !== expected) {
        this.egressFailStreak++;
        if (this.egressFailStreak >= 2) {
          this.tunnelLost('egress_changed', `Traffic left from ${probe.ip} instead of ${expected}.`);
          return;
        }
      } else if (!probe) {
        if (!receiving && !inGrace) this.egressFailStreak++;
        if (this.egressFailStreak >= EGRESS_FAILS_BEFORE_LOST) {
          this.tunnelLost('egress_changed', 'Nothing came back through the tunnel and the exit address could not be verified for 30 seconds.');
          return;
        }
      } else {
        this.egressFailStreak = 0;
        if (probe.ip !== this.snapshot.publicIp) this.update({ publicIp: probe.ip });
      }
      if (this.tick % (EGRESS_CHECK_EVERY * 4) === 0) {
        const latency = await pingHost(this.session.endpointIp);
        if (latency !== null) this.update({ latencyMs: latency });
      }
    }
  }

  private tunnelLost(code: string, message: string): void {
    this.stopMonitor();
    const session = this.session;
    if (!session) {
      this.fail(code, message);
      return;
    }
    if (!this.vault.settings.autoReconnect) {
      this.fail(code, `${message} Automatic reconnection is off, so the tunnel stays down.`);
      return;
    }
    if (this.snapshot.attempt >= MAX_RECONNECT) {
      this.fail('reconnect_failed', `${message} ${MAX_RECONNECT} reconnect attempts failed.`);
      return;
    }
    this.update({ status: 'reconnecting', error: { code, message }, attempt: this.snapshot.attempt + 1 });
    this.scheduleReconnect(session.serverId);
  }

  private scheduleReconnect(serverId: string, delayMs?: number): void {
    this.cancelReconnect();
    const backoff = delayMs ?? BACKOFF_MS[Math.min(this.snapshot.attempt - 1, BACKOFF_MS.length - 1)];
    this.reconnectTimer = setTimeout(() => {
      void this.enqueue(async () => {
        if (this.snapshot.status !== 'reconnecting') return;
        try {
          await this.helper.removeTunnel(TUNNEL_NAME, `reconnecting to the same server after: ${this.snapshot.error?.message ?? 'tunnel lost'}`);
        } catch {
          // A missing tunnel is already down; the reconnect still proceeds.
        }
        await this.establish(serverId, true);
        const state = this.getState();
        if (state.status !== 'error') return;
        if (this.vault.settings.autoReconnect && state.attempt < MAX_RECONNECT) {
          this.update({ status: 'reconnecting', attempt: state.attempt + 1 });
          this.scheduleReconnect(serverId);
        } else if (state.attempt >= MAX_RECONNECT) {
          this.fail('reconnect_failed', `${MAX_RECONNECT} reconnect attempts failed. The tunnel is down.`);
        }
      });
    }, backoff);
  }
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function describe(error: unknown, fallback: string): string {
  if (error instanceof Error && error.message) return error.message;
  if (typeof error === 'string' && error) return error;
  return fallback;
}

function errorCode(error: unknown): string {
  if (error && typeof error === 'object' && 'code' in error) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === 'string' && code) return code;
  }
  if (error instanceof HelperError) return error.code;
  return 'vpn_error';
}

function codeFor(error: unknown): string {
  const code = errorCode(error);
  return code === 'vpn_error' ? 'helper_error' : code;
}
