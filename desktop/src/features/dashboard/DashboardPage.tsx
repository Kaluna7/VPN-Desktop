import { useEffect, useMemo, useState } from 'react';
import { Check, FlaskConical, ShieldAlert, X } from 'lucide-react';
import type { ServerInfo, TunnelSnapshot } from '@shared/types';
import { useTunnelStore } from '@/store/useTunnelStore';
import { useServerStore } from '@/store/useServerStore';
import { useSettingsStore } from '@/store/useSettingsStore';
import { LocationPanel } from '@/features/servers/LocationPanel';
import { StatStrip } from './StatStrip';
import { TunnelDial } from './TunnelDial';

const BUSY_STATES: TunnelSnapshot['status'][] = [
  'provisioning',
  'starting',
  'handshake_wait',
  'reconnecting',
  'disconnecting',
];

function pickDefaultServer(servers: ServerInfo[], preferred: string | null): string | null {
  if (preferred && servers.some((s) => s.id === preferred)) return preferred;
  const online = servers.find((s) => s.status === 'online');
  return online?.id ?? servers[0]?.id ?? null;
}

function VerifiedDots({ snapshot }: { snapshot: TunnelSnapshot }) {
  if (!snapshot.verified) return null;
  const checks: Array<[string, boolean]> = [
    ['Handshake', snapshot.verified.handshake],
    ['Egress IP', snapshot.verified.egress],
    ['DNS', snapshot.verified.dns],
    ['Kill switch', snapshot.verified.killSwitch],
  ];
  return (
    <ul className="mt-7 flex items-center gap-2.5" aria-label="Tunnel checks">
      {checks.map(([label, ok]) => (
        <li
          key={label}
          title={label}
          className={
            ok
              ? 'grid h-7 w-7 place-items-center rounded-full border border-signal/25 bg-signal/10 text-signal'
              : 'grid h-7 w-7 place-items-center rounded-full border border-danger/25 bg-danger/10 text-danger'
          }
        >
          <span className="sr-only">{`${label}: ${ok ? 'ok' : 'failed'}`}</span>
          {ok ? <Check className="h-3.5 w-3.5" aria-hidden /> : <X className="h-3.5 w-3.5" aria-hidden />}
        </li>
      ))}
    </ul>
  );
}

export function DashboardPage() {
  const snapshot = useTunnelStore((s) => s.snapshot);
  const tunnelBusy = useTunnelStore((s) => s.busy);
  const actionError = useTunnelStore((s) => s.actionError);
  const connect = useTunnelStore((s) => s.connect);
  const disconnect = useTunnelStore((s) => s.disconnect);
  const clearTunnelError = useTunnelStore((s) => s.clearError);

  const servers = useServerStore((s) => s.servers);
  const loading = useServerStore((s) => s.loading);
  const serverError = useServerStore((s) => s.error);
  const refresh = useServerStore((s) => s.refresh);

  const preferred = useSettingsStore((s) => s.settings.preferredServerId);
  const updateSettings = useSettingsStore((s) => s.update);

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [switching, setSwitching] = useState(false);

  useEffect(() => {
    if (servers.length === 0) return;
    setSelectedId((current) => {
      if (current && servers.some((s) => s.id === current)) return current;
      return pickDefaultServer(servers, preferred);
    });
  }, [servers, preferred]);

  useEffect(() => {
    if (snapshot.serverId) setSelectedId(snapshot.serverId);
  }, [snapshot.serverId]);

  const selected = useMemo(
    () => servers.find((s) => s.id === selectedId) ?? null,
    [servers, selectedId],
  );
  const activeServer = useMemo(
    () => servers.find((s) => s.id === snapshot.serverId) ?? null,
    [servers, snapshot.serverId],
  );

  const transitional = BUSY_STATES.includes(snapshot.status);
  const busy = tunnelBusy || switching;
  const errorText = actionError ?? snapshot.error?.message ?? null;

  const handleConnect = () => {
    if (!selectedId) return;
    void connect(selectedId);
  };

  const handleSelect = async (id: string) => {
    setSelectedId(id);
    void updateSettings({ preferredServerId: id });
    const active = snapshot.status === 'connected' || transitional;
    if (!active || id === snapshot.serverId) return;
    // Switching locations: tear down cleanly, then connect to the new gateway.
    setSwitching(true);
    try {
      await disconnect();
      await connect(id);
    } finally {
      setSwitching(false);
    }
  };

  return (
    <div className="mx-auto flex w-full max-w-[420px] flex-col gap-4 px-4 py-6 lg:max-w-[460px] lg:py-10">
      <h1 className="sr-only">Connection</h1>

      {snapshot.simulated ? (
        <p
          className="flex items-center gap-2 rounded-[var(--radius-tile)] border border-warn/25 bg-warn/10 px-3 py-2 text-[13px] text-warn"
          role="status"
        >
          <FlaskConical className="h-4 w-4 shrink-0" aria-hidden />
          Development dataplane: nothing is routed.
        </p>
      ) : null}

      {errorText ? (
        <div
          className="flex animate-fade-up items-center justify-between gap-3 rounded-[var(--radius-tile)] border border-danger/30 bg-danger/10 px-3 py-2.5 text-[13px] text-danger"
          role="alert"
        >
          <span className="flex items-start gap-2">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
            {errorText}
          </span>
          <button
            type="button"
            onClick={clearTunnelError}
            className="min-h-11 min-w-[76px] shrink-0 rounded-lg px-3 py-2.5 font-medium transition-colors hover:bg-danger/15 active:scale-[0.98]"
          >
            Dismiss
          </button>
        </div>
      ) : null}

      <section
        className="panel flex animate-rise flex-col items-center overflow-hidden px-4 py-9"
        style={{ animationDelay: '40ms' }}
        aria-label="Tunnel control"
      >
        <div
          className="pointer-events-none absolute inset-x-0 top-0 h-64 bg-[radial-gradient(60%_100%_at_50%_0%,oklch(0.8_0.13_178/0.12),transparent_70%)]"
          aria-hidden
        />
        <TunnelDial
          snapshot={snapshot}
          locationLabel={activeServer?.name ?? selected?.name ?? null}
          busy={busy}
          onConnect={handleConnect}
          onDisconnect={() => void disconnect()}
        />
        <VerifiedDots snapshot={snapshot} />
      </section>

      <div className="animate-rise" style={{ animationDelay: '110ms' }}>
        <LocationPanel
          servers={servers}
          loading={loading}
          error={serverError}
          selectedId={selectedId}
          connectedServerId={snapshot.serverId}
          locked={busy || transitional}
          onSelect={(id) => void handleSelect(id)}
          onRetry={() => void refresh()}
        />
      </div>

      <div className="animate-rise" style={{ animationDelay: '170ms' }}>
        <StatStrip snapshot={snapshot} />
      </div>
    </div>
  );
}
