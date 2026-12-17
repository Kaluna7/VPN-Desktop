import clsx from 'clsx';
import { Check, FileUp, Loader2, RefreshCw, Trash2 } from 'lucide-react';
import { useTunnelStore } from '@/store/useTunnelStore';
import { useServerStore } from '@/store/useServerStore';
import { formatPing } from '@/lib/format';
import { CountryFlag } from '@/shared/ui/CountryFlag';

export function ServersPage() {
  const servers = useServerStore((s) => s.servers);
  const loading = useServerStore((s) => s.loading);
  const error = useServerStore((s) => s.error);
  const refresh = useServerStore((s) => s.refresh);
  const importConfig = useServerStore((s) => s.importConfig);
  const removeImported = useServerStore((s) => s.removeImported);
  const snapshot = useTunnelStore((s) => s.snapshot);
  const connect = useTunnelStore((s) => s.connect);
  const busy = useTunnelStore((s) => s.busy);

  const active = snapshot.status === 'connected' || snapshot.status === 'reconnecting';
  // Tapping a row starts a session that takes a few seconds; show which one is
  // being brought up so the list never looks inert.
  const pending = snapshot.status !== 'connected' && snapshot.status !== 'disconnected' && snapshot.status !== 'error';

  return (
    <div className="mx-auto flex w-full max-w-[420px] flex-col gap-4 px-4 py-6 lg:max-w-[460px] lg:py-10">
      <header className="flex animate-rise items-center justify-between">
        <h1 className="font-display text-[26px] leading-none tracking-tight text-ink">Locations</h1>
        <button
          type="button"
          onClick={() => void refresh()}
          disabled={loading}
          aria-label="Refresh locations"
          className="grid h-11 w-11 place-items-center rounded-full border border-line-soft/60 bg-raised/40 text-ink-muted transition-colors duration-150 hover:border-line hover:text-ink disabled:opacity-60"
        >
          <RefreshCw className={loading ? 'h-4 w-4 animate-spin' : 'h-4 w-4'} aria-hidden />
        </button>
      </header>

      {error ? (
        <div
          className="flex items-center justify-between gap-3 rounded-[var(--radius-tile)] border border-danger/30 bg-danger/10 px-3 py-2 text-[13px] text-danger"
          role="alert"
        >
          <span className="truncate">{error}</span>
          <button
            type="button"
            onClick={() => void refresh()}
            className="min-h-11 min-w-[76px] shrink-0 rounded-lg px-3 py-2.5 font-medium transition-colors hover:bg-danger/15 active:scale-[0.98]"
          >
            Retry
          </button>
        </div>
      ) : null}

      {loading && servers.length === 0 ? (
        <div className="flex flex-col gap-2.5" aria-hidden>
          <div className="h-[64px] animate-pulse rounded-[var(--radius-panel)] border border-line-soft/60 bg-raised/30" />
          <div className="h-[64px] animate-pulse rounded-[var(--radius-panel)] border border-line-soft/60 bg-raised/30" />
        </div>
      ) : null}

      {!loading && servers.length === 0 && !error ? (
        <p className="rounded-[var(--radius-panel)] border border-dashed border-line px-4 py-8 text-center text-[14px] text-ink-faint">
          No locations yet.
        </p>
      ) : null}

      <ul className="flex flex-col gap-2.5">
        {servers.map((server, index) => {
          const connected = snapshot.serverId === server.id && active;
          const connecting = pending && snapshot.serverId === server.id;
          const unavailable = server.status === 'offline' || server.status === 'maintenance';
          return (
            <li key={server.id} className="relative animate-rise" style={{ animationDelay: `${50 + index * 60}ms` }}>
              <button
                type="button"
                onClick={() => void connect(server.id)}
                disabled={busy || unavailable || connected}
                aria-label={connected ? `${server.name}, connected` : `Connect to ${server.name}`}
                className={clsx(
                  'panel-tile flex h-[64px] w-full items-center gap-3.5 px-4 text-left transition-all duration-200 ease-[var(--ease-out)]',
                  'hover:border-line active:scale-[0.99] disabled:cursor-default',
                  server.removable && 'pr-14',
                  connected
                    ? 'border-signal/45 bg-signal/8'
                    : unavailable
                      ? 'opacity-50'
                      : '',
                )}
              >
                <CountryFlag countryCode={server.countryCode} className="h-5 w-7 shrink-0 rounded-[3px]" />
                <span className="flex-1 truncate text-[16px] font-medium text-ink">{server.name}</span>
                {connected ? (
                  <span className="flex items-center gap-1.5 text-[13px] font-medium text-signal">
                    <Check className="h-4 w-4" aria-hidden />
                    On
                  </span>
                ) : connecting ? (
                  <span className="flex items-center gap-1.5 text-[13px] font-medium text-warn">
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
                    Connecting
                  </span>
                ) : (
                  <span className="font-mono text-[13px] tabular text-ink-faint">
                    {formatPing(server.clientPingMs ?? server.latencyMs)}
                  </span>
                )}
              </button>
              {server.removable ? (
                <button
                  type="button"
                  onClick={() => {
                    if (window.confirm(`Remove ${server.name} from this computer?`)) void removeImported(server.id);
                  }}
                  disabled={busy || connected || connecting}
                  aria-label={`Remove ${server.name}`}
                  title="Remove"
                  className="absolute right-2.5 top-1/2 grid h-10 w-10 -translate-y-1/2 place-items-center rounded-full text-ink-faint transition-colors duration-150 hover:bg-danger/10 hover:text-danger disabled:pointer-events-none disabled:opacity-40"
                >
                  <Trash2 className="h-4 w-4" aria-hidden />
                </button>
              ) : null}
            </li>
          );
        })}
      </ul>

      <button
        type="button"
        onClick={() => void importConfig()}
        disabled={busy}
        className="flex min-h-[56px] w-full items-center gap-3.5 rounded-[var(--radius-panel)] border border-dashed border-line px-4 py-3 text-left transition-colors duration-150 hover:border-signal/45 hover:bg-raised/30 disabled:opacity-60"
      >
        <FileUp className="h-5 w-7 shrink-0 text-ink-muted" aria-hidden />
        <span className="flex flex-col gap-0.5">
          <span className="text-[15px] font-medium text-ink">Import config</span>
          <span className="text-[12px] leading-snug text-ink-faint">
            Connect straight to your own WireGuard server. The file stays on this computer.
          </span>
        </span>
      </button>
    </div>
  );
}
