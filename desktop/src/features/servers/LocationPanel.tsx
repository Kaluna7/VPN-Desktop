import { ChevronDown, MapPin } from 'lucide-react';
import type { ServerInfo } from '@shared/types';
import { formatPing } from '@/lib/format';
import { CountryFlag } from '@/shared/ui/CountryFlag';

interface LocationPanelProps {
  servers: ServerInfo[];
  loading: boolean;
  error: string | null;
  selectedId: string | null;
  connectedServerId: string | null;
  locked: boolean;
  onSelect: (id: string) => void;
  onRetry: () => void;
}

/** One row: the whole location switch in a single control. */
export function LocationPanel({
  servers,
  loading,
  error,
  selectedId,
  connectedServerId,
  locked,
  onSelect,
  onRetry,
}: LocationPanelProps) {
  const selected = servers.find((s) => s.id === selectedId) ?? null;
  const ping = selected ? (selected.clientPingMs ?? selected.latencyMs) : null;
  const inUse = Boolean(connectedServerId) && connectedServerId === selectedId;

  if (loading && servers.length === 0) {
    return <div className="panel h-[60px] animate-pulse" aria-hidden />;
  }

  return (
    <div className="flex flex-col gap-2">
      <div className="panel relative flex items-center">
        <label htmlFor="server-select" className="sr-only">
          Location
        </label>
        {selected ? (
          <CountryFlag
            countryCode={selected.countryCode}
            className="pointer-events-none absolute left-4 h-[18px] w-[27px] rounded-[2px]"
          />
        ) : (
          <MapPin className="pointer-events-none absolute left-4 h-[18px] w-[18px] text-ink-faint" aria-hidden />
        )}

        <select
          id="server-select"
          value={selectedId ?? ''}
          onChange={(event) => onSelect(event.target.value)}
          disabled={locked || servers.length === 0}
          className="h-[60px] w-full appearance-none truncate bg-transparent pl-[58px] pr-[92px] text-[16px] font-medium text-ink outline-none disabled:opacity-60"
        >
          {servers.length === 0 ? <option value="">No locations</option> : null}
          {servers.map((server) => (
            <option key={server.id} value={server.id}>
              {server.name}
            </option>
          ))}
        </select>

        <span className="pointer-events-none absolute right-10 flex items-center gap-2 font-mono text-[13px] tabular text-ink-faint">
          {inUse ? <span className="h-1.5 w-1.5 rounded-full bg-signal animate-glow" aria-hidden /> : null}
          {formatPing(ping)}
        </span>
        <ChevronDown className="pointer-events-none absolute right-4 h-4 w-4 text-ink-faint" aria-hidden />
      </div>

      {error ? (
        <div
          className="flex items-center justify-between gap-3 rounded-[var(--radius-tile)] border border-danger/30 bg-danger/10 px-3 py-2 text-[13px] text-danger"
          role="alert"
        >
          <span className="truncate">{error}</span>
          <button
            type="button"
            onClick={onRetry}
            className="shrink-0 rounded-lg px-2 py-1 font-medium transition-colors hover:bg-danger/15"
          >
            Retry
          </button>
        </div>
      ) : null}

      {locked ? <p className="px-1 text-[12px] text-ink-faint">Disconnect to switch location.</p> : null}
    </div>
  );
}
