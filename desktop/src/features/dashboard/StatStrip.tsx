import clsx from 'clsx';
import type { TunnelSnapshot } from '@shared/types';
import { formatRate } from '@/lib/format';

interface TileProps {
  label: string;
  value: string;
  unit?: string;
  tone?: 'default' | 'live' | 'muted';
  wide?: boolean;
}

function Tile({ label, value, unit, tone = 'default', wide = false }: TileProps) {
  return (
    <div
      className={clsx(
        'panel-tile flex min-w-0 flex-col gap-1.5 px-4 py-3.5 transition-[border-color,transform] duration-200 ease-[var(--ease-out)] hover:-translate-y-px',
        wide && 'col-span-2',
        tone === 'live' ? 'border-signal/30' : 'hover:border-line',
      )}
    >
      <span className="text-[12px] text-ink-faint">{label}</span>
      <div className="flex items-baseline gap-1">
        <span
          className={clsx(
            'truncate font-mono text-[19px] leading-none tabular tracking-tight sm:text-[22px]',
            tone === 'live' ? 'text-signal' : tone === 'muted' ? 'text-ink-faint' : 'text-ink',
          )}
        >
          {value}
        </span>
        {unit ? <span className="text-[12px] text-ink-faint">{unit}</span> : null}
      </div>
    </div>
  );
}

export function StatStrip({ snapshot }: { snapshot: TunnelSnapshot }) {
  const live = snapshot.status === 'connected';
  const down = formatRate(live ? snapshot.downloadBps : null);
  const up = formatRate(live ? snapshot.uploadBps : null);

  return (
    <div className="grid grid-cols-2 gap-3">
      <Tile
        wide
        label="Public IP"
        value={snapshot.publicIp ?? (live ? '···' : '—')}
        tone={snapshot.publicIp ? 'default' : 'muted'}
      />
      <Tile label="Down" value={down.value} unit={down.unit} tone={live ? 'live' : 'muted'} />
      <Tile label="Up" value={up.value} unit={up.unit} tone={live ? 'default' : 'muted'} />
    </div>
  );
}
