import { useEffect, useMemo, useState } from 'react';
import clsx from 'clsx';
import type { TunnelSnapshot, TunnelStatus } from '@shared/types';
import { formatDuration } from '@/lib/format';

interface TunnelDialProps {
  snapshot: TunnelSnapshot;
  locationLabel: string | null;
  busy: boolean;
  onConnect: () => void;
  onDisconnect: () => void;
}

const CENTER = 170;
const SIZE = 340;

const CONNECTING: TunnelStatus[] = ['provisioning', 'starting', 'handshake_wait', 'reconnecting'];

const STATE_COPY: Record<string, string> = {
  provisioning: 'Requesting config',
  starting: 'Starting',
  handshake_wait: 'Handshaking',
  disconnecting: 'Stopping',
};

function statusLine(snapshot: TunnelSnapshot): string {
  if (snapshot.status === 'reconnecting') {
    return `Retry ${Math.max(1, snapshot.attempt)}`;
  }
  return STATE_COPY[snapshot.status] ?? '';
}

export function TunnelDial({ snapshot, locationLabel, busy, onConnect, onDisconnect }: TunnelDialProps) {
  const connected = snapshot.status === 'connected';
  const connecting = CONNECTING.includes(snapshot.status);
  const disconnecting = snapshot.status === 'disconnecting';
  const failed = snapshot.status === 'error';
  const active = connected || connecting || disconnecting;

  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!connected) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [connected]);

  const seconds = connected && snapshot.connectedAt ? (now - Date.parse(snapshot.connectedAt)) / 1000 : 0;

  const ticks = useMemo(() => {
    return Array.from({ length: 60 }, (_, i) => {
      const angle = ((i * 6 - 90) * Math.PI) / 180;
      const major = i % 5 === 0;
      const r1 = major ? 150 : 153;
      const r2 = 160;
      return {
        key: i,
        x1: CENTER + r1 * Math.cos(angle),
        y1: CENTER + r1 * Math.sin(angle),
        x2: CENTER + r2 * Math.cos(angle),
        y2: CENTER + r2 * Math.sin(angle),
        major,
      };
    });
  }, []);

  const ringR = 136;
  const circ = 2 * Math.PI * ringR;
  const segDeg = (deg: number) => (circ * deg) / 360;

  const ringColor = connected
    ? 'var(--color-signal)'
    : connecting
      ? 'var(--color-warn)'
      : failed
        ? 'var(--color-danger)'
        : 'var(--color-line)';

  const centerWord = connected
    ? ''
    : connecting
      ? 'Connecting'
      : disconnecting
        ? 'Stopping'
        : failed
          ? 'Retry'
          : 'Connect';

  const handleClick = () => {
    if (busy) return;
    if (active) onDisconnect();
    else onConnect();
  };

  const ariaLabel = connected
    ? `Disconnect from ${locationLabel ?? 'VPN'}`
    : connecting
      ? 'Cancel connection attempt'
      : failed
        ? 'Retry connection'
        : `Connect to ${locationLabel ?? 'VPN'}`;

  return (
    <div className="relative flex w-full max-w-[340px] flex-col items-center">
      <button
        type="button"
        onClick={handleClick}
        disabled={busy}
        aria-label={ariaLabel}
        aria-busy={busy || connecting}
        className={clsx(
          'group relative aspect-square w-full max-w-[340px] rounded-full transition-transform duration-200 ease-[var(--ease-out)]',
          'active:scale-[0.985] disabled:cursor-progress',
        )}
      >
        {connected ? (
          <span
            className="absolute inset-[8%] rounded-full animate-breathe blur-2xl"
            style={{ background: 'radial-gradient(circle at 50% 50%, oklch(0.8 0.13 178 / 0.22), transparent 68%)' }}
            aria-hidden
          />
        ) : null}
        {!active && !failed ? (
          <span
            className="absolute inset-[10%] rounded-full opacity-0 blur-2xl transition-opacity duration-500 group-hover:opacity-100"
            style={{ background: 'radial-gradient(circle at 50% 50%, oklch(0.72 0.12 250 / 0.16), transparent 68%)' }}
            aria-hidden
          />
        ) : null}
        {connecting ? (
          <span
            className="absolute inset-[17.6%] rounded-full border border-warn/40 animate-ring-pulse"
            aria-hidden
          />
        ) : null}

        <svg viewBox={`0 0 ${SIZE} ${SIZE}`} className="absolute inset-0 h-full w-full" aria-hidden>
          {ticks.map((t) => (
            <line
              key={t.key}
              x1={t.x1}
              y1={t.y1}
              x2={t.x2}
              y2={t.y2}
              stroke={
                connected && t.major
                  ? 'var(--color-signal)'
                  : t.major
                    ? 'var(--color-line)'
                    : 'var(--color-line-soft)'
              }
              strokeWidth={t.major ? 1.6 : 1}
              strokeLinecap="round"
              opacity={connected && t.major ? 0.55 : active && t.major ? 0.9 : 0.75}
            />
          ))}

          <circle
            cx={CENTER}
            cy={CENTER}
            r={ringR}
            fill="none"
            stroke="var(--color-line-soft)"
            strokeWidth="10"
            opacity={0.55}
          />

          {connected ? (
            <>
              <circle
                cx={CENTER}
                cy={CENTER}
                r={ringR}
                fill="none"
                stroke={ringColor}
                strokeWidth="10"
                strokeLinecap="round"
                strokeDasharray={`${segDeg(74)} ${segDeg(46)}`}
                className="origin-center animate-ring-spin [animation-duration:12s]"
                opacity={0.9}
              />
              <circle
                cx={CENTER}
                cy={CENTER}
                r={ringR}
                fill="none"
                stroke="var(--color-signal-strong)"
                strokeWidth="10"
                strokeLinecap="round"
                strokeDasharray={`${segDeg(26)} ${segDeg(334)}`}
                className="origin-center animate-sweep"
                opacity={0.85}
              />
            </>
          ) : null}

          {connecting ? (
            <circle
              cx={CENTER}
              cy={CENTER}
              r={ringR}
              fill="none"
              stroke={ringColor}
              strokeWidth="10"
              strokeLinecap="round"
              strokeDasharray={`${segDeg(42)} ${segDeg(18)}`}
              className="origin-center animate-ring-spin [animation-duration:1.5s]"
            />
          ) : null}

          {!active && !failed ? (
            <circle
              cx={CENTER}
              cy={CENTER}
              r={ringR}
              fill="none"
              stroke={ringColor}
              strokeWidth="6"
              strokeLinecap="round"
              strokeDasharray={`${segDeg(1.1)} ${segDeg(4.9)}`}
              className="origin-center transition-opacity duration-300 group-hover:opacity-100"
              opacity={0.55}
            />
          ) : null}

          {failed ? (
            <circle
              cx={CENTER}
              cy={CENTER}
              r={ringR}
              fill="none"
              stroke={ringColor}
              strokeWidth="10"
              strokeLinecap="round"
              strokeDasharray={`${segDeg(60)} ${segDeg(300)}`}
              opacity={0.9}
            />
          ) : null}
        </svg>

        <span
          className={clsx(
            'absolute inset-[24.7%] flex flex-col items-center justify-center gap-1 rounded-full border transition-all duration-500 ease-[var(--ease-out)]',
            'shadow-[inset_0_1px_0_0_oklch(0.95_0.012_250/0.07),0_26px_46px_-30px_oklch(0.04_0.02_252/1)]',
            connected
              ? 'border-signal/35 bg-[radial-gradient(120%_120%_at_50%_0%,oklch(0.32_0.06_180/0.85),oklch(0.2_0.025_252/0.92))]'
              : failed
                ? 'border-danger/35 bg-[radial-gradient(120%_120%_at_50%_0%,oklch(0.3_0.05_22/0.8),oklch(0.19_0.025_252/0.92))]'
                : 'border-line-soft/70 bg-[radial-gradient(120%_120%_at_50%_0%,oklch(0.26_0.03_252/0.9),oklch(0.17_0.022_252/0.94))] group-hover:border-line',
          )}
        >
          {connected ? (
            <>
              <span className="font-mono text-[34px] leading-none tracking-tight tabular text-ink lg:text-[42px]">
                {formatDuration(seconds)}
              </span>
              <span className="flex items-center gap-1.5 text-sm text-signal">
                <span className="h-1.5 w-1.5 rounded-full bg-signal animate-glow" aria-hidden />
                Connected
              </span>
            </>
          ) : (
            <>
              <span
                className={clsx(
                  'font-display text-[27px] leading-none tracking-tight lg:text-[32px]',
                  failed ? 'text-danger' : connecting ? 'text-warn' : 'text-ink',
                )}
              >
                {centerWord}
              </span>
              <span className="px-6 text-center text-[13px] leading-tight text-ink-muted">
                {connecting
                  ? statusLine(snapshot)
                  : disconnecting
                    ? 'Stopping'
                    : failed
                      ? 'Tap to retry'
                      : locationLabel
                        ? `via ${locationLabel}`
                        : 'No location'}
              </span>
            </>
          )}
        </span>
      </button>
    </div>
  );
}
