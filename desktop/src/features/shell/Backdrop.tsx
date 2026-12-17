import { useTunnelStore } from '@/store/useTunnelStore';
import type { TunnelStatus } from '@shared/types';

type Tone = 'idle' | 'busy' | 'connected' | 'error';

const BUSY: TunnelStatus[] = ['provisioning', 'starting', 'handshake_wait', 'reconnecting', 'disconnecting'];

function toneOf(status: TunnelStatus): Tone {
  if (status === 'connected') return 'connected';
  if (status === 'error') return 'error';
  return BUSY.includes(status) ? 'busy' : 'idle';
}

/**
 * The room the app sits in: static colour fields and an instrument grid.
 * Nothing here animates: viewport-sized layers that drift forever, under a
 * blend-mode grain and blurred glass panels, made the compositor repaint the
 * whole window every frame and kept the Mac's GPU and CPU busy.
 */
const TONE_GLOW: Record<Tone, string> = {
  idle: 'oklch(0.62 0.15 262 / 0.20)',
  busy: 'oklch(0.83 0.14 78 / 0.17)',
  connected: 'oklch(0.8 0.13 178 / 0.24)',
  error: 'oklch(0.68 0.19 22 / 0.18)',
};

/**
 * Fixed backdrop behind every screen. The status glow changes with the tunnel
 * state, so the room quietly answers what the app is doing.
 */
export function Backdrop() {
  const status = useTunnelStore((s) => s.snapshot.status);
  const tone = toneOf(status);

  return (
    <div className="pointer-events-none fixed inset-0 overflow-hidden" aria-hidden>
      <div className="absolute inset-0 bg-ground" />

      <div
        className="absolute -left-[32%] -top-[28%] h-[78vh] w-[78vh] rounded-full transition-[background] duration-700"
        style={{
          background: `radial-gradient(circle at 50% 50%, ${TONE_GLOW[tone]} 0%, transparent 68%)`,
        }}
      />
      <div
        className="absolute -right-[38%] -bottom-[26%] h-[86vh] w-[86vh] rounded-full"
        style={{
          background: 'radial-gradient(circle at 50% 50%, oklch(0.52 0.17 288 / 0.22) 0%, transparent 68%)',
        }}
      />
      <div
        className="absolute -right-[18%] -top-[12%] h-[58vh] w-[58vh] rounded-full"
        style={{
          background: 'radial-gradient(circle at 50% 50%, oklch(0.56 0.17 292 / 0.24) 0%, transparent 68%)',
        }}
      />
      <div
        className="absolute -left-[16%] top-[42%] h-[44vh] w-[44vh] rounded-full"
        style={{
          background: 'radial-gradient(circle at 50% 50%, oklch(0.72 0.1 206 / 0.14) 0%, transparent 70%)',
        }}
      />

      <div className="absolute inset-0 bg-grid opacity-70" />

      {/* Vignette keeps the edges quiet so panels read as lit from the centre. */}
      <div
        className="absolute inset-0"
        style={{
          background:
            'radial-gradient(130% 100% at 50% 0%, transparent 40%, oklch(0.11 0.02 252 / 0.85) 100%)',
        }}
      />
    </div>
  );
}
