export function formatDuration(totalSeconds: number): string {
  const s = Math.max(0, Math.floor(totalSeconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  const mm = String(m).padStart(2, '0');
  const ss = String(sec).padStart(2, '0');
  return h > 0 ? `${h}:${mm}:${ss}` : `${mm}:${ss}`;
}

export function formatRate(bytesPerSecond: number | null): { value: string; unit: string } {
  if (bytesPerSecond === null || Number.isNaN(bytesPerSecond)) return { value: '0.0', unit: 'KB/s' };
  const bits = bytesPerSecond * 8;
  if (bits >= 1_000_000_000) return { value: (bits / 1_000_000_000).toFixed(2), unit: 'Gb/s' };
  if (bits >= 1_000_000) return { value: (bits / 1_000_000).toFixed(1), unit: 'Mb/s' };
  if (bits >= 1_000) return { value: (bits / 1_000).toFixed(0), unit: 'Kb/s' };
  return { value: bits.toFixed(0), unit: 'b/s' };
}

export function formatPing(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return '···';
  return `${Math.round(ms)} ms`;
}

export function formatRelative(iso: string | null, now: number = Date.now()): string {
  if (!iso) return 'never';
  const then = Date.parse(iso);
  if (Number.isNaN(then)) return 'unknown';
  const diff = Math.max(0, Math.round((now - then) / 1000));
  if (diff < 5) return 'just now';
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

export function countryName(code: string): string {
  switch (code.toUpperCase()) {
    case 'SG':
      return 'Singapore';
    case 'US':
      return 'United States';
    default:
      return code.toUpperCase();
  }
}
