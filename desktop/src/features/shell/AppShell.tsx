import clsx from 'clsx';
import { Globe2, LogOut, Power, SlidersHorizontal } from 'lucide-react';
import type { ReactNode } from 'react';
import { useSessionStore } from '@/store/useSessionStore';
import { LogoMark } from '@/shared/ui/LogoMark';

export type View = 'connection' | 'locations' | 'settings';

const NAV: Array<{ id: View; label: string; icon: typeof Power }> = [
  { id: 'connection', label: 'Connection', icon: Power },
  { id: 'locations', label: 'Locations', icon: Globe2 },
  { id: 'settings', label: 'Settings', icon: SlidersHorizontal },
];

interface AppShellProps {
  view: View;
  onNavigate: (view: View) => void;
  children: ReactNode;
}

/**
 * Two shapes of the same shell: a floating tab bar with a slim header on a
 * phone-sized window, and a fixed glass sidebar once the window is wide.
 */
export function AppShell({ view, onNavigate, children }: AppShellProps) {
  const session = useSessionStore((s) => s.session);
  const logout = useSessionStore((s) => s.logout);
  const user = session.user;

  return (
    <div className="flex h-full flex-col lg:grid lg:grid-cols-[228px_1fr]">
      <header className="flex h-14 shrink-0 items-center gap-2.5 border-b border-line-soft/50 bg-ground/40 px-4 backdrop-blur-xl lg:hidden">
        <LogoMark size={22} className="text-signal" />
        <span className="font-display text-[17px] tracking-tight text-ink">Aegis</span>
        <button
          type="button"
          onClick={() => void logout()}
          aria-label="Sign out"
          className="ml-auto -mr-2 grid h-11 w-11 shrink-0 place-items-center rounded-[var(--radius-tile)] text-ink-muted transition-colors duration-150 hover:bg-danger/10 hover:text-danger active:scale-95"
        >
          <LogOut className="h-[18px] w-[18px]" aria-hidden />
        </button>
      </header>

      <main className="min-h-0 flex-1 overflow-y-auto lg:order-2 lg:h-full">{children}</main>

      <aside className="mx-3 mb-3 flex shrink-0 flex-col overflow-hidden rounded-[20px] border border-line-soft/55 bg-surface/70 px-2 shadow-[0_20px_40px_-28px_oklch(0.05_0.02_252/0.95)] backdrop-blur-xl lg:order-1 lg:m-0 lg:h-full lg:rounded-none lg:border-0 lg:border-r lg:border-line-soft/50 lg:bg-surface/35 lg:px-3 lg:py-5 lg:shadow-none">
        <div className="hidden items-center gap-2.5 px-2 lg:flex">
          <LogoMark size={26} className="text-signal" />
          <span className="font-display text-[19px] tracking-tight text-ink">Aegis</span>
          <span className="ml-auto rounded-full border border-line-soft px-2 py-0.5 font-mono text-[11px] text-ink-faint">
            WG
          </span>
        </div>

        <nav className="flex items-stretch lg:mt-7 lg:flex-col lg:gap-1" aria-label="Primary">
          {NAV.map((item) => {
            const Icon = item.icon;
            const active = view === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onNavigate(item.id)}
                aria-current={active ? 'page' : undefined}
                className={clsx(
                  'relative flex h-16 flex-1 flex-col items-center justify-center gap-1 text-[11px] transition-colors duration-200 active:scale-[0.97]',
                  'lg:h-11 lg:flex-none lg:flex-row lg:justify-start lg:gap-3 lg:rounded-[var(--radius-tile)] lg:px-3 lg:text-[15px]',
                  active
                    ? 'text-signal lg:bg-signal/12'
                    : 'text-ink-muted hover:text-ink lg:hover:bg-raised/50',
                )}
              >
                <span
                  className={clsx(
                    'absolute left-0 top-1/2 hidden h-6 w-[3px] -translate-y-1/2 rounded-full bg-signal transition-all duration-200 ease-[var(--ease-out)] lg:block',
                    active ? 'scale-y-100 opacity-100' : 'scale-y-0 opacity-0',
                  )}
                  aria-hidden
                />
                <span
                  className={clsx(
                    'grid h-8 w-12 place-items-center rounded-full transition-all duration-200 ease-[var(--ease-out)] lg:h-auto lg:w-auto lg:bg-transparent',
                    active
                      ? 'bg-signal/15 shadow-[0_0_20px_-6px_oklch(0.8_0.13_178/0.75)] lg:bg-transparent lg:shadow-none'
                      : '',
                  )}
                >
                  <Icon className="h-[18px] w-[18px]" aria-hidden strokeWidth={active ? 2 : 1.7} />
                </span>
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="mt-auto hidden border-t border-line-soft/60 pt-4 lg:block">
          <div className="px-2">
            <p className="truncate text-sm font-medium text-ink">{user?.displayName || 'Signed in'}</p>
            <p className="truncate text-[12px] text-ink-faint">{user?.email}</p>
          </div>
          <button
            type="button"
            onClick={() => void logout()}
            className="mt-3 flex h-10 w-full items-center gap-2.5 rounded-[var(--radius-tile)] px-3 text-sm text-ink-muted transition-colors duration-150 hover:bg-danger/10 hover:text-danger"
          >
            <LogOut className="h-4 w-4" aria-hidden />
            Sign out
          </button>
        </div>
      </aside>
    </div>
  );
}
