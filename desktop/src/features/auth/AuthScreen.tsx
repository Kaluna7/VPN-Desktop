import { useState, type FormEvent } from 'react';
import clsx from 'clsx';
import { Loader2 } from 'lucide-react';
import { useSessionStore } from '@/store/useSessionStore';
import { bridgeAvailable } from '@/lib/bridge';
import { LogoMark } from '@/shared/ui/LogoMark';

type Mode = 'login' | 'register';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const INPUT_CLASS =
  'h-11 w-full rounded-[var(--radius-tile)] border border-line-soft/70 bg-raised/50 px-3.5 text-[15px] text-ink ' +
  'shadow-[inset_0_1px_0_0_oklch(0.95_0.012_250/0.05)] transition-all duration-200 placeholder:text-ink-faint ' +
  'hover:border-line focus-visible:border-signal/60 focus-visible:shadow-[0_0_0_3px_oklch(0.8_0.13_178/0.16)]';

export function AuthScreen() {
  const login = useSessionStore((s) => s.login);
  const register = useSessionStore((s) => s.register);
  const busy = useSessionStore((s) => s.busy);
  const error = useSessionStore((s) => s.error);
  const clearError = useSessionStore((s) => s.clearError);

  const [mode, setMode] = useState<Mode>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [fieldError, setFieldError] = useState<string | null>(null);

  const switchMode = (next: Mode) => {
    setMode(next);
    setFieldError(null);
    clearError();
  };

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setFieldError(null);
    if (!EMAIL_RE.test(email.trim())) {
      setFieldError('Enter a valid email address.');
      return;
    }
    if (mode === 'register' && password.length < 12) {
      setFieldError('Password must be at least 12 characters.');
      return;
    }
    if (mode === 'register' && displayName.trim().length === 0) {
      setFieldError('Add a display name.');
      return;
    }
    if (mode === 'login' && password.length === 0) {
      setFieldError('Enter your password.');
      return;
    }
    if (mode === 'login') await login(email.trim(), password);
    else await register(email.trim(), password, displayName.trim());
  };

  const message = fieldError ?? error;

  return (
    <div className="grid h-full grid-cols-1 lg:grid-cols-[1.05fr_1fr]">
      <section className="relative hidden flex-col justify-between overflow-hidden p-12 lg:flex">
        <div
          className="pointer-events-none absolute -right-56 -top-40 h-[720px] w-[720px] rounded-full animate-drift-c"
          style={{
            background: 'radial-gradient(circle at 50% 50%, oklch(0.8 0.13 178 / 0.14) 0%, transparent 66%)',
          }}
          aria-hidden
        />
        <svg viewBox="0 0 600 600" className="pointer-events-none absolute -right-40 -top-24 h-[640px] w-[640px] opacity-70" aria-hidden>
          <circle cx="300" cy="300" r="250" fill="none" stroke="var(--color-line-soft)" strokeWidth="1.5" />
          <circle cx="300" cy="300" r="205" fill="none" stroke="var(--color-line)" strokeWidth="1.2" strokeDasharray="3 9" />
          <circle
            cx="300"
            cy="300"
            r="150"
            fill="none"
            stroke="var(--color-signal)"
            strokeWidth="3"
            strokeLinecap="round"
            strokeDasharray="250 693"
            opacity="0.55"
            style={{ transformOrigin: '300px 300px', animation: 'spin 24s linear infinite' }}
          />
          <circle cx="300" cy="300" r="92" fill="none" stroke="var(--color-line)" strokeWidth="1.2" />
          <circle cx="300" cy="300" r="14" fill="var(--color-signal)" opacity="0.8" className="animate-glow" />
        </svg>

        <div className="relative flex items-center gap-2.5 text-signal">
          <LogoMark size={30} />
          <span className="font-display text-[22px] tracking-tight text-ink">Aegis VPN</span>
        </div>

        <p className="relative max-w-[16ch] font-display text-[56px] leading-[1.02] tracking-tight text-ink">
          Private by design.
        </p>
      </section>

      <section className="flex items-center justify-center px-4 py-8 sm:px-8 sm:py-10">
        <div className="panel w-full max-w-[420px] animate-rise p-5 sm:p-7">
          <div className="mb-6 flex items-center gap-3 lg:hidden">
            <span className="relative grid h-12 w-12 place-items-center">
              <svg viewBox="0 0 48 48" className="absolute inset-0 h-full w-full" aria-hidden>
                <circle cx="24" cy="24" r="21" fill="none" stroke="var(--color-line-soft)" strokeWidth="1" />
                <circle
                  cx="24"
                  cy="24"
                  r="21"
                  fill="none"
                  stroke="var(--color-signal)"
                  strokeWidth="1.8"
                  strokeLinecap="round"
                  strokeDasharray="38 132"
                  style={{ transformOrigin: '24px 24px', animation: 'spin 9s linear infinite' }}
                />
              </svg>
              <LogoMark size={22} className="text-signal" />
            </span>
            <span className="font-display text-[20px] tracking-tight text-ink">Aegis VPN</span>
          </div>

          <h1 className="font-display text-[30px] leading-tight tracking-tight text-ink sm:text-[34px]">
            {mode === 'login' ? 'Sign in' : 'Create account'}
          </h1>

          {!bridgeAvailable ? (
            <p className="mt-6 rounded-[var(--radius-tile)] border border-warn/30 bg-warn/10 px-4 py-3 text-sm text-warn" role="status">
              Open Aegis VPN from the desktop app to sign in.
            </p>
          ) : null}

          <div className="mt-7 grid grid-cols-2 gap-1 rounded-[var(--radius-tile)] border border-line-soft/70 bg-ground/40 p-1" role="tablist" aria-label="Authentication mode">
            {(['login', 'register'] as Mode[]).map((m) => (
              <button
                key={m}
                type="button"
                role="tab"
                aria-selected={mode === m}
                onClick={() => switchMode(m)}
                className={clsx(
                  'h-11 rounded-[10px] text-sm font-medium transition-all duration-200 ease-[var(--ease-out)]',
                  mode === m
                    ? 'bg-raised text-ink shadow-[0_1px_0_0_oklch(0.95_0.012_250/0.06)_inset]'
                    : 'text-ink-muted hover:text-ink',
                )}
              >
                {m === 'login' ? 'Sign in' : 'Create account'}
              </button>
            ))}
          </div>

          <form onSubmit={(e) => void onSubmit(e)} className="mt-5 flex flex-col gap-4" noValidate>
            {mode === 'register' ? (
              <div>
                <label htmlFor="displayName" className="mb-1.5 block text-[13px] text-ink-muted">
                  Display name
                </label>
                <input
                  id="displayName"
                  type="text"
                  autoComplete="name"
                  maxLength={80}
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  className={INPUT_CLASS}
                  placeholder="Ana"
                />
              </div>
            ) : null}

            <div>
              <label htmlFor="email" className="mb-1.5 block text-[13px] text-ink-muted">
                Email
              </label>
              <input
                id="email"
                type="email"
                autoComplete="email"
                maxLength={254}
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className={INPUT_CLASS}
                placeholder="you@example.com"
              />
            </div>

            <div>
              <label htmlFor="password" className="mb-1.5 block text-[13px] text-ink-muted">
                Password
              </label>
              <input
                id="password"
                type="password"
                autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                maxLength={256}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className={INPUT_CLASS}
                placeholder={mode === 'register' ? 'At least 12 characters' : 'Your password'}
              />
            </div>

            {message ? (
              <p className="animate-fade-up rounded-[var(--radius-tile)] border border-danger/30 bg-danger/10 px-4 py-2.5 text-sm text-danger" role="alert">
                {message}
              </p>
            ) : null}

            <button
              type="submit"
              disabled={busy || !bridgeAvailable}
              className="mt-1 inline-flex h-12 items-center justify-center gap-2 rounded-[var(--radius-tile)] bg-signal text-[15px] font-semibold text-signal-ink shadow-[0_14px_32px_-16px_oklch(0.8_0.13_178/0.95)] transition-all duration-150 hover:bg-signal-strong hover:shadow-[0_18px_38px_-16px_oklch(0.8_0.13_178/1)] active:scale-[0.99] disabled:cursor-not-allowed disabled:bg-raised disabled:text-ink-faint disabled:shadow-none"
            >
              {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : null}
              {mode === 'login' ? 'Sign in' : 'Create account'}
            </button>
          </form>
        </div>
      </section>
    </div>
  );
}
