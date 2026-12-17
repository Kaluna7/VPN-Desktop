import { useEffect } from 'react';
import { useSettingsStore } from '@/store/useSettingsStore';
import { Toggle } from '@/shared/ui/Toggle';

interface RowProps {
  title: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (next: boolean) => void;
}

function SettingRow({ title, checked, disabled, onChange }: RowProps) {
  return (
    <div className="flex items-center justify-between gap-4 border-b border-line-soft/50 py-4 last:border-b-0">
      <span className="text-[15px] font-medium text-ink">{title}</span>
      <Toggle checked={checked} onChange={onChange} label={title} disabled={disabled} />
    </div>
  );
}

export function SettingsPage() {
  const settings = useSettingsStore((s) => s.settings);
  const error = useSettingsStore((s) => s.error);
  const load = useSettingsStore((s) => s.load);
  const update = useSettingsStore((s) => s.update);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="mx-auto flex w-full max-w-[420px] flex-col gap-4 px-4 py-6 lg:max-w-[460px] lg:py-10">
      <h1 className="animate-rise font-display text-[26px] leading-none tracking-tight text-ink">Settings</h1>

      {error ? (
        <p
          className="rounded-[var(--radius-tile)] border border-danger/30 bg-danger/10 px-3 py-2 text-[13px] text-danger"
          role="alert"
        >
          {error}
        </p>
      ) : null}

      <section className="panel animate-rise px-4 py-1" style={{ animationDelay: '60ms' }} aria-label="Protection">
        <SettingRow
          title="Kill switch"
          checked={settings.killSwitch}
          onChange={(next) => void update({ killSwitch: next })}
        />
        <SettingRow
          title="IPv6 protection"
          checked={settings.ipv6Block}
          onChange={(next) => void update({ ipv6Block: next })}
        />
        <SettingRow
          title="DNS protection"
          checked={settings.dnsLeakProtection}
          onChange={(next) => void update({ dnsLeakProtection: next })}
        />
        <SettingRow
          title="Auto reconnect"
          checked={settings.autoReconnect}
          onChange={(next) => void update({ autoReconnect: next })}
        />
        <SettingRow
          title="Fall back to an Aegis server when a direct config fails"
          checked={settings.directFallback}
          onChange={(next) => void update({ directFallback: next })}
        />
      </section>
    </div>
  );
}
