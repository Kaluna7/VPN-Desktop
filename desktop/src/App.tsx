import { useEffect, useState } from 'react';
import { useSessionStore } from '@/store/useSessionStore';
import { useTunnelStore } from '@/store/useTunnelStore';
import { useServerStore } from '@/store/useServerStore';
import { useSettingsStore } from '@/store/useSettingsStore';
import { AuthScreen } from '@/features/auth/AuthScreen';
import { AppShell, type View } from '@/features/shell/AppShell';
import { Backdrop } from '@/features/shell/Backdrop';
import { DashboardPage } from '@/features/dashboard/DashboardPage';
import { ServersPage } from '@/features/servers/ServersPage';
import { SettingsPage } from '@/features/settings/SettingsPage';
import { LogoMark } from '@/shared/ui/LogoMark';

function Splash() {
  return (
    <div className="flex h-full items-center justify-center">
      <div className="flex flex-col items-center gap-4">
        <LogoMark size={34} className="text-signal animate-breathe" />
        <span className="text-sm text-ink-faint">Starting Aegis VPN</span>
      </div>
    </div>
  );
}

export default function App() {
  const ready = useSessionStore((s) => s.ready);
  const authenticated = useSessionStore((s) => s.session.authenticated);
  const initSession = useSessionStore((s) => s.init);

  const initTunnel = useTunnelStore((s) => s.init);
  const refreshServers = useServerStore((s) => s.refresh);
  const measurePing = useServerStore((s) => s.measurePing);
  const loadSettings = useSettingsStore((s) => s.load);

  const [view, setView] = useState<View>('connection');

  useEffect(() => {
    void initSession();
  }, [initSession]);

  useEffect(() => {
    if (!ready || !authenticated) return;
    void loadSettings();
    void initTunnel();

    let cancelled = false;
    const syncServers = async () => {
      await refreshServers();
      if (cancelled) return;
      const ids = useServerStore.getState().servers.map((s) => s.id);
      await Promise.all(ids.map((id) => measurePing(id)));
    };
    void syncServers();

    const timer = window.setInterval(() => void syncServers(), 60_000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [ready, authenticated, loadSettings, initTunnel, refreshServers, measurePing]);

  useEffect(() => {
    if (!authenticated) setView('connection');
  }, [authenticated]);

  if (!ready) {
    return (
      <>
        <Backdrop />
        <div className="relative z-10 h-full">
          <Splash />
        </div>
      </>
    );
  }
  if (!authenticated) {
    return (
      <>
        <Backdrop />
        <div className="relative z-10 h-full">
          <AuthScreen />
        </div>
      </>
    );
  }

  return (
    <>
      <Backdrop />
      <div className="relative z-10 h-full">
        <AppShell view={view} onNavigate={setView}>
          {view === 'connection' ? <DashboardPage /> : null}
          {view === 'locations' ? <ServersPage /> : null}
          {view === 'settings' ? <SettingsPage /> : null}
        </AppShell>
      </div>
    </>
  );
}
