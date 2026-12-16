import { create } from 'zustand';
import type { ServerInfo } from '@shared/types';
import { bridge, describeError } from '@/lib/bridge';

interface ServerState {
  servers: ServerInfo[];
  loading: boolean;
  error: string | null;
  refresh: () => Promise<void>;
  measurePing: (serverId: string) => Promise<void>;
  importConfig: () => Promise<void>;
  removeImported: (serverId: string) => Promise<void>;
}

export const useServerStore = create<ServerState>((set, get) => ({
  servers: [],
  loading: false,
  error: null,

  refresh: async () => {
    set({ loading: true, error: null });
    try {
      const servers = await bridge().listServers();
      set({ servers, loading: false });
    } catch (error) {
      set({ loading: false, error: describeError(error) });
    }
  },

  importConfig: async () => {
    set({ error: null });
    try {
      const added = await bridge().importConfig();
      if (!added) return;
      await get().refresh();
      await get().measurePing(added.id);
    } catch (error) {
      set({ error: describeError(error) });
    }
  },

  removeImported: async (serverId) => {
    set({ error: null });
    try {
      await bridge().removeImported(serverId);
      set({ servers: get().servers.filter((s) => s.id !== serverId) });
    } catch (error) {
      set({ error: describeError(error) });
    }
  },

  measurePing: async (serverId) => {
    try {
      const ms = await bridge().measurePing(serverId);
      if (ms === null) return;
      set({
        servers: get().servers.map((s) => (s.id === serverId ? { ...s, clientPingMs: ms } : s)),
      });
    } catch {
      // Ping is best-effort telemetry; a failed probe leaves the value unknown.
    }
  },
}));
