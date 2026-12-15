import { create } from 'zustand';
import { DEFAULT_SETTINGS, type Settings } from '@shared/types';
import { bridge, describeError } from '@/lib/bridge';

interface SettingsState {
  settings: Settings;
  loading: boolean;
  error: string | null;
  load: () => Promise<void>;
  update: (patch: Partial<Settings>) => Promise<void>;
}

export const useSettingsStore = create<SettingsState>((set, get) => ({
  settings: DEFAULT_SETTINGS,
  loading: false,
  error: null,

  load: async () => {
    set({ loading: true, error: null });
    try {
      const settings = await bridge().getSettings();
      set({ settings, loading: false });
    } catch (error) {
      set({ loading: false, error: describeError(error) });
    }
  },

  update: async (patch) => {
    const optimistic = { ...get().settings, ...patch };
    set({ settings: optimistic, error: null });
    try {
      const settings = await bridge().updateSettings(patch);
      set({ settings });
    } catch (error) {
      set({ settings: get().settings, error: describeError(error) });
    }
  },
}));
