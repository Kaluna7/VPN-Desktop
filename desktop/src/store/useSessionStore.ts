import { create } from 'zustand';
import type { SessionInfo } from '@shared/types';
import { bridge, describeError } from '@/lib/bridge';

interface SessionState {
  ready: boolean;
  session: SessionInfo;
  busy: boolean;
  error: string | null;
  init: () => Promise<void>;
  login: (email: string, password: string) => Promise<boolean>;
  register: (email: string, password: string, displayName: string) => Promise<boolean>;
  logout: () => Promise<void>;
  clearError: () => void;
}

const anonymous: SessionInfo = {
  authenticated: false,
  user: null,
  apiUrl: '',
  email: null,
};

export const useSessionStore = create<SessionState>((set) => ({
  ready: false,
  session: anonymous,
  busy: false,
  error: null,

  init: async () => {
    try {
      const session = await bridge().getSession();
      set({ session, ready: true });
    } catch (error) {
      set({ session: anonymous, ready: true, error: describeError(error) });
    }
  },

  login: async (email, password) => {
    set({ busy: true, error: null });
    try {
      const session = await bridge().login({ email, password });
      set({ session, busy: false });
      return session.authenticated;
    } catch (error) {
      set({ busy: false, error: describeError(error) });
      return false;
    }
  },

  register: async (email, password, displayName) => {
    set({ busy: true, error: null });
    try {
      const session = await bridge().register({ email, password, displayName });
      set({ session, busy: false });
      return session.authenticated;
    } catch (error) {
      set({ busy: false, error: describeError(error) });
      return false;
    }
  },

  logout: async () => {
    try {
      await bridge().logout();
    } finally {
      set({ session: anonymous });
    }
  },

  clearError: () => set({ error: null }),
}));
