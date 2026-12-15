import { create } from 'zustand';
import { EMPTY_TUNNEL, type TunnelSnapshot } from '@shared/types';
import { bridge, describeError } from '@/lib/bridge';

export interface RateSample {
  down: number;
  up: number;
}

const HISTORY_LENGTH = 36;

interface TunnelState {
  snapshot: TunnelSnapshot;
  history: RateSample[];
  busy: boolean;
  actionError: string | null;
  dispose: (() => void) | null;
  init: () => Promise<void>;
  connect: (serverId: string) => Promise<void>;
  disconnect: () => Promise<void>;
  clearError: () => void;
}

export const useTunnelStore = create<TunnelState>((set, get) => ({
  snapshot: EMPTY_TUNNEL,
  history: [],
  busy: false,
  actionError: null,
  dispose: null,

  init: async () => {
    if (get().dispose) return;
    const api = bridge();
    const apply = (snapshot: TunnelSnapshot) => {
      const prev = get().snapshot;
      const history =
        snapshot.status === 'connected'
          ? [...get().history, { down: snapshot.downloadBps ?? 0, up: snapshot.uploadBps ?? 0 }].slice(
              -HISTORY_LENGTH,
            )
          : [];
      set({ snapshot, history: history.length ? history : prev.status === snapshot.status ? get().history : [] });
    };
    const off = api.onTunnelState(apply);
    set({ dispose: off });
    try {
      apply(await api.getTunnelState());
    } catch (error) {
      set({ actionError: describeError(error) });
    }
  },

  connect: async (serverId) => {
    if (get().busy) return;
    set({ busy: true, actionError: null });
    try {
      const snapshot = await bridge().connect(serverId);
      set({ snapshot, busy: false });
    } catch (error) {
      set({ busy: false, actionError: describeError(error) });
    }
  },

  disconnect: async () => {
    if (get().busy) return;
    set({ busy: true, actionError: null });
    try {
      const snapshot = await bridge().disconnect();
      set({ snapshot, busy: false, history: [] });
    } catch (error) {
      set({ busy: false, actionError: describeError(error) });
    }
  },

  clearError: () => {
    set({ actionError: null });
    // The banner also shows a terminal error from the tunnel snapshot, so the
    // main process has to drop that one too.
    void bridge()
      .dismissError()
      .then((snapshot) => set({ snapshot }))
      .catch(() => undefined);
  },
}));
