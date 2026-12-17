import { app, BrowserWindow, dialog, ipcMain, powerMonitor, powerSaveBlocker, shell, type IpcMainInvokeEvent } from 'electron';
import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { ApiClient } from './api/client';
import { resolveApiUrl } from './config';
import { IpcContext, SessionManager, registerIpc, sendToWindow } from './ipc/register';
import { Vault } from './security/vault';
import { TunnelController } from './tunnel/controller';
import { HelperClient } from './wg/helper';
import { installBundledHelper } from './wg/install';

const DEV_URL = process.env.VITE_DEV_SERVER_URL ?? '';
const RENDERER_DIR = path.join(__dirname, '..', '..', 'dist');

let mainWindow: BrowserWindow | null = null;
let controller: TunnelController | null = null;
let shuttingDown = false;
let suspensionBlocker: number | null = null;

/**
 * Keeps macOS App Nap from freezing the main process while a tunnel is up.
 * Napped, the monitor timers stalled, the helper saw no client for a minute and
 * released the kill switch, and the late checks then read the tunnel as lost
 * and reconnected it. Only "prevent-app-suspension": the display and the
 * system may still sleep normally.
 */
function keepAwakeWhile(active: boolean): void {
  if (active && suspensionBlocker === null) {
    suspensionBlocker = powerSaveBlocker.start('prevent-app-suspension');
  } else if (!active && suspensionBlocker !== null) {
    powerSaveBlocker.stop(suspensionBlocker);
    suspensionBlocker = null;
  }
}

// Mirrors register.ts: only the top-level frame of our own window may call IPC.
function isTrustedSender(event: IpcMainInvokeEvent): boolean {
  const frame = event.senderFrame;
  // WebFrameMain wrappers are recreated on each access, so identity checks
  // against sender.mainFrame fail; parent === null identifies the top frame.
  if (!frame || frame.parent !== null) return false;
  if (mainWindow && event.sender !== mainWindow.webContents) return false;
  const url = frame.url;
  if (DEV_URL) {
    try {
      return new URL(url).origin === new URL(DEV_URL).origin;
    } catch {
      return false;
    }
  }
  return url.startsWith(pathToFileURL(RENDERER_DIR).toString());
}

/** Lets the user choose a WireGuard config; only the main process reads it. */
async function pickConfig(): Promise<{ name: string; text: string } | null> {
  const options: Electron.OpenDialogOptions = {
    title: 'Import WireGuard config',
    properties: ['openFile'],
    filters: [{ name: 'WireGuard config', extensions: ['conf'] }],
  };
  const picked = mainWindow ? await dialog.showOpenDialog(mainWindow, options) : await dialog.showOpenDialog(options);
  const file = picked.canceled ? undefined : picked.filePaths[0];
  if (!file) return null;
  if ((await fs.stat(file)).size > 64 * 1024) throw new Error('This file is too large to be a WireGuard config.');
  return { name: path.basename(file), text: await fs.readFile(file, 'utf8') };
}

function createWindow(): BrowserWindow {
  const window = new BrowserWindow({
    width: 420,
    height: 860,
    minWidth: 380,
    minHeight: 620,
    show: false,
    backgroundColor: '#131a26',
    title: 'Aegis VPN',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      spellcheck: false,
    },
  });

  window.once('ready-to-show', () => window.show());

  // Nothing in the app may navigate away or open a new web view.
  window.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith('https://')) void shell.openExternal(url);
    return { action: 'deny' };
  });
  window.webContents.on('will-navigate', (event, url) => {
    const allowed = DEV_URL ? url.startsWith(DEV_URL) : url.startsWith('file://');
    if (!allowed) event.preventDefault();
  });
  window.webContents.session.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));

  if (DEV_URL) {
    void window.loadURL(DEV_URL);
  } else {
    void window.loadFile(path.join(RENDERER_DIR, 'index.html'));
  }
  return window;
}

/** Creates the window and forgets it once closed, also when reopened from the Dock. */
function openWindow(): BrowserWindow {
  const window = createWindow();
  window.on('closed', () => {
    if (mainWindow === window) mainWindow = null;
  });
  return window;
}

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });

  app.whenReady().then(async () => {
    const vault = new Vault(app.getPath('userData'));
    let api: ApiClient;
    try {
      api = new ApiClient(resolveApiUrl(), vault);
    } catch (err) {
      // A bad AEGIS_API_URL (environment or config file) would otherwise reject
      // before any window exists, leaving a silent empty app.
      const reason = err instanceof Error ? err.message : String(err);
      dialog.showErrorBox(
        'Aegis VPN cannot start',
        `${reason}.

Fix AEGIS_API_URL in the environment or in the client config file (.env next to the app sources, aegis.env next to the executable when packaged).`,
      );
      app.quit();
      return;
    }
    const helper = new HelperClient();
    const broadcast = (channel: string, payload: unknown) => sendToWindow(mainWindow, channel, payload);
    const installHelper =
      process.platform === 'darwin' && app.isPackaged ? () => installBundledHelper(process.resourcesPath) : undefined;
    const tunnel = new TunnelController(
      api,
      vault,
      helper,
      (snapshot) => {
        keepAwakeWhile(snapshot.desired || snapshot.status === 'reconnecting');
        broadcast('vpn:state-changed', snapshot);
      },
      installHelper,
    );
    controller = tunnel;
    powerMonitor.on('suspend', () => tunnel.handleSuspend());
    powerMonitor.on('resume', () => tunnel.handleResume());
    const ctx: IpcContext = { api, vault, controller: tunnel, isTrustedSender, broadcast, pickConfig };
    const session = new SessionManager(ctx);
    registerIpc(ctx, session);

    // A previous run may have crashed with the kill switch armed.
    await controller.recoverOnStart();

    mainWindow = openWindow();

    try {
      await session.restore();
    } catch {
      // An unreachable API at startup leaves the app on the sign-in screen.
    }

    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) mainWindow = openWindow();
    });
  });

  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') app.quit();
  });

  app.on('before-quit', (event) => {
    ipcMain.removeHandler('vpn:state');
    // Closing the window must hand the machine back: without this the tunnel
    // service or the kill switch armed by this run outlives the app.
    if (shuttingDown || !controller) return;
    shuttingDown = true;
    event.preventDefault();
    const active = controller;
    const timeout = new Promise<void>((resolve) => setTimeout(resolve, 5_000));
    void Promise.race([active.shutdown(), timeout]).finally(() => app.exit(0));
  });
}
