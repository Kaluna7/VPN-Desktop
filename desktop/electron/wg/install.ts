import { execFile } from 'node:child_process';
import path from 'node:path';
import { HelperError } from './helper';

export type RunFile = (file: string, args: string[]) => Promise<void>;

// The script path arrives as an argument and is quoted by AppleScript itself,
// so nothing in it can be read as a command.
const APPLESCRIPT = [
  'on run argv',
  'do shell script "/bin/sh " & quoted form of (item 1 of argv) with prompt (item 2 of argv) with administrator privileges',
  'end run',
];
const PROMPT = 'Aegis VPN needs to install its helper service once to manage the VPN connection.';
const PASSWORD_TIMEOUT_MS = 5 * 60_000;

const runFile: RunFile = (file, args) =>
  new Promise((resolve, reject) => {
    execFile(file, args, { timeout: PASSWORD_TIMEOUT_MS }, (error, _stdout, stderr) => {
      if (error) reject(new Error(stderr.trim() || error.message));
      else resolve();
    });
  });

/**
 * Installs the bundled helper on macOS after asking for an administrator
 * password. The script only returns once the helper answers on its socket.
 */
export async function installBundledHelper(resourcesPath: string, run: RunFile = runFile): Promise<void> {
  const script = path.join(resourcesPath, 'helper', 'install-helper.sh');
  try {
    await run('/usr/bin/osascript', [...APPLESCRIPT.flatMap((line) => ['-e', line]), script, PROMPT]);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    if (reason.includes('-128')) {
      throw new HelperError(
        'helper_install_cancelled',
        'Aegis VPN needs its helper service to connect. Press Connect again and enter your Mac password to install it.',
      );
    }
    throw new HelperError('helper_install_failed', `The Aegis VPN Helper service could not be installed: ${reason}`);
  }
}
