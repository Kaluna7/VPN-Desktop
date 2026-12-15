import fs from 'node:fs';
import path from 'node:path';
import { app } from 'electron';

const LOCAL_API_URL = 'http://127.0.0.1:8080/api/v1';
// An installed app has no .env and no local control plane: it talks to the deployed one.
const DEPLOYED_API_URL = 'https://2-25-248-184.sslip.io/api/v1';

// Files that may point this installation at a deployed control plane. Checked in
// order, so a packaged build can be redirected without touching the bundle and a
// developer checkout keeps its own .env.
function configFiles(): string[] {
  if (!app.isPackaged) return [path.join(app.getAppPath(), '.env')];
  return [
    path.join(path.dirname(app.getPath('exe')), 'aegis.env'),
    path.join(app.getPath('userData'), 'aegis.env'),
  ];
}

function unquote(value: string): string {
  const first = value.charAt(0);
  if (value.length > 1 && (first === '"' || first === "'") && value.endsWith(first)) {
    return value.slice(1, -1);
  }
  return value;
}

// Dotenv subset: the first "KEY = value" line, comments and surrounding quotes
// stripped. A file that cannot be read is skipped, not fatal.
function readValue(file: string, key: string): string | undefined {
  let text: string;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch {
    return undefined;
  }
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq < 0) continue;
    if (line.slice(0, eq).trim() !== key) continue;
    const value = unquote(line.slice(eq + 1).trim());
    if (value) return value;
  }
  return undefined;
}

// AEGIS_API_URL from the environment wins, then the config file, then the deployed
// control plane for an installed app, or the local one for a checkout. Must run after app is ready (it reads app paths).
export function resolveApiUrl(): string {
  const fromEnv = process.env.AEGIS_API_URL?.trim();
  if (fromEnv) return fromEnv;
  for (const file of configFiles()) {
    const value = readValue(file, 'AEGIS_API_URL');
    if (value) return value;
  }
  return app.isPackaged ? DEPLOYED_API_URL : LOCAL_API_URL;
}
