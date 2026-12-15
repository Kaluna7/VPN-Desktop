import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// vi.mock is hoisted above the imports, so the mock object has to be hoisted too.
const appMock = vi.hoisted(() => ({
  isPackaged: false as boolean,
  getAppPath: (): string => '',
  getPath: (): string => '',
}));

vi.mock('electron', () => ({ app: appMock }));

import { resolveApiUrl } from '../electron/config';

let dir = '';

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-api-url-'));
  appMock.isPackaged = false;
  appMock.getAppPath = () => dir;
  appMock.getPath = () => '';
  delete process.env.AEGIS_API_URL;
});

afterEach(() => {
  delete process.env.AEGIS_API_URL;
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('resolveApiUrl', () => {
  it('falls back to the local development control plane', () => {
    expect(resolveApiUrl()).toBe('http://127.0.0.1:8080/api/v1');
  });

  it('reads AEGIS_API_URL from the .env next to the app', () => {
    fs.writeFileSync(path.join(dir, '.env'), '# deployment\nAEGIS_API_URL=https://vpn.example.com/api/v1\n');
    expect(resolveApiUrl()).toBe('https://vpn.example.com/api/v1');
  });

  it('strips quotes and ignores comments and other keys', () => {
    fs.writeFileSync(
      path.join(dir, '.env'),
      'OTHER=1\n# AEGIS_API_URL=https://commented.example/api/v1\n\nAEGIS_API_URL = "https://quoted.example/api/v1"\n',
    );
    expect(resolveApiUrl()).toBe('https://quoted.example/api/v1');
  });

  it('prefers the environment over the file', () => {
    fs.writeFileSync(path.join(dir, '.env'), 'AEGIS_API_URL=https://file.example/api/v1\n');
    process.env.AEGIS_API_URL = 'https://env.example/api/v1';
    expect(resolveApiUrl()).toBe('https://env.example/api/v1');
  });

  it('uses aegis.env next to the executable when packaged', () => {
    const install = path.join(dir, 'install');
    fs.mkdirSync(install);
    fs.writeFileSync(path.join(install, 'aegis.env'), 'AEGIS_API_URL=https://shipped.example/api/v1\n');
    appMock.isPackaged = true;
    appMock.getPath = () => install;
    expect(resolveApiUrl()).toBe('https://shipped.example/api/v1');
  });

  it('an installed app without a config file never falls back to this computer', () => {
    appMock.isPackaged = true;
    appMock.getPath = () => dir;
    const url = new URL(resolveApiUrl());
    expect(url.protocol).toBe('https:');
    expect(url.hostname).not.toMatch(/^(127\.|localhost$)/);
  });
});
