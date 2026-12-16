import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { expect, it, vi } from 'vitest';

// Stands in for the OS keystore: reversible, but not readable as text.
vi.mock('electron', () => ({
  safeStorage: {
    isEncryptionAvailable: () => true,
    encryptString: (value: string) => Buffer.from(value).map((b) => b ^ 0x5a),
    decryptString: (value: Buffer) => Buffer.from(value.map((b) => b ^ 0x5a)).toString(),
  },
}));

import { Vault } from '../electron/security/vault';
import type { ImportedConfig } from '../electron/wg/import';

it('stores imported configs encrypted and reads them back, also after signing out', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-vault-'));
  try {
    const config = { id: 'x', name: 'Singapore (direct)', privateKey: 'SECRET-KEY', endpointHost: '203.0.113.1' } as ImportedConfig;
    const vault = new Vault(dir);
    vault.setImports([config]);
    vault.clearSession();
    const raw = fs.readFileSync(path.join(dir, 'vault.json'), 'utf8');
    expect(raw).not.toContain('SECRET-KEY');
    expect(raw).not.toContain('203.0.113.1');
    expect(new Vault(dir).imports).toEqual([config]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
