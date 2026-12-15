import { describe, expect, it } from 'vitest';
import { BridgeError, describeError } from '../src/lib/bridge';

describe('describeError', () => {
  it('keeps bridge errors as written', () => {
    expect(describeError(new BridgeError('bridge_unavailable', 'Open the desktop app'))).toBe(
      'Open the desktop app',
    );
  });

  it('strips the Electron IPC wrapper around main process errors', () => {
    const wrapped = new Error(
      "Error invoking remote method 'vpn:connect': Error: The Aegis VPN Helper service is not running.",
    );
    expect(describeError(wrapped)).toBe('The Aegis VPN Helper service is not running.');
  });

  it('handles plain strings and unknown values', () => {
    expect(describeError('boom')).toBe('boom');
    expect(describeError(null)).toBe('Unexpected error');
  });
});
