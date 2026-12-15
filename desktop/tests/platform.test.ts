import { describe, expect, it } from 'vitest';
import { apiPlatform } from '../shared/platform';

describe('apiPlatform', () => {
  it('maps the Node platform names the API accepts', () => {
    expect(apiPlatform('win32')).toBe('windows');
    expect(apiPlatform('darwin')).toBe('macos');
    expect(apiPlatform('linux')).toBe('linux');
  });

  it('rejects platforms the control plane does not know', () => {
    expect(() => apiPlatform('sunos')).toThrow(/Unsupported platform/);
  });
});
