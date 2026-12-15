import { describe, expect, it } from 'vitest';
import { endpointHost, renderConfig, type TunnelConfigInput } from '../electron/wg/config';

const KEY_A = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const KEY_B = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=';

function base(overrides: Partial<TunnelConfigInput> = {}): TunnelConfigInput {
  return {
    privateKey: KEY_A,
    address: '10.80.0.2/32',
    dns: ['10.80.0.1'],
    mtu: 1420,
    peerPublicKey: KEY_B,
    presharedKey: KEY_B,
    endpoint: '203.0.113.10:51820',
    allowedIps: ['0.0.0.0/0', '::/0'],
    keepalive: 25,
    ...overrides,
  };
}

describe('renderConfig', () => {
  it('renders a full tunnel config', () => {
    const out = renderConfig(base(), true);
    expect(out).toContain('[Interface]');
    expect(out).toContain(`PrivateKey = ${KEY_A}`);
    expect(out).toContain('Address = 10.80.0.2/32');
    expect(out).toContain('DNS = 10.80.0.1');
    expect(out).toContain('MTU = 1420');
    expect(out).toContain(`PublicKey = ${KEY_B}`);
    expect(out).toContain('Endpoint = 203.0.113.10:51820');
    expect(out).toContain('PersistentKeepalive = 25');
  });

  it('drops IPv6 routes when IPv6 leak protection is on', () => {
    const out = renderConfig(base(), true);
    expect(out).toContain('AllowedIPs = 0.0.0.0/0');
    expect(out).not.toContain('::/0');
  });

  it('keeps the IPv6 default route when leak protection is off', () => {
    const out = renderConfig(base(), false);
    expect(out).toContain('AllowedIPs = 0.0.0.0/0, ::/0');
  });

  it('rejects directive injection in every field', () => {
    expect(() => renderConfig(base({ privateKey: `${KEY_A}\nPostUp = calc` }), true)).toThrow(/private key/);
    expect(() => renderConfig(base({ peerPublicKey: 'short' }), true)).toThrow(/peer public key/);
    expect(() => renderConfig(base({ endpoint: '203.0.113.10:51820\nPostUp = calc' }), true)).toThrow(/endpoint/);
    expect(() => renderConfig(base({ address: '10.80.0.2/32\nPostUp = calc' }), true)).toThrow(/address/);
    expect(() => renderConfig(base({ dns: ['10.80.0.1\nPostUp = calc'] }), true)).toThrow(/DNS/);
  });

  it('rejects out of range values', () => {
    expect(() => renderConfig(base({ mtu: 900 }), true)).toThrow(/MTU/);
    expect(() => renderConfig(base({ mtu: 9000 }), true)).toThrow(/MTU/);
    expect(() => renderConfig(base({ endpoint: '203.0.113.10:99999' }), true)).toThrow(/port/);
    expect(() => renderConfig(base({ keepalive: -1 }), true)).toThrow(/keepalive/);
    expect(() => renderConfig(base({ dns: [] }), true)).toThrow(/DNS/);
    expect(() => renderConfig(base({ allowedIps: ['not-a-cidr'] }), true)).toThrow(/allowed IPs/);
  });

  it('omits PersistentKeepalive when it is zero', () => {
    const out = renderConfig(base({ keepalive: 0 }), true);
    expect(out).not.toContain('PersistentKeepalive');
  });
});

describe('endpointHost', () => {
  it('returns the host for ipv4, ipv6 and hostname endpoints', () => {
    expect(endpointHost('203.0.113.10:51820')).toBe('203.0.113.10');
    expect(endpointHost('[2001:db8::1]:51820')).toBe('[2001:db8::1]');
    expect(endpointHost('sg.aegis.example:51820')).toBe('sg.aegis.example');
  });

  it('throws on a malformed endpoint', () => {
    expect(() => endpointHost('nope')).toThrow();
  });
});
