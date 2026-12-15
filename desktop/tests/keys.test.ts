import { describe, expect, it } from 'vitest';
import { generateKeypair, isValidKey, publicKeyFromPrivate } from '../electron/wg/keys';

describe('WireGuard keys', () => {
  it('generates a valid base64 keypair', () => {
    const pair = generateKeypair();
    expect(isValidKey(pair.publicKey)).toBe(true);
    expect(isValidKey(pair.privateKey)).toBe(true);
    expect(pair.publicKey).not.toBe(pair.privateKey);
  });

  it('clamps the private key the way WireGuard does', () => {
    const pair = generateKeypair();
    const raw = Buffer.from(pair.privateKey, 'base64');
    expect(raw[0] & 7).toBe(0);
    expect(raw[31] & 128).toBe(0);
    expect(raw[31] & 64).toBe(64);
  });

  it('derives the same public key from the private key', () => {
    const pair = generateKeypair();
    expect(publicKeyFromPrivate(pair.privateKey)).toBe(pair.publicKey);
  });

  it('produces a different pair every time', () => {
    const a = generateKeypair();
    const b = generateKeypair();
    expect(a.privateKey).not.toBe(b.privateKey);
  });

  it('rejects malformed keys', () => {
    expect(isValidKey('')).toBe(false);
    expect(isValidKey('not-base64')).toBe(false);
    expect(isValidKey(Buffer.alloc(16).toString('base64'))).toBe(false);
    expect(() => publicKeyFromPrivate(Buffer.alloc(16).toString('base64'))).toThrow();
  });
});
