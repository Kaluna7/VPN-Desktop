import { generateKeyPairSync, createPrivateKey, createPublicKey } from 'node:crypto';

export interface WireGuardKeypair {
  publicKey: string;
  privateKey: string;
}

const PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');
const SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

/** Strips the fixed ASN.1 prefix from an X25519 DER key and returns 32 bytes. */
function rawKey(der: Buffer, prefix: Buffer, label: string): Buffer {
  if (der.length !== prefix.length + 32 || !der.subarray(0, prefix.length).equals(prefix)) {
    throw new Error(`unexpected ${label} key encoding`);
  }
  return der.subarray(prefix.length);
}

/** Generates a Curve25519 keypair in the base64 form WireGuard expects. */
export function generateKeypair(): WireGuardKeypair {
  const { privateKey } = generateKeyPairSync('x25519');
  const priv = rawKey(
    Buffer.from(privateKey.export({ type: 'pkcs8', format: 'der' })),
    PKCS8_PREFIX,
    'private',
  );
  // WireGuard clamps private keys; clamp here so the stored key is canonical.
  priv[0] &= 248;
  priv[31] &= 127;
  priv[31] |= 64;
  const canonicalPriv = createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, priv]),
    format: 'der',
    type: 'pkcs8',
  });
  const derivedPub = createPublicKey(canonicalPriv).export({ type: 'spki', format: 'der' }) as Buffer;
  const pub = rawKey(Buffer.from(derivedPub), SPKI_PREFIX, 'public');
  return {
    privateKey: priv.toString('base64'),
    publicKey: pub.toString('base64'),
  };
}

/** Recomputes the public key for a stored private key. */
export function publicKeyFromPrivate(privateKeyB64: string): string {
  const raw = Buffer.from(privateKeyB64, 'base64');
  if (raw.length !== 32) throw new Error('private key must be 32 bytes');
  const key = createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, raw]), format: 'der', type: 'pkcs8' });
  const der = createPublicKey(key).export({ type: 'spki', format: 'der' }) as Buffer;
  return rawKey(Buffer.from(der), SPKI_PREFIX, 'public').toString('base64');
}

export function isValidKey(key: string): boolean {
  try {
    const raw = Buffer.from(key, 'base64');
    return raw.length === 32 && raw.toString('base64') === key;
  } catch {
    return false;
  }
}
