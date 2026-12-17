import { createHash } from 'node:crypto';
import path from 'node:path';
import { isValidKey } from './keys';
import { isValidIPv4 } from '../net/probe';

/** A WireGuard config the user picked on this computer, for example Proton's. */
export interface ImportedConfig {
  id: string;
  name: string;
  countryCode: string;
  privateKey: string;
  address: string;
  dns: string[];
  mtu: number;
  peerPublicKey: string;
  presharedKey: string;
  /** An IPv4 address or host name. */
  endpointHost: string;
  endpointPort: number;
  keepalive: number;
  /** Came with the account: synced from the server and removed on sign-out. */
  account?: boolean;
}

const DEFAULT_MTU = 1420;
const DEFAULT_KEEPALIVE = 25;
const MAX_SIZE = 16 * 1024;
const HOST_RE = /^(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*$/;
const COUNTRIES = new Intl.DisplayNames(['en'], { type: 'region', fallback: 'none' });

function list(value: string): string[] {
  return value.split(',').map((part) => part.trim()).filter(Boolean);
}

function intIn(value: string | undefined, fallback: number, min: number, max: number, label: string): number {
  if (value === undefined) return fallback;
  const n = Number(value);
  if (!/^\d+$/.test(value) || n < min || n > max) throw new Error(`${label} is not valid.`);
  return n;
}

function countryName(code: string): string | undefined {
  return COUNTRIES.of(code) ?? undefined;
}

/** Providers name the exit server in a comment ("# SG#12") or the file name ("wg-SG-12"). */
function findCountry(text: string, fileName: string): string {
  const candidates = [
    ...[...text.matchAll(/^\s*#\s*([A-Z]{2})(?:-[A-Z]+)*#\d+/gm)].map((m) => m[1]),
    ...[...fileName.matchAll(/(?:^|[-_ ])([A-Z]{2})(?=[-_ #\d.]|$)/g)].map((m) => m[1]),
  ];
  return candidates.find((code) => countryName(code)) ?? '';
}

/** The same config gets the same id on every sync, so a selection survives. */
export function configId(privateKey: string): string {
  const h = createHash('sha256').update(`aegis-config:${privateKey}`).digest('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

/** Keeps names apart when several configs exit in the same country. */
export function uniqueName(name: string, taken: string[]): string {
  if (!taken.includes(name)) return name;
  let n = 2;
  while (taken.includes(`${name} ${n}`)) n += 1;
  return `${name} ${n}`;
}

/**
 * Reads a WireGuard client config. Only what the tunnel needs is kept, as
 * validated values: commands such as PostUp never reach the helper, and only
 * the IPv4 part is used because the tunnel carries IPv4 alone.
 */
export function parseImportedConfig(text: string, fileName: string, id: string): ImportedConfig {
  if (text.length > MAX_SIZE) throw new Error('This file is too large to be a WireGuard config.');
  const values = new Map<string, string>();
  let section = '';
  let peers = 0;
  for (const raw of text.replace(/^﻿/, '').split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) continue;
    const header = /^\[(\w+)\]$/.exec(line);
    if (header) {
      section = header[1].toLowerCase();
      if (section === 'peer') peers += 1;
      continue;
    }
    const eq = line.indexOf('=');
    if (eq < 1 || !section) throw new Error('This is not a WireGuard config file.');
    const key = `${section}.${line.slice(0, eq).trim().toLowerCase()}`;
    const value = line.slice(eq + 1).trim();
    const previous = values.get(key);
    values.set(key, previous ? `${previous}, ${value}` : value);
  }
  const privateKey = values.get('interface.privatekey') ?? '';
  const peerPublicKey = values.get('peer.publickey') ?? '';
  if (!privateKey && !peerPublicKey) throw new Error('This is not a WireGuard config file.');
  if (peers !== 1) throw new Error('The config must have exactly one [Peer] section.');
  if (!isValidKey(privateKey)) throw new Error('PrivateKey is missing or not valid.');
  if (!isValidKey(peerPublicKey)) throw new Error('The PublicKey of the peer is missing or not valid.');
  const presharedKey = values.get('peer.presharedkey') ?? '';
  if (presharedKey && !isValidKey(presharedKey)) throw new Error('PresharedKey is not valid.');

  const address = list(values.get('interface.address') ?? '').find((a) => isValidIPv4(a.split('/')[0]));
  if (!address) throw new Error('The config has no IPv4 address.');
  const [ip, prefix] = address.split('/');
  const bits = intIn(prefix, 32, 1, 32, 'Address');
  const dns = list(values.get('interface.dns') ?? '').filter(isValidIPv4);
  if (!dns.length) throw new Error('The config has no IPv4 DNS server.');
  const allowed = list(values.get('peer.allowedips') ?? '');
  const everything = allowed.includes('0.0.0.0/0') || (allowed.includes('0.0.0.0/1') && allowed.includes('128.0.0.0/1'));
  if (!everything) throw new Error('The config does not send all traffic through the VPN (AllowedIPs needs 0.0.0.0/0).');

  const endpoint = /^([^:\s]+):(\d{1,5})$/.exec(values.get('peer.endpoint') ?? '');
  const host = endpoint?.[1] ?? '';
  if (!endpoint || !(isValidIPv4(host) || (HOST_RE.test(host) && !/^[\d.]+$/.test(host)))) {
    throw new Error('Endpoint must be an IPv4 address or host name with a port.');
  }

  const countryCode = findCountry(text, fileName);
  const base = path.basename(fileName).replace(/\.conf$/i, '').trim().slice(0, 40);
  return {
    id,
    name: countryCode ? `${countryName(countryCode)} (direct)` : base || 'Imported config',
    countryCode,
    privateKey,
    address: `${ip}/${bits}`,
    dns,
    mtu: intIn(values.get('interface.mtu'), DEFAULT_MTU, 1100, 1500, 'MTU'),
    peerPublicKey,
    presharedKey,
    endpointHost: host,
    endpointPort: intIn(endpoint[2], 0, 1, 65535, 'The endpoint port'),
    keepalive: intIn(values.get('peer.persistentkeepalive'), DEFAULT_KEEPALIVE, 0, 65535, 'PersistentKeepalive'),
  };
}
