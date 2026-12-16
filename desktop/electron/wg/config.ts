export interface TunnelConfigInput {
  privateKey: string;
  address: string;
  dns: string[];
  mtu: number;
  peerPublicKey: string;
  /** Empty when the peer uses none. */
  presharedKey: string;
  endpoint: string;
  allowedIps: string[];
  keepalive: number;
}

const LF = String.fromCharCode(10);

const KEY_RE = /^[A-Za-z0-9+/]{43}=$/;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const CIDR_RE = /^(?:\d{1,3}\.){3}\d{1,3}\/\d{1,2}$|^(?:[0-9a-fA-F:]+)\/\d{1,3}$/;
const ENDPOINT_RE = /^(\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+):(\d{1,5})$/;

function assertKey(value: string, label: string): void {
  if (!KEY_RE.test(value)) throw new Error(`${label} is not a WireGuard key`);
}

/**
 * Renders the WireGuard client config. Every value is validated against a
 * strict pattern before it is written, so a hostile or corrupted API response
 * cannot inject extra directives into the tunnel config.
 */
export function renderConfig(input: TunnelConfigInput, ipv6Block: boolean): string {
  assertKey(input.privateKey, 'private key');
  assertKey(input.peerPublicKey, 'peer public key');
  if (input.presharedKey) assertKey(input.presharedKey, 'preshared key');
  if (!CIDR_RE.test(input.address)) throw new Error('address is not a CIDR');
  const endpoint = ENDPOINT_RE.exec(input.endpoint);
  if (!endpoint) throw new Error('endpoint is not host:port');
  const port = Number(endpoint[2]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('endpoint port out of range');
  // 1280 is the IPv6 minimum, but this tunnel carries IPv4 only and a gateway
  // reached through another tunnel needs headroom for the extra encapsulation.
  if (!Number.isInteger(input.mtu) || input.mtu < 1100 || input.mtu > 1500) throw new Error('MTU out of range');
  if (!Number.isInteger(input.keepalive) || input.keepalive < 0 || input.keepalive > 65535) throw new Error('keepalive out of range');
  if (!input.dns.length) throw new Error('DNS servers are required');
  for (const dns of input.dns) {
    if (!IPV4_RE.test(dns)) throw new Error('DNS server is not an IPv4 address');
  }
  // IPv6 leak protection: with ipv6Block on, no IPv6 route is installed inside
  // the tunnel and the kill switch blocks outbound IPv6 on the physical NIC.
  const allowed = input.allowedIps
    .filter((cidr) => CIDR_RE.test(cidr))
    .filter((cidr) => !ipv6Block || !cidr.includes(':'));
  if (!allowed.length) throw new Error('allowed IPs are empty');

  const lines = [
    '[Interface]',
    `PrivateKey = ${input.privateKey}`,
    `Address = ${input.address}`,
    `DNS = ${input.dns.join(', ')}`,
    `MTU = ${input.mtu}`,
    '',
    '[Peer]',
    `PublicKey = ${input.peerPublicKey}`,
    ...(input.presharedKey ? [`PresharedKey = ${input.presharedKey}`] : []),
    `AllowedIPs = ${allowed.join(', ')}`,
    `Endpoint = ${input.endpoint}`,
  ];
  if (input.keepalive > 0) lines.push(`PersistentKeepalive = ${input.keepalive}`);
  return lines.join(LF) + LF;
}

/** Returns the host part of a "host:port" endpoint. */
export function endpointHost(endpoint: string): string {
  const m = ENDPOINT_RE.exec(endpoint);
  if (!m) throw new Error('endpoint is not host:port');
  return m[1];
}
