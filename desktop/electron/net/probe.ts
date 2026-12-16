import https from 'node:https';
import net from 'node:net';
import dns from 'node:dns/promises';
import { execFile } from 'node:child_process';

const DEFAULT_IP_URLS = [
  'https://api.ipify.org',
  'https://ifconfig.co/ip',
  'https://icanhazip.com',
];

const ALLOWED_IP_HOSTS = new Set([
  'api.ipify.org',
  'ifconfig.co',
  'icanhazip.com',
  'ifconfig.me',
  'ipinfo.io',
  'api64.ipify.org',
]);

export function allowedProbeUrls(urls: string[]): string[] {
  const out: string[] = [];
  for (const raw of urls) {
    try {
      const url = new URL(raw);
      if (url.protocol !== 'https:') continue;
      if (!ALLOWED_IP_HOSTS.has(url.hostname)) continue;
      out.push(url.toString());
    } catch {
      // Ignore malformed entries from the API; the defaults still work.
    }
  }
  return out;
}

function getText(url: string, timeoutMs: number): Promise<string> {
  return new Promise((resolve, reject) => {
    // The tunnel carries IPv4 only, so the probe must not answer over an IPv6
    // path: otherwise a working tunnel looks like an egress leak.
    const options = { timeout: timeoutMs, headers: { 'User-Agent': 'AegisVPN/0.1' }, family: 4 };
    const req = https.get(url, options, (res) => {
      if (res.statusCode !== 200) {
        res.resume();
        reject(new Error(`probe returned HTTP ${res.statusCode}`));
        return;
      }
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (chunk: string) => {
        if (body.length < 512) body += chunk;
      });
      res.on('end', () => resolve(body.trim()));
    });
    req.on('timeout', () => {
      req.destroy(new Error('probe timed out'));
    });
    req.on('error', reject);
  });
}

/** Asks public IP echo services which address the machine appears as. */
export async function fetchEgressIp(urls: string[], timeoutMs = 4000): Promise<{ ip: string; url: string } | null> {
  const candidates = allowedProbeUrls(urls);
  const list = candidates.length ? candidates : DEFAULT_IP_URLS;
  for (const url of list) {
    try {
      const text = await getText(url, timeoutMs);
      const ip = text.split(String.fromCharCode(10))[0].trim();
      // Ignore an IPv6 answer: it never describes the IPv4 egress of the tunnel.
      if (net.isIPv4(ip)) return { ip, url };
    } catch {
      // Try the next echo service; a single failure is not a leak.
    }
  }
  return null;
}

/** IPv4 address of the host in a URL, or null when it cannot be resolved. */
export async function resolveHost(url: string): Promise<string | null> {
  return resolveHostname(new URL(url).hostname);
}

export async function resolveHostname(host: string): Promise<string | null> {
  try {
    return (await dns.lookup(host, { family: 4 })).address;
  } catch {
    return null;
  }
}

export async function resolvesPublicName(host = 'cloudflare.com', timeoutMs = 4000): Promise<boolean> {
  try {
    // dns.lookup goes through the operating system's resolver, which is the one
    // that follows the tunnel adapter's DNS servers. dns.resolve4 talks to the
    // servers it cached at process start, so through a fresh tunnel it keeps
    // asking the old resolver the kill switch just blocked.
    const lookup = dns.lookup(host, { family: 4 }).then((result) => result.address);
    const timeout = new Promise<never>((_, reject) => setTimeout(() => reject(new Error('dns timeout')), timeoutMs));
    return Boolean(await Promise.race([lookup, timeout]));
  } catch {
    return false;
  }
}

export function isValidIPv4(value: string): boolean {
  return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value) && value.split('.').every((n) => Number(n) >= 0 && Number(n) <= 255);
}

/** ICMP echo through the system ping binary with a validated address argument. */
export function pingHost(ip: string): Promise<number | null> {
  if (!isValidIPv4(ip)) return Promise.resolve(null);
  return new Promise((resolve) => {
    const windows = process.platform === 'win32';
    execFile(
      windows ? 'ping.exe' : 'ping',
      windows ? ['-n', '1', '-w', '1500', ip] : ['-c', '1', ip],
      { timeout: 4000, windowsHide: true },
      (error, stdout) => {
        if (error) {
          resolve(null);
          return;
        }
        const m = /time[=<]\s*(\d+)(?:\.\d+)?\s*ms/i.exec(stdout) ?? /time[=<](\d+)ms/i.exec(stdout);
        resolve(m ? Math.max(1, Number(m[1])) : null);
      },
    );
  });
}
