import dns from 'node:dns/promises';
import net from 'node:net';

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function isBlockedIpv6(ip: string): boolean {
  const low = ip.toLowerCase();
  if (low === '::1' || low === '::') return true;
  if (low.startsWith('fc') || low.startsWith('fd')) return true;
  if (low.startsWith('fe80:')) return true;
  if (low.startsWith('::ffff:')) {
    return isBlockedIpv4(low.slice(7));
  }
  return false;
}

function stripIpv6Brackets(host: string): string {
  return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
}

export async function validateSafeHttpsUrl(rawUrl: string, label = 'OIDC Issuer URL'): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`${label} must be a valid absolute URL.`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`${label} must use HTTPS.`);
  }
  const host = stripIpv6Brackets(parsed.hostname.toLowerCase());
  if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error(`${label} host is not allowed.`);
  }
  if (net.isIPv4(host) && isBlockedIpv4(host)) {
    throw new Error('Private, loopback, or metadata IP addresses are not allowed.');
  }
  if (net.isIPv6(host) && isBlockedIpv6(host)) {
    throw new Error('Private or loopback IPv6 addresses are not allowed.');
  }

  let records: Array<{ address: string; family: number }>;
  try {
    records = await dns.lookup(host, { all: true });
  } catch {
    throw new Error(`Unable to resolve hostname for ${label}.`);
  }
  if (records.length === 0) {
    throw new Error(`Unable to resolve hostname for ${label}.`);
  }
  for (const r of records) {
    if (r.family === 4 && isBlockedIpv4(r.address)) {
      throw new Error(`${label} hostname resolves to a restricted private address.`);
    }
    if (r.family === 6 && isBlockedIpv6(r.address)) {
      throw new Error(`${label} hostname resolves to a restricted private address.`);
    }
  }
  return parsed;
}

export async function testOidcDiscovery(issuerUrl: string): Promise<{
  ok: boolean;
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksUri: string;
}> {
  const safeBase = await validateSafeHttpsUrl(issuerUrl, 'OIDC Issuer URL');
  const discoveryUrl = `${safeBase.toString().replace(/\/+$/, '')}/.well-known/openid-configuration`;
  const res = await fetch(discoveryUrl, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    redirect: 'error',
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) {
    throw new Error(`OIDC discovery returned HTTP ${res.status}.`);
  }
  const doc = (await res.json()) as {
    issuer?: string;
    authorization_endpoint?: string;
    token_endpoint?: string;
    jwks_uri?: string;
  };
  if (!doc.authorization_endpoint || !doc.token_endpoint) {
    throw new Error('Discovery document missing authorization_endpoint or token_endpoint.');
  }
  return {
    ok: true,
    issuer: doc.issuer || issuerUrl,
    authorizationEndpoint: doc.authorization_endpoint,
    tokenEndpoint: doc.token_endpoint,
    jwksUri: doc.jwks_uri || '',
  };
}
