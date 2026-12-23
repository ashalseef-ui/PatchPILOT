import dns from 'node:dns/promises';
import https from 'node:https';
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
  if (low.includes('%')) return true;
  if (low === '::1' || low === '::') return true;
  if (low.startsWith('fc') || low.startsWith('fd')) return true;
  if (low.startsWith('fe80:')) return true;
  if (low.startsWith('ff')) return true;
  if (low.startsWith('::ffff:')) {
    return isBlockedIpv4(low.slice(7));
  }
  return false;
}

function stripIpv6Brackets(host: string): string {
  return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
}

interface ValidatedHttpsTarget {
  url: URL;
  address: string;
  family: 4 | 6;
}

export async function validateAndResolveSafeHttpsUrl(
  rawUrl: string,
  label = 'OIDC Issuer URL'
): Promise<ValidatedHttpsTarget> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`${label} must be a valid absolute URL.`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`${label} must use HTTPS.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} cannot include embedded credentials.`);
  }
  const host = stripIpv6Brackets(parsed.hostname.toLowerCase());
  if (!host || host.includes('%') || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error(`${label} host is not allowed.`);
  }
  const ipFamily = net.isIP(host);
  if (ipFamily === 4) {
    if (isBlockedIpv4(host)) {
      throw new Error('Private, loopback, or metadata IP addresses are not allowed.');
    }
    return { url: parsed, address: host, family: 4 };
  }
  if (ipFamily === 6) {
    if (isBlockedIpv6(host)) {
      throw new Error('Private or loopback IPv6 addresses are not allowed.');
    }
    return { url: parsed, address: host, family: 6 };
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
    if (r.family !== 4 && r.family !== 6) {
      throw new Error(`${label} hostname resolved to an unsupported address family.`);
    }
  }
  const primary = records[0];
  return {
    url: parsed,
    address: primary.address,
    family: primary.family === 6 ? 6 : 4,
  };
}

export async function validateSafeHttpsUrl(rawUrl: string, label = 'OIDC Issuer URL'): Promise<URL> {
  const { url } = await validateAndResolveSafeHttpsUrl(rawUrl, label);
  return url;
}

export async function pinnedHttpsFetch(
  rawUrl: string,
  options: {
    method?: 'GET' | 'POST';
    headers?: Record<string, string>;
    body?: string;
    timeoutMs?: number;
    maxBytes?: number;
  } = {},
  label = 'Remote HTTPS URL'
): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: Buffer }> {
  const { url, address, family } = await validateAndResolveSafeHttpsUrl(rawUrl, label);
  const timeoutMs = options.timeoutMs ?? 8000;
  const maxBytes = options.maxBytes ?? 2 * 1024 * 1024;
  const hostname = stripIpv6Brackets(url.hostname);

  return new Promise((resolve, reject) => {
    let settled = false;
    const finishErr = (err: Error) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    const req = https.request(
      {
        protocol: 'https:',
        hostname,
        port: url.port ? Number(url.port) : 443,
        path: `${url.pathname}${url.search}`,
        method: options.method || 'GET',
        headers: options.headers,
        servername: net.isIP(hostname) ? undefined : hostname,
        lookup: (_host, opts, cb) => {
          if (typeof opts === 'object' && opts !== null && opts.all) {
            cb(null, [{ address, family }]);
            return;
          }
          cb(null, address, family);
        },
      },
      (res) => {
        const status = res.statusCode || 0;
        if (status >= 300 && status < 400) {
          res.resume();
          req.destroy();
          finishErr(new Error(`${label} attempted an HTTP redirect (${status}), which is blocked.`));
          return;
        }
        const declaredLen = Number(res.headers['content-length'] || '0');
        if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
          res.resume();
          req.destroy();
          finishErr(new Error(`${label} response exceeds ${Math.round(maxBytes / (1024 * 1024))} MB limit.`));
          return;
        }

        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (chunk: Buffer) => {
          total += chunk.byteLength;
          if (total > maxBytes) {
            res.destroy();
            req.destroy();
            finishErr(new Error(`${label} response exceeds ${Math.round(maxBytes / (1024 * 1024))} MB limit.`));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          if (settled) return;
          settled = true;
          resolve({
            status,
            headers: res.headers,
            body: Buffer.concat(chunks),
          });
        });
        res.on('error', (err) => finishErr(err));
      }
    );

    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`${label} request timed out after ${timeoutMs}ms.`));
    });
    req.on('error', (err) => finishErr(err));
    if (options.body) {
      req.write(options.body);
    }
    req.end();
  });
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
  const res = await pinnedHttpsFetch(
    discoveryUrl,
    {
      method: 'GET',
      headers: { Accept: 'application/json' },
      timeoutMs: 8000,
      maxBytes: 1024 * 1024,
    },
    'OIDC Issuer URL'
  );
  if (res.status < 200 || res.status >= 300) {
    throw new Error(`OIDC discovery returned HTTP ${res.status}.`);
  }
  let doc: {
    issuer?: string;
    authorization_endpoint?: string;
    token_endpoint?: string;
    jwks_uri?: string;
  };
  try {
    doc = JSON.parse(res.body.toString('utf8')) as typeof doc;
  } catch {
    throw new Error('OIDC discovery endpoint did not return valid JSON.');
  }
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
