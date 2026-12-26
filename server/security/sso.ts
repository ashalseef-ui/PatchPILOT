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

function parseIpv6ToWords(rawIp: string): number[] | null {
  const clean = rawIp.toLowerCase().split('%')[0];
  if (!clean) return null;
  const doubleColonParts = clean.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(':');
    const words: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (!tok) return null;
      if (tok.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const v4 = tok.split('.').map(Number);
        if (v4.length !== 4 || v4.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
          return null;
        }
        words.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        words.push(parseInt(tok, 16));
      }
    }
    return words;
  };

  if (doubleColonParts.length === 1) {
    const words = parseSide(doubleColonParts[0]);
    return words && words.length === 8 ? words : null;
  }

  const head = parseSide(doubleColonParts[0]);
  const tail = parseSide(doubleColonParts[1]);
  if (!head || !tail) return null;
  const missing = 8 - (head.length + tail.length);
  if (missing < 1) return null;
  return [...head, ...new Array<number>(missing).fill(0), ...tail];
}

function wordsToIpv4(hi: number, lo: number): string {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

function isBlockedIpv6(ip: string): boolean {
  const low = ip.toLowerCase();
  if (low.includes('%')) return true;
  const w = parseIpv6ToWords(low);
  if (!w) return true; // Fail closed on unparseable IPv6 literals

  const allZeroPrefix6 = w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && w[4] === 0;
  // :: (unspecified) and ::1 (loopback)
  if (allZeroPrefix6 && w[5] === 0 && w[6] === 0 && (w[7] === 0 || w[7] === 1)) return true;
  // ::ffff:0:0/96 (IPv4-mapped) & ::/96 (IPv4-compatible)
  if (allZeroPrefix6 && (w[5] === 0xffff || w[5] === 0)) {
    return isBlockedIpv4(wordsToIpv4(w[6], w[7]));
  }
  // 100::/64 (discard-only)
  if (w[0] === 0x0100 && w[1] === 0 && w[2] === 0 && w[3] === 0) return true;
  // 64:ff9b::/96 & 64:ff9b:1::/48 (NAT64)
  if (w[0] === 0x0064 && w[1] === 0xff9b) {
    if (w[2] === 0 && w[3] === 0 && w[4] === 0 && w[5] === 0) {
      return isBlockedIpv4(wordsToIpv4(w[6], w[7]));
    }
    return true;
  }
  // 2001::/32 (Teredo) and 2001:db8::/32 (Documentation)
  if (w[0] === 0x2001 && (w[1] === 0x0000 || w[1] === 0x0db8)) return true;
  // 2002::/16 (6to4 embedding IPv4)
  if (w[0] === 0x2002) {
    return isBlockedIpv4(wordsToIpv4(w[1], w[2]));
  }
  // fc00::/7 (Unique local / ULA)
  if ((w[0] & 0xfe00) === 0xfc00) return true;
  // fe80::/10 (Link-local) and fec0::/10 (Deprecated site-local)
  if ((w[0] & 0xffc0) === 0xfe80 || (w[0] & 0xffc0) === 0xfec0) return true;
  // ff00::/8 (Multicast)
  if ((w[0] & 0xff00) === 0xff00) return true;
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
function assertSafeOidcEndpointSyntax(raw: string, fieldName: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new Error(`OIDC discovery returned invalid ${fieldName} URL.`);
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
    throw new Error(`OIDC discovery ${fieldName} must use HTTPS without embedded credentials.`);
  }
  const host = stripIpv6Brackets(parsed.hostname.toLowerCase());
  if (!host || host.includes('%') || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error(`OIDC discovery ${fieldName} host is not allowed.`);
  }
  const fam = net.isIP(host);
  if ((fam === 4 && isBlockedIpv4(host)) || (fam === 6 && isBlockedIpv6(host))) {
    throw new Error(`OIDC discovery ${fieldName} points to a restricted address.`);
  }
  return parsed.toString();
}

  if (!doc.authorization_endpoint || !doc.token_endpoint) {
    throw new Error('Discovery document missing authorization_endpoint or token_endpoint.');
  }
  const authorizationEndpoint = assertSafeOidcEndpointSyntax(
    doc.authorization_endpoint,
    'authorization_endpoint'
  );
  const tokenEndpoint = assertSafeOidcEndpointSyntax(doc.token_endpoint, 'token_endpoint');
  const jwksUri = doc.jwks_uri ? assertSafeOidcEndpointSyntax(doc.jwks_uri, 'jwks_uri') : '';
  return {
    ok: true,
    issuer: doc.issuer || issuerUrl,
    authorizationEndpoint,
    tokenEndpoint,
    jwksUri,
  };
}
