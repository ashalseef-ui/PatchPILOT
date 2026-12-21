import os from 'node:os';

export interface IpSpan {
  start: number;
  end: number; // inclusive
}

export function sleepMs(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isValidIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => {
    if (!/^\d{1,3}$/.test(p)) return false;
    const n = Number(p);
    return n >= 0 && n <= 255;
  });
}

function ipToInt(ip: string): number {
  const [a, b, c, d] = ip.split('.').map(Number);
  return ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
}

export function intToIp(num: number): string {
  return [
    (num >>> 24) & 255,
    (num >>> 16) & 255,
    (num >>> 8) & 255,
    num & 255,
  ].join('.');
}

export function isLinkLocalIpv4(ip: string): boolean {
  const [a, b] = ip.split('.').map(Number);
  return a === 169 && b === 254;
}

function isRoutableLocalInterfaceIpv4(ip: string): boolean {
  const [a, b] = ip.split('.').map(Number);
  if (a === 0 || a === 127 || a >= 224) return false;
  if (a === 169 && b === 254) return false;
  return true;
}

/**
 * Parses one or more IPv4 targets separated by commas, semicolons, whitespace, or newlines:
 * - CIDR notation of any prefix /1 to /32 (e.g. 10.0.0.0/16, 192.168.1.0/24, 127.0.0.1/32)
 * - IPv4 ranges (e.g. 192.168.1.10-192.168.1.250 or 192.168.1.10-50)
 * - Single IPv4 addresses (e.g. 192.168.1.5)
 * Uses integer spans instead of materializing huge string arrays in memory.
 */
export function parseIpv4TargetSpans(rawInput: string): IpSpan[] {
  const tokens = rawInput
    .split(/[\s,;]+/)
    .map((t) => t.trim())
    .filter(Boolean);

  if (tokens.length === 0) {
    throw new Error(
      'Enter at least one IPv4 CIDR (e.g. 192.168.1.0/24), IP range (e.g. 192.168.1.1-192.168.1.254), or IP address.'
    );
  }

  const spans: IpSpan[] = [];

  for (const token of tokens) {
    const cidrMatch = token.match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
    if (cidrMatch) {
      const ip = cidrMatch[1];
      const prefix = Number(cidrMatch[2]);
      if (!isValidIpv4(ip)) {
        throw new Error(`Invalid IPv4 address in CIDR: "${token}"`);
      }
      if (prefix < 0 || prefix > 32) {
        throw new Error(`Invalid CIDR prefix in "${token}". Prefix must be between /0 and /32.`);
      }
      const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
      const network = (ipToInt(ip) & mask) >>> 0;
      const broadcast = (network | (~mask >>> 0)) >>> 0;
      if (prefix >= 31) {
        spans.push({ start: network, end: broadcast });
      } else {
        spans.push({ start: (network + 1) >>> 0, end: (broadcast - 1) >>> 0 });
      }
      continue;
    }

    const fullRangeMatch = token.match(/^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3})$/);
    if (fullRangeMatch) {
      const [, startIp, endIp] = fullRangeMatch;
      if (!isValidIpv4(startIp) || !isValidIpv4(endIp)) {
        throw new Error(`Invalid IPv4 range: "${token}"`);
      }
      const a = ipToInt(startIp);
      const b = ipToInt(endIp);
      spans.push({ start: Math.min(a, b), end: Math.max(a, b) });
      continue;
    }

    const shortRangeMatch = token.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})-(\d{1,3})$/);
    if (shortRangeMatch) {
      const [, prefix3, sOct, eOct] = shortRangeMatch;
      const startIp = `${prefix3}.${sOct}`;
      const endIp = `${prefix3}.${eOct}`;
      if (!isValidIpv4(startIp) || !isValidIpv4(endIp)) {
        throw new Error(`Invalid short IPv4 range: "${token}"`);
      }
      const a = ipToInt(startIp);
      const b = ipToInt(endIp);
      spans.push({ start: Math.min(a, b), end: Math.max(a, b) });
      continue;
    }

    if (isValidIpv4(token)) {
      const n = ipToInt(token);
      spans.push({ start: n, end: n });
      continue;
    }

    throw new Error(
      `Invalid target "${token}". Use CIDR (192.168.1.0/24), IP range (192.168.1.1-50), or IPv4 address.`
    );
  }

  return spans;
}

export function countSpanTargets(spans: IpSpan[]): number {
  return spans.reduce((sum, s) => sum + (s.end - s.start + 1), 0);
}

/**
 * Backward-compatible helper that expands IPv4 CIDR/range strings into IP arrays.
 */
export function expandIpv4Cidr(cidrInput: string, maxHosts = 0): string[] {
  const spans = parseIpv4TargetSpans(cidrInput);
  const ips: string[] = [];
  const cap = maxHosts > 0 ? maxHosts : Number.POSITIVE_INFINITY;
  for (const span of spans) {
    for (let cur = span.start; cur <= span.end && ips.length < cap; cur++) {
      ips.push(intToIp(cur));
      if (cur === 0xffffffff) break;
    }
    if (ips.length >= cap) break;
  }
  return ips;
}

export function suggestLocalCidrs(): string[] {
  const nets = os.networkInterfaces();
  const cidrs = new Set<string>();
  for (const entries of Object.values(nets)) {
    if (!entries) continue;
    for (const entry of entries) {
      if (
        entry.family === 'IPv4' &&
        !entry.internal &&
        isValidIpv4(entry.address) &&
        isRoutableLocalInterfaceIpv4(entry.address)
      ) {
        if (entry.cidr && /^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(entry.cidr)) {
          const [, prefixStr] = entry.cidr.split('/');
          const prefix = Number(prefixStr);
          const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
          const netAddr = intToIp((ipToInt(entry.address) & mask) >>> 0);
          cidrs.add(`${netAddr}/${prefix}`);
        } else {
          const parts = entry.address.split('.');
          cidrs.add(`${parts[0]}.${parts[1]}.${parts[2]}.0/24`);
        }
      }
    }
  }
  return Array.from(cidrs);
}

/**
 * Streams IP integers across arbitrary IPv4 spans without allocating an array of all IPs.
 */
export async function scanIpSpans(
  spans: IpSpan[],
  concurrency: number,
  delayMs: number,
  maxHosts: number, // 0 = unlimited
  worker: (ip: string) => Promise<void>,
  signal?: AbortSignal,
  onTick?: (completedCount: number) => void
): Promise<{ checkedCount: number; aborted: boolean }> {
  let spanIdx = 0;
  let currentIp = spans.length > 0 ? spans[0].start : 0;
  let dispatchedCount = 0;
  let completedCount = 0;
  const cap = maxHosts > 0 ? maxHosts : Number.POSITIVE_INFINITY;

  const nextIp = (): string | null => {
    if (signal?.aborted) return null;
    if (dispatchedCount >= cap) return null;
    while (spanIdx < spans.length) {
      const span = spans[spanIdx];
      if (currentIp <= span.end) {
        const ip = intToIp(currentIp);
        dispatchedCount++;
        if (currentIp === span.end || currentIp === 0xffffffff) {
          spanIdx++;
          currentIp = spanIdx < spans.length ? spans[spanIdx].start : 0;
        } else {
          currentIp = (currentIp + 1) >>> 0;
        }
        return ip;
      }
      spanIdx++;
      currentIp = spanIdx < spans.length ? spans[spanIdx].start : 0;
    }
    return null;
  };

  const runnerCount = Math.max(1, concurrency);
  await Promise.all(
    Array.from({ length: runnerCount }, async () => {
      while (true) {
        const ip = nextIp();
        if (!ip) break;
        await worker(ip);
        completedCount++;
        onTick?.(completedCount);
        if (delayMs > 0 && !signal?.aborted) {
          await sleepMs(delayMs);
        }
      }
    })
  );

  return { checkedCount: completedCount, aborted: Boolean(signal?.aborted) };
}
