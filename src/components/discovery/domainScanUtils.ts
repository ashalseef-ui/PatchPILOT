import { ipv4ToUint32, isValidIpv4 } from '../../../shared/utils.ts';

export const DEFAULT_PORTS_TEXT = '445, 135, 5985, 5986, 3389';

export const CIDR_SPEED_PRESETS: Array<{
  id: 'fast' | 'balanced' | 'wan' | 'gentle';
  label: string;
  hint: string;
  timeoutMs: number;
  concurrency: number;
  delayMs: number;
  portProbeMode: 'parallel' | 'sequential';
}> = [
  {
    id: 'fast',
    label: 'Fast LAN',
    hint: '64 workers · 150ms · parallel',
    timeoutMs: 150,
    concurrency: 64,
    delayMs: 0,
    portProbeMode: 'parallel',
  },
  {
    id: 'balanced',
    label: 'Balanced',
    hint: '32 workers · 300ms · parallel',
    timeoutMs: 300,
    concurrency: 32,
    delayMs: 0,
    portProbeMode: 'parallel',
  },
  {
    id: 'wan',
    label: 'WAN / VPN',
    hint: '24 workers · 700ms · parallel',
    timeoutMs: 700,
    concurrency: 24,
    delayMs: 10,
    portProbeMode: 'parallel',
  },
  {
    id: 'gentle',
    label: 'Gentle',
    hint: '8 workers · 600ms · sequential',
    timeoutMs: 600,
    concurrency: 8,
    delayMs: 25,
    portProbeMode: 'sequential',
  },
];

export const PORT_PROFILE_PRESETS: Array<{ label: string; ports: string }> = [
  { label: 'Windows / AD (5)', ports: DEFAULT_PORTS_TEXT },
  { label: 'Core Windows (4)', ports: '445, 135, 5985, 3389' },
  { label: 'All OS / Mixed (6)', ports: '445, 135, 5985, 3389, 22, 443' },
  { label: 'Linux / Net (4)', ports: '22, 443, 80, 161' },
];

export function estimateIpv4TargetCount(raw: string): number {
  const tokens = raw
    .split(/[\s,;]+/)
    .map((t) => t.trim())
    .filter(Boolean);
  let total = 0;
  for (const token of tokens) {
    const cidr = token.match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
    if (cidr) {
      const prefix = Number(cidr[2]);
      if (isValidIpv4(cidr[1]) && prefix >= 0 && prefix <= 32) {
        total += prefix === 32 ? 1 : prefix === 31 ? 2 : Math.max(0, Math.pow(2, 32 - prefix) - 2);
      }
      continue;
    }
    const shortRange = token.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})-(\d{1,3})$/);
    if (shortRange) {
      const startIp = `${shortRange[1]}.${shortRange[2]}`;
      const endIp = `${shortRange[1]}.${shortRange[3]}`;
      if (isValidIpv4(startIp) && isValidIpv4(endIp)) {
        total += Math.abs(Number(shortRange[3]) - Number(shortRange[2])) + 1;
      }
      continue;
    }
    const fullRange = token.match(/^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3})$/);
    if (fullRange) {
      if (isValidIpv4(fullRange[1]) && isValidIpv4(fullRange[2])) {
        total += Math.abs(ipv4ToUint32(fullRange[2]) - ipv4ToUint32(fullRange[1])) + 1;
      }
      continue;
    }
    if (isValidIpv4(token)) total += 1;
  }
  return total;
}

export function formatDurationEstimate(seconds: number): string {
  if (seconds < 1) return '<1s';
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  const mins = Math.floor(seconds / 60);
  const secs = Math.round(seconds % 60);
  if (mins < 60) return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`;
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  return remMins > 0 ? `${hrs}h ${remMins}m` : `${hrs}h`;
}

export function parsePortsInput(text: string): number[] | undefined {
  const nums = text
    .split(/[\s,;]+/)
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);
  return nums.length > 0 ? Array.from(new Set(nums)) : undefined;
}
