import type { AssetType, ConnectionMethod } from '../../../shared/types.ts';

export const MANUAL_DEVICE_TYPES: AssetType[] = [
  'Windows Desktop',
  'Windows Laptop',
  'Windows Server',
  'Linux Server',
  'macOS Laptop',
  'macOS Desktop',
  'Virtual Machine',
  'Network Switch',
  'Firewall',
  'Router',
  'Wireless AP',
  'Storage Array',
  'Hypervisor',
];

function isValidIpv4(value: string): boolean {
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

function isValidIpv6(value: string): boolean {
  if (!value.includes(':') || !/^[0-9a-fA-F:]+$/.test(value)) return false;
  const segments = value.split(':');
  return segments.length >= 3 && segments.length <= 8;
}

function isValidHostname(value: string): boolean {
  if (!value || value.length > 253) return false;
  return /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/.test(
    value
  );
}

export function inferConnectionMethod(assetType: AssetType): ConnectionMethod {
  if (
    assetType === 'Windows Desktop' ||
    assetType === 'Windows Laptop' ||
    assetType === 'Windows Server'
  ) {
    return 'AD / WinRM';
  }
  if (
    assetType === 'Network Switch' ||
    assetType === 'Router' ||
    assetType === 'Wireless AP' ||
    assetType === 'UPS'
  ) {
    return 'SNMPv3';
  }
  if (
    assetType === 'Firewall' ||
    assetType === 'Storage Array' ||
    assetType === 'Backup Appliance' ||
    assetType === 'Hypervisor' ||
    assetType === 'Mobile Device'
  ) {
    return 'Vendor REST API';
  }
  return 'SSH';
}

export function parseManualTargets(raw: string): { valid: string[]; invalid: string[] } {
  const tokens = raw
    .split(/[\s,;]+/)
    .map((t) => t.trim())
    .filter(Boolean);
  const seen = new Set<string>();
  const valid: string[] = [];
  const invalid: string[] = [];
  for (const token of tokens) {
    const key = token.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    if (isValidIpv4(token) || isValidIpv6(token) || isValidHostname(token)) {
      valid.push(token);
    } else {
      invalid.push(token);
    }
  }
  return { valid, invalid };
}
