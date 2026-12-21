import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import os from 'node:os';
import type {
  Asset,
  AssetType,
  DomainContextInfo,
  DomainDiscoveredHost,
  DomainScanMode,
  DomainScanProgress,
  DomainScanRequest,
  DomainScanResult,
} from '../shared/types.ts';
import {
  cleanStr,
  ensureArray,
  normalizeDateString,
  parseJsonSafe,
  runPowerShellPlain,
  safeExecFile,
} from './inventory/helpers.ts';
import { probeSnmpV3Udp } from './adapters.ts';

const DOMAIN_REGEX =
  /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

export const DEFAULT_READ_ONLY_PORTS = [445, 135, 5985, 3389, 22, 443];

export interface EphemeralAdAuth {
  username?: string;
  password?: string;
  domain?: string;
  port?: number;
  useTls?: boolean;
  credentialRefId?: string;
  credentialName?: string;
  onAuthOutcome?: (outcome: { verified: boolean; detail: string }) => void;
}

function sleepMs(ms: number): Promise<void> {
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

function intToIp(num: number): string {
  return [
    (num >>> 24) & 255,
    (num >>> 16) & 255,
    (num >>> 8) & 255,
    num & 255,
  ].join('.');
}

interface IpSpan {
  start: number;
  end: number; // inclusive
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

function splitLdapDnSegments(dn: string): string[] {
  return dn
    .split(/(?<!\\),/)
    .map((part) => part.trim().replace(/\\(.)/g, '$1'))
    .filter(Boolean);
}

export function extractCnFromDn(dn: string | null | undefined): string | null {
  if (!dn) return null;
  const trimmed = dn.trim();
  if (!trimmed) return null;
  if (!/=/.test(trimmed)) return trimmed;
  const firstCn = splitLdapDnSegments(trimmed).find((part) => part.toUpperCase().startsWith('CN='));
  return firstCn ? firstCn.slice(3).trim() || null : trimmed;
}

export interface AdGroupingDetails {
  ouGroup: string;
  subGroup: string;
  ouPath: string;
  adSite: string | null;
  adDepartment: string | null;
  adDescription: string | null;
  adManagedBy: string | null;
  adGroups: string[];
}

export function extractAdGroupingDetails(input: {
  distinguishedName?: string | null;
  location?: string | null;
  department?: string | null;
  company?: string | null;
  description?: string | null;
  managedBy?: string | null;
  memberOf?: string[] | null;
}): AdGroupingDetails {
  const dn = cleanStr(input.distinguishedName);
  const segments = dn ? splitLdapDnSegments(dn) : [];
  const ousRootToLeaf = segments
    .filter((p) => p.toUpperCase().startsWith('OU='))
    .map((p) => p.slice(3).trim())
    .filter(Boolean)
    .reverse();

  const cns = segments
    .filter((p) => p.toUpperCase().startsWith('CN='))
    .map((p) => p.slice(3).trim())
    .filter(Boolean);
  const fallbackContainer = cns.length > 1 ? cns[1] : null;

  const adGroups = Array.from(
    new Set(
      (input.memberOf || [])
        .map((g) => extractCnFromDn(g))
        .filter((g): g is string => Boolean(g))
    )
  ).slice(0, 25);

  const adSite = cleanStr(input.location);
  const adDepartment = cleanStr(input.department) || cleanStr(input.company);
  const adDescription = cleanStr(input.description);
  const adManagedBy = extractCnFromDn(input.managedBy);

  const ouGroup = ousRootToLeaf[0] || fallbackContainer || 'Domain Computers';
  const ouPath =
    ousRootToLeaf.length > 0
      ? ousRootToLeaf.join(' / ')
      : fallbackContainer || 'Domain Computers';

  const nestedOus = ousRootToLeaf.slice(1).join(' / ');
  const meaningfulGroupFallback =
    adGroups.find((g) => !/^domain (?:computers|users|controllers)$/i.test(g)) || '';
  const subGroup = nestedOus || adDepartment || adSite || meaningfulGroupFallback || '';

  return {
    ouGroup,
    subGroup,
    ouPath,
    adSite,
    adDepartment,
    adDescription,
    adManagedBy,
    adGroups,
  };
}

function extractOuGroup(distinguishedName: string | null): string {
  return extractAdGroupingDetails({ distinguishedName }).ouGroup;
}

export function inferAssetType(
  osHint: string,
  openPorts: number[],
  hostnameOrMeta = ''
): AssetType {
  const lower = osHint.toLowerCase();
  const metaLower = `${osHint} ${hostnameOrMeta}`.toLowerCase();

  // Mobile devices (MDM / iOS / Android / ADB / iPhone lockdown)
  if (
    openPorts.includes(62078) ||
    openPorts.includes(5555) ||
    /\b(?:ios|iphone|ipad|ipados|android|mobile|pixel|galaxy)\b/.test(metaLower)
  ) {
    return 'Mobile Device';
  }

  // Apple macOS endpoints (laptops vs desktops)
  if (
    lower.includes('macos') ||
    lower.includes('mac os') ||
    lower.includes('os x') ||
    lower.includes('darwin') ||
    lower.includes('macbook') ||
    /\b(?:imac|mac mini|mac studio|mac pro)\b/.test(metaLower) ||
    (openPorts.includes(548) && !lower.includes('linux'))
  ) {
    if (
      /\b(?:imac|mac mini|mac studio|mac pro)\b/.test(metaLower) ||
      /^(?:imac|macmini|macstudio|macpro)/i.test(hostnameOrMeta.trim())
    ) {
      return 'macOS Desktop';
    }
    return 'macOS Laptop';
  }

  // Virtual Machines (distinguished from Hypervisor hosts like ESXi / Proxmox VE host)
  if (
    /\b(?:virtual machine|guest vm|kvm guest|qemu|virtualbox|vmware guest|xen guest)\b/.test(metaLower) ||
    /(?:^|[-_.])vm(?:[-_.]?\d+|$)/i.test(hostnameOrMeta.trim())
  ) {
    return 'Virtual Machine';
  }

  if (lower.includes('windows server')) return 'Windows Server';
  if (lower.includes('windows')) {
    if (
      /\b(?:laptop|notebook|surface|thinkpad|latitude|elitebook|probook|zenbook|xps)\b/.test(metaLower) ||
      /(?:^|[-_.])(?:lt|lpt|nb|laptop|notebook)(?:[-_.]?\d+|$)/i.test(hostnameOrMeta.trim())
    ) {
      return 'Windows Laptop';
    }
    return 'Windows Desktop';
  }
  if (
    lower.includes('linux') ||
    lower.includes('ubuntu') ||
    lower.includes('debian') ||
    lower.includes('red hat') ||
    lower.includes('rhel') ||
    lower.includes('centos') ||
    lower.includes('rocky') ||
    lower.includes('alpine') ||
    lower.includes('suse')
  ) {
    return 'Linux Server';
  }
  if (
    lower.includes('vmware') ||
    lower.includes('esxi') ||
    lower.includes('proxmox') ||
    lower.includes('hypervisor') ||
    openPorts.includes(902)
  ) {
    return 'Hypervisor';
  }
  if (
    lower.includes('firewall') ||
    lower.includes('forti') ||
    lower.includes('palo alto') ||
    lower.includes('pfsense') ||
    lower.includes('opnsense') ||
    lower.includes('checkpoint') ||
    lower.includes('sonicwall') ||
    /\basa\b/.test(lower)
  ) {
    return 'Firewall';
  }
  if (
    lower.includes('router') ||
    lower.includes('mikrotik') ||
    lower.includes('juniper') ||
    /\bisr\b/.test(lower) ||
    /\basr\b/.test(lower)
  ) {
    return 'Router';
  }
  if (
    lower.includes('wireless') ||
    lower.includes('access point') ||
    lower.includes('unifi') ||
    lower.includes('ubiquiti') ||
    lower.includes('aruba ap')
  ) {
    return 'Wireless AP';
  }
  if (
    lower.includes('storage') ||
    lower.includes('synology') ||
    lower.includes('qnap') ||
    lower.includes('truenas') ||
    lower.includes('netapp') ||
    /\bnas\b/.test(lower) ||
    /\bsan\b/.test(lower)
  ) {
    return 'Storage Array';
  }
  if (/\bups\b/.test(lower) || lower.includes('apc ') || lower.includes('eaton')) {
    return 'UPS';
  }
  if (lower.includes('backup') || lower.includes('veeam') || lower.includes('datadomain')) {
    return 'Backup Appliance';
  }
  if (lower.includes('cisco') || lower.includes('switch') || lower.includes('catalyst')) {
    return 'Network Switch';
  }
  if (openPorts.includes(5985) || openPorts.includes(5986) || openPorts.includes(3389)) {
    return /^(?:lt|lpt|nb|laptop)-/i.test(hostnameOrMeta.trim()) ? 'Windows Laptop' : 'Windows Server';
  }
  if ((openPorts.includes(445) || openPorts.includes(139) || openPorts.includes(135)) && !openPorts.includes(22)) {
    return /^(?:lt|lpt|nb|laptop)-/i.test(hostnameOrMeta.trim()) ? 'Windows Laptop' : 'Windows Desktop';
  }
  if (openPorts.includes(22)) return 'Linux Server';
  if (openPorts.includes(161)) return 'Network Switch';
  return 'Windows Desktop';
}

function isLinkLocalIpv4(ip: string): boolean {
  const [a, b] = ip.split('.').map(Number);
  return a === 169 && b === 254;
}

function isRoutableLocalInterfaceIpv4(ip: string): boolean {
  const [a, b] = ip.split('.').map(Number);
  if (a === 0 || a === 127 || a >= 224) return false; // unspecified, loopback, multicast/reserved
  if (a === 169 && b === 254) return false; // link-local / cloud metadata interfaces
  return true;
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

function escapePsSingleQuoted(value: string): string {
  return value.replace(/'/g, "''");
}

function sanitizePorts(ports?: number[]): number[] {
  if (!Array.isArray(ports) || ports.length === 0) {
    return [...DEFAULT_READ_ONLY_PORTS];
  }
  const unique = new Set<number>();
  for (const p of ports) {
    const n = Number(p);
    if (Number.isInteger(n) && n >= 1 && n <= 65535) {
      unique.add(n);
    }
  }
  return unique.size > 0 ? Array.from(unique) : [...DEFAULT_READ_ONLY_PORTS];
}

export async function detectLocalDomainContext(): Promise<DomainContextInfo> {
  const platform = os.platform();
  const hostname = os.hostname();
  const suggestedCidrs = suggestLocalCidrs();
  let domainOrWorkgroup = process.env.USERDNSDOMAIN || process.env.USERDOMAIN || 'WORKGROUP';
  let isDomainJoined = false;
  let adAvailable = false;

  if (platform === 'win32') {
    const psScript = `
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.DirectoryServices -ErrorAction SilentlyContinue
$cs = Get-CimInstance Win32_ComputerSystem
if (-not $cs) { $cs = Get-WmiObject Win32_ComputerSystem }
$adDomain = $null
$adReady = $false
try {
  $domObj = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
  if ($domObj -and $domObj.Name) {
    $adDomain = [string]$domObj.Name
    $adReady = $true
  }
} catch {}
if (-not $adDomain) {
  try {
    $rootDse = New-Object System.DirectoryServices.DirectoryEntry("LDAP://RootDSE")
    $nc = [string]$rootDse.Properties["defaultNamingContext"][0]
    if ($nc) {
      $adDomain = ($nc -split ',' | Where-Object { $_ -like 'DC=*' } | ForEach-Object { $_.Substring(3) }) -join '.'
      $adReady = $true
    }
  } catch {}
}
[PSCustomObject]@{
  domain = if ($cs) { [string]$cs.Domain } else { $null }
  workgroup = if ($cs) { [string]$cs.Workgroup } else { $null }
  partOfDomain = if ($cs) { [bool]$cs.PartOfDomain } else { $false }
  adDomain = $adDomain
  adReady = [bool]$adReady
  userDnsDomain = $env:USERDNSDOMAIN
} | ConvertTo-Json -Compress
`.trim();
    let res = await runPowerShellPlain('powershell.exe', psScript, 12000);
    if (!parseJsonSafe(res.stdout)) {
      const pwshRes = await runPowerShellPlain('pwsh.exe', psScript, 12000);
      if (parseJsonSafe(pwshRes.stdout)) res = pwshRes;
    }
    const parsed = parseJsonSafe<{
      domain?: string;
      workgroup?: string;
      partOfDomain?: boolean;
      adDomain?: string;
      adReady?: boolean;
      userDnsDomain?: string;
    }>(res.stdout);
    if (parsed) {
      isDomainJoined = Boolean(parsed.partOfDomain || parsed.adReady);
      adAvailable = Boolean(parsed.adReady || parsed.partOfDomain);
      domainOrWorkgroup =
        cleanStr(parsed.adDomain) ||
        cleanStr(parsed.userDnsDomain) ||
        cleanStr(parsed.domain) ||
        cleanStr(parsed.workgroup) ||
        domainOrWorkgroup;
    } else if (process.env.USERDNSDOMAIN) {
      isDomainJoined = true;
      adAvailable = true;
      domainOrWorkgroup = process.env.USERDNSDOMAIN;
    } else {
      const nl = await safeExecFile('nltest.exe', ['/dsgetdc:'], 5000);
      const dcMatch = nl.stdout.match(/Dom Name:\s*(\S+)/i) || nl.stdout.match(/DC:\s*\\\\\S+\.(\S+)/i);
      if (nl.ok && dcMatch?.[1]) {
        isDomainJoined = true;
        adAvailable = true;
        domainOrWorkgroup = dcMatch[1];
      }
    }
  } else {
    const res = await safeExecFile('hostname', ['-d'], 2500);
    const dnsDomain = cleanStr(res.stdout);
    if (res.ok && dnsDomain && dnsDomain !== '(none)') {
      domainOrWorkgroup = dnsDomain;
    } else if (process.env.USERDNSDOMAIN) {
      domainOrWorkgroup = process.env.USERDNSDOMAIN;
    } else {
      domainOrWorkgroup = 'Local Network (Not AD-Joined)';
    }
  }

  return {
    platform,
    hostname,
    domainOrWorkgroup,
    isDomainJoined,
    adAvailable,
    suggestedCidrs,
    detectedAt: new Date().toISOString(),
  };
}

interface RawAdComputer {
  name?: string;
  dnsHostName?: string;
  operatingSystem?: string;
  operatingSystemVersion?: string;
  operatingSystemServicePack?: string | null;
  distinguishedName?: string;
  lastLogonTimestamp?: string | number | null;
  whenChanged?: string | null;
  description?: string | null;
  location?: string | null;
  department?: string | null;
  company?: string | null;
  managedBy?: string | null;
  memberOf?: string[] | null;
  disabled?: boolean;
}

function parseAdFileTimeOrIso(raw: string | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (/^\d{15,}$/.test(trimmed)) {
    const fileTime = BigInt(trimmed);
    if (fileTime > 0n) {
      const unixMs = Number(fileTime / 10000n - 11644473600000n);
      if (Number.isFinite(unixMs) && unixMs > 0) {
        return new Date(unixMs).toISOString().slice(0, 10);
      }
    }
  }
  const genMatch = trimmed.match(/^(\d{4})(\d{2})(\d{2})/);
  if (genMatch) {
    return `${genMatch[1]}-${genMatch[2]}-${genMatch[3]}`;
  }
  return normalizeDateString(trimmed);
}

export function parseLdifComputerEntries(ldifText: string, maxHosts = 0): RawAdComputer[] {
  const blocks = ldifText.replace(/\r\n /g, '').replace(/\n /g, '').split(/\r?\n\r?\n/);
  const computers: RawAdComputer[] = [];
  for (const block of blocks) {
    if (maxHosts > 0 && computers.length >= maxHosts) break;
    const lines = block.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (lines.length === 0) continue;
    const attrs = new Map<string, string>();
    const multiAttrs = new Map<string, string[]>();
    for (const line of lines) {
      if (line.startsWith('#') || line.startsWith('version:') || line.startsWith('search:') || line.startsWith('result:')) {
        continue;
      }
      const sepIdx = line.indexOf(':');
      if (sepIdx <= 0) continue;
      const key = line.slice(0, sepIdx).trim().toLowerCase();
      let val = line.slice(sepIdx + 1);
      if (val.startsWith(':')) {
        // Base64-encoded LDIF attribute
        try {
          val = Buffer.from(val.slice(1).trim(), 'base64').toString('utf8');
        } catch {
          val = val.slice(1).trim();
        }
      } else {
        val = val.trim();
      }
      if (!val) continue;
      if (!attrs.has(key)) attrs.set(key, val);
      const list = multiAttrs.get(key);
      if (list) list.push(val);
      else multiAttrs.set(key, [val]);
    }
    const name = attrs.get('name');
    const dn = attrs.get('distinguishedname') || attrs.get('dn');
    if (!name && !dn) continue;
    const uac = Number(attrs.get('useraccountcontrol') || '0');
    const memberOfVals = multiAttrs.get('memberof') ?? [];
    computers.push({
      name: name || attrs.get('dnshostname')?.split('.')[0],
      dnsHostName: attrs.get('dnshostname'),
      operatingSystem: attrs.get('operatingsystem'),
      operatingSystemVersion: attrs.get('operatingsystemversion'),
      operatingSystemServicePack: attrs.get('operatingsystemservicepack') || null,
      distinguishedName: dn,
      lastLogonTimestamp: parseAdFileTimeOrIso(attrs.get('lastlogontimestamp')),
      whenChanged: parseAdFileTimeOrIso(attrs.get('whenchanged')),
      description: attrs.get('description') || null,
      location: attrs.get('location') || null,
      department: attrs.get('department') || null,
      company: attrs.get('company') || null,
      managedBy: attrs.get('managedby') || null,
      memberOf: memberOfVals.length > 0 ? memberOfVals : null,
      disabled: Number.isFinite(uac) ? (uac & 2) !== 0 : false,
    });
  }
  return computers;
}

function runLdapSearchWithStdin(
  args: string[],
  password: string,
  timeoutMs = 15_000
): Promise<{ ok: boolean; stdout: string; stderr: string; enoent?: boolean }> {
  return new Promise((resolve) => {
    let settled = false;
    let stdout = '';
    let stderr = '';
    const MAX_BYTES = 16 * 1024 * 1024;
    const finish = (res: { ok: boolean; stdout: string; stderr: string; enoent?: boolean }) => {
      if (settled) return;
      settled = true;
      resolve(res);
    };

    let child;
    try {
      child = spawn('ldapsearch', args, {
        shell: false,
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      finish({ ok: false, stdout: '', stderr: String(err), enoent: code === 'ENOENT' });
      return;
    }

    const timer = setTimeout(() => {
      child.kill('SIGTERM');
      finish({ ok: false, stdout, stderr: stderr || 'ldapsearch timed out.' });
    }, timeoutMs);

    child.stdout?.on('data', (chunk: Buffer) => {
      if (stdout.length < MAX_BYTES) stdout += chunk.toString('utf8');
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderr.length < 65536) stderr += chunk.toString('utf8');
    });
    child.on('error', (err: NodeJS.ErrnoException) => {
      clearTimeout(timer);
      finish({ ok: false, stdout, stderr: err.message, enoent: err.code === 'ENOENT' });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      finish({ ok: code === 0, stdout, stderr });
    });

    try {
      child.stdin?.end(password);
    } catch {
      // ignore closed stdin
    }
  });
}

async function queryActiveDirectoryComputers(
  domain: string | undefined,
  ouFilter: string | undefined,
  maxHosts: number, // 0 = unlimited (entire AD domain)
  includeDisabled: boolean,
  ephemeralAuth?: EphemeralAdAuth
): Promise<{ computers: RawAdComputer[]; domainName: string | null; warnings: string[] }> {
  const warnings: string[] = [];

  const effectiveDomainInput = cleanStr(domain) || cleanStr(ephemeralAuth?.domain) || undefined;
  let safeDomain = '';
  if (effectiveDomainInput) {
    if (!DOMAIN_REGEX.test(effectiveDomainInput)) {
      throw new Error('Invalid domain name. Use a DNS domain such as corp.example.com.');
    }
    safeDomain = effectiveDomainInput;
  }

  let safeOu = '';
  if (ouFilter && ouFilter.trim()) {
    const o = ouFilter.trim();
    if (/[\0\r\n]/.test(o)) {
      throw new Error('OU filter cannot contain control characters or line breaks.');
    }
    safeOu = o;
  }

  const ldapFilter = includeDisabled
    ? '(&(objectCategory=computer)(objectClass=computer))'
    : '(&(objectCategory=computer)(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))';

  const ldapPort =
    typeof ephemeralAuth?.port === 'number' &&
    Number.isInteger(ephemeralAuth.port) &&
    ephemeralAuth.port >= 1 &&
    ephemeralAuth.port <= 65535
      ? ephemeralAuth.port
      : 0;
  const useTls = Boolean(ephemeralAuth?.useTls || ldapPort === 636);

  if (os.platform() !== 'win32') {
    const hasBindCreds = Boolean(ephemeralAuth?.username?.trim() && ephemeralAuth?.password);
    if (hasBindCreds && safeDomain) {
      const rawBindUser = ephemeralAuth!.username!.trim();
      if (/[\0\r\n]/.test(rawBindUser) || rawBindUser.startsWith('-')) {
        ephemeralAuth?.onAuthOutcome?.({
          verified: false,
          detail: 'Rejected invalid LDAP bind username format.',
        });
        throw new Error('Invalid LDAP bind username format.');
      }
      const bindUser = !/[\\@=]/.test(rawBindUser)
        ? ephemeralAuth?.domain && !ephemeralAuth.domain.includes('.')
          ? `${ephemeralAuth.domain.trim()}\\${rawBindUser}`
          : `${rawBindUser}@${safeDomain}`
        : rawBindUser;
      const defaultNc = safeDomain
        .split('.')
        .filter(Boolean)
        .map((dc) => `DC=${dc}`)
        .join(',');
      const baseDn =
        safeOu && safeOu.toUpperCase().includes('DC=')
          ? safeOu
          : safeOu
            ? `${safeOu},${defaultNc}`
            : defaultNc;
      const scheme = useTls ? 'ldaps' : 'ldap';
      const effPort = ldapPort || (useTls ? 636 : 389);
      const uri = `${scheme}://${safeDomain}:${effPort}`;
      const args = [
        '-x',
        '-LLL',
        '-o',
        'nettimeout=8',
        '-H',
        uri,
        '-D',
        bindUser,
        '-y',
        '/dev/stdin',
        '-b',
        baseDn,
      ];
      if (maxHosts > 0) {
        args.push('-z', String(Math.floor(maxHosts)));
      }
      args.push(
        ldapFilter,
        'name',
        'dNSHostName',
        'operatingSystem',
        'operatingSystemVersion',
        'operatingSystemServicePack',
        'distinguishedName',
        'lastLogonTimestamp',
        'whenChanged',
        'description',
        'location',
        'department',
        'company',
        'managedBy',
        'memberOf',
        'userAccountControl'
      );

      const ldapRes = await runLdapSearchWithStdin(args, ephemeralAuth!.password!, 25_000);
      if (ldapRes.ok) {
        const computers = parseLdifComputerEntries(ldapRes.stdout, maxHosts);
        ephemeralAuth?.onAuthOutcome?.({
          verified: true,
          detail: `AD LDAP bind succeeded against ${safeDomain}:${effPort} (${computers.length} computer object(s))`,
        });
        if (computers.length === 0) {
          warnings.push(
            `LDAP query succeeded against ${safeDomain}:${effPort}, but returned 0 computer objects${safeOu ? ` under "${safeOu}"` : ''}.`
          );
        }
        return { computers, domainName: safeDomain, warnings };
      }

      if (ldapRes.enoent) {
        const credNote = ephemeralAuth?.credentialName
          ? `Vaulted credential "${ephemeralAuth.credentialName}" decrypted successfully, but `
          : '';
        warnings.push(
          `${credNote}Active Directory LDAP queries from ${os.platform()} require either the OpenLDAP "ldapsearch" CLI utility or running PatchPilot / an on-prem Windows connector on a domain-joined Windows host.`
        );
        return { computers: [], domainName: safeDomain || null, warnings };
      }

      const cleanErr = (ldapRes.stderr || 'LDAP bind failed').replace(/[\r\n]+/g, ' ').trim().slice(0, 220);
      ephemeralAuth?.onAuthOutcome?.({
        verified: false,
        detail: `AD LDAP bind failed (${safeDomain}:${effPort}): ${cleanErr}`,
      });
      warnings.push(`AD LDAP query failed for ${safeDomain}:${effPort}: ${cleanErr}`);
      return { computers: [], domainName: safeDomain || null, warnings };
    }

    warnings.push(
      'Active Directory LDAP discovery requires running PatchPilot on a domain-joined Windows host (or providing a vaulted AD / LDAP Bind credential with OpenLDAP ldapsearch installed). Use the CIDR Scan tab to probe reachable IPv4 addresses.'
    );
    return { computers: [], domainName: safeDomain || null, warnings };
  }

  // SizeLimit = 0 in System.DirectoryServices.DirectorySearcher means NO cap (returns all paged results).
  const sizeLimit = maxHosts > 0 ? Math.floor(maxHosts) : 0;

  const stdinCredsPayload =
    ephemeralAuth?.username && ephemeralAuth?.password
      ? JSON.stringify({
          username: ephemeralAuth.username,
          password: ephemeralAuth.password,
        })
      : JSON.stringify({});

  const psScript = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.DirectoryServices -ErrorAction SilentlyContinue
$domainInput = '${escapePsSingleQuoted(safeDomain)}'
$ouInput = '${escapePsSingleQuoted(safeOu)}'
$limit = ${sizeLimit}
$ldapFilter = '${escapePsSingleQuoted(ldapFilter)}'
$ldapPort = ${ldapPort}
$useTls = ${useTls ? '$true' : '$false'}
$bindUser = $null
$bindPass = $null
try {
  $stdinLine = [Console]::In.ReadLine()
  if (-not [string]::IsNullOrWhiteSpace($stdinLine)) {
    $credJson = $stdinLine | ConvertFrom-Json
    $bindUser = [string]$credJson.username
    $bindPass = [string]$credJson.password
  }
} catch {}
$hasCreds = (-not [string]::IsNullOrWhiteSpace($bindUser)) -and (-not [string]::IsNullOrEmpty($bindPass))

function Format-LdapPath([string]$server, [string]$suffix) {
  $authority = $server
  if ($authority -and $ldapPort -gt 0) {
    $authority = "$($authority):$($ldapPort)"
  }
  if ($authority) {
    return "LDAP://$authority/$suffix"
  }
  return "LDAP://$suffix"
}

function New-AdEntry([string]$path) {
  if ($hasCreds) {
    $authFlags = [System.DirectoryServices.AuthenticationTypes]::Secure
    if ($useTls) {
      $authFlags = $authFlags -bor [System.DirectoryServices.AuthenticationTypes]::SecureSocketsLayer
    }
    return New-Object System.DirectoryServices.DirectoryEntry($path, $bindUser, $bindPass, $authFlags)
  }
  if ($useTls) {
    return New-Object System.DirectoryServices.DirectoryEntry($path, $null, $null, [System.DirectoryServices.AuthenticationTypes]::SecureSocketsLayer)
  }
  return New-Object System.DirectoryServices.DirectoryEntry($path)
}

$resolvedDomain = $domainInput
$items = New-Object System.Collections.Generic.List[object]
$lastError = $null

try {
  $targetServer = $domainInput
  if (-not $targetServer) {
    try {
      $domObj = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
      if ($domObj -and $domObj.Name) { $resolvedDomain = [string]$domObj.Name }
    } catch {}
  }

  $rootDsePath = Format-LdapPath $targetServer "RootDSE"
  $rootDse = $null
  $defaultNc = $null
  try {
    $rootDse = New-AdEntry $rootDsePath
    $defaultNc = [string]$rootDse.Properties["defaultNamingContext"][0]
  } catch {
    $lastError = $_.Exception.Message
    if (-not $targetServer) {
      try {
        $domObj = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
        $dc = $domObj.FindDomainController()
        if ($dc -and $dc.Name) {
          $targetServer = [string]$dc.Name
          $resolvedDomain = [string]$domObj.Name
          $rootDse = New-AdEntry (Format-LdapPath $targetServer "RootDSE")
          $defaultNc = [string]$rootDse.Properties["defaultNamingContext"][0]
          $lastError = $null
        }
      } catch {
        $lastError = $_.Exception.Message
      }
    }
  }

  if (-not $defaultNc -and $targetServer -and $targetServer.Contains('.')) {
    $defaultNc = ($targetServer.Split('.') | Where-Object { $_ } | ForEach-Object { "DC=$_" }) -join ','
  }
  if (-not $defaultNc) {
    if ($lastError) { throw $lastError }
    throw "Unable to resolve Active Directory defaultNamingContext. Confirm this host is domain-joined or specify a Custom domain."
  }
  if (-not $resolvedDomain) {
    $resolvedDomain = ($defaultNc -split ',' | Where-Object { $_ -like 'DC=*' } | ForEach-Object { $_.Substring(3) }) -join '.'
  }

  $baseDn = if ($ouInput -and $ouInput.ToUpper().Contains("DC=")) { $ouInput } elseif ($ouInput) { "$ouInput,$defaultNc" } else { $defaultNc }
  $searchPath = Format-LdapPath $targetServer $baseDn
  $searchRoot = New-AdEntry $searchPath

  $searcher = New-Object System.DirectoryServices.DirectorySearcher($searchRoot)
  $searcher.Filter = $ldapFilter
  $searcher.PageSize = 1000
  $searcher.SizeLimit = $limit
  $searcher.SearchScope = [System.DirectoryServices.SearchScope]::Subtree
  foreach ($prop in @("name","dNSHostName","operatingSystem","operatingSystemVersion","operatingSystemServicePack","distinguishedName","lastLogonTimestamp","whenChanged","description","location","department","company","managedBy","memberOf","userAccountControl")) {
    $null = $searcher.PropertiesToLoad.Add($prop)
  }

  $results = $searcher.FindAll()
  try {
    foreach ($res in $results) {
      $p = $res.Properties
      $lastLogonIso = $null
      if ($p["lastlogontimestamp"] -and $p["lastlogontimestamp"].Count -gt 0) {
        try {
          $ft = [int64]$p["lastlogontimestamp"][0]
          if ($ft -gt 0) { $lastLogonIso = [DateTime]::FromFileTimeUtc($ft).ToString("yyyy-MM-dd") }
        } catch {}
      }
      $uac = 0
      if ($p["useraccountcontrol"] -and $p["useraccountcontrol"].Count -gt 0) {
        try { $uac = [int]$p["useraccountcontrol"][0] } catch {}
      }
      $memList = @()
      if ($p["memberof"] -and $p["memberof"].Count -gt 0) {
        foreach ($m in $p["memberof"]) {
          if ($m) { $memList += [string]$m }
        }
      }
      $items.Add([PSCustomObject]@{
        name = if ($p["name"] -and $p["name"].Count -gt 0) { [string]$p["name"][0] } else { $null }
        dnsHostName = if ($p["dnshostname"] -and $p["dnshostname"].Count -gt 0) { [string]$p["dnshostname"][0] } else { $null }
        operatingSystem = if ($p["operatingsystem"] -and $p["operatingsystem"].Count -gt 0) { [string]$p["operatingsystem"][0] } else { $null }
        operatingSystemVersion = if ($p["operatingsystemversion"] -and $p["operatingsystemversion"].Count -gt 0) { [string]$p["operatingsystemversion"][0] } else { $null }
        operatingSystemServicePack = if ($p["operatingsystemservicepack"] -and $p["operatingsystemservicepack"].Count -gt 0) { [string]$p["operatingsystemservicepack"][0] } else { $null }
        distinguishedName = if ($p["distinguishedname"] -and $p["distinguishedname"].Count -gt 0) { [string]$p["distinguishedname"][0] } else { $null }
        lastLogonTimestamp = $lastLogonIso
        whenChanged = if ($p["whenchanged"] -and $p["whenchanged"].Count -gt 0) { ([DateTime]$p["whenchanged"][0]).ToString("yyyy-MM-dd") } else { $null }
        description = if ($p["description"] -and $p["description"].Count -gt 0) { [string]$p["description"][0] } else { $null }
        location = if ($p["location"] -and $p["location"].Count -gt 0) { [string]$p["location"][0] } else { $null }
        department = if ($p["department"] -and $p["department"].Count -gt 0) { [string]$p["department"][0] } else { $null }
        company = if ($p["company"] -and $p["company"].Count -gt 0) { [string]$p["company"][0] } else { $null }
        managedBy = if ($p["managedby"] -and $p["managedby"].Count -gt 0) { [string]$p["managedby"][0] } else { $null }
        memberOf = $memList
        disabled = [bool](($uac -band 2) -ne 0)
      })
    }
  } finally {
    $results.Dispose()
  }

  [PSCustomObject]@{
    domain = $resolvedDomain
    computers = $items.ToArray()
    error = $null
  } | ConvertTo-Json -Depth 4 -Compress
} catch {
  $ldapErr = $_.Exception.Message
  # Fallback to RSAT Get-ADComputer if installed
  try {
    if (Get-Command Get-ADComputer -ErrorAction SilentlyContinue) {
      $adParams = @{
        Filter = if ('${includeDisabled ? '1' : '0'}' -eq '1') { '*' } else { 'Enabled -eq $true' }
        Properties = @('DNSHostName','OperatingSystem','OperatingSystemVersion','OperatingSystemServicePack','DistinguishedName','LastLogonDate','WhenChanged','Description','Location','Department','Company','ManagedBy','MemberOf','Enabled')
      }
      if ($domainInput) { $adParams['Server'] = $domainInput }
      if ($ouInput) { $adParams['SearchBase'] = $ouInput }
      if ($hasCreds) {
        $sec = ConvertTo-SecureString -String $bindPass -AsPlainText -Force
        $adParams['Credential'] = New-Object System.Management.Automation.PSCredential($bindUser, $sec)
      }
      $adComps = @(Get-ADComputer @adParams)
      if ($limit -gt 0) { $adComps = @($adComps | Select-Object -First $limit) }
      foreach ($c in $adComps) {
        $items.Add([PSCustomObject]@{
          name = [string]$c.Name
          dnsHostName = [string]$c.DNSHostName
          operatingSystem = [string]$c.OperatingSystem
          operatingSystemVersion = [string]$c.OperatingSystemVersion
          operatingSystemServicePack = [string]$c.OperatingSystemServicePack
          distinguishedName = [string]$c.DistinguishedName
          lastLogonTimestamp = if ($c.LastLogonDate) { $c.LastLogonDate.ToString('yyyy-MM-dd') } else { $null }
          whenChanged = if ($c.WhenChanged) { $c.WhenChanged.ToString('yyyy-MM-dd') } else { $null }
          description = [string]$c.Description
          location = [string]$c.Location
          department = [string]$c.Department
          company = [string]$c.Company
          managedBy = [string]$c.ManagedBy
          memberOf = @($c.MemberOf | ForEach-Object { [string]$_ })
          disabled = (-not [bool]$c.Enabled)
        })
      }
      [PSCustomObject]@{
        domain = $resolvedDomain
        computers = $items.ToArray()
        error = $null
      } | ConvertTo-Json -Depth 4 -Compress
    } else {
      throw $ldapErr
    }
  } catch {
    [PSCustomObject]@{
      domain = $resolvedDomain
      computers = @()
      error = $ldapErr
    } | ConvertTo-Json -Depth 3 -Compress
  }
}
`.trim();

  // Allow up to 120s and 64MB stdout buffer so full enterprise AD domains return completely.
  let res = await runPowerShellPlain('powershell.exe', psScript, 120_000, 64 * 1024 * 1024, undefined, stdinCredsPayload);
  let parsed = parseJsonSafe<{
    domain?: string;
    computers?: RawAdComputer[] | RawAdComputer;
    error?: string | null;
  }>(res.stdout);

  if (!parsed) {
    const pwshRes = await runPowerShellPlain('pwsh.exe', psScript, 120_000, 64 * 1024 * 1024, undefined, stdinCredsPayload);
    const pwshParsed = parseJsonSafe<{
      domain?: string;
      computers?: RawAdComputer[] | RawAdComputer;
      error?: string | null;
    }>(pwshRes.stdout);
    if (pwshParsed) {
      res = pwshRes;
      parsed = pwshParsed;
    }
  }

  if (!parsed) {
    const detail = res.stderr.trim() || res.errorMessage || '';
    const msg = detail
      ? `Active Directory query failed: ${detail}`
      : 'Active Directory query returned no structured output. Confirm the host can reach a domain controller on LDAP port 389/636 and that PowerShell is available.';
    warnings.push(msg);
    if (ephemeralAuth?.credentialRefId || ephemeralAuth?.username) {
      ephemeralAuth?.onAuthOutcome?.({ verified: false, detail: msg.slice(0, 220) });
    }
    return { computers: [], domainName: safeDomain || null, warnings };
  }

  if (parsed.error) {
    warnings.push(`AD query error: ${parsed.error}`);
    if (ephemeralAuth?.credentialRefId || ephemeralAuth?.username) {
      ephemeralAuth?.onAuthOutcome?.({
        verified: false,
        detail: `AD query error (${cleanStr(parsed.domain) || safeDomain || 'AD'}): ${parsed.error}`.slice(0, 220),
      });
    }
  }

  const computers = ensureArray(parsed.computers);
  const effectiveResolvedDomain = cleanStr(parsed.domain) || safeDomain || null;
  if (!parsed.error) {
    if (ephemeralAuth?.credentialRefId || ephemeralAuth?.username) {
      ephemeralAuth?.onAuthOutcome?.({
        verified: true,
        detail: `AD bind succeeded against ${effectiveResolvedDomain || 'AD'} (${computers.length} computer object(s))`,
      });
    }
    if (computers.length === 0) {
      warnings.push(
        `LDAP query succeeded against ${effectiveResolvedDomain || 'AD'}, but returned 0 computer objects${safeOu ? ` under "${safeOu}"` : ''}. Verify the OU/Base DN filter and that this account has Read permission on Computers.`
      );
    }
  }

  return {
    computers,
    domainName: effectiveResolvedDomain,
    warnings,
  };
}

function probeTcpPort(
  host: string,
  port: number,
  timeoutMs: number,
  signal?: AbortSignal
): Promise<boolean> {
  if (signal?.aborted) return Promise.resolve(false);
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    const onAbort = () => finish(false);
    const finish = (open: boolean) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', onAbort);
      socket.removeAllListeners();
      socket.destroy();
      resolve(open);
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
    try {
      socket.connect(port, host);
    } catch {
      finish(false);
    }
  });
}

async function probeDiscoveryPort(
  host: string,
  port: number,
  timeoutMs: number,
  signal?: AbortSignal
): Promise<boolean> {
  if (signal?.aborted) return false;
  if (port === 161) {
    const [udpRes, tcpOk] = await Promise.all([
      probeSnmpV3Udp(host, 161, timeoutMs),
      probeTcpPort(host, 161, timeoutMs, signal),
    ]);
    return !signal?.aborted && (udpRes.reachable || tcpOk);
  }
  return probeTcpPort(host, port, timeoutMs, signal);
}

/**
 * Checks selected ports either in parallel (all ports at once per host —
 * up to Nx faster on offline/filtered IPs) or sequentially (lowest burst).
 */
async function probeHostPorts(
  host: string,
  ports: number[],
  timeoutMs: number,
  signal?: AbortSignal,
  portProbeMode: 'parallel' | 'sequential' = 'parallel'
): Promise<number[]> {
  if (signal?.aborted || ports.length === 0) return [];
  if (portProbeMode === 'parallel') {
    const results = await Promise.all(
      ports.map((port) => probeDiscoveryPort(host, port, timeoutMs, signal))
    );
    return ports.filter((_, idx) => results[idx]);
  }
  const open: number[] = [];
  for (const port of ports) {
    if (signal?.aborted) break;
    const isOpen = await probeDiscoveryPort(host, port, timeoutMs, signal);
    if (isOpen) open.push(port);
  }
  return open;
}

async function runWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  delayMs: number,
  worker: (item: T) => Promise<R>,
  signal?: AbortSignal
): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let idx = 0;
  const runners = Array.from({ length: Math.max(1, Math.min(concurrency, items.length)) }, async () => {
    while (idx < items.length) {
      if (signal?.aborted) break;
      const current = idx++;
      results[current] = await worker(items[current]);
      if (delayMs > 0 && idx < items.length && !signal?.aborted) {
        await sleepMs(delayMs);
      }
    }
  });
  await Promise.all(runners);
  return results;
}

/**
 * Streams IP integers across arbitrary IPv4 spans without allocating an array of all IPs.
 */
async function scanIpSpans(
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

async function resolveIpv4Safe(hostname: string): Promise<string | null> {
  try {
    const res = await dns.lookup(hostname, { family: 4 });
    return res.address || null;
  } catch {
    return null;
  }
}

async function reverseDnsSafe(ip: string): Promise<string | null> {
  try {
    const names = await dns.reverse(ip);
    return names[0] || null;
  } catch {
    return null;
  }
}

export interface AssetLookupIndex {
  byHost: Map<string, Asset>;
  byShortHost: Map<string, Asset>;
  byIp: Map<string, Asset>;
}

export function buildAssetLookupIndex(assets: Asset[]): AssetLookupIndex {
  const byHost = new Map<string, Asset>();
  const byShortHost = new Map<string, Asset>();
  const byIp = new Map<string, Asset>();
  for (const a of assets) {
    const lowerHost = a.hostname.toLowerCase();
    const shortHost = lowerHost.split('.')[0];
    if (!byHost.has(lowerHost)) byHost.set(lowerHost, a);
    if (shortHost && !byShortHost.has(shortHost)) byShortHost.set(shortHost, a);
    for (const ip of a.ipAddresses || []) {
      if (ip && !byIp.has(ip)) byIp.set(ip, a);
    }
  }
  return { byHost, byShortHost, byIp };
}

function findExistingAssetIndexed(
  index: AssetLookupIndex,
  hostname: string,
  fqdn: string | null,
  ip: string | null
): Asset | null {
  const lowerHost = hostname.toLowerCase();
  const shortHost = lowerHost.split('.')[0];
  const lowerFqdn = fqdn ? fqdn.toLowerCase() : null;
  return (
    index.byHost.get(lowerHost) ||
    (lowerFqdn ? index.byHost.get(lowerFqdn) : undefined) ||
    index.byShortHost.get(shortHost) ||
    (ip ? index.byIp.get(ip) : undefined) ||
    null
  );
}

export function indexAdDiscoveredEntry(
  adEntriesByIp: Map<string, DomainDiscoveredHost[]>,
  adEntriesByName: Map<string, DomainDiscoveredHost[]>,
  entry: DomainDiscoveredHost
): void {
  if (entry.ip) {
    const list = adEntriesByIp.get(entry.ip) ?? [];
    list.push(entry);
    adEntriesByIp.set(entry.ip, list);
  }
  const names = new Set<string>();
  const h = entry.hostname?.trim().toLowerCase();
  const f = entry.fqdn?.trim().toLowerCase();
  if (h) {
    names.add(h);
    const short = h.split('.')[0];
    if (short) names.add(short);
  }
  if (f) {
    names.add(f);
    const short = f.split('.')[0];
    if (short) names.add(short);
  }
  for (const name of names) {
    const list = adEntriesByName.get(name) ?? [];
    list.push(entry);
    adEntriesByName.set(name, list);
  }
}

export function findMatchingAdEntries(
  adEntriesByIp: Map<string, DomainDiscoveredHost[]>,
  adEntriesByName: Map<string, DomainDiscoveredHost[]>,
  ip: string,
  rdns: string | null
): DomainDiscoveredHost[] {
  const matched = new Map<string, DomainDiscoveredHost>();
  for (const e of adEntriesByIp.get(ip) ?? []) {
    matched.set(e.id, e);
  }
  if (rdns) {
    const lowerRdns = rdns.trim().toLowerCase();
    const shortRdns = lowerRdns.split('.')[0];
    for (const key of [lowerRdns, shortRdns]) {
      if (!key) continue;
      for (const e of adEntriesByName.get(key) ?? []) {
        matched.set(e.id, e);
      }
    }
  }
  return Array.from(matched.values());
}

export async function scanDomainAndNetwork(
  request: DomainScanRequest,
  existingAssets: Asset[],
  signal?: AbortSignal,
  ephemeralAdAuth?: EphemeralAdAuth,
  onProgress?: (progress: DomainScanProgress) => void
): Promise<DomainScanResult> {
  const startedAt = Date.now();
  const assetIndex = buildAssetLookupIndex(existingAssets);
  let lastProgressAt = 0;
  const emitProgress = (progress: DomainScanProgress, force = false) => {
    if (!onProgress) return;
    const now = Date.now();
    if (!force && now - lastProgressAt < 350) return;
    lastProgressAt = now;
    onProgress(progress);
  };
  const mode: DomainScanMode = ['ad', 'subnet', 'both'].includes(request.mode)
    ? request.mode
    : 'both';

  // 0, null, or undefined means NO host limit (scan entire AD / entire subnet/range).
  const rawMax = request.maxHosts;
  const maxHosts =
    rawMax === null || rawMax === undefined || Number(rawMax) <= 0
      ? 0
      : Math.floor(Number(rawMax));

  // Default probePorts off for pure AD mode (read-only LDAP query only, zero direct endpoint connections).
  const probePorts = mode === 'ad' ? Boolean(request.probePorts) : request.probePorts !== false;
  const ports = sanitizePorts(request.ports);
  const portProbeMode: 'parallel' | 'sequential' =
    request.portProbeMode === 'sequential' || request.portProbeMode === 'parallel'
      ? request.portProbeMode
      : mode === 'ad'
        ? 'sequential'
        : 'parallel';
  const defaultTimeout = mode === 'ad' ? 800 : 300;
  const defaultConcurrency = mode === 'ad' ? 8 : 32;
  const defaultDelay = mode === 'ad' ? 25 : 0;
  const timeoutMs = Math.max(100, Math.min(Number(request.timeoutMs) || defaultTimeout, 10_000));
  const concurrency = Math.max(1, Math.min(Number(request.concurrency) || defaultConcurrency, 256));
  const delayMs =
    request.delayMs === undefined || request.delayMs === null
      ? defaultDelay
      : Math.max(0, Math.min(Number(request.delayMs) || 0, 5000));
  const includeDisabled = request.includeDisabled !== false;

  const warnings: string[] = [];
  const hostMap = new Map<string, DomainDiscoveredHost>();
  const adEntriesByIp = new Map<string, DomainDiscoveredHost[]>();
  const adEntriesByName = new Map<string, DomainDiscoveredHost[]>();

  let domainQueried: string | null = null;
  let cidrScanned: string | null = null;
  let totalTargetsChecked = 0;
  let aborted = false;

  // 1) Active Directory read-only LDAP enumeration (paged, unlimited when maxHosts === 0)
  if (mode === 'ad' || mode === 'both') {
    emitProgress({ checked: 0, total: 0, found: 0, phase: 'ad' }, true);
    const adRes = await queryActiveDirectoryComputers(
      request.domain,
      request.ouFilter,
      maxHosts,
      includeDisabled,
      ephemeralAdAuth
    );
    domainQueried = adRes.domainName;
    warnings.push(...adRes.warnings);

    const adTargets = maxHosts > 0 ? adRes.computers.slice(0, maxHosts) : adRes.computers;
    totalTargetsChecked += adTargets.length;
    let adProcessed = 0;
    emitProgress({ checked: 0, total: adTargets.length, found: 0, phase: 'ad' }, true);

    await runWithConcurrency(
      adTargets,
      concurrency,
      delayMs,
      async (comp) => {
        const shortName = cleanStr(comp.name) || cleanStr(comp.dnsHostName)?.split('.')[0];
        if (!shortName) return;
        const fqdn = cleanStr(comp.dnsHostName);
        const lookupTarget = fqdn || shortName;
        const ip = await resolveIpv4Safe(lookupTarget);
        const openPorts =
          probePorts && (ip || fqdn)
            ? await probeHostPorts(ip || fqdn!, ports, timeoutMs, signal, portProbeMode)
            : [];
        const osHintBase = cleanStr(comp.operatingSystem) || 'Windows / AD Computer';
        const sp = cleanStr(comp.operatingSystemServicePack);
        const osHint = sp && !osHintBase.includes(sp) ? `${osHintBase} ${sp}` : osHintBase;
        const existing = findExistingAssetIndexed(assetIndex, shortName, fqdn, ip);
        const adGrouping = extractAdGroupingDetails({
          distinguishedName: cleanStr(comp.distinguishedName),
          location: cleanStr(comp.location),
          department: cleanStr(comp.department),
          company: cleanStr(comp.company),
          description: cleanStr(comp.description),
          managedBy: cleanStr(comp.managedBy),
          memberOf: ensureArray(comp.memberOf).filter((x): x is string => typeof x === 'string'),
        });

        const entry: DomainDiscoveredHost = {
          id: `disc-${crypto
            .createHash('sha1')
            .update((fqdn || shortName).toLowerCase())
            .digest('hex')
            .slice(0, 10)}`,
          hostname: fqdn || shortName,
          fqdn,
          ip,
          osHint: comp.disabled ? `${osHint} (Disabled in AD)` : osHint,
          osVersion: cleanStr(comp.operatingSystemVersion),
          suggestedAssetType: inferAssetType(
            osHint,
            openPorts,
            `${fqdn || shortName} ${adGrouping.adDescription || ''} ${adGrouping.ouPath}`
          ),
          ouGroup: adGrouping.ouGroup,
          subGroup: adGrouping.subGroup,
          ouPath: adGrouping.ouPath,
          distinguishedName: cleanStr(comp.distinguishedName),
          domain: domainQueried,
          adSite: adGrouping.adSite,
          adDepartment: adGrouping.adDepartment,
          adDescription: adGrouping.adDescription,
          adManagedBy: adGrouping.adManagedBy,
          adGroups: adGrouping.adGroups,
          lastLogon: normalizeDateString(comp.lastLogonTimestamp || comp.whenChanged),
          openPorts,
          reachable: openPorts.length > 0,
          portProbed: probePorts,
          source: 'AD Directory',
          alreadyInInventory: Boolean(existing),
          existingAssetId: existing?.id ?? null,
        };
        hostMap.set(`ad:${entry.hostname.toLowerCase()}`, entry);
        indexAdDiscoveredEntry(adEntriesByIp, adEntriesByName, entry);
        adProcessed++;
        emitProgress({ checked: adProcessed, total: adTargets.length, found: hostMap.size, phase: 'ad' });
      },
      signal
    );

    if (signal?.aborted) aborted = true;
  }

  // 2) Cross-platform LAN Subnet / Multi-CIDR / IP Range read-only TCP & reverse DNS discovery
  if ((mode === 'subnet' || mode === 'both') && !aborted) {
    const rawCidr = request.cidr?.trim();
    if (rawCidr) {
      const spans = parseIpv4TargetSpans(rawCidr);
      cidrScanned = rawCidr;
      const totalSpanCount = countSpanTargets(spans);
      const effectiveTotal = maxHosts > 0 ? Math.min(totalSpanCount, maxHosts) : totalSpanCount;
      emitProgress({ checked: 0, total: effectiveTotal, found: hostMap.size, phase: 'subnet' }, true);
      if (totalSpanCount > 65_536 && maxHosts === 0) {
        warnings.push(
          `Scanning ${totalSpanCount.toLocaleString()} addresses across "${rawCidr}" (${concurrency} workers, ${timeoutMs}ms timeout, ${portProbeMode} ports, ${delayMs}ms delay). Click Stop Scan anytime.`
        );
      }

      const scanRes = await scanIpSpans(
        spans,
        concurrency,
        delayMs,
        maxHosts,
        async (ip) => {
          const openPorts = await probeHostPorts(ip, ports, timeoutMs, signal, portProbeMode);
          if (openPorts.length === 0) return;

          const rdns = await reverseDnsSafe(ip);
          const matchingAdEntries = findMatchingAdEntries(adEntriesByIp, adEntriesByName, ip, rdns);
          if (matchingAdEntries.length > 0) {
            for (const existingEntry of matchingAdEntries) {
              if (!existingEntry.ip) existingEntry.ip = ip;
              existingEntry.openPorts = Array.from(
                new Set([...existingEntry.openPorts, ...openPorts])
              );
              existingEntry.reachable = true;
              existingEntry.portProbed = true;
              existingEntry.source = 'AD + LAN Probe';
              if (!existingEntry.fqdn && rdns) existingEntry.fqdn = rdns;
            }
            return;
          }

          const displayHost = rdns || ip;
          const existing = findExistingAssetIndexed(assetIndex, displayHost, rdns, ip);
          const osHint =
            openPorts.includes(62078) || openPorts.includes(5555)
              ? 'Mobile Device (iOS / Android)'
              : openPorts.includes(548)
                ? 'macOS / Apple Host'
                : openPorts.includes(902)
                  ? 'VMware ESXi / Hypervisor'
                  : openPorts.includes(5985) || openPorts.includes(5986) || openPorts.includes(3389)
                    ? 'Windows Host (port signature)'
                    : openPorts.includes(445) || openPorts.includes(139) || openPorts.includes(135)
                      ? 'SMB / Windows or NAS Host'
                      : openPorts.includes(22)
                        ? 'Linux / SSH Managed Host'
                        : openPorts.includes(161) || openPorts.includes(9100)
                          ? 'Network / SNMP / Printer Device'
                          : 'Network / Web Managed Host';

          hostMap.set(ip, {
            id: `disc-${crypto.createHash('sha1').update(ip).digest('hex').slice(0, 10)}`,
            hostname: displayHost,
            fqdn: rdns,
            ip,
            osHint,
            osVersion: null,
            suggestedAssetType: inferAssetType(osHint, openPorts, displayHost),
            ouGroup: `Subnet ${rawCidr.split(/[\s,;]+/)[0]}`,
            distinguishedName: null,
            domain: domainQueried,
            lastLogon: new Date().toISOString().slice(0, 10),
            openPorts,
            reachable: true,
            portProbed: true,
            source: 'LAN Subnet Probe',
            alreadyInInventory: Boolean(existing),
            existingAssetId: existing?.id ?? null,
          });
        },
        signal,
        (completedCount) => {
          emitProgress({
            checked: completedCount,
            total: effectiveTotal,
            found: hostMap.size,
            phase: 'subnet',
          });
        }
      );

      emitProgress(
        { checked: scanRes.checkedCount, total: effectiveTotal, found: hostMap.size, phase: 'subnet' },
        true
      );

      totalTargetsChecked += scanRes.checkedCount;
      if (scanRes.aborted) aborted = true;

      if (!aborted && scanRes.checkedCount > 0 && hostMap.size === 0) {
        const hasLinkLocalTarget = spans.some(
          (s) => isLinkLocalIpv4(intToIp(s.start)) || isLinkLocalIpv4(intToIp(s.end))
        );
        if (hasLinkLocalTarget) {
          warnings.push(
            'The target includes link-local (169.254.x.x) addresses, which are typically virtual or metadata interfaces rather than LAN endpoints. Enter your real private subnet (e.g., 192.168.1.0/24 or 10.0.0.0/24).'
          );
        }
        warnings.push(
          `No reachable hosts answered on TCP ports ${ports.join(', ')} from this server (${os.platform()} / ${os.hostname()}). Make sure the server running PatchPilot has direct network access to the target subnet, or run PatchPilot / an on-prem connector inside your LAN.`
        );
      }
    } else if (mode === 'subnet') {
      throw new Error(
        'Provide an IPv4 CIDR, IP range, or address (e.g. 192.168.1.0/24 or 10.0.0.0/16) for Network Subnet scan.'
      );
    }
  }

  const hosts = Array.from(hostMap.values()).sort((a, b) => {
    if (a.alreadyInInventory !== b.alreadyInInventory) return a.alreadyInInventory ? 1 : -1;
    if (a.reachable !== b.reachable) return a.reachable ? -1 : 1;
    return a.hostname.localeCompare(b.hostname);
  });

  const reachableCount = hosts.filter((h) => h.reachable).length;
  const existingCount = hosts.filter((h) => h.alreadyInInventory).length;
  const newCount = hosts.length - existingCount;
  const portProbingEnabled = mode === 'ad' ? probePorts : true;

  if (mode === 'ad' && hosts.length > 0) {
    if (!probePorts) {
      warnings.push(
        'Port reachability probing was disabled (LDAP-only mode), so host online status was not tested. Enable "Verify reachability on TCP ports" to test live TCP reachability.'
      );
    } else if (reachableCount === 0 && !aborted) {
      warnings.push(
        `AD returned ${hosts.length} computer account(s), but none answered on TCP ports ${ports.join(', ')} from this host. This usually occurs when Windows Firewall blocks inbound SMB/RPC/WinRM (445/135/5985/3389), DNS resolution fails from this server, or endpoints are on a separate subnet.`
      );
    }
  }

  return {
    mode,
    domainQueried,
    cidrScanned,
    hosts,
    totalFound: hosts.length,
    reachableCount,
    newCount,
    existingCount,
    durationMs: Date.now() - startedAt,
    warnings,
    scannedAt: new Date().toISOString(),
    totalTargetsChecked,
    aborted,
    portProbingEnabled,
  };
}
