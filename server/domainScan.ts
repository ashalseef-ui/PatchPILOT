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
  DomainScanRequest,
  DomainScanResult,
} from '../shared/types.ts';
import {
  cleanStr,
  ensureArray,
  normalizeDateString,
  parseJsonSafe,
  safeExecFile,
} from './inventory/helpers.ts';

const DOMAIN_REGEX = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;
const SAFE_OU_REGEX = /^[a-zA-Z0-9\s=.,_-]{1,160}$/;

const READ_ONLY_PROBE_PORTS = [445, 5985, 3389, 22, 443, 80] as const;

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
  return (((a << 24) | (b << 16) | (c << 8) | d) >>> 0);
}

function intToIp(num: number): string {
  return [
    (num >>> 24) & 255,
    (num >>> 16) & 255,
    (num >>> 8) & 255,
    num & 255,
  ].join('.');
}

export function expandIpv4Cidr(cidrInput: string, maxHosts: number): string[] {
  const trimmed = cidrInput.trim();
  const match = trimmed.match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
  if (!match) {
    throw new Error('Invalid CIDR format. Use IPv4 CIDR notation such as 192.168.1.0/24 or 10.0.0.0/28.');
  }
  const ip = match[1];
  const prefix = Number(match[2]);
  if (!isValidIpv4(ip)) {
    throw new Error('Invalid IPv4 address in CIDR.');
  }
  if (prefix < 22 || prefix > 32) {
    throw new Error('CIDR prefix must be between /22 and /32 for safe manual discovery.');
  }

  const totalAddresses = 2 ** (32 - prefix);
  const baseInt = (ipToInt(ip) & ((prefix === 0 ? 0 : 0xffffffff << (32 - prefix)) >>> 0)) >>> 0;

  if (prefix === 32) {
    return [intToIp(baseInt)];
  }
  if (prefix === 31) {
    return [intToIp(baseInt), intToIp(baseInt + 1)];
  }

  const hostCount = Math.min(totalAddresses - 2, maxHosts, 512);
  const ips: string[] = [];
  for (let i = 1; i <= hostCount; i++) {
    ips.push(intToIp((baseInt + i) >>> 0));
  }
  return ips;
}

function extractOuGroup(distinguishedName: string | null): string {
  if (!distinguishedName) return 'Domain Computers';
  const parts = distinguishedName.split(',');
  const ous = parts
    .filter((p) => p.trim().toUpperCase().startsWith('OU='))
    .map((p) => p.trim().slice(3))
    .filter(Boolean);
  if (ous.length > 0) {
    return ous.slice(0, 2).reverse().join(' / ');
  }
  const cns = parts
    .filter((p) => p.trim().toUpperCase().startsWith('CN='))
    .map((p) => p.trim().slice(3))
    .filter(Boolean);
  if (cns.length > 1) return cns[1];
  return 'Domain Computers';
}

function inferAssetType(osHint: string, openPorts: number[]): AssetType {
  const lower = osHint.toLowerCase();
  if (lower.includes('windows server')) return 'Windows Server';
  if (lower.includes('windows')) return 'Windows Desktop';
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
  if (lower.includes('vmware') || lower.includes('esxi') || lower.includes('proxmox')) {
    return 'Hypervisor';
  }
  if (lower.includes('cisco') || lower.includes('switch')) return 'Network Switch';
  if (lower.includes('forti') || lower.includes('palo alto') || lower.includes('firewall')) {
    return 'Firewall';
  }
  if (openPorts.includes(5985) || openPorts.includes(3389)) return 'Windows Server';
  if (openPorts.includes(445) && !openPorts.includes(22)) return 'Windows Desktop';
  if (openPorts.includes(22)) return 'Linux Server';
  return 'Windows Desktop';
}

function suggestLocalCidrs(): string[] {
  const nets = os.networkInterfaces();
  const cidrs = new Set<string>();
  for (const entries of Object.values(nets)) {
    if (!entries) continue;
    for (const entry of entries) {
      if (entry.family === 'IPv4' && !entry.internal && isValidIpv4(entry.address)) {
        const parts = entry.address.split('.');
        cidrs.add(`${parts[0]}.${parts[1]}.${parts[2]}.0/24`);
      }
    }
  }
  return Array.from(cidrs);
}

function encodePowerShellUtf16(script: string): string {
  return Buffer.from(script, 'utf16le').toString('base64');
}

function escapePsSingleQuoted(value: string): string {
  return value.replace(/'/g, "''");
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
$cs = Get-CimInstance Win32_ComputerSystem
[PSCustomObject]@{
  domain = $cs.Domain
  workgroup = $cs.Workgroup
  partOfDomain = [bool]$cs.PartOfDomain
  userDnsDomain = $env:USERDNSDOMAIN
} | ConvertTo-Json -Compress
`.trim();
    const res = await safeExecFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-EncodedCommand', encodePowerShellUtf16(psScript)],
      6000
    );
    const parsed = parseJsonSafe<{
      domain?: string;
      workgroup?: string;
      partOfDomain?: boolean;
      userDnsDomain?: string;
    }>(res.stdout);
    if (parsed) {
      isDomainJoined = Boolean(parsed.partOfDomain);
      adAvailable = isDomainJoined;
      domainOrWorkgroup =
        cleanStr(parsed.userDnsDomain) ||
        cleanStr(parsed.domain) ||
        cleanStr(parsed.workgroup) ||
        domainOrWorkgroup;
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
  distinguishedName?: string;
  lastLogonTimestamp?: string | number | null;
  whenChanged?: string | null;
  description?: string | null;
}

async function queryActiveDirectoryComputers(
  domain: string | undefined,
  ouFilter: string | undefined,
  maxHosts: number
): Promise<{ computers: RawAdComputer[]; domainName: string | null; warnings: string[] }> {
  const warnings: string[] = [];

  let safeDomain = '';
  if (domain && domain.trim()) {
    const d = domain.trim();
    if (!DOMAIN_REGEX.test(d)) {
      throw new Error('Invalid domain name. Use a DNS domain such as corp.example.com.');
    }
    safeDomain = d;
  }

  let safeOu = '';
  if (ouFilter && ouFilter.trim()) {
    const o = ouFilter.trim();
    if (!SAFE_OU_REGEX.test(o)) {
      throw new Error('Invalid OU filter characters. Use letters, numbers, spaces, =, comma, hyphen, or underscore.');
    }
    safeOu = o;
  }

  if (os.platform() !== 'win32') {
    warnings.push(
      'Active Directory LDAP discovery via DirectorySearcher runs on a domain-joined Windows host. Use Network Subnet mode to scan IP ranges from this Linux/macOS host.'
    );
    return { computers: [], domainName: safeDomain || null, warnings };
  }

  const limit = Math.max(1, Math.min(maxHosts, 512));
  const psScript = `
$ErrorActionPreference = 'Stop'
$domainInput = '${escapePsSingleQuoted(safeDomain)}'
$ouInput = '${escapePsSingleQuoted(safeOu)}'
$limit = ${limit}

$searchRoot = $null
$resolvedDomain = $domainInput
try {
  if ($domainInput) {
    $rootDse = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$domainInput/RootDSE")
    $defaultNc = [string]$rootDse.Properties["defaultNamingContext"][0]
    if (-not $defaultNc) { throw "Unable to resolve defaultNamingContext for $domainInput" }
    $baseDn = if ($ouInput -and $ouInput.ToUpper().Contains("DC=")) { $ouInput } elseif ($ouInput) { "$ouInput,$defaultNc" } else { $defaultNc }
    $searchRoot = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$domainInput/$baseDn")
  } else {
    $rootDse = New-Object System.DirectoryServices.DirectoryEntry("LDAP://RootDSE")
    $defaultNc = [string]$rootDse.Properties["defaultNamingContext"][0]
    if (-not $defaultNc) { throw "This Windows host does not appear to be joined to an Active Directory domain." }
    $resolvedDomain = ($defaultNc -split ',' | Where-Object { $_ -like 'DC=*' } | ForEach-Object { $_.Substring(3) }) -join '.'
    $baseDn = if ($ouInput -and $ouInput.ToUpper().Contains("DC=")) { $ouInput } elseif ($ouInput) { "$ouInput,$defaultNc" } else { $defaultNc }
    $searchRoot = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$baseDn")
  }

  $searcher = New-Object System.DirectoryServices.DirectorySearcher($searchRoot)
  $searcher.Filter = "(&(objectCategory=computer)(objectClass=computer))"
  $searcher.PageSize = 200
  $searcher.SizeLimit = $limit
  $null = $searcher.PropertiesToLoad.Add("name")
  $null = $searcher.PropertiesToLoad.Add("dNSHostName")
  $null = $searcher.PropertiesToLoad.Add("operatingSystem")
  $null = $searcher.PropertiesToLoad.Add("operatingSystemVersion")
  $null = $searcher.PropertiesToLoad.Add("distinguishedName")
  $null = $searcher.PropertiesToLoad.Add("lastLogonTimestamp")
  $null = $searcher.PropertiesToLoad.Add("whenChanged")
  $null = $searcher.PropertiesToLoad.Add("description")

  $items = @()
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
      $items += [PSCustomObject]@{
        name = if ($p["name"].Count -gt 0) { [string]$p["name"][0] } else { $null }
        dnsHostName = if ($p["dnshostname"].Count -gt 0) { [string]$p["dnshostname"][0] } else { $null }
        operatingSystem = if ($p["operatingsystem"].Count -gt 0) { [string]$p["operatingsystem"][0] } else { $null }
        operatingSystemVersion = if ($p["operatingsystemversion"].Count -gt 0) { [string]$p["operatingsystemversion"][0] } else { $null }
        distinguishedName = if ($p["distinguishedname"].Count -gt 0) { [string]$p["distinguishedname"][0] } else { $null }
        lastLogonTimestamp = $lastLogonIso
        whenChanged = if ($p["whenchanged"].Count -gt 0) { ([DateTime]$p["whenchanged"][0]).ToString("yyyy-MM-dd") } else { $null }
        description = if ($p["description"].Count -gt 0) { [string]$p["description"][0] } else { $null }
      }
    }
  } finally {
    $results.Dispose()
  }

  [PSCustomObject]@{
    domain = $resolvedDomain
    computers = $items
    error = $null
  } | ConvertTo-Json -Depth 4 -Compress
} catch {
  [PSCustomObject]@{
    domain = $resolvedDomain
    computers = @()
    error = $_.Exception.Message
  } | ConvertTo-Json -Depth 3 -Compress
}
`.trim();

  const res = await safeExecFile(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-EncodedCommand', encodePowerShellUtf16(psScript)],
    25000,
    12 * 1024 * 1024
  );

  const parsed = parseJsonSafe<{
    domain?: string;
    computers?: RawAdComputer[] | RawAdComputer;
    error?: string | null;
  }>(res.stdout);

  if (!parsed) {
    warnings.push(
      res.stderr.trim() ||
        'Active Directory query returned no structured output. Confirm the host is domain-joined and LDAP port 389 is reachable.'
    );
    return { computers: [], domainName: safeDomain || null, warnings };
  }

  if (parsed.error) {
    warnings.push(`AD query note: ${parsed.error}`);
  }

  return {
    computers: ensureArray(parsed.computers),
    domainName: cleanStr(parsed.domain) || safeDomain || null,
    warnings,
  };
}

function probeTcpPort(host: string, port: number, timeoutMs = 300): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    const finish = (open: boolean) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(open);
    };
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

async function probeHostPorts(host: string, timeoutMs = 300): Promise<number[]> {
  const checks = await Promise.all(
    READ_ONLY_PROBE_PORTS.map(async (port) => ({
      port,
      open: await probeTcpPort(host, port, timeoutMs),
    }))
  );
  return checks.filter((c) => c.open).map((c) => c.port);
}

async function runWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  worker: (item: T) => Promise<R>
): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let idx = 0;
  const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (idx < items.length) {
      const current = idx++;
      results[current] = await worker(items[current]);
    }
  });
  await Promise.all(runners);
  return results;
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

function findExistingAsset(
  assets: Asset[],
  hostname: string,
  fqdn: string | null,
  ip: string | null
): Asset | null {
  const lowerHost = hostname.toLowerCase();
  const shortHost = lowerHost.split('.')[0];
  const lowerFqdn = fqdn ? fqdn.toLowerCase() : null;

  for (const a of assets) {
    const aHost = a.hostname.toLowerCase();
    const aShort = aHost.split('.')[0];
    if (aHost === lowerHost || (lowerFqdn && aHost === lowerFqdn) || aShort === shortHost) {
      return a;
    }
    if (ip && a.ipAddresses.includes(ip)) {
      return a;
    }
  }
  return null;
}

export async function scanDomainAndNetwork(
  request: DomainScanRequest,
  existingAssets: Asset[]
): Promise<DomainScanResult> {
  const startedAt = Date.now();
  const mode: DomainScanMode = ['ad', 'subnet', 'both'].includes(request.mode)
    ? request.mode
    : 'both';
  const maxHosts = Math.max(1, Math.min(Number(request.maxHosts) || 128, 256));
  const probePorts = request.probePorts !== false;
  const warnings: string[] = [];
  const hostMap = new Map<string, DomainDiscoveredHost>();

  let domainQueried: string | null = null;
  let cidrScanned: string | null = null;

  // 1) Active Directory read-only LDAP enumeration
  if (mode === 'ad' || mode === 'both') {
    const adRes = await queryActiveDirectoryComputers(
      request.domain,
      request.ouFilter,
      maxHosts
    );
    domainQueried = adRes.domainName;
    warnings.push(...adRes.warnings);

    await runWithConcurrency(adRes.computers.slice(0, maxHosts), 16, async (comp) => {
      const shortName = cleanStr(comp.name) || cleanStr(comp.dnsHostName)?.split('.')[0];
      if (!shortName) return;
      const fqdn = cleanStr(comp.dnsHostName);
      const lookupTarget = fqdn || shortName;
      const ip = await resolveIpv4Safe(lookupTarget);
      const openPorts = probePorts && (ip || fqdn) ? await probeHostPorts(ip || fqdn!, 280) : [];
      const osHint = cleanStr(comp.operatingSystem) || 'Windows / AD Computer';
      const existing = findExistingAsset(existingAssets, shortName, fqdn, ip);

      const entry: DomainDiscoveredHost = {
        id: `disc-${crypto.createHash('sha1').update((fqdn || shortName).toLowerCase()).digest('hex').slice(0, 10)}`,
        hostname: fqdn || shortName,
        fqdn,
        ip,
        osHint,
        osVersion: cleanStr(comp.operatingSystemVersion),
        suggestedAssetType: inferAssetType(osHint, openPorts),
        ouGroup: extractOuGroup(cleanStr(comp.distinguishedName)),
        distinguishedName: cleanStr(comp.distinguishedName),
        domain: domainQueried,
        lastLogon: normalizeDateString(comp.lastLogonTimestamp || comp.whenChanged),
        openPorts,
        reachable: openPorts.length > 0,
        source: 'AD Directory',
        alreadyInInventory: Boolean(existing),
        existingAssetId: existing?.id ?? null,
      };
      hostMap.set(ip || entry.hostname.toLowerCase(), entry);
    });
  }

  // 2) Cross-platform LAN Subnet read-only TCP & reverse DNS discovery
  if (mode === 'subnet' || mode === 'both') {
    const rawCidr = request.cidr?.trim();
    if (rawCidr) {
      const ips = expandIpv4Cidr(rawCidr, maxHosts);
      cidrScanned = rawCidr;
      await runWithConcurrency(ips, 24, async (ip) => {
        const openPorts = await probeHostPorts(ip, 280);
        if (openPorts.length === 0) return;

        const rdns = await reverseDnsSafe(ip);
        const existingEntry = hostMap.get(ip);
        if (existingEntry) {
          existingEntry.openPorts = Array.from(new Set([...existingEntry.openPorts, ...openPorts]));
          existingEntry.reachable = true;
          existingEntry.source = 'AD + LAN Probe';
          if (!existingEntry.fqdn && rdns) existingEntry.fqdn = rdns;
          return;
        }

        const displayHost = rdns || ip;
        const existing = findExistingAsset(existingAssets, displayHost, rdns, ip);
        const osHint = openPorts.includes(5985) || openPorts.includes(3389)
          ? 'Windows Host (port signature)'
          : openPorts.includes(445)
            ? 'SMB / Windows or NAS Host'
            : openPorts.includes(22)
              ? 'Linux / SSH Managed Host'
              : 'Network / Web Managed Host';

        hostMap.set(ip, {
          id: `disc-${crypto.createHash('sha1').update(ip).digest('hex').slice(0, 10)}`,
          hostname: displayHost,
          fqdn: rdns,
          ip,
          osHint,
          osVersion: null,
          suggestedAssetType: inferAssetType(osHint, openPorts),
          ouGroup: `Subnet ${rawCidr}`,
          distinguishedName: null,
          domain: domainQueried,
          lastLogon: new Date().toISOString().slice(0, 10),
          openPorts,
          reachable: true,
          source: 'LAN Subnet Probe',
          alreadyInInventory: Boolean(existing),
          existingAssetId: existing?.id ?? null,
        });
      });
    } else if (mode === 'subnet') {
      throw new Error('Provide an IPv4 CIDR subnet (for example, 192.168.1.0/24) for Network Subnet scan.');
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
  };
}
