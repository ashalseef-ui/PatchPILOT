import type { AssetType } from '../../shared/types.ts';
import { cleanStr, normalizeDateString } from '../inventory/helpers.ts';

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

export interface RawAdComputer {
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

export function inferAssetType(
  osHint: string,
  openPorts: number[],
  hostnameOrMeta = ''
): AssetType {
  const lower = osHint.toLowerCase();
  const metaLower = `${osHint} ${hostnameOrMeta}`.toLowerCase();

  if (
    openPorts.includes(62078) ||
    openPorts.includes(5555) ||
    /\b(?:ios|iphone|ipad|ipados|android|mobile|pixel|galaxy)\b/.test(metaLower)
  ) {
    return 'Mobile Device';
  }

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
