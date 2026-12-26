import type { AssetType } from '../../shared/types/index.ts';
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

const WINDOWS_MGMT_PORTS = [445, 135, 5985, 5986, 3389];
const PRINTER_PORTS = [9100, 631, 515];
const MEDIA_VOIP_PORTS = [554, 5060, 5061, 62078, 5555];
const NON_PATCHABLE_PORTS = [...PRINTER_PORTS, ...MEDIA_VOIP_PORTS];

const PRINTER_KEYWORD_RE =
  /\b(?:printer|printers|mfp|copier|scanner|plotter|laserjet|officejet|deskjet|designjet|colorlaser|ricoh|xerox|canon|brother|epson|kyocera|konica|minolta|lexmark|zebra|sharp[-_ ]?mx|toshiba[-_ ]?e|hp[-_ ]?(?:lj|mfp|laser)|npi[0-9a-f]{4,}|km[0-9a-f]{4,}|brn[0-9a-f]{4,})\b/i;
const PRINTER_TOKEN_RE = /(?:^|[\s\-_.])(?:prn|prt|mfp|copier|scanner|plotter)(?:\d+|[\s\-_.]|$)/i;
const IOT_AV_KEYWORD_RE =
  /\b(?:camera|cctv|nvr|dvr|hikvision|dahua|axis[-_ ]?cam|voip|polycom|yealink|grandstream|avaya|ip[-_ ]?phone|intercom|door[-_ ]?ctrl|badge[-_ ]?reader|thermostat|chromecast|apple[-_ ]?tv|roku|smart[-_ ]?tv|projector|kiosk)\b/i;
const IOT_AV_TOKEN_RE = /(?:^|[\s\-_.])(?:cam|cctv|nvr|dvr|voip|phone|sip|tv)(?:\d+|[\s\-_.]|$)/i;
const NON_WINDOWS_OS_RE =
  /\b(?:linux|ubuntu|debian|red hat|rhel|centos|rocky|alpine|suse|fedora|oracle linux|macos|mac os|os x|darwin|macbook|imac|chrome\s?os|android|ios|iphone|ipad|ipados|vmware|esxi|proxmox|synology|qnap|truenas|netapp|mikrotik|juniper|cisco|forti|palo alto|pfsense|opnsense|sonicwall|ubiquiti|unifi|aruba)\b/i;
const WINDOWS_SERVER_NAME_RE = /\bprint\s*server\b|printsrv|printsvr/i;
const EXPLICIT_WINDOWS_OS_RE = /\bwindows\b(?!\s*\/\s*ad\s*computer)/i;

export interface HostEligibilityResult {
  include: boolean;
  confidence: 'verified' | 'likely' | 'low';
  verificationNote: string;
  skipReason?: string;
}

export function isNonPatchablePeripheralHint(text: string, openPorts: number[] = []): boolean {
  if (openPorts.some((p) => NON_PATCHABLE_PORTS.includes(p))) return true;
  const trimmed = text.trim();
  if (!trimmed) return false;
  if (IOT_AV_KEYWORD_RE.test(trimmed) || IOT_AV_TOKEN_RE.test(trimmed)) return true;
  if (WINDOWS_SERVER_NAME_RE.test(trimmed) && !/\b(?:ou=printers|laserjet|officejet|ricoh|xerox|canon|brother|epson|kyocera|konica|lexmark|zebra|mfp|copier|plotter)\b/i.test(trimmed)) {
    return false;
  }
  return PRINTER_KEYWORD_RE.test(trimmed) || PRINTER_TOKEN_RE.test(trimmed);
}

export function evaluateHostEligibility(input: {
  osHint: string;
  suggestedAssetType: AssetType;
  openPorts: number[];
  hostname?: string;
  description?: string | null;
  ouPath?: string | null;
  source?: string;
  winRmVerified?: boolean;
  secondaryAppliancePorts?: number[];
}): HostEligibilityResult {
  const {
    osHint,
    suggestedAssetType,
    openPorts,
    hostname = '',
    description = '',
    ouPath = '',
    source = '',
    winRmVerified = false,
    secondaryAppliancePorts = [],
  } = input;
  const allPorts = Array.from(new Set([...openPorts, ...secondaryAppliancePorts]));
  const lowerOs = osHint.toLowerCase();
  const isSubnetOnly = source === 'LAN Subnet Probe';
  const hasExplicitAdWinOs = !isSubnetOnly && EXPLICIT_WINDOWS_OS_RE.test(osHint) && !/windows\s*\/\s*(?:smb|ad)/i.test(osHint);
  const hasStrongWinMgmtPort =
    winRmVerified || openPorts.includes(5986) || openPorts.includes(3389);
  const isPrinterOu = /\bprinters?\b/i.test(ouPath || '') && !/print\s*servers?/i.test(ouPath || '');
  const isNonComputerOu = /\b(?:cameras?|voip|ip\s*phones?|appliances?)\b/i.test(ouPath || '');

  // 1. Explicit non-computer AD OU (e.g. OU=Printers, not Print Servers)
  if (isPrinterOu || isNonComputerOu) {
    return {
      include: false,
      confidence: 'low',
      verificationNote: 'Excluded by AD organizational unit',
      skipReason: `Located in non-PC Active Directory OU (${ouPath})`,
    };
  }

  // 2. Authoritative AD OS metadata wins over coincidental hostname keywords (e.g. CAM-LAPTOP, PRINTER-DESK)
  if (hasExplicitAdWinOs) {
    return {
      include: true,
      confidence: 'verified',
      verificationNote: winRmVerified
        ? 'Verified · AD Windows OS + WinRM banner'
        : 'Verified · AD Windows OS metadata',
    };
  }

  // 3. Explicit non-Windows AD OS metadata
  if (!isSubnetOnly && NON_WINDOWS_OS_RE.test(lowerOs) && !lowerOs.includes('windows')) {
    return {
      include: false,
      confidence: 'low',
      verificationNote: 'Non-Windows OS reported by AD',
      skipReason: `Active Directory OS is non-Windows (${osHint})`,
    };
  }

  // 4. Verified WinRM HTTPAPI banner (strongest live network proof)
  if (winRmVerified) {
    return {
      include: true,
      confidence: 'verified',
      verificationNote: 'Verified · WinRM (Microsoft-HTTPAPI) banner',
    };
  }

  // 5. Real printer / camera / VoIP / mobile protocol response (when no strong Windows mgmt port exists)
  const hitPrinterPorts = allPorts.filter((p) => PRINTER_PORTS.includes(p));
  if (hitPrinterPorts.length > 0 && !hasStrongWinMgmtPort) {
    const label = hitPrinterPorts.map((p) => (p === 9100 ? '9100/JetDirect' : p === 631 ? '631/IPP' : '515/LPD')).join(', ');
    return {
      include: false,
      confidence: 'low',
      verificationNote: 'Printer port responded',
      skipReason: `Answered on printer port ${label}`,
    };
  }
  const hitMediaPorts = allPorts.filter((p) => MEDIA_VOIP_PORTS.includes(p));
  if (hitMediaPorts.length > 0 && !hasStrongWinMgmtPort) {
    const label = hitMediaPorts
      .map((p) => (p === 554 ? '554/RTSP' : p === 5060 || p === 5061 ? `${p}/SIP` : p === 62078 ? '62078/iOS' : `${p}/Mobile`))
      .join(', ');
    return {
      include: false,
      confidence: 'low',
      verificationNote: 'Camera/VoIP/mobile port responded',
      skipReason: `Answered on camera, VoIP, or mobile port ${label}`,
    };
  }

  // 6. Strong Windows management ports (WinRM HTTPS / RDP)
  if (hasStrongWinMgmtPort) {
    const winPorts = openPorts.filter((p) => [5985, 5986, 3389].includes(p));
    return {
      include: true,
      confidence: 'verified',
      verificationNote: `Verified · Windows management port${winPorts.length > 1 ? 's' : ''} (${winPorts.join(', ')})`,
    };
  }

  // 7. Generic/subnet host check
  const nameMeta = `${hostname} ${description || ''} ${ouPath || ''}`.trim();
  const isWindowsType =
    suggestedAssetType === 'Windows Server' ||
    suggestedAssetType === 'Windows Desktop' ||
    suggestedAssetType === 'Windows Laptop' ||
    suggestedAssetType === 'Virtual Machine';

  if (isSubnetOnly) {
    const hasSmb = openPorts.includes(445) || openPorts.includes(139);
    const hasRpc = openPorts.includes(135);
    const hasAnyWinPort = openPorts.some((p) => WINDOWS_MGMT_PORTS.includes(p));
    if (!hasAnyWinPort) {
      return {
        include: false,
        confidence: 'low',
        verificationNote: 'No Windows management ports open',
        skipReason: `No Windows ports open (only ${openPorts.join(', ') || 'none'})`,
      };
    }
    if (isNonPatchablePeripheralHint(nameMeta, allPorts)) {
      return {
        include: false,
        confidence: 'low',
        verificationNote: 'SMB-only host matched peripheral name',
        skipReason: 'Matched printer or appliance name pattern (review if this is a PC)',
      };
    }
    if (!isWindowsType) {
      return {
        include: false,
        confidence: 'low',
        verificationNote: `Detected as ${suggestedAssetType}`,
        skipReason: `Classified as non-Windows (${osHint})`,
      };
    }
    if (hasSmb && hasRpc) {
      return {
        include: true,
        confidence: 'likely',
        verificationNote: 'Likely Windows · SMB 445 + RPC 135 open',
      };
    }
    return {
      include: true,
      confidence: 'low',
      verificationNote: `Unconfirmed · only port ${openPorts.join(', ')} open (verify before enrolling)`,
    };
  }

  // 8. AD computer object with blank/generic OS string
  if (isNonPatchablePeripheralHint(nameMeta, allPorts)) {
    return {
      include: false,
      confidence: 'low',
      verificationNote: 'Generic AD object matched peripheral name',
      skipReason: 'Generic AD object matched printer or appliance name pattern',
    };
  }

  if (isWindowsType) {
    return {
      include: true,
      confidence: 'likely',
      verificationNote: 'AD computer object (OS version not yet confirmed)',
    };
  }

  return {
    include: false,
    confidence: 'low',
    verificationNote: `Classified as ${suggestedAssetType}`,
    skipReason: `Classified as non-Windows (${osHint})`,
  };
}

export function isWindowsManagedHost(input: {
  osHint: string;
  suggestedAssetType: AssetType;
  openPorts: number[];
  hostname?: string;
  description?: string | null;
  ouPath?: string | null;
  source?: string;
  winRmVerified?: boolean;
  secondaryAppliancePorts?: number[];
}): boolean {
  return evaluateHostEligibility(input).include;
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
    openPorts.includes(5060) ||
    openPorts.includes(5061) ||
    /\b(?:ios|iphone|ipad|ipados|android|mobile|pixel|galaxy)\b/.test(metaLower) ||
    IOT_AV_KEYWORD_RE.test(metaLower) ||
    IOT_AV_TOKEN_RE.test(hostnameOrMeta)
  ) {
    return 'Mobile Device';
  }

  if (
    openPorts.includes(9100) ||
    openPorts.includes(515) ||
    openPorts.includes(631) ||
    openPorts.includes(554) ||
    isNonPatchablePeripheralHint(metaLower, openPorts)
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
  if (openPorts.includes(161) || openPorts.includes(443) || openPorts.includes(80)) {
    return 'Network Switch';
  }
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
