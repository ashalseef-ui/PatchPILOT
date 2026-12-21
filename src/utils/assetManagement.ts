import type { Asset, DeploymentRing, InstalledSoftware } from '../../shared/types.ts';

export type AssetSortField =
  | 'hostname'
  | 'ip'
  | 'assetType'
  | 'group'
  | 'site'
  | 'os'
  | 'ram'
  | 'softwareCount'
  | 'criticality'
  | 'health'
  | 'lastScanAt';

export type AssetGroupByField =
  | 'none'
  | 'groupTag'
  | 'groupHierarchy'
  | 'adSecurityGroup'
  | 'subnet24'
  | 'subnet16'
  | 'nameSeries'
  | 'domain'
  | 'osFamily'
  | 'vendor'
  | 'chassis'
  | 'site'
  | 'department'
  | 'assetType'
  | 'environment'
  | 'criticality'
  | 'connectorHealth'
  | 'ringId';

export type AutoGroupStrategy =
  | 'department'
  | 'criticality'
  | 'environmentCriticality'
  | 'osFamily'
  | 'subnet24'
  | 'subnet16'
  | 'nameSeries'
  | 'domain'
  | 'vendorChassis'
  | 'assetType'
  | 'customRule';

export type CustomRuleField = 'hostname' | 'ip' | 'os' | 'manufacturer' | 'site' | 'department' | 'tag';
export type CustomRuleOp = 'startsWith' | 'contains' | 'endsWith' | 'cidr' | 'regex';

export interface AutoGroupPreviewBucket {
  groupName: string;
  assets: Asset[];
  willChangeCount: number;
}

export interface AssetFilterState {
  search: string;
  assetType: string;
  groupTag: string;
  subGroupTag?: string;
  subnet: string;
  site: string;
  department: string;
  environment: string;
  criticality: string;
  health: string;
  support: string;
}

export interface AssetGroupBucket {
  key: string;
  label: string;
  assets: Asset[];
}

const CRITICALITY_RANK: Record<Asset['criticality'], number> = {
  Critical: 4,
  High: 3,
  Medium: 2,
  Low: 1,
};

const HEALTH_RANK: Record<Asset['connectorHealth'], number> = {
  Unreachable: 4,
  Stale: 3,
  Degraded: 2,
  Healthy: 1,
};

export function extractOsFamily(version: string): string {
  const v = version.toLowerCase();
  if (v.includes('windows 11')) return 'Windows 11';
  if (v.includes('windows 10')) return 'Windows 10';
  if (v.includes('windows server')) return 'Windows Server';
  if (v.includes('windows')) return 'Windows';
  if (v.includes('ubuntu')) return 'Ubuntu Linux';
  if (v.includes('debian')) return 'Debian Linux';
  if (v.includes('red hat') || v.includes('rhel')) return 'RHEL';
  if (v.includes('rocky') || v.includes('alma') || v.includes('centos')) return 'Enterprise Linux';
  if (v.includes('macos') || v.includes('darwin')) return 'macOS';
  if (v.includes('linux')) return 'Linux';
  if (v.includes('unknown') || v.includes('unscanned')) return 'Unscanned';
  return version.split(' ')[0] || 'Other OS';
}

export type OsPlatformBucket =
  | 'Windows'
  | 'macOS'
  | 'Linux'
  | 'Virtualization'
  | 'Mobile'
  | 'Network & Infrastructure';

export function extractOsPlatform(asset: Asset): OsPlatformBucket {
  const os = (asset.osOrFirmwareVersion || '').toLowerCase();
  if (asset.assetType === 'Mobile Device' || os.includes('ios') || os.includes('android')) {
    return 'Mobile';
  }
  if (asset.assetType === 'macOS Laptop' || asset.assetType === 'macOS Desktop' || os.includes('macos') || os.includes('darwin')) {
    return 'macOS';
  }
  if (
    asset.assetType === 'Windows Server' ||
    asset.assetType === 'Windows Desktop' ||
    asset.assetType === 'Windows Laptop' ||
    os.includes('windows')
  ) {
    return 'Windows';
  }
  if (
    asset.assetType === 'Linux Server' ||
    os.includes('linux') ||
    os.includes('ubuntu') ||
    os.includes('debian') ||
    os.includes('rhel') ||
    os.includes('red hat') ||
    os.includes('rocky') ||
    os.includes('alma') ||
    os.includes('centos') ||
    os.includes('suse')
  ) {
    return 'Linux';
  }
  if (asset.assetType === 'Hypervisor' || asset.assetType === 'Virtual Machine') {
    return 'Virtualization';
  }
  return 'Network & Infrastructure';
}

export function classifyEnvironmentCriticalityGroup(asset: Asset): string {
  if (asset.environment === 'Lab' || asset.environment === 'Staging') {
    return `Test & Validation (${asset.environment})`;
  }
  if (asset.environment === 'Production') {
    if (asset.criticality === 'Critical') return 'Mission-Critical Production';
    if (asset.criticality === 'High') return 'Production High-Priority';
    return 'Production Standard';
  }
  return `${asset.environment} (${asset.criticality})`;
}

function parseIpv4Parts(ip: string): number[] | null {
  const clean = ip.trim().split('/')[0];
  const parts = clean.split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return nums;
}

function ipToComparableNumber(ip: string): number {
  const parts = parseIpv4Parts(ip);
  if (!parts) return Number.MAX_SAFE_INTEGER;
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

export function getPrimaryIpv4(asset: Asset): string | null {
  for (const ip of asset.ipAddresses) {
    const parts = parseIpv4Parts(ip);
    if (!parts) continue;
    if (parts[0] === 127) continue;
    return ip.trim();
  }
  const fallback = asset.ipAddresses.find((ip) => Boolean(parseIpv4Parts(ip)));
  return fallback ? fallback.trim() : null;
}

export function extractSubnetCidr(asset: Asset, prefix: 24 | 16 = 24): string {
  const ip = getPrimaryIpv4(asset);
  if (!ip) return 'No IPv4';
  const parts = parseIpv4Parts(ip);
  if (!parts) return 'No IPv4';
  if (parts[0] === 127) return 'Loopback (127.0.0.0/8)';
  if (prefix === 16) return `${parts[0]}.${parts[1]}.0.0/16`;
  return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
}

/**
 * Extracts a clean naming-series group from a hostname.
 * Examples:
 * - "FIN-PC-014.corp.local" -> depth 1: "FIN-*", depth 2: "FIN-PC-*", beforeDigits: "FIN-PC-*"
 * - "NYC_LAPTOP_09" -> depth 1: "NYC-*", depth 2: "NYC-LAPTOP-*"
 * - "DESKTOP-AB12CD3" -> "DESKTOP-*"
 * - "SRV04" -> "SRV-*"
 */
export function extractHostnameSeries(
  hostname: string,
  seriesMode: 'alphaPrefix' | 'firstSegment' | 'twoSegments' = 'alphaPrefix'
): string {
  const trimmed = (hostname || '').trim();
  if (!trimmed) return 'Unnamed';
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(trimmed)) return 'IP-Only Hosts';
  const short = trimmed.split('.')[0];
  if (!short) return 'Unnamed';

  const normalized = short.toUpperCase();
  const segments = normalized.split(/[-_\s]+/).filter(Boolean);

  if (seriesMode === 'firstSegment') {
    const first = segments[0] || normalized;
    const stripped = first.replace(/\d+$/, '');
    return `${stripped || first}-*`;
  }

  if (seriesMode === 'twoSegments') {
    if (segments.length >= 2) {
      const s2 = segments[1].replace(/\d+$/, '');
      if (s2.length > 0 && s2 !== segments[1] && segments.length === 2) {
        return `${segments[0]}-${s2}-*`;
      }
      if (segments.length >= 3) {
        return `${segments[0]}-${segments[1]}-*`;
      }
      if (/^[A-Z0-9]{5,}$/.test(segments[1]) && /\d/.test(segments[1])) {
        return `${segments[0]}-*`;
      }
      return `${segments[0]}-${segments[1]}-*`;
    }
    const stripped = normalized.replace(/\d+$/, '');
    return `${stripped || normalized}-*`;
  }

  // Default: smart prefix before trailing digits / random hardware suffix
  if (segments.length >= 3) {
    // e.g. FIN-PC-014 -> FIN-PC-*
    const lastIsSerial = /^\d+$/.test(segments[segments.length - 1]);
    if (lastIsSerial) {
      return `${segments.slice(0, -1).join('-')}-*`;
    }
    return `${segments.slice(0, 2).join('-')}-*`;
  }
  if (segments.length === 2) {
    // e.g. DESKTOP-7F9A2K -> DESKTOP-*, SRV-01 -> SRV-*
    const right = segments[1];
    if (/^\d+$/.test(right) || (right.length >= 5 && /[0-9]/.test(right))) {
      return `${segments[0]}-*`;
    }
    const rightStripped = right.replace(/\d+$/, '');
    if (rightStripped.length > 0) return `${segments[0]}-${rightStripped}-*`;
    return `${segments[0]}-*`;
  }

  const alphaPrefix = normalized.match(/^([A-Z]{2,})/)?.[1];
  if (alphaPrefix && alphaPrefix !== normalized) return `${alphaPrefix}-*`;
  return normalized;
}

export function extractDomainName(asset: Asset): string {
  const hwDom = asset.hardware?.domainOrWorkgroup?.trim();
  if (hwDom) return hwDom;
  const parts = asset.hostname.trim().split('.');
  if (parts.length >= 3 && !/^\d+$/.test(parts[parts.length - 1])) {
    return parts.slice(1).join('.').toLowerCase();
  }
  return 'Workgroup / Standalone';
}

export function extractChassisLabel(asset: Asset): string {
  if (asset.hardware?.virtualization) return `Virtual (${asset.hardware.virtualization})`;
  if (asset.hardware?.chassisType?.trim()) return asset.hardware.chassisType.trim();
  return asset.assetType;
}

export function extractVendorChassis(asset: Asset): string {
  const vendor = (asset.hardware?.systemManufacturer || asset.manufacturer || 'Unknown').trim();
  const shortVendor = vendor.split(/\s+/)[0].replace(/[.,]+$/, '') || vendor;
  if (asset.hardware?.virtualization) return `${asset.hardware.virtualization} VM`;
  const chassis = asset.hardware?.chassisType?.trim();
  if (chassis) return `${shortVendor} ${chassis}`;
  return shortVendor;
}

export function matchIpv4Cidr(ip: string, cidrText: string): boolean {
  const match = cidrText.trim().match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
  if (!match) return false;
  const prefix = Number(match[2]);
  if (prefix < 0 || prefix > 32) return false;
  const targetNum = ipToComparableNumber(ip);
  const netNum = ipToComparableNumber(match[1]);
  if (targetNum === Number.MAX_SAFE_INTEGER || netNum === Number.MAX_SAFE_INTEGER) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return ((targetNum & mask) >>> 0) === ((netNum & mask) >>> 0);
}

export function buildAutoGroupPreview(params: {
  assets: Asset[];
  strategy: AutoGroupStrategy;
  onlyUngrouped: boolean;
  prefix?: string;
  seriesMode?: 'alphaPrefix' | 'firstSegment' | 'twoSegments';
  customField?: CustomRuleField;
  customOp?: CustomRuleOp;
  customPattern?: string;
  customGroupName?: string;
}): AutoGroupPreviewBucket[] {
  const {
    assets,
    strategy,
    onlyUngrouped,
    prefix = '',
    seriesMode = 'alphaPrefix',
    customField = 'hostname',
    customOp = 'startsWith',
    customPattern = '',
    customGroupName = '',
  } = params;

  const cleanPrefix = prefix.trim();
  const buckets = new Map<string, Asset[]>();

  let compiledRegex: RegExp | null = null;
  if (strategy === 'customRule' && customOp === 'regex' && customPattern.trim()) {
    try {
      compiledRegex = new RegExp(customPattern.trim(), 'i');
    } catch {
      return [];
    }
  }

  for (const a of assets) {
    if (onlyUngrouped && a.groupTag && a.groupTag.trim().length > 0) continue;

    let groupName: string | null = null;
    if (strategy === 'department') {
      groupName = `${cleanPrefix}${a.department?.trim() || 'Unspecified Department'}`;
    } else if (strategy === 'criticality') {
      groupName = `${cleanPrefix}${a.criticality} Criticality`;
    } else if (strategy === 'environmentCriticality') {
      groupName = `${cleanPrefix}${classifyEnvironmentCriticalityGroup(a)}`;
    } else if (strategy === 'subnet24') {
      groupName = `${cleanPrefix}${extractSubnetCidr(a, 24)}`;
    } else if (strategy === 'subnet16') {
      groupName = `${cleanPrefix}${extractSubnetCidr(a, 16)}`;
    } else if (strategy === 'nameSeries') {
      groupName = `${cleanPrefix}${extractHostnameSeries(a.hostname, seriesMode)}`;
    } else if (strategy === 'domain') {
      groupName = `${cleanPrefix}${extractDomainName(a)}`;
    } else if (strategy === 'osFamily') {
      groupName = `${cleanPrefix}${extractOsFamily(a.osOrFirmwareVersion)}`;
    } else if (strategy === 'vendorChassis') {
      groupName = `${cleanPrefix}${extractVendorChassis(a)}`;
    } else if (strategy === 'assetType') {
      groupName = `${cleanPrefix}${a.assetType}`;
    } else if (strategy === 'customRule') {
      const pattern = customPattern.trim();
      const targetName = customGroupName.trim();
      if (!pattern || !targetName) continue;

      const values: string[] =
        customField === 'hostname'
          ? [a.hostname]
          : customField === 'ip'
            ? a.ipAddresses
            : customField === 'os'
              ? [a.osOrFirmwareVersion, a.hardware?.osName || '']
              : customField === 'manufacturer'
                ? [a.manufacturer, a.hardware?.systemManufacturer || '']
                : customField === 'site'
                  ? [a.site]
                  : customField === 'department'
                    ? [a.department]
                    : a.tags || [];

      const lowerPat = pattern.toLowerCase();
      const matched = values.some((val) => {
        if (!val) return false;
        const lv = val.toLowerCase();
        if (customOp === 'startsWith') return lv.startsWith(lowerPat);
        if (customOp === 'endsWith') return lv.endsWith(lowerPat);
        if (customOp === 'contains') return lv.includes(lowerPat);
        if (customOp === 'cidr') return matchIpv4Cidr(val, pattern);
        if (customOp === 'regex') return Boolean(compiledRegex && compiledRegex.test(val));
        return false;
      });
      if (matched) groupName = `${cleanPrefix}${targetName}`;
    }

    if (!groupName) continue;
    const list = buckets.get(groupName) || [];
    list.push(a);
    buckets.set(groupName, list);
  }

  return Array.from(buckets.entries())
    .map(([groupName, list]) => ({
      groupName,
      assets: list,
      willChangeCount: list.filter((a) => (a.groupTag || '').trim() !== groupName).length,
    }))
    .sort((a, b) => b.assets.length - a.assets.length || a.groupName.localeCompare(b.groupName));
}

export function buildSoftwareCountMap(software: InstalledSoftware[]): Map<string, number> {
  const counts = new Map<string, number>();
  for (const item of software) {
    counts.set(item.assetId, (counts.get(item.assetId) || 0) + 1);
  }
  return counts;
}

export function filterAssets(
  assets: Asset[],
  software: InstalledSoftware[],
  filters: AssetFilterState
): Asset[] {
  const q = filters.search.trim().toLowerCase();
  const matchingSoftwareAssetIds = new Set<string>();
  if (q) {
    for (const sw of software) {
      if (
        sw.name.toLowerCase().includes(q) ||
        sw.version.toLowerCase().includes(q) ||
        sw.vendor.toLowerCase().includes(q)
      ) {
        matchingSoftwareAssetIds.add(sw.assetId);
      }
    }
  }

  return assets.filter((a) => {
    if (q) {
      const hitMeta =
        a.hostname.toLowerCase().includes(q) ||
        a.ipAddresses.some((ip) => ip.toLowerCase().includes(q)) ||
        a.macAddress.toLowerCase().includes(q) ||
        a.osOrFirmwareVersion.toLowerCase().includes(q) ||
        a.department.toLowerCase().includes(q) ||
        a.site.toLowerCase().includes(q) ||
        a.owner.toLowerCase().includes(q) ||
        a.serialNumber.toLowerCase().includes(q) ||
        a.manufacturer.toLowerCase().includes(q) ||
        a.model.toLowerCase().includes(q) ||
        (a.groupTag || '').toLowerCase().includes(q) ||
        (a.subGroupTag || '').toLowerCase().includes(q) ||
        (a.adMetadata?.ouPath || '').toLowerCase().includes(q) ||
        (a.adMetadata?.managedBy || '').toLowerCase().includes(q) ||
        (a.adMetadata?.description || '').toLowerCase().includes(q) ||
        (a.adMetadata?.securityGroups || []).some((g) => g.toLowerCase().includes(q)) ||
        (a.tags || []).some((t) => t.toLowerCase().includes(q)) ||
        (a.hardware?.cpuModel || '').toLowerCase().includes(q) ||
        (a.hardware?.biosVersion || '').toLowerCase().includes(q) ||
        (a.hardware?.drivers || []).some(
          (d) =>
            d.deviceName.toLowerCase().includes(q) ||
            (d.provider || '').toLowerCase().includes(q) ||
            (d.driverVersion || '').toLowerCase().includes(q)
        ) ||
        matchingSoftwareAssetIds.has(a.id);
      if (!hitMeta) return false;
    }

    if (filters.assetType !== 'ALL' && a.assetType !== filters.assetType) return false;
    if (filters.groupTag === '__UNGROUPED__') {
      if (a.groupTag && a.groupTag.trim().length > 0) return false;
    } else if (filters.groupTag !== 'ALL' && (a.groupTag || '') !== filters.groupTag) {
      return false;
    }
    if (filters.subGroupTag && filters.subGroupTag !== 'ALL') {
      if (filters.subGroupTag === '__NONE__') {
        if (a.subGroupTag && a.subGroupTag.trim().length > 0) return false;
      } else if ((a.subGroupTag || '') !== filters.subGroupTag) {
        return false;
      }
    }
    if (filters.subnet && filters.subnet !== 'ALL') {
      if (extractSubnetCidr(a, 24) !== filters.subnet) return false;
    }
    if (filters.site !== 'ALL' && a.site !== filters.site) return false;
    if (filters.department !== 'ALL' && a.department !== filters.department) return false;
    if (filters.environment !== 'ALL' && a.environment !== filters.environment) return false;
    if (filters.criticality !== 'ALL' && a.criticality !== filters.criticality) return false;
    if (filters.health === 'UnreachableOrStale') {
      if (a.connectorHealth !== 'Unreachable' && a.connectorHealth !== 'Stale') return false;
    } else if (filters.health !== 'ALL' && a.connectorHealth !== filters.health) {
      return false;
    }
    if (filters.support === 'EOL') {
      if (a.supportStatus !== 'End of Life' && a.supportStatus !== 'End of Support Soon') {
        return false;
      }
    } else if (filters.support === 'Supported' && a.supportStatus !== 'Supported') {
      return false;
    }
    return true;
  });
}

export function sortAssets(
  assets: Asset[],
  sortBy: AssetSortField,
  sortDir: 'asc' | 'desc',
  softwareCountMap: Map<string, number>
): Asset[] {
  const dir = sortDir === 'asc' ? 1 : -1;
  return [...assets].sort((a, b) => {
    switch (sortBy) {
      case 'hostname':
        return a.hostname.localeCompare(b.hostname) * dir;
      case 'ip': {
        const na = ipToComparableNumber(a.ipAddresses[0] || '');
        const nb = ipToComparableNumber(b.ipAddresses[0] || '');
        if (na !== nb) return (na - nb) * dir;
        return (a.ipAddresses[0] || '').localeCompare(b.ipAddresses[0] || '') * dir;
      }
      case 'assetType':
        return a.assetType.localeCompare(b.assetType) * dir;
      case 'group': {
        const ga = `${a.groupTag || 'ZZZ'}\u0000${a.subGroupTag || 'ZZZ'}`;
        const gb = `${b.groupTag || 'ZZZ'}\u0000${b.subGroupTag || 'ZZZ'}`;
        return ga.localeCompare(gb) * dir;
      }
      case 'site':
        return a.site.localeCompare(b.site) * dir;
      case 'os':
        return a.osOrFirmwareVersion.localeCompare(b.osOrFirmwareVersion) * dir;
      case 'ram':
        return ((a.hardware?.ramTotalMb || 0) - (b.hardware?.ramTotalMb || 0)) * dir;
      case 'softwareCount':
        return ((softwareCountMap.get(a.id) || 0) - (softwareCountMap.get(b.id) || 0)) * dir;
      case 'criticality':
        return (CRITICALITY_RANK[a.criticality] - CRITICALITY_RANK[b.criticality]) * dir;
      case 'health':
        return (HEALTH_RANK[a.connectorHealth] - HEALTH_RANK[b.connectorHealth]) * dir;
      case 'lastScanAt': {
        const ta = a.lastScanAt ? new Date(a.lastScanAt).getTime() : 0;
        const tb = b.lastScanAt ? new Date(b.lastScanAt).getTime() : 0;
        return (ta - tb) * dir;
      }
      default:
        return a.hostname.localeCompare(b.hostname) * dir;
    }
  });
}

export function groupAssets(
  assets: Asset[],
  groupBy: AssetGroupByField,
  rings: DeploymentRing[]
): AssetGroupBucket[] {
  if (groupBy === 'none') {
    return [{ key: 'all', label: 'All Assets', assets }];
  }

  const buckets = new Map<string, Asset[]>();
  const ringLabel = new Map(rings.map((r) => [r.id, `${r.name} Ring`]));

  for (const a of assets) {
    if (groupBy === 'adSecurityGroup') {
      const secGroups = (a.adMetadata?.securityGroups || [])
        .map((g) => g.trim())
        .filter(Boolean);
      const keys = secGroups.length > 0 ? secGroups : ['No AD Security Groups'];
      for (const k of keys) {
        const list = buckets.get(k) || [];
        list.push(a);
        buckets.set(k, list);
      }
      continue;
    }

    let key = '';
    switch (groupBy) {
      case 'groupTag':
        key = a.groupTag?.trim() || 'Ungrouped';
        break;
      case 'groupHierarchy': {
        const g = a.groupTag?.trim();
        const sg = a.subGroupTag?.trim();
        if (g && sg) key = `${g} › ${sg}`;
        else if (g) key = g;
        else if (sg) key = `Ungrouped › ${sg}`;
        else key = 'Ungrouped';
        break;
      }
      case 'subnet24':
        key = extractSubnetCidr(a, 24);
        break;
      case 'subnet16':
        key = extractSubnetCidr(a, 16);
        break;
      case 'nameSeries':
        key = extractHostnameSeries(a.hostname, 'alphaPrefix');
        break;
      case 'domain':
        key = extractDomainName(a);
        break;
      case 'vendor':
        key = (a.hardware?.systemManufacturer || a.manufacturer || 'Unknown').trim();
        break;
      case 'chassis':
        key = extractChassisLabel(a);
        break;
      case 'site':
        key = a.site || 'Unspecified Site';
        break;
      case 'department':
        key = a.department || 'Unspecified Department';
        break;
      case 'assetType':
        key = a.assetType;
        break;
      case 'environment':
        key = a.environment;
        break;
      case 'criticality':
        key = a.criticality;
        break;
      case 'connectorHealth':
        key = a.connectorHealth;
        break;
      case 'osFamily':
        key = extractOsFamily(a.osOrFirmwareVersion);
        break;
      case 'ringId':
        key = ringLabel.get(a.ringId) || a.ringId;
        break;
    }
    const list = buckets.get(key) || [];
    list.push(a);
    buckets.set(key, list);
  }

  return Array.from(buckets.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, list]) => ({ key, label: key, assets: list }));
}

function escapeCsvCell(value: string | number | null | undefined): string {
  const s = String(value ?? '');
  const neutralized = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  if (/[",\n]/.test(neutralized)) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

export function downloadAssetsCsv(
  assets: Asset[],
  softwareCountMap: Map<string, number>,
  filename = `inventory-assets-${new Date().toISOString().slice(0, 10)}.csv`
): void {
  const headers = [
    'Hostname',
    'Group',
    'Sub-Group',
    'AD OU Path',
    'AD Security Groups',
    'Subnet (/24)',
    'Name Series',
    'Domain / Workgroup',
    'Tags',
    'IP Address',
    'MAC Address',
    'Serial Number',
    'Asset Type',
    'Manufacturer',
    'Model',
    'OS / Version',
    'Kernel',
    'CPU',
    'CPU Threads',
    'RAM (GB)',
    'BIOS Version',
    'Drivers Count',
    'Software Count',
    'Site',
    'Department',
    'Owner',
    'Environment',
    'Criticality',
    'Health',
    'Last Scan',
  ];

  const rows = assets.map((a) => [
    a.hostname,
    a.groupTag || 'Ungrouped',
    a.subGroupTag || '',
    a.adMetadata?.ouPath || '',
    (a.adMetadata?.securityGroups || []).join('; '),
    extractSubnetCidr(a, 24),
    extractHostnameSeries(a.hostname, 'alphaPrefix'),
    extractDomainName(a),
    (a.tags || []).join('; '),
    a.ipAddresses.join('; '),
    a.macAddress,
    a.serialNumber,
    a.assetType,
    a.manufacturer,
    a.model,
    a.osOrFirmwareVersion,
    a.hardware?.kernelVersion || '',
    a.hardware?.cpuModel || '',
    a.hardware?.cpuThreads || '',
    a.hardware?.ramTotalGb ?? '',
    a.hardware?.biosVersion || '',
    a.hardware?.drivers?.length ?? 0,
    softwareCountMap.get(a.id) || 0,
    a.site,
    a.department,
    a.owner,
    a.environment,
    a.criticality,
    a.connectorHealth,
    a.lastScanAt || 'Never',
  ]);

  const csv = [
    headers.map(escapeCsvCell).join(','),
    ...rows.map((r) => r.map(escapeCsvCell).join(',')),
  ].join('\n');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}
