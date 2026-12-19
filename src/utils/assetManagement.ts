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
  | 'site'
  | 'department'
  | 'assetType'
  | 'environment'
  | 'criticality'
  | 'connectorHealth'
  | 'osFamily'
  | 'ringId';

export interface AssetFilterState {
  search: string;
  assetType: string;
  groupTag: string;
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

function ipToComparableNumber(ip: string): number {
  const clean = ip.split(':')[0];
  const parts = clean.split('.').map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isFinite(n) || n < 0 || n > 255)) {
    return Number.MAX_SAFE_INTEGER;
  }
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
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
        (a.tags || []).some((t) => t.toLowerCase().includes(q)) ||
        (a.hardware?.cpuModel || '').toLowerCase().includes(q) ||
        (a.hardware?.biosVersion || '').toLowerCase().includes(q) ||
        matchingSoftwareAssetIds.has(a.id);
      if (!hitMeta) return false;
    }

    if (filters.assetType !== 'ALL' && a.assetType !== filters.assetType) return false;
    if (filters.groupTag === '__UNGROUPED__') {
      if (a.groupTag && a.groupTag.trim().length > 0) return false;
    } else if (filters.groupTag !== 'ALL' && (a.groupTag || '') !== filters.groupTag) {
      return false;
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
      case 'group':
        return (a.groupTag || 'ZZZ').localeCompare(b.groupTag || 'ZZZ') * dir;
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
    let key = '';
    switch (groupBy) {
      case 'groupTag':
        key = a.groupTag?.trim() || 'Ungrouped';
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
  if (/[",\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export function downloadAssetsCsv(
  assets: Asset[],
  softwareCountMap: Map<string, number>,
  filename = `inventory-assets-${new Date().toISOString().slice(0, 10)}.csv`
): void {
  const headers = [
    'Hostname',
    'Group',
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
    softwareCountMap.get(a.id) || 0,
    a.site,
    a.department,
    a.owner,
    a.environment,
    a.criticality,
    a.connectorHealth,
    a.lastScanAt || 'Never',
  ]);

  const csv = [headers.map(escapeCsvCell).join(','), ...rows.map((r) => r.map(escapeCsvCell).join(','))].join('\n');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}
