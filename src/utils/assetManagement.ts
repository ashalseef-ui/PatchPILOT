import type { Asset, InstalledSoftware } from '../../shared/types.ts';
import {
  extractDomainName,
  extractHostnameSeries,
  extractSubnetCidr,
  ipToComparableNumber,
} from './assetGrouping.ts';
import { downloadCsvRows } from './download.ts';

export {
  buildAutoGroupPreview,
  classifyEnvironmentCriticalityGroup,
  extractDomainName,
  extractHostnameSeries,
  extractOsFamily,
  extractOsPlatform,
  extractSubnetCidr,
  groupAssets,
  type AssetGroupBucket,
  type AssetGroupByField,
  type AutoGroupPreviewBucket,
  type AutoGroupStrategy,
  type CustomRuleField,
  type CustomRuleOp,
  type OsPlatformBucket,
} from './assetGrouping.ts';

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

export function downloadAssetsCsv(
  assets: Asset[],
  softwareCountMap: Map<string, number>,
  filename = `inventory-assets-${new Date().toISOString().slice(0, 10)}.csv`
): void {
  const headers = [
    'Hostname',
    'Group',
    'Sub-Group',
    'Subnet (/24)',
    'Name Series',
    'Domain / Workgroup',
    'Tags',
    'IP Address',
    'MAC Address',
    'Serial Number',
    'Asset Type',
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
    extractSubnetCidr(a, 24),
    extractHostnameSeries(a.hostname, 'alphaPrefix'),
    extractDomainName(a),
    (a.tags || []).join('; '),
    a.ipAddresses.join('; '),
    a.macAddress,
    a.serialNumber,
    a.assetType,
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

  downloadCsvRows(headers, rows, filename);
}
