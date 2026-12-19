import type { Asset, AssetUpdate, InstalledSoftware, UpdateItem } from '../../shared/types.ts';

export interface DashboardScopeFilters {
  site: string;
  groupTag: string;
  environment: string;
  assetType: string;
  criticality: string;
}

export const EMPTY_DASHBOARD_FILTERS: DashboardScopeFilters = {
  site: 'ALL',
  groupTag: 'ALL',
  environment: 'ALL',
  assetType: 'ALL',
  criticality: 'ALL',
};

export interface DashboardFilterOptions {
  sites: string[];
  groups: string[];
  environments: string[];
  assetTypes: string[];
  criticalities: string[];
}

export interface SoftwareSprawlRow {
  name: string;
  vendor: string;
  installCount: number;
  distinctVersions: number;
  versionsSample: string[];
}

export interface FleetMatrixRow {
  asset: Asset;
  osLabel: string;
  cpuCores: number;
  ramGb: number;
  diskUsedPct: number | null;
  diskTotalGb: number;
  softwareCount: number;
  openCriticalCount: number;
  lastScanAgeHours: number | null;
  lastScanLabel: string;
}

export interface HighDiskVolumeRow {
  asset: Asset;
  mount: string;
  label?: string;
  usedPct: number;
  usedGb: number;
  totalGb: number;
}

export interface SeverityExposureRow {
  severity: 'Critical' | 'Important' | 'Moderate' | 'Low';
  compliant: number;
  open: number;
  excluded: number;
  total: number;
}

export function formatCapacityGb(gb: number): string {
  if (gb >= 1024) return `${(gb / 1024).toFixed(2)} TB`;
  if (gb >= 100) return `${Math.round(gb)} GB`;
  if (gb > 0) return `${gb.toFixed(1)} GB`;
  return '0 GB';
}

export function formatAgeFromHours(hours: number | null): string {
  if (hours === null || !Number.isFinite(hours)) return 'Never';
  if (hours < 1) return '<1h ago';
  if (hours < 24) return `${Math.floor(hours)}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 60) return `${days}d ago`;
  return `${Math.floor(days / 30)}mo ago`;
}

export function getShortOsName(asset: Asset): string {
  const raw = asset.hardware?.osName || asset.osOrFirmwareVersion || 'Unknown';
  const cleaned = raw.replace(/^Microsoft\s+/i, '').trim();
  return cleaned.length > 30 ? `${cleaned.slice(0, 29)}…` : cleaned;
}

export function extractFilterOptions(assets: Asset[]): DashboardFilterOptions {
  const uniq = (vals: string[]) =>
    Array.from(new Set(vals.map((v) => v.trim()).filter(Boolean))).sort((a, b) =>
      a.localeCompare(b)
    );
  return {
    sites: uniq(assets.map((a) => a.site)),
    groups: uniq(assets.map((a) => a.groupTag || 'Ungrouped')),
    environments: uniq(assets.map((a) => a.environment)),
    assetTypes: uniq(assets.map((a) => a.assetType)),
    criticalities: ['Critical', 'High', 'Medium', 'Low'].filter((c) =>
      assets.some((a) => a.criticality === c)
    ),
  };
}

export function applyScopeFilters(
  assets: Asset[],
  filters: DashboardScopeFilters
): Asset[] {
  return assets.filter((a) => {
    if (filters.site !== 'ALL' && a.site !== filters.site) return false;
    if (filters.groupTag !== 'ALL' && (a.groupTag || 'Ungrouped') !== filters.groupTag) {
      return false;
    }
    if (filters.environment !== 'ALL' && a.environment !== filters.environment) return false;
    if (filters.assetType !== 'ALL' && a.assetType !== filters.assetType) return false;
    if (filters.criticality !== 'ALL' && a.criticality !== filters.criticality) return false;
    return true;
  });
}

export function countActiveFilters(filters: DashboardScopeFilters): number {
  return Object.values(filters).filter((v) => v !== 'ALL').length;
}

export function computeDashboardAnalytics(params: {
  assets: Asset[];
  installedSoftware: InstalledSoftware[];
  updates: UpdateItem[];
  assetUpdates: AssetUpdate[];
}) {
  const { assets, installedSoftware, updates, assetUpdates } = params;
  const nowMs = Date.now();
  const assetIds = new Set(assets.map((a) => a.id));
  const scopedSoftware = installedSoftware.filter((s) => assetIds.has(s.assetId));
  const scopedPairs = assetUpdates.filter((au) => assetIds.has(au.assetId));
  const updateMap = new Map(updates.map((u) => [u.id, u]));

  const totalAssets = assets.length;
  const healthCounts = {
    Healthy: 0,
    Degraded: 0,
    Stale: 0,
    Unreachable: 0,
  };
  const freshnessCounts = {
    under24h: 0,
    days1to7: 0,
    days7to30: 0,
    over30d: 0,
    never: 0,
  };
  const lifecycleCounts = {
    Supported: 0,
    'Extended Support': 0,
    'End of Support Soon': 0,
    'End of Life': 0,
  };

  let hardwareScannedCount = 0;
  let totalRamGb = 0;
  let totalAvailableRamGb = 0;
  let totalCores = 0;
  let totalDiskGb = 0;
  let usedDiskGb = 0;
  let totalPhysicalDisks = 0;
  let totalLogicalVolumes = 0;
  let unhealthyDisks = 0;
  let virtualCount = 0;
  let physicalCount = 0;
  let gpuCount = 0;
  let batteryAlerts = 0;
  let lastScanAtIso: string | null = null;
  let lastScanAtMs = 0;

  const highDiskVolumes: HighDiskVolumeRow[] = [];
  const softwareByAsset = new Map<string, number>();
  for (const s of scopedSoftware) {
    softwareByAsset.set(s.assetId, (softwareByAsset.get(s.assetId) || 0) + 1);
  }

  const openCriticalByAsset = new Map<string, number>();
  const compliantPairs = scopedPairs.filter((p) => p.status === 'Compliant').length;
  const excludedPairs = scopedPairs.filter((p) => p.status === 'Excluded').length;
  const applicablePairs = scopedPairs.filter(
    (p) => p.status !== 'Not applicable' && p.status !== 'Excluded'
  ).length;
  const compliancePct =
    applicablePairs > 0 ? Math.round((compliantPairs / applicablePairs) * 100) : null;

  const severityMap: Record<'Critical' | 'Important' | 'Moderate' | 'Low', SeverityExposureRow> = {
    Critical: { severity: 'Critical', compliant: 0, open: 0, excluded: 0, total: 0 },
    Important: { severity: 'Important', compliant: 0, open: 0, excluded: 0, total: 0 },
    Moderate: { severity: 'Moderate', compliant: 0, open: 0, excluded: 0, total: 0 },
    Low: { severity: 'Low', compliant: 0, open: 0, excluded: 0, total: 0 },
  };
  let missingKevCount = 0;
  let missingCriticalCount = 0;

  for (const au of scopedPairs) {
    if (au.status === 'Not applicable') continue;
    const upd = updateMap.get(au.updateId);
    if (!upd) continue;
    const bucket = severityMap[upd.severity] || severityMap.Moderate;
    bucket.total++;
    if (au.status === 'Compliant') {
      bucket.compliant++;
    } else if (au.status === 'Excluded') {
      bucket.excluded++;
    } else {
      bucket.open++;
      if (upd.severity === 'Critical') {
        missingCriticalCount++;
        openCriticalByAsset.set(au.assetId, (openCriticalByAsset.get(au.assetId) || 0) + 1);
      }
      if (upd.knownExploited) missingKevCount++;
    }
  }

  const matrixRows: FleetMatrixRow[] = [];

  for (const a of assets) {
    healthCounts[a.connectorHealth] = (healthCounts[a.connectorHealth] || 0) + 1;
    lifecycleCounts[a.supportStatus] = (lifecycleCounts[a.supportStatus] || 0) + 1;

    const scanIso = a.lastScanAt || a.lastDiscoveryAt || a.hardware?.collectedAt || null;
    let scanAgeHours: number | null = null;
    if (scanIso) {
      const ts = new Date(scanIso).getTime();
      if (!Number.isNaN(ts)) {
        scanAgeHours = Math.max(0, (nowMs - ts) / 3_600_000);
        if (ts > lastScanAtMs) {
          lastScanAtMs = ts;
          lastScanAtIso = scanIso;
        }
        if (scanAgeHours < 24) freshnessCounts.under24h++;
        else if (scanAgeHours < 24 * 7) freshnessCounts.days1to7++;
        else if (scanAgeHours < 24 * 30) freshnessCounts.days7to30++;
        else freshnessCounts.over30d++;
      } else {
        freshnessCounts.never++;
      }
    } else {
      freshnessCounts.never++;
    }

    let assetDiskTotal = 0;
    let assetDiskUsed = 0;

    if (a.hardware) {
      hardwareScannedCount++;
      totalRamGb += a.hardware.ramTotalGb || 0;
      totalAvailableRamGb += a.hardware.ramAvailableGb || 0;
      totalCores += a.hardware.cpuCores || 0;
      gpuCount += a.hardware.gpus?.length || 0;
      if (a.hardware.virtualization) virtualCount++;
      else physicalCount++;

      if (
        a.hardware.battery &&
        a.hardware.battery.chargePercent !== null &&
        a.hardware.battery.chargePercent <= 20
      ) {
        batteryAlerts++;
      }

      for (const pd of a.hardware.physicalDisks || []) {
        totalPhysicalDisks++;
        const hs = (pd.healthStatus || '').toLowerCase();
        if (hs && !['healthy', 'ok', 'good', 'online'].includes(hs)) {
          unhealthyDisks++;
        }
      }

      for (const d of a.hardware.disks || []) {
        if (!d.totalGb || d.totalGb <= 0) continue;
        totalLogicalVolumes++;
        totalDiskGb += d.totalGb;
        usedDiskGb += d.usedGb || 0;
        assetDiskTotal += d.totalGb;
        assetDiskUsed += d.usedGb || 0;
        const usedPct =
          typeof d.usedPercent === 'number'
            ? d.usedPercent
            : Math.round(((d.usedGb || 0) / d.totalGb) * 100);
        if (usedPct >= 75) {
          highDiskVolumes.push({
            asset: a,
            mount: d.mount,
            label: d.label,
            usedPct,
            usedGb: d.usedGb || 0,
            totalGb: d.totalGb,
          });
        }
      }
    }

    matrixRows.push({
      asset: a,
      osLabel: getShortOsName(a),
      cpuCores: a.hardware?.cpuCores || 0,
      ramGb: a.hardware?.ramTotalGb || 0,
      diskUsedPct: assetDiskTotal > 0 ? Math.round((assetDiskUsed / assetDiskTotal) * 100) : null,
      diskTotalGb: assetDiskTotal,
      softwareCount: softwareByAsset.get(a.id) || 0,
      openCriticalCount: openCriticalByAsset.get(a.id) || 0,
      lastScanAgeHours: scanAgeHours,
      lastScanLabel: formatAgeFromHours(scanAgeHours),
    });
  }

  highDiskVolumes.sort((a, b) => b.usedPct - a.usedPct);

  // Software provenance & version sprawl
  const totalSoftware = scopedSoftware.length;
  let verifiedVersionCount = 0;
  const sourceCounts = new Map<string, number>();
  const appAgg = new Map<
    string,
    { name: string; vendor: string; assets: Set<string>; versions: Set<string> }
  >();

  for (const s of scopedSoftware) {
    const ver = (s.version || '').trim();
    const isExact =
      ver.length > 0 && !['unknown', 'installed', 'n/a'].includes(ver.toLowerCase());
    if (isExact) verifiedVersionCount++;

    const cat = s.sourceCategory || 'On-Device';
    sourceCounts.set(cat, (sourceCounts.get(cat) || 0) + 1);

    const key = s.name.trim().toLowerCase();
    if (!key) continue;
    let rec = appAgg.get(key);
    if (!rec) {
      rec = {
        name: s.name.trim(),
        vendor: s.vendor || 'Unknown',
        assets: new Set(),
        versions: new Set(),
      };
      appAgg.set(key, rec);
    }
    rec.assets.add(s.assetId);
    if (isExact) rec.versions.add(ver);
  }

  const softwareSprawl: SoftwareSprawlRow[] = Array.from(appAgg.values())
    .map((r) => ({
      name: r.name,
      vendor: r.vendor,
      installCount: r.assets.size,
      distinctVersions: r.versions.size,
      versionsSample: Array.from(r.versions).slice(0, 3),
    }))
    .sort((a, b) => {
      if (b.distinctVersions !== a.distinctVersions) {
        return b.distinctVersions - a.distinctVersions;
      }
      return b.installCount - a.installCount;
    })
    .slice(0, 12);

  const attentionAssets = assets.filter(
    (a) => a.connectorHealth !== 'Healthy' || !a.hardware
  );

  return {
    totalAssets,
    healthCounts,
    reachabilityPct:
      totalAssets > 0 ? Math.round((healthCounts.Healthy / totalAssets) * 100) : null,
    hardwareScannedCount,
    hardwareCoveragePct:
      totalAssets > 0 ? Math.round((hardwareScannedCount / totalAssets) * 100) : null,
    freshnessCounts,
    lifecycleCounts,
    lifecycleRiskCount:
      lifecycleCounts['End of Life'] + lifecycleCounts['End of Support Soon'],
    totalRamGb,
    totalAvailableRamGb,
    totalCores,
    totalDiskGb,
    usedDiskGb,
    fleetDiskUsedPct: totalDiskGb > 0 ? Math.round((usedDiskGb / totalDiskGb) * 100) : null,
    totalPhysicalDisks,
    totalLogicalVolumes,
    unhealthyDisks,
    virtualCount,
    physicalCount,
    gpuCount,
    batteryAlerts,
    lastScanAtIso,
    lastScanLabel: lastScanAtIso
      ? formatAgeFromHours(Math.max(0, (nowMs - lastScanAtMs) / 3_600_000))
      : 'No scan yet',
    totalSoftware,
    verifiedVersionCount,
    softwareVersionPct:
      totalSoftware > 0 ? Math.round((verifiedVersionCount / totalSoftware) * 100) : null,
    sourceCounts,
    softwareSprawl,
    compliantPairs,
    excludedPairs,
    applicablePairs,
    compliancePct,
    missingCriticalCount,
    missingKevCount,
    severityExposure: [
      severityMap.Critical,
      severityMap.Important,
      severityMap.Moderate,
      severityMap.Low,
    ],
    highDiskVolumes,
    attentionAssets,
    matrixRows,
  };
}

function csvCell(val: unknown): string {
  const s = String(val ?? '');
  const neutralized = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

export function downloadDashboardSnapshotCsv(rows: FleetMatrixRow[]): void {
  const headers = [
    'Hostname',
    'IP Addresses',
    'Asset Type',
    'Group',
    'Site',
    'Environment',
    'Criticality',
    'OS / Version',
    'OS Build',
    'CPU Cores',
    'RAM (GB)',
    'Storage Total (GB)',
    'Storage Used (%)',
    'Software Items',
    'Open Critical CVEs',
    'Health Status',
    'Support Lifecycle',
    'Last Scan',
  ];
  const lines = [
    headers.map(csvCell).join(','),
    ...rows.map((r) =>
      [
        r.asset.hostname,
        r.asset.ipAddresses.join('; '),
        r.asset.assetType,
        r.asset.groupTag || 'Ungrouped',
        r.asset.site,
        r.asset.environment,
        r.asset.criticality,
        r.osLabel,
        r.asset.hardware?.osBuild || '',
        r.cpuCores || '',
        r.ramGb ? r.ramGb.toFixed(1) : '',
        r.diskTotalGb ? r.diskTotalGb.toFixed(1) : '',
        r.diskUsedPct !== null ? r.diskUsedPct : '',
        r.softwareCount,
        r.openCriticalCount,
        r.asset.connectorHealth,
        r.asset.supportStatus,
        r.asset.lastScanAt || r.asset.lastDiscoveryAt || 'Never',
      ]
        .map(csvCell)
        .join(',')
    ),
  ];
  const blob = new Blob([lines.join('\r\n')], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `patchpilot-dashboard-snapshot-${new Date().toISOString().slice(0, 10)}.csv`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
