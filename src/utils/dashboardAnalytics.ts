import { computeCompliancePercent } from '../../shared/compliance.ts';
import { rankVulnerabilitiesByRisk, type RankedVulnerabilityRow } from '../../shared/risk.ts';
import type {
  ApprovalRequest, Asset, AssetUpdate, ConfigurationBackup, Connector, Deployment,
  DeploymentRing, DeploymentTarget, DomainScanJobRecord, InstalledSoftware, Job,
  MaintenanceWindow, RingMember, RiskSlaTargets, UpdateItem,
} from '../../shared/types.ts';
import {
  aggregateExposureMetrics,
  aggregateHardwareAndMatrix,
  aggregateSlaMetrics,
  buildCompositionBuckets,
  computeRingRolloutStats,
} from './dashboardAnalyticsHelpers.ts';
import {
  computeNetworkOpsMetrics,
  downloadDashboardSnapshotCsv,
  formatAgeFromHours,
  formatCapacityGb,
  formatCountdown,
  getEffectiveAssetHealth,
  NETWORK_INFRA_ASSET_TYPES,
  type CompositionBucket,
  type ConnectorHealthSummaryRow,
  type DashboardFilterOptions,
  type DashboardScopeFilters,
  type FirmwareDriftRow,
  type FleetMatrixRow,
  type HighDiskVolumeRow,
  type OpenCriticalCveRow,
  type RebootRequiredHostRow,
  type RingRolloutStat,
  type SeverityExposureRow,
  type SubnetReachabilityRow,
} from './dashboardNetworkOps.ts';

export const EMPTY_DASHBOARD_FILTERS: DashboardScopeFilters = {
  site: 'ALL', groupTag: 'ALL', environment: 'ALL', assetType: 'ALL', criticality: 'ALL',
};

export {
  downloadDashboardSnapshotCsv,
  formatAgeFromHours,
  formatCapacityGb,
  formatCountdown,
  getEffectiveAssetHealth,
  NETWORK_INFRA_ASSET_TYPES,
};
export type {
  CompositionBucket, ConnectorHealthSummaryRow, DashboardFilterOptions, DashboardScopeFilters,
  FirmwareDriftRow, FleetMatrixRow, HighDiskVolumeRow, OpenCriticalCveRow,
  RebootRequiredHostRow, RingRolloutStat, SeverityExposureRow, SubnetReachabilityRow,
};

export function getShortOsName(asset: Asset): string {
  const raw = asset.hardware?.osName || asset.osOrFirmwareVersion || 'Unknown';
  const cleaned = raw.replace(/^Microsoft\s+/i, '').trim();
  return cleaned.length > 30 ? `${cleaned.slice(0, 29)}…` : cleaned;
}

function classifyOsPlatform(asset: Asset): string {
  const text = `${asset.hardware?.platform || ''} ${asset.hardware?.osName || ''} ${asset.osOrFirmwareVersion || ''} ${asset.assetType}`.toLowerCase();
  if (NETWORK_INFRA_ASSET_TYPES.has(asset.assetType)) return 'Network & Infra';
  if (text.includes('windows') || asset.assetType.startsWith('Windows')) return 'Windows';
  if (text.includes('macos') || text.includes('darwin') || asset.assetType.startsWith('macOS')) {
    return 'macOS';
  }
  if (
    text.includes('linux') ||
    text.includes('ubuntu') ||
    text.includes('debian') ||
    text.includes('rhel') ||
    text.includes('centos') ||
    text.includes('alma') ||
    text.includes('rocky') ||
    text.includes('suse')
  ) {
    return 'Linux';
  }
  if (asset.assetType === 'Mobile Device' || text.includes('ios') || text.includes('android')) {
    return 'Mobile';
  }
  if (asset.assetType === 'Virtual Machine') return 'Virtual / Other';
  return 'Other / Unscanned';
}

function classifyEndpointCategory(asset: Asset): string {
  if (asset.assetType === 'Windows Server' || asset.assetType === 'Linux Server') return 'Servers';
  if (
    asset.assetType === 'Windows Desktop' ||
    asset.assetType === 'Windows Laptop' ||
    asset.assetType === 'macOS Desktop' ||
    asset.assetType === 'macOS Laptop'
  ) {
    return 'Workstations';
  }
  if (asset.assetType === 'Virtual Machine' || asset.assetType === 'Hypervisor') {
    return 'Virtualization';
  }
  if (NETWORK_INFRA_ASSET_TYPES.has(asset.assetType)) return 'Network & Infra';
  if (asset.assetType === 'Mobile Device') return 'Mobile';
  return asset.assetType;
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
  connectors?: Connector[];
  jobs?: Job[];
  deployments?: Deployment[];
  deploymentTargets?: DeploymentTarget[];
  rings?: DeploymentRing[];
  ringMembers?: RingMember[];
  configurationBackups?: ConfigurationBackup[];
  approvals?: ApprovalRequest[];
  maintenanceWindows?: MaintenanceWindow[];
  domainScanJobs?: Array<Pick<DomainScanJobRecord, 'id' | 'status' | 'startedAt' | 'completedAt'>>;
  staleHours?: number;
  riskSlaDays?: Partial<RiskSlaTargets> | null;
  nowMs?: number;
}) {
  const {
    assets,
    installedSoftware,
    updates,
    assetUpdates,
    connectors = [],
    jobs = [],
    deployments = [],
    deploymentTargets = [],
    rings = [],
    ringMembers = [],
    configurationBackups = [],
    approvals = [],
    maintenanceWindows = [],
    domainScanJobs = [],
    riskSlaDays,
  } = params;
  const staleHours =
    typeof params.staleHours === 'number' && params.staleHours > 0 ? params.staleHours : 72;
  const nowMs = params.nowMs ?? Date.now();
  const totalAssets = assets.length;
  const assetMap = new Map(assets.map((a) => [a.id, a]));
  const scopedSoftware = installedSoftware.filter((s) => assetMap.has(s.assetId));
  const scopedPairs = assetUpdates.filter((au) => assetMap.has(au.assetId));
  const updateMap = new Map(updates.map((u) => [u.id, u]));

  const softwareByAsset = new Map<string, number>();
  for (const s of scopedSoftware) {
    softwareByAsset.set(s.assetId, (softwareByAsset.get(s.assetId) || 0) + 1);
  }

  const exposure = aggregateExposureMetrics({ scopedPairs, assetMap, updateMap, staleHours, nowMs });
  const compliancePct =
    exposure.applicablePairs > 0
      ? computeCompliancePercent(exposure.compliantPairs, exposure.applicablePairs, 1)
      : null;

  const { rows: rankedRiskRows, summary: riskSummary } = rankVulnerabilitiesByRisk({
    assets,
    updates,
    assetUpdates: scopedPairs,
    staleHours,
    riskSlaDays,
    nowMs,
  });
  const topRiskPriorities: RankedVulnerabilityRow[] = rankedRiskRows.filter(
    (r) => r.exposedAssetCount > 0
  );
  const slaMetrics = aggregateSlaMetrics(topRiskPriorities, riskSummary.overdueKevCount);

  const hw = aggregateHardwareAndMatrix({
    assets,
    softwareByAsset,
    openCriticalByAsset: exposure.openCriticalByAsset,
    openPairsByAsset: exposure.openPairsByAsset,
    applicablePairsByAsset: exposure.applicablePairsByAsset,
    compliantPairsByAsset: exposure.compliantPairsByAsset,
    getShortOsName,
    staleHours,
    nowMs,
  });

  const netOps = computeNetworkOpsMetrics({
    assets,
    assetMap,
    scopedPairs,
    updateMap,
    connectors,
    jobs,
    deployments,
    deploymentTargets,
    configurationBackups,
    approvals,
    maintenanceWindows,
    domainScanJobs,
    staleHours,
    nowMs,
  });

  for (const row of hw.matrixRows) {
    if (netOps.rebootMap.has(row.asset.id)) row.rebootPending = true;
  }

  const ringRolloutStats = computeRingRolloutStats({
    rings,
    ringMembers,
    assets,
    openCriticalByAsset: exposure.openCriticalByAsset,
    staleHours,
    nowMs,
  });

  const deploymentStats = {
    total: deployments.length,
    active: deployments.filter((d) => d.status === 'Running' || d.status === 'Queued').length,
    pausedOrFailed: netOps.failedRollouts.length,
    completed: deployments.filter((d) => d.status === 'Completed').length,
    rebootPendingHosts: netOps.rebootRequiredHosts.length,
  };

  return {
    totalAssets,
    healthCounts: hw.healthCounts,
    reachabilityPct:
      totalAssets > 0 ? Math.round((hw.healthCounts.Healthy / totalAssets) * 100) : null,
    hardwareScannedCount: hw.hardwareScannedCount,
    hardwareCoveragePct:
      totalAssets > 0 ? Math.round((hw.hardwareScannedCount / totalAssets) * 100) : null,
    freshnessCounts: hw.freshnessCounts,
    lifecycleCounts: hw.lifecycleCounts,
    lifecycleRiskCount:
      hw.lifecycleCounts['End of Life'] + hw.lifecycleCounts['End of Support Soon'],
    totalRamGb: hw.totalRamGb,
    totalAvailableRamGb: hw.totalAvailableRamGb,
    totalCores: hw.totalCores,
    totalDiskGb: hw.totalDiskGb,
    usedDiskGb: hw.usedDiskGb,
    fleetDiskUsedPct: hw.totalDiskGb > 0 ? Math.round((hw.usedDiskGb / hw.totalDiskGb) * 100) : null,
    totalPhysicalDisks: hw.totalPhysicalDisks,
    totalLogicalVolumes: hw.totalLogicalVolumes,
    healthyDisks: hw.healthyDisks,
    unhealthyDisks: hw.unhealthyDisks,
    unknownHealthDisks: hw.unknownHealthDisks,
    maxVolumeUsedPct: hw.maxVolumeUsedPct !== null ? Math.round(hw.maxVolumeUsedPct) : null,
    maxVolumeLabel: hw.maxVolumeLabel,
    virtualCount: hw.virtualCount,
    physicalCount: hw.physicalCount,
    lastScanAtIso: hw.lastScanAtIso,
    lastScanLabel: hw.lastScanAtIso
      ? formatAgeFromHours(Math.max(0, (nowMs - hw.lastScanAtMs) / 3_600_000))
      : 'No scan yet',
    compliantPairs: exposure.compliantPairs,
    excludedPairs: exposure.excludedPairs,
    applicablePairs: exposure.applicablePairs,
    unassessedPairs: exposure.unassessedPairs,
    missingUpdatePairs: Math.max(0, exposure.applicablePairs - exposure.compliantPairs),
    compliancePct,
    missingCriticalCount: exposure.missingCriticalCount,
    missingKevCount: exposure.missingKevCount,
    ransomwareLinkedCount: riskSummary.ransomwareOpenCount,
    avgOpenRiskScore: riskSummary.avgOpenRiskScore,
    slaMetrics,
    openCriticalCves: exposure.openCriticalCves,
    topRiskPriorities,
    osBreakdown: buildCompositionBuckets(assets, classifyOsPlatform),
    endpointCategoryBreakdown: buildCompositionBuckets(assets, classifyEndpointCategory),
    environmentBreakdown: buildCompositionBuckets(assets, (a) => a.environment),
    ringRolloutStats,
    deploymentStats,
    severityExposure: exposure.severityExposure,
    highDiskVolumes: hw.highDiskVolumes,
    attentionAssets: hw.attentionAssets,
    matrixRows: hw.matrixRows,
    connectorHealth: netOps.connectorHealth,
    jobQueue: netOps.jobQueue,
    backupReadiness: netOps.backupReadiness,
    pendingApprovals: netOps.pendingApprovals,
    criticalApprovalsCount: netOps.criticalApprovalsCount,
    nextMaintenanceWindow: netOps.nextMaintenanceWindow,
    activeMaintenanceWindowsCount: netOps.activeMaintenanceWindowsCount,
    firmwareDrift: netOps.firmwareDrift,
    driftedGroupCount: netOps.driftedGroupCount,
    infraAssetCount: netOps.infraAssetCount,
    subnetReachability: netOps.subnetReachability,
    rebootRequiredHosts: netOps.rebootRequiredHosts,
  };
}
