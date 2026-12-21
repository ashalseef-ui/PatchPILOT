import { computeCompliancePercent, isPairVerifiedCompliant } from '../../shared/compliance.ts';
import { rankVulnerabilitiesByRisk, type RankedVulnerabilityRow } from '../../shared/risk.ts';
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
import type {
  ApprovalRequest, Asset, AssetUpdate, ConfigurationBackup, Connector, Deployment,
  DeploymentRing, DeploymentTarget, DomainScanJobRecord, InstalledSoftware, Job,
  MaintenanceWindow, RingMember, RiskSlaTargets, UpdateItem,
} from '../../shared/types.ts';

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

export function classifyOsPlatform(asset: Asset): string {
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

export function classifyEndpointCategory(asset: Asset): string {
  if (asset.assetType === 'Windows Server' || asset.assetType === 'Linux Server') {
    return 'Servers';
  }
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
  if (NETWORK_INFRA_ASSET_TYPES.has(asset.assetType)) {
    return 'Network & Infra';
  }
  if (asset.assetType === 'Mobile Device') {
    return 'Mobile';
  }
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
  const assetMap = new Map(assets.map((a) => [a.id, a]));
  const scopedSoftware = installedSoftware.filter((s) => assetMap.has(s.assetId));
  const scopedPairs = assetUpdates.filter((au) => assetMap.has(au.assetId));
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
  let healthyDisks = 0;
  let unhealthyDisks = 0;
  let unknownHealthDisks = 0;
  let maxVolumeUsedPct: number | null = null;
  let maxVolumeLabel: string | null = null;
  let virtualCount = 0;
  let physicalCount = 0;
  let lastScanAtIso: string | null = null;
  let lastScanAtMs = 0;

  const highDiskVolumes: HighDiskVolumeRow[] = [];
  const softwareByAsset = new Map<string, number>();
  for (const s of scopedSoftware) {
    softwareByAsset.set(s.assetId, (softwareByAsset.get(s.assetId) || 0) + 1);
  }

  const openCriticalByAsset = new Map<string, number>();
  const openPairsByAsset = new Map<string, number>();
  const applicablePairsByAsset = new Map<string, number>();
  const compliantPairsByAsset = new Map<string, number>();
  const openCriticalCves: OpenCriticalCveRow[] = [];
  let compliantPairs = 0;
  let excludedPairs = 0;
  let applicablePairs = 0;
  let unassessedPairs = 0;

  const severityMap: Record<'Critical' | 'Important' | 'Moderate' | 'Low', SeverityExposureRow> = {
    Critical: { severity: 'Critical', compliant: 0, open: 0, excluded: 0, total: 0 },
    Important: { severity: 'Important', compliant: 0, open: 0, excluded: 0, total: 0 },
    Moderate: { severity: 'Moderate', compliant: 0, open: 0, excluded: 0, total: 0 },
    Low: { severity: 'Low', compliant: 0, open: 0, excluded: 0, total: 0 },
  };
  let missingKevCount = 0;
  let missingCriticalCount = 0;

  for (const au of scopedPairs) {
    const asset = assetMap.get(au.assetId);
    const upd = updateMap.get(au.updateId);
    if (!asset || !upd) continue;
    if (au.status === 'Not applicable') continue;

    const bucket = severityMap[upd.severity] || severityMap.Moderate;
    if (au.status === 'Excluded') {
      excludedPairs++;
      bucket.excluded++;
      bucket.total++;
      continue;
    }

    applicablePairs++;
    applicablePairsByAsset.set(au.assetId, (applicablePairsByAsset.get(au.assetId) || 0) + 1);
    if (au.status === 'Not assessed') unassessedPairs++;
    bucket.total++;

    // Enforce the same single source of truth as server/engine.ts and ReportsView:
    // unreachable, stale, or unverified devices cannot be counted as compliant.
    const isCompliant = isPairVerifiedCompliant(au, asset, staleHours, nowMs);
    if (isCompliant) {
      compliantPairs++;
      compliantPairsByAsset.set(au.assetId, (compliantPairsByAsset.get(au.assetId) || 0) + 1);
      bucket.compliant++;
    } else {
      openPairsByAsset.set(au.assetId, (openPairsByAsset.get(au.assetId) || 0) + 1);
      bucket.open++;
      if (upd.severity === 'Critical') {
        missingCriticalCount++;
        openCriticalByAsset.set(au.assetId, (openCriticalByAsset.get(au.assetId) || 0) + 1);
        const relMs = new Date(upd.releaseDate).getTime();
        const ageDays = Number.isFinite(relMs)
          ? Math.max(0, Math.round((nowMs - relMs) / 86400_000))
          : 0;
        openCriticalCves.push({
          assetUpdateId: au.id,
          assetId: asset.id,
          hostname: asset.hostname,
          site: asset.site,
          updateId: upd.id,
          externalId: upd.externalId,
          title: upd.title,
          knownExploited: upd.knownExploited,
          knownRansomwareCampaign: Boolean(upd.knownRansomwareCampaign),
          cvssScore: upd.cvssScore,
          releaseDate: upd.releaseDate,
          ageDays,
          status: au.status,
        });
      }
      if (upd.knownExploited) missingKevCount++;
    }
  }

  openCriticalCves.sort(
    (a, b) =>
      Number(Boolean(b.knownRansomwareCampaign)) - Number(Boolean(a.knownRansomwareCampaign)) ||
      Number(b.knownExploited) - Number(a.knownExploited) ||
      b.ageDays - a.ageDays ||
      b.cvssScore - a.cvssScore
  );

  const compliancePct =
    applicablePairs > 0 ? computeCompliancePercent(compliantPairs, applicablePairs, 1) : null;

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

  let slaBreachedCount = 0;
  let slaDueSoonCount = 0;
  let slaOnTrackCount = 0;
  let maxOverdueDays = 0;
  for (const row of topRiskPriorities) {
    if (row.risk.isSlaBreached) {
      slaBreachedCount++;
      if (typeof row.risk.slaDaysRemaining === 'number') {
        maxOverdueDays = Math.max(maxOverdueDays, Math.abs(row.risk.slaDaysRemaining));
      }
    } else if (
      typeof row.risk.slaDaysRemaining === 'number' &&
      row.risk.slaDaysRemaining <= 3
    ) {
      slaDueSoonCount++;
    } else {
      slaOnTrackCount++;
    }
  }
  const slaMetrics = {
    breachedCount: slaBreachedCount,
    dueSoonCount: slaDueSoonCount,
    onTrackCount: slaOnTrackCount,
    overdueKevCount: riskSummary.overdueKevCount,
    maxOverdueDays,
  };
  const ransomwareLinkedCount = riskSummary.ransomwareOpenCount;
  const avgOpenRiskScore = riskSummary.avgOpenRiskScore;

  const matrixRows: FleetMatrixRow[] = [];
  const attentionAssets: Array<Asset & { effectiveHealth: Asset['connectorHealth'] }> = [];

  for (const a of assets) {
    const effectiveHealth = getEffectiveAssetHealth(a, staleHours, nowMs);
    healthCounts[effectiveHealth] = (healthCounts[effectiveHealth] || 0) + 1;
    lifecycleCounts[a.supportStatus] = (lifecycleCounts[a.supportStatus] || 0) + 1;
    if (effectiveHealth !== 'Healthy' || !a.hardware) {
      attentionAssets.push({ ...a, effectiveHealth });
    }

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
    let worstVolumePct: number | null = null;
    let worstVolumeMount: string | null = null;

    if (a.hardware) {
      hardwareScannedCount++;
      totalRamGb += a.hardware.ramTotalGb || 0;
      totalAvailableRamGb += a.hardware.ramAvailableGb || 0;
      totalCores += a.hardware.cpuCores || 0;
      if (a.hardware.virtualization) virtualCount++;
      else physicalCount++;

      for (const pd of a.hardware.physicalDisks || []) {
        totalPhysicalDisks++;
        const hs = (pd.healthStatus || '').trim().toLowerCase();
        if (!hs || hs === 'unknown' || hs === 'n/a') {
          unknownHealthDisks++;
        } else if (['healthy', 'ok', 'good', 'online'].includes(hs)) {
          healthyDisks++;
        } else {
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
        if (worstVolumePct === null || usedPct > worstVolumePct) {
          worstVolumePct = usedPct;
          worstVolumeMount = d.mount || d.label || '/';
        }
        if (maxVolumeUsedPct === null || usedPct > maxVolumeUsedPct) {
          maxVolumeUsedPct = usedPct;
          maxVolumeLabel = `${a.hostname} ${d.mount || d.label || '/'}`.trim();
        }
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

    const assetApplicable = applicablePairsByAsset.get(a.id) || 0;
    const assetCompliant = compliantPairsByAsset.get(a.id) || 0;
    matrixRows.push({
      asset: a,
      effectiveHealth,
      osLabel: getShortOsName(a),
      cpuCores: a.hardware?.cpuCores || 0,
      ramGb: a.hardware?.ramTotalGb || 0,
      diskUsedPct: assetDiskTotal > 0 ? Math.round((assetDiskUsed / assetDiskTotal) * 100) : null,
      worstVolumePct: worstVolumePct !== null ? Math.round(worstVolumePct) : null,
      worstVolumeMount,
      diskTotalGb: assetDiskTotal,
      softwareCount: softwareByAsset.get(a.id) || 0,
      openCriticalCount: openCriticalByAsset.get(a.id) || 0,
      openPairsCount: openPairsByAsset.get(a.id) || 0,
      applicablePairsCount: assetApplicable,
      compliantPairsCount: assetCompliant,
      compliancePct:
        assetApplicable > 0 ? computeCompliancePercent(assetCompliant, assetApplicable, 1) : null,
      rebootPending: false,
      lastScanAgeHours: scanAgeHours,
      lastScanLabel: formatAgeFromHours(scanAgeHours),
    });
  }

  highDiskVolumes.sort((a, b) => b.usedPct - a.usedPct);

  const buildBuckets = (classifier: (asset: Asset) => string): CompositionBucket[] => {
    const counts = new Map<string, number>();
    for (const a of assets) {
      const k = classifier(a);
      counts.set(k, (counts.get(k) || 0) + 1);
    }
    return Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .map(([label, count]) => ({
        key: label,
        label,
        count,
        pct: totalAssets > 0 ? Math.round((count / totalAssets) * 100) : 0,
      }));
  };
  const osBreakdown = buildBuckets(classifyOsPlatform);
  const endpointCategoryBreakdown = buildBuckets(classifyEndpointCategory);
  const environmentBreakdown = buildBuckets((a) => a.environment);

  const {
    connectorHealth,
    jobQueue,
    backupReadiness,
    pendingApprovals,
    criticalApprovalsCount,
    nextMaintenanceWindow,
    activeMaintenanceWindowsCount,
    firmwareDrift,
    driftedGroupCount,
    infraAssetCount,
    subnetReachability,
    rebootMap,
    rebootRequiredHosts,
    failedRollouts,
  } = computeNetworkOpsMetrics({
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

  for (const row of matrixRows) {
    if (rebootMap.has(row.asset.id)) {
      row.rebootPending = true;
    }
  }

  const ringRolloutStats: RingRolloutStat[] = rings
    .slice()
    .sort((a, b) => a.order - b.order)
    .map((ring) => {
      const explicitIds = new Set(
        ringMembers.filter((m) => m.ringId === ring.id).map((m) => m.assetId)
      );
      const ringAssets = assets.filter(
        (a) => a.ringId === ring.id || explicitIds.has(a.id)
      );
      let healthyCount = 0;
      let openCriticalCount = 0;
      for (const ra of ringAssets) {
        if (getEffectiveAssetHealth(ra, staleHours, nowMs) === 'Healthy') healthyCount++;
        openCriticalCount += openCriticalByAsset.get(ra.id) || 0;
      }
      return {
        ringId: ring.id,
        name: ring.name,
        order: ring.order,
        description: ring.description,
        assetCount: ringAssets.length,
        healthyCount,
        openCriticalCount,
      };
    });

  const deploymentStats = {
    total: deployments.length,
    active: deployments.filter((d) => d.status === 'Running' || d.status === 'Queued').length,
    pausedOrFailed: failedRollouts.length,
    completed: deployments.filter((d) => d.status === 'Completed').length,
    rebootPendingHosts: rebootRequiredHosts.length,
  };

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
    healthyDisks,
    unhealthyDisks,
    unknownHealthDisks,
    maxVolumeUsedPct: maxVolumeUsedPct !== null ? Math.round(maxVolumeUsedPct) : null,
    maxVolumeLabel,
    virtualCount,
    physicalCount,
    lastScanAtIso,
    lastScanLabel: lastScanAtIso
      ? formatAgeFromHours(Math.max(0, (nowMs - lastScanAtMs) / 3_600_000))
      : 'No scan yet',
    compliantPairs,
    excludedPairs,
    applicablePairs,
    unassessedPairs,
    missingUpdatePairs: Math.max(0, applicablePairs - compliantPairs),
    compliancePct,
    missingCriticalCount,
    missingKevCount,
    ransomwareLinkedCount,
    avgOpenRiskScore,
    slaMetrics,
    openCriticalCves,
    topRiskPriorities,
    osBreakdown,
    endpointCategoryBreakdown,
    environmentBreakdown,
    ringRolloutStats,
    deploymentStats,
    severityExposure: [
      severityMap.Critical,
      severityMap.Important,
      severityMap.Moderate,
      severityMap.Low,
    ],
    highDiskVolumes,
    attentionAssets,
    matrixRows,
    connectorHealth,
    jobQueue,
    backupReadiness,
    pendingApprovals,
    criticalApprovalsCount,
    nextMaintenanceWindow,
    activeMaintenanceWindowsCount,
    firmwareDrift,
    driftedGroupCount,
    infraAssetCount,
    subnetReachability,
    rebootRequiredHosts,
  };
}
