import { computeCompliancePercent, isPairVerifiedCompliant } from '../../shared/compliance.ts';
import type { RankedVulnerabilityRow } from '../../shared/risk.ts';
import type {
  Asset,
  AssetUpdate,
  DeploymentRing,
  RingMember,
  UpdateItem,
} from '../../shared/types.ts';
import {
  formatAgeFromHours,
  getEffectiveAssetHealth,
  type CompositionBucket,
  type FleetMatrixRow,
  type HighDiskVolumeRow,
  type OpenCriticalCveRow,
  type RingRolloutStat,
  type SeverityExposureRow,
} from './dashboardNetworkOps.ts';

export function aggregateExposureMetrics(params: {
  scopedPairs: AssetUpdate[];
  assetMap: Map<string, Asset>;
  updateMap: Map<string, UpdateItem>;
  staleHours: number;
  nowMs: number;
}) {
  const { scopedPairs, assetMap, updateMap, staleHours, nowMs } = params;
  const openCriticalByAsset = new Map<string, number>();
  const openPairsByAsset = new Map<string, number>();
  const applicablePairsByAsset = new Map<string, number>();
  const compliantPairsByAsset = new Map<string, number>();
  const openCriticalCves: OpenCriticalCveRow[] = [];

  const severityMap: Record<'Critical' | 'Important' | 'Moderate' | 'Low', SeverityExposureRow> = {
    Critical: { severity: 'Critical', compliant: 0, open: 0, excluded: 0, total: 0 },
    Important: { severity: 'Important', compliant: 0, open: 0, excluded: 0, total: 0 },
    Moderate: { severity: 'Moderate', compliant: 0, open: 0, excluded: 0, total: 0 },
    Low: { severity: 'Low', compliant: 0, open: 0, excluded: 0, total: 0 },
  };

  let compliantPairs = 0;
  let excludedPairs = 0;
  let applicablePairs = 0;
  let unassessedPairs = 0;
  let missingKevCount = 0;
  let missingCriticalCount = 0;

  for (const au of scopedPairs) {
    const asset = assetMap.get(au.assetId);
    const upd = updateMap.get(au.updateId);
    if (!asset || !upd || au.status === 'Not applicable') continue;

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
    if (isPairVerifiedCompliant(au, asset, staleHours, nowMs)) {
      compliantPairs++;
      compliantPairsByAsset.set(au.assetId, (compliantPairsByAsset.get(au.assetId) || 0) + 1);
      bucket.compliant++;
      continue;
    }

    openPairsByAsset.set(au.assetId, (openPairsByAsset.get(au.assetId) || 0) + 1);
    bucket.open++;
    if (upd.severity === 'Critical') {
      missingCriticalCount++;
      openCriticalByAsset.set(au.assetId, (openCriticalByAsset.get(au.assetId) || 0) + 1);
      const relMs = new Date(upd.releaseDate).getTime();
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
        ageDays: Number.isFinite(relMs) ? Math.max(0, Math.round((nowMs - relMs) / 86400_000)) : 0,
        status: au.status,
      });
    }
    if (upd.knownExploited) missingKevCount++;
  }

  openCriticalCves.sort(
    (a, b) =>
      Number(Boolean(b.knownRansomwareCampaign)) - Number(Boolean(a.knownRansomwareCampaign)) ||
      Number(b.knownExploited) - Number(a.knownExploited) ||
      b.ageDays - a.ageDays ||
      b.cvssScore - a.cvssScore
  );

  return {
    openCriticalByAsset,
    openPairsByAsset,
    applicablePairsByAsset,
    compliantPairsByAsset,
    openCriticalCves,
    compliantPairs,
    excludedPairs,
    applicablePairs,
    unassessedPairs,
    missingKevCount,
    missingCriticalCount,
    severityExposure: [
      severityMap.Critical,
      severityMap.Important,
      severityMap.Moderate,
      severityMap.Low,
    ],
  };
}

export function aggregateSlaMetrics(
  topRiskPriorities: RankedVulnerabilityRow[],
  overdueKevCount: number
) {
  let breachedCount = 0;
  let dueSoonCount = 0;
  let onTrackCount = 0;
  let maxOverdueDays = 0;

  for (const row of topRiskPriorities) {
    if (row.risk.isSlaBreached) {
      breachedCount++;
      if (typeof row.risk.slaDaysRemaining === 'number') {
        maxOverdueDays = Math.max(maxOverdueDays, Math.abs(row.risk.slaDaysRemaining));
      }
    } else if (typeof row.risk.slaDaysRemaining === 'number' && row.risk.slaDaysRemaining <= 3) {
      dueSoonCount++;
    } else {
      onTrackCount++;
    }
  }

  return { breachedCount, dueSoonCount, onTrackCount, overdueKevCount, maxOverdueDays };
}

export function aggregateHardwareAndMatrix(params: {
  assets: Asset[];
  softwareByAsset: Map<string, number>;
  openCriticalByAsset: Map<string, number>;
  openPairsByAsset: Map<string, number>;
  applicablePairsByAsset: Map<string, number>;
  compliantPairsByAsset: Map<string, number>;
  getShortOsName: (asset: Asset) => string;
  staleHours: number;
  nowMs: number;
}) {
  const {
    assets,
    softwareByAsset,
    openCriticalByAsset,
    openPairsByAsset,
    applicablePairsByAsset,
    compliantPairsByAsset,
    getShortOsName,
    staleHours,
    nowMs,
  } = params;

  const healthCounts = { Healthy: 0, Degraded: 0, Stale: 0, Unreachable: 0 };
  const freshnessCounts = { under24h: 0, days1to7: 0, days7to30: 0, over30d: 0, never: 0 };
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
    const ts = scanIso ? new Date(scanIso).getTime() : NaN;
    if (scanIso && !Number.isNaN(ts)) {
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
        if (!hs || hs === 'unknown' || hs === 'n/a') unknownHealthDisks++;
        else if (['healthy', 'ok', 'good', 'online'].includes(hs)) healthyDisks++;
        else unhealthyDisks++;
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

  return {
    healthCounts,
    freshnessCounts,
    lifecycleCounts,
    hardwareScannedCount,
    totalRamGb,
    totalAvailableRamGb,
    totalCores,
    totalDiskGb,
    usedDiskGb,
    totalPhysicalDisks,
    totalLogicalVolumes,
    healthyDisks,
    unhealthyDisks,
    unknownHealthDisks,
    maxVolumeUsedPct,
    maxVolumeLabel,
    virtualCount,
    physicalCount,
    lastScanAtIso,
    lastScanAtMs,
    highDiskVolumes,
    matrixRows,
    attentionAssets,
  };
}

export function buildCompositionBuckets(
  assets: Asset[],
  classifier: (asset: Asset) => string
): CompositionBucket[] {
  const counts = new Map<string, number>();
  for (const a of assets) {
    const k = classifier(a);
    counts.set(k, (counts.get(k) || 0) + 1);
  }
  const total = assets.length;
  return Array.from(counts.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([label, count]) => ({
      key: label,
      label,
      count,
      pct: total > 0 ? Math.round((count / total) * 100) : 0,
    }));
}

export function computeRingRolloutStats(params: {
  rings: DeploymentRing[];
  ringMembers: RingMember[];
  assets: Asset[];
  openCriticalByAsset: Map<string, number>;
  staleHours: number;
  nowMs: number;
}): RingRolloutStat[] {
  const { rings, ringMembers, assets, openCriticalByAsset, staleHours, nowMs } = params;
  return rings
    .slice()
    .sort((a, b) => a.order - b.order)
    .map((ring) => {
      const explicitIds = new Set(
        ringMembers.filter((m) => m.ringId === ring.id).map((m) => m.assetId)
      );
      const ringAssets = assets.filter((a) => a.ringId === ring.id || explicitIds.has(a.id));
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
}
