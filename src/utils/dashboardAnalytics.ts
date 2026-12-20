import {
  computeCompliancePercent,
  isAssetReachableAndFresh,
  isPairVerifiedCompliant,
} from '../../shared/compliance.ts';
import {
  rankVulnerabilitiesByRisk,
  type RankedVulnerabilityRow,
} from '../../shared/risk.ts';
import type {
  ApprovalRequest,
  Asset,
  AssetUpdate,
  ConfigurationBackup,
  Connector,
  Deployment,
  DeploymentRing,
  DeploymentTarget,
  DomainScanJobRecord,
  InstalledSoftware,
  Job,
  MaintenanceWindow,
  RingMember,
  RiskSlaTargets,
  UpdateItem,
} from '../../shared/types.ts';
import { extractSubnetCidr } from './assetManagement.ts';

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

export interface FleetMatrixRow {
  asset: Asset;
  effectiveHealth: Asset['connectorHealth'];
  osLabel: string;
  cpuCores: number;
  ramGb: number;
  diskUsedPct: number | null;
  worstVolumePct: number | null;
  worstVolumeMount: string | null;
  diskTotalGb: number;
  softwareCount: number;
  openCriticalCount: number;
  openPairsCount: number;
  applicablePairsCount: number;
  compliantPairsCount: number;
  compliancePct: number | null;
  rebootPending: boolean;
  lastScanAgeHours: number | null;
  lastScanLabel: string;
}

export interface CompositionBucket {
  key: string;
  label: string;
  count: number;
  pct: number;
}

export interface RingRolloutStat {
  ringId: string;
  name: string;
  order: number;
  description: string;
  assetCount: number;
  healthyCount: number;
  openCriticalCount: number;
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

export interface OpenCriticalCveRow {
  assetUpdateId: string;
  assetId: string;
  hostname: string;
  site: string;
  updateId: string;
  externalId: string;
  title: string;
  knownExploited: boolean;
  knownRansomwareCampaign?: boolean;
  cvssScore: number;
  releaseDate: string;
  ageDays: number;
  status: AssetUpdate['status'];
}

export interface FirmwareDriftRow {
  key: string;
  vendor: string;
  model: string;
  assetType: Asset['assetType'];
  assetCount: number;
  distinctVersions: number;
  drifted: boolean;
  versions: Array<{ version: string; count: number }>;
  sampleAssetIds: string[];
}

export interface SubnetReachabilityRow {
  subnet: string;
  total: number;
  healthy: number;
  degraded: number;
  stale: number;
  unreachable: number;
  reachabilityPct: number;
}

export interface RebootRequiredHostRow {
  asset: Asset;
  effectiveHealth: Asset['connectorHealth'];
  count: number;
  items: string[];
}

export interface ConnectorHealthSummaryRow {
  connector: Connector;
  effectiveStatus: Connector['status'];
  heartbeatAgeLabel: string;
  heartbeatAgeMinutes: number | null;
  isStaleHeartbeat: boolean;
}

export const NETWORK_INFRA_ASSET_TYPES = new Set<Asset['assetType']>([
  'Network Switch',
  'Firewall',
  'Router',
  'Wireless AP',
  'Storage Array',
  'Hypervisor',
  'UPS',
  'Backup Appliance',
]);

const CRITICALITY_RANK: Record<Asset['criticality'], number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
};

const RISK_RANK: Record<ApprovalRequest['riskLevel'], number> = {
  'Critical Production': 0,
  'High-Risk': 1,
  Standard: 2,
};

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

export function formatCountdown(targetIso: string | null | undefined, nowMs: number = Date.now()): string {
  if (!targetIso) return 'Unscheduled';
  const targetMs = new Date(targetIso).getTime();
  if (!Number.isFinite(targetMs)) return 'Unscheduled';
  const diffMs = targetMs - nowMs;
  if (diffMs <= 0) {
    const overdueMins = Math.floor(Math.abs(diffMs) / 60_000);
    if (overdueMins < 60) return `Past due ${overdueMins}m`;
    const overdueHours = Math.floor(overdueMins / 60);
    if (overdueHours < 48) return `Past due ${overdueHours}h`;
    return `Past due ${Math.floor(overdueHours / 24)}d`;
  }
  const totalMins = Math.ceil(diffMs / 60_000);
  if (totalMins < 60) return `in ${totalMins}m`;
  const totalHours = Math.floor(totalMins / 60);
  const remMins = totalMins % 60;
  if (totalHours < 24) {
    return remMins > 0 ? `in ${totalHours}h ${remMins}m` : `in ${totalHours}h`;
  }
  const days = Math.floor(totalHours / 24);
  const remHours = totalHours % 24;
  return remHours > 0 ? `in ${days}d ${remHours}h` : `in ${days}d`;
}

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

export function getEffectiveAssetHealth(
  asset: Pick<Asset, 'connectorHealth' | 'lastCheckInAt'>,
  staleHours: number,
  nowMs: number = Date.now()
): Asset['connectorHealth'] {
  if (asset.connectorHealth === 'Unreachable') return 'Unreachable';
  if (
    asset.connectorHealth === 'Stale' ||
    !isAssetReachableAndFresh(asset, staleHours, nowMs)
  ) {
    return 'Stale';
  }
  return asset.connectorHealth;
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

  // ─── Network-Admin Capabilities ─────────────────────────────────────────────
  // 1. Connector Heartbeat & Job Queue Health (15-min heartbeat freshness SLA)
  const CONNECTOR_STALE_MS = 15 * 60_000;
  const connectorRows: ConnectorHealthSummaryRow[] = connectors
    .map((connector) => {
      const hbMs = new Date(connector.lastHeartbeatAt).getTime();
      const hasValidHb = Number.isFinite(hbMs);
      const ageMs = hasValidHb ? Math.max(0, nowMs - hbMs) : null;
      const heartbeatAgeMinutes = ageMs !== null ? Math.floor(ageMs / 60_000) : null;
      const isStaleHeartbeat = !hasValidHb || (ageMs !== null && ageMs > CONNECTOR_STALE_MS);
      const effectiveStatus: Connector['status'] =
        connector.status === 'Online' && isStaleHeartbeat ? 'Offline' : connector.status;
      const heartbeatAgeLabel =
        heartbeatAgeMinutes === null
          ? 'Never'
          : heartbeatAgeMinutes < 1
            ? '<1m ago'
            : heartbeatAgeMinutes < 60
              ? `${heartbeatAgeMinutes}m ago`
              : formatAgeFromHours(heartbeatAgeMinutes / 60);
      return {
        connector,
        effectiveStatus,
        heartbeatAgeLabel,
        heartbeatAgeMinutes,
        isStaleHeartbeat,
      };
    })
    .sort((a, b) => {
      const rank = { Offline: 0, Degraded: 1, Online: 2 };
      return rank[a.effectiveStatus] - rank[b.effectiveStatus] || a.connector.name.localeCompare(b.connector.name);
    });

  const connectorHealth = {
    total: connectorRows.length,
    online: connectorRows.filter((c) => c.effectiveStatus === 'Online').length,
    degraded: connectorRows.filter((c) => c.effectiveStatus === 'Degraded').length,
    offline: connectorRows.filter((c) => c.effectiveStatus === 'Offline').length,
    staleHeartbeats: connectorRows.filter((c) => c.connector.status === 'Online' && c.isStaleHeartbeat).length,
    rows: connectorRows,
  };

  let queuedJobs = 0;
  let runningJobs = 0;
  let stuckJobs = 0;
  let failedJobs = 0;
  for (const job of jobs) {
    const updMs = new Date(job.updatedAt || job.createdAt).getTime();
    const ageMs = Number.isFinite(updMs) ? Math.max(0, nowMs - updMs) : 0;
    const timeoutMs = Math.max((job.timeoutSeconds || 300) * 1000, 15 * 60_000);
    if (job.state === 'Queued') {
      queuedJobs++;
      if (ageMs > 30 * 60_000) stuckJobs++;
    } else if (job.state === 'Running') {
      runningJobs++;
      if (ageMs > timeoutMs) stuckJobs++;
    } else if (job.state === 'Failed' || job.state === 'Partially Completed' || job.state === 'Paused') {
      failedJobs++;
    }
  }
  const failedRollouts = deployments.filter(
    (d) => d.status === 'Failed' || d.status === 'Partially Completed' || d.status === 'Paused'
  );
  const activeDomainScans = domainScanJobs.filter((j) => j.status === 'Running').length;
  const failedDomainScans = domainScanJobs.filter((j) => j.status === 'Failed').length;
  const stuckDomainScans = domainScanJobs.filter((j) => {
    if (j.status !== 'Running') return false;
    const startMs = new Date(j.startedAt).getTime();
    return Number.isFinite(startMs) && nowMs - startMs > 15 * 60_000;
  }).length;
  stuckJobs += stuckDomainScans;

  const jobQueue = {
    queued: queuedJobs,
    running: runningJobs,
    active: queuedJobs + runningJobs,
    stuck: stuckJobs,
    failed: failedJobs,
    failedRollouts,
    activeDomainScans,
    failedDomainScans,
  };

  // 2. Backup Readiness Before Patching (7-day verified checksum window)
  const SEVEN_DAYS_MS = 7 * 86400_000;
  const validBackupAssetIds = new Set<string>();
  let totalRecentVerifiedBackups = 0;
  for (const b of configurationBackups) {
    if (b.status !== 'Verified') continue;
    if (!b.checksumSha256 || !b.checksumSha256.trim()) continue;
    const bMs = new Date(b.createdAt).getTime();
    if (!Number.isFinite(bMs) || bMs > nowMs + 60_000 || nowMs - bMs > SEVEN_DAYS_MS) continue;
    if (assetMap.has(b.assetId)) {
      totalRecentVerifiedBackups++;
      validBackupAssetIds.add(b.assetId);
    }
  }
  const backupEligibleAssets = assets.filter(
    (a) => a.criticality === 'Critical' || NETWORK_INFRA_ASSET_TYPES.has(a.assetType)
  );
  const backupMissingAssets = backupEligibleAssets
    .filter((a) => !validBackupAssetIds.has(a.id))
    .sort((a, b) => CRITICALITY_RANK[a.criticality] - CRITICALITY_RANK[b.criticality] || a.hostname.localeCompare(b.hostname));
  const backupCoveredCount = backupEligibleAssets.length - backupMissingAssets.length;
  const backupReadiness = {
    eligibleCount: backupEligibleAssets.length,
    coveredCount: backupCoveredCount,
    missingCount: backupMissingAssets.length,
    readinessPct:
      backupEligibleAssets.length > 0
        ? Math.round((backupCoveredCount / backupEligibleAssets.length) * 100)
        : null,
    missingAssets: backupMissingAssets,
    totalRecentVerifiedBackups,
  };

  // 3. Pending Approvals & Next Maintenance Window Countdown
  const pendingApprovals = approvals
    .filter((a) => a.status === 'Pending')
    .sort((a, b) => {
      const rDiff = RISK_RANK[a.riskLevel] - RISK_RANK[b.riskLevel];
      if (rDiff !== 0) return rDiff;
      return new Date(a.requestedAt).getTime() - new Date(b.requestedAt).getTime();
    });
  const criticalApprovalsCount = pendingApprovals.filter(
    (a) => a.riskLevel === 'Critical Production'
  ).length;

  const activeWindows = maintenanceWindows
    .filter((w) => w.active && w.nextRunAt)
    .map((w) => ({ window: w, ms: new Date(w.nextRunAt).getTime() }))
    .filter((x) => Number.isFinite(x.ms));
  const futureWindows = activeWindows.filter((x) => x.ms >= nowMs).sort((a, b) => a.ms - b.ms);
  const nextWinEntry =
    futureWindows[0] ?? activeWindows.sort((a, b) => b.ms - a.ms)[0] ?? null;
  const nextMaintenanceWindow = nextWinEntry
    ? {
        window: nextWinEntry.window,
        countdownLabel: formatCountdown(nextWinEntry.window.nextRunAt, nowMs),
        isPastDue: nextWinEntry.ms < nowMs,
      }
    : null;

  // 4. Firmware Version Drift Grouped by Vendor / Model
  const fwGroupMap = new Map<
    string,
    {
      vendor: string;
      model: string;
      assetType: Asset['assetType'];
      versionCounts: Map<string, number>;
      assetIds: string[];
    }
  >();
  let infraAssetCount = 0;
  for (const a of assets) {
    if (!NETWORK_INFRA_ASSET_TYPES.has(a.assetType)) continue;
    infraAssetCount++;
    const vendor = (a.manufacturer || 'Unknown').trim();
    const model = (a.model || 'Unknown').trim();
    const key = `${vendor.toLowerCase()}||${model.toLowerCase()}`;
    let grp = fwGroupMap.get(key);
    if (!grp) {
      grp = { vendor, model, assetType: a.assetType, versionCounts: new Map(), assetIds: [] };
      fwGroupMap.set(key, grp);
    }
    grp.assetIds.push(a.id);
    const ver = (a.osOrFirmwareVersion || '').trim();
    const verLabel = ver && ver.toLowerCase() !== 'unknown' ? ver : 'Unscanned';
    grp.versionCounts.set(verLabel, (grp.versionCounts.get(verLabel) || 0) + 1);
  }
  const firmwareDrift: FirmwareDriftRow[] = Array.from(fwGroupMap.entries())
    .map(([key, grp]) => {
      const versions = Array.from(grp.versionCounts.entries())
        .map(([version, count]) => ({ version, count }))
        .sort((a, b) => b.count - a.count || a.version.localeCompare(b.version));
      const distinctKnown = versions.filter((v) => v.version !== 'Unscanned').length;
      const distinctVersions = distinctKnown > 0 ? distinctKnown : versions.length;
      return {
        key,
        vendor: grp.vendor,
        model: grp.model,
        assetType: grp.assetType,
        assetCount: grp.assetIds.length,
        distinctVersions,
        drifted: distinctKnown > 1,
        versions,
        sampleAssetIds: grp.assetIds,
      };
    })
    .sort((a, b) => {
      if (a.drifted !== b.drifted) return a.drifted ? -1 : 1;
      if (b.distinctVersions !== a.distinctVersions) return b.distinctVersions - a.distinctVersions;
      return b.assetCount - a.assetCount;
    });
  const driftedGroupCount = firmwareDrift.filter((f) => f.drifted).length;

  // 5. Subnet / VLAN Reachability Breakdown (/24)
  const subnetMap = new Map<
    string,
    { total: number; healthy: number; degraded: number; stale: number; unreachable: number }
  >();
  for (const a of assets) {
    const subnet = extractSubnetCidr(a, 24);
    const effectiveHealth = getEffectiveAssetHealth(a, staleHours, nowMs);
    let rec = subnetMap.get(subnet);
    if (!rec) {
      rec = { total: 0, healthy: 0, degraded: 0, stale: 0, unreachable: 0 };
      subnetMap.set(subnet, rec);
    }
    rec.total++;
    if (effectiveHealth === 'Healthy') rec.healthy++;
    else if (effectiveHealth === 'Degraded') rec.degraded++;
    else if (effectiveHealth === 'Stale') rec.stale++;
    else rec.unreachable++;
  }
  const subnetReachability: SubnetReachabilityRow[] = Array.from(subnetMap.entries())
    .map(([subnet, r]) => ({
      subnet,
      ...r,
      reachabilityPct: r.total > 0 ? Math.round((r.healthy / r.total) * 100) : 0,
    }))
    .sort((a, b) => a.reachabilityPct - b.reachabilityPct || b.total - a.total || a.subnet.localeCompare(b.subnet));

  // 6. Reboot-Required Hosts Queue (from AssetUpdates + DeploymentTargets)
  const rebootMap = new Map<string, { asset: Asset; items: Set<string> }>();
  const depMap = new Map(deployments.map((d) => [d.id, d]));
  for (const au of scopedPairs) {
    if (au.status !== 'Reboot required') continue;
    const asset = assetMap.get(au.assetId);
    if (!asset) continue;
    let rec = rebootMap.get(asset.id);
    if (!rec) {
      rec = { asset, items: new Set() };
      rebootMap.set(asset.id, rec);
    }
    const upd = updateMap.get(au.updateId);
    rec.items.add(upd?.externalId || au.updateId);
  }
  for (const dt of deploymentTargets) {
    if (dt.status !== 'Reboot Required') continue;
    const asset = assetMap.get(dt.assetId);
    if (!asset) continue;
    let rec = rebootMap.get(asset.id);
    if (!rec) {
      rec = { asset, items: new Set() };
      rebootMap.set(asset.id, rec);
    }
    const dep = depMap.get(dt.deploymentId);
    rec.items.add(dep?.name || dt.deploymentId);
  }
  const rebootRequiredHosts: RebootRequiredHostRow[] = Array.from(rebootMap.values())
    .map(({ asset, items }) => ({
      asset,
      effectiveHealth: getEffectiveAssetHealth(asset, staleHours, nowMs),
      count: items.size,
      items: Array.from(items).slice(0, 5),
    }))
    .sort(
      (a, b) =>
        CRITICALITY_RANK[a.asset.criticality] - CRITICALITY_RANK[b.asset.criticality] ||
        b.count - a.count ||
        a.asset.hostname.localeCompare(b.asset.hostname)
    );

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
    activeMaintenanceWindowsCount: activeWindows.length,
    firmwareDrift,
    driftedGroupCount,
    infraAssetCount,
    subnetReachability,
    rebootRequiredHosts,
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
    'Worst Volume (%)',
    'Worst Volume Mount',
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
        r.worstVolumePct !== null ? r.worstVolumePct : '',
        r.worstVolumeMount || '',
        r.softwareCount,
        r.openCriticalCount,
        r.effectiveHealth,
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
