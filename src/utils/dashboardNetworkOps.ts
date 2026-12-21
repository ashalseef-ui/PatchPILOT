import { isAssetReachableAndFresh } from '../../shared/compliance.ts';
import { extractSubnetCidr } from './assetManagement.ts';
import { downloadCsvRows } from './download.ts';
import type {
  ApprovalRequest,
  Asset,
  AssetUpdate,
  ConfigurationBackup,
  Connector,
  Deployment,
  DeploymentTarget,
  DomainScanJobRecord,
  Job,
  MaintenanceWindow,
  UpdateItem,
} from '../../shared/types.ts';

export interface DashboardScopeFilters { site: string; groupTag: string; environment: string; assetType: string; criticality: string; }
export interface DashboardFilterOptions { sites: string[]; groups: string[]; environments: string[]; assetTypes: string[]; criticalities: string[]; }
export interface FleetMatrixRow {
  asset: Asset; effectiveHealth: Asset['connectorHealth']; osLabel: string; cpuCores: number; ramGb: number;
  diskUsedPct: number | null; worstVolumePct: number | null; worstVolumeMount: string | null; diskTotalGb: number;
  softwareCount: number; openCriticalCount: number; openPairsCount: number; applicablePairsCount: number;
  compliantPairsCount: number; compliancePct: number | null; rebootPending: boolean; lastScanAgeHours: number | null; lastScanLabel: string;
}
export interface CompositionBucket { key: string; label: string; count: number; pct: number; }
export interface RingRolloutStat { ringId: string; name: string; order: number; description: string; assetCount: number; healthyCount: number; openCriticalCount: number; }
export interface HighDiskVolumeRow { asset: Asset; mount: string; label?: string; usedPct: number; usedGb: number; totalGb: number; }
export interface SeverityExposureRow { severity: 'Critical' | 'Important' | 'Moderate' | 'Low'; compliant: number; open: number; excluded: number; total: number; }
export interface OpenCriticalCveRow {
  assetUpdateId: string; assetId: string; hostname: string; site: string; updateId: string; externalId: string;
  title: string; knownExploited: boolean; knownRansomwareCampaign?: boolean; cvssScore: number; releaseDate: string; ageDays: number; status: AssetUpdate['status'];
}

export const NETWORK_INFRA_ASSET_TYPES = new Set<Asset['assetType']>([
  'Network Switch', 'Firewall', 'Router', 'Wireless AP', 'Storage Array', 'Hypervisor', 'UPS', 'Backup Appliance',
]);

export function formatCapacityGb(gb: number): string {
  if (gb >= 1024) return `${(gb / 1024).toFixed(2)} TB`;
  if (gb >= 100) return `${Math.round(gb)} GB`;
  return gb > 0 ? `${gb.toFixed(1)} GB` : '0 GB';
}

export function formatAgeFromHours(hours: number | null): string {
  if (hours === null || !Number.isFinite(hours)) return 'Never';
  if (hours < 1) return '<1h ago';
  if (hours < 24) return `${Math.floor(hours)}h ago`;
  const days = Math.floor(hours / 24);
  return days < 60 ? `${days}d ago` : `${Math.floor(days / 30)}mo ago`;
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
    return overdueHours < 48 ? `Past due ${overdueHours}h` : `Past due ${Math.floor(overdueHours / 24)}d`;
  }
  const totalMins = Math.ceil(diffMs / 60_000);
  if (totalMins < 60) return `in ${totalMins}m`;
  const totalHours = Math.floor(totalMins / 60);
  const remMins = totalMins % 60;
  if (totalHours < 24) return remMins > 0 ? `in ${totalHours}h ${remMins}m` : `in ${totalHours}h`;
  const days = Math.floor(totalHours / 24);
  const remHours = totalHours % 24;
  return remHours > 0 ? `in ${days}d ${remHours}h` : `in ${days}d`;
}

export function getEffectiveAssetHealth(
  asset: Pick<Asset, 'connectorHealth' | 'lastCheckInAt'>,
  staleHours: number,
  nowMs: number = Date.now()
): Asset['connectorHealth'] {
  if (asset.connectorHealth === 'Unreachable') return 'Unreachable';
  if (asset.connectorHealth === 'Stale' || !isAssetReachableAndFresh(asset, staleHours, nowMs)) return 'Stale';
  return asset.connectorHealth;
}

export function downloadDashboardSnapshotCsv(rows: FleetMatrixRow[]): void {
  const headers = [
    'Hostname', 'IP Addresses', 'Asset Type', 'Group', 'Site', 'Environment', 'Criticality',
    'OS / Version', 'OS Build', 'CPU Cores', 'RAM (GB)', 'Storage Total (GB)', 'Storage Used (%)',
    'Worst Volume (%)', 'Worst Volume Mount', 'Software Items', 'Open Critical CVEs', 'Health Status', 'Support Lifecycle', 'Last Scan',
  ];
  downloadCsvRows(
    headers,
    rows.map((r) => [
      r.asset.hostname, r.asset.ipAddresses.join('; '), r.asset.assetType, r.asset.groupTag || 'Ungrouped',
      r.asset.site, r.asset.environment, r.asset.criticality, r.osLabel, r.asset.hardware?.osBuild || '',
      r.cpuCores || '', r.ramGb ? r.ramGb.toFixed(1) : '', r.diskTotalGb ? r.diskTotalGb.toFixed(1) : '',
      r.diskUsedPct !== null ? r.diskUsedPct : '', r.worstVolumePct !== null ? r.worstVolumePct : '',
      r.worstVolumeMount || '', r.softwareCount, r.openCriticalCount, r.effectiveHealth,
      r.asset.supportStatus, r.asset.lastScanAt || r.asset.lastDiscoveryAt || 'Never',
    ]),
    `patchpilot-dashboard-snapshot-${new Date().toISOString().slice(0, 10)}.csv`,
    { lineEnding: '\r\n', alwaysQuote: true }
  );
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

const CRITICALITY_RANK: Record<Asset['criticality'], number> = { Critical: 0, High: 1, Medium: 2, Low: 3 };
const RISK_RANK: Record<ApprovalRequest['riskLevel'], number> = {
  'Critical Production': 0,
  'High-Risk': 1,
  Standard: 2,
};

export function computeNetworkOpsMetrics(params: {
  assets: Asset[];
  assetMap: Map<string, Asset>;
  scopedPairs: AssetUpdate[];
  updateMap: Map<string, UpdateItem>;
  connectors: Connector[];
  jobs: Job[];
  deployments: Deployment[];
  deploymentTargets: DeploymentTarget[];
  configurationBackups: ConfigurationBackup[];
  approvals: ApprovalRequest[];
  maintenanceWindows: MaintenanceWindow[];
  domainScanJobs: Array<Pick<DomainScanJobRecord, 'id' | 'status' | 'startedAt' | 'completedAt'>>;
  staleHours: number;
  nowMs: number;
}) {
  const {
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
  } = params;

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
      return { connector, effectiveStatus, heartbeatAgeLabel, heartbeatAgeMinutes, isStaleHeartbeat };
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
  stuckJobs += domainScanJobs.filter((j) => {
    if (j.status !== 'Running') return false;
    const startMs = new Date(j.startedAt).getTime();
    return Number.isFinite(startMs) && nowMs - startMs > 15 * 60_000;
  }).length;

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

  const SEVEN_DAYS_MS = 7 * 86400_000;
  const validBackupAssetIds = new Set<string>();
  let totalRecentVerifiedBackups = 0;
  for (const b of configurationBackups) {
    if (b.status !== 'Verified' || !b.checksumSha256?.trim()) continue;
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
    readinessPct: backupEligibleAssets.length > 0 ? Math.round((backupCoveredCount / backupEligibleAssets.length) * 100) : null,
    missingAssets: backupMissingAssets,
    totalRecentVerifiedBackups,
  };

  const pendingApprovals = approvals
    .filter((a) => a.status === 'Pending')
    .sort((a, b) => RISK_RANK[a.riskLevel] - RISK_RANK[b.riskLevel] || new Date(a.requestedAt).getTime() - new Date(b.requestedAt).getTime());
  const criticalApprovalsCount = pendingApprovals.filter((a) => a.riskLevel === 'Critical Production').length;

  const activeWindows = maintenanceWindows
    .filter((w) => w.active && w.nextRunAt)
    .map((w) => ({ window: w, ms: new Date(w.nextRunAt).getTime() }))
    .filter((x) => Number.isFinite(x.ms));
  const nextWinEntry =
    activeWindows.filter((x) => x.ms >= nowMs).sort((a, b) => a.ms - b.ms)[0] ??
    activeWindows.sort((a, b) => b.ms - a.ms)[0] ??
    null;
  const nextMaintenanceWindow = nextWinEntry
    ? { window: nextWinEntry.window, countdownLabel: formatCountdown(nextWinEntry.window.nextRunAt, nowMs), isPastDue: nextWinEntry.ms < nowMs }
    : null;

  const fwGroupMap = new Map<string, { vendor: string; model: string; assetType: Asset['assetType']; versionCounts: Map<string, number>; assetIds: string[] }>();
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
      return {
        key,
        vendor: grp.vendor,
        model: grp.model,
        assetType: grp.assetType,
        assetCount: grp.assetIds.length,
        distinctVersions: distinctKnown > 0 ? distinctKnown : versions.length,
        drifted: distinctKnown > 1,
        versions,
        sampleAssetIds: grp.assetIds,
      };
    })
    .sort((a, b) => Number(b.drifted) - Number(a.drifted) || b.distinctVersions - a.distinctVersions || b.assetCount - a.assetCount);

  const subnetMap = new Map<string, { total: number; healthy: number; degraded: number; stale: number; unreachable: number }>();
  for (const a of assets) {
    const subnet = extractSubnetCidr(a, 24);
    const effectiveHealth = getEffectiveAssetHealth(a, staleHours, nowMs);
    const rec = subnetMap.get(subnet) || { total: 0, healthy: 0, degraded: 0, stale: 0, unreachable: 0 };
    rec.total++;
    if (effectiveHealth === 'Healthy') rec.healthy++;
    else if (effectiveHealth === 'Degraded') rec.degraded++;
    else if (effectiveHealth === 'Stale') rec.stale++;
    else rec.unreachable++;
    subnetMap.set(subnet, rec);
  }
  const subnetReachability: SubnetReachabilityRow[] = Array.from(subnetMap.entries())
    .map(([subnet, r]) => ({ subnet, ...r, reachabilityPct: r.total > 0 ? Math.round((r.healthy / r.total) * 100) : 0 }))
    .sort((a, b) => a.reachabilityPct - b.reachabilityPct || b.total - a.total || a.subnet.localeCompare(b.subnet));

  const rebootMap = new Map<string, { asset: Asset; items: Set<string> }>();
  const depMap = new Map(deployments.map((d) => [d.id, d]));
  const addRebootItem = (assetId: string, label: string) => {
    const asset = assetMap.get(assetId);
    if (!asset) return;
    let rec = rebootMap.get(asset.id);
    if (!rec) {
      rec = { asset, items: new Set() };
      rebootMap.set(asset.id, rec);
    }
    rec.items.add(label);
  };
  for (const au of scopedPairs) {
    if (au.status === 'Reboot required') addRebootItem(au.assetId, updateMap.get(au.updateId)?.externalId || au.updateId);
  }
  for (const dt of deploymentTargets) {
    if (dt.status === 'Reboot Required') addRebootItem(dt.assetId, depMap.get(dt.deploymentId)?.name || dt.deploymentId);
  }
  const rebootRequiredHosts: RebootRequiredHostRow[] = Array.from(rebootMap.values())
    .map(({ asset, items }) => ({
      asset,
      effectiveHealth: getEffectiveAssetHealth(asset, staleHours, nowMs),
      count: items.size,
      items: Array.from(items).slice(0, 5),
    }))
    .sort((a, b) => CRITICALITY_RANK[a.asset.criticality] - CRITICALITY_RANK[b.asset.criticality] || b.count - a.count || a.asset.hostname.localeCompare(b.asset.hostname));

  return {
    connectorHealth,
    jobQueue,
    backupReadiness,
    pendingApprovals,
    criticalApprovalsCount,
    nextMaintenanceWindow,
    activeMaintenanceWindowsCount: activeWindows.length,
    firmwareDrift,
    driftedGroupCount: firmwareDrift.filter((f) => f.drifted).length,
    infraAssetCount,
    subnetReachability,
    rebootMap,
    rebootRequiredHosts,
    failedRollouts,
  };
}
