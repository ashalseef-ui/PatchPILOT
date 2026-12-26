import type { Asset, Deployment, UpdateItem } from '../../../../shared/types/index.ts';
import type { WorkspacePayload } from '../../../api.ts';
import type { computeDashboardAnalytics } from '../../../utils/dashboardAnalytics.ts';

type DashboardAnalytics = ReturnType<typeof computeDashboardAnalytics>;

export type WorkspaceViewMode =
  | 'classic'
  | 'bento-hub'
  | 'split-inspector'
  | 'action-deck'
  | 'fleet-map'
  | 'swiss-editorial';

export type DeviceVisualState = 'healthy' | 'ready' | 'reboot' | 'login-failed';

export interface WorkspaceDeviceSummary {
  asset: Asset;
  state: DeviceVisualState;
  loginFailed: boolean;
  rebootPending: boolean;
  openCount: number;
  openCriticalCount: number;
  openExploitedCount: number;
  pendingUpdatesCount: number;
  topKbLabel: string;
  openUpdates: Array<{
    update: UpdateItem;
    status: string;
    phase: 'Firmware' | 'Driver' | 'OS Security' | 'App';
  }>;
  worstDiskPct: number | null;
  ramUsedPct: number | null;
  compliancePct: number | null;
  lastScanLabel: string;
}

export interface PhasedStageMetric {
  id: string;
  number: string;
  label: string;
  detail: string;
  count: number;
  tone: 'red' | 'amber' | 'accent' | 'emerald' | 'muted';
  targetView: 'credentials' | 'updates' | 'deployments' | 'assets';
  pctDone: number;
}

export interface SiteClusterGroup {
  site: string;
  devices: WorkspaceDeviceSummary[];
  healthyCount: number;
  attentionCount: number;
}

export interface LiveFleetOverviewStats {
  totalAssets: number;
  compliancePct: number;
  trendDelta: number | null;
  healthyCount: number;
  readyCount: number;
  rebootCount: number;
  failedLoginCount: number;
  failedDeployments: Deployment[];
  devices: WorkspaceDeviceSummary[];
  siteClusters: SiteClusterGroup[];
  stages: PhasedStageMetric[];
  nextStage: PhasedStageMetric | null;
}

const OPEN_STATUSES = new Set(['Pending', 'Approved', 'Scheduled', 'Reboot required', 'Failed']);

function classifyPhase(update: UpdateItem): 'Firmware' | 'Driver' | 'OS Security' | 'App' {
  const hay = `${update.category || ''} ${update.title} ${update.externalId}`.toLowerCase();
  if (hay.includes('bios') || hay.includes('firmware') || hay.includes('uefi')) return 'Firmware';
  if (hay.includes('driver') || hay.includes('chipset') || hay.includes('wi-fi') || hay.includes('nvidia') || hay.includes('intel')) return 'Driver';
  if (
    hay.includes('cumulative') ||
    hay.includes('servicing stack') ||
    hay.includes('windows') ||
    hay.includes('security update') ||
    hay.startsWith('kb') ||
    update.externalId.toUpperCase().startsWith('KB')
  ) {
    return 'OS Security';
  }
  return 'App';
}

function formatShortAge(iso: string | null): string {
  if (!iso) return 'Never scanned';
  const diffMs = Date.now() - Date.parse(iso);
  if (!Number.isFinite(diffMs) || diffMs < 0) return 'Just now';
  const mins = Math.floor(diffMs / 60000);
  if (mins < 1) return 'Just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

export function getDeviceStateMeta(state: DeviceVisualState): {
  label: string;
  color: string;
  bgSoft: string;
} {
  switch (state) {
    case 'healthy':
      return { label: 'Up to date', color: '#10b981', bgSoft: 'rgba(16, 185, 129, 0.14)' };
    case 'ready':
      return { label: 'Ready to patch', color: 'var(--nw-accent)', bgSoft: 'var(--nw-accent-soft)' };
    case 'reboot':
      return { label: 'Reboot pending', color: '#f59e0b', bgSoft: 'rgba(245, 158, 11, 0.14)' };
    case 'login-failed':
      return { label: 'Login failed', color: '#ef4444', bgSoft: 'rgba(239, 68, 68, 0.14)' };
  }
}

export function getRecommendedViewForPreset(presetId: string): WorkspaceViewMode {
  switch (presetId) {
    case 'bento-aurora':
    case 'spotlight-console':
      return 'bento-hub';
    case 'obsidian-emerald':
      return 'split-inspector';
    case 'action-daylight':
      return 'action-deck';
    case 'spatial-glass':
      return 'fleet-map';
    case 'swiss-editorial':
      return 'swiss-editorial';
    default:
      return 'classic';
  }
}

export function buildLiveFleetStats(
  workspace: WorkspacePayload,
  analytics: DashboardAnalytics,
  scopedAssets: Asset[]
): LiveFleetOverviewStats {
  const updateMap = new Map(workspace.updates.map((u) => [u.id, u]));
  const matrixMap = new Map(analytics.matrixRows.map((r) => [r.asset.id, r]));

  const openByAsset = new Map<
    string,
    Array<{ update: UpdateItem; status: string; phase: 'Firmware' | 'Driver' | 'OS Security' | 'App' }>
  >();

  let firmwareOpen = 0;
  let driverOpen = 0;
  let osOpen = 0;
  let appOpen = 0;

  for (const au of workspace.assetUpdates) {
    if (!OPEN_STATUSES.has(au.status)) continue;
    const upd = updateMap.get(au.updateId);
    if (!upd) continue;
    const phase = classifyPhase(upd);
    const list = openByAsset.get(au.assetId) ?? [];
    list.push({ update: upd, status: au.status, phase });
    openByAsset.set(au.assetId, list);
  }

  const devices: WorkspaceDeviceSummary[] = scopedAssets.map((asset) => {
    const row = matrixMap.get(asset.id);
    const openUpdates = (openByAsset.get(asset.id) ?? []).sort((a, b) => {
      const rank = (s: string) => (s === 'Critical' ? 0 : s === 'High' || s === 'Important' ? 1 : 2);
      return rank(a.update.severity) - rank(b.update.severity);
    });

    for (const item of openUpdates) {
      if (item.phase === 'Firmware') firmwareOpen++;
      else if (item.phase === 'Driver') driverOpen++;
      else if (item.phase === 'OS Security') osOpen++;
      else appOpen++;
    }

    const pendingUpdatesCount = asset.pendingUpdates?.length ?? 0;
    const openCount = openUpdates.length + (openUpdates.length === 0 ? pendingUpdatesCount : 0);
    const openCriticalCount = openUpdates.filter((o) => o.update.severity === 'Critical').length;
    const openExploitedCount = openUpdates.filter(
      (o) => o.update.knownExploited || o.update.knownRansomwareCampaign
    ).length;

    const loginFailed =
      asset.connectorHealth === 'Unreachable' ||
      Boolean(asset.discoveryError && asset.discoveryError.trim().length > 0);
    const rebootPending = Boolean(
      asset.pendingUpdatesRebootPending || openUpdates.some((o) => o.status === 'Reboot required')
    );

    const state: DeviceVisualState = loginFailed
      ? 'login-failed'
      : rebootPending
        ? 'reboot'
        : openCount > 0
          ? 'ready'
          : 'healthy';

    let ramUsedPct: number | null = null;
    if (
      asset.hardware &&
      asset.hardware.ramTotalGb > 0 &&
      typeof asset.hardware.ramAvailableGb === 'number'
    ) {
      ramUsedPct = Math.round(
        Math.max(
          0,
          Math.min(
            100,
            ((asset.hardware.ramTotalGb - asset.hardware.ramAvailableGb) /
              asset.hardware.ramTotalGb) *
              100
          )
        )
      );
    }

    const topKbLabel =
      openUpdates[0]?.update.externalId ||
      asset.pendingUpdates?.[0]?.kbId ||
      asset.pendingUpdates?.[0]?.title ||
      '—';

    return {
      asset,
      state,
      loginFailed,
      rebootPending,
      openCount,
      openCriticalCount,
      openExploitedCount,
      pendingUpdatesCount,
      topKbLabel,
      openUpdates,
      worstDiskPct: row?.worstVolumePct ?? null,
      ramUsedPct,
      compliancePct: row?.compliancePct ?? null,
      lastScanLabel: formatShortAge(asset.lastScanAt || asset.lastCheckInAt),
    };
  });

  // Sort most urgent first
  const stateRank: Record<DeviceVisualState, number> = {
    'login-failed': 0,
    ready: 1,
    reboot: 2,
    healthy: 3,
  };
  devices.sort(
    (a, b) =>
      stateRank[a.state] - stateRank[b.state] ||
      b.openCriticalCount - a.openCriticalCount ||
      b.openCount - a.openCount ||
      a.asset.hostname.localeCompare(b.asset.hostname)
  );

  const healthyCount = devices.filter((d) => d.state === 'healthy').length;
  const readyCount = devices.filter((d) => d.state === 'ready').length;
  const rebootCount = devices.filter((d) => d.state === 'reboot').length;
  const failedLoginCount = devices.filter((d) => d.state === 'login-failed').length;

  const compliancePct =
    workspace.summary.applicableNonExcludedPairs > 0
      ? Math.round(workspace.summary.overallCompliancePercent)
      : devices.length > 0
        ? Math.round((healthyCount / devices.length) * 100)
        : 100;

  let trendDelta: number | null = null;
  const trend = workspace.summary.trend30Days;
  if (trend.length >= 2) {
    const latest = trend[trend.length - 1];
    const base = trend[Math.max(0, trend.length - 8)];
    trendDelta = Number((latest.compliancePercent - base.compliancePercent).toFixed(1));
  }

  // Group into real site clusters
  const siteMap = new Map<string, WorkspaceDeviceSummary[]>();
  for (const d of devices) {
    const key = d.asset.site?.trim() || 'Default Site';
    const arr = siteMap.get(key) ?? [];
    arr.push(d);
    siteMap.set(key, arr);
  }
  const siteClusters: SiteClusterGroup[] = Array.from(siteMap.entries())
    .sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]))
    .map(([site, list]) => ({
      site,
      devices: list,
      healthyCount: list.filter((x) => x.state === 'healthy').length,
      attentionCount: list.filter((x) => x.state !== 'healthy').length,
    }));

  const failedDeployments = workspace.deployments.filter(
    (d) => d.status === 'Failed' || d.status === 'Partially Completed'
  );

  const totalOpenPhases = Math.max(1, firmwareOpen + driverOpen + osOpen + appOpen);
  const stages: PhasedStageMetric[] = [
    {
      id: 'logins',
      number: '01',
      label: 'Logins',
      detail: failedLoginCount > 0 ? `${failedLoginCount} failed` : 'All ok',
      count: failedLoginCount,
      tone: failedLoginCount > 0 ? 'red' : 'emerald',
      targetView: 'credentials',
      pctDone: devices.length > 0 ? Math.round(((devices.length - failedLoginCount) / devices.length) * 100) : 100,
    },
    {
      id: 'firmware',
      number: '02',
      label: 'Firmware',
      detail: firmwareOpen > 0 ? `${firmwareOpen} open` : 'Done',
      count: firmwareOpen,
      tone: firmwareOpen > 0 ? 'accent' : 'emerald',
      targetView: 'updates',
      pctDone: firmwareOpen === 0 ? 100 : Math.max(15, 100 - Math.round((firmwareOpen / totalOpenPhases) * 100)),
    },
    {
      id: 'drivers',
      number: '03',
      label: 'Drivers',
      detail: driverOpen > 0 ? `${driverOpen} open` : 'Done',
      count: driverOpen,
      tone: driverOpen > 0 ? 'accent' : 'emerald',
      targetView: 'updates',
      pctDone: driverOpen === 0 ? 100 : Math.max(15, 100 - Math.round((driverOpen / totalOpenPhases) * 100)),
    },
    {
      id: 'os-kbs',
      number: '04',
      label: 'OS KBs',
      detail: osOpen > 0 ? `${osOpen} open` : 'Done',
      count: osOpen,
      tone: osOpen > 0 ? 'accent' : 'emerald',
      targetView: 'updates',
      pctDone: osOpen === 0 ? 100 : Math.max(15, 100 - Math.round((osOpen / totalOpenPhases) * 100)),
    },
    {
      id: 'verify',
      number: '05',
      label: 'Verify',
      detail:
        rebootCount + failedDeployments.length > 0
          ? `${rebootCount + failedDeployments.length} pending`
          : 'Clear',
      count: rebootCount + failedDeployments.length,
      tone: rebootCount + failedDeployments.length > 0 ? 'amber' : 'emerald',
      targetView: 'deployments',
      pctDone: rebootCount + failedDeployments.length === 0 ? 100 : 50,
    },
  ];

  const nextStage = stages.find((s) => s.count > 0) ?? null;

  return {
    totalAssets: devices.length,
    compliancePct,
    trendDelta,
    healthyCount,
    readyCount,
    rebootCount,
    failedLoginCount,
    failedDeployments,
    devices,
    siteClusters,
    stages,
    nextStage,
  };
}
