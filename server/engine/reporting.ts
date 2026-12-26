import type {
  AlertNotification,
  DashboardSummary,
  PatchPilotDatabase,
  UserAccount,
} from '../../shared/types/index.ts';
import { computeCompliancePercent, isPairVerifiedCompliant } from '../../shared/compliance.ts';
import { createLiveDatabase } from '../storage/seed.ts';
import {
  cleanupTenantPlatformEntries,
  getCurrentTenantId,
  getTenantDatabase,
  replaceTenantDatabase,
} from '../storage/index.ts';
import { appendAudit, isAssetReachableAndFresh } from './context.ts';

export function computeDashboardSummary(db: PatchPilotDatabase): DashboardSummary {
  const staleHours = db.settings.staleAssetHours || 72;
  const totalAssets = db.assets.length;
  const unreachableAssets = db.assets.filter((a) => a.connectorHealth === 'Unreachable').length;
  const staleAssets = db.assets.filter(
    (a) =>
      a.connectorHealth === 'Stale' ||
      (a.connectorHealth !== 'Unreachable' && !isAssetReachableAndFresh(a, staleHours))
  ).length;
  const reachableAssets = totalAssets - unreachableAssets - staleAssets;
  const eolAssets = db.assets.filter(
    (a) => a.supportStatus === 'End of Life' || a.supportStatus === 'End of Support Soon'
  ).length;

  const assetMap = new Map(db.assets.map((a) => [a.id, a]));
  const updateMap = new Map(db.updates.map((u) => [u.id, u]));

  let excludedPairs = 0;
  let applicableNonExcludedPairs = 0;
  let compliantPairs = 0;
  let missingCriticalCount = 0;
  let missingKevCount = 0;

  const severityStats = new Map<string, { compliant: number; nonCompliant: number; excluded: number }>();
  const siteStats = new Map<string, { compliant: number; total: number }>();
  const deptStats = new Map<string, { compliant: number; total: number }>();
  const typeStats = new Map<string, { compliant: number; total: number }>();
  const osStats = new Map<string, { compliant: number; total: number }>();

  const oldestCriticalList: DashboardSummary['oldestUnpatchedCritical'] = [];

  for (const au of db.assetUpdates) {
    const asset = assetMap.get(au.assetId);
    const upd = updateMap.get(au.updateId);
    if (!asset || !upd) continue;

    if (au.status === 'Not applicable') continue;

    const sevBucket = severityStats.get(upd.severity) ?? { compliant: 0, nonCompliant: 0, excluded: 0 };

    if (au.status === 'Excluded') {
      excludedPairs++;
      sevBucket.excluded++;
      severityStats.set(upd.severity, sevBucket);
      continue;
    }

    applicableNonExcludedPairs++;

    // Non-negotiable rule: Unreachable, stale, or unscanned devices CANNOT be counted as compliant.
    const isCompliant = isPairVerifiedCompliant(au, asset, staleHours);

    if (isCompliant) {
      compliantPairs++;
      sevBucket.compliant++;
    } else {
      sevBucket.nonCompliant++;
      if (upd.severity === 'Critical') {
        missingCriticalCount++;
        const ageDays = Math.max(
          0,
          Math.round((Date.now() - new Date(upd.releaseDate).getTime()) / 86400_000)
        );
        oldestCriticalList.push({
          assetUpdateId: au.id,
          assetId: asset.id,
          hostname: asset.hostname,
          site: asset.site,
          updateId: upd.id,
          externalId: upd.externalId,
          title: upd.title,
          knownExploited: upd.knownExploited,
          cvssScore: upd.cvssScore,
          releaseDate: upd.releaseDate,
          ageDays,
          status: au.status,
        });
      }
      if (upd.knownExploited) {
        missingKevCount++;
      }
    }
    severityStats.set(upd.severity, sevBucket);

    const addBucket = (map: Map<string, { compliant: number; total: number }>, key: string) => {
      const cur = map.get(key) ?? { compliant: 0, total: 0 };
      cur.total += 1;
      if (isCompliant) cur.compliant += 1;
      map.set(key, cur);
    };

    addBucket(siteStats, asset.site);
    addBucket(deptStats, asset.department);
    addBucket(typeStats, asset.assetType);
    const osShort = asset.osOrFirmwareVersion.split(' ').slice(0, 3).join(' ');
    addBucket(osStats, osShort);
  }

  const overallCompliancePercent = computeCompliancePercent(
    compliantPairs,
    applicableNonExcludedPairs,
    1
  );

  const toArray = (map: Map<string, { compliant: number; total: number }>) =>
    Array.from(map.entries())
      .map(([label, v]) => ({
        label,
        compliant: v.compliant,
        total: v.total,
        percent: v.total > 0 ? Math.round((v.compliant / v.total) * 100) : 0,
      }))
      .sort((a, b) => a.percent - b.percent);

  const severityOrder = ['Critical', 'Important', 'Moderate', 'Low'];
  const complianceBySeverity = severityOrder.map((sev) => {
    const v = severityStats.get(sev) ?? { compliant: 0, nonCompliant: 0, excluded: 0 };
    const total = v.compliant + v.nonCompliant;
    return {
      label: sev,
      compliant: v.compliant,
      nonCompliant: v.nonCompliant,
      excluded: v.excluded,
      percent: total > 0 ? Math.round((v.compliant / total) * 100) : 0,
    };
  });

  const failedDeployments = db.deployments.filter(
    (d) => d.status === 'Failed' || d.status === 'Partially Completed' || d.status === 'Paused'
  );
  const activeDeployments = db.deployments.filter(
    (d) => d.status === 'Running' || d.status === 'Queued'
  );

  oldestCriticalList.sort((a, b) => b.ageDays - a.ageDays || b.cvssScore - a.cvssScore);

  const todayDate = new Date().toISOString().slice(0, 10);
  const trend30Days = [...db.trendHistory];
  if (applicableNonExcludedPairs > 0) {
    const snap = {
      date: todayDate,
      compliancePercent: Math.round(overallCompliancePercent),
      compliantPairs,
      nonCompliantPairs: applicableNonExcludedPairs - compliantPairs,
      excludedPairs,
    };
    const lastIdx = trend30Days.length - 1;
    if (lastIdx >= 0 && trend30Days[lastIdx].date === todayDate) {
      trend30Days[lastIdx] = snap;
    } else {
      trend30Days.push(snap);
      if (trend30Days.length > 30) {
        trend30Days.splice(0, trend30Days.length - 30);
      }
    }
  }

  return {
    totalAssets,
    reachableAssets,
    unreachableAssets,
    staleAssets,
    eolAssets,
    overallCompliancePercent,
    applicableNonExcludedPairs,
    compliantPairs,
    excludedPairs,
    unverifiedOrMissingPairs: applicableNonExcludedPairs - compliantPairs,
    missingCriticalCount,
    missingKevCount,
    failedDeployments,
    activeDeployments,
    pendingApprovalsCount: db.approvals.filter((a) => a.status === 'Pending').length,
    upcomingWindowsCount: db.maintenanceWindows.filter((w) => w.active).length,
    complianceBySeverity,
    complianceBySite: toArray(siteStats),
    complianceByDepartment: toArray(deptStats),
    complianceByAssetType: toArray(typeStats),
    complianceByOs: toArray(osStats).slice(0, 8),
    oldestUnpatchedCritical: oldestCriticalList.slice(0, 12),
    trend30Days,
  };
}

/**
 * Persists today's org-wide compliance snapshot into db.trendHistory.
 * Call from state-changing routes (scans, feed syncs, deployments) — never from GET handlers.
 */
export function recordDailyTrendSnapshot(db: PatchPilotDatabase): void {
  const summary = computeDashboardSummary(db);
  if (summary.applicableNonExcludedPairs <= 0) return;
  db.trendHistory = summary.trend30Days.slice(-30);
}

export function computeAlerts(db: PatchPilotDatabase): AlertNotification[] {
  const ackMap = db.acknowledgedAlerts ?? {};
  const alerts: AlertNotification[] = [];
  const assetById = new Map(db.assets.map((a) => [a.id, a]));
  const deploymentById = new Map(db.deployments.map((d) => [d.id, d]));

  const withAck = (
    base: Omit<AlertNotification, 'acknowledged' | 'acknowledgedBy' | 'acknowledgedAt'>
  ): AlertNotification => {
    const ack = ackMap[base.id];
    return {
      ...base,
      acknowledged: Boolean(ack),
      acknowledgedBy: ack?.by,
      acknowledgedAt: ack?.at,
    };
  };

  if (db.settings.alertOnDeploymentFailure !== false) {
    for (const dep of db.deployments) {
      if (dep.status === 'Failed' || dep.status === 'Partially Completed' || dep.status === 'Paused') {
        const es = dep.executionSummary;
        const breakdown: string[] = [];
        if (es?.authFailedCount) breakdown.push(`${es.authFailedCount} Auth Failed`);
        if (es?.safetyFailedCount) breakdown.push(`${es.safetyFailedCount} Safety Failed`);
        if (es?.execFailedCount) breakdown.push(`${es.execFailedCount} Exec Failed`);
        if (es?.wakeTimeoutCount) breakdown.push(`${es.wakeTimeoutCount} Failed: Wake timeout`);
        if (es?.skippedExcludedCount) breakdown.push(`${es.skippedExcludedCount} Skipped (Excluded)`);
        const baseDetail = dep.pausedReason || dep.validationSummary;
        alerts.push(
          withAck({
            id: `alr-dep-${dep.id}`,
            severity: dep.status === 'Failed' ? 'Critical' : 'Warning',
            category: 'Deployment',
            title: `${dep.name} (${dep.status})`,
            detail: breakdown.length > 0 ? `${breakdown.join(' · ')} — ${baseDetail}` : baseDetail,
            timestamp: dep.completedAt || dep.createdAt,
            targetView: 'deployments',
            targetId: dep.id,
          })
        );
      }
    }
  }

  if (db.settings.alertOnKevMissing !== false) {
    const kevMissingCounts = new Map<string, number>();
    for (const au of db.assetUpdates) {
      if (au.status !== 'Compliant' && au.status !== 'Excluded' && au.status !== 'Not applicable') {
        kevMissingCounts.set(au.updateId, (kevMissingCounts.get(au.updateId) ?? 0) + 1);
      }
    }
    for (const u of db.updates) {
      if (!u.knownExploited) continue;
      const count = kevMissingCounts.get(u.id) ?? 0;
      if (count <= 0) continue;
      alerts.push(
        withAck({
          id: `alr-kev-${u.id}`,
          severity: 'Critical',
          category: 'Vulnerability',
          title: `KEV Unpatched: ${u.externalId} (${count} assets)`,
          detail: `${u.title} · CVEs: ${u.cves.join(', ')}`,
          timestamp: u.releaseDate,
          targetView: 'compliance',
          targetId: u.id,
        })
      );
    }
  }

  if (db.settings.alertOnStaleConnector !== false) {
    const nowMs = Date.now();
    const CONNECTOR_HEARTBEAT_STALE_MS = 15 * 60_000;
    for (const c of db.connectors) {
      const hbMs = Date.parse(c.lastHeartbeatAt);
      const isStaleHb =
        c.status === 'Online' && (!Number.isFinite(hbMs) || nowMs - hbMs > CONNECTOR_HEARTBEAT_STALE_MS);
      if (c.status !== 'Online' || isStaleHb) {
        const effectiveStatus = isStaleHb ? 'Stale Heartbeat' : c.status;
        alerts.push(
          withAck({
            id: `alr-conn-${c.id}`,
            severity: c.status === 'Offline' || isStaleHb ? 'Critical' : 'Warning',
            category: 'Connector',
            title: `Connector ${c.name} is ${effectiveStatus}`,
            detail: `Site ${c.site} · ${c.managedAssetCount} managed assets affected`,
            timestamp: c.lastHeartbeatAt,
            targetView: 'connectors',
            targetId: c.id,
          })
        );
      }
    }
    const unreachable = db.assets.filter(
      (a) => a.connectorHealth === 'Unreachable' || a.connectorHealth === 'Stale'
    );
    if (unreachable.length > 0) {
      alerts.push(
        withAck({
          id: `alr-unreachable-fleet`,
          severity: 'Warning',
          category: 'Connector',
          title: `${unreachable.length} Unreachable / Stale Assets`,
          detail: unreachable.map((a) => a.hostname).join(', '),
          timestamp: new Date().toISOString(),
          targetView: 'assets',
        })
      );
    }
  }

  for (const ap of db.approvals) {
    if (ap.status === 'Pending') {
      const dep = deploymentById.get(ap.deploymentId);
      alerts.push(
        withAck({
          id: `alr-apr-${ap.id}`,
          severity: ap.riskLevel === 'Critical Production' ? 'Critical' : 'Info',
          category: 'Approval',
          title: `Pending Approval: ${dep?.name || ap.id}`,
          detail: `${ap.decisions.length}/${ap.requiredApprovals} sign-offs (${ap.riskLevel})`,
          timestamp: ap.requestedAt,
          targetView: 'approvals',
          targetId: ap.id,
        })
      );
    }
  }

  for (const ex of db.exclusions) {
    if (ex.active) {
      const daysLeft = Math.round((new Date(ex.expiresAt).getTime() - Date.now()) / 86400_000);
      if (daysLeft <= 30) {
        const asset = assetById.get(ex.assetId);
        alerts.push(
          withAck({
            id: `alr-exc-${ex.id}`,
            severity: daysLeft <= 7 ? 'Warning' : 'Info',
            category: 'Exclusion',
            title: `Exclusion Expiring in ${daysLeft}d (${asset?.hostname ?? ex.assetId})`,
            detail: ex.reason,
            timestamp: ex.createdAt,
            targetView: 'compliance',
            targetId: ex.id,
          })
        );
      }
    }
  }

  for (const dep of db.deployments) {
    if (dep.status === 'Unsaved') {
      alerts.push(
        withAck({
          id: `alr-unsaved-${dep.id}`,
          severity: 'Critical',
          category: 'Storage',
          title: `Unsaved Deployment Result: ${dep.name}`,
          detail: dep.unsavedError || 'Device changes finished, but saving results failed. Use Retry Save (never re-run the change).',
          timestamp: dep.unsavedAt || dep.completedAt || dep.createdAt,
          targetView: 'deployments',
          targetId: dep.id,
        })
      );
    }
  }

  if (db.settings.feedStale) {
    const lastGood = db.settings.lastGoodFeedSyncAt
      ? new Date(db.settings.lastGoodFeedSyncAt).toLocaleString()
      : 'never';
    alerts.push(
      withAck({
        id: 'alr-feed-stale',
        severity: 'Warning',
        category: 'Vulnerability',
        title: 'Threat Feed Data Is Stale',
        detail: `Using last-good copy from ${lastGood}. ${db.settings.lastFeedSyncError || 'Retry feed sync when upstream feeds are reachable.'}`,
        timestamp: db.settings.lastFeedSyncAt || new Date().toISOString(),
        targetView: 'compliance',
      })
    );
  }

  for (const q of (db.quarantinedPatches ?? []).slice(0, 10)) {
    alerts.push(
      withAck({
        id: `alr-quar-${q.id}`,
        severity: q.terminalFailure ? 'Critical' : 'Warning',
        category: 'Storage',
        title: q.terminalFailure
          ? `Patch Download Failed: ${q.externalId}`
          : `Quarantined Patch: ${q.filename}`,
        detail: q.reason,
        timestamp: q.quarantinedAt,
        targetView: 'compliance',
        targetId: q.id,
      })
    );
  }

  return alerts;
}

export function sanitizeForExport(val: unknown): string {
  const s = String(val ?? '');
  // Neutralize spreadsheet formula injection and wrap cleanly in CSV quotes
  const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function resetDatabase(
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>
): PatchPilotDatabase {
  const tenantId = getCurrentTenantId();
  const existingDb = getTenantDatabase(tenantId);
  const preservedActor = existingDb.users.find((u) => u.id === actor.id && u.active) || null;
  const fresh = createLiveDatabase();

  // Keep the caller's active Administrator account so their session does not break after Clear All
  fresh.settings.orgName = existingDb.settings.orgName;
  fresh.users = existingDb.users.filter((u) => u.active).map((u) => ({ ...u }));
  if (preservedActor && !fresh.users.some((u) => u.id === preservedActor.id)) {
    fresh.users.push({ ...preservedActor });
  }

  appendAudit(
    fresh,
    actor,
    'DATABASE_CLEARED_AFTER_EXPORT',
    'Database',
    'global',
    'SeefPatchPulse Database',
    `${existingDb.assets.length} assets, ${existingDb.installedSoftware.length} software, ${existingDb.updates.length} updates, ${existingDb.auditLog.length} audit events`,
    'Cleared to fresh baseline',
    'Administrator executed Clear All after exporting full Excel backup.'
  );

  replaceTenantDatabase(tenantId, fresh);
  cleanupTenantPlatformEntries(
    tenantId,
    new Set(fresh.users.map((u) => u.id)),
    new Set(fresh.connectors.map((c) => c.id))
  );
  return fresh;
}
