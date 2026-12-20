import crypto from 'node:crypto';
import type {
  AlertNotification,
  ApprovalRequest,
  Asset,
  AssetUpdateStatus,
  AuditEvent,
  DashboardSummary,
  Deployment,
  DeploymentTarget,
  MaintenanceWindow,
  PatchPilotDatabase,
  PromotionGateReport,
  SoftwareSourceCategory,
  UninstallJob,
  UninstallTargetResult,
  UserAccount,
} from '../shared/types.ts';
import {
  computeCompliancePercent,
  isAssetReachableAndFresh as sharedIsAssetReachableAndFresh,
  isPairVerifiedCompliant,
} from '../shared/compliance.ts';
import { validateMaintenanceWindowEligibility } from '../shared/maintenance.ts';
import {
  getProtectedPackageReason,
  getUninstallCommandPreview,
  isSafeUninstallPackageName,
} from '../shared/uninstall.ts';
import { isLocalHostAsset, resolveAdapterForAsset } from './adapters.ts';
import { assessAllAssetsAgainstUpdates } from './feeds.ts';
import { findVerifiedStagedPatchForUpdate } from './patchRepo.ts';
import { createLiveDatabase } from './seed.ts';
import {
  cleanupTenantPlatformEntries,
  getCurrentTenantId,
  getTenantDatabase,
  persistTenantDatabase,
  replaceTenantDatabase,
} from './storage.ts';

export function getDatabase(): PatchPilotDatabase {
  return getTenantDatabase(getCurrentTenantId());
}

export function persistDatabase(): void {
  persistTenantDatabase(getCurrentTenantId());
}

export function appendAudit(
  db: PatchPilotDatabase,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  action: string,
  targetType: string,
  targetId: string,
  targetLabel: string,
  previousValue: string,
  newValue: string,
  reason: string,
  correlationId?: string
): AuditEvent {
  const evt: AuditEvent = {
    id: `aud-${crypto.randomUUID().slice(0, 8)}`,
    timestamp: new Date().toISOString(),
    actorUserId: actor.id,
    actorName: actor.name,
    actorRole: actor.role,
    action,
    targetType,
    targetId,
    targetLabel,
    previousValue,
    newValue,
    reason,
    correlationId: correlationId || `corr-${crypto.randomUUID().slice(0, 8)}`,
  };
  db.auditLog.unshift(evt);
  return evt;
}

export function isAssetReachableAndFresh(asset: Asset, staleHours: number): boolean {
  return sharedIsAssetReachableAndFresh(asset, staleHours);
}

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

export function hasRecentVerifiedBackup(db: PatchPilotDatabase, assetId: string): boolean {
  const sevenDaysAgo = Date.now() - 7 * 86400_000;
  return db.configurationBackups.some(
    (b) =>
      b.assetId === assetId &&
      b.status === 'Verified' &&
      new Date(b.createdAt).getTime() >= sevenDaysAgo
  );
}

export function evaluatePromotionGate(
  db: PatchPilotDatabase,
  updateId: string,
  fromRingId: string,
  toRingId: string
): PromotionGateReport {
  const update = db.updates.find((u) => u.id === updateId);
  const toAssets = db.assets.filter((a) => a.ringId === toRingId);
  const fromAssets = db.assets.filter((a) => a.ringId === fromRingId);

  const pendingPrerequisites: string[] = [];
  const unsupportedUpgradePaths: string[] = [];
  const unreachableOrFailedAssets: Array<{ assetId: string; hostname: string; reason: string }> = [];
  const missingBackupAssets: Array<{ assetId: string; hostname: string }> = [];
  const previousRingFailures: Array<{ assetId: string; hostname: string; status: AssetUpdateStatus }> = [];

  let eligibleAssetCount = 0;
  let rebootRequiredCount = 0;

  // Check previous ring health (asset-update failures AND failed/rolled-back targets from prior deployments)
  const priorRingDeployments = db.deployments.filter(
    (d) => d.updateId === updateId && d.ringId === fromRingId
  );
  const priorRingDeploymentIds = new Set(priorRingDeployments.map((d) => d.id));
  for (const fa of fromAssets) {
    const au = db.assetUpdates.find((x) => x.assetId === fa.id && x.updateId === updateId);
    if (
      au &&
      (au.status === 'Failed' || au.status === 'Rolled back' || au.status === 'Verification pending')
    ) {
      previousRingFailures.push({ assetId: fa.id, hostname: fa.hostname, status: au.status });
      continue;
    }
    if (au?.status !== 'Compliant') {
      const failedTarget = db.deploymentTargets.find(
        (t) =>
          priorRingDeploymentIds.has(t.deploymentId) &&
          t.assetId === fa.id &&
          (t.status === 'Failed' || t.status === 'Rolled Back')
      );
      if (failedTarget) {
        previousRingFailures.push({
          assetId: fa.id,
          hostname: fa.hostname,
          status: failedTarget.status === 'Rolled Back' ? 'Rolled back' : 'Failed',
        });
      }
    }
  }

  for (const asset of toAssets) {
    const au = db.assetUpdates.find((x) => x.assetId === asset.id && x.updateId === updateId);
    if (!au || au.status === 'Not applicable' || au.status === 'Excluded') {
      continue;
    }
    if (au.status === 'Not assessed') {
      unreachableOrFailedAssets.push({
        assetId: asset.id,
        hostname: asset.hostname,
        reason: 'Not assessed — re-scan or specify a numeric target version before promotion',
      });
      continue;
    }

    eligibleAssetCount++;

    if (update?.rebootRequired) {
      rebootRequiredCount++;
    }

    if (asset.connectorHealth === 'Unreachable' || asset.connectorHealth === 'Stale') {
      unreachableOrFailedAssets.push({
        assetId: asset.id,
        hostname: asset.hostname,
        reason: asset.discoveryError || `Asset is ${asset.connectorHealth}`,
      });
    } else if (au.status === 'Failed') {
      unreachableOrFailedAssets.push({
        assetId: asset.id,
        hostname: asset.hostname,
        reason: au.evidence,
      });
    }

    // Check firmware prerequisite / upgrade path
    if (update && update.prerequisites.length > 0) {
      for (const preExtId of update.prerequisites) {
        const preUpdate = db.updates.find((u) => u.externalId === preExtId);
        if (preUpdate) {
          const prePair = db.assetUpdates.find(
            (x) => x.assetId === asset.id && x.updateId === preUpdate.id
          );
          if (prePair && prePair.status !== 'Compliant') {
            pendingPrerequisites.push(`${asset.hostname} missing prerequisite ${preExtId}`);
            unsupportedUpgradePaths.push(
              `${asset.hostname} (${asset.osOrFirmwareVersion}) requires intermediate ${preExtId} before ${update.externalId}`
            );
          }
        }
      }
    }

    // Check config backup requirement for network & storage firmware
    if (
      db.settings.requireBackupBeforeFirmware &&
      update?.updateType === 'Firmware' &&
      ['Network Switch', 'Firewall', 'Router', 'Storage Array'].includes(asset.assetType) &&
      !hasRecentVerifiedBackup(db, asset.id)
    ) {
      missingBackupAssets.push({ assetId: asset.id, hostname: asset.hostname });
    }
  }

  const missingStagedRepoArtifact =
    db.settings.requireCentralRepoOnly && update && !findVerifiedStagedPatchForUpdate(db, update.id)
      ? `Central repo enforcement is enabled, but no SHA-256 verified artifact for ${update.externalId} was found in "${db.settings.localPatchRepoPath}".`
      : null;

  const blocked =
    pendingPrerequisites.length > 0 ||
    unsupportedUpgradePaths.length > 0 ||
    missingBackupAssets.length > 0 ||
    previousRingFailures.length > 0 ||
    Boolean(missingStagedRepoArtifact);

  return {
    updateId,
    fromRingId,
    toRingId,
    targetAssetCount: toAssets.length,
    eligibleAssetCount,
    blocked,
    pendingPrerequisites,
    unsupportedUpgradePaths,
    unreachableOrFailedAssets,
    rebootRequiredCount,
    missingBackupAssets,
    previousRingFailures,
    missingStagedRepoArtifact,
  };
}

export function determineApprovalRequirement(
  db: PatchPilotDatabase,
  updateId: string,
  targetAssets: Asset[]
): { riskLevel: ApprovalRequest['riskLevel']; requiredApprovals: 1 | 2 } {
  const update = db.updates.find((u) => u.id === updateId);
  const hasProdInfra = targetAssets.some(
    (a) =>
      a.environment === 'Production' &&
      ['Network Switch', 'Firewall', 'Router', 'Storage Array'].includes(a.assetType)
  );
  const isCriticalProd =
    targetAssets.some((a) => a.environment === 'Production' && a.criticality === 'Critical') ||
    (update?.severity === 'Critical' && update?.knownExploited);

  if (
    (db.settings.requireSecondApproverForProdInfra && hasProdInfra && update?.updateType === 'Firmware') ||
    (db.settings.requireSecondApproverForCritical && isCriticalProd && update?.severity === 'Critical')
  ) {
    return { riskLevel: 'Critical Production', requiredApprovals: 2 };
  }
  if (update?.severity === 'Critical' || update?.updateType === 'Firmware') {
    return { riskLevel: 'High-Risk', requiredApprovals: 1 };
  }
  return { riskLevel: 'Standard', requiredApprovals: 1 };
}

export { validateMaintenanceWindowEligibility };

export function countActiveEligibleApprovers(db: PatchPilotDatabase): number {
  return db.users.filter(
    (u) => u.active && (u.role === 'Administrator' || u.role === 'Approver')
  ).length;
}

export function applyApprovalDecision(
  db: PatchPilotDatabase,
  approval: ApprovalRequest,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  decision: 'Approved' | 'Rejected',
  comment?: string
):
  | {
      ok: true;
      approval: ApprovalRequest;
      deployment: Deployment | undefined;
      dualControlEnforced: boolean;
      soleAdminSignoff: boolean;
    }
  | {
      ok: false;
      statusCode: 400 | 403;
      error: string;
    } {
  if (approval.status !== 'Pending') {
    return { ok: false, statusCode: 400, error: `Approval already finalized as ${approval.status}.` };
  }

  const activeApprovers = db.users.filter(
    (u) => u.active && (u.role === 'Administrator' || u.role === 'Approver')
  );
  const dualControlEnforced = activeApprovers.length >= 2;
  const otherApproverExists = activeApprovers.some((u) => u.id !== approval.requestedByUserId);
  const isAdmin = actor.role === 'Administrator';

  if (
    decision === 'Approved' &&
    approval.requestedByUserId === actor.id &&
    approval.riskLevel !== 'Standard' &&
    ((dualControlEnforced && otherApproverExists) || !isAdmin)
  ) {
    return {
      ok: false,
      statusCode: 403,
      error:
        'Segregation of duties enforced: The requester cannot approve their own high-risk or critical production deployment.',
    };
  }

  if ((dualControlEnforced || !isAdmin) && approval.decisions.some((d) => d.approverUserId === actor.id)) {
    return {
      ok: false,
      statusCode: 400,
      error:
        'You have already recorded a decision on this request. A second independent approver is required.',
    };
  }

  const prevState = `${approval.status} (${approval.decisions.length}/${approval.requiredApprovals})`;
  approval.decisions.push({
    approverUserId: actor.id,
    approverName: actor.name,
    approverRole: actor.role,
    decision,
    comment: comment?.trim() || `${decision} by ${actor.role}`,
    decidedAt: new Date().toISOString(),
  });

  const deployment = db.deployments.find((d) => d.id === approval.deploymentId);
  let soleAdminSignoff = false;

  if (decision === 'Rejected') {
    approval.status = 'Rejected';
    if (deployment) {
      deployment.status = 'Cancelled';
      deployment.pausedReason = `Rejected by ${actor.name}: ${comment || 'No reason provided'}`;
      db.deploymentTargets
        .filter((t) => t.deploymentId === deployment.id)
        .forEach((t) => {
          if (t.status === 'Queued') t.status = 'Cancelled';
        });
    }
  } else {
    const distinctApprovers = new Set(
      approval.decisions.filter((d) => d.decision === 'Approved').map((d) => d.approverUserId)
    );
    const approveCount = distinctApprovers.size;
    soleAdminSignoff =
      !dualControlEnforced && isAdmin && approveCount < approval.requiredApprovals;

    if (approveCount >= approval.requiredApprovals || (!dualControlEnforced && isAdmin)) {
      approval.status = 'Approved';
      if (deployment) {
        deployment.pausedReason = null;
        if (deployment.status === 'Paused') {
          deployment.status = 'Queued';
        }
        const targets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
        for (const t of targets) {
          const au = db.assetUpdates.find(
            (x) => x.assetId === t.assetId && x.updateId === deployment.updateId
          );
          if (au && (au.status === 'Pending' || au.status === 'Scheduled')) {
            au.status = 'Approved';
            au.updatedAt = new Date().toISOString();
          }
        }
      }
    }
  }

  const auditNote = soleAdminSignoff
    ? `${comment?.trim() || 'Approved'} (Sole-administrator authority exercised; fewer than 2 active approvers configured)`
    : comment?.trim() || `${decision} via approval workflow`;

  appendAudit(
    db,
    actor,
    decision === 'Rejected' ? 'APPROVAL_REJECTED' : 'APPROVAL_RECORDED',
    'Approval',
    approval.id,
    deployment?.name || approval.id,
    prevState,
    `${approval.status} (${approval.decisions.length}/${approval.requiredApprovals})`,
    auditNote
  );

  return { ok: true, approval, deployment, dualControlEnforced, soleAdminSignoff };
}

function checkAssetDiskPreHealth(
  asset: Asset,
  downloadSizeMb: number
): { ok: true } | { ok: false; reason: string } {
  const disks = asset.hardware?.disks;
  if (!Array.isArray(disks) || disks.length === 0) {
    return { ok: true };
  }

  const candidates = disks.filter((d) => {
    if (!Number.isFinite(d.totalGb) || d.totalGb <= 0) return false;
    const fsLower = (d.filesystem || '').toLowerCase();
    if (fsLower === 'squashfs' || fsLower === 'tmpfs' || fsLower === 'devtmpfs') return false;
    const mount = (d.mount || '').trim();
    if (mount.startsWith('/snap') || mount.startsWith('/boot/efi')) return false;
    return (
      disks.length === 1 ||
      mount === '/' ||
      mount === '/var' ||
      mount === '/tmp' ||
      /^c:/i.test(mount)
    );
  });

  const requiredFreeMb = Math.max(256, (Number(downloadSizeMb) || 0) * 2);
  for (const disk of candidates) {
    const freeMb = Number.isFinite(disk.freeGb) ? disk.freeGb * 1024 : Infinity;
    const usedPct = typeof disk.usedPercent === 'number' ? disk.usedPercent : 0;
    if ((Number.isFinite(usedPct) && usedPct >= 99) || freeMb < requiredFreeMb) {
      return {
        ok: false,
        reason: `Pre-health check failed on ${asset.hostname}: volume "${disk.mount}" has ${disk.freeGb.toFixed(2)} GB free (${usedPct}% used), below ${Math.round(requiredFreeMb)} MB safe headroom.`,
      };
    }
  }
  return { ok: true };
}

function resolveConnectorForTargets(
  db: PatchPilotDatabase,
  targets: DeploymentTarget[]
): string {
  const counts = new Map<string, number>();
  for (const t of targets) {
    const asset = db.assets.find((a) => a.id === t.assetId);
    if (asset?.connectorId) {
      counts.set(asset.connectorId, (counts.get(asset.connectorId) ?? 0) + 1);
    }
  }
  let bestId = db.connectors[0]?.id || 'local-host';
  let bestCount = -1;
  for (const [cid, count] of counts.entries()) {
    if (count > bestCount) {
      bestId = cid;
      bestCount = count;
    }
  }
  return bestId;
}

function orderAndBatchTargets(
  targets: DeploymentTarget[],
  assets: Asset[],
  strategy: MaintenanceWindow['sequencingStrategy'],
  maxConcurrentJobs: number
): DeploymentTarget[][] {
  if (targets.length === 0) return [];
  const assetMap = new Map(assets.map((a) => [a.id, a]));
  const concurrency = Math.max(1, maxConcurrentJobs || 5);
  const bySiteAndHost = (a: DeploymentTarget, b: DeploymentTarget) => {
    const aa = assetMap.get(a.assetId);
    const bb = assetMap.get(b.assetId);
    const siteCmp = (aa?.site ?? '').localeCompare(bb?.site ?? '');
    if (siteCmp !== 0) return siteCmp;
    return (aa?.hostname ?? '').localeCompare(bb?.hostname ?? '');
  };

  if (strategy === 'Controller-Failover') {
    const ordered = [...targets].sort((a, b) => {
      const aa = assetMap.get(a.assetId);
      const bb = assetMap.get(b.assetId);
      const aPri = aa && ['Storage Array', 'Backup Appliance'].includes(aa.assetType) ? 0 : 1;
      const bPri = bb && ['Storage Array', 'Backup Appliance'].includes(bb.assetType) ? 0 : 1;
      if (aPri !== bPri) return aPri - bPri;
      return bySiteAndHost(a, b);
    });
    // Controller-failover upgrades strictly one storage/controller node per wave
    return ordered.map((t) => [t]);
  }

  if (strategy === 'Redundant-Pair') {
    const sorted = [...targets].sort(bySiteAndHost);
    const waveA: DeploymentTarget[] = [];
    const waveB: DeploymentTarget[] = [];
    sorted.forEach((t, idx) => {
      if (idx % 2 === 0) waveA.push(t);
      else waveB.push(t);
    });
    const batches: DeploymentTarget[][] = [];
    for (let i = 0; i < waveA.length; i += concurrency) {
      batches.push(waveA.slice(i, i + concurrency));
    }
    for (let i = 0; i < waveB.length; i += concurrency) {
      batches.push(waveB.slice(i, i + concurrency));
    }
    return batches;
  }

  const ordered = [...targets].sort(bySiteAndHost);
  const batches: DeploymentTarget[][] = [];
  for (let i = 0; i < ordered.length; i += concurrency) {
    batches.push(ordered.slice(i, i + concurrency));
  }
  return batches;
}

export async function runDeploymentExecution(
  db: PatchPilotDatabase,
  deploymentId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  options?: { referenceIsoDate?: string; skipPersist?: boolean }
): Promise<{ deployment: Deployment; pausedDueToThreshold: boolean }> {
  const deployment = db.deployments.find((d) => d.id === deploymentId);
  if (!deployment) throw new Error('Deployment not found');
  if (deployment.status === 'Running') {
    throw new Error('Deployment execution is already in progress.');
  }
  if (deployment.status === 'Cancelled') {
    throw new Error('Cancelled deployments cannot be executed.');
  }
  const update = db.updates.find((u) => u.id === deployment.updateId);
  if (!update) throw new Error('Update not found');

  // Verify approvals
  const approval = db.approvals.find((a) => a.deploymentId === deployment.id);
  if (approval && approval.status !== 'Approved') {
    throw new Error(
      `Deployment blocked: Approval ${approval.id} is ${approval.status} (${approval.decisions.length}/${approval.requiredApprovals} approvals)`
    );
  }

  const mw = deployment.maintenanceWindowId
    ? db.maintenanceWindows.find((m) => m.id === deployment.maintenanceWindowId)
    : null;
  if (deployment.maintenanceWindowId && !mw && !deployment.outsideWindowOverride) {
    throw new Error('Assigned maintenance window was not found.');
  }
  const winCheck = validateMaintenanceWindowEligibility(
    mw,
    deployment.outsideWindowOverride,
    options?.referenceIsoDate
  );
  if (!winCheck.valid) {
    throw new Error(winCheck.reason);
  }

  const failureThresholdPct =
    mw?.failureThresholdPercent ?? db.settings.defaultFailureThresholdPercent ?? 20;
  const maxConcurrentJobs = mw?.maxConcurrentJobs ?? 5;
  const sequencingStrategy: MaintenanceWindow['sequencingStrategy'] =
    mw?.sequencingStrategy ?? 'Rolling';

  const targets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  if (targets.length === 0) throw new Error('No deployment targets configured');

  // Enforce prerequisites across all update types & verified backups for firmware
  for (const target of targets) {
    const asset = db.assets.find((a) => a.id === target.assetId);
    if (!asset) continue;

    if (
      update.updateType === 'Firmware' &&
      deployment.requirePreBackup &&
      db.settings.requireBackupBeforeFirmware &&
      ['Network Switch', 'Firewall', 'Router', 'Storage Array'].includes(asset.assetType) &&
      !hasRecentVerifiedBackup(db, asset.id)
    ) {
      throw new Error(
        `Deployment blocked: ${asset.hostname} lacks a verified pre-change configuration backup (< 7d). Capture backup before deploying firmware.`
      );
    }

    if (update.prerequisites.length > 0) {
      for (const preExtId of update.prerequisites) {
        const preUpd = db.updates.find((u) => u.externalId === preExtId);
        const preAu = preUpd
          ? db.assetUpdates.find((x) => x.assetId === asset.id && x.updateId === preUpd.id)
          : null;
        if (preAu && preAu.status !== 'Compliant') {
          throw new Error(
            `Deployment blocked: ${asset.hostname} has unmet prerequisite ${preExtId}.`
          );
        }
      }
    }
  }

  const primaryConnectorId = resolveConnectorForTargets(db, targets);
  const primaryConnector = db.connectors.find((c) => c.id === primaryConnectorId);
  const priorJobCount = db.jobs.filter((j) => j.deploymentId === deployment.id).length;

  const jobId = `job-${crypto.randomUUID().slice(0, 8)}`;
  const nowStart = new Date().toISOString();

  if (primaryConnector && primaryConnector.status === 'Offline') {
    deployment.status = 'Paused';
    deployment.pausedReason = `Assigned connector ${primaryConnector.name} (${primaryConnector.site}) is Offline; deployment paused before dispatch.`;
    db.jobs.unshift({
      id: jobId,
      deploymentId: deployment.id,
      connectorId: primaryConnectorId,
      jobType: 'Deployment',
      state: 'Paused',
      idempotencyKey: `idem-${deployment.id}-r${priorJobCount + 1}`,
      attempts: priorJobCount + 1,
      maxRetries: 3,
      timeoutSeconds: 900,
      targetAssetIds: targets.map((t) => t.assetId),
      createdAt: nowStart,
      updatedAt: nowStart,
    });
    db.jobEvents.unshift({
      id: `je-${crypto.randomUUID().slice(0, 8)}`,
      jobId,
      deploymentId: deployment.id,
      assetId: null,
      timestamp: nowStart,
      level: 'ERROR',
      message: deployment.pausedReason,
    });
    if (!options?.skipPersist) persistDatabase();
    throw new Error(deployment.pausedReason);
  }

  const hasRemoteTargets = targets.some((t) => {
    const asset = db.assets.find((a) => a.id === t.assetId);
    return asset ? !isLocalHostAsset(asset) : false;
  });

  const stagedMatch =
    db.settings.preferLocalPatchRepo || db.settings.requireCentralRepoOnly
      ? findVerifiedStagedPatchForUpdate(db, update.id)
      : null;

  if (db.settings.requireCentralRepoOnly && !stagedMatch) {
    deployment.status = 'Paused';
    deployment.pausedReason = `Central repository enforcement is enabled, but no verified staged package for ${update.externalId} was found in "${db.settings.localPatchRepoPath}". Stage or collect the package into the central repository folder before updating devices.`;
    db.jobEvents.unshift({
      id: `evt-${crypto.randomUUID().slice(0, 8)}`,
      jobId,
      deploymentId: deployment.id,
      assetId: null,
      timestamp: nowStart,
      level: 'ERROR',
      message: deployment.pausedReason,
    });
    if (!options?.skipPersist) persistDatabase();
    throw new Error(deployment.pausedReason);
  }

  const jobStagedPatch = stagedMatch
    ? {
        filename: stagedMatch.record.filename,
        sha256: stagedMatch.record.sha256,
        downloadPath: `/api/patch-repo/files/${encodeURIComponent(stagedMatch.record.filename)}`,
      }
    : null;

  // If targeting remote assets assigned to an Online On-Premises Connector, queue real job for connector polling
  if (hasRemoteTargets && primaryConnector && primaryConnector.status === 'Online') {
    deployment.status = 'Running';
    deployment.startedAt = deployment.startedAt ?? nowStart;
    deployment.pausedReason = `Dispatched job ${jobId} to online connector ${primaryConnector.name}; awaiting HMAC-SHA256 signed execution result.`;

    for (const target of targets) {
      if (target.status === 'Queued' || target.status === 'Paused') {
        target.status = 'Downloading';
        target.progressPercent = 25;
        target.attempts += 1;
      }
    }

    db.jobs.unshift({
      id: jobId,
      deploymentId: deployment.id,
      connectorId: primaryConnectorId,
      jobType: 'Deployment',
      state: 'Queued',
      idempotencyKey: `idem-${deployment.id}-r${priorJobCount + 1}`,
      attempts: priorJobCount + 1,
      maxRetries: 3,
      timeoutSeconds: 900,
      targetAssetIds: targets.map((t) => t.assetId),
      stagedPatch: jobStagedPatch,
      createdAt: nowStart,
      updatedAt: nowStart,
    });

    db.jobEvents.unshift({
      id: `je-${crypto.randomUUID().slice(0, 8)}`,
      jobId,
      deploymentId: deployment.id,
      assetId: null,
      timestamp: nowStart,
      level: 'INFO',
      message: jobStagedPatch
        ? `Queued job ${jobId} for ${primaryConnector.name} (${primaryConnector.site}) delivering from central local storage: ${jobStagedPatch.filename} (SHA-256 ${jobStagedPatch.sha256.slice(0, 12)}..., saving ${Math.max(0, targets.length - 1)} redundant WAN downloads).`
        : `Queued job ${jobId} for On-Premises Connector ${primaryConnector.name} (${primaryConnector.site}) covering ${targets.length} target(s).`,
    });

    appendAudit(
      db,
      actor,
      'DEPLOYMENT_DISPATCHED_TO_CONNECTOR',
      'Deployment',
      deployment.id,
      deployment.name,
      'Approved / Queued',
      `Running (Connector job ${jobId})`,
      `Dispatched to online connector ${primaryConnector.name}`
    );
    if (!options?.skipPersist) persistDatabase();
    return { deployment, pausedDueToThreshold: false };
  }

  deployment.status = 'Running';
  deployment.startedAt = deployment.startedAt ?? nowStart;
  deployment.pausedReason = null;

  db.jobs.unshift({
    id: jobId,
    deploymentId: deployment.id,
    connectorId: primaryConnectorId,
    jobType: 'Deployment',
    state: 'Running',
    idempotencyKey: `idem-${deployment.id}-r${priorJobCount + 1}`,
    attempts: priorJobCount + 1,
    maxRetries: 3,
    timeoutSeconds: 900,
    targetAssetIds: targets.map((t) => t.assetId),
    stagedPatch: jobStagedPatch,
    createdAt: nowStart,
    updatedAt: nowStart,
  });

  const logEvent = (assetId: string | null, level: 'INFO' | 'WARN' | 'ERROR', message: string) => {
    db.jobEvents.unshift({
      id: `je-${crypto.randomUUID().slice(0, 8)}`,
      jobId,
      deploymentId: deployment.id,
      assetId,
      timestamp: new Date().toISOString(),
      level,
      message,
    });
  };

  if (primaryConnector && primaryConnector.status === 'Degraded') {
    logEvent(
      null,
      'WARN',
      `Primary connector ${primaryConnector.name} (${primaryConnector.site}) reports Degraded status; monitoring latency closely.`
    );
  }

  let successCount = 0;
  let failureCount = 0;
  let pausedDueToThreshold = false;

  const runnableTargets: DeploymentTarget[] = [];
  for (const target of targets) {
    if (target.status === 'Succeeded') {
      successCount++;
      continue;
    }
    if (
      target.status === 'Cancelled' ||
      target.status === 'Reboot Required' ||
      target.status === 'Rolled Back'
    ) {
      continue;
    }
    if (target.attempts >= 3 && target.status === 'Failed') {
      failureCount++;
      logEvent(
        target.assetId,
        'ERROR',
        `Max retry limit (3/3) reached for target ${target.assetId}; manual remediation required.`
      );
      continue;
    }
    runnableTargets.push(target);
  }

  const batches = orderAndBatchTargets(
    runnableTargets,
    db.assets,
    sequencingStrategy,
    maxConcurrentJobs
  );

  if (batches.length > 0) {
    logEvent(
      null,
      'INFO',
      `Dispatched via ${primaryConnectorId} | Strategy: ${sequencingStrategy} | Max concurrent: ${maxConcurrentJobs} | Waves: ${batches.length}`
    );
  }

  for (let bIdx = 0; bIdx < batches.length; bIdx++) {
    const batch = batches[bIdx];

    if (pausedDueToThreshold) {
      for (const target of batch) {
        const asset = db.assets.find((a) => a.id === target.assetId);
        target.status = 'Paused';
        logEvent(
          target.assetId,
          'WARN',
          `Skipped ${asset?.hostname ?? target.assetId} (wave ${bIdx + 1}) — rollout automatically paused after reaching failure threshold (${failureThresholdPct}%)`
        );
      }
      continue;
    }

    logEvent(
      null,
      'INFO',
      `Starting wave ${bIdx + 1}/${batches.length} (${batch.length} target(s)) under ${sequencingStrategy} sequencing`
    );

    const runDiskPreCheck = (mw?.preHealthChecks ?? ['Disk space check']).some((h) =>
      h.toLowerCase().includes('disk')
    );

    const activeBatch: Array<{ target: DeploymentTarget; asset: Asset }> = [];
    for (const target of batch) {
      const asset = db.assets.find((a) => a.id === target.assetId);
      if (!asset) continue;
      if (asset.connectorHealth === 'Unreachable' || asset.connectorHealth === 'Stale') {
        target.status = 'Skipped';
        target.progressPercent = 0;
        target.lastError = asset.discoveryError || `Asset ${asset.connectorHealth}; left unresolved`;
        logEvent(
          asset.id,
          'WARN',
          `${asset.hostname} is ${asset.connectorHealth} — remains unresolved and excluded from Compliant count.`
        );
        continue;
      }
      if (runDiskPreCheck) {
        const diskCheck = checkAssetDiskPreHealth(asset, update.downloadSizeMb);
        if (!diskCheck.ok) {
          target.status = 'Failed';
          target.progressPercent = 5;
          target.lastError = diskCheck.reason;
          failureCount++;
          const au = db.assetUpdates.find(
            (x) => x.assetId === asset.id && x.updateId === update.id
          );
          if (au) {
            au.status = 'Failed';
            au.evidence = diskCheck.reason;
            au.updatedAt = new Date().toISOString();
          }
          logEvent(asset.id, 'ERROR', diskCheck.reason);
          const failurePct = Math.round((failureCount / targets.length) * 100);
          if (failurePct >= failureThresholdPct && !pausedDueToThreshold) {
            pausedDueToThreshold = true;
            deployment.pausedReason = `Automatic pause triggered: ${failureCount}/${targets.length} targets failed pre-health check (${failurePct}% >= ${failureThresholdPct}% threshold) on ${asset.hostname}.`;
            logEvent(asset.id, 'ERROR', deployment.pausedReason);
          }
          continue;
        }
      }
      target.attempts += 1;
      target.status = 'Installing';
      target.progressPercent = 50;
      activeBatch.push({ target, asset });
    }

    const batchOutcomes = await Promise.all(
      activeBatch.map(async ({ target, asset }) => {
        const adapter = resolveAdapterForAsset(asset);
        const deployRes = await adapter.deploy(
          asset,
          update,
          stagedMatch
            ? {
                filename: stagedMatch.record.filename,
                sha256: stagedMatch.record.sha256,
                absolutePath: stagedMatch.absolutePath,
              }
            : null
        );
        const verifyRes =
          deployRes.success && !deployRes.rebootTriggered
            ? await adapter.verify(asset, update)
            : null;
        return { target, asset, deployRes, verifyRes };
      })
    );

    for (const { target, asset, deployRes, verifyRes } of batchOutcomes) {
      for (const l of deployRes.logs) {
        logEvent(asset.id, l.level, l.message);
      }

      const au = db.assetUpdates.find((x) => x.assetId === asset.id && x.updateId === update.id);

      if (!deployRes.success) {
        target.status = 'Failed';
        target.progressPercent = 45;
        target.lastError = deployRes.error || 'Deployment execution failed';
        failureCount++;
        if (au) {
          au.status = 'Failed';
          au.evidence = deployRes.error || 'Live adapter execution failed';
          au.updatedAt = new Date().toISOString();
        }

        const failurePct = Math.round((failureCount / targets.length) * 100);
        if (failurePct >= failureThresholdPct && !pausedDueToThreshold) {
          pausedDueToThreshold = true;
          deployment.pausedReason = `Automatic pause triggered: ${failureCount}/${targets.length} targets failed (${failurePct}% >= ${failureThresholdPct}% threshold) on ${asset.hostname}.`;
          logEvent(asset.id, 'ERROR', deployment.pausedReason);
        }
        continue;
      }

      // Two-step enforcement: A reboot message is NEVER proof of installation
      if (deployRes.rebootTriggered) {
        target.status = 'Reboot Required';
        target.progressPercent = 70;
        target.lastError = null;
        if (au) {
          au.status = 'Reboot required';
          au.evidence =
            'Package staged; reboot pending before post-reboot verification scan can confirm compliance.';
          au.updatedAt = new Date().toISOString();
        }
        logEvent(
          asset.id,
          'WARN',
          `${asset.hostname} staged ${update.externalId} and requires a controlled reboot + fresh verification scan before marking Compliant.`
        );
        continue;
      }

      target.status = 'Verifying';
      target.progressPercent = 85;
      if (verifyRes && verifyRes.verified) {
        target.status = 'Succeeded';
        target.progressPercent = 100;
        target.lastError = null;
        target.verifiedByScanAt = new Date().toISOString();
        successCount++;
        asset.lastScanAt = target.verifiedByScanAt;
        asset.lastSuccessfulUpdateAt = target.verifiedByScanAt;
        if (update.updateType === 'OS Patch' || update.updateType === 'Firmware') {
          asset.osOrFirmwareVersion = verifyRes.detectedVersion;
        } else if (update.updateType === 'Application Update') {
          const sw = db.installedSoftware.find(
            (s) =>
              s.assetId === asset.id &&
              update.title.toLowerCase().includes(s.name.toLowerCase().split(' ')[0])
          );
          if (sw) sw.version = verifyRes.detectedVersion;
        }
        if (au) {
          au.status = 'Compliant';
          au.evidence = verifyRes.evidence;
          au.detectedVersion = verifyRes.detectedVersion;
          au.verifiedAt = target.verifiedByScanAt;
          au.updatedAt = target.verifiedByScanAt;
        }
        logEvent(asset.id, 'INFO', verifyRes.evidence);
      } else {
        target.status = 'Failed';
        target.lastError = verifyRes?.error || 'Post-install verification failed';
        failureCount++;
        if (au) {
          au.status = 'Verification pending';
          au.evidence = verifyRes?.evidence || 'Post-install verification failed';
          au.updatedAt = new Date().toISOString();
        }
        logEvent(asset.id, 'ERROR', verifyRes?.evidence || 'Post-install verification failed');

        const failurePct = Math.round((failureCount / targets.length) * 100);
        if (failurePct >= failureThresholdPct && !pausedDueToThreshold) {
          pausedDueToThreshold = true;
          deployment.pausedReason = `Automatic pause triggered: ${failureCount}/${targets.length} targets failed post-install verification (${failurePct}% >= ${failureThresholdPct}% threshold) on ${asset.hostname}.`;
          logEvent(asset.id, 'ERROR', deployment.pausedReason);
        }
      }
    }
  }

  deployment.successCount = successCount;
  deployment.failureCount = failureCount;

  const hasSkippedUnreachable = targets.some((t) => t.status === 'Skipped');
  const rebootPendingCount = targets.filter((t) => t.status === 'Reboot Required').length;

  if (pausedDueToThreshold) {
    deployment.status = 'Paused';
  } else if (rebootPendingCount > 0) {
    deployment.status = 'Paused';
    deployment.pausedReason = `Awaiting controlled reboot and post-reboot verification scan on ${rebootPendingCount} target(s). Targets are NOT Compliant until verified.`;
  } else if (failureCount > 0 && successCount > 0) {
    deployment.status = 'Partially Completed';
    deployment.completedAt = new Date().toISOString();
  } else if (failureCount > 0) {
    deployment.status = 'Failed';
    deployment.completedAt = new Date().toISOString();
    deployment.pausedReason =
      targets.find((t) => t.lastError)?.lastError || 'Deployment failed on target device(s).';
  } else if (hasSkippedUnreachable) {
    deployment.status = 'Partially Completed';
    deployment.completedAt = new Date().toISOString();
    deployment.pausedReason =
      'Completed reachable targets; unreachable/stale targets remain unresolved.';
  } else {
    deployment.status = 'Completed';
    deployment.completedAt = new Date().toISOString();
  }

  const job = db.jobs.find((j) => j.id === jobId);
  if (job) {
    job.state = deployment.status;
    job.updatedAt = new Date().toISOString();
  }

  appendAudit(
    db,
    actor,
    pausedDueToThreshold
      ? 'DEPLOYMENT_AUTO_PAUSED'
      : rebootPendingCount > 0
        ? 'DEPLOYMENT_AWAITING_REBOOT'
        : 'DEPLOYMENT_EXECUTED',
    'Deployment',
    deployment.id,
    deployment.name,
    'Approved / Running',
    `${deployment.status} (${successCount} verified, ${rebootPendingCount} reboot pending, ${failureCount} failed)`,
    deployment.pausedReason || 'Live adapter execution completed.'
  );

  if (!options?.skipPersist) persistDatabase();
  return { deployment, pausedDueToThreshold };
}

export function applyConnectorJobResult(
  db: PatchPilotDatabase,
  job: PatchPilotDatabase['jobs'][number],
  status: 'Completed' | 'Failed',
  summary: string
): void {
  const now = new Date().toISOString();
  job.state = status;
  job.updatedAt = now;
  db.jobEvents.unshift({
    id: `je-${crypto.randomUUID().slice(0, 8)}`,
    jobId: job.id,
    deploymentId: job.deploymentId,
    assetId: null,
    timestamp: now,
    level: status === 'Completed' ? 'INFO' : 'ERROR',
    message: `${summary} [hmac:verified]`,
  });

  if (!job.deploymentId) {
    if (job.jobType === 'Discovery') {
      const connName =
        db.connectors.find((c) => c.id === job.connectorId)?.name || job.connectorId;
      for (const assetId of job.targetAssetIds || []) {
        const asset = db.assets.find((a) => a.id === assetId);
        if (!asset) continue;
        asset.lastDiscoveryAt = now;
        asset.lastScanAt = now;
        if (status === 'Completed') {
          asset.lastCheckInAt = now;
          asset.connectorHealth = 'Healthy';
          asset.discoveryError = null;
        } else {
          asset.connectorHealth = 'Unreachable';
          asset.discoveryError = summary;
        }
      }
      assessAllAssetsAgainstUpdates(db);
      appendAudit(
        db,
        { id: job.connectorId, name: connName, role: 'Operator' },
        status === 'Completed' ? 'CONNECTOR_DISCOVERY_COMPLETED' : 'CONNECTOR_DISCOVERY_FAILED',
        'Discovery',
        job.id,
        `${(job.targetAssetIds || []).length} asset(s)`,
        'Discovery queued',
        status,
        summary
      );
    } else if (job.jobType === 'Uninstall' && job.uninstallPayload) {
      const connName =
        db.connectors.find((c) => c.id === job.connectorId)?.name || job.connectorId;
      const uJob = (db.uninstallJobs ?? []).find(
        (u) => u.id === job.uninstallPayload!.uninstallJobId
      );
      if (uJob) {
        const targetSet = new Set(job.targetAssetIds || []);
        for (const t of uJob.targets) {
          if (!targetSet.has(t.assetId)) continue;
          t.completedAt = now;
          if (status === 'Completed') {
            t.status = 'Succeeded';
            t.verifiedRemoved = true;
            t.error = null;
            db.installedSoftware = db.installedSoftware.filter(
              (sw) =>
                !(
                  sw.assetId === t.assetId &&
                  sw.name.trim().toLowerCase() === uJob.normalizedPackageName
                )
            );
            const asset = db.assets.find((a) => a.id === t.assetId);
            if (asset) {
              asset.lastScanAt = now;
              asset.lastCheckInAt = now;
              asset.connectorHealth = 'Healthy';
              asset.discoveryError = null;
            }
          } else {
            t.status = 'Failed';
            t.verifiedRemoved = false;
            t.error = summary;
          }
        }
        recomputeUninstallJobSummary(uJob, now);
        assessAllAssetsAgainstUpdates(db);
        appendAudit(
          db,
          { id: job.connectorId, name: connName, role: 'Operator' },
          status === 'Completed' ? 'CONNECTOR_UNINSTALL_COMPLETED' : 'CONNECTOR_UNINSTALL_FAILED',
          'SoftwareUninstall',
          uJob.id,
          `${uJob.packageName} (${targetSet.size} host)`,
          'Running',
          uJob.status,
          summary
        );
      }
    }
    return;
  }

  const deployment = db.deployments.find((d) => d.id === job.deploymentId);
  if (!deployment) return;

  const targets = db.deploymentTargets.filter(
    (t) =>
      t.deploymentId === deployment.id &&
      (!job.targetAssetIds || job.targetAssetIds.includes(t.assetId))
  );

  for (const target of targets) {
    const asset = db.assets.find((a) => a.id === target.assetId);
    const au = db.assetUpdates.find(
      (x) => x.assetId === target.assetId && x.updateId === deployment.updateId
    );
    if (status === 'Completed') {
      target.status = 'Succeeded';
      target.progressPercent = 100;
      target.lastError = null;
      target.verifiedByScanAt = now;
      if (asset) {
        asset.lastScanAt = now;
        asset.lastCheckInAt = now;
        asset.lastSuccessfulUpdateAt = now;
        asset.connectorHealth = 'Healthy';
        asset.discoveryError = null;
      }
      if (au) {
        au.status = 'Compliant';
        au.verifiedAt = now;
        au.evidence = `${summary} [hmac:verified]`;
        au.updatedAt = now;
      }
    } else {
      target.status = 'Failed';
      target.lastError = summary;
      if (au) {
        au.status = 'Failed';
        au.evidence = summary;
        au.updatedAt = now;
      }
    }
  }

  const allTargets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  deployment.successCount = allTargets.filter((t) => t.status === 'Succeeded').length;
  deployment.failureCount = allTargets.filter((t) => t.status === 'Failed').length;
  const hasPaused = allTargets.some((t) => t.status === 'Paused');
  const rebootRequiredCount = allTargets.filter((t) => t.status === 'Reboot Required').length;
  const skippedCount = allTargets.filter((t) => t.status === 'Skipped').length;

  if (deployment.failureCount > 0 && deployment.successCount > 0) {
    deployment.status = 'Partially Completed';
    deployment.pausedReason = summary;
  } else if (deployment.failureCount > 0) {
    deployment.status = 'Failed';
    deployment.pausedReason = summary;
  } else if (hasPaused) {
    deployment.status = 'Paused';
    deployment.pausedReason = summary;
  } else if (rebootRequiredCount > 0 || skippedCount > 0) {
    deployment.status = 'Partially Completed';
    const notes: string[] = [];
    if (rebootRequiredCount > 0) notes.push(`${rebootRequiredCount} target(s) awaiting reboot`);
    if (skippedCount > 0) notes.push(`${skippedCount} skipped target(s)`);
    deployment.pausedReason = `${summary} (${notes.join(', ')})`;
  } else {
    deployment.status = 'Completed';
    deployment.pausedReason = null;
  }
  deployment.completedAt = deployment.status === 'Paused' ? null : now;

  const connectorName =
    db.connectors.find((c) => c.id === job.connectorId)?.name || job.connectorId;
  appendAudit(
    db,
    { id: job.connectorId, name: connectorName, role: 'Operator' },
    status === 'Completed' ? 'CONNECTOR_JOB_COMPLETED' : 'CONNECTOR_JOB_FAILED',
    'Deployment',
    deployment.id,
    deployment.name,
    'Running',
    `${deployment.status} (${deployment.successCount} verified, ${deployment.failureCount} failed)`,
    summary
  );
}

export async function verifyRebootedDeployment(
  db: PatchPilotDatabase,
  deploymentId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  options?: { skipPersist?: boolean }
): Promise<{ deployment: Deployment; verifiedCount: number }> {
  const deployment = db.deployments.find((d) => d.id === deploymentId);
  if (!deployment) throw new Error('Deployment not found');
  const update = db.updates.find((u) => u.id === deployment.updateId);
  if (!update) throw new Error('Update not found');

  const targets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  const rebootTargets = targets.filter((t) => t.status === 'Reboot Required');
  if (rebootTargets.length === 0) {
    throw new Error('No targets are awaiting post-reboot verification.');
  }

  const primaryConnectorId = resolveConnectorForTargets(db, rebootTargets);
  const priorVerifyJobs = db.jobs.filter(
    (j) => j.deploymentId === deployment.id && j.jobType === 'Verification'
  ).length;
  const jobId = `job-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();
  db.jobs.unshift({
    id: jobId,
    deploymentId: deployment.id,
    connectorId: primaryConnectorId,
    jobType: 'Verification',
    state: 'Running',
    idempotencyKey: `idem-verify-${deployment.id}-r${priorVerifyJobs + 1}`,
    attempts: priorVerifyJobs + 1,
    maxRetries: 3,
    timeoutSeconds: 600,
    targetAssetIds: rebootTargets.map((t) => t.assetId),
    createdAt: now,
    updatedAt: now,
  });

  let verifiedCount = 0;

  for (const target of rebootTargets) {
    const asset = db.assets.find((a) => a.id === target.assetId);
    if (!asset) continue;
    const adapter = resolveAdapterForAsset(asset);
    const verify = await adapter.verify(asset, update);
    const au = db.assetUpdates.find((x) => x.assetId === asset.id && x.updateId === update.id);

    if (verify.verified) {
      target.status = 'Succeeded';
      target.progressPercent = 100;
      target.lastError = null;
      target.verifiedByScanAt = new Date().toISOString();
      verifiedCount++;
      asset.lastScanAt = target.verifiedByScanAt;
      asset.lastSuccessfulUpdateAt = target.verifiedByScanAt;
      if (update.updateType === 'OS Patch' || update.updateType === 'Firmware') {
        asset.osOrFirmwareVersion = verify.detectedVersion;
      } else if (update.updateType === 'Application Update') {
        const sw = db.installedSoftware.find(
          (s) =>
            s.assetId === asset.id &&
            update.title.toLowerCase().includes(s.name.toLowerCase().split(' ')[0])
        );
        if (sw) sw.version = verify.detectedVersion;
      }
      if (au) {
        au.status = 'Compliant';
        au.evidence = verify.evidence;
        au.detectedVersion = verify.detectedVersion;
        au.verifiedAt = target.verifiedByScanAt;
        au.updatedAt = target.verifiedByScanAt;
      }
      db.jobEvents.unshift({
        id: `je-${crypto.randomUUID().slice(0, 8)}`,
        jobId,
        deploymentId: deployment.id,
        assetId: asset.id,
        timestamp: new Date().toISOString(),
        level: 'INFO',
        message: `Post-reboot verification succeeded on ${asset.hostname}. ${verify.evidence}`,
      });
    } else {
      target.status = 'Failed';
      target.lastError = verify.error || 'Post-reboot verification failed';
      if (au) {
        au.status = 'Failed';
        au.evidence = verify.evidence;
        au.updatedAt = new Date().toISOString();
      }
      db.jobEvents.unshift({
        id: `je-${crypto.randomUUID().slice(0, 8)}`,
        jobId,
        deploymentId: deployment.id,
        assetId: asset.id,
        timestamp: new Date().toISOString(),
        level: 'ERROR',
        message: `Post-reboot verification failed on ${asset.hostname}: ${verify.error || verify.evidence}`,
      });
    }
  }

  deployment.successCount = targets.filter((t) => t.status === 'Succeeded').length;
  deployment.failureCount = targets.filter((t) => t.status === 'Failed').length;
  const hasSkipped = targets.some((t) => t.status === 'Skipped');
  const hasPaused = targets.some((t) => t.status === 'Paused');

  if (hasPaused) {
    deployment.status = 'Paused';
  } else if (deployment.failureCount > 0 || hasSkipped) {
    deployment.status = 'Partially Completed';
    deployment.completedAt = new Date().toISOString();
    deployment.pausedReason = hasSkipped
      ? 'Completed reachable reboot verification; unreachable/stale targets remain unresolved.'
      : deployment.pausedReason;
  } else {
    deployment.status = 'Completed';
    deployment.completedAt = new Date().toISOString();
    deployment.pausedReason = null;
  }

  const job = db.jobs.find((j) => j.id === jobId);
  if (job) {
    job.state = deployment.status;
    job.updatedAt = new Date().toISOString();
  }

  appendAudit(
    db,
    actor,
    'DEPLOYMENT_REBOOT_VERIFIED',
    'Deployment',
    deployment.id,
    deployment.name,
    'Reboot Required / Paused',
    `${deployment.status} (${verifiedCount} newly verified post-reboot)`,
    'Controlled reboot & post-installation verification scan completed.'
  );

  if (!options?.skipPersist) persistDatabase();
  return { deployment, verifiedCount };
}

export function rollbackDeployment(
  db: PatchPilotDatabase,
  deploymentId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  reason?: string,
  options?: { skipPersist?: boolean }
): { deployment: Deployment; rolledBackCount: number } {
  const deployment = db.deployments.find((d) => d.id === deploymentId);
  if (!deployment) throw new Error('Deployment not found');
  const update = db.updates.find((u) => u.id === deployment.updateId);
  if (!update) throw new Error('Update not found');

  const targets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  const primaryConnectorId = resolveConnectorForTargets(db, targets);
  const jobId = `job-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();
  const prevStatus = deployment.status;

  for (const j of db.jobs) {
    if (j.deploymentId === deployment.id && (j.state === 'Queued' || j.state === 'Running')) {
      j.state = 'Cancelled';
      j.updatedAt = now;
    }
  }

  db.jobs.unshift({
    id: jobId,
    deploymentId: deployment.id,
    connectorId: primaryConnectorId,
    jobType: 'Deployment',
    state: 'Failed',
    idempotencyKey: `idem-rollback-${deployment.id}`,
    attempts: 1,
    maxRetries: 1,
    timeoutSeconds: 900,
    createdAt: now,
    updatedAt: now,
  });

  let rolledBackCount = 0;
  for (const target of targets) {
    const asset = db.assets.find((a) => a.id === target.assetId);
    const au = db.assetUpdates.find(
      (x) => x.assetId === target.assetId && x.updateId === update.id
    );

    if (
      target.status === 'Succeeded' ||
      target.status === 'Failed' ||
      target.status === 'Reboot Required' ||
      target.status === 'Paused'
    ) {
      target.status = 'Rolled Back';
      target.lastError = `Rolled back by ${actor.name}: ${reason || deployment.rollbackPlan}`;
      rolledBackCount++;

      const backup = target.preBackupId
        ? db.configurationBackups.find((b) => b.id === target.preBackupId && b.status === 'Verified')
        : null;
      const backupNote = backup
        ? `Attached verified pre-change backup ${backup.id} (sha256:${backup.checksumSha256.slice(0, 12)}) for restoration`
        : 'No pre-change backup ref attached; manual/connector package downgrade required';

      if (au) {
        au.status = 'Rolled back';
        au.verifiedAt = null;
        au.evidence = `Rolled back ${update.externalId} in control plane (verification cleared): ${backupNote}. ${deployment.rollbackPlan}`;
        au.updatedAt = now;
      }

      db.jobEvents.unshift({
        id: `je-${crypto.randomUUID().slice(0, 8)}`,
        jobId,
        deploymentId: deployment.id,
        assetId: target.assetId,
        timestamp: now,
        level: 'WARN',
        message: `Rolled back ${asset?.hostname ?? target.assetId} (queued jobs cancelled, verification cleared) — ${backupNote}`,
      });
    } else if (target.status === 'Queued') {
      target.status = 'Cancelled';
      if (au && au.status === 'Scheduled') {
        au.status = 'Pending';
        au.updatedAt = now;
      }
    }
  }

  deployment.status = 'Failed';
  deployment.completedAt = now;
  deployment.successCount = 0;
  deployment.pausedReason = `Marked ${rolledBackCount} target(s) Rolled Back, cancelled queued jobs, and cleared verification timestamps (${actor.name}). Confirm live device downgrade via connector/console. ${reason || ''}`.trim();

  appendAudit(
    db,
    actor,
    'DEPLOYMENT_ROLLED_BACK',
    'Deployment',
    deployment.id,
    deployment.name,
    prevStatus,
    `Rolled Back (${rolledBackCount} targets)`,
    reason?.trim() || deployment.rollbackPlan
  );

  if (!options?.skipPersist) persistDatabase();
  return { deployment, rolledBackCount };
}

export function computeAlerts(db: PatchPilotDatabase): AlertNotification[] {
  const ackMap = db.acknowledgedAlerts ?? {};
  const alerts: AlertNotification[] = [];

  const withAck = (base: Omit<AlertNotification, 'acknowledged' | 'acknowledgedBy' | 'acknowledgedAt'>): AlertNotification => {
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
        alerts.push(
          withAck({
            id: `alr-dep-${dep.id}`,
            severity: dep.status === 'Failed' ? 'Critical' : 'Warning',
            category: 'Deployment',
            title: `${dep.name} (${dep.status})`,
            detail: dep.pausedReason || dep.validationSummary,
            timestamp: dep.completedAt || dep.createdAt,
            targetView: 'deployments',
            targetId: dep.id,
          })
        );
      }
    }
  }

  if (db.settings.alertOnKevMissing !== false) {
    const missingKevUpdates = db.updates.filter(
      (u) =>
        u.knownExploited &&
        db.assetUpdates.some(
          (au) =>
            au.updateId === u.id &&
            au.status !== 'Compliant' &&
            au.status !== 'Excluded' &&
            au.status !== 'Not applicable'
        )
    );
    for (const u of missingKevUpdates) {
      const count = db.assetUpdates.filter(
        (au) =>
          au.updateId === u.id &&
          au.status !== 'Compliant' &&
          au.status !== 'Excluded' &&
          au.status !== 'Not applicable'
      ).length;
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
    for (const c of db.connectors) {
      if (c.status !== 'Online') {
        alerts.push(
          withAck({
            id: `alr-conn-${c.id}`,
            severity: c.status === 'Offline' ? 'Critical' : 'Warning',
            category: 'Connector',
            title: `Connector ${c.name} is ${c.status}`,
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
      const dep = db.deployments.find((d) => d.id === ap.deploymentId);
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
        const asset = db.assets.find((a) => a.id === ex.assetId);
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
  const existingDb = getDatabase();
  const preservedActor = existingDb.users.find((u) => u.id === actor.id && u.active) || null;
  const fresh = createLiveDatabase();

  // Keep the caller's active Administrator account so their session does not break after Clear All
  const tenantId = getCurrentTenantId();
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
    'PatchPilot Database',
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

function recomputeUninstallJobSummary(job: UninstallJob, nowIso: string): void {
  job.successCount = job.targets.filter((t) => t.status === 'Succeeded').length;
  job.failureCount = job.targets.filter((t) => t.status === 'Failed').length;
  job.skippedCount = job.targets.filter((t) => t.status === 'Skipped').length;
  const stillRunning = job.targets.some((t) => t.status === 'Running' || t.status === 'Pending');

  if (stillRunning) {
    job.status = 'Running';
    job.completedAt = null;
  } else if (job.failureCount > 0 && job.successCount > 0) {
    job.status = 'Partially Completed';
    job.completedAt = nowIso;
  } else if (job.failureCount > 0 && job.successCount === 0) {
    job.status = 'Failed';
    job.completedAt = nowIso;
  } else {
    job.status = 'Completed';
    job.completedAt = nowIso;
  }
}

export function createUninstallJob(
  db: PatchPilotDatabase,
  input: {
    packageName: string;
    targetAssetIds: string[];
    sourceCategory?: SoftwareSourceCategory;
    maintenanceWindowId?: string | null;
    outsideWindowOverride?: boolean;
    overrideReason?: string;
    reason?: string;
  },
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>
): UninstallJob {
  const cleanName = (input.packageName || '').trim();
  if (!isSafeUninstallPackageName(cleanName)) {
    throw new Error(
      'Invalid package name. Only alphanumeric characters, dots, plus, colons, spaces, parentheses, slashes, underscores, and hyphens are allowed.'
    );
  }
  const protectedReason = getProtectedPackageReason(cleanName);
  if (protectedReason) {
    throw new Error(protectedReason);
  }

  const uniqueAssetIds = Array.from(new Set((input.targetAssetIds || []).filter(Boolean)));
  if (uniqueAssetIds.length === 0) {
    throw new Error('Select at least one target asset for uninstallation.');
  }

  const targetAssets = uniqueAssetIds
    .map((id) => db.assets.find((a) => a.id === id))
    .filter((a): a is Asset => Boolean(a));
  if (targetAssets.length === 0) {
    throw new Error('No matching target assets found.');
  }

  const reason = (input.reason || '').trim();
  if (!reason) {
    throw new Error('Provide a justification/change reason before scheduling uninstallation.');
  }

  if (input.maintenanceWindowId) {
    const mw = db.maintenanceWindows.find((m) => m.id === input.maintenanceWindowId);
    if (!mw) {
      throw new Error('Selected maintenance window was not found.');
    }
    const mwCheck = validateMaintenanceWindowEligibility(
      mw,
      Boolean(input.outsideWindowOverride),
      input.overrideReason,
      { checkTimeWindow: true }
    );
    if (!mwCheck.valid) {
      throw new Error(mwCheck.reason || 'Maintenance window eligibility check failed.');
    }
  }

  const normalized = cleanName.toLowerCase();
  const matchedSoftwareRows = db.installedSoftware.filter(
    (s) =>
      uniqueAssetIds.includes(s.assetId) && s.name.trim().toLowerCase() === normalized
  );
  const vendor = matchedSoftwareRows[0]?.vendor || 'Unknown';
  const sourceCategory: SoftwareSourceCategory =
    input.sourceCategory || matchedSoftwareRows[0]?.sourceCategory || 'Package Manager';

  const targetsHighImpact =
    targetAssets.some(
      (a) =>
        a.criticality === 'Critical' ||
        (a.environment === 'Production' &&
          ['Windows Server', 'Linux Server', 'Hypervisor', 'Firewall', 'Router', 'Network Switch', 'Storage Array'].includes(
            a.assetType
          ))
    ) || targetAssets.length > 5;

  const activeAdmins = db.users.filter((u) => u.active && u.role === 'Administrator');
  const requiresApproval = targetsHighImpact && db.settings.requireSecondApproverForCritical;
  const requiredApprovals: 1 | 2 =
    requiresApproval && activeAdmins.length >= 2 ? 2 : 1;

  const now = new Date().toISOString();
  const targets: UninstallTargetResult[] = targetAssets.map((asset) => {
    const installedEntry = matchedSoftwareRows.find((s) => s.assetId === asset.id);
    const adapter = resolveAdapterForAsset(asset);
    return {
      assetId: asset.id,
      hostname: asset.hostname,
      installedVersion: installedEntry?.version || 'Unspecified',
      sourceCategory: installedEntry?.sourceCategory || sourceCategory,
      status: 'Pending',
      adapterUsed: adapter.name,
      commandPreview: getUninstallCommandPreview(
        asset,
        cleanName,
        installedEntry?.sourceCategory || sourceCategory
      ),
      verifiedRemoved: false,
      error: null,
      completedAt: null,
    };
  });

  const job: UninstallJob = {
    id: `uninst-${crypto.randomUUID().slice(0, 8)}`,
    packageName: cleanName,
    normalizedPackageName: normalized,
    vendor,
    sourceCategory,
    targetAssetIds: targetAssets.map((a) => a.id),
    maintenanceWindowId: input.maintenanceWindowId || null,
    outsideWindowOverride: Boolean(input.outsideWindowOverride),
    overrideReason: input.outsideWindowOverride ? (input.overrideReason || '').trim() || null : null,
    reason,
    status: requiresApproval ? 'Pending Approval' : 'Queued',
    requiresApproval,
    requiredApprovals,
    requestedByUserId: actor.id,
    requestedByName: actor.name,
    approvedByUserIds: [],
    approvedByNames: [],
    createdAt: now,
    startedAt: null,
    completedAt: null,
    successCount: 0,
    failureCount: 0,
    skippedCount: 0,
    targets,
  };

  if (!db.uninstallJobs) db.uninstallJobs = [];
  db.uninstallJobs.unshift(job);
  appendAudit(
    db,
    actor,
    'UNINSTALL_JOB_CREATED',
    'SoftwareUninstall',
    job.id,
    `${job.packageName} (${targets.length} host${targets.length === 1 ? '' : 's'})`,
    'Installed',
    job.status,
    reason
  );
  return job;
}

export function approveUninstallJob(
  db: PatchPilotDatabase,
  uninstallJobId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>
): UninstallJob {
  const job = (db.uninstallJobs ?? []).find((j) => j.id === uninstallJobId);
  if (!job) throw new Error('Uninstall job not found.');
  if (job.status !== 'Pending Approval') {
    throw new Error(`Uninstall job is already ${job.status}.`);
  }
  if (job.approvedByUserIds.includes(actor.id)) {
    throw new Error('You have already signed off on this uninstall request.');
  }
  const activeAdmins = db.users.filter((u) => u.active && u.role === 'Administrator');
  const otherAdmins = activeAdmins.filter((u) => u.id !== job.requestedByUserId);
  const hasOtherAdminApproval = job.approvedByUserIds.some((id) => id !== job.requestedByUserId);
  if (
    job.requiredApprovals >= 2 &&
    otherAdmins.length >= 1 &&
    job.requestedByUserId === actor.id &&
    (!hasOtherAdminApproval || otherAdmins.length >= 2)
  ) {
    throw new Error(
      'Segregation of duties: another Administrator must provide approval for high-impact Production/Critical uninstallations.'
    );
  }

  job.approvedByUserIds.push(actor.id);
  job.approvedByNames.push(actor.name);
  if (job.approvedByUserIds.length >= job.requiredApprovals) {
    job.status = 'Queued';
  }
  appendAudit(
    db,
    actor,
    'UNINSTALL_JOB_APPROVED',
    'SoftwareUninstall',
    job.id,
    job.packageName,
    'Pending Approval',
    `${job.status} (${job.approvedByNames.length}/${job.requiredApprovals} approvals)`,
    job.reason
  );
  return job;
}

export async function executeUninstallJob(
  db: PatchPilotDatabase,
  uninstallJobId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>
): Promise<UninstallJob> {
  const job = (db.uninstallJobs ?? []).find((j) => j.id === uninstallJobId);
  if (!job) throw new Error('Uninstall job not found.');
  if (job.status === 'Pending Approval') {
    throw new Error(
      `Approval required (${job.approvedByUserIds.length}/${job.requiredApprovals} Administrator sign-off(s)) before execution.`
    );
  }
  if (job.status === 'Cancelled' || job.status === 'Completed') {
    throw new Error(`Uninstall job cannot run while ${job.status}.`);
  }

  if (job.maintenanceWindowId) {
    const mw = db.maintenanceWindows.find((m) => m.id === job.maintenanceWindowId);
    if (mw) {
      const mwCheck = validateMaintenanceWindowEligibility(
        mw,
        job.outsideWindowOverride,
        job.overrideReason || undefined,
        { checkTimeWindow: true }
      );
      if (!mwCheck.valid) {
        throw new Error(mwCheck.reason || 'Outside active maintenance window.');
      }
    }
  }

  const now = new Date().toISOString();
  job.startedAt = job.startedAt || now;
  job.status = 'Running';

  for (const target of job.targets) {
    if (target.status === 'Succeeded' || target.status === 'Skipped') continue;
    const asset = db.assets.find((a) => a.id === target.assetId);
    if (!asset) {
      target.status = 'Skipped';
      target.error = 'Asset no longer exists in inventory.';
      target.completedAt = now;
      continue;
    }

    if (isLocalHostAsset(asset)) {
      const adapter = resolveAdapterForAsset(asset);
      const res = adapter.uninstall
        ? await adapter.uninstall(asset, job.packageName)
        : {
            success: false,
            verifiedRemoved: false,
            adapterName: adapter.name,
            commandExecuted: 'Unsupported',
            logs: [],
            error: 'Adapter does not support uninstall.',
          };
      target.adapterUsed = res.adapterName;
      target.commandPreview = res.commandExecuted;
      target.completedAt = new Date().toISOString();
      if (res.success && res.verifiedRemoved) {
        target.status = 'Succeeded';
        target.verifiedRemoved = true;
        target.error = null;
        db.installedSoftware = db.installedSoftware.filter(
          (sw) =>
            !(
              sw.assetId === asset.id &&
              sw.name.trim().toLowerCase() === job.normalizedPackageName
            )
        );
        asset.lastScanAt = target.completedAt;
      } else {
        target.status = 'Failed';
        target.verifiedRemoved = false;
        target.error = res.error || 'Uninstallation failed.';
      }
      continue;
    }

    const onlineConn =
      asset.connectorId &&
      asset.connectorId !== 'local-host' &&
      asset.connectorId !== 'direct-probe'
        ? db.connectors.find((c) => c.id === asset.connectorId && c.status === 'Online')
        : undefined;

    if (onlineConn) {
      const existingConnJob = db.jobs.find(
        (j) =>
          j.jobType === 'Uninstall' &&
          j.connectorId === onlineConn.id &&
          j.uninstallPayload?.uninstallJobId === job.id &&
          j.targetAssetIds?.includes(asset.id) &&
          (j.state === 'Queued' || j.state === 'Running')
      );
      const connJobId = existingConnJob?.id || `job-${crypto.randomUUID().slice(0, 8)}`;
      if (!existingConnJob) {
        db.jobs.unshift({
          id: connJobId,
          deploymentId: null,
          connectorId: onlineConn.id,
          jobType: 'Uninstall',
          state: 'Queued',
          targetAssetIds: [asset.id],
          idempotencyKey: `idem-uninst-${job.id}-${asset.id}`,
          attempts: 0,
          maxRetries: 2,
          timeoutSeconds: 300,
          uninstallPayload: {
            uninstallJobId: job.id,
            packageName: job.packageName,
            sourceCategory: target.sourceCategory,
          },
          createdAt: now,
          updatedAt: now,
        });
      }
      target.status = 'Running';
      target.adapterUsed = `On-Premises Connector (${onlineConn.name})`;
      target.error = null;
      continue;
    }

    const adapter = resolveAdapterForAsset(asset);
    const res = adapter.uninstall
      ? await adapter.uninstall(asset, job.packageName)
      : {
          success: false,
          verifiedRemoved: false,
          adapterName: adapter.name,
          commandExecuted: 'Unsupported',
          logs: [],
          error: 'Remote uninstall requires an Online On-Premises Connector.',
        };
    target.adapterUsed = res.adapterName;
    target.commandPreview = res.commandExecuted;
    target.status = 'Failed';
    target.verifiedRemoved = false;
    target.error = res.error || 'Remote uninstall requires an Online On-Premises Connector.';
    target.completedAt = new Date().toISOString();
  }

  recomputeUninstallJobSummary(job, new Date().toISOString());
  assessAllAssetsAgainstUpdates(db);
  recordDailyTrendSnapshot(db);
  appendAudit(
    db,
    actor,
    'UNINSTALL_JOB_EXECUTED',
    'SoftwareUninstall',
    job.id,
    `${job.packageName} (${job.targets.length} host${job.targets.length === 1 ? '' : 's'})`,
    'Queued',
    `${job.status} (${job.successCount} removed, ${job.failureCount} failed)`,
    job.reason
  );
  return job;
}

export function cancelUninstallJob(
  db: PatchPilotDatabase,
  uninstallJobId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>
): UninstallJob {
  const job = (db.uninstallJobs ?? []).find((j) => j.id === uninstallJobId);
  if (!job) throw new Error('Uninstall job not found.');
  if (job.status === 'Completed' || job.status === 'Cancelled') {
    throw new Error(`Uninstall job is already ${job.status}.`);
  }
  const now = new Date().toISOString();
  const prev = job.status;
  job.status = 'Cancelled';
  job.completedAt = now;
  for (const t of job.targets) {
    if (t.status === 'Pending' || t.status === 'Running') {
      t.status = 'Skipped';
      t.error = `Cancelled by ${actor.name}`;
      t.completedAt = now;
    }
  }
  for (const cj of db.jobs) {
    if (
      cj.jobType === 'Uninstall' &&
      cj.uninstallPayload?.uninstallJobId === job.id &&
      (cj.state === 'Queued' || cj.state === 'Running')
    ) {
      cj.state = 'Cancelled';
      cj.updatedAt = now;
    }
  }
  recomputeUninstallJobSummary(job, now);
  job.status = 'Cancelled';
  appendAudit(
    db,
    actor,
    'UNINSTALL_JOB_CANCELLED',
    'SoftwareUninstall',
    job.id,
    job.packageName,
    prev,
    'Cancelled',
    `Cancelled by ${actor.name}`
  );
  return job;
}
