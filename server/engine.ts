import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  ApprovalRequest,
  Asset,
  AssetUpdateStatus,
  AuditEvent,
  DashboardSummary,
  Deployment,
  DeploymentTarget,
  PatchPilotDatabase,
  PromotionGateReport,
  UserAccount,
} from '../shared/types.ts';
import { resolveAdapterForAsset } from './adapters.ts';
import { createSeedDatabase } from './seed.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_FILE = path.join(DATA_DIR, 'patchpilot-db.json');

let dbState: PatchPilotDatabase | null = null;

export function getDatabase(): PatchPilotDatabase {
  if (dbState) return dbState;
  try {
    if (fs.existsSync(DB_FILE)) {
      const raw = fs.readFileSync(DB_FILE, 'utf8');
      dbState = JSON.parse(raw) as PatchPilotDatabase;
      return dbState;
    }
  } catch {
    // Fall back to fresh seed if persisted file is corrupted
  }
  dbState = createSeedDatabase();
  persistDatabase();
  return dbState;
}

export function resetDatabaseToSeed(): PatchPilotDatabase {
  dbState = createSeedDatabase();
  persistDatabase();
  return dbState;
}

export function persistDatabase(): void {
  if (!dbState) return;
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmpFile = `${DB_FILE}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(dbState, null, 2), 'utf8');
    fs.renameSync(tmpFile, DB_FILE);
  } catch {
    // Keep operating cleanly from memory if disk write fails
  }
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
  if (asset.connectorHealth === 'Unreachable' || asset.connectorHealth === 'Stale') {
    return false;
  }
  if (!asset.lastCheckInAt) return false;
  const ageHours = (Date.now() - new Date(asset.lastCheckInAt).getTime()) / 3600_000;
  return ageHours <= staleHours;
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
    const freshAndReachable = isAssetReachableAndFresh(asset, staleHours);
    const isCompliant = au.status === 'Compliant' && freshAndReachable && Boolean(au.verifiedAt);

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

  const overallCompliancePercent =
    applicableNonExcludedPairs > 0
      ? Math.round((compliantPairs / applicableNonExcludedPairs) * 1000) / 10
      : 100;

  const toArray = (map: Map<string, { compliant: number; total: number }>) =>
    Array.from(map.entries())
      .map(([label, v]) => ({
        label,
        compliant: v.compliant,
        total: v.total,
        percent: v.total > 0 ? Math.round((v.compliant / v.total) * 100) : 100,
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
      percent: total > 0 ? Math.round((v.compliant / total) * 100) : 100,
    };
  });

  const failedDeployments = db.deployments.filter(
    (d) => d.status === 'Failed' || d.status === 'Partially Completed' || d.status === 'Paused'
  );
  const activeDeployments = db.deployments.filter(
    (d) => d.status === 'Running' || d.status === 'Queued'
  );

  oldestCriticalList.sort((a, b) => b.ageDays - a.ageDays || b.cvssScore - a.cvssScore);

  // Sync today's point in 30-day trend
  const trend30Days = [...db.trendHistory];
  if (trend30Days.length > 0) {
    trend30Days[trend30Days.length - 1] = {
      date: new Date().toISOString().slice(0, 10),
      compliancePercent: Math.round(overallCompliancePercent),
      compliantPairs,
      nonCompliantPairs: applicableNonExcludedPairs - compliantPairs,
      excludedPairs,
    };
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

  // Check previous ring health
  for (const fa of fromAssets) {
    const au = db.assetUpdates.find((x) => x.assetId === fa.id && x.updateId === updateId);
    if (au && (au.status === 'Failed' || au.status === 'Rolled back')) {
      previousRingFailures.push({ assetId: fa.id, hostname: fa.hostname, status: au.status });
    }
  }

  for (const asset of toAssets) {
    const au = db.assetUpdates.find((x) => x.assetId === asset.id && x.updateId === updateId);
    if (!au || au.status === 'Not applicable' || au.status === 'Excluded') {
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
      update?.updateType === 'Firmware' &&
      ['Network Switch', 'Firewall', 'Router', 'Storage Array'].includes(asset.assetType) &&
      !hasRecentVerifiedBackup(db, asset.id)
    ) {
      missingBackupAssets.push({ assetId: asset.id, hostname: asset.hostname });
    }
  }

  const blocked =
    pendingPrerequisites.length > 0 ||
    unsupportedUpgradePaths.length > 0 ||
    missingBackupAssets.length > 0 ||
    previousRingFailures.length > 0;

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

export async function runDeploymentExecution(
  db: PatchPilotDatabase,
  deploymentId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  options?: { simulateFailureAssetId?: string }
): Promise<{ deployment: Deployment; pausedDueToThreshold: boolean }> {
  const deployment = db.deployments.find((d) => d.id === deploymentId);
  if (!deployment) throw new Error('Deployment not found');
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
  const failureThresholdPct =
    mw?.failureThresholdPercent ?? db.settings.defaultFailureThresholdPercent ?? 20;

  const targets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  if (targets.length === 0) throw new Error('No deployment targets configured');

  // Non-negotiable: Network & Storage firmware cannot deploy when prerequisites or required backups are missing
  if (update.updateType === 'Firmware' && deployment.requirePreBackup) {
    for (const target of targets) {
      const asset = db.assets.find((a) => a.id === target.assetId);
      if (
        asset &&
        ['Network Switch', 'Firewall', 'Router', 'Storage Array'].includes(asset.assetType) &&
        !hasRecentVerifiedBackup(db, asset.id)
      ) {
        throw new Error(
          `Deployment blocked: ${asset.hostname} lacks a verified pre-change configuration backup (< 7d). Capture backup before deploying firmware.`
        );
      }
      if (asset && update.prerequisites.length > 0) {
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
  }

  const jobId = `job-${crypto.randomUUID().slice(0, 8)}`;
  const nowStart = new Date().toISOString();
  deployment.status = 'Running';
  deployment.startedAt = deployment.startedAt ?? nowStart;
  deployment.pausedReason = null;

  db.jobs.unshift({
    id: jobId,
    deploymentId: deployment.id,
    connectorId: 'conn-nyc',
    jobType: 'Deployment',
    state: 'Running',
    idempotencyKey: `idem-${deployment.id}-${Date.now()}`,
    attempts: 1,
    maxRetries: 3,
    timeoutSeconds: 900,
    createdAt: nowStart,
    updatedAt: nowStart,
  });

  let successCount = 0;
  let failureCount = 0;
  let pausedDueToThreshold = false;

  const logEvent = (assetId: string | null, level: 'INFO' | 'WARN' | 'ERROR', message: string) => {
    db.jobEvents.unshift({
      id: `je-${crypto.randomUUID().slice(0, 8)}`,
      jobId,
      deploymentId: deployment.id,
      assetId,
      timestamp: new Date().toISOString(),
      level,
      message,
      isSimulated: true,
    });
  };

  for (let i = 0; i < targets.length; i++) {
    const target = targets[i];
    const asset = db.assets.find((a) => a.id === target.assetId);
    if (!asset) continue;

    // Skip already cancelled or succeeded targets (idempotent job processing)
    if (target.status === 'Succeeded' || target.status === 'Cancelled') {
      if (target.status === 'Succeeded') successCount++;
      continue;
    }

    if (pausedDueToThreshold) {
      target.status = 'Paused';
      logEvent(
        asset.id,
        'WARN',
        `[Simulated] Skipped ${asset.hostname} — rollout automatically paused after reaching failure threshold (${failureThresholdPct}%)`
      );
      continue;
    }

    // Honest unreachable handling: never mark unreachable device compliant or succeeded!
    if (asset.connectorHealth === 'Unreachable' || asset.connectorHealth === 'Stale') {
      target.status = 'Skipped';
      target.progressPercent = 0;
      target.lastError = asset.discoveryError || `Asset ${asset.connectorHealth}; left unresolved`;
      logEvent(
        asset.id,
        'WARN',
        `[Simulated] ${asset.hostname} is ${asset.connectorHealth} — remains unresolved and excluded from Compliant count.`
      );
      continue;
    }

    const adapter = resolveAdapterForAsset(asset);
    const forceFail = options?.simulateFailureAssetId === asset.id;

    target.attempts += 1;
    target.status = 'Installing';
    target.progressPercent = 50;

    const res = await adapter.deploy(asset, update, forceFail);
    for (const l of res.logs) {
      logEvent(asset.id, l.level, l.message);
    }

    const au = db.assetUpdates.find((x) => x.assetId === asset.id && x.updateId === update.id);

    if (!res.success) {
      target.status = 'Failed';
      target.progressPercent = 45;
      target.lastError = res.error || 'Deployment execution failed';
      failureCount++;
      if (au) {
        au.status = 'Failed';
        au.evidence = res.error || 'Simulated deployment failure';
        au.updatedAt = new Date().toISOString();
      }

      const evaluatedSoFar = i + 1;
      const failurePct = Math.round((failureCount / targets.length) * 100);
      if (failurePct >= failureThresholdPct || failureCount >= 1 && targets.length <= 4 && failurePct >= failureThresholdPct) {
        pausedDueToThreshold = true;
        deployment.pausedReason = `Automatic pause triggered: ${failureCount}/${targets.length} targets failed (${failurePct}% >= ${failureThresholdPct}% threshold) on ${asset.hostname}.`;
        logEvent(asset.id, 'ERROR', `[Simulated] ${deployment.pausedReason}`);
      } else if (evaluatedSoFar > 0 && failurePct >= failureThresholdPct) {
        pausedDueToThreshold = true;
      }
      continue;
    }

    // Post-installation verification scan (reboot message alone is NOT proof!)
    target.status = 'Verifying';
    target.progressPercent = 85;
    const verify = await adapter.verify(asset, update);
    if (verify.verified) {
      target.status = 'Succeeded';
      target.progressPercent = 100;
      target.lastError = null;
      target.verifiedByScanAt = new Date().toISOString();
      successCount++;
      asset.lastScanAt = target.verifiedByScanAt;
      asset.lastSuccessfulUpdateAt = target.verifiedByScanAt;
      if (update.updateType === 'OS Patch' || update.updateType === 'Firmware') {
        asset.osOrFirmwareVersion = verify.detectedVersion;
      } else if (update.updateType === 'Application Update') {
        const sw = db.installedSoftware.find(
          (s) => s.assetId === asset.id && update.title.toLowerCase().includes(s.name.toLowerCase().split(' ')[0])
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
      logEvent(asset.id, 'INFO', verify.evidence);
    } else {
      target.status = 'Failed';
      target.lastError = verify.error || 'Post-install verification failed';
      failureCount++;
      if (au) {
        au.status = 'Verification pending';
        au.evidence = verify.evidence;
        au.updatedAt = new Date().toISOString();
      }
      logEvent(asset.id, 'ERROR', verify.evidence);
    }
  }

  deployment.successCount = successCount;
  deployment.failureCount = failureCount;

  const hasSkippedUnreachable = targets.some((t) => t.status === 'Skipped');
  if (pausedDueToThreshold) {
    deployment.status = 'Paused';
  } else if (failureCount > 0 && successCount > 0) {
    deployment.status = 'Partially Completed';
    deployment.completedAt = new Date().toISOString();
  } else if (failureCount > 0) {
    deployment.status = 'Failed';
    deployment.completedAt = new Date().toISOString();
  } else if (hasSkippedUnreachable) {
    deployment.status = 'Partially Completed';
    deployment.completedAt = new Date().toISOString();
    deployment.pausedReason = 'Completed reachable targets; unreachable/stale targets remain unresolved.';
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
    pausedDueToThreshold ? 'DEPLOYMENT_AUTO_PAUSED' : 'DEPLOYMENT_EXECUTED',
    'Deployment',
    deployment.id,
    deployment.name,
    'Approved / Running',
    `${deployment.status} (${successCount} verified, ${failureCount} failed)`,
    deployment.pausedReason || 'Simulated adapter execution completed with post-install verification.'
  );

  persistDatabase();
  return { deployment, pausedDueToThreshold };
}

export function sanitizeForExport(val: unknown): string {
  const s = String(val ?? '');
  // Neutralize spreadsheet formula injection and wrap cleanly in CSV quotes
  const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return `"${safe.replace(/"/g, '""')}"`;
}
