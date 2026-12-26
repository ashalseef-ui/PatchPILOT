import type {
  DeploymentTarget,
  PatchPilotDatabase,
  UserAccount,
} from '../../shared/types/index.ts';
import {
  addActivityStep,
  appendAudit,
  finishActivity,
  startActivity,
} from '../logging-audit/index.ts';
import { cleanupOrphanedPartFiles, resolvePatchRepoDir } from '../patch-repo/index.ts';
import {
  getPlatformState,
  getTenantDatabase,
  persistTenantDatabase,
  runInTenantContext,
} from '../storage/index.ts';
import { pushJobEvent } from './deploymentHelpers.ts';
import { runDeploymentExecution } from './deployments/index.ts';
import {
  isDeploymentCredentialReentryRequired,
  scheduleDeferredInstallRetry,
} from './deployments/stateAndRetry.ts';
import type { RunDeploymentExecutionOptions } from './deployments/types.ts';
import { recomputeUninstallJobSummary } from './uninstallHelpers.ts';

const SYSTEM_RECOVERY_ACTOR: Pick<UserAccount, 'id' | 'name' | 'role'> = {
  id: 'system-recovery',
  name: 'System Crash Recovery',
  role: 'Administrator',
};

const IN_FLIGHT_TARGET_STATUSES = new Set<DeploymentTarget['status']>([
  'Installing',
  'Verifying',
  'Backing Up',
  'Downloading',
  'Waiting WoL',
]);

export interface TenantRecoveryReport {
  tenantId: string;
  recoveredDeployments: number;
  recoveredRollbacks: number;
  recoveredUninstallJobs: number;
  recoveredDomainScans: number;
  cleanedPartFiles: number;
  rearmedDeferredRetries: number;
  deferredSkippedReentryCount: number;
}

export interface StartupRecoverySummary {
  tenantsChecked: number;
  totalRecoveredDeployments: number;
  totalRecoveredRollbacks: number;
  totalRecoveredUninstallJobs: number;
  totalRecoveredDomainScans: number;
  totalCleanedPartFiles: number;
  totalRearmedDeferredRetries: number;
  reports: TenantRecoveryReport[];
}

export function rearmDeferredRetriesForTenant(
  db: PatchPilotDatabase,
  tenantId: string,
  options?: {
    nowMs?: number;
    executePass?: (
      targetDb: PatchPilotDatabase,
      deploymentId: string,
      actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
      execOptions: RunDeploymentExecutionOptions
    ) => Promise<unknown>;
    directDbForTest?: PatchPilotDatabase;
    skipPersist?: boolean;
  }
): { rearmedCount: number; skippedReentryCount: number; changed: boolean } {
  const nowMs = options?.nowMs ?? Date.now();
  const executePass = options?.executePass ?? runDeploymentExecution;
  let rearmedCount = 0;
  let skippedReentryCount = 0;
  let changed = false;

  for (const dep of db.deployments) {
    if (dep.status !== 'Paused' || !dep.executionSummary) continue;
    const summaryTargets = dep.executionSummary.targets ?? [];
    const deferredTargets = summaryTargets.filter(
      (rt) => rt.status === 'Deferred' && Boolean(rt.deferredRetryScheduledAt)
    );
    if (deferredTargets.length === 0) continue;

    const needsReentry = isDeploymentCredentialReentryRequired(dep);
    const allTargets = db.deploymentTargets.filter((dt) => dt.deploymentId === dep.id);
    const actor: Pick<UserAccount, 'id' | 'name' | 'role'> = {
      id: dep.executionSummary.initiatedByUserId || SYSTEM_RECOVERY_ACTOR.id,
      name: dep.executionSummary.initiatedByName || SYSTEM_RECOVERY_ACTOR.name,
      role: 'Administrator',
    };

    for (const rt of deferredTargets) {
      const target = allTargets.find((dt) => dt.assetId === rt.assetId);
      if (
        !target ||
        target.status === 'Succeeded' ||
        target.status === 'Cancelled' ||
        target.status === 'Rolled Back'
      ) {
        continue;
      }

      if (needsReentry) {
        const msg =
          'Deferred auto-retry paused after server restart: re-enter one-time login credentials to retry this device.';
        target.status = 'Paused';
        target.lastError = msg;
        rt.deferredRetryScheduledAt = null;
        rt.error = msg;
        pushJobEvent(
          db,
          dep.executionSummary.jobId || `job-recover-${dep.id}`,
          dep.id,
          rt.assetId,
          'WARN',
          `${rt.hostname}: ${msg}`
        );
        skippedReentryCount++;
        changed = true;
        continue;
      }

      const scheduledMs = Date.parse(rt.deferredRetryScheduledAt!);
      const remainingMs = Number.isFinite(scheduledMs) ? Math.max(2_000, scheduledMs - nowMs) : 2_000;
      scheduleDeferredInstallRetry({
        tenantId,
        deploymentId: dep.id,
        assetId: rt.assetId,
        actor,
        delayMs: remainingMs,
        options: {
          tenantId,
          targetAssetIds: [rt.assetId],
          enforceTransportSupport: true,
          skipPersist: options?.skipPersist,
        },
        executePass,
        directDbForTest: options?.directDbForTest,
      });
      pushJobEvent(
        db,
        dep.executionSummary.jobId || `job-recover-${dep.id}`,
        dep.id,
        rt.assetId,
        'INFO',
        `Re-armed deferred background retry for ${rt.hostname} (${Math.ceil(remainingMs / 1000)}s remaining) after server restart.`
      );
      rearmedCount++;
      changed = true;
    }
  }

  return { rearmedCount, skippedReentryCount, changed };
}

/**
 * Reconciles interrupted in-flight work left behind by an unexpected server crash or restart.
 * Preserves completed targets and leaves unfinished targets cleanly resumable.
 */
export function reconcileTenantInterruptedWork(
  db: PatchPilotDatabase,
  tenantId: string,
  options?: {
    nowIso?: string;
    skipPartCleanup?: boolean;
    skipDeferredRearm?: boolean;
    skipActivityNotice?: boolean;
    directDbForTest?: PatchPilotDatabase;
    executePass?: (
      targetDb: PatchPilotDatabase,
      deploymentId: string,
      actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
      execOptions: RunDeploymentExecutionOptions
    ) => Promise<unknown>;
  }
): { report: TenantRecoveryReport; changed: boolean } {
  const now = options?.nowIso ?? new Date().toISOString();
  const nowMs = Date.parse(now) || Date.now();
  let changed = false;

  let recoveredDeployments = 0;
  let recoveredRollbacks = 0;
  let recoveredUninstallJobs = 0;
  let recoveredDomainScans = 0;
  let cleanedPartFiles = 0;

  // 1. Reconcile deployments left in 'Running' (unless actively owned by remote online connectors)
  for (const dep of db.deployments) {
    if (dep.status === 'Running') {
      const hasPendingRemoteConnectorJob = db.jobs.some(
        (j) =>
          j.deploymentId === dep.id &&
          j.jobType === 'Deployment' &&
          (j.state === 'Running' || j.state === 'Queued') &&
          j.connectorId !== 'local-host' &&
          j.connectorId !== 'direct-probe'
      );
      if (hasPendingRemoteConnectorJob) {
        continue;
      }

      const targets = db.deploymentTargets.filter((t) => t.deploymentId === dep.id);
      let pausedTargetCount = 0;
      for (const target of targets) {
        if (IN_FLIGHT_TARGET_STATUSES.has(target.status)) {
          target.status = 'Paused';
          target.progressPercent = 0;
          target.lastError =
            'Interrupted by unexpected server restart before this device finished. Completed devices were preserved; run or retry remaining devices.';
          pausedTargetCount++;
        }
      }

      const totalSuccess = targets.filter((t) => t.status === 'Succeeded').length;
      const totalFailure = targets.filter((t) => t.status === 'Failed').length;
      dep.status = 'Paused';
      dep.completedAt = null;
      dep.successCount = totalSuccess;
      dep.failureCount = totalFailure;
      dep.pausedReason = `Server restarted while rollout was active (${totalSuccess} succeeded preserved${pausedTargetCount > 0 ? `, ${pausedTargetCount} interrupted` : ''}). Click Run Live Execution to resume remaining device(s).`;

      if (dep.executionSummary && dep.executionSummary.overallStatus === 'Running') {
        dep.executionSummary.overallStatus = 'Paused';
        dep.executionSummary.completedAt = null;
      }

      const activeLocalJobs = db.jobs.filter(
        (j) =>
          j.deploymentId === dep.id &&
          j.jobType === 'Deployment' &&
          j.state === 'Running' &&
          (j.connectorId === 'local-host' || j.connectorId === 'direct-probe')
      );
      for (const job of activeLocalJobs) {
        job.state = 'Paused';
        job.updatedAt = now;
      }

      pushJobEvent(
        db,
        activeLocalJobs[0]?.id || dep.executionSummary?.jobId || `job-recover-${dep.id}`,
        dep.id,
        null,
        'WARN',
        dep.pausedReason
      );
      appendAudit(
        db,
        SYSTEM_RECOVERY_ACTOR,
        'DEPLOYMENT_CRASH_RECOVERED',
        'Deployment',
        dep.id,
        dep.name,
        'Running',
        'Paused',
        dep.pausedReason
      );
      recoveredDeployments++;
      changed = true;
    }

    // Reconcile rollback jobs interrupted mid-run
    if (dep.rollbackSummary?.overallStatus === 'Running') {
      const hasPendingConnectorRb = db.jobs.some(
        (j) =>
          j.deploymentId === dep.id &&
          j.jobType === 'Rollback' &&
          (j.state === 'Running' || j.state === 'Queued') &&
          j.connectorId !== 'local-host' &&
          j.connectorId !== 'direct-probe'
      );
      if (!hasPendingConnectorRb) {
        dep.rollbackSummary.overallStatus =
          dep.rollbackSummary.revertedCount > 0 ? 'Partially Completed' : 'Failed';
        dep.rollbackSummary.completedAt = now;
        for (const job of db.jobs) {
          if (
            job.deploymentId === dep.id &&
            job.jobType === 'Rollback' &&
            job.state === 'Running' &&
            (job.connectorId === 'local-host' || job.connectorId === 'direct-probe')
          ) {
            job.state = dep.rollbackSummary.overallStatus === 'Failed' ? 'Failed' : 'Partially Completed';
            job.updatedAt = now;
          }
        }
        recoveredRollbacks++;
        changed = true;
      }
    }
  }

  // 2. Reconcile uninstall jobs left in 'Running'
  for (const job of db.uninstallJobs ?? []) {
    if (job.status !== 'Running') continue;
    let hasConnectorRunning = false;
    let hasPendingOrResetTargets = false;

    for (const target of job.targets) {
      if (target.status === 'Pending') {
        hasPendingOrResetTargets = true;
        continue;
      }
      if (target.status === 'Running') {
        const connectorOwned = db.jobs.some(
          (cj) =>
            cj.jobType === 'Uninstall' &&
            cj.uninstallPayload?.uninstallJobId === job.id &&
            cj.targetAssetIds?.includes(target.assetId) &&
            (cj.state === 'Queued' || cj.state === 'Running') &&
            cj.connectorId !== 'local-host' &&
            cj.connectorId !== 'direct-probe'
        );
        if (connectorOwned) {
          hasConnectorRunning = true;
        } else {
          target.status = 'Pending';
          target.error = 'Interrupted by server restart; ready to retry.';
          hasPendingOrResetTargets = true;
        }
      }
    }

    if (hasConnectorRunning) continue;

    if (hasPendingOrResetTargets) {
      job.status = 'Queued';
      job.completedAt = null;
      job.successCount = job.targets.filter((t) => t.status === 'Succeeded').length;
      job.failureCount = job.targets.filter((t) => t.status === 'Failed').length;
      job.skippedCount = job.targets.filter((t) => t.status === 'Skipped').length;
    } else {
      recomputeUninstallJobSummary(job, now);
    }

    appendAudit(
      db,
      SYSTEM_RECOVERY_ACTOR,
      'UNINSTALL_CRASH_RECOVERED',
      'SoftwareUninstall',
      job.id,
      job.packageName,
      'Running',
      job.status,
      'Reconciled interrupted uninstall job after server restart'
    );
    recoveredUninstallJobs++;
    changed = true;
  }

  // 3. Reconcile domain scan jobs left in 'Running'
  for (const scanJob of db.domainScanJobs ?? []) {
    if (scanJob.status !== 'Running') continue;
    scanJob.status = 'Failed';
    scanJob.completedAt = now;
    scanJob.error = 'Discovery scan was interrupted by an unexpected server restart.';
    scanJob.warnings = [
      ...(scanJob.warnings ?? []),
      'Scan interrupted by server restart; start a fresh scan to continue.',
    ];
    recoveredDomainScans++;
    changed = true;
  }

  // 4. Clean up abandoned .download-*.part fragments across configured patch repo
  if (!options?.skipPartCleanup && db.settings?.localPatchRepoPath) {
    try {
      const repoDir = resolvePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
      cleanedPartFiles = cleanupOrphanedPartFiles(repoDir, 0);
    } catch {
      /* ignore invalid/unaccessible custom path on boot */
    }
  }

  // 5. Re-arm persisted 3-minute deferred install retries that survived reboot
  let rearmedDeferredRetries = 0;
  let deferredSkippedReentryCount = 0;
  if (!options?.skipDeferredRearm) {
    const retryRes = rearmDeferredRetriesForTenant(db, tenantId, {
      nowMs,
      executePass: options?.executePass,
      directDbForTest: options?.directDbForTest,
    });
    rearmedDeferredRetries = retryRes.rearmedCount;
    deferredSkippedReentryCount = retryRes.skippedReentryCount;
    if (retryRes.changed) changed = true;
  }

  const report: TenantRecoveryReport = {
    tenantId,
    recoveredDeployments,
    recoveredRollbacks,
    recoveredUninstallJobs,
    recoveredDomainScans,
    cleanedPartFiles,
    rearmedDeferredRetries,
    deferredSkippedReentryCount,
  };

  if (
    !options?.skipActivityNotice &&
    (recoveredDeployments > 0 ||
      recoveredRollbacks > 0 ||
      recoveredUninstallJobs > 0 ||
      recoveredDomainScans > 0 ||
      cleanedPartFiles > 0 ||
      rearmedDeferredRetries > 0 ||
      deferredSkippedReentryCount > 0)
  ) {
    const parts: string[] = [];
    if (recoveredDeployments > 0) parts.push(`${recoveredDeployments} rollout${recoveredDeployments === 1 ? '' : 's'} paused (completed devices preserved)`);
    if (recoveredRollbacks > 0) parts.push(`${recoveredRollbacks} rollback${recoveredRollbacks === 1 ? '' : 's'} reconciled`);
    if (recoveredUninstallJobs > 0) parts.push(`${recoveredUninstallJobs} uninstall job${recoveredUninstallJobs === 1 ? '' : 's'} re-queued`);
    if (recoveredDomainScans > 0) parts.push(`${recoveredDomainScans} interrupted scan${recoveredDomainScans === 1 ? '' : 's'} closed`);
    if (cleanedPartFiles > 0) parts.push(`${cleanedPartFiles} partial temp file${cleanedPartFiles === 1 ? '' : 's'} cleaned`);
    if (rearmedDeferredRetries > 0) parts.push(`${rearmedDeferredRetries} deferred retry${rearmedDeferredRetries === 1 ? '' : 'ies'} re-armed`);
    if (deferredSkippedReentryCount > 0) parts.push(`${deferredSkippedReentryCount} awaiting credential re-entry`);

    const targetView =
      recoveredDeployments > 0 || recoveredRollbacks > 0 || rearmedDeferredRetries > 0 || deferredSkippedReentryCount > 0
        ? 'deployments'
        : recoveredDomainScans > 0
          ? 'domain-scan'
          : recoveredUninstallJobs > 0
            ? 'assets'
            : 'updates';
    const actId = startActivity(tenantId || 'tenant-default', {
      kind: 'recovery',
      title: 'Startup Crash Recovery',
      targetLabel: db.settings?.orgName || 'Workspace',
      currentStep: 'Recovered interrupted operations from SQLite checkpoint',
      targetView,
      totalCount: parts.length,
    });
    for (const part of parts) {
      addActivityStep(tenantId || 'tenant-default', actId, {
        label: part,
        status: 'warning',
      });
    }
    finishActivity(
      tenantId || 'tenant-default',
      actId,
      'warning',
      `Recovered after unexpected restart: ${parts.join(', ')}.`
    );
  }

  return {
    changed,
    report,
  };
}

/**
 * Boot-time failsafe entry point: walks every configured tenant workspace, reconciles
 * any work interrupted by a prior crash, cleans leftover partial download fragments,
 * re-arms deferred retry timers, and persists changes cleanly to SQLite.
 */
export function reconcileInterruptedWorkOnStartup(): StartupRecoverySummary {
  const platform = getPlatformState();
  const reports: TenantRecoveryReport[] = [];

  for (const tenant of platform.tenants) {
    runInTenantContext(tenant.id, () => {
      const db = getTenantDatabase(tenant.id);
      const { report, changed } = reconcileTenantInterruptedWork(db, tenant.id);
      if (changed) {
        try {
          persistTenantDatabase(tenant.id);
        } catch (err) {
          console.error(
            `[recovery] Failed persisting crash recovery state for tenant ${tenant.id}:`,
            err instanceof Error ? err.message : err
          );
        }
      }
      reports.push(report);
    });
  }

  const summary: StartupRecoverySummary = {
    tenantsChecked: reports.length,
    totalRecoveredDeployments: reports.reduce((s, r) => s + r.recoveredDeployments, 0),
    totalRecoveredRollbacks: reports.reduce((s, r) => s + r.recoveredRollbacks, 0),
    totalRecoveredUninstallJobs: reports.reduce((s, r) => s + r.recoveredUninstallJobs, 0),
    totalRecoveredDomainScans: reports.reduce((s, r) => s + r.recoveredDomainScans, 0),
    totalCleanedPartFiles: reports.reduce((s, r) => s + r.cleanedPartFiles, 0),
    totalRearmedDeferredRetries: reports.reduce((s, r) => s + r.rearmedDeferredRetries, 0),
    reports,
  };

  if (
    summary.totalRecoveredDeployments > 0 ||
    summary.totalRecoveredRollbacks > 0 ||
    summary.totalRecoveredUninstallJobs > 0 ||
    summary.totalRecoveredDomainScans > 0 ||
    summary.totalCleanedPartFiles > 0 ||
    summary.totalRearmedDeferredRetries > 0
  ) {
    console.info(
      `[recovery] Startup failsafe check complete: deployments=${summary.totalRecoveredDeployments}, rollbacks=${summary.totalRecoveredRollbacks}, uninstalls=${summary.totalRecoveredUninstallJobs}, scans=${summary.totalRecoveredDomainScans}, orphanPartsCleaned=${summary.totalCleanedPartFiles}, deferredRetriesRearmed=${summary.totalRearmedDeferredRetries}`
    );
  }

  return summary;
}
