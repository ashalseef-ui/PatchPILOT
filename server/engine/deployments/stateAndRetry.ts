import os from 'node:os';
import type {
  Asset,
  Deployment,
  DeploymentExecutionSummary,
  PatchPilotDatabase,
  UserAccount,
} from '../../../shared/types/index.ts';
import { isLocalHostAsset } from '../../adapters/index.ts';
import { isWindowsAssetForAgentlessScan } from '../../remote-scan/index.ts';
import { getTenantDatabase, runInTenantContext } from '../../storage/index.ts';
import { appendAudit, persistDatabase } from '../context.ts';
import { pushJobEvent } from '../deploymentHelpers.ts';
import { registerDeferredRetryTimer } from '../retryTimers.ts';
import type { RunDeploymentExecutionOptions, UnsavedDeploymentRecord } from './types.ts';

// Tracks deployments that used one-time inline credentials in THIS server process only.
// Cleared automatically on server restart so retries safely ask for credentials again (Fix #6).
export const ephemeralCredDeploymentIds = new Set<string>();

export const unsavedDeployments = new Map<string, UnsavedDeploymentRecord>();

export function markDeploymentEphemeralCredentials(deploymentId: string): void {
  ephemeralCredDeploymentIds.add(deploymentId);
}

export function isDeploymentCredentialReentryRequired(deployment: Deployment): boolean {
  return Boolean(deployment.requiresCredentialReentry) && !ephemeralCredDeploymentIds.has(deployment.id);
}

export function getUnsavedDeployments(tenantId: string): UnsavedDeploymentRecord[] {
  return Array.from(unsavedDeployments.values()).filter((r) => r.tenantId === tenantId);
}

export function retrySaveDeployment(
  tenantId: string,
  deploymentId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  persistOverride?: () => void
): { ok: true; deployment: Deployment } | { ok: false; status: number; error: string } {
  const db = getTenantDatabase(tenantId);
  const deployment = db.deployments.find((d) => d.id === deploymentId);
  if (!deployment) return { ok: false, status: 404, error: 'Deployment not found.' };
  const prevStatus = deployment.status;
  const prevSummaryStatus = deployment.executionSummary?.overallStatus;
  const prevError = deployment.unsavedError;
  const prevAt = deployment.unsavedAt;

  // Restore true outcome before attempting save-only persistence (never re-runs device changes).
  const allTargets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  const totalSuccess = allTargets.filter((t) => t.status === 'Succeeded').length;
  const totalFailure = allTargets.filter((t) => t.status === 'Failed').length;
  const totalReboot = allTargets.filter((t) => t.status === 'Reboot Required').length;
  const totalUnverified = allTargets.filter((t) => t.status === 'Unverified').length;
  const totalNotExecuted = allTargets.filter((t) => t.status === 'Not executed').length;

  deployment.status =
    totalReboot > 0
      ? 'Paused'
      : totalFailure > 0 && totalSuccess > 0
        ? 'Partially Completed'
        : totalFailure > 0
          ? 'Failed'
          : totalUnverified > 0 || totalNotExecuted > 0
            ? 'Partially Completed'
            : 'Completed';
  deployment.unsavedError = null;
  deployment.unsavedAt = null;
  if (deployment.executionSummary) {
    deployment.executionSummary.overallStatus =
      totalReboot > 0
        ? 'Paused'
        : totalFailure > 0 && totalSuccess > 0
          ? 'Partially Completed'
          : totalFailure > 0
            ? 'Failed'
            : totalUnverified > 0 || totalNotExecuted > 0
              ? 'Partially Completed'
              : 'Completed';
  }

  try {
    appendAudit(
      db,
      actor,
      'DEPLOYMENT_SAVE_RETRIED',
      'Deployment',
      deployment.id,
      deployment.name,
      prevStatus,
      deployment.status,
      'Retried saving deployment results only (device changes were not re-run)'
    );
    (persistOverride ?? persistDatabase)();
    unsavedDeployments.delete(deployment.id);
    return { ok: true, deployment };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Save failed again.';
    deployment.status = 'Unsaved';
    deployment.unsavedError = msg;
    deployment.unsavedAt = prevAt || new Date().toISOString();
    if (deployment.executionSummary && prevSummaryStatus) {
      deployment.executionSummary.overallStatus = prevSummaryStatus;
    }
    unsavedDeployments.set(deployment.id, {
      tenantId,
      deploymentId: deployment.id,
      deploymentName: deployment.name,
      error: msg,
      at: deployment.unsavedAt,
    });
    return { ok: false, status: 500, error: prevError ? msg : `Failed to save deployment result: ${msg}` };
  }
}

export function isTransportSupportedForAsset(
  db: PatchPilotDatabase,
  asset: Asset
): { supported: boolean; reason: string | null } {
  if (isLocalHostAsset(asset)) return { supported: true, reason: null };
  const hasOnlineConn = db.connectors.some(
    (c) => c.id === asset.connectorId && c.status === 'Online'
  );
  if (hasOnlineConn) return { supported: true, reason: null };
  if (os.platform() === 'win32' && isWindowsAssetForAgentlessScan(asset)) {
    return { supported: true, reason: null };
  }
  if (asset.connectionMethod === 'Manual / CSV' && !asset.connectorId) {
    return {
      supported: false,
      reason: 'No supported execution transport (Manual / CSV asset has no online connector or WinRM path).',
    };
  }
  return {
    supported: false,
    reason: 'No supported remote execution transport available for this host OS/platform.',
  };
}

export function scheduleDeferredInstallRetry(params: {
  tenantId: string;
  deploymentId: string;
  assetId: string;
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>;
  delayMs: number;
  options: RunDeploymentExecutionOptions;
  executePass: (
    db: PatchPilotDatabase,
    deploymentId: string,
    actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
    options: RunDeploymentExecutionOptions
  ) => Promise<unknown>;
  directDbForTest?: PatchPilotDatabase;
}): void {
  const { tenantId, deploymentId, assetId, actor, delayMs, options, executePass, directDbForTest } = params;
  registerDeferredRetryTimer(deploymentId, assetId, delayMs, () => {
    const runPass = async () => {
      try {
        const db = directDbForTest ?? getTenantDatabase(tenantId);
        const dep = db.deployments.find((d) => d.id === deploymentId);
        if (!dep) return;
        if (dep.status === 'Cancelled' || dep.status === 'Rolled Back' || dep.status === 'Running') {
          return;
        }
        await executePass(db, deploymentId, actor, {
          ...options,
          tenantId,
          targetAssetIds: [assetId],
          isDeferredRetryPass: true,
        });
      } catch (err) {
        try {
          const db = directDbForTest ?? getTenantDatabase(tenantId);
          const dep = db.deployments.find((d) => d.id === deploymentId);
          if (dep) {
            pushJobEvent(
              db,
              dep.executionSummary?.jobId || `job-retry-${deploymentId}`,
              deploymentId,
              assetId,
              'WARN',
              `Deferred background retry skipped: ${err instanceof Error ? err.message : 'Unable to resume install'}`
            );
            if (!options.skipPersist) persistDatabase();
          }
        } catch {
          // ignore cleanup logging error
        }
      }
    };

    if (tenantId) {
      void runInTenantContext(tenantId, runPass);
    } else {
      void runPass();
    }
  });
}

export function formatDelayLabel(delayMs: number): string {
  if (delayMs >= 60_000) {
    const mins = Math.round(delayMs / 60_000);
    return `${mins} min`;
  }
  return `${Math.max(1, Math.round(delayMs / 1000))} sec`;
}

export function finalizeExecutionSummary(
  summary: DeploymentExecutionSummary,
  nowEnd: string,
  stoppedByUser: boolean,
  pausedDueToThreshold: boolean
): void {
  summary.succeededCount = summary.targets.filter((t) => t.status === 'Succeeded').length;
  summary.rebootRequiredCount = summary.targets.filter((t) => t.status === 'Reboot Required').length;
  summary.deferredCount = summary.targets.filter((t) => t.status === 'Deferred').length;
  summary.skippedCount = summary.targets.filter((t) => t.status === 'Skipped').length;
  summary.skippedExcludedCount = summary.targets.filter((t) => t.skippedExcluded).length;
  summary.failedCount = summary.targets.filter((t) => t.status === 'Failed').length;
  summary.authFailedCount = summary.targets.filter((t) => t.failureType === 'Auth Failed').length;
  summary.safetyFailedCount = summary.targets.filter((t) => t.failureType === 'Safety Failed').length;
  summary.execFailedCount = summary.targets.filter((t) => t.failureType === 'Exec Failed').length;
  summary.wakeTimeoutCount = summary.targets.filter((t) => t.failureType === 'Wake Timeout').length;
  summary.queuedCount = summary.targets.filter((t) => t.status === 'Queued' || t.status === 'Waiting WoL').length;
  summary.unverifiedCount = summary.targets.filter((t) => t.status === 'Unverified').length;
  summary.notExecutedCount = summary.targets.filter((t) => t.status === 'Not executed').length;
  summary.retriedCount = summary.targets.filter((t) => t.retriedTransientError).length;
  summary.completedAt = summary.deferredCount > 0 || summary.queuedCount > 0 ? null : nowEnd;

  if (stoppedByUser) {
    summary.overallStatus = 'Stopped';
  } else if (pausedDueToThreshold) {
    summary.overallStatus = 'Paused';
  } else if (summary.queuedCount > 0 && summary.succeededCount === 0 && summary.failedCount === 0) {
    summary.overallStatus = 'Running';
  } else if (summary.deferredCount > 0 && summary.failedCount === 0 && summary.succeededCount === 0) {
    summary.overallStatus = 'Deferred';
  } else if (summary.deferredCount > 0 || summary.rebootRequiredCount > 0) {
    summary.overallStatus = 'Paused';
  } else if (summary.failedCount > 0 && summary.succeededCount > 0) {
    summary.overallStatus = 'Partially Completed';
  } else if (summary.failedCount > 0) {
    summary.overallStatus = 'Failed';
  } else if (summary.unverifiedCount > 0 || summary.notExecutedCount > 0) {
    summary.overallStatus = 'Partially Completed';
  } else if (summary.skippedCount > 0 || summary.queuedCount > 0) {
    summary.overallStatus = 'Partially Completed';
  } else {
    summary.overallStatus = 'Completed';
  }
}
