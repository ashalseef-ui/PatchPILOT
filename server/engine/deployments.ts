import crypto from 'node:crypto';
import os from 'node:os';
import { analyzeRolloutFailures } from '../../shared/errorHints.ts';
import type {
  Asset,
  Deployment,
  DeploymentExecutionSummary,
  DeploymentTarget,
  DeploymentTargetExecutionReport,
  MaintenanceWindow,
  PatchPilotDatabase,
  PreInstallSafetyCheck,
  UpdateItem,
  UserAccount,
} from '../../shared/types.ts';
import {
  isLocalHostAsset,
  resolveAdapterForAsset,
  type DeploymentExecutionResult,
  type VerificationResult,
} from '../adapters.ts';
import { findVerifiedStagedPatchForUpdate } from '../patchRepo.ts';
import {
  type VaultedCredentialContext,
  isWindowsAssetForAgentlessScan,
  runRemoteWindowsDeploy,
  verifyRemoteWindowsUpdate,
} from '../remoteScan.ts';
import {
  addActivityStep,
  finishActivity,
  getActivityAbortSignal,
  isActivityCancelled,
  setActivityProgress,
  startActivity,
  updateActivityStep,
} from '../services/activityTracker.ts';
import { getCurrentTenantId, getTenantDatabase, runInTenantContext } from '../storage.ts';
import { appendAudit, persistDatabase } from './context.ts';
import {
  applyTargetVerifiedSuccess,
  maybePauseForFailureThreshold,
  orderAndBatchTargets,
  pushJobEvent,
  resolveConnectorForTargets,
  resolveWindowsDeployCredentialContext,
} from './deploymentHelpers.ts';
import { hasRecentVerifiedBackup, validateMaintenanceWindowEligibility } from './gates.ts';
import { findActiveApprovedExclusion, sweepExpiredExclusions } from './exclusions.ts';
import { sendWakeOnLanPacket } from '../services/wol.ts';
import { WORKFLOW_LIMITS } from '../../shared/workflowLimits.ts';
import {
  abortableSleep,
  DEFERRED_RETRY_DELAY_MS,
  DEVICE_INSTALL_TIMEOUT_MS,
  isRemoteLoginAuthError,
  isTransientInstallError,
  runPreInstallSafetyCheck,
  withTimeoutAbort,
} from './preInstallChecks.ts';
import {
  cancelDeferredInstallRetries,
  registerDeferredRetryTimer,
} from './retryTimers.ts';
import { executeDeploymentRollback, rollbackDeployment } from './rollback.ts';

export { cancelDeferredInstallRetries };

export {
  applyConnectorJobResult,
  executeDeploymentRollback,
  rollbackDeployment,
  verifyRebootedDeployment,
} from './connectorResults.ts';

export { orchestratePostPatchReboots } from './rebootOrchestration.ts';

export type SafetyCheckerFn = (
  asset: Asset,
  update: UpdateItem,
  options: {
    isLocal: boolean;
    credCtx: VaultedCredentialContext | null;
    signal?: AbortSignal;
    checkDisk?: boolean;
    createRestorePoint?: boolean;
    suspendBitlocker?: boolean;
  }
) => Promise<PreInstallSafetyCheck>;

export type DeployExecutorFn = (params: {
  asset: Asset;
  update: UpdateItem;
  stagedPayload: { filename: string; sha256: string; absolutePath: string } | null;
  credCtx: VaultedCredentialContext | null;
  isLocal: boolean;
  signal: AbortSignal;
}) => Promise<{ deployRes: DeploymentExecutionResult; verifyRes: VerificationResult | null; adapterName: string }>;

export interface RunDeploymentExecutionOptions {
  referenceIsoDate?: string;
  skipPersist?: boolean;
  tenantId?: string;
  ephemeralDomainCtx?: VaultedCredentialContext | null;
  overrideCredentialRefId?: string | null;
  targetAssetIds?: string[];
  perDeviceTimeoutMs?: number;
  deferredRetryDelayMs?: number;
  isDeferredRetryPass?: boolean;
  skipPreInstallCheck?: boolean;
  sequencingStrategy?: MaintenanceWindow['sequencingStrategy'];
  autoRollbackOnFailure?: boolean;
  safetyChecker?: SafetyCheckerFn;
  deployExecutor?: DeployExecutorFn;
  wolSender?: (macAddress: string) => Promise<{ mac: string; success: boolean; error?: string }>;
  wolTimeoutMs?: number;
  wolPollIntervalMs?: number;
  reachabilityProbe?: (asset: Asset) => Promise<boolean>;
  persistFn?: () => void;
  enforceTransportSupport?: boolean;
}

// Tracks deployments that used one-time inline credentials in THIS server process only.
// Cleared automatically on server restart so retries safely ask for credentials again (Fix #6).
const ephemeralCredDeploymentIds = new Set<string>();

export interface UnsavedDeploymentRecord {
  tenantId: string;
  deploymentId: string;
  deploymentName: string;
  error: string;
  at: string;
}

const unsavedDeployments = new Map<string, UnsavedDeploymentRecord>();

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

function scheduleDeferredInstallRetry(params: {
  tenantId: string;
  deploymentId: string;
  assetId: string;
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>;
  delayMs: number;
  options: RunDeploymentExecutionOptions;
  directDbForTest?: PatchPilotDatabase;
}): void {
  const { tenantId, deploymentId, assetId, actor, delayMs, options, directDbForTest } = params;
  registerDeferredRetryTimer(deploymentId, assetId, delayMs, () => {
    const runPass = async () => {
      try {
        const db = directDbForTest ?? getTenantDatabase(tenantId);
        const dep = db.deployments.find((d) => d.id === deploymentId);
        if (!dep) return;
        if (dep.status === 'Cancelled' || dep.status === 'Rolled Back' || dep.status === 'Running') {
          return;
        }
        await runDeploymentExecution(db, deploymentId, actor, {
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

function formatDelayLabel(delayMs: number): string {
  if (delayMs >= 60_000) {
    const mins = Math.round(delayMs / 60_000);
    return `${mins} min`;
  }
  return `${Math.max(1, Math.round(delayMs / 1000))} sec`;
}

function finalizeExecutionSummary(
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

export async function runDeploymentExecution(
  db: PatchPilotDatabase,
  deploymentId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  options?: RunDeploymentExecutionOptions
): Promise<{ deployment: Deployment; pausedDueToThreshold: boolean }> {
  const deployment = db.deployments.find((d) => d.id === deploymentId);
  if (!deployment) throw new Error('Deployment not found');
  if (deployment.status === 'Running') throw new Error('Deployment execution is already in progress.');
  if (deployment.status === 'Cancelled') throw new Error('Cancelled deployments cannot be executed.');
  const update = db.updates.find((u) => u.id === deployment.updateId);
  if (!update) throw new Error('Update not found');

  const approval = db.approvals.find((a) => a.deploymentId === deployment.id);
  if (approval && approval.status !== 'Approved') {
    throw new Error(`Deployment blocked: Approval ${approval.id} is ${approval.status} (${approval.decisions.length}/${approval.requiredApprovals} approvals)`);
  }

  const mw = deployment.maintenanceWindowId ? db.maintenanceWindows.find((m) => m.id === deployment.maintenanceWindowId) : null;
  if (deployment.maintenanceWindowId && !mw && !deployment.outsideWindowOverride) {
    throw new Error('Assigned maintenance window was not found.');
  }
  const winCheck = validateMaintenanceWindowEligibility(mw, deployment.outsideWindowOverride, options?.referenceIsoDate);
  if (!winCheck.valid) throw new Error(winCheck.reason);

  const failureThresholdPct = mw?.failureThresholdPercent ?? db.settings.defaultFailureThresholdPercent ?? 20;
  const maxConcurrentJobs = mw?.maxConcurrentJobs ?? 5;
  const sequencingStrategy: MaintenanceWindow['sequencingStrategy'] =
    options?.sequencingStrategy ?? mw?.sequencingStrategy ?? 'Rolling';
  const perDeviceTimeoutMs = options?.perDeviceTimeoutMs ?? DEVICE_INSTALL_TIMEOUT_MS;
  const deferredRetryDelayMs = options?.deferredRetryDelayMs ?? DEFERRED_RETRY_DELAY_MS;
  const isDeferredRetryPass = Boolean(options?.isDeferredRetryPass);
  const autoRollbackEnabled = options?.autoRollbackOnFailure ?? Boolean(db.settings.autoRollbackOnFailure);
  const delayLabel = formatDelayLabel(deferredRetryDelayMs);

  const allTargets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  if (allTargets.length === 0) throw new Error('No deployment targets configured');

  const selectedIds =
    options?.targetAssetIds && options.targetAssetIds.length > 0
      ? new Set(options.targetAssetIds.map((id) => id.trim()).filter(Boolean))
      : null;
  const targets = selectedIds
    ? allTargets.filter((t) => selectedIds.has(t.assetId))
    : allTargets;
  if (targets.length === 0) {
    throw new Error('No matching deployment targets found.');
  }

  const assetByIdPre = new Map(db.assets.map((a) => [a.id, a]));
  const hasRemoteTargetPre = targets.some((t) => {
    const a = assetByIdPre.get(t.assetId);
    return a ? !isLocalHostAsset(a) : false;
  });
  if (
    hasRemoteTargetPre &&
    isDeploymentCredentialReentryRequired(deployment) &&
    !options?.ephemeralDomainCtx &&
    !options?.overrideCredentialRefId
  ) {
    const err = new Error(
      'One-time credentials were cleared on restart. Please enter credentials again before retrying.'
    ) as Error & { code?: string };
    err.code = 'CREDENTIAL_REENTRY_REQUIRED';
    throw err;
  }
  if (options?.ephemeralDomainCtx) {
    ephemeralCredDeploymentIds.add(deployment.id);
    deployment.requiresCredentialReentry = true;
  } else if (options?.overrideCredentialRefId) {
    deployment.requiresCredentialReentry = false;
  }

  // Cancel any pending deferred retry timers for targets about to execute immediately.
  for (const t of targets) {
    cancelDeferredInstallRetries(deployment.id, t.assetId);
  }

  const assetById = new Map(db.assets.map((a) => [a.id, a]));
  const updateByExternalId = new Map(db.updates.map((u) => [u.externalId, u]));
  const assetUpdateByKey = new Map(db.assetUpdates.map((au) => [`${au.assetId}|${au.updateId}`, au]));

  for (const target of targets) {
    const asset = assetById.get(target.assetId);
    if (!asset) continue;
    if (
      update.updateType === 'Firmware' &&
      deployment.requirePreBackup &&
      db.settings.requireBackupBeforeFirmware &&
      ['Network Switch', 'Firewall', 'Router', 'Storage Array'].includes(asset.assetType) &&
      !hasRecentVerifiedBackup(db, asset.id)
    ) {
      throw new Error(`Deployment blocked: ${asset.hostname} lacks a verified pre-change configuration backup (< 7d). Capture backup before deploying firmware.`);
    }
    for (const preExtId of update.prerequisites) {
      const preUpd = updateByExternalId.get(preExtId);
      const preAu = preUpd ? assetUpdateByKey.get(`${asset.id}|${preUpd.id}`) : null;
      if (preAu && preAu.status !== 'Compliant') {
        throw new Error(`Deployment blocked: ${asset.hostname} has unmet prerequisite ${preExtId}.`);
      }
    }
  }

  const primaryConnectorId = resolveConnectorForTargets(db, targets, assetById);
  const primaryConnector = db.connectors.find((c) => c.id === primaryConnectorId);
  const priorJobCount = db.jobs.filter((j) => j.deploymentId === deployment.id).length;
  const jobId = `job-${crypto.randomUUID().slice(0, 8)}`;
  const nowStart = new Date().toISOString();

  const reportByAssetId = new Map<string, DeploymentTargetExecutionReport>();
  if (deployment.executionSummary?.targets) {
    for (const existing of deployment.executionSummary.targets) {
      reportByAssetId.set(existing.assetId, { ...existing });
    }
  }

  const setReport = (entry: DeploymentTargetExecutionReport) => {
    reportByAssetId.set(entry.assetId, entry);
  };

  const hbMs = primaryConnector ? Date.parse(primaryConnector.lastHeartbeatAt) : NaN;
  const connectorHeartbeatStale =
    Boolean(primaryConnector && primaryConnector.status === 'Online') &&
    (!Number.isFinite(hbMs) || Date.now() - hbMs > 15 * 60_000);
  if (primaryConnector && (primaryConnector.status === 'Offline' || connectorHeartbeatStale)) {
    deployment.status = 'Paused';
    deployment.pausedReason = connectorHeartbeatStale
      ? `Assigned connector ${primaryConnector.name} (${primaryConnector.site}) missed heartbeats (>15m); deployment paused before dispatch.`
      : `Assigned connector ${primaryConnector.name} (${primaryConnector.site}) is Offline; deployment paused before dispatch.`;
    db.jobs.unshift({
      id: jobId,
      deploymentId: deployment.id,
      connectorId: primaryConnectorId,
      jobType: 'Deployment',
      state: 'Paused',
      idempotencyKey: `idem-${deployment.id}-r${priorJobCount + 1}`,
      attempts: priorJobCount + 1,
      maxRetries: 3,
      timeoutSeconds: Math.round(perDeviceTimeoutMs / 1000),
      targetAssetIds: targets.map((t) => t.assetId),
      createdAt: nowStart,
      updatedAt: nowStart,
    });
    pushJobEvent(db, jobId, deployment.id, null, 'ERROR', deployment.pausedReason);
    if (!options?.skipPersist) persistDatabase();
    throw new Error(deployment.pausedReason);
  }

  const hasRemoteTargets = targets.some((t) => {
    const asset = assetById.get(t.assetId);
    return asset ? !isLocalHostAsset(asset) : false;
  });

  const effectiveTenantId = options?.tenantId || getCurrentTenantId();
  const stagedMatch =
    db.settings.preferLocalPatchRepo || db.settings.requireCentralRepoOnly
      ? findVerifiedStagedPatchForUpdate(db, update.id, effectiveTenantId)
      : null;

  if (db.settings.requireCentralRepoOnly && !stagedMatch) {
    deployment.status = 'Paused';
    deployment.pausedReason = `Central repository enforcement is enabled, but no verified staged package for ${update.externalId} was found in "${db.settings.localPatchRepoPath}". Stage or collect the package into the central repository folder before updating devices.`;
    pushJobEvent(db, jobId, deployment.id, null, 'ERROR', deployment.pausedReason, 'evt');
    if (!options?.skipPersist) persistDatabase();
    throw new Error(deployment.pausedReason);
  }

  const stagedRelPath = stagedMatch
    ? (stagedMatch.record.relativePath || stagedMatch.record.filename)
        .replace(/^\/+/, '')
        .split('/')
        .filter(Boolean)
        .map(encodeURIComponent)
        .join('/')
    : '';
  const jobStagedPatch = stagedMatch
    ? {
        filename: stagedMatch.record.filename,
        sha256: stagedMatch.record.sha256,
        downloadPath: `/api/patch-repo/files/${stagedRelPath}`,
      }
    : null;

  if (!options?.deployExecutor && hasRemoteTargets && primaryConnector && primaryConnector.status === 'Online') {
    deployment.status = 'Running';
    deployment.startedAt = deployment.startedAt ?? nowStart;
    deployment.pausedReason = `Dispatched job ${jobId} to online connector ${primaryConnector.name}; awaiting HMAC-SHA256 signed execution result.`;

    for (const target of targets) {
      const asset = assetById.get(target.assetId);
      if (target.status === 'Queued' || target.status === 'Paused' || target.status === 'Failed' || target.status === 'Skipped') {
        target.status = 'Downloading';
        target.progressPercent = 25;
        target.attempts += 1;
        target.lastError = null;
      }
      setReport({
        assetId: target.assetId,
        hostname: asset?.hostname ?? target.assetId,
        status: 'Queued',
        adapterUsed: `On-Premises Connector (${primaryConnector.name})`,
        attemptsMade: target.attempts,
        retriedTransientError: false,
        deferredRetryScheduledAt: null,
        deferredRetryAttempted: isDeferredRetryPass,
        safetyCheck: null,
        verifiedInstalled: false,
        durationMs: 0,
        error: null,
        completedAt: null,
      });
    }

    const summary: DeploymentExecutionSummary = {
      jobId,
      initiatedByUserId: actor.id,
      initiatedByName: actor.name,
      initiatedAt: nowStart,
      completedAt: null,
      timeoutPerDeviceMs: perDeviceTimeoutMs,
      deferredRetryDelayMs,
      overallStatus: 'Running',
      succeededCount: 0,
      rebootRequiredCount: 0,
      deferredCount: 0,
      skippedCount: 0,
      failedCount: 0,
      queuedCount: 0,
      retriedCount: 0,
      targets: Array.from(reportByAssetId.values()),
    };
    finalizeExecutionSummary(summary, nowStart, false, false);
    deployment.executionSummary = summary;

    db.jobs.unshift({
      id: jobId,
      deploymentId: deployment.id,
      connectorId: primaryConnectorId,
      jobType: 'Deployment',
      state: 'Queued',
      idempotencyKey: `idem-${deployment.id}-r${priorJobCount + 1}`,
      attempts: priorJobCount + 1,
      maxRetries: 3,
      timeoutSeconds: Math.round(perDeviceTimeoutMs / 1000),
      targetAssetIds: targets.map((t) => t.assetId),
      stagedPatch: jobStagedPatch,
      createdAt: nowStart,
      updatedAt: nowStart,
    });

    pushJobEvent(
      db,
      jobId,
      deployment.id,
      null,
      'INFO',
      jobStagedPatch
        ? `Queued job ${jobId} for ${primaryConnector.name} (${primaryConnector.site}) delivering from central local storage: ${jobStagedPatch.filename} (SHA-256 ${jobStagedPatch.sha256.slice(0, 12)}..., saving ${Math.max(0, targets.length - 1)} redundant WAN downloads).`
        : `Queued job ${jobId} for On-Premises Connector ${primaryConnector.name} (${primaryConnector.site}) covering ${targets.length} target(s).`
    );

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
    timeoutSeconds: Math.round(perDeviceTimeoutMs / 1000),
    targetAssetIds: targets.map((t) => t.assetId),
    stagedPatch: jobStagedPatch,
    createdAt: nowStart,
    updatedAt: nowStart,
  });

  if (primaryConnector && primaryConnector.status === 'Degraded') {
    pushJobEvent(
      db,
      jobId,
      deployment.id,
      null,
      'WARN',
      `Primary connector ${primaryConnector.name} (${primaryConnector.site}) reports Degraded status; monitoring latency closely.`
    );
  }

  const actId = effectiveTenantId
    ? startActivity(effectiveTenantId, {
        kind: 'deployment',
        title: isDeferredRetryPass
          ? `Retry Install: ${deployment.name}`
          : `Installing: ${deployment.name}`,
        targetLabel:
          targets.length === 1
            ? assetById.get(targets[0].assetId)?.hostname || targets[0].assetId
            : `${targets.length} device(s)`,
        currentStep: `Preparing pre-install safety checks for ${update.externalId}`,
        currentCommand: null,
        totalCount: targets.length,
      })
    : null;
  const abortSignal =
    effectiveTenantId && actId
      ? getActivityAbortSignal(effectiveTenantId, actId) ?? undefined
      : undefined;

  let failureCountThisRun = 0;
  let pausedDueToThreshold = false;
  let autoRollbackTriggered = false;
  const succeededThisRunAssetIds: string[] = [];
  let stoppedByUser = false;
  let processed = 0;

  try {
    const runnableTargets: DeploymentTarget[] = [];
    for (const target of targets) {
      if (target.status === 'Succeeded' && !selectedIds) {
        continue;
      } else if (
        (target.status === 'Cancelled' || target.status === 'Reboot Required' || target.status === 'Rolled Back') &&
        !selectedIds
      ) {
        continue;
      } else if (target.attempts >= 3 && target.status === 'Failed' && !selectedIds) {
        failureCountThisRun++;
        pushJobEvent(db, jobId, deployment.id, target.assetId, 'ERROR', `Max retry limit (3/3) reached for target ${target.assetId}; manual remediation required.`);
      } else {
        runnableTargets.push(target);
      }
    }

    const batches = orderAndBatchTargets(runnableTargets, db.assets, sequencingStrategy, maxConcurrentJobs);
    if (batches.length > 0) {
      pushJobEvent(
        db,
        jobId,
        deployment.id,
        null,
        'INFO',
        `${isDeferredRetryPass ? 'Background retry pass' : 'Dispatched'} via ${primaryConnectorId} | Strategy: ${sequencingStrategy} | Max concurrent: ${maxConcurrentJobs} | Waves: ${batches.length} | Timeout: ${formatDelayLabel(perDeviceTimeoutMs)}/device`
      );
    }

    const runDiskPreCheck = (mw?.preHealthChecks ?? ['Disk space check']).some((h) => h.toLowerCase().includes('disk'));
    const safetyChecker = options?.safetyChecker ?? runPreInstallSafetyCheck;
    const retryBackoffMs = perDeviceTimeoutMs < 5_000 ? 25 : 2_000;

    for (let bIdx = 0; bIdx < batches.length; bIdx++) {
      const batch = batches[bIdx];

      if (
        (effectiveTenantId && actId && isActivityCancelled(effectiveTenantId, actId)) ||
        abortSignal?.aborted
      ) {
        stoppedByUser = true;
        for (const target of batch) {
          const asset = assetById.get(target.assetId);
          setReport({
            assetId: target.assetId,
            hostname: asset?.hostname ?? target.assetId,
            status: 'Stopped',
            adapterUsed: 'Stopped by user',
            attemptsMade: target.attempts,
            retriedTransientError: false,
            deferredRetryScheduledAt: null,
            deferredRetryAttempted: isDeferredRetryPass,
            safetyCheck: null,
            verifiedInstalled: false,
            durationMs: 0,
            error: 'Install stopped by user before processing this device.',
            completedAt: new Date().toISOString(),
          });
          processed++;
        }
        if (effectiveTenantId && actId) {
          setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
        }
        continue;
      }

      if (pausedDueToThreshold) {
        for (const target of batch) {
          const asset = assetById.get(target.assetId);
          target.status = 'Paused';
          setReport({
            assetId: target.assetId,
            hostname: asset?.hostname ?? target.assetId,
            status: 'Skipped',
            adapterUsed: 'Threshold Guard',
            attemptsMade: target.attempts,
            retriedTransientError: false,
            deferredRetryScheduledAt: null,
            deferredRetryAttempted: isDeferredRetryPass,
            safetyCheck: null,
            verifiedInstalled: false,
            durationMs: 0,
            error: `Paused after failure threshold (${failureThresholdPct}%) was reached.`,
            completedAt: new Date().toISOString(),
          });
          pushJobEvent(db, jobId, deployment.id, target.assetId, 'WARN', `Skipped ${asset?.hostname ?? target.assetId} (wave ${bIdx + 1}) — rollout automatically paused after reaching failure threshold (${failureThresholdPct}%)`);
          processed++;
        }
        if (effectiveTenantId && actId) {
          setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
        }
        continue;
      }

      pushJobEvent(db, jobId, deployment.id, null, 'INFO', `Starting wave ${bIdx + 1}/${batches.length} (${batch.length} target(s)) under ${sequencingStrategy} sequencing`);

      const activeBatch: Array<{
        target: DeploymentTarget;
        asset: Asset;
        safetyCheck: PreInstallSafetyCheck | null;
        startedAtMs: number;
      }> = [];

      for (const target of batch) {
        const asset = assetById.get(target.assetId);
        if (!asset) {
          processed++;
          continue;
        }
        const targetStartMs = Date.now();

        // Check transport support before reachability / credentials (Fix #18).
        if (options?.enforceTransportSupport) {
          const transportCheck = isTransportSupportedForAsset(db, asset);
          if (!transportCheck.supported) {
            const unsupportedReason = transportCheck.reason || 'Transport unsupported for this endpoint.';
            target.status = 'Not executed';
            target.progressPercent = 0;
            target.lastError = unsupportedReason;
            const au = assetUpdateByKey.get(`${asset.id}|${update.id}`);
            if (au) {
              au.status = 'Not executed';
              au.evidence = unsupportedReason;
              au.updatedAt = new Date().toISOString();
            }
            setReport({
              assetId: asset.id,
              hostname: asset.hostname,
              status: 'Not executed',
              adapterUsed: 'Transport Check',
              attemptsMade: target.attempts,
              retriedTransientError: false,
              deferredRetryScheduledAt: null,
              deferredRetryAttempted: isDeferredRetryPass,
              safetyCheck: null,
              verifiedInstalled: false,
              durationMs: Date.now() - targetStartMs,
              error: unsupportedReason,
              completedAt: new Date().toISOString(),
            });
            pushJobEvent(db, jobId, deployment.id, asset.id, 'WARN', `${asset.hostname}: ${unsupportedReason} Saved as Not executed.`);
            processed++;
            if (effectiveTenantId && actId) {
              setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
            }
            continue;
          }
        }

        const probeReportedOffline =
          options?.reachabilityProbe ? !(await options.reachabilityProbe(asset)) : false;
        if (asset.connectorHealth === 'Unreachable' || asset.connectorHealth === 'Stale' || probeReportedOffline) {
          let wokeBackOnline = false;
          if (asset.macAddress && options?.wolSender) {
            const wolTimeoutMs = options.wolTimeoutMs ?? WORKFLOW_LIMITS.WOL_WAIT_TIMEOUT_MS;
            const wolPollMs = options.wolPollIntervalMs ?? WORKFLOW_LIMITS.WOL_POLL_INTERVAL_MS;
            const deadline = Date.now() + wolTimeoutMs;
            target.status = 'Waiting WoL';
            target.wolAttemptedAt = new Date().toISOString();
            target.wolDeadlineAt = new Date(deadline).toISOString();
            pushJobEvent(db, jobId, deployment.id, asset.id, 'INFO', `${asset.hostname}: sending Wake-on-LAN to ${asset.macAddress} (waiting up to ${formatDelayLabel(wolTimeoutMs)})`);
            await (options.wolSender || sendWakeOnLanPacket)(asset.macAddress);
            while (Date.now() < deadline && !abortSignal?.aborted) {
              if (options.reachabilityProbe && (await options.reachabilityProbe(asset))) {
                wokeBackOnline = true;
                asset.connectorHealth = 'Healthy';
                pushJobEvent(db, jobId, deployment.id, asset.id, 'INFO', `${asset.hostname}: came back online after Wake-on-LAN.`);
                break;
              }
              const slept = await abortableSleep(Math.min(wolPollMs, Math.max(10, deadline - Date.now())), abortSignal);
              if (!slept) break;
            }
            if (!wokeBackOnline) {
              const timeoutMsg = `Wake timeout after ${formatDelayLabel(wolTimeoutMs)}; host remained offline.`;
              target.status = 'Failed';
              target.failureType = 'Wake Timeout';
              target.progressPercent = 0;
              target.lastError = timeoutMsg;
              failureCountThisRun++;
              const au = assetUpdateByKey.get(`${asset.id}|${update.id}`);
              if (au) {
                au.status = 'Failed';
                au.evidence = timeoutMsg;
                au.updatedAt = new Date().toISOString();
              }
              appendAudit(
                db,
                actor,
                'WOL_TIMEOUT_FAILED',
                'DeploymentTarget',
                target.id,
                `${asset.hostname} / ${update.externalId}`,
                'Waiting WoL',
                'Failed (Wake Timeout)',
                timeoutMsg
              );
              setReport({
                assetId: asset.id,
                hostname: asset.hostname,
                status: 'Failed',
                failureType: 'Wake Timeout',
                adapterUsed: 'Wake-on-LAN',
                attemptsMade: target.attempts,
                retriedTransientError: false,
                deferredRetryScheduledAt: null,
                deferredRetryAttempted: isDeferredRetryPass,
                safetyCheck: null,
                verifiedInstalled: false,
                durationMs: Date.now() - targetStartMs,
                error: timeoutMsg,
                completedAt: new Date().toISOString(),
              });
              pushJobEvent(db, jobId, deployment.id, asset.id, 'ERROR', `${asset.hostname}: ${timeoutMsg}`);
              processed++;
              if (effectiveTenantId && actId) {
                setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
              }
              continue;
            }
          }

          if (!wokeBackOnline) {
            const offlineReason = isDeferredRetryPass
              ? `Skipped after ${delayLabel} background retry — device remained ${asset.connectorHealth}.`
              : asset.discoveryError || `Asset ${asset.connectorHealth}; left unresolved`;
            target.status = 'Skipped';
            target.progressPercent = 0;
            target.lastError = offlineReason;
            setReport({
              assetId: asset.id,
              hostname: asset.hostname,
              status: 'Skipped',
              adapterUsed: 'Reachability Check',
              attemptsMade: target.attempts,
              retriedTransientError: false,
              deferredRetryScheduledAt: null,
              deferredRetryAttempted: isDeferredRetryPass,
              safetyCheck: null,
              verifiedInstalled: false,
              durationMs: Date.now() - targetStartMs,
              error: offlineReason,
              completedAt: new Date().toISOString(),
            });
            pushJobEvent(db, jobId, deployment.id, asset.id, 'WARN', `${asset.hostname}: ${offlineReason}`);
            processed++;
            if (effectiveTenantId && actId) {
              setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
            }
            continue;
          }
        }

        const isLocal = isLocalHostAsset(asset);
        const credCtx = isLocal
          ? null
          : resolveWindowsDeployCredentialContext(db, effectiveTenantId, asset, options);

        let safetyCheck: PreInstallSafetyCheck | null = null;
        if (!options?.skipPreInstallCheck) {
          const preStepId =
            effectiveTenantId && actId
              ? addActivityStep(effectiveTenantId, actId, {
                  label: `Checking shutdown, reboot, locks & disk on ${asset.hostname}`,
                })
              : null;
          safetyCheck = await safetyChecker(asset, update, {
            isLocal,
            credCtx,
            signal: abortSignal,
            checkDisk: runDiskPreCheck,
            createRestorePoint: Boolean(
              db.settings.requireRestorePointBeforeOsPatch &&
                (update.updateType === 'OS Patch' || update.updateType === 'Driver')
            ),
            suspendBitlocker: Boolean(
              db.settings.suspendBitlockerForFirmware && update.updateType === 'Firmware'
            ),
          });
          if (effectiveTenantId && actId) {
            updateActivityStep(effectiveTenantId, actId, preStepId, {
              status: safetyCheck.safe ? 'completed' : 'warning',
              detail: safetyCheck.safe ? 'Clear to install' : safetyCheck.reason || 'Pre-install check blocked',
            });
          }

          if (safetyCheck.deferrable) {
            const blockerMsg =
              safetyCheck.reason ||
              'Device has a pending shutdown, pending reboot, or active installer lock.';
            if (!isDeferredRetryPass) {
              const scheduledAt = new Date(Date.now() + deferredRetryDelayMs).toISOString();
              target.status = 'Paused';
              target.progressPercent = 10;
              target.lastError = `Deferred (auto-retry in ${delayLabel}): ${blockerMsg}`;
              setReport({
                assetId: asset.id,
                hostname: asset.hostname,
                status: 'Deferred',
                adapterUsed: 'Pre-Install Safety Check',
                attemptsMade: target.attempts,
                retriedTransientError: false,
                deferredRetryScheduledAt: scheduledAt,
                deferredRetryAttempted: false,
                safetyCheck,
                verifiedInstalled: false,
                durationMs: Date.now() - targetStartMs,
                error: target.lastError,
                completedAt: null,
              });
              pushJobEvent(
                db,
                jobId,
                deployment.id,
                asset.id,
                'WARN',
                `Deferred ${asset.hostname}: ${blockerMsg} Automatic retry scheduled in ${delayLabel} (${scheduledAt}).`
              );
              scheduleDeferredInstallRetry({
                tenantId: effectiveTenantId,
                deploymentId: deployment.id,
                assetId: asset.id,
                actor,
                delayMs: deferredRetryDelayMs,
                options: {
                  ...options,
                  targetAssetIds: [asset.id],
                },
                directDbForTest: options?.skipPersist ? db : undefined,
              });
            } else {
              const skipMsg = `Skipped after ${delayLabel} background retry — device is still busy/blocked: ${blockerMsg}`;
              target.status = 'Skipped';
              target.failureType = 'Safety Failed';
              target.progressPercent = 0;
              target.lastError = skipMsg;
              appendAudit(
                db,
                actor,
                'SAFETY_CHECK_FAILED',
                'DeploymentTarget',
                target.id,
                `${asset.hostname} / ${update.externalId}`,
                'Deferred',
                'Safety Failed (no auto-retry)',
                skipMsg
              );
              setReport({
                assetId: asset.id,
                hostname: asset.hostname,
                status: 'Skipped',
                failureType: 'Safety Failed',
                adapterUsed: 'Pre-Install Safety Check',
                attemptsMade: target.attempts,
                retriedTransientError: false,
                deferredRetryScheduledAt: null,
                deferredRetryAttempted: true,
                safetyCheck,
                verifiedInstalled: false,
                durationMs: Date.now() - targetStartMs,
                error: skipMsg,
                completedAt: new Date().toISOString(),
              });
              pushJobEvent(db, jobId, deployment.id, asset.id, 'WARN', `${asset.hostname}: ${skipMsg}`);
            }
            processed++;
            if (effectiveTenantId && actId) {
              setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
            }
            continue;
          }

          if (!safetyCheck.diskOk) {
            const diskErr = safetyCheck.diskReason || safetyCheck.reason || `Insufficient disk space on ${asset.hostname}.`;
            target.status = 'Failed';
            target.failureType = 'Safety Failed';
            target.progressPercent = 5;
            target.lastError = diskErr;
            failureCountThisRun++;
            const au = assetUpdateByKey.get(`${asset.id}|${update.id}`);
            if (au) {
              au.status = 'Failed';
              au.evidence = diskErr;
              au.updatedAt = new Date().toISOString();
            }
            appendAudit(
              db,
              actor,
              'SAFETY_CHECK_FAILED',
              'DeploymentTarget',
              target.id,
              `${asset.hostname} / ${update.externalId}`,
              'Queued',
              'Safety Failed (no auto-retry)',
              diskErr
            );
            setReport({
              assetId: asset.id,
              hostname: asset.hostname,
              status: 'Failed',
              failureType: 'Safety Failed',
              adapterUsed: 'Pre-Install Safety Check',
              attemptsMade: target.attempts,
              retriedTransientError: false,
              deferredRetryScheduledAt: null,
              deferredRetryAttempted: isDeferredRetryPass,
              safetyCheck,
              verifiedInstalled: false,
              durationMs: Date.now() - targetStartMs,
              error: diskErr,
              completedAt: new Date().toISOString(),
            });
            pushJobEvent(db, jobId, deployment.id, asset.id, 'ERROR', diskErr);
            pausedDueToThreshold = maybePauseForFailureThreshold(
              db,
              deployment,
              jobId,
              asset,
              failureCountThisRun,
              allTargets.length,
              failureThresholdPct,
              pausedDueToThreshold,
              'pre-health check'
            );
            processed++;
            if (effectiveTenantId && actId) {
              setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
            }
            continue;
          }
        }

        // Re-check approved, unexpired exclusions right before execution (after approval & pre-check).
        sweepExpiredExclusions(db);
        const activeExclusion = findActiveApprovedExclusion(db, asset.id, update.id);
        if (activeExclusion) {
          const skipReason = `Skipped (Excluded): ${activeExclusion.reason} (expires ${activeExclusion.expiresAt.slice(0, 10)})`;
          target.status = 'Skipped';
          target.skippedExcluded = true;
          target.failureType = null;
          target.progressPercent = 0;
          target.lastError = skipReason;
          const au = assetUpdateByKey.get(`${asset.id}|${update.id}`);
          if (au && au.status !== 'Excluded') {
            au.status = 'Excluded';
            au.exclusionId = activeExclusion.id;
            au.evidence = skipReason;
            au.updatedAt = new Date().toISOString();
          }
          appendAudit(
            db,
            actor,
            'DEPLOYMENT_TARGET_SKIPPED_EXCLUDED',
            'DeploymentTarget',
            target.id,
            `${asset.hostname} / ${update.externalId}`,
            'Queued',
            'Skipped (Excluded)',
            skipReason
          );
          setReport({
            assetId: asset.id,
            hostname: asset.hostname,
            status: 'Skipped',
            skippedExcluded: true,
            adapterUsed: 'Exclusion Policy Check',
            attemptsMade: target.attempts,
            retriedTransientError: false,
            deferredRetryScheduledAt: null,
            deferredRetryAttempted: isDeferredRetryPass,
            safetyCheck,
            verifiedInstalled: false,
            durationMs: Date.now() - targetStartMs,
            error: skipReason,
            completedAt: new Date().toISOString(),
          });
          pushJobEvent(db, jobId, deployment.id, asset.id, 'INFO', `${asset.hostname}: ${skipReason}`);
          processed++;
          if (effectiveTenantId && actId) {
            setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
          }
          continue;
        }

        target.status = 'Installing';
        target.progressPercent = 50;
        activeBatch.push({ target, asset, safetyCheck, startedAtMs: targetStartMs });
      }

      const batchOutcomes = await Promise.all(
        activeBatch.map(async ({ target, asset, safetyCheck, startedAtMs }) => {
          const isLocal = isLocalHostAsset(asset);
          const stagedPayload = stagedMatch
            ? {
                filename: stagedMatch.record.filename,
                sha256: stagedMatch.record.sha256,
                absolutePath: stagedMatch.absolutePath,
              }
            : null;
          const credCtx = isLocal
            ? null
            : resolveWindowsDeployCredentialContext(db, effectiveTenantId, asset, options);

          const stepId =
            effectiveTenantId && actId
              ? addActivityStep(effectiveTenantId, actId, {
                  label: `Installing ${update.externalId} on ${asset.hostname}`,
                  command: stagedPayload?.filename || update.externalId,
                })
              : null;

          const runOnce = async (signal: AbortSignal) => {
            if (options?.deployExecutor) {
              return options.deployExecutor({
                asset,
                update,
                stagedPayload,
                credCtx,
                isLocal,
                signal,
              });
            }
            if (os.platform() === 'win32' && (isLocal || isWindowsAssetForAgentlessScan(asset))) {
              const deployRes = await runRemoteWindowsDeploy(asset, update, stagedPayload, credCtx, {
                isLocal,
                signal,
                requireAuthenticodeSignature: Boolean(db.settings.requireAuthenticodeSignature),
              });
              const verifyRes =
                deployRes.success && !deployRes.rebootTriggered
                  ? await verifyRemoteWindowsUpdate(asset, update, credCtx, { isLocal, signal })
                  : null;
              return { deployRes, verifyRes, adapterName: deployRes.adapterName };
            }
            const adapter = resolveAdapterForAsset(asset);
            const deployRes = await adapter.deploy(asset, update, stagedPayload, { signal });
            const verifyRes =
              deployRes.success && !deployRes.rebootTriggered
                ? await adapter.verify(asset, update, { signal })
                : null;
            return { deployRes, verifyRes, adapterName: deployRes.adapterName };
          };

          let attemptsMade = 0;
          let retriedTransientError = false;
          let adapterName = 'Unknown Adapter';
          let deployRes: DeploymentExecutionResult | null = null;
          let verifyRes: VerificationResult | null = null;
          let thrownError: string | null = null;
          let stopped = false;

          for (let attempt = 1; attempt <= 2; attempt++) {
            if (abortSignal?.aborted || (effectiveTenantId && actId && isActivityCancelled(effectiveTenantId, actId))) {
              stopped = true;
              thrownError = 'Stopped by user.';
              break;
            }
            if ((target.loginAttempts ?? 0) >= WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET) {
              thrownError = `Login attempt limit (${WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET}/${WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET}) reached to avoid account lockout.`;
              break;
            }
            attemptsMade++;
            target.attempts += 1;
            if (attempt === 2) {
              retriedTransientError = true;
              pushJobEvent(
                db,
                jobId,
                deployment.id,
                asset.id,
                'WARN',
                `Transient error on ${asset.hostname} — retrying installation once automatically.`
              );
              if (effectiveTenantId && actId) {
                updateActivityStep(effectiveTenantId, actId, stepId, {
                  label: `Retrying ${update.externalId} on ${asset.hostname} (attempt 2/2)`,
                  status: 'running',
                });
              }
            }

            try {
              const out = await withTimeoutAbort(
                runOnce,
                perDeviceTimeoutMs,
                abortSignal,
                `${update.externalId} on ${asset.hostname}`
              );
              deployRes = out.deployRes;
              verifyRes = out.verifyRes;
              adapterName = out.adapterName;
              thrownError = null;

              if (deployRes.success) break;
              const errMsg = deployRes.error || 'Deployment execution failed';
              if (isRemoteLoginAuthError(errMsg)) {
                target.loginAttempts = (target.loginAttempts ?? 0) + 1;
                appendAudit(
                  db,
                  actor,
                  'REMOTE_LOGIN_FAILED',
                  'Asset',
                  asset.id,
                  asset.hostname,
                  `Attempt ${target.loginAttempts}/${WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET}`,
                  target.loginAttempts >= WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET
                    ? 'Lockout protection triggered'
                    : 'Auth failed',
                  errMsg
                );
                if (target.loginAttempts >= WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET) {
                  thrownError = `${errMsg} (stopped at ${WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET}/${WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET} attempts to avoid account lockout)`;
                }
                break;
              }
              if (attempt === 1 && !abortSignal?.aborted && isTransientInstallError(errMsg)) {
                const slept = await abortableSleep(retryBackoffMs, abortSignal);
                if (!slept) {
                  stopped = true;
                  thrownError = 'Stopped by user.';
                  break;
                }
                continue;
              }
              break;
            } catch (err) {
              const msg = err instanceof Error ? err.message : 'Unexpected deployment error';
              if (abortSignal?.aborted || /stopped by user/i.test(msg)) {
                stopped = true;
                thrownError = 'Stopped by user.';
                break;
              }
              thrownError = msg;
              deployRes = null;
              verifyRes = null;
              if (isRemoteLoginAuthError(msg)) {
                target.loginAttempts = (target.loginAttempts ?? 0) + 1;
                appendAudit(
                  db,
                  actor,
                  'REMOTE_LOGIN_FAILED',
                  'Asset',
                  asset.id,
                  asset.hostname,
                  `Attempt ${target.loginAttempts}/${WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET}`,
                  target.loginAttempts >= WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET
                    ? 'Lockout protection triggered'
                    : 'Auth failed',
                  msg
                );
                if (target.loginAttempts >= WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET) {
                  thrownError = `${msg} (stopped at ${WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET}/${WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET} attempts to avoid account lockout)`;
                }
                break;
              }
              if (attempt === 1 && isTransientInstallError(msg)) {
                const slept = await abortableSleep(retryBackoffMs, abortSignal);
                if (!slept) {
                  stopped = true;
                  thrownError = 'Stopped by user.';
                  break;
                }
                continue;
              }
              break;
            }
          }

          if (effectiveTenantId && actId) {
            const ok = Boolean(deployRes?.success && (deployRes.rebootTriggered || verifyRes?.verified));
            updateActivityStep(effectiveTenantId, actId, stepId, {
              status: stopped ? 'warning' : ok ? 'completed' : 'failed',
              detail: stopped
                ? 'Stopped by user'
                : ok
                  ? deployRes?.rebootTriggered
                    ? 'Reboot required'
                    : 'Verified installed'
                  : thrownError || deployRes?.error || verifyRes?.error || 'Install failed',
            });
          }

          return {
            target,
            asset,
            safetyCheck,
            startedAtMs,
            attemptsMade,
            retriedTransientError,
            adapterName,
            deployRes,
            verifyRes,
            thrownError,
            stopped,
          };
        })
      );

      for (const outcome of batchOutcomes) {
        const {
          target,
          asset,
          safetyCheck,
          startedAtMs,
          attemptsMade,
          retriedTransientError,
          adapterName,
          deployRes,
          verifyRes,
          thrownError,
          stopped,
        } = outcome;
        const durationMs = Math.max(0, Date.now() - startedAtMs);
        const doneAt = new Date().toISOString();
        const au = assetUpdateByKey.get(`${asset.id}|${update.id}`);

        if (deployRes?.logs) {
          for (const l of deployRes.logs) pushJobEvent(db, jobId, deployment.id, asset.id, l.level, l.message);
        }

        if (stopped) {
          stoppedByUser = true;
          target.status = 'Paused';
          target.lastError = 'Install stopped by user.';
          setReport({
            assetId: asset.id,
            hostname: asset.hostname,
            status: 'Stopped',
            adapterUsed: adapterName,
            attemptsMade,
            retriedTransientError,
            deferredRetryScheduledAt: null,
            deferredRetryAttempted: isDeferredRetryPass,
            safetyCheck,
            verifiedInstalled: false,
            durationMs,
            error: 'Install stopped by user.',
            completedAt: doneAt,
          });
          pushJobEvent(db, jobId, deployment.id, asset.id, 'WARN', `Stopped installation on ${asset.hostname} at user request.`);
        } else if (!deployRes || !deployRes.success) {
          const err = thrownError || deployRes?.error || 'Deployment execution failed';
          const isAuthLockout =
            (target.loginAttempts ?? 0) >= WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET &&
            /account lockout|logon failure|access (?:is )?denied|permission denied|authentication failed|invalid credentials|0x80070005|0x8007052e/i.test(err);
          const failureType = isAuthLockout ? 'Auth Failed' : 'Exec Failed';
          target.status = 'Failed';
          target.failureType = failureType;
          target.progressPercent = 45;
          target.lastError = err;
          failureCountThisRun++;
          if (au) {
            au.status = 'Failed';
            au.evidence = err;
            au.updatedAt = doneAt;
          }
          setReport({
            assetId: asset.id,
            hostname: asset.hostname,
            status: 'Failed',
            failureType,
            loginAttempts: target.loginAttempts ?? 0,
            adapterUsed: adapterName,
            attemptsMade,
            retriedTransientError,
            deferredRetryScheduledAt: null,
            deferredRetryAttempted: isDeferredRetryPass,
            safetyCheck,
            verifiedInstalled: false,
            durationMs,
            error: err,
            completedAt: doneAt,
          });
          pushJobEvent(db, jobId, deployment.id, asset.id, 'ERROR', `${failureType}: ${err}`);
          pausedDueToThreshold = maybePauseForFailureThreshold(
            db,
            deployment,
            jobId,
            asset,
            failureCountThisRun,
            allTargets.length,
            failureThresholdPct,
            pausedDueToThreshold,
            ''
          );
        } else if (deployRes.rebootTriggered) {
          target.status = 'Reboot Required';
          target.progressPercent = 70;
          target.lastError = null;
          succeededThisRunAssetIds.push(asset.id);
          if (au) {
            au.status = 'Reboot required';
            au.evidence = 'Package staged; reboot pending before post-reboot verification scan can confirm compliance.';
            au.updatedAt = doneAt;
          }
          setReport({
            assetId: asset.id,
            hostname: asset.hostname,
            status: 'Reboot Required',
            adapterUsed: adapterName,
            attemptsMade,
            retriedTransientError,
            deferredRetryScheduledAt: null,
            deferredRetryAttempted: isDeferredRetryPass,
            safetyCheck,
            verifiedInstalled: false,
            durationMs,
            error: null,
            completedAt: doneAt,
          });
          pushJobEvent(db, jobId, deployment.id, asset.id, 'WARN', `${asset.hostname} staged ${update.externalId} and requires a controlled reboot + fresh verification scan before marking Compliant.`);
        } else {
          target.status = 'Verifying';
          target.progressPercent = 85;
          if (verifyRes?.verified) {
            succeededThisRunAssetIds.push(asset.id);
            applyTargetVerifiedSuccess(db, target, asset, update, au, verifyRes.detectedVersion, verifyRes.evidence);
            setReport({
              assetId: asset.id,
              hostname: asset.hostname,
              status: 'Succeeded',
              adapterUsed: adapterName,
              attemptsMade,
              retriedTransientError,
              deferredRetryScheduledAt: null,
              deferredRetryAttempted: isDeferredRetryPass,
              safetyCheck,
              verifiedInstalled: true,
              durationMs,
              error: null,
              completedAt: doneAt,
            });
            pushJobEvent(db, jobId, deployment.id, asset.id, 'INFO', verifyRes.evidence);
          } else {
            const verifyErr = verifyRes?.error || 'Verification inconclusive; rescan later to confirm installed state.';
            target.status = 'Unverified';
            target.progressPercent = 85;
            target.lastError = verifyErr;
            if (au) {
              au.status = 'Unverified';
              au.evidence = verifyRes?.evidence || verifyErr;
              au.updatedAt = doneAt;
            }
            setReport({
              assetId: asset.id,
              hostname: asset.hostname,
              status: 'Unverified',
              adapterUsed: adapterName,
              attemptsMade,
              retriedTransientError,
              deferredRetryScheduledAt: null,
              deferredRetryAttempted: isDeferredRetryPass,
              safetyCheck,
              verifiedInstalled: false,
              durationMs,
              error: verifyErr,
              completedAt: doneAt,
              loginAttempts: target.loginAttempts ?? 0,
            });
            pushJobEvent(db, jobId, deployment.id, asset.id, 'WARN', `${asset.hostname}: ${verifyRes?.evidence || verifyErr}`);
          }
        }

        processed++;
      }

      if (effectiveTenantId && actId) {
        setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
      }
    }
  } finally {
    const nowEnd = new Date().toISOString();

    const targetReports = Array.from(reportByAssetId.values());
    const rootCause = analyzeRolloutFailures(targetReports);
    const rootCauseSummary = rootCause
      ? `${rootCause.summary} Next step: ${rootCause.suggestedAction}`
      : null;

    if (pausedDueToThreshold && autoRollbackEnabled && succeededThisRunAssetIds.length > 0 && !stoppedByUser) {
      try {
        const rbReason = `Automatic rollback after reaching ${failureThresholdPct}% failure threshold`;
        if (options?.deployExecutor || options?.skipPersist) {
          rollbackDeployment(db, deployment.id, actor, rbReason, {
            targetAssetIds: succeededThisRunAssetIds,
            skipPersist: true,
          });
        } else {
          await executeDeploymentRollback(db, deployment.id, actor, rbReason, {
            targetAssetIds: succeededThisRunAssetIds,
            skipPersist: true,
            tenantId: effectiveTenantId,
            ephemeralDomainCtx: options?.ephemeralDomainCtx,
            overrideCredentialRefId: options?.overrideCredentialRefId,
          });
        }
        autoRollbackTriggered = true;
        pushJobEvent(
          db,
          jobId,
          deployment.id,
          null,
          'WARN',
          `Automatic rollback triggered for ${succeededThisRunAssetIds.length} wave target(s) because failure threshold (${failureThresholdPct}%) was breached.`
        );
      } catch (rbErr) {
        pushJobEvent(
          db,
          jobId,
          deployment.id,
          null,
          'ERROR',
          `Automatic rollback failed: ${rbErr instanceof Error ? rbErr.message : 'Unable to revert target(s)'}`
        );
      }
    }

    const summary: DeploymentExecutionSummary = {
      jobId,
      initiatedByUserId: actor.id,
      initiatedByName: actor.name,
      initiatedAt: nowStart,
      completedAt: nowEnd,
      timeoutPerDeviceMs: perDeviceTimeoutMs,
      deferredRetryDelayMs,
      overallStatus: 'Completed',
      succeededCount: 0,
      rebootRequiredCount: 0,
      deferredCount: 0,
      skippedCount: 0,
      failedCount: 0,
      queuedCount: 0,
      retriedCount: 0,
      autoRollbackTriggered,
      rootCauseSummary,
      targets: targetReports,
    };
    finalizeExecutionSummary(summary, nowEnd, stoppedByUser, pausedDueToThreshold);
    deployment.executionSummary = summary;

    // Recompute deployment-level counters across ALL targets so selective retries stay accurate.
    const totalSuccess = allTargets.filter((t) => t.status === 'Succeeded').length;
    const totalFailure = allTargets.filter((t) => t.status === 'Failed').length;
    const totalRebootPending = allTargets.filter((t) => t.status === 'Reboot Required').length;
    const totalSkipped = allTargets.filter((t) => t.status === 'Skipped').length;
    const totalDeferred = summary.deferredCount;
    const totalStillPending = allTargets.filter((t) => t.status === 'Queued' || t.status === 'Paused').length;

    deployment.successCount = totalSuccess;
    deployment.failureCount = totalFailure;

    if (stoppedByUser) {
      deployment.status = 'Paused';
      deployment.pausedReason = 'Installation stopped by user. Review the Install Verification Report and retry remaining devices when ready.';
      deployment.completedAt = null;
    } else if (pausedDueToThreshold) {
      deployment.status = 'Paused';
      deployment.completedAt = null;
      if (autoRollbackTriggered && deployment.pausedReason) {
        deployment.pausedReason = `${deployment.pausedReason} Automatic rollback reverted ${succeededThisRunAssetIds.length} earlier target(s).`;
      }
      if (rootCauseSummary && deployment.pausedReason && !deployment.pausedReason.includes(rootCauseSummary)) {
        deployment.pausedReason = `${deployment.pausedReason} ${rootCauseSummary}`;
      }
    } else if (totalDeferred > 0) {
      deployment.status = 'Paused';
      deployment.pausedReason = `${totalDeferred} target(s) deferred due to pending shutdown, reboot, or active installer lock. Automatic retry scheduled in ${delayLabel}.`;
      deployment.completedAt = null;
    } else if (totalRebootPending > 0) {
      deployment.status = 'Paused';
      deployment.pausedReason = `Awaiting controlled reboot and post-reboot verification scan on ${totalRebootPending} target(s). Targets are NOT Compliant until verified.`;
      deployment.completedAt = null;
    } else if (totalFailure > 0 && totalSuccess > 0) {
      deployment.status = 'Partially Completed';
      deployment.completedAt = nowEnd;
      deployment.pausedReason = `${totalSuccess} succeeded, ${totalFailure} failed${totalSkipped > 0 ? `, ${totalSkipped} skipped` : ''}.${rootCauseSummary ? ` ${rootCauseSummary}` : ' Use per-device Retry to finish remaining targets.'}`;
    } else if (totalFailure > 0) {
      deployment.status = 'Failed';
      deployment.completedAt = nowEnd;
      deployment.pausedReason = rootCauseSummary || allTargets.find((t) => t.lastError)?.lastError || 'Deployment failed on target device(s).';
    } else if (totalSkipped > 0 || totalStillPending > 0) {
      deployment.status = 'Partially Completed';
      deployment.completedAt = nowEnd;
      deployment.pausedReason =
        totalSkipped > 0
          ? 'Completed ready targets; blocked/offline targets were skipped and remain unresolved.'
          : 'Selected targets completed; remaining devices are still queued or paused.';
    } else {
      deployment.status = 'Completed';
      deployment.completedAt = nowEnd;
      deployment.pausedReason = null;
    }

    const job = db.jobs.find((j) => j.id === jobId);
    if (job) {
      job.state = deployment.status;
      job.updatedAt = nowEnd;
    }

    if (effectiveTenantId && actId) {
      finishActivity(
        effectiveTenantId,
        actId,
        stoppedByUser || totalDeferred > 0 || totalFailure > 0 || totalSkipped > 0 || totalRebootPending > 0
          ? totalFailure > 0 && totalSuccess === 0
            ? 'failed'
            : 'warning'
          : 'completed',
        `${summary.succeededCount} verified, ${summary.deferredCount} deferred, ${summary.skippedCount} skipped, ${summary.failedCount} failed`
      );
    }

    appendAudit(
      db,
      actor,
      pausedDueToThreshold
        ? 'DEPLOYMENT_AUTO_PAUSED'
        : totalDeferred > 0
          ? 'DEPLOYMENT_DEFERRED_RETRY'
          : totalRebootPending > 0
            ? 'DEPLOYMENT_AWAITING_REBOOT'
            : stoppedByUser
              ? 'DEPLOYMENT_STOPPED'
              : isDeferredRetryPass
                ? 'DEPLOYMENT_DEFERRED_RETRY_COMPLETED'
                : 'DEPLOYMENT_EXECUTED',
      'Deployment',
      deployment.id,
      deployment.name,
      'Approved / Running',
      `${deployment.status} (${totalSuccess} verified, ${totalDeferred} deferred, ${totalRebootPending} reboot pending, ${totalSkipped} skipped, ${totalFailure} failed)`,
      deployment.pausedReason || 'Live adapter execution completed.'
    );

    const totalUnverified = allTargets.filter((t) => t.status === 'Unverified').length;
    const totalNotExecuted = allTargets.filter((t) => t.status === 'Not executed').length;
    if (deployment.status === 'Completed' && (totalUnverified > 0 || totalNotExecuted > 0)) {
      deployment.status = 'Partially Completed';
      deployment.pausedReason = `${totalSuccess} verified${totalUnverified > 0 ? `, ${totalUnverified} unverified (rescan later)` : ''}${totalNotExecuted > 0 ? `, ${totalNotExecuted} not executed (unsupported transport)` : ''}.`;
    }

    if (!options?.skipPersist || options?.persistFn) {
      try {
        (options?.persistFn ?? persistDatabase)();
        deployment.unsavedError = null;
        deployment.unsavedAt = null;
        unsavedDeployments.delete(deployment.id);
      } catch (saveErr) {
        const msg = saveErr instanceof Error ? saveErr.message : 'Unable to save deployment results to SQLite.';
        deployment.status = 'Unsaved';
        deployment.unsavedError = msg;
        deployment.unsavedAt = nowEnd;
        summary.overallStatus = 'Unsaved';
        deployment.pausedReason = `Device changes finished, but saving results failed (${msg}). Click Retry Save — do NOT re-run the change.`;
        unsavedDeployments.set(deployment.id, {
          tenantId: effectiveTenantId,
          deploymentId: deployment.id,
          deploymentName: deployment.name,
          error: msg,
          at: nowEnd,
        });
        pushJobEvent(db, jobId, deployment.id, null, 'ERROR', `UNSAVED RESULT: ${deployment.pausedReason}`);
      }
    }
  }

  return { deployment, pausedDueToThreshold };
}
