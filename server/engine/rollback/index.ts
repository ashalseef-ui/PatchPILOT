import crypto from 'node:crypto';
import os from 'node:os';
import type {
  PatchPilotDatabase,
  RollbackSummary,
  RollbackTargetResult,
  UserAccount,
} from '../../../shared/types/index.ts';
import { isLocalHostAsset, resolveAdapterForAsset } from '../../adapters/index.ts';
import { assessAllAssetsAgainstUpdates } from '../../feeds/index.ts';
import {
  isWindowsAssetForAgentlessScan,
  runRemoteWindowsUninstall,
} from '../../remote-scan/index.ts';
import {
  addActivityStep,
  finishActivity,
  getActivityAbortSignal,
  isActivityCancelled,
  setActivityProgress,
  startActivity,
  updateActivityStep,
} from '../../logging-audit/index.ts';
import { getCurrentTenantId } from '../../storage/index.ts';
import {
  appendAudit,
  checkpointDatabaseBestEffort,
  createAutoSnapshotBestEffort,
  persistDatabase,
} from '../context.ts';
import {
  pushJobEvent,
  resolveConnectorForTargets,
  resolveWindowsDeployCredentialContext,
} from '../deploymentHelpers.ts';
import { recordDailyTrendSnapshot } from '../reporting.ts';
import { cancelDeferredInstallRetries } from '../retryTimers.ts';

import {
  ROLLBACKABLE_TARGET_STATUSES,
  type RollbackExecutionOptions,
  type RollbackExecutionResult,
  applyRevertedTargetState,
  cancelPendingJobsForRollback,
  getBackupInfo,
  nextRollbackIdempotencyKey,
  recomputeDeploymentAfterRollback,
  recomputeRollbackSummary,
  resolveRollbackPackageForAsset,
} from './helpers.ts';
import { rollbackDeployment } from './recordRollback.ts';

export type { RollbackExecutionOptions, RollbackExecutionResult };
export { rollbackDeployment };
export { applyConnectorRollbackResult } from './connectorResult.ts';

/**
 * Full live, verified, multi-transport deployment rollback engine.
 * Supports:
 * - Selective single/subset target rollback (targetAssetIds)
 * - Explicit record-only rollback (recordOnly: true)
 * - Local host live uninstall + verification (wusa/dism/msiexec/apt/rpm)
 * - Online On-Premises Connector queued HMAC-signed Rollback job with rollbackPayload
 * - Remote Windows WinRM / CIM / DCOM live uninstall + verification using forwarded credentials
 * - Honest fallback reporting for offline connectors or non-Windows agentless targets
 */
export async function executeDeploymentRollback(
  db: PatchPilotDatabase,
  deploymentId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  reason?: string,
  options?: RollbackExecutionOptions
): Promise<RollbackExecutionResult> {
  const deployment = db.deployments.find((d) => d.id === deploymentId);
  if (!deployment) throw new Error('Deployment not found');
  const update = db.updates.find((u) => u.id === deployment.updateId);
  if (!update) throw new Error('Update not found');

  if (options?.recordOnly) {
    const syncRes = rollbackDeployment(db, deploymentId, actor, reason, {
      targetAssetIds: options.targetAssetIds,
      skipPersist: options.skipPersist,
    });
    return {
      deployment: syncRes.deployment,
      rolledBackCount: syncRes.rolledBackCount,
      queuedCount: 0,
      rebootRequiredCount: 0,
      failedCount: 0,
      rollbackSummary: syncRes.rollbackSummary,
    };
  }

  const allTargets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  const selectedIds =
    options?.targetAssetIds && options.targetAssetIds.length > 0
      ? new Set(options.targetAssetIds)
      : null;
  const targets = selectedIds
    ? allTargets.filter((t) => selectedIds.has(t.assetId))
    : allTargets;
  if (targets.length === 0) throw new Error('No matching deployment targets found for rollback.');

  const effectiveTenantId = options?.tenantId || getCurrentTenantId();
  const assetById = new Map(db.assets.map((a) => [a.id, a]));
  const primaryConnectorId = resolveConnectorForTargets(db, targets, assetById);
  const jobId = `job-${crypto.randomUUID().slice(0, 8)}`;
  const nowStart = new Date().toISOString();
  const prevStatus = deployment.status;
  const cleanReason =
    reason?.trim() || deployment.rollbackPlan || 'Rollback initiated by administrator';

  cancelPendingJobsForRollback(db, deployment.id, selectedIds, nowStart);
  if (selectedIds) {
    for (const id of selectedIds) cancelDeferredInstallRetries(deployment.id, id);
  } else {
    cancelDeferredInstallRetries(deployment.id);
  }

  createAutoSnapshotBestEffort(`rollback-${deployment.id}`, { skipPersist: options?.skipPersist });

  const rollbackJob = {
    id: jobId,
    deploymentId: deployment.id,
    connectorId: primaryConnectorId,
    jobType: 'Rollback' as const,
    state: 'Running' as const,
    idempotencyKey: nextRollbackIdempotencyKey(db, deployment.id),
    attempts: 1,
    maxRetries: 1,
    timeoutSeconds: 900,
    targetAssetIds: targets.map((t) => t.assetId),
    createdAt: nowStart,
    updatedAt: nowStart,
  };
  db.jobs.unshift(rollbackJob);
  const emitCheckpoint = () => {
    rollbackJob.updatedAt = new Date().toISOString();
    checkpointDatabaseBestEffort({
      skipPersist: options?.skipPersist,
      onCheckpoint: options?.onCheckpoint,
    });
  };
  emitCheckpoint();

  const actId = effectiveTenantId
    ? startActivity(effectiveTenantId, {
        kind: 'rollback',
        title: `Rollback: ${deployment.name}`,
        targetLabel:
          targets.length === 1
            ? assetById.get(targets[0].assetId)?.hostname || targets[0].assetId
            : `${targets.length} device(s)`,
        currentStep: `Preparing rollback for ${update.externalId}`,
        currentCommand: null,
        totalCount: targets.length,
      })
    : null;
  const abortSignal =
    effectiveTenantId && actId
      ? getActivityAbortSignal(effectiveTenantId, actId) ?? undefined
      : undefined;

  const targetResults: RollbackTargetResult[] = [];
  let processed = 0;
  let stoppedByUser = false;

  try {
    for (const target of targets) {
      const asset = assetById.get(target.assetId);
      const hostname = asset?.hostname ?? target.assetId;
      const au = db.assetUpdates.find(
        (x) => x.assetId === target.assetId && x.updateId === update.id
      );
      const previousVersion = au?.detectedVersion ?? null;
      const backup = getBackupInfo(db, target);
      const backupNote = backup
        ? `Backup ${backup.id} (sha256:${backup.checksumSha256.slice(0, 12)})`
        : 'No pre-change backup ref attached';

      if (
        (effectiveTenantId && actId && isActivityCancelled(effectiveTenantId, actId)) ||
        abortSignal?.aborted
      ) {
        stoppedByUser = true;
        targetResults.push({
          assetId: target.assetId,
          hostname,
          status: 'Skipped',
          mode: 'control-plane-only',
          adapterUsed: 'Cancelled by user',
          commandExecuted: null,
          verifiedReverted: false,
          rebootRequired: false,
          preBackupId: backup?.id ?? null,
          previousVersion,
          error: 'Rollback stopped by user before processing this target.',
          completedAt: new Date().toISOString(),
        });
        processed++;
        continue;
      }

      if (target.status === 'Queued') {
        target.status = 'Cancelled';
        if (au && au.status === 'Scheduled') {
          au.status = 'Pending';
          au.updatedAt = new Date().toISOString();
        }
        targetResults.push({
          assetId: target.assetId,
          hostname,
          status: 'Cancelled',
          mode: 'cancelled-queued',
          adapterUsed: 'Control Plane Queue',
          commandExecuted: null,
          verifiedReverted: true,
          rebootRequired: false,
          preBackupId: backup?.id ?? null,
          previousVersion,
          error: null,
          completedAt: new Date().toISOString(),
        });
        pushJobEvent(
          db,
          jobId,
          deployment.id,
          target.assetId,
          'INFO',
          `Cancelled queued deployment target ${hostname} before installation.`
        );
        processed++;
        if (effectiveTenantId && actId) {
          setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
        }
        emitCheckpoint();
        continue;
      }

      if (!ROLLBACKABLE_TARGET_STATUSES.has(target.status)) {
        targetResults.push({
          assetId: target.assetId,
          hostname,
          status: 'Skipped',
          mode: 'control-plane-only',
          adapterUsed: 'Not applicable',
          commandExecuted: null,
          verifiedReverted: false,
          rebootRequired: false,
          preBackupId: backup?.id ?? null,
          previousVersion,
          error: `Target was in status "${target.status}" and skipped.`,
          completedAt: new Date().toISOString(),
        });
        processed++;
        continue;
      }

      if (!asset) {
        const err = 'Asset no longer exists in inventory.';
        targetResults.push({
          assetId: target.assetId,
          hostname,
          status: 'Skipped',
          mode: 'failed',
          adapterUsed: 'Inventory Lookup',
          commandExecuted: null,
          verifiedReverted: false,
          rebootRequired: false,
          preBackupId: backup?.id ?? null,
          previousVersion,
          error: err,
          completedAt: new Date().toISOString(),
        });
        processed++;
        continue;
      }

      const resolved = resolveRollbackPackageForAsset(db, asset, update);
      if (!resolved.safe) {
        const err = resolved.blockedReason || 'Rollback blocked by package safety guard.';
        target.lastError = err;
        targetResults.push({
          assetId: target.assetId,
          hostname,
          status: 'Failed',
          mode: 'failed',
          adapterUsed: 'Safety Guard',
          commandExecuted: 'Blocked before execution',
          verifiedReverted: false,
          rebootRequired: false,
          preBackupId: backup?.id ?? null,
          previousVersion,
          error: err,
          completedAt: new Date().toISOString(),
        });
        pushJobEvent(db, jobId, deployment.id, asset.id, 'ERROR', `Rollback blocked on ${hostname}: ${err}`);
        processed++;
        emitCheckpoint();
        continue;
      }

      // 1) Local host: execute live OS revert + verification
      if (isLocalHostAsset(asset)) {
        const adapter = resolveAdapterForAsset(asset);
        const stepId =
          effectiveTenantId && actId
            ? addActivityStep(effectiveTenantId, actId, {
                label: `Reverting ${resolved.packageName} on local host ${hostname}`,
                command: resolved.kbId ? `wusa.exe /uninstall /kb:${resolved.kbId.slice(2)}` : resolved.packageName,
              })
            : null;
        try {
          const res = adapter.uninstall
            ? await adapter.uninstall(asset, resolved.packageName, resolved.sourceCategory, {
                signal: abortSignal,
              })
            : {
                success: false,
                verifiedRemoved: false,
                adapterName: adapter.name,
                commandExecuted: 'Unsupported',
                logs: [],
                error: 'Local adapter does not support rollback/uninstall.',
              };
          const doneNow = new Date().toISOString();
          if (res.success && res.verifiedRemoved) {
            const isReboot = Boolean(res.rebootRequired);
            const evNote = isReboot
              ? `Rollback staged on ${hostname} via ${res.commandExecuted} (reboot required to complete). ${backupNote}`
              : `Live rollback verified on ${hostname} via ${res.commandExecuted}. ${backupNote}`;
            applyRevertedTargetState(
              db,
              asset,
              target,
              update,
              resolved.packageName,
              previousVersion,
              true,
              evNote,
              doneNow,
              isReboot
            );
            targetResults.push({
              assetId: asset.id,
              hostname,
              status: isReboot ? 'Reboot Required' : 'Rolled Back',
              mode: 'live-local',
              adapterUsed: res.adapterName,
              commandExecuted: res.commandExecuted,
              verifiedReverted: !isReboot,
              rebootRequired: isReboot,
              preBackupId: backup?.id ?? null,
              previousVersion,
              error: isReboot ? 'Reboot required to finalize patch removal.' : null,
              completedAt: doneNow,
            });
            pushJobEvent(db, jobId, deployment.id, asset.id, isReboot ? 'WARN' : 'INFO', evNote);
            if (effectiveTenantId && actId) {
              updateActivityStep(effectiveTenantId, actId, stepId, {
                status: 'completed',
                command: res.commandExecuted,
                detail: isReboot ? 'Reboot required to complete removal' : 'Verified reverted',
              });
            }
          } else {
            const err = res.error || `Rollback failed on ${hostname}.`;
            target.status = 'Failed';
            target.lastError = err;
            targetResults.push({
              assetId: asset.id,
              hostname,
              status: 'Failed',
              mode: 'failed',
              adapterUsed: res.adapterName,
              commandExecuted: res.commandExecuted,
              verifiedReverted: false,
              rebootRequired: Boolean(res.rebootRequired),
              preBackupId: backup?.id ?? null,
              previousVersion,
              error: err,
              completedAt: doneNow,
            });
            pushJobEvent(db, jobId, deployment.id, asset.id, 'ERROR', `Rollback failed on ${hostname}: ${err}`);
            if (effectiveTenantId && actId) {
              updateActivityStep(effectiveTenantId, actId, stepId, {
                status: 'failed',
                command: res.commandExecuted,
                detail: err,
              });
            }
          }
        } catch (err) {
          const doneNow = new Date().toISOString();
          const msg = err instanceof Error ? err.message : 'Unexpected local rollback error.';
          target.status = 'Failed';
          target.lastError = msg;
          targetResults.push({
            assetId: asset.id,
            hostname,
            status: 'Failed',
            mode: 'failed',
            adapterUsed: adapter.name,
            commandExecuted: null,
            verifiedReverted: false,
            rebootRequired: false,
            preBackupId: backup?.id ?? null,
            previousVersion,
            error: msg,
            completedAt: doneNow,
          });
          pushJobEvent(db, jobId, deployment.id, asset.id, 'ERROR', `Rollback failed on ${hostname}: ${msg}`);
          if (effectiveTenantId && actId) {
            updateActivityStep(effectiveTenantId, actId, stepId, { status: 'failed', detail: msg });
          }
        }
        processed++;
        if (effectiveTenantId && actId) {
          setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
        }
        emitCheckpoint();
        continue;
      }

      // 2) Assigned On-Premises Connector
      const assignedConn =
        asset.connectorId &&
        asset.connectorId !== 'local-host' &&
        asset.connectorId !== 'direct-probe'
          ? db.connectors.find((c) => c.id === asset.connectorId)
          : undefined;

      if (assignedConn?.status === 'Online') {
        const queuedNow = new Date().toISOString();
        const connJobId = `job-${crypto.randomUUID().slice(0, 8)}`;
        db.jobs.unshift({
          id: connJobId,
          deploymentId: deployment.id,
          connectorId: assignedConn.id,
          jobType: 'Rollback',
          state: 'Queued',
          targetAssetIds: [asset.id],
          credentialRefId: options?.overrideCredentialRefId || asset.credentialRefId || null,
          idempotencyKey: nextRollbackIdempotencyKey(db, deployment.id, asset.id),
          attempts: 0,
          maxRetries: 2,
          timeoutSeconds: 600,
          rollbackPayload: {
            deploymentId: deployment.id,
            updateId: update.id,
            externalId: update.externalId,
            packageName: resolved.packageName,
            kbId: resolved.kbId,
            previousVersion,
            sourceCategory: resolved.sourceCategory,
            preBackupId: backup?.id ?? null,
            preBackupChecksumSha256: backup?.checksumSha256 ?? null,
            reason: cleanReason,
          },
          createdAt: queuedNow,
          updatedAt: queuedNow,
        });
        target.status = 'Queued';
        target.verifiedByScanAt = null;
        target.lastError = null;
        targetResults.push({
          assetId: asset.id,
          hostname,
          status: 'Queued',
          mode: 'connector-queued',
          adapterUsed: `On-Premises Connector (${assignedConn.name})`,
          commandExecuted: `Queued Rollback job ${connJobId} (${resolved.packageName})`,
          verifiedReverted: false,
          rebootRequired: false,
          preBackupId: backup?.id ?? null,
          previousVersion,
          error: null,
          completedAt: null,
        });
        pushJobEvent(
          db,
          connJobId,
          deployment.id,
          asset.id,
          'INFO',
          `Queued live Rollback job for "${resolved.packageName}" on connector ${assignedConn.name} (${hostname}). ${backupNote}`
        );
        if (effectiveTenantId && actId) {
          addActivityStep(effectiveTenantId, actId, {
            label: `Queued rollback on connector ${assignedConn.name} for ${hostname}`,
            command: resolved.packageName,
            status: 'completed',
            detail: 'Awaiting signed connector result',
          });
        }
        processed++;
        if (effectiveTenantId && actId) {
          setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
        }
        continue;
      }

      if (assignedConn) {
        const doneNow = new Date().toISOString();
        const err = `Assigned On-Premises Connector "${assignedConn.name}" is ${assignedConn.status}. Start the connector with --watch --execute-jobs so it can execute the rollback.`;
        target.status = 'Failed';
        target.lastError = err;
        targetResults.push({
          assetId: asset.id,
          hostname,
          status: 'Failed',
          mode: 'failed',
          adapterUsed: `On-Premises Connector (${assignedConn.name})`,
          commandExecuted: null,
          verifiedReverted: false,
          rebootRequired: false,
          preBackupId: backup?.id ?? null,
          previousVersion,
          error: err,
          completedAt: doneNow,
        });
        pushJobEvent(db, jobId, deployment.id, asset.id, 'ERROR', `Rollback failed on ${hostname}: ${err}`);
        processed++;
        if (effectiveTenantId && actId) {
          setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
        }
        emitCheckpoint();
        continue;
      }

      // 3) Remote Windows host via WinRM / CIM / DCOM using forwarded credentials
      if (os.platform() === 'win32' && isWindowsAssetForAgentlessScan(asset)) {
        const credCtx = resolveWindowsDeployCredentialContext(
          db,
          effectiveTenantId,
          asset,
          options
        );
        const stepId =
          effectiveTenantId && actId
            ? addActivityStep(effectiveTenantId, actId, {
                label: `Reverting ${resolved.packageName} on ${hostname}`,
                command: `powershell.exe -> WinRM/CIM/DCOM -> ${resolved.packageName}`,
              })
            : null;
        const res = await runRemoteWindowsUninstall(
          asset,
          resolved.packageName,
          credCtx,
          resolved.sourceCategory,
          abortSignal
        );
        const doneNow = new Date().toISOString();
        if (res.success && res.verifiedRemoved) {
          const isReboot = Boolean(res.rebootRequired);
          const evNote = isReboot
            ? `Rollback staged on ${hostname} via ${res.adapterName} (${res.commandExecuted}) — reboot required to finish. ${backupNote}`
            : `Live rollback verified on ${hostname} via ${res.adapterName} (${res.commandExecuted}). ${backupNote}`;
          applyRevertedTargetState(
            db,
            asset,
            target,
            update,
            resolved.packageName,
            previousVersion,
            true,
            evNote,
            doneNow,
            isReboot
          );
          targetResults.push({
            assetId: asset.id,
            hostname,
            status: isReboot ? 'Reboot Required' : 'Rolled Back',
            mode: 'live-remote-winrm',
            adapterUsed: res.adapterName,
            commandExecuted: res.commandExecuted,
            verifiedReverted: !isReboot,
            rebootRequired: isReboot,
            preBackupId: backup?.id ?? null,
            previousVersion,
            error: isReboot ? 'Reboot required to finalize patch removal.' : null,
            completedAt: doneNow,
          });
          pushJobEvent(db, jobId, deployment.id, asset.id, isReboot ? 'WARN' : 'INFO', evNote);
          if (effectiveTenantId && actId) {
            updateActivityStep(effectiveTenantId, actId, stepId, {
              status: 'completed',
              command: res.commandExecuted,
              detail: isReboot ? 'Reboot required' : 'Verified reverted',
            });
          }
        } else {
          const err = res.error || `Remote Windows rollback failed on ${hostname}.`;
          target.status = 'Failed';
          target.lastError = err;
          targetResults.push({
            assetId: asset.id,
            hostname,
            status: 'Failed',
            mode: 'failed',
            adapterUsed: res.adapterName,
            commandExecuted: res.commandExecuted,
            verifiedReverted: false,
            rebootRequired: Boolean(res.rebootRequired),
            preBackupId: backup?.id ?? null,
            previousVersion,
            error: err,
            completedAt: doneNow,
          });
          pushJobEvent(db, jobId, deployment.id, asset.id, 'ERROR', `Rollback failed on ${hostname}: ${err}`);
          if (effectiveTenantId && actId) {
            updateActivityStep(effectiveTenantId, actId, stepId, {
              status: 'failed',
              command: res.commandExecuted,
              detail: err,
            });
          }
        }
        processed++;
        if (effectiveTenantId && actId) {
          setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
        }
        emitCheckpoint();
        continue;
      }

      // 4) Non-Windows remote or non-WinRM control plane: honest record-only rollback
      const doneNow = new Date().toISOString();
      const note = `Rolled back ${update.externalId} in control plane (no Online On-Premises Connector or direct Windows WinRM channel available from this host to execute live reversion on ${hostname}). ${backupNote}.`;
      applyRevertedTargetState(
        db,
        asset,
        target,
        update,
        resolved.packageName,
        previousVersion,
        false,
        note,
        doneNow,
        false
      );
      targetResults.push({
        assetId: asset.id,
        hostname,
        status: 'Rolled Back',
        mode: 'control-plane-only',
        adapterUsed: 'Control Plane Record Only',
        commandExecuted: null,
        verifiedReverted: false,
        rebootRequired: false,
        preBackupId: backup?.id ?? null,
        previousVersion,
        error: 'Live device reversion requires an Online On-Premises Connector or a Windows control-plane host with WinRM access.',
        completedAt: doneNow,
      });
      pushJobEvent(db, jobId, deployment.id, asset.id, 'WARN', note);
      processed++;
      if (effectiveTenantId && actId) {
        setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
      }
      emitCheckpoint();
    }
  } finally {
    const doneNow = new Date().toISOString();
    const rollbackSummary: RollbackSummary = {
      jobId,
      initiatedByUserId: actor.id,
      initiatedByName: actor.name,
      initiatedAt: nowStart,
      completedAt: doneNow,
      reason: cleanReason,
      mode: 'record-only',
      overallStatus: 'Completed',
      revertedCount: 0,
      rebootRequiredCount: 0,
      queuedCount: 0,
      cancelledCount: 0,
      failedCount: 0,
      skippedCount: 0,
      targets: targetResults,
    };
    recomputeRollbackSummary(rollbackSummary, doneNow);
    deployment.rollbackSummary = rollbackSummary;
    recomputeDeploymentAfterRollback(deployment, allTargets, rollbackSummary, doneNow);

    const parentJob = db.jobs.find((j) => j.id === jobId);
    if (parentJob) {
      parentJob.state =
        rollbackSummary.overallStatus === 'Running'
          ? 'Running'
          : rollbackSummary.overallStatus === 'Failed'
            ? 'Failed'
            : rollbackSummary.overallStatus === 'Partially Completed'
              ? 'Partially Completed'
              : 'Completed';
      parentJob.updatedAt = doneNow;
    }

    if (effectiveTenantId && actId) {
      finishActivity(
        effectiveTenantId,
        actId,
        stoppedByUser || rollbackSummary.overallStatus === 'Partially Completed'
          ? 'warning'
          : rollbackSummary.overallStatus === 'Failed'
            ? 'failed'
            : 'completed',
        `${rollbackSummary.revertedCount} reverted, ${rollbackSummary.queuedCount} queued, ${rollbackSummary.failedCount} failed`
      );
    }

    assessAllAssetsAgainstUpdates(db);
    recordDailyTrendSnapshot(db);
    appendAudit(
      db,
      actor,
      'DEPLOYMENT_ROLLED_BACK',
      'Deployment',
      deployment.id,
      deployment.name,
      prevStatus,
      `${deployment.status} (${rollbackSummary.revertedCount} reverted, ${rollbackSummary.queuedCount} queued, ${rollbackSummary.rebootRequiredCount} reboot req, ${rollbackSummary.failedCount} failed)`,
      cleanReason
    );
    if (!options?.skipPersist) persistDatabase();
  }

  const finalSummary = deployment.rollbackSummary!;
  return {
    deployment,
    rolledBackCount: finalSummary.revertedCount,
    queuedCount: finalSummary.queuedCount,
    rebootRequiredCount: finalSummary.rebootRequiredCount,
    failedCount: finalSummary.failedCount,
    rollbackSummary: finalSummary,
  };
}
