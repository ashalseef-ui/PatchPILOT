import crypto from 'node:crypto';
import os from 'node:os';
import type {
  PatchPilotDatabase,
  UninstallJob,
  UserAccount,
} from '../../shared/types/index.ts';
import { isLocalHostAsset, resolveAdapterForAsset } from '../adapters/index.ts';
import { assessAllAssetsAgainstUpdates } from '../feeds/index.ts';
import { appendRemotePcLog } from '../patch-repo/index.ts';
import {
  isWindowsAssetForAgentlessScan,
  resolveVaultedCredentialContext,
  runRemoteWindowsUninstall,
  type VaultedCredentialContext,
} from '../remote-scan/index.ts';
import {
  addActivityStep,
  finishActivity,
  getActivityAbortSignal,
  isActivityCancelled,
  setActivityProgress,
  startActivity,
  updateActivityStep,
} from '../logging-audit/index.ts';
import {
  appendAudit,
  checkpointDatabaseBestEffort,
  createAutoSnapshotBestEffort,
} from './context.ts';
import { validateMaintenanceWindowEligibility } from './gates.ts';
import { recordDailyTrendSnapshot } from './reporting.ts';
import {
  applyVerifiedUninstallResult,
  recomputeUninstallJobSummary,
} from './uninstallHelpers.ts';

export async function executeUninstallJob(
  db: PatchPilotDatabase,
  uninstallJobId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  options?: {
    tenantId?: string;
    ephemeralDomainCtx?: VaultedCredentialContext | null;
    overrideCredentialRefId?: string | null;
    skipPersist?: boolean;
    onCheckpoint?: () => void;
  }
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
    if (!mw && !job.outsideWindowOverride) {
      throw new Error('Assigned maintenance window was not found.');
    }
    if (mw) {
      const mwCheck = validateMaintenanceWindowEligibility(
        mw,
        job.outsideWindowOverride,
        undefined,
        { checkTimeWindow: true }
      );
      if (!mwCheck.valid) {
        throw new Error(mwCheck.reason || 'Outside active maintenance window.');
      }
    }
  }

  createAutoSnapshotBestEffort(`uninstall-${job.id}`, { skipPersist: options?.skipPersist });

  const now = new Date().toISOString();
  job.startedAt = job.startedAt || now;
  job.status = 'Running';
  const emitCheckpoint = () => {
    checkpointDatabaseBestEffort({
      skipPersist: options?.skipPersist,
      onCheckpoint: options?.onCheckpoint,
    });
  };
  emitCheckpoint();

  const actTenantId = options?.tenantId;
  const actId = actTenantId
    ? startActivity(actTenantId, {
        kind: 'uninstall',
        title: `Uninstall: ${job.packageName}`,
        targetLabel:
          job.targets.length === 1
            ? job.targets[0].hostname
            : `${job.targets.length} device(s)`,
        currentStep: `Preparing uninstall of ${job.packageName}`,
        currentCommand: job.targets[0]?.commandPreview || null,
        totalCount: job.targets.length,
      })
    : null;
  const abortSignal =
    actTenantId && actId ? getActivityAbortSignal(actTenantId, actId) ?? undefined : undefined;
  let processedTargets = 0;
  let stoppedByUser = false;

  try {
    for (const target of job.targets) {
      if ((actTenantId && actId && isActivityCancelled(actTenantId, actId)) || abortSignal?.aborted) {
        stoppedByUser = true;
        if (target.status === 'Pending' || target.status === 'Running') {
          target.status = 'Skipped';
          target.error = 'Stopped by user';
          target.completedAt = new Date().toISOString();
          processedTargets++;
        }
        continue;
      }
      if (target.status === 'Succeeded' || target.status === 'Skipped') {
        processedTargets++;
        continue;
      }
      const asset = db.assets.find((a) => a.id === target.assetId);
      if (!asset) {
        target.status = 'Skipped';
        target.error = 'Asset no longer exists in inventory.';
        target.completedAt = new Date().toISOString();
        processedTargets++;
        if (actTenantId && actId) {
          setActivityProgress(actTenantId, actId, { completedCount: processedTargets });
        }
        emitCheckpoint();
        continue;
      }

      let activeStepId: string | null = null;
      try {
        if (isLocalHostAsset(asset)) {
          const adapter = resolveAdapterForAsset(asset);
          target.status = 'Running';
          activeStepId =
            actTenantId && actId
              ? addActivityStep(actTenantId, actId, {
                  label: `Uninstalling on local host ${asset.hostname}`,
                  command: target.commandPreview,
                })
              : null;
          const res = adapter.uninstall
            ? await adapter.uninstall(asset, job.packageName, target.sourceCategory, {
                signal: abortSignal,
              })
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
          const finalStatus = applyVerifiedUninstallResult(
            db,
            asset,
            target,
            job.packageName,
            res,
            'Uninstallation failed.'
          );
          if (actTenantId && actId) {
            updateActivityStep(actTenantId, actId, activeStepId, {
              status: finalStatus === 'Succeeded' ? 'completed' : 'failed',
              command: res.commandExecuted,
              detail:
                finalStatus === 'Succeeded'
                  ? res.rebootRequired
                    ? `Verified (${res.adapterName} · reboot required)`
                    : `Verified removed (${res.adapterName})`
                  : target.error,
            });
            processedTargets++;
            setActivityProgress(actTenantId, actId, { completedCount: processedTargets });
          }
          emitCheckpoint();
          continue;
        }

        const assignedConn =
          asset.connectorId &&
          asset.connectorId !== 'local-host' &&
          asset.connectorId !== 'direct-probe'
            ? db.connectors.find((c) => c.id === asset.connectorId)
            : undefined;
        const onlineConn = assignedConn?.status === 'Online' ? assignedConn : undefined;

        if (onlineConn) {
          const existingConnJob = db.jobs.find(
            (j) =>
              j.jobType === 'Uninstall' &&
              j.connectorId === onlineConn.id &&
              j.uninstallPayload?.uninstallJobId === job.id &&
              j.targetAssetIds?.includes(asset.id) &&
              (j.state === 'Queued' || j.state === 'Running')
          );
          if (!existingConnJob) {
            db.jobs.unshift({
              id: `job-${crypto.randomUUID().slice(0, 8)}`,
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
          if (actTenantId && actId) {
            addActivityStep(actTenantId, actId, {
              label: `Queued on connector ${onlineConn.name} for ${asset.hostname}`,
              command: target.commandPreview,
              status: 'completed',
              detail: 'Awaiting connector agent execution',
            });
            processedTargets++;
            setActivityProgress(actTenantId, actId, { completedCount: processedTargets });
          }
          emitCheckpoint();
          continue;
        }

        if (assignedConn) {
          target.status = 'Failed';
          target.verifiedRemoved = false;
          target.adapterUsed = `On-Premises Connector (${assignedConn.name})`;
          target.error = `Assigned On-Premises Connector "${assignedConn.name}" is ${assignedConn.status}. Start the connector with --watch --execute-jobs so it is Online.`;
          target.completedAt = new Date().toISOString();
          if (actTenantId && actId) {
            addActivityStep(actTenantId, actId, {
              label: `Connector offline for ${asset.hostname}`,
              command: target.commandPreview,
              status: 'failed',
              detail: target.error,
            });
            processedTargets++;
            setActivityProgress(actTenantId, actId, { completedCount: processedTargets });
          }
          emitCheckpoint();
          continue;
        }

        if (os.platform() === 'win32' && isWindowsAssetForAgentlessScan(asset)) {
          const ctx =
            options?.ephemeralDomainCtx ??
            (options?.tenantId
              ? resolveVaultedCredentialContext(
                  db,
                  options.tenantId,
                  options.overrideCredentialRefId || asset.credentialRefId
                )
              : null);
          target.status = 'Running';
          activeStepId =
            actTenantId && actId
              ? addActivityStep(actTenantId, actId, {
                  label: `Uninstalling on ${asset.hostname}`,
                  command: `powershell.exe -> WinRM/CIM/DCOM -> ${target.commandPreview}`,
                })
              : null;
          const res = await runRemoteWindowsUninstall(
            asset,
            job.packageName,
            ctx,
            target.sourceCategory,
            abortSignal
          );
          target.adapterUsed = res.adapterName;
          target.commandPreview = res.commandExecuted;
          const finalStatus = applyVerifiedUninstallResult(
            db,
            asset,
            target,
            job.packageName,
            res,
            'Remote Windows uninstall failed.'
          );
          appendRemotePcLog({
            db,
            tenantId: options?.tenantId,
            asset,
            category: 'uninstall',
            status: finalStatus === 'Succeeded' ? 'INFO' : 'ERROR',
            transport: res.adapterName,
            command: res.commandExecuted,
            summary:
              finalStatus === 'Succeeded'
                ? res.rebootRequired
                  ? `Uninstalled ${job.packageName} (reboot required)`
                  : `Uninstalled and verified ${job.packageName}`
                : `Failed to uninstall ${job.packageName}`,
            error: finalStatus === 'Succeeded' ? null : (target.error || res.error || null),
          });
          if (actTenantId && actId) {
            updateActivityStep(actTenantId, actId, activeStepId, {
              status: finalStatus === 'Succeeded' ? 'completed' : 'failed',
              command: res.commandExecuted,
              detail:
                finalStatus === 'Succeeded'
                  ? res.rebootRequired
                    ? `Verified (${res.adapterName} · reboot required)`
                    : `Verified removed (${res.adapterName})`
                  : target.error,
            });
            processedTargets++;
            setActivityProgress(actTenantId, actId, { completedCount: processedTargets });
          }
          emitCheckpoint();
          continue;
        }

        const adapter = resolveAdapterForAsset(asset);
        target.status = 'Running';
        activeStepId =
          actTenantId && actId
            ? addActivityStep(actTenantId, actId, {
                label: `Checking connectivity to ${asset.hostname}`,
                command: target.commandPreview,
              })
            : null;
        const res = adapter.uninstall
          ? await adapter.uninstall(asset, job.packageName, target.sourceCategory, {
              signal: abortSignal,
            })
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
        if (actTenantId && actId) {
          updateActivityStep(actTenantId, actId, activeStepId, {
            status: 'failed',
            command: res.commandExecuted,
            detail: target.error,
          });
          processedTargets++;
          setActivityProgress(actTenantId, actId, { completedCount: processedTargets });
        }
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : 'Unexpected uninstall execution error.';
        target.status = 'Failed';
        target.verifiedRemoved = false;
        target.error = errMsg;
        target.completedAt = new Date().toISOString();
        if (actTenantId && actId) {
          if (activeStepId) {
            updateActivityStep(actTenantId, actId, activeStepId, {
              status: 'failed',
              detail: errMsg,
            });
          } else {
            addActivityStep(actTenantId, actId, {
              label: `Failed on ${asset.hostname}`,
              status: 'failed',
              detail: errMsg,
            });
          }
          processedTargets++;
          setActivityProgress(actTenantId, actId, { completedCount: processedTargets });
        }
      }
      emitCheckpoint();
    }
  } finally {
    if (stoppedByUser) {
      const stopNow = new Date().toISOString();
      for (const t of job.targets) {
        if (t.status === 'Pending' || t.status === 'Running') {
          t.status = 'Skipped';
          t.error = 'Stopped by user';
          t.completedAt = stopNow;
        }
      }
    }
    recomputeUninstallJobSummary(job, new Date().toISOString());
    if (actTenantId && actId) {
      finishActivity(
        actTenantId,
        actId,
        stoppedByUser
          ? 'warning'
          : job.failureCount > 0 && job.successCount === 0
            ? 'failed'
            : job.failureCount > 0
              ? 'warning'
              : 'completed',
        `${stoppedByUser ? 'Stopped by user · ' : ''}${job.successCount} removed, ${job.failureCount} failed${job.skippedCount ? `, ${job.skippedCount} skipped` : ''}`
      );
    }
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
  }
  return job;
}
