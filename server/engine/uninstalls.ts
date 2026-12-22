import crypto from 'node:crypto';
import os from 'node:os';
import type {
  Asset,
  InstalledSoftware,
  PatchPilotDatabase,
  SoftwareSourceCategory,
  UninstallJob,
  UninstallTargetResult,
  UserAccount,
} from '../../shared/types.ts';
import {
  extractKbId,
  getProtectedPackageReason,
  getUninstallCommandPreview,
  isSafeUninstallPackageName,
} from '../../shared/uninstall.ts';
import { isLocalHostAsset, resolveAdapterForAsset } from '../adapters.ts';
import { assessAllAssetsAgainstUpdates } from '../feeds.ts';
import {
  isWindowsAssetForAgentlessScan,
  resolveVaultedCredentialContext,
  runRemoteWindowsUninstall,
  type VaultedCredentialContext,
} from '../remoteScan.ts';
import {
  addActivityStep,
  finishActivity,
  getActivityAbortSignal,
  isActivityCancelled,
  setActivityProgress,
  startActivity,
  updateActivityStep,
} from '../activityTracker.ts';
import { appendAudit } from './context.ts';
import { validateMaintenanceWindowEligibility } from './gates.ts';
import { recordDailyTrendSnapshot } from './reporting.ts';

export function doesSoftwareMatchPackage(
  sw: Pick<InstalledSoftware, 'name' | 'version'>,
  packageName: string
): boolean {
  const norm = packageName.trim().toLowerCase();
  if (!norm) return false;
  if (sw.name.trim().toLowerCase() === norm) return true;
  const targetKb = extractKbId(packageName);
  if (
    targetKb &&
    (extractKbId(sw.name) === targetKb || extractKbId(sw.version) === targetKb)
  ) {
    return true;
  }
  return false;
}

export function markUninstalledUpdatesPending(
  db: PatchPilotDatabase,
  assetId: string,
  packageName: string,
  nowIso: string
): number {
  const norm = packageName.trim().toLowerCase();
  const targetKb = extractKbId(packageName);
  const updateById = new Map(db.updates.map((u) => [u.id, u]));
  let revertedCount = 0;

  for (const au of db.assetUpdates) {
    if (au.assetId !== assetId) continue;
    if (
      au.status !== 'Compliant' &&
      au.status !== 'Reboot required' &&
      au.status !== 'Verification pending' &&
      au.status !== 'Installing' &&
      au.status !== 'Not assessed'
    ) {
      continue;
    }
    const upd = updateById.get(au.updateId);
    if (!upd) continue;
    const updKb =
      extractKbId(upd.externalId) || extractKbId(upd.bulletinId) || extractKbId(upd.title);
    const kbMatches = Boolean(targetKb && updKb && updKb === targetKb);
    const productMatches = upd.affectedProducts.some(
      (p) => p.trim().toLowerCase() === norm
    );
    if (kbMatches || productMatches) {
      au.status = 'Pending';
      au.detectedVersion = null;
      au.verifiedAt = null;
      au.updatedAt = nowIso;
      au.evidence = `Previously installed patch/package "${packageName}" was uninstalled.`;
      revertedCount++;
    }
  }
  return revertedCount;
}

export function recomputeUninstallJobSummary(job: UninstallJob, nowIso: string): void {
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
      uniqueAssetIds.includes(s.assetId) && doesSoftwareMatchPackage(s, cleanName)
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
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  options?: {
    tenantId?: string;
    ephemeralDomainCtx?: VaultedCredentialContext | null;
    overrideCredentialRefId?: string | null;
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
          target.completedAt = new Date().toISOString();
          if (res.success && res.verifiedRemoved) {
            target.status = 'Succeeded';
            target.verifiedRemoved = true;
            target.error = null;
            db.installedSoftware = db.installedSoftware.filter(
              (sw) =>
                !(
                  sw.assetId === asset.id &&
                  doesSoftwareMatchPackage(sw, job.packageName)
                )
            );
            markUninstalledUpdatesPending(db, asset.id, job.packageName, target.completedAt);
            if (res.rebootRequired) {
              asset.pendingUpdatesRebootPending = true;
              asset.pendingUpdatesNote = `Reboot pending on ${asset.hostname} after uninstalling "${job.packageName}" — Windows Update may not list uninstalled updates until the device restarts.`;
            }
            asset.lastScanAt = target.completedAt;
          } else {
            target.status = 'Failed';
            target.verifiedRemoved = false;
            target.error = res.error || 'Uninstallation failed.';
          }
          if (actTenantId && actId) {
            updateActivityStep(actTenantId, actId, activeStepId, {
              status: target.status === 'Succeeded' ? 'completed' : 'failed',
              command: res.commandExecuted,
              detail:
                target.status === 'Succeeded'
                  ? res.rebootRequired
                    ? `Verified (${res.adapterName} · reboot required)`
                    : `Verified removed (${res.adapterName})`
                  : target.error,
            });
            processedTargets++;
            setActivityProgress(actTenantId, actId, { completedCount: processedTargets });
          }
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
          if (actTenantId && actId) {
            activeStepId = addActivityStep(actTenantId, actId, {
              label: `Queued on connector ${onlineConn.name} for ${asset.hostname}`,
              command: target.commandPreview,
              status: 'completed',
              detail: 'Awaiting connector agent execution',
            });
            processedTargets++;
            setActivityProgress(actTenantId, actId, { completedCount: processedTargets });
          }
          continue;
        }

        if (assignedConn) {
          target.status = 'Failed';
          target.verifiedRemoved = false;
          target.adapterUsed = `On-Premises Connector (${assignedConn.name})`;
          target.error = `Assigned On-Premises Connector "${assignedConn.name}" is ${assignedConn.status}. Start the connector with --watch --execute-jobs so it is Online.`;
          target.completedAt = new Date().toISOString();
          if (actTenantId && actId) {
            activeStepId = addActivityStep(actTenantId, actId, {
              label: `Connector offline for ${asset.hostname}`,
              command: target.commandPreview,
              status: 'failed',
              detail: target.error,
            });
            processedTargets++;
            setActivityProgress(actTenantId, actId, { completedCount: processedTargets });
          }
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
          target.completedAt = new Date().toISOString();
          if (res.success && res.verifiedRemoved) {
            target.status = 'Succeeded';
            target.verifiedRemoved = true;
            target.error = null;
            db.installedSoftware = db.installedSoftware.filter(
              (sw) => !(sw.assetId === asset.id && doesSoftwareMatchPackage(sw, job.packageName))
            );
            markUninstalledUpdatesPending(db, asset.id, job.packageName, target.completedAt);
            if (res.rebootRequired) {
              asset.pendingUpdatesRebootPending = true;
              asset.pendingUpdatesNote = `Reboot pending on ${asset.hostname} after uninstalling "${job.packageName}" — Windows Update may not list uninstalled updates until the device restarts.`;
            }
            asset.lastScanAt = target.completedAt;
          } else {
            target.status = 'Failed';
            target.verifiedRemoved = false;
            target.error = res.error || 'Remote Windows uninstall failed.';
          }
          if (actTenantId && actId) {
            updateActivityStep(actTenantId, actId, activeStepId, {
              status: target.status === 'Succeeded' ? 'completed' : 'failed',
              command: res.commandExecuted,
              detail:
                target.status === 'Succeeded'
                  ? res.rebootRequired
                    ? `Verified (${res.adapterName} · reboot required)`
                    : `Verified removed (${res.adapterName})`
                  : target.error,
            });
            processedTargets++;
            setActivityProgress(actTenantId, actId, { completedCount: processedTargets });
          }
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
