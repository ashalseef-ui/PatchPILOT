import crypto from 'node:crypto';
import os from 'node:os';
import type {
  Asset,
  Deployment,
  DeploymentTarget,
  MaintenanceWindow,
  PatchPilotDatabase,
  UserAccount,
} from '../../shared/types.ts';
import { isLocalHostAsset, resolveAdapterForAsset } from '../adapters.ts';
import { findVerifiedStagedPatchForUpdate } from '../patchRepo.ts';
import {
  type VaultedCredentialContext,
  isWindowsAssetForAgentlessScan,
  runRemoteWindowsDeploy,
  verifyRemoteWindowsUpdate,
} from '../remoteScan.ts';
import { getCurrentTenantId } from '../storage.ts';
import { appendAudit, persistDatabase } from './context.ts';
import {
  applyTargetVerifiedSuccess,
  checkAssetDiskPreHealth,
  maybePauseForFailureThreshold,
  orderAndBatchTargets,
  pushJobEvent,
  resolveConnectorForTargets,
  resolveWindowsDeployCredentialContext,
} from './deploymentHelpers.ts';
import { hasRecentVerifiedBackup, validateMaintenanceWindowEligibility } from './gates.ts';
export {
  applyConnectorJobResult,
  rollbackDeployment,
  verifyRebootedDeployment,
} from './connectorResults.ts';

export async function runDeploymentExecution(
  db: PatchPilotDatabase,
  deploymentId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  options?: {
    referenceIsoDate?: string;
    skipPersist?: boolean;
    tenantId?: string;
    ephemeralDomainCtx?: VaultedCredentialContext | null;
    overrideCredentialRefId?: string | null;
  }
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
  const sequencingStrategy: MaintenanceWindow['sequencingStrategy'] = mw?.sequencingStrategy ?? 'Rolling';

  const targets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  if (targets.length === 0) throw new Error('No deployment targets configured');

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
    timeoutSeconds: 900,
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

  let successCount = 0;
  let failureCount = 0;
  let pausedDueToThreshold = false;

  const runnableTargets: DeploymentTarget[] = [];
  for (const target of targets) {
    if (target.status === 'Succeeded') {
      successCount++;
    } else if (target.status === 'Cancelled' || target.status === 'Reboot Required' || target.status === 'Rolled Back') {
      continue;
    } else if (target.attempts >= 3 && target.status === 'Failed') {
      failureCount++;
      pushJobEvent(db, jobId, deployment.id, target.assetId, 'ERROR', `Max retry limit (3/3) reached for target ${target.assetId}; manual remediation required.`);
    } else {
      runnableTargets.push(target);
    }
  }

  const batches = orderAndBatchTargets(runnableTargets, db.assets, sequencingStrategy, maxConcurrentJobs);
  if (batches.length > 0) {
    pushJobEvent(db, jobId, deployment.id, null, 'INFO', `Dispatched via ${primaryConnectorId} | Strategy: ${sequencingStrategy} | Max concurrent: ${maxConcurrentJobs} | Waves: ${batches.length}`);
  }

  const runDiskPreCheck = (mw?.preHealthChecks ?? ['Disk space check']).some((h) => h.toLowerCase().includes('disk'));

  for (let bIdx = 0; bIdx < batches.length; bIdx++) {
    const batch = batches[bIdx];
    if (pausedDueToThreshold) {
      for (const target of batch) {
        const asset = assetById.get(target.assetId);
        target.status = 'Paused';
        pushJobEvent(db, jobId, deployment.id, target.assetId, 'WARN', `Skipped ${asset?.hostname ?? target.assetId} (wave ${bIdx + 1}) — rollout automatically paused after reaching failure threshold (${failureThresholdPct}%)`);
      }
      continue;
    }

    pushJobEvent(db, jobId, deployment.id, null, 'INFO', `Starting wave ${bIdx + 1}/${batches.length} (${batch.length} target(s)) under ${sequencingStrategy} sequencing`);

    const activeBatch: Array<{ target: DeploymentTarget; asset: Asset }> = [];
    for (const target of batch) {
      const asset = assetById.get(target.assetId);
      if (!asset) continue;
      if (asset.connectorHealth === 'Unreachable' || asset.connectorHealth === 'Stale') {
        target.status = 'Skipped';
        target.progressPercent = 0;
        target.lastError = asset.discoveryError || `Asset ${asset.connectorHealth}; left unresolved`;
        pushJobEvent(db, jobId, deployment.id, asset.id, 'WARN', `${asset.hostname} is ${asset.connectorHealth} — remains unresolved and excluded from Compliant count.`);
        continue;
      }
      if (runDiskPreCheck) {
        const diskCheck = checkAssetDiskPreHealth(asset, update.downloadSizeMb);
        if (!diskCheck.ok) {
          target.status = 'Failed';
          target.progressPercent = 5;
          target.lastError = diskCheck.reason;
          failureCount++;
          const au = assetUpdateByKey.get(`${asset.id}|${update.id}`);
          if (au) {
            au.status = 'Failed';
            au.evidence = diskCheck.reason;
            au.updatedAt = new Date().toISOString();
          }
          pushJobEvent(db, jobId, deployment.id, asset.id, 'ERROR', diskCheck.reason);
          pausedDueToThreshold = maybePauseForFailureThreshold(db, deployment, jobId, asset, failureCount, targets.length, failureThresholdPct, pausedDueToThreshold, 'pre-health check');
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
        const isLocal = isLocalHostAsset(asset);
        const stagedPayload = stagedMatch
          ? {
              filename: stagedMatch.record.filename,
              sha256: stagedMatch.record.sha256,
              absolutePath: stagedMatch.absolutePath,
            }
          : null;

        if (os.platform() === 'win32' && (isLocal || isWindowsAssetForAgentlessScan(asset))) {
          const credCtx = isLocal
            ? null
            : resolveWindowsDeployCredentialContext(db, effectiveTenantId, asset, options);
          const deployRes = await runRemoteWindowsDeploy(asset, update, stagedPayload, credCtx, {
            isLocal,
          });
          const verifyRes =
            deployRes.success && !deployRes.rebootTriggered
              ? await verifyRemoteWindowsUpdate(asset, update, credCtx, { isLocal })
              : null;
          return { target, asset, deployRes, verifyRes };
        }

        const adapter = resolveAdapterForAsset(asset);
        const deployRes = await adapter.deploy(asset, update, stagedPayload);
        const verifyRes =
          deployRes.success && !deployRes.rebootTriggered
            ? await adapter.verify(asset, update)
            : null;
        return { target, asset, deployRes, verifyRes };
      })
    );

    for (const { target, asset, deployRes, verifyRes } of batchOutcomes) {
      for (const l of deployRes.logs) pushJobEvent(db, jobId, deployment.id, asset.id, l.level, l.message);
      const au = assetUpdateByKey.get(`${asset.id}|${update.id}`);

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
        pausedDueToThreshold = maybePauseForFailureThreshold(db, deployment, jobId, asset, failureCount, targets.length, failureThresholdPct, pausedDueToThreshold, '');
        continue;
      }

      if (deployRes.rebootTriggered) {
        target.status = 'Reboot Required';
        target.progressPercent = 70;
        target.lastError = null;
        if (au) {
          au.status = 'Reboot required';
          au.evidence = 'Package staged; reboot pending before post-reboot verification scan can confirm compliance.';
          au.updatedAt = new Date().toISOString();
        }
        pushJobEvent(db, jobId, deployment.id, asset.id, 'WARN', `${asset.hostname} staged ${update.externalId} and requires a controlled reboot + fresh verification scan before marking Compliant.`);
        continue;
      }

      target.status = 'Verifying';
      target.progressPercent = 85;
      if (verifyRes?.verified) {
        applyTargetVerifiedSuccess(db, target, asset, update, au, verifyRes.detectedVersion, verifyRes.evidence);
        successCount++;
        pushJobEvent(db, jobId, deployment.id, asset.id, 'INFO', verifyRes.evidence);
      } else {
        target.status = 'Failed';
        target.lastError = verifyRes?.error || 'Post-install verification failed';
        failureCount++;
        if (au) {
          au.status = 'Verification pending';
          au.evidence = verifyRes?.evidence || 'Post-install verification failed';
          au.updatedAt = new Date().toISOString();
        }
        pushJobEvent(db, jobId, deployment.id, asset.id, 'ERROR', verifyRes?.evidence || 'Post-install verification failed');
        pausedDueToThreshold = maybePauseForFailureThreshold(db, deployment, jobId, asset, failureCount, targets.length, failureThresholdPct, pausedDueToThreshold, 'post-install verification');
      }
    }
  }

  deployment.successCount = successCount;
  deployment.failureCount = failureCount;

  const hasSkippedUnreachable = targets.some((t) => t.status === 'Skipped');
  const rebootPendingCount = targets.filter((t) => t.status === 'Reboot Required').length;
  const nowEnd = new Date().toISOString();

  if (pausedDueToThreshold) {
    deployment.status = 'Paused';
  } else if (rebootPendingCount > 0) {
    deployment.status = 'Paused';
    deployment.pausedReason = `Awaiting controlled reboot and post-reboot verification scan on ${rebootPendingCount} target(s). Targets are NOT Compliant until verified.`;
  } else if (failureCount > 0 && successCount > 0) {
    deployment.status = 'Partially Completed';
    deployment.completedAt = nowEnd;
  } else if (failureCount > 0) {
    deployment.status = 'Failed';
    deployment.completedAt = nowEnd;
    deployment.pausedReason = targets.find((t) => t.lastError)?.lastError || 'Deployment failed on target device(s).';
  } else if (hasSkippedUnreachable) {
    deployment.status = 'Partially Completed';
    deployment.completedAt = nowEnd;
    deployment.pausedReason = 'Completed reachable targets; unreachable/stale targets remain unresolved.';
  } else {
    deployment.status = 'Completed';
    deployment.completedAt = nowEnd;
  }

  const job = db.jobs.find((j) => j.id === jobId);
  if (job) {
    job.state = deployment.status;
    job.updatedAt = nowEnd;
  }

  appendAudit(
    db,
    actor,
    pausedDueToThreshold ? 'DEPLOYMENT_AUTO_PAUSED' : rebootPendingCount > 0 ? 'DEPLOYMENT_AWAITING_REBOOT' : 'DEPLOYMENT_EXECUTED',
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
