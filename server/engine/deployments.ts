import crypto from 'node:crypto';
import type {
  Asset,
  Deployment,
  DeploymentTarget,
  MaintenanceWindow,
  PatchPilotDatabase,
  UserAccount,
} from '../../shared/types.ts';
import { isLocalHostAsset, resolveAdapterForAsset } from '../adapters.ts';
import { assessAllAssetsAgainstUpdates } from '../feeds.ts';
import { findVerifiedStagedPatchForUpdate } from '../patchRepo.ts';
import { getCurrentTenantId } from '../storage.ts';
import { appendAudit, persistDatabase } from './context.ts';
import { hasRecentVerifiedBackup, validateMaintenanceWindowEligibility } from './gates.ts';
import {
  doesSoftwareMatchPackage,
  markUninstalledUpdatesPending,
  recomputeUninstallJobSummary,
} from './uninstalls.ts';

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
  targets: DeploymentTarget[],
  assetById: Map<string, Asset>
): string {
  const counts = new Map<string, number>();
  for (const t of targets) {
    const asset = assetById.get(t.assetId);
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

  const assetById = new Map(db.assets.map((a) => [a.id, a]));
  const updateByExternalId = new Map(db.updates.map((u) => [u.externalId, u]));
  const assetUpdateByKey = new Map(
    db.assetUpdates.map((au) => [`${au.assetId}|${au.updateId}`, au])
  );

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
      throw new Error(
        `Deployment blocked: ${asset.hostname} lacks a verified pre-change configuration backup (< 7d). Capture backup before deploying firmware.`
      );
    }

    if (update.prerequisites.length > 0) {
      for (const preExtId of update.prerequisites) {
        const preUpd = updateByExternalId.get(preExtId);
        const preAu = preUpd ? assetUpdateByKey.get(`${asset.id}|${preUpd.id}`) : null;
        if (preAu && preAu.status !== 'Compliant') {
          throw new Error(
            `Deployment blocked: ${asset.hostname} has unmet prerequisite ${preExtId}.`
          );
        }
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
    const asset = assetById.get(t.assetId);
    return asset ? !isLocalHostAsset(asset) : false;
  });

  const stagedMatch =
    db.settings.preferLocalPatchRepo || db.settings.requireCentralRepoOnly
      ? findVerifiedStagedPatchForUpdate(db, update.id, getCurrentTenantId())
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
        const asset = assetById.get(target.assetId);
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
      const asset = assetById.get(target.assetId);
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
          const au = assetUpdateByKey.get(`${asset.id}|${update.id}`);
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

        const failurePct = Math.round((failureCount / targets.length) * 100);
        if (failurePct >= failureThresholdPct && !pausedDueToThreshold) {
          pausedDueToThreshold = true;
          deployment.pausedReason = `Automatic pause triggered: ${failureCount}/${targets.length} targets failed (${failurePct}% >= ${failureThresholdPct}% threshold) on ${asset.hostname}.`;
          logEvent(asset.id, 'ERROR', deployment.pausedReason);
        }
        continue;
      }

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
                  doesSoftwareMatchPackage(sw, uJob.packageName)
                )
            );
            markUninstalledUpdatesPending(db, t.assetId, uJob.packageName, now);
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

  const assetById = new Map(db.assets.map((a) => [a.id, a]));
  const assetUpdateByKey = new Map(
    db.assetUpdates.map((au) => [`${au.assetId}|${au.updateId}`, au])
  );
  const primaryConnectorId = resolveConnectorForTargets(db, rebootTargets, assetById);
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
    const asset = assetById.get(target.assetId);
    if (!asset) continue;
    const adapter = resolveAdapterForAsset(asset);
    const verify = await adapter.verify(asset, update);
    const au = assetUpdateByKey.get(`${asset.id}|${update.id}`);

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

  const assetById = new Map(db.assets.map((a) => [a.id, a]));
  const targets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  const primaryConnectorId = resolveConnectorForTargets(db, targets, assetById);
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
