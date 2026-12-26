import crypto from 'node:crypto';
import type {
  Asset,
  Deployment,
  DeploymentTarget,
  PatchPilotDatabase,
  RollbackSummary,
  SoftwareSourceCategory,
  UpdateItem,
} from '../../../shared/types/index.ts';
import {
  extractKbId,
  getProtectedPackageReason,
  isSafeUninstallPackageName,
} from '../../../shared/uninstall.ts';
import type { VaultedCredentialContext } from '../../remote-scan/index.ts';
import { doesSoftwareMatchPackage } from '../uninstallHelpers.ts';

export const ROLLBACKABLE_TARGET_STATUSES = new Set<DeploymentTarget['status']>([
  'Succeeded',
  'Failed',
  'Reboot Required',
  'Paused',
  'Rolled Back',
]);

export interface RollbackExecutionOptions {
  targetAssetIds?: string[];
  recordOnly?: boolean;
  skipPersist?: boolean;
  onCheckpoint?: () => void;
  tenantId?: string;
  ephemeralDomainCtx?: VaultedCredentialContext | null;
  overrideCredentialRefId?: string | null;
}

export interface RollbackExecutionResult {
  deployment: Deployment;
  rolledBackCount: number;
  queuedCount: number;
  rebootRequiredCount: number;
  failedCount: number;
  rollbackSummary: RollbackSummary;
}

export function resolveRollbackPackageForAsset(
  db: PatchPilotDatabase,
  asset: Asset,
  update: UpdateItem
): {
  packageName: string;
  kbId: string | null;
  sourceCategory: SoftwareSourceCategory;
  safe: boolean;
  blockedReason: string | null;
} {
  const kbId =
    extractKbId(update.externalId) ||
    extractKbId(update.bulletinId) ||
    extractKbId(update.title);

  const hostSw = db.installedSoftware.filter((s) => s.assetId === asset.id);
  const matchedSw =
    hostSw.find((s) => {
      if (kbId && (extractKbId(s.name) === kbId || extractKbId(s.version) === kbId)) return true;
      const lower = s.name.trim().toLowerCase();
      return update.affectedProducts.some((p) => p.trim().toLowerCase() === lower);
    }) || null;

  const packageName = (
    matchedSw?.name.trim() ||
    kbId ||
    update.affectedProducts.find((p) => isSafeUninstallPackageName(p) && !getProtectedPackageReason(p)) ||
    update.externalId
  ).trim();

  const sourceCategory: SoftwareSourceCategory =
    matchedSw?.sourceCategory || (kbId ? 'On-Device' : 'Package Manager');

  if (!isSafeUninstallPackageName(packageName)) {
    return {
      packageName,
      kbId,
      sourceCategory,
      safe: false,
      blockedReason: `Package name "${packageName}" failed strict safety validation.`,
    };
  }
  const protectedReason = getProtectedPackageReason(packageName);
  if (protectedReason) {
    return {
      packageName,
      kbId,
      sourceCategory,
      safe: false,
      blockedReason: protectedReason,
    };
  }

  return { packageName, kbId, sourceCategory, safe: true, blockedReason: null };
}

export function recomputeRollbackSummary(summary: RollbackSummary, now: string): void {
  summary.revertedCount = summary.targets.filter((t) => t.status === 'Rolled Back').length;
  summary.rebootRequiredCount = summary.targets.filter(
    (t) => t.status === 'Reboot Required'
  ).length;
  summary.queuedCount = summary.targets.filter((t) => t.status === 'Queued').length;
  summary.cancelledCount = summary.targets.filter((t) => t.status === 'Cancelled').length;
  summary.failedCount = summary.targets.filter((t) => t.status === 'Failed').length;
  summary.skippedCount = summary.targets.filter((t) => t.status === 'Skipped').length;

  const modes = new Set(summary.targets.map((t) => t.mode));
  const hasLive = modes.has('live-local') || modes.has('live-remote-winrm');
  const hasQueued = modes.has('connector-queued');
  const hasRecordOnly = modes.has('control-plane-only');

  if (hasQueued && !hasLive && !hasRecordOnly) {
    summary.mode = 'queued';
  } else if (hasLive && !hasQueued && !hasRecordOnly) {
    summary.mode = 'live';
  } else if (!hasLive && !hasQueued && (hasRecordOnly || modes.has('cancelled-queued'))) {
    summary.mode = 'record-only';
  } else {
    summary.mode = 'hybrid';
  }

  if (summary.queuedCount > 0) {
    summary.overallStatus = 'Running';
    summary.completedAt = null;
  } else if (
    summary.failedCount > 0 &&
    summary.revertedCount === 0 &&
    summary.rebootRequiredCount === 0 &&
    summary.cancelledCount === 0
  ) {
    summary.overallStatus = 'Failed';
    summary.completedAt = now;
  } else if (summary.failedCount > 0 || summary.rebootRequiredCount > 0) {
    summary.overallStatus = 'Partially Completed';
    summary.completedAt = now;
  } else {
    summary.overallStatus = 'Completed';
    summary.completedAt = now;
  }
}

export function recomputeDeploymentAfterRollback(
  deployment: Deployment,
  allTargets: DeploymentTarget[],
  summary: RollbackSummary,
  now: string
): void {
  deployment.successCount = allTargets.filter((t) => t.status === 'Succeeded').length;
  deployment.failureCount = allTargets.filter((t) => t.status === 'Failed').length;

  const anyRolledBack = allTargets.some((t) => t.status === 'Rolled Back');
  const anyRebootReq = allTargets.some((t) => t.status === 'Reboot Required');
  const anyFailed = allTargets.some((t) => t.status === 'Failed');
  const anySucceeded = allTargets.some((t) => t.status === 'Succeeded');

  if (summary.queuedCount > 0) {
    deployment.status = 'Running';
    deployment.completedAt = null;
  } else if (anySucceeded) {
    deployment.status = 'Partially Completed';
    deployment.completedAt = now;
  } else if (anyFailed && !anyRolledBack && !anyRebootReq) {
    deployment.status = 'Failed';
    deployment.completedAt = now;
  } else if (anyFailed || anyRebootReq) {
    deployment.status = 'Partially Completed';
    deployment.completedAt = now;
  } else {
    deployment.status = 'Rolled Back';
    deployment.completedAt = now;
  }

  const parts: string[] = [];
  if (summary.revertedCount > 0) parts.push(`${summary.revertedCount} reverted`);
  if (summary.rebootRequiredCount > 0) parts.push(`${summary.rebootRequiredCount} awaiting reboot`);
  if (summary.queuedCount > 0) parts.push(`${summary.queuedCount} queued on connector`);
  if (summary.cancelledCount > 0) parts.push(`${summary.cancelledCount} cancelled`);
  if (summary.failedCount > 0) parts.push(`${summary.failedCount} failed`);
  if (summary.skippedCount > 0) parts.push(`${summary.skippedCount} skipped`);

  const modeLabel =
    summary.mode === 'live'
      ? 'live verified'
      : summary.mode === 'queued'
        ? 'awaiting connector execution'
        : summary.mode === 'record-only'
          ? 'control-plane record'
          : 'mixed live/connector/record';

  deployment.pausedReason = `Rollback ${summary.overallStatus.toLowerCase()} (${modeLabel}): ${parts.join(', ') || 'no targets changed'}. ${summary.reason}`.trim();
}

export function getBackupInfo(db: PatchPilotDatabase, target: DeploymentTarget) {
  if (!target.preBackupId) return null;
  return (
    db.configurationBackups.find(
      (b) => b.id === target.preBackupId && b.status === 'Verified'
    ) || null
  );
}

export function applyRevertedTargetState(
  db: PatchPilotDatabase,
  asset: Asset | undefined,
  target: DeploymentTarget,
  update: UpdateItem,
  packageName: string,
  previousVersion: string | null,
  verifiedLive: boolean,
  evidenceNote: string,
  now: string,
  isRebootPending = false
): void {
  const au = db.assetUpdates.find(
    (x) => x.assetId === target.assetId && x.updateId === update.id
  );
  if (isRebootPending) {
    target.status = 'Reboot Required';
    target.verifiedByScanAt = null;
    target.lastError = `Rollback staged (${packageName}) — reboot required to complete removal.`;
  } else {
    target.status = 'Rolled Back';
    target.progressPercent = 0;
    target.verifiedByScanAt = null;
    target.lastError = verifiedLive ? null : evidenceNote;
  }

  if (verifiedLive && asset) {
    db.installedSoftware = db.installedSoftware.filter(
      (sw) =>
        !(
          sw.assetId === asset.id &&
          doesSoftwareMatchPackage(sw, packageName)
        )
    );
    asset.lastScanAt = now;
  }

  if (au) {
    au.status = isRebootPending ? 'Reboot required' : 'Rolled back';
    au.verifiedAt = null;
    if (previousVersion && !isRebootPending) {
      au.detectedVersion = previousVersion;
    }
    au.evidence = evidenceNote;
    au.updatedAt = now;
  }
}

export function cancelPendingJobsForRollback(
  db: PatchPilotDatabase,
  deploymentId: string,
  selectedAssetIds: Set<string> | null,
  now: string
): void {
  for (const j of db.jobs) {
    if (j.deploymentId !== deploymentId) continue;
    if (j.state !== 'Queued' && j.state !== 'Running') continue;
    if (
      !selectedAssetIds ||
      !j.targetAssetIds ||
      j.targetAssetIds.every((id) => selectedAssetIds.has(id))
    ) {
      j.state = 'Cancelled';
      j.updatedAt = now;
    }
  }
}

export function nextRollbackIdempotencyKey(
  db: PatchPilotDatabase,
  deploymentId: string,
  suffix = ''
): string {
  const prior = db.jobs.filter(
    (j) => j.deploymentId === deploymentId && j.jobType === 'Rollback'
  ).length;
  const tag = suffix ? `-${suffix}` : '';
  return `idem-rollback-${deploymentId}${tag}-r${prior + 1}-${crypto.randomUUID().slice(0, 6)}`;
}
