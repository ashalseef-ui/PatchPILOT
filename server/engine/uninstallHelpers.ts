import type {
  Asset,
  InstalledSoftware,
  PatchPilotDatabase,
  UninstallJob,
  UninstallTargetResult,
} from '../../shared/types/index.ts';
import { extractKbId } from '../../shared/uninstall.ts';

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

/**
 * Shared post-verification updater for both local and remote Windows uninstall runners.
 */
export function applyVerifiedUninstallResult(
  db: PatchPilotDatabase,
  asset: Asset,
  target: UninstallTargetResult,
  packageName: string,
  res: {
    success: boolean;
    verifiedRemoved: boolean;
    rebootRequired?: boolean;
    error?: string | null;
  },
  fallbackError: string
): 'Succeeded' | 'Failed' {
  target.completedAt = new Date().toISOString();
  if (res.success && res.verifiedRemoved) {
    target.status = 'Succeeded';
    target.verifiedRemoved = true;
    target.error = null;
    db.installedSoftware = db.installedSoftware.filter(
      (sw) => !(sw.assetId === asset.id && doesSoftwareMatchPackage(sw, packageName))
    );
    markUninstalledUpdatesPending(db, asset.id, packageName, target.completedAt);
    if (res.rebootRequired) {
      asset.pendingUpdatesRebootPending = true;
      asset.pendingUpdatesNote = `Reboot pending on ${asset.hostname} after uninstalling "${packageName}" — Windows Update may not list uninstalled updates until the device restarts.`;
    }
    asset.lastScanAt = target.completedAt;
    return 'Succeeded';
  }
  target.status = 'Failed';
  target.verifiedRemoved = false;
  target.error = res.error || fallbackError;
  return 'Failed';
}
