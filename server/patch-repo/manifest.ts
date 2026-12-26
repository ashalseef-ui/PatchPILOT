import crypto from 'node:crypto';
import fs from 'node:fs';
import type {
  PatchPilotDatabase,
  PatchRepoHealth,
  QuarantinedPatchFile,
  StagedPatchFile,
  UpdateItem,
} from '../../shared/types/index.ts';
import { findMatchingStagedPatch, resolvePatchSizeBytes } from '../../shared/patchRepoUtils.ts';
import { WORKFLOW_LIMITS } from '../../shared/workflowLimits.ts';
import {
  computeFileSha256,
  ensurePatchRepoDir,
  ensureQuarantineDir,
  getPatchRepoHealth,
  getQuarantineDir,
  getUpdateFolderRelativePath,
  isPathWithinDir,
  recordSha256Cache,
  replaceFileSafe,
  resolveSafeRepoRelativeFile,
  sanitizePatchFilename,
  sha256Cache,
  walkRepoFiles,
} from './paths.ts';
import { cleanupOrphanedPartFiles } from './resumableDownload.ts';

export function matchUpdateForFilename(
  filename: string,
  updates: UpdateItem[],
  priorLinks: Map<string, string | null>,
  relativePath?: string
): UpdateItem | null {
  const linkedId = (relativePath ? priorLinks.get(relativePath) : undefined) ?? priorLinks.get(filename);
  if (linkedId) {
    const found = updates.find((u) => u.id === linkedId);
    if (found) return found;
  }
  const lower = filename.toLowerCase();
  const relLower = (relativePath || filename).toLowerCase();
  return (
    updates.find(
      (upd) =>
        (upd.externalId && (lower.includes(upd.externalId.toLowerCase()) || relLower.includes(upd.externalId.toLowerCase()))) ||
        (upd.sourceUpdateId && upd.sourceUpdateId.length >= 8 && (lower.includes(upd.sourceUpdateId.slice(0, 8).toLowerCase()) || relLower.includes(upd.sourceUpdateId.slice(0, 8).toLowerCase()))) ||
        (upd.bulletinId && (lower.includes(upd.bulletinId.toLowerCase()) || relLower.includes(upd.bulletinId.toLowerCase()))) ||
        upd.cves.some((c) => lower.includes(c.toLowerCase()) || relLower.includes(c.toLowerCase())) ||
        upd.affectedProducts.some((prod) => prod.length >= 3 && lower.startsWith(`${prod.toLowerCase()}_`))
    ) ?? null
  );
}

export function recordStagedArtifact(
  db: PatchPilotDatabase,
  linkedUpdate: UpdateItem | null,
  folderRel: string,
  artifact: {
    filename: string;
    filePath: string;
    sizeBytes: number;
    sha256: string;
    sourceType: StagedPatchFile['sourceType'];
    sourceUrl?: string | null;
  }
): StagedPatchFile {
  const stat = fs.statSync(artifact.filePath);
  recordSha256Cache(artifact.filePath, stat.size, stat.mtimeMs, artifact.sha256);
  const relPath = folderRel ? `${folderRel}/${artifact.filename}` : artifact.filename;
  db.stagedPatches = (db.stagedPatches ?? []).filter((s) => (s.relativePath || s.filename) !== relPath);
  const record: StagedPatchFile = {
    id: `pkg-${crypto.randomUUID().slice(0, 8)}`,
    updateId: linkedUpdate?.id ?? null,
    externalId: linkedUpdate?.externalId ?? 'Unlinked Local Artifact',
    filename: artifact.filename,
    relativePath: relPath,
    folderName: folderRel,
    sizeBytes: artifact.sizeBytes,
    sha256: artifact.sha256,
    sourceType: artifact.sourceType,
    sourceUrl: artifact.sourceUrl ?? null,
    sourceUpdateId: linkedUpdate?.sourceUpdateId ?? null,
    revisionNumber:
      typeof linkedUpdate?.revisionNumber === 'number' ? linkedUpdate.revisionNumber : null,
    stagedAt: new Date().toISOString(),
    verified: true,
  };
  db.stagedPatches.unshift(record);
  return record;
}

export function validateAndConfigurePatchRepoPath(
  db: PatchPilotDatabase,
  nextPath: string,
  tenantId?: string
): { repoPath: string; health: PatchRepoHealth; scan: ReturnType<typeof scanLocalPatchRepository> } {
  const cleaned = nextPath.trim();
  if (!cleaned) throw new Error('Central repository folder path cannot be empty.');
  const repoPath = ensurePatchRepoDir(cleaned, tenantId);
  fs.accessSync(repoPath, fs.constants.R_OK | fs.constants.W_OK);
  db.settings.localPatchRepoPath = cleaned;
  return {
    repoPath,
    health: getPatchRepoHealth(db.settings.localPatchRepoPath, tenantId),
    scan: scanLocalPatchRepository(db, tenantId),
  };
}

export function scanLocalPatchRepository(
  db: PatchPilotDatabase,
  tenantId?: string
): { repoPath: string; scannedCount: number; matchedCount: number; stagedPatches: StagedPatchFile[] } {
  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
  cleanupOrphanedPartFiles(repoDir);
  const priorLinks = new Map<string, string | null>();
  const priorMeta = new Map<string, StagedPatchFile>();
  for (const item of db.stagedPatches ?? []) {
    const relKey = item.relativePath || item.filename;
    priorLinks.set(relKey, item.updateId);
    priorLinks.set(item.filename, item.updateId);
    priorMeta.set(relKey, item);
    if (!priorMeta.has(item.filename)) priorMeta.set(item.filename, item);
  }

  const nextStaged: StagedPatchFile[] = [];
  for (const entry of walkRepoFiles(repoDir)) {
    let filePath: string;
    try {
      filePath = resolveSafeRepoRelativeFile(repoDir, entry.relativePath);
    } catch {
      continue;
    }
    const sha256 = computeFileSha256(filePath);
    const matchedUpdate = matchUpdateForFilename(entry.filename, db.updates, priorLinks, entry.relativePath);
    const prev = priorMeta.get(entry.relativePath) ?? priorMeta.get(entry.filename);
    nextStaged.push({
      id: prev?.id || `pkg-${crypto.randomUUID().slice(0, 8)}`,
      updateId: matchedUpdate?.id ?? prev?.updateId ?? null,
      externalId: matchedUpdate?.externalId ?? prev?.externalId ?? 'Unlinked Local Artifact',
      filename: entry.filename,
      relativePath: entry.relativePath,
      folderName: entry.folderName,
      sizeBytes: entry.size,
      sha256,
      sourceType: prev?.sourceType ?? 'Manual Local File',
      sourceUrl: prev?.sourceUrl ?? null,
      sourceUpdateId: matchedUpdate?.sourceUpdateId ?? prev?.sourceUpdateId ?? null,
      revisionNumber:
        typeof matchedUpdate?.revisionNumber === 'number'
          ? matchedUpdate.revisionNumber
          : prev?.revisionNumber ?? null,
      stagedAt: prev?.stagedAt ?? entry.mtime.toISOString(),
      verified: true,
    });
  }

  db.stagedPatches = nextStaged;
  return {
    repoPath: repoDir,
    scannedCount: nextStaged.length,
    matchedCount: nextStaged.filter((s) => Boolean(s.updateId)).length,
    stagedPatches: nextStaged,
  };
}

export function getRequiredPatchManifest(db: PatchPilotDatabase) {
  const staged = db.stagedPatches ?? [];
  const actionable = new Set(['Pending', 'Approved', 'Scheduled', 'Failed', 'Reboot required']);
  const counts = new Map<string, number>();
  for (const au of db.assetUpdates) {
    if (actionable.has(au.status)) counts.set(au.updateId, (counts.get(au.updateId) ?? 0) + 1);
  }
  return db.updates
    .filter((u) => (counts.get(u.id) ?? 0) > 0)
    .map((upd) => {
      const stagedFile = findMatchingStagedPatch(staged, upd);
      const estimatedSizeBytes = resolvePatchSizeBytes({
        stagedFile,
        catalogUpdate: upd,
      });
      return {
        updateId: upd.id,
        externalId: upd.externalId,
        title: upd.title,
        vendor: upd.vendor,
        updateType: upd.updateType,
        severity: upd.severity,
        knownExploited: upd.knownExploited,
        affectedAssets: counts.get(upd.id) ?? 0,
        recommendedFolder: getUpdateFolderRelativePath(upd),
        downloadUrl: upd.downloadUrl ?? null,
        expectedSha256: upd.expectedSha256 ?? null,
        sourceUpdateId: upd.sourceUpdateId ?? null,
        revisionNumber: typeof upd.revisionNumber === 'number' ? upd.revisionNumber : null,
        estimatedSizeBytes,
        stagedFile,
      };
    });
}

export function deleteStagedPatchFile(
  db: PatchPilotDatabase,
  patchId: string,
  tenantId?: string
): StagedPatchFile | null {
  const list = db.stagedPatches ?? [];
  const target = list.find((s) => s.id === patchId);
  if (!target) return null;
  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
  try {
    const safePath = resolveSafeRepoRelativeFile(repoDir, target.relativePath || target.filename);
    sha256Cache.delete(safePath);
    if (fs.existsSync(safePath)) fs.unlinkSync(safePath);
  } catch {
    /* ignore external deletion */
  }
  db.stagedPatches = list.filter((s) => s.id !== patchId);
  return target;
}

export function findVerifiedStagedPatchForUpdate(
  db: PatchPilotDatabase,
  updateId: string,
  tenantId?: string
): { record: StagedPatchFile; absolutePath: string } | null {
  const list = db.stagedPatches ?? [];
  const upd = db.updates.find((u) => u.id === updateId);
  const staged = upd
    ? findMatchingStagedPatch(list, upd)
    : list.find((s) => s.updateId === updateId && s.verified) ?? null;
  if (!staged) return null;
  try {
    const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
    const absolutePath = resolveSafeRepoRelativeFile(repoDir, staged.relativePath || staged.filename);
    if (!fs.existsSync(absolutePath)) return null;
    if (db.settings.requireStagedPackageChecksum && computeFileSha256(absolutePath) !== staged.sha256) return null;
    return { record: staged, absolutePath };
  } catch {
    return null;
  }
}

export function quarantinePatchFile(
  db: PatchPilotDatabase,
  repoDir: string,
  filePath: string | null,
  meta: {
    updateId: string | null;
    externalId: string;
    filename: string;
    expectedSha256: string | null;
    actualSha256: string | null;
    reason: string;
    attempts: number;
    terminalFailure: boolean;
  }
): QuarantinedPatchFile {
  const safeName = sanitizePatchFilename(meta.filename || 'unknown.bin');
  const qName = `${Date.now()}-${crypto.randomUUID().slice(0, 6)}-${safeName}`;
  let quarantinePath = `quarantine/${qName}`;
  if (filePath && fs.existsSync(filePath) && isPathWithinDir(repoDir, filePath, false)) {
    const qDir = ensureQuarantineDir(repoDir);
    const dest = `${qDir}/${qName}`;
    if (isPathWithinDir(qDir, dest, false)) {
      replaceFileSafe(filePath, dest);
      sha256Cache.delete(filePath);
    }
  } else {
    quarantinePath = '';
  }

  db.quarantinedPatches = db.quarantinedPatches ?? [];
  const entry: QuarantinedPatchFile = {
    id: `quar-${crypto.randomUUID().slice(0, 8)}`,
    updateId: meta.updateId,
    externalId: meta.externalId,
    filename: safeName,
    quarantinePath,
    expectedSha256: meta.expectedSha256,
    actualSha256: meta.actualSha256,
    reason: meta.reason,
    attempts: meta.attempts,
    maxAttempts: WORKFLOW_LIMITS.MAX_DOWNLOAD_RETRIES,
    terminalFailure: meta.terminalFailure,
    quarantinedAt: new Date().toISOString(),
  };
  db.quarantinedPatches.unshift(entry);
  if (db.quarantinedPatches.length > 200) {
    db.quarantinedPatches = db.quarantinedPatches.slice(0, 200);
  }
  return entry;
}

export function deleteQuarantinedPatchFile(
  db: PatchPilotDatabase,
  quarantineId: string,
  tenantId?: string
): QuarantinedPatchFile | null {
  const list = db.quarantinedPatches ?? [];
  const target = list.find((q) => q.id === quarantineId);
  if (!target) return null;
  if (target.quarantinePath) {
    try {
      const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
      const qDir = getQuarantineDir(repoDir);
      const resolved = resolveSafeRepoRelativeFile(repoDir, target.quarantinePath);
      if (isPathWithinDir(qDir, resolved, false) && fs.existsSync(resolved)) {
        fs.unlinkSync(resolved);
      }
    } catch {
      // Ignore already deleted or out-of-bounds paths
    }
  }
  db.quarantinedPatches = list.filter((q) => q.id !== quarantineId);
  return target;
}
