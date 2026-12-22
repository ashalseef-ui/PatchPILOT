import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  Asset,
  PatchPilotDatabase,
  PatchRepoHealth,
  StagedPatchFile,
  UpdateItem,
} from '../shared/types.ts';
import { PATCH_FEED_URLS } from '../shared/updateSources.ts';
import { validateSafeHttpsUrl } from './sso.ts';
import {
  extractKbNumber,
  getDriverCatalogQueries,
  isLinuxOnlyUpdate,
  resolveAndDownloadFromMsCatalog,
  streamHttpsDownloadToDisk,
  tryWingetDownload,
  type CatalogDownloadOutcome,
  type StreamedDownloadResult,
} from './windowsPatchDownloader.ts';
import {
  computeFileSha256,
  ensurePatchRepoDir,
  ensureSafeRepoSubdir,
  getPatchRepoHealth,
  getUpdateFolderRelativePath,
  isUpdateFolderOrganizationEnabled,
  recordSha256Cache,
  resolveSafeRepoFile,
  resolveSafeRepoRelativeFile,
  resolveSafeRepoSubdir,
  sanitizePatchFilename,
  sha256Cache,
  walkRepoFiles,
} from './patchRepo/paths.ts';

export { validateSafeHttpsUrl };
export {
  computeFileSha256,
  computeFileSha256Async,
  ensurePatchRepoDir,
  ensureSafeRepoSubdir,
  getPatchRepoHealth,
  getUpdateFolderRelativePath,
  isUpdateFolderOrganizationEnabled,
  resolvePatchRepoDir,
  resolveSafeRepoFile,
  resolveSafeRepoRelativeFile,
  resolveSafeRepoSubdir,
  sanitizeFolderSegment,
  sanitizePatchFilename,
} from './patchRepo/paths.ts';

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
  return { repoPath, health: getPatchRepoHealth(db.settings.localPatchRepoPath, tenantId), scan: scanLocalPatchRepository(db, tenantId) };
}

function matchUpdateForFilename(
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
        (upd.bulletinId && (lower.includes(upd.bulletinId.toLowerCase()) || relLower.includes(upd.bulletinId.toLowerCase()))) ||
        upd.cves.some((c) => lower.includes(c.toLowerCase()) || relLower.includes(c.toLowerCase())) ||
        upd.affectedProducts.some((prod) => prod.length >= 3 && lower.startsWith(`${prod.toLowerCase()}_`))
    ) ?? null
  );
}

export function scanLocalPatchRepository(
  db: PatchPilotDatabase,
  tenantId?: string
): { repoPath: string; scannedCount: number; matchedCount: number; stagedPatches: StagedPatchFile[] } {
  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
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
    try { filePath = resolveSafeRepoRelativeFile(repoDir, entry.relativePath); } catch { continue; }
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
    .map((upd) => ({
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
      stagedFile:
        staged.find((s) => s.updateId === upd.id && s.verified) ??
        staged.find((s) => s.externalId === upd.externalId && s.verified) ??
        null,
    }));
}

function recordStagedArtifact(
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
    stagedAt: new Date().toISOString(),
    verified: true,
  };
  db.stagedPatches.unshift(record);
  return record;
}

export function stagePatchBuffer(
  db: PatchPilotDatabase,
  rawFilename: string,
  buffer: Buffer,
  updateId: string | null,
  sourceType: StagedPatchFile['sourceType'],
  sourceUrl?: string | null,
  expectedSha256?: string,
  tenantId?: string
): StagedPatchFile {
  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
  const safeName = sanitizePatchFilename(rawFilename);
  const useFolders = isUpdateFolderOrganizationEnabled(db);
  let linkedUpdate = updateId ? db.updates.find((u) => u.id === updateId) ?? null : null;
  if (!linkedUpdate && useFolders) linkedUpdate = matchUpdateForFilename(safeName, db.updates, new Map());

  const folderName = useFolders ? getUpdateFolderRelativePath(linkedUpdate) : '';
  if (folderName) ensureSafeRepoSubdir(repoDir, folderName);
  const targetPath = folderName
    ? resolveSafeRepoRelativeFile(repoDir, `${folderName}/${safeName}`)
    : resolveSafeRepoFile(repoDir, safeName);

  const actualSha = crypto.createHash('sha256').update(buffer).digest('hex');
  if (expectedSha256?.trim() && actualSha !== expectedSha256.trim().toLowerCase()) {
    throw new Error(`SHA-256 verification failed for ${safeName} (expected ${expectedSha256.trim().slice(0, 12)}..., got ${actualSha.slice(0, 12)}...).`);
  }
  fs.writeFileSync(targetPath, buffer);
  return recordStagedArtifact(db, linkedUpdate, folderName, {
    filename: safeName,
    filePath: targetPath,
    sizeBytes: buffer.byteLength,
    sha256: actualSha,
    sourceType,
    sourceUrl,
  });
}

export async function downloadPatchFromVerifiedUrl(
  db: PatchPilotDatabase,
  rawUrl: string,
  updateId: string | null,
  customFilename?: string,
  expectedSha256?: string,
  tenantId?: string
): Promise<StagedPatchFile> {
  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
  const useFolders = isUpdateFolderOrganizationEnabled(db);
  let linkedUpdate = updateId ? db.updates.find((u) => u.id === updateId) ?? null : null;
  const prelimFolder = useFolders && linkedUpdate ? getUpdateFolderRelativePath(linkedUpdate) : '';
  const targetDir = prelimFolder ? ensureSafeRepoSubdir(repoDir, prelimFolder) : repoDir;

  const dl = await streamHttpsDownloadToDisk(rawUrl, targetDir, { customFilename, expectedSha256, label: 'Patch Vendor URL' });
  const safeName = sanitizePatchFilename(dl.filename);
  if (!linkedUpdate && useFolders) linkedUpdate = matchUpdateForFilename(safeName, db.updates, new Map());

  const finalFolder = useFolders ? getUpdateFolderRelativePath(linkedUpdate) : '';
  let finalPath = dl.filePath;
  if (finalFolder !== prelimFolder || safeName !== dl.filename) {
    const destDir = finalFolder ? ensureSafeRepoSubdir(repoDir, finalFolder) : repoDir;
    const nextPath = finalFolder
      ? resolveSafeRepoRelativeFile(repoDir, `${finalFolder}/${safeName}`)
      : resolveSafeRepoFile(repoDir, safeName);
    if (nextPath !== dl.filePath) {
      fs.mkdirSync(destDir, { recursive: true });
      fs.renameSync(dl.filePath, nextPath);
      finalPath = nextPath;
    }
  }
  return recordStagedArtifact(db, linkedUpdate, finalFolder, {
    filename: safeName,
    filePath: finalPath,
    sizeBytes: dl.sizeBytes,
    sha256: dl.sha256,
    sourceType: 'HTTPS Fetch',
    sourceUrl: dl.finalUrl,
  });
}

function writeUpdateFolderManifest(targetDir: string, upd: UpdateItem, folderRel: string, sharedUncPath?: string): void {
  const kb = extractKbNumber(upd);
  const lines = [
    `PatchPilot Offline Shared Folder Entry (Windows Focus)`,
    `======================================================`,
    `Update ID:      ${upd.externalId}`,
    `Title:          ${upd.title}`,
    `Type:           ${upd.updateType}`,
    `Vendor:         ${upd.vendor}`,
    `Severity:       ${upd.severity} (CVSS ${upd.cvssScore.toFixed(1)})`,
    `CVEs:           ${upd.cves.length > 0 ? upd.cves.join(', ') : 'None'}`,
    `Target Version: ${upd.targetVersion || 'See advisory'}`,
    upd.downloadUrl?.trim() ? `Direct URL:     ${upd.downloadUrl.trim()}` : '',
    kb ? `MS Catalog:     ${PATCH_FEED_URLS.msCatalogSearchUrl(kb)}` : '',
    `Folder:         ${folderRel}`,
    sharedUncPath?.trim() ? `Shared Path:    ${sharedUncPath.trim().replace(/[\\/]+$/, '')}/${folderRel}` : '',
    ``,
    `Instructions:`,
    `Place the official Windows installer (.msu, .cab, .msi, .exe, .msix, .zip, .bin) inside`,
    `this folder and click "Scan Local Folder" in PatchPilot -> Patches -> Central Repo Storage.`,
  ].filter((l) => l !== '');
  fs.writeFileSync(path.join(targetDir, 'README_PATCH_INFO.txt'), `${lines.join('\n')}\n`, 'utf8');
}

export interface CollectRequiredPatchesOptions {
  skipNetworkLookups?: boolean;
  msCatalogDownloader?: (query: string, destDir: string, affectedAssets: Asset[], options?: { requireKbMatch?: boolean }) => Promise<CatalogDownloadOutcome>;
  urlDownloader?: (rawUrl: string, destDir: string, opts?: { expectedSha256?: string; requireAllowedExtension?: boolean; label?: string }) => Promise<StreamedDownloadResult>;
  wingetDownloader?: (upd: UpdateItem, destDir: string) => Promise<{ ok: boolean; filename?: string; filePath?: string; sizeBytes?: number; sha256?: string; reason?: string }>;
}

export async function collectRequiredPatchesToRepo(
  db: PatchPilotDatabase,
  updateIds?: string[],
  tenantId?: string,
  options?: CollectRequiredPatchesOptions
) {
  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
  scanLocalPatchRepository(db, tenantId);

  const manifest = getRequiredPatchManifest(db).filter((m) => !updateIds?.length || updateIds.includes(m.updateId));
  const useFolders = isUpdateFolderOrganizationEnabled(db);
  const catalogFn = options?.msCatalogDownloader ?? resolveAndDownloadFromMsCatalog;
  const urlFn = options?.urlDownloader ?? streamHttpsDownloadToDisk;
  const wingetFn = options?.wingetDownloader ?? ((u: UpdateItem, dir: string) => tryWingetDownload(u, db.installedSoftware, dir));

  let alreadyStagedCount = 0;
  let downloadedCount = 0;
  let createdFoldersCount = 0;
  let skippedLinuxCount = 0;
  const skippedLinuxIds: string[] = [];
  const folderPaths: string[] = [];
  const awaitingManualIds: string[] = [];
  const notes: string[] = [];

  for (const item of manifest) {
    const upd = db.updates.find((u) => u.id === item.updateId);
    if (!upd) continue;
    if (isLinuxOnlyUpdate(upd)) {
      skippedLinuxCount++;
      skippedLinuxIds.push(upd.externalId);
      notes.push(`Skipped Linux package ${upd.externalId} (auto-download is configured for Windows KBs, drivers, firmware, and third-party installers only).`);
      continue;
    }

    let targetDir = repoDir;
    let folderRel = '';
    if (useFolders) {
      folderRel = getUpdateFolderRelativePath(upd);
      const existed = fs.existsSync(resolveSafeRepoSubdir(repoDir, folderRel));
      targetDir = ensureSafeRepoSubdir(repoDir, folderRel);
      if (!existed) createdFoldersCount++;
      if (!folderPaths.includes(folderRel)) folderPaths.push(folderRel);
      writeUpdateFolderManifest(targetDir, upd, folderRel, db.settings.sharedPatchFolderPath);
    }

    if (item.stagedFile) {
      if (useFolders && item.stagedFile.folderName !== folderRel) {
        try {
          const oldPath = resolveSafeRepoRelativeFile(repoDir, item.stagedFile.relativePath || item.stagedFile.filename);
          const nextRel = `${folderRel}/${item.stagedFile.filename}`;
          const newPath = resolveSafeRepoRelativeFile(repoDir, nextRel);
          if (fs.existsSync(oldPath) && oldPath !== newPath) {
            fs.renameSync(oldPath, newPath);
            sha256Cache.delete(oldPath);
            item.stagedFile.relativePath = nextRel;
            item.stagedFile.folderName = folderRel;
            notes.push(`Organized ${item.stagedFile.filename} into ${folderRel}/`);
          }
        } catch { /* keep existing */ }
      }
      alreadyStagedCount++;
      continue;
    }

    const affectedAssetIds = new Set(db.assetUpdates.filter((au) => au.updateId === upd.id).map((au) => au.assetId));
    const affectedAssets = db.assets.filter((a) => affectedAssetIds.has(a.id));

    if (upd.downloadUrl?.trim()) {
      try {
        const dl = await urlFn(upd.downloadUrl.trim(), targetDir, { expectedSha256: upd.expectedSha256?.trim() || undefined, requireAllowedExtension: true, label: `${upd.externalId} vendor URL` });
        recordStagedArtifact(db, upd, folderRel, { filename: sanitizePatchFilename(dl.filename), filePath: dl.filePath, sizeBytes: dl.sizeBytes, sha256: dl.sha256, sourceType: 'HTTPS Fetch', sourceUrl: dl.finalUrl });
        downloadedCount++;
        notes.push(`Downloaded ${dl.filename} for ${upd.externalId} into ${folderRel || 'repository root'} from saved vendor HTTPS URL.`);
        continue;
      } catch (err) {
        notes.push(`Saved URL download failed for ${upd.externalId}: ${err instanceof Error ? err.message : 'failed'}`);
      }
    }

    const kbCode = extractKbNumber(upd);
    if (kbCode && !options?.skipNetworkLookups) {
      const catRes = await catalogFn(kbCode, targetDir, affectedAssets, { requireKbMatch: true });
      if (catRes.ok && catRes.downloaded) {
        recordStagedArtifact(db, upd, folderRel, { filename: sanitizePatchFilename(catRes.downloaded.filename), filePath: catRes.downloaded.filePath, sizeBytes: catRes.downloaded.sizeBytes, sha256: catRes.downloaded.sha256, sourceType: 'MS Update Catalog', sourceUrl: catRes.downloaded.finalUrl });
        downloadedCount++;
        notes.push(`Downloaded ${catRes.downloaded.filename} for ${upd.externalId} (${catRes.matchedTitle || kbCode}) from Microsoft Update Catalog.`);
        continue;
      }
      notes.push(catRes.reason || `Could not auto-download ${kbCode} from Microsoft Update Catalog.`);
    }

    if (upd.updateType === 'Driver' && !options?.skipNetworkLookups) {
      const driverQueries = getDriverCatalogQueries(upd, affectedAssets);
      let driverDownloaded = false;
      for (const dq of driverQueries) {
        const catRes = await catalogFn(dq, targetDir, affectedAssets, { requireKbMatch: false });
        if (catRes.ok && catRes.downloaded) {
          recordStagedArtifact(db, upd, folderRel, { filename: sanitizePatchFilename(catRes.downloaded.filename), filePath: catRes.downloaded.filePath, sizeBytes: catRes.downloaded.sizeBytes, sha256: catRes.downloaded.sha256, sourceType: 'MS Update Catalog', sourceUrl: catRes.downloaded.finalUrl });
          downloadedCount++;
          driverDownloaded = true;
          notes.push(`Downloaded driver ${catRes.downloaded.filename} for ${upd.externalId} (${catRes.matchedTitle || dq}) from Microsoft Update Catalog.`);
          break;
        }
      }
      if (driverDownloaded) continue;
      if (driverQueries.length > 0) {
        notes.push(`No direct driver package found on Microsoft Update Catalog for ${upd.externalId}; save a vendor HTTPS download URL or place the installer in ${folderRel || 'repo root'}.`);
      }
    }

    if (upd.updateType === 'Application Update' && !options?.skipNetworkLookups && (process.platform === 'win32' || options?.wingetDownloader)) {
      const wgRes = await wingetFn(upd, targetDir);
      if (wgRes.ok && wgRes.filename && wgRes.filePath && wgRes.sizeBytes && wgRes.sha256) {
        recordStagedArtifact(db, upd, folderRel, { filename: sanitizePatchFilename(wgRes.filename), filePath: wgRes.filePath, sizeBytes: wgRes.sizeBytes, sha256: wgRes.sha256, sourceType: 'Winget Collect', sourceUrl: null });
        downloadedCount++;
        notes.push(`Downloaded third-party installer ${wgRes.filename} for ${upd.externalId} via Windows Package Manager (winget).`);
        continue;
      }
      if (wgRes.reason) notes.push(wgRes.reason);
    }

    if (upd.updateType === 'Firmware' && !upd.downloadUrl?.trim()) {
      notes.push(`Firmware update ${upd.externalId} needs a direct vendor HTTPS download URL (or manual file in ${folderRel || 'repo root'}).`);
    }
    awaitingManualIds.push(upd.externalId);
  }

  return { repoPath: repoDir, requiredCount: manifest.length, alreadyStagedCount, downloadedCount, createdFoldersCount, skippedLinuxCount, skippedLinuxIds, folderPaths, awaitingManualIds, notes };
}

export function deleteStagedPatchFile(db: PatchPilotDatabase, patchId: string, tenantId?: string): StagedPatchFile | null {
  const list = db.stagedPatches ?? [];
  const target = list.find((s) => s.id === patchId);
  if (!target) return null;
  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
  try {
    const safePath = resolveSafeRepoRelativeFile(repoDir, target.relativePath || target.filename);
    sha256Cache.delete(safePath);
    if (fs.existsSync(safePath)) fs.unlinkSync(safePath);
  } catch { /* ignore external deletion */ }
  db.stagedPatches = list.filter((s) => s.id !== patchId);
  return target;
}

export function findVerifiedStagedPatchForUpdate(db: PatchPilotDatabase, updateId: string, tenantId?: string): { record: StagedPatchFile; absolutePath: string } | null {
  const staged = (db.stagedPatches ?? []).find((s) => s.updateId === updateId && s.verified);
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
