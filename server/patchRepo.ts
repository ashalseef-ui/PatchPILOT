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
import { findMatchingStagedPatch } from '../shared/patchRepoUtils.ts';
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
        (upd.sourceUpdateId && upd.sourceUpdateId.length >= 8 && (lower.includes(upd.sourceUpdateId.slice(0, 8).toLowerCase()) || relLower.includes(upd.sourceUpdateId.slice(0, 8).toLowerCase()))) ||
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
      const estimatedSizeBytes =
        stagedFile?.sizeBytes && stagedFile.sizeBytes > 0
          ? stagedFile.sizeBytes
          : upd.downloadSizeMb > 0
            ? Math.round(upd.downloadSizeMb * 1024 * 1024)
            : 0;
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
    sourceUpdateId: linkedUpdate?.sourceUpdateId ?? null,
    revisionNumber:
      typeof linkedUpdate?.revisionNumber === 'number' ? linkedUpdate.revisionNumber : null,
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

const INSTALLER_EXTENSIONS = new Set([
  '.msu',
  '.cab',
  '.msi',
  '.msp',
  '.exe',
  '.msix',
  '.appx',
  '.zip',
  '.bin',
  '.deb',
  '.rpm',
]);

function findPreexistingFileInDir(
  targetDir: string,
  folderRel: string,
  upd: UpdateItem,
  stagedPatches: StagedPatchFile[] = []
): { filename: string; filePath: string; sizeBytes: number; sha256: string } | null {
  try {
    if (!fs.existsSync(targetDir)) return null;
    const isDedicatedUpdateFolder = Boolean(folderRel);
    const ownedPaths = new Set(
      stagedPatches
        .filter((s) => Boolean(s.updateId || s.sourceUpdateId))
        .map((s) => (s.relativePath || s.filename).toLowerCase())
    );
    const entries = fs.readdirSync(targetDir, { withFileTypes: true });
    const kbLower = extractKbNumber(upd)?.toLowerCase() ?? null;
    const extLower = upd.externalId?.trim().toLowerCase() || '';
    const srcLower = upd.sourceUpdateId?.trim().slice(0, 8).toLowerCase() || '';
    const candidates: Array<{ filename: string; filePath: string; sizeBytes: number }> = [];

    for (const entry of entries) {
      if (!entry.isFile()) continue;
      const ext = path.extname(entry.name).toLowerCase();
      if (!INSTALLER_EXTENSIONS.has(ext)) continue;
      const relLower = (folderRel ? `${folderRel}/${entry.name}` : entry.name).toLowerCase();
      if (ownedPaths.has(relLower) || ownedPaths.has(entry.name.toLowerCase())) continue;
      const filePath = path.join(targetDir, entry.name);
      const stat = fs.statSync(filePath);
      if (stat.size <= 0) continue;
      const lower = entry.name.toLowerCase();
      const explicitMatch =
        (kbLower && lower.includes(kbLower)) ||
        (extLower && lower.includes(extLower)) ||
        (srcLower && srcLower.length >= 8 && lower.includes(srcLower));
      if (explicitMatch) {
        return {
          filename: sanitizePatchFilename(entry.name),
          filePath,
          sizeBytes: stat.size,
          sha256: computeFileSha256(filePath),
        };
      }
      if (isDedicatedUpdateFolder) {
        candidates.push({ filename: sanitizePatchFilename(entry.name), filePath, sizeBytes: stat.size });
      }
    }

    if (isDedicatedUpdateFolder && candidates.length === 1) {
      const only = candidates[0];
      return {
        ...only,
        sha256: computeFileSha256(only.filePath),
      };
    }
  } catch {
    return null;
  }
  return null;
}

export interface CollectProgressEvent {
  phase: 'checking' | 'downloading' | 'done';
  current: number;
  total: number;
  label: string;
  externalId?: string;
  skippedExisting?: boolean;
}

export interface CollectRequiredPatchesOptions {
  skipNetworkLookups?: boolean;
  signal?: AbortSignal;
  onProgress?: (info: CollectProgressEvent) => void;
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
  options?.onProgress?.({
    phase: 'checking',
    current: 0,
    total: updateIds?.length ?? 0,
    label: 'Checking local patch repository for existing files…',
  });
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
  let stopped = false;
  const skippedLinuxIds: string[] = [];
  const folderPaths: string[] = [];
  const awaitingManualIds: string[] = [];
  const notes: string[] = [];
  const total = manifest.length;

  options?.onProgress?.({
    phase: 'checking',
    current: 0,
    total,
    label: total > 0 ? `Checking ${total} update(s) against local storage…` : 'No pending updates matched.',
  });

  for (let idx = 0; idx < manifest.length; idx++) {
    if (options?.signal?.aborted) {
      stopped = true;
      notes.push('Patch collection stopped by operator.');
      break;
    }

    const item = manifest[idx];
    const upd = db.updates.find((u) => u.id === item.updateId);
    if (!upd) continue;

    options?.onProgress?.({
      phase: 'checking',
      current: idx,
      total,
      externalId: upd.externalId,
      label: `Checking existing file for ${upd.externalId} (${idx + 1}/${total})…`,
    });

    if (isLinuxOnlyUpdate(upd)) {
      skippedLinuxCount++;
      skippedLinuxIds.push(upd.externalId);
      notes.push(`Skipped Linux package ${upd.externalId} (auto-download is configured for Windows KBs, drivers, firmware, and third-party installers only).`);
      options?.onProgress?.({
        phase: 'checking',
        current: idx + 1,
        total,
        externalId: upd.externalId,
        label: `Skipped Linux package ${upd.externalId} (${idx + 1}/${total})`,
      });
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
      options?.onProgress?.({
        phase: 'checking',
        current: idx + 1,
        total,
        externalId: upd.externalId,
        skippedExisting: true,
        label: `Already stored: ${item.stagedFile.filename} (${idx + 1}/${total})`,
      });
      continue;
    }

    const preexisting = findPreexistingFileInDir(targetDir, folderRel, upd, db.stagedPatches ?? []);
    if (preexisting) {
      recordStagedArtifact(db, upd, folderRel, {
        filename: preexisting.filename,
        filePath: preexisting.filePath,
        sizeBytes: preexisting.sizeBytes,
        sha256: preexisting.sha256,
        sourceType: 'Manual Local File',
        sourceUrl: null,
      });
      alreadyStagedCount++;
      notes.push(`Found existing file ${preexisting.filename} for ${upd.externalId} in ${folderRel || 'repository root'} — skipped download.`);
      options?.onProgress?.({
        phase: 'checking',
        current: idx + 1,
        total,
        externalId: upd.externalId,
        skippedExisting: true,
        label: `Found existing file: ${preexisting.filename} (${idx + 1}/${total})`,
      });
      continue;
    }

    options?.onProgress?.({
      phase: 'downloading',
      current: idx,
      total,
      externalId: upd.externalId,
      label: `Downloading ${upd.externalId} (${idx + 1}/${total})…`,
    });

    const affectedAssetIds = new Set(db.assetUpdates.filter((au) => au.updateId === upd.id).map((au) => au.assetId));
    const affectedAssets = db.assets.filter((a) => affectedAssetIds.has(a.id));

    if (upd.downloadUrl?.trim()) {
      try {
        const dl = await urlFn(upd.downloadUrl.trim(), targetDir, { expectedSha256: upd.expectedSha256?.trim() || undefined, requireAllowedExtension: true, label: `${upd.externalId} vendor URL` });
        recordStagedArtifact(db, upd, folderRel, { filename: sanitizePatchFilename(dl.filename), filePath: dl.filePath, sizeBytes: dl.sizeBytes, sha256: dl.sha256, sourceType: 'HTTPS Fetch', sourceUrl: dl.finalUrl });
        downloadedCount++;
        notes.push(`Downloaded ${dl.filename} for ${upd.externalId} into ${folderRel || 'repository root'} from saved vendor HTTPS URL.`);
        options?.onProgress?.({
          phase: 'downloading',
          current: idx + 1,
          total,
          externalId: upd.externalId,
          label: `Downloaded ${dl.filename} (${idx + 1}/${total})`,
        });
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
        options?.onProgress?.({
          phase: 'downloading',
          current: idx + 1,
          total,
          externalId: upd.externalId,
          label: `Downloaded ${catRes.downloaded.filename} (${idx + 1}/${total})`,
        });
        continue;
      }
      notes.push(catRes.reason || `Could not auto-download ${kbCode} from Microsoft Update Catalog.`);
    }

    if (upd.updateType === 'Driver' && !options?.skipNetworkLookups) {
      const driverQueries = getDriverCatalogQueries(upd, affectedAssets);
      let driverDownloaded = false;
      for (const dq of driverQueries) {
        if (options?.signal?.aborted) break;
        const catRes = await catalogFn(dq, targetDir, affectedAssets, { requireKbMatch: false });
        if (catRes.ok && catRes.downloaded) {
          recordStagedArtifact(db, upd, folderRel, { filename: sanitizePatchFilename(catRes.downloaded.filename), filePath: catRes.downloaded.filePath, sizeBytes: catRes.downloaded.sizeBytes, sha256: catRes.downloaded.sha256, sourceType: 'MS Update Catalog', sourceUrl: catRes.downloaded.finalUrl });
          downloadedCount++;
          driverDownloaded = true;
          notes.push(`Downloaded driver ${catRes.downloaded.filename} for ${upd.externalId} (${catRes.matchedTitle || dq}) from Microsoft Update Catalog.`);
          break;
        }
      }
      if (driverDownloaded) {
        options?.onProgress?.({
          phase: 'downloading',
          current: idx + 1,
          total,
          externalId: upd.externalId,
          label: `Downloaded driver for ${upd.externalId} (${idx + 1}/${total})`,
        });
        continue;
      }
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
        options?.onProgress?.({
          phase: 'downloading',
          current: idx + 1,
          total,
          externalId: upd.externalId,
          label: `Downloaded ${wgRes.filename} (${idx + 1}/${total})`,
        });
        continue;
      }
      if (wgRes.reason) notes.push(wgRes.reason);
    }

    if (upd.updateType === 'Firmware' && !upd.downloadUrl?.trim()) {
      notes.push(`Firmware update ${upd.externalId} needs a direct vendor HTTPS download URL (or manual file in ${folderRel || 'repo root'}).`);
    }
    awaitingManualIds.push(upd.externalId);
    options?.onProgress?.({
      phase: 'downloading',
      current: idx + 1,
      total,
      externalId: upd.externalId,
      label: `No auto-download available for ${upd.externalId} (${idx + 1}/${total})`,
    });
  }

  options?.onProgress?.({
    phase: 'done',
    current: total,
    total,
    label: stopped
      ? `Stopped (${downloadedCount} downloaded, ${alreadyStagedCount} already stored)`
      : `Finished (${downloadedCount} downloaded, ${alreadyStagedCount} already stored)`,
  });

  return { repoPath: repoDir, requiredCount: manifest.length, alreadyStagedCount, downloadedCount, createdFoldersCount, skippedLinuxCount, skippedLinuxIds, folderPaths, awaitingManualIds, stopped, notes };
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
