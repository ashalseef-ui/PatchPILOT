import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  Asset,
  PatchDownloadPreflight,
  PatchPilotDatabase,
  StagedPatchFile,
  UpdateItem,
} from '../../shared/types/index.ts';
import { formatByteSize, resolvePatchSizeBytes } from '../../shared/patchRepoUtils.ts';
import { PATCH_FEED_URLS } from '../../shared/update-sources/index.ts';
import { WORKFLOW_LIMITS } from '../../shared/workflowLimits.ts';
import {
  extractKbNumber,
  getDriverCatalogQueries,
  isLinuxOnlyUpdate,
  resolveAndDownloadFromMsCatalog,
  streamHttpsDownloadToDisk,
  tryWingetDownload,
  type CatalogDownloadOutcome,
  type StreamedDownloadResult,
} from './windowsDownloader.ts';
import {
  getRequiredPatchManifest,
  matchUpdateForFilename,
  quarantinePatchFile,
  recordStagedArtifact,
  scanLocalPatchRepository,
} from './manifest.ts';
import {
  assertSufficientDiskSpace,
  computeFileSha256,
  computeRecommendedDiskReserve,
  ensurePatchRepoDir,
  ensureSafeRepoSubdir,
  getPatchRepoHealth,
  getUpdateFolderRelativePath,
  isUpdateFolderOrganizationEnabled,
  replaceFileSafe,
  resolvePatchRepoDir,
  resolveSafeRepoFile,
  resolveSafeRepoRelativeFile,
  resolveSafeRepoSubdir,
  sanitizePatchFilename,
  sha256Cache,
} from './paths.ts';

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
    throw new Error(
      `SHA-256 verification failed for ${safeName} (expected ${expectedSha256.trim().slice(0, 12)}..., got ${actualSha.slice(0, 12)}...).`
    );
  }
  assertSufficientDiskSpace(path.dirname(targetPath), buffer.byteLength, safeName);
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
  tenantId?: string,
  opts?: { getFreeBytes?: (dir: string) => number | null }
): Promise<StagedPatchFile> {
  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
  const useFolders = isUpdateFolderOrganizationEnabled(db);
  let linkedUpdate = updateId ? db.updates.find((u) => u.id === updateId) ?? null : null;
  const prelimFolder = useFolders && linkedUpdate ? getUpdateFolderRelativePath(linkedUpdate) : '';
  const targetDir = prelimFolder ? ensureSafeRepoSubdir(repoDir, prelimFolder) : repoDir;
  const estimatedBytes = linkedUpdate ? resolvePatchSizeBytes({ catalogUpdate: linkedUpdate }) : 0;

  const dl = await streamHttpsDownloadToDisk(rawUrl, targetDir, {
    customFilename,
    expectedSha256,
    estimatedBytes,
    label: 'Patch Vendor URL',
    getFreeBytes: opts?.getFreeBytes,
  });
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
      replaceFileSafe(dl.filePath, nextPath);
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

function writeUpdateFolderManifest(
  targetDir: string,
  upd: UpdateItem,
  folderRel: string,
  sharedUncPath?: string
): void {
  const kb = extractKbNumber(upd);
  const lines = [
    'SeefPatchPulse Offline Shared Folder Entry (Windows Focus)',
    '======================================================',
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
    sharedUncPath?.trim()
      ? `Shared Path:    ${sharedUncPath.trim().replace(/[\\/]+$/, '')}/${folderRel}`
      : '',
    '',
    'Instructions:',
    'Place the official Windows installer (.msu, .cab, .msi, .exe, .msix, .zip, .bin) inside',
    'this folder and click "Scan Local Folder" in SeefPatchPulse -> Patches -> Storage & Sources.',
  ].filter((l) => l !== '');
  fs.writeFileSync(path.join(targetDir, 'README_PATCH_INFO.txt'), `${lines.join('\n')}\n`, 'utf8');
}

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
  getFreeBytes?: (dir: string) => number | null;
  onProgress?: (info: CollectProgressEvent) => void;
  msCatalogDownloader?: (
    query: string,
    destDir: string,
    affectedAssets: Asset[],
    options?: { requireKbMatch?: boolean }
  ) => Promise<CatalogDownloadOutcome>;
  urlDownloader?: (
    rawUrl: string,
    destDir: string,
    opts?: {
      expectedSha256?: string;
      estimatedBytes?: number;
      requireAllowedExtension?: boolean;
      label?: string;
      getFreeBytes?: (dir: string) => number | null;
    }
  ) => Promise<StreamedDownloadResult>;
  wingetDownloader?: (
    upd: UpdateItem,
    destDir: string
  ) => Promise<{
    ok: boolean;
    filename?: string;
    filePath?: string;
    sizeBytes?: number;
    sha256?: string;
    reason?: string;
  }>;
}

export function preflightPatchDownload(
  db: PatchPilotDatabase,
  payload: {
    updateIds?: string[];
    url?: string;
    updateId?: string | null;
    filename?: string;
    expectedSizeBytes?: number;
  },
  tenantId?: string,
  opts?: { getFreeBytes?: (dir: string) => number | null }
): PatchDownloadPreflight {
  const health = getPatchRepoHealth(db.settings.localPatchRepoPath, tenantId);
  const freeBytes = opts?.getFreeBytes ? opts.getFreeBytes(health.resolvedPath) : health.freeBytes;
  const useFolders = isUpdateFolderOrganizationEnabled(db);
  const patchRepoMode = db.settings.patchRepoMode === 'shared' ? 'shared' : 'local';
  const sharedPatchFolderPath = db.settings.sharedPatchFolderPath ?? '';

  if (payload.url?.trim()) {
    const linked = payload.updateId ? db.updates.find((u) => u.id === payload.updateId) ?? null : null;
    const est =
      typeof payload.expectedSizeBytes === 'number' && payload.expectedSizeBytes > 0
        ? Math.round(payload.expectedSizeBytes)
        : linked
          ? resolvePatchSizeBytes({ catalogUpdate: linked })
          : 0;
    const reserve = computeRecommendedDiskReserve(est);
    const requiredWithReserveBytes = est > 0 ? est + reserve : reserve;
    const sufficientSpace =
      health.writable && (freeBytes === null || freeBytes >= requiredWithReserveBytes);

    let warning: string | null = health.error;
    if (!warning && !health.writable) {
      warning = `Download destination "${health.resolvedPath}" is not writable.`;
    } else if (!warning && !sufficientSpace && freeBytes !== null) {
      warning = `Not enough free disk space at "${health.resolvedPath}": needs at least ${formatByteSize(requiredWithReserveBytes)} (including safety buffer), but only ${freeBytes <= 0 ? '0 B' : formatByteSize(freeBytes)} is available.`;
    }

    const folderRel = useFolders ? getUpdateFolderRelativePath(linked) : '';
    const displayName =
      payload.filename?.trim() ||
      linked?.externalId ||
      payload.url.trim().split('/').pop()?.split('?')[0] ||
      'Remote package';

    return {
      configuredPath: health.configuredPath,
      resolvedPath: health.resolvedPath,
      patchRepoMode,
      sharedPatchFolderPath,
      organizeByUpdateFolders: useFolders,
      exists: health.exists,
      writable: health.writable,
      freeBytes,
      estimatedBytes: est,
      recommendedReserveBytes: reserve,
      requiredWithReserveBytes,
      requestedCount: 1,
      pendingCount: 1,
      alreadyStagedCount: 0,
      skippedLinuxCount: 0,
      unknownSizeCount: est > 0 ? 0 : 1,
      sufficientSpace,
      warning,
      items: [
        {
          updateId: linked?.id || 'url-fetch',
          externalId: linked?.externalId || displayName,
          title: linked?.title || payload.url.trim(),
          estimatedBytes: est,
          targetFolder: folderRel,
        },
      ],
    };
  }

  let repoDir = health.resolvedPath;
  try {
    repoDir = resolvePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
  } catch {
    // keep resolvedPath from health
  }

  const manifest = getRequiredPatchManifest(db);
  const targetIds = payload.updateIds?.length ? payload.updateIds : manifest.map((m) => m.updateId);
  const items: PatchDownloadPreflight['items'] = [];
  let alreadyStagedCount = 0;
  let skippedLinuxCount = 0;
  let estimatedBytes = 0;
  let unknownSizeCount = 0;

  for (const uid of targetIds) {
    const manifestRow = manifest.find((m) => m.updateId === uid);
    const upd = db.updates.find((u) => u.id === uid);
    if (!upd && !manifestRow) continue;

    if (upd && isLinuxOnlyUpdate(upd)) {
      skippedLinuxCount++;
      continue;
    }

    const folderRel = useFolders ? getUpdateFolderRelativePath(upd) : '';
    const stagedAlready = Boolean(manifestRow?.stagedFile);
    let preexistingOnDisk = false;
    if (!stagedAlready && upd && health.exists) {
      try {
        const sub = folderRel ? resolveSafeRepoSubdir(repoDir, folderRel) : repoDir;
        preexistingOnDisk = Boolean(findPreexistingFileInDir(sub, folderRel, upd, db.stagedPatches ?? []));
      } catch {
        preexistingOnDisk = false;
      }
    }

    if (stagedAlready || preexistingOnDisk) {
      alreadyStagedCount++;
      continue;
    }

    const itemBytes = resolvePatchSizeBytes({
      maxDownloadSizeBytes: manifestRow?.estimatedSizeBytes,
      catalogUpdate: upd ?? null,
    });
    if (itemBytes > 0) estimatedBytes += itemBytes;
    else unknownSizeCount++;

    items.push({
      updateId: upd?.id || manifestRow!.updateId,
      externalId: upd?.externalId || manifestRow?.externalId || uid,
      title: upd?.title || manifestRow?.title || uid,
      estimatedBytes: itemBytes,
      targetFolder: folderRel,
    });
  }

  const pendingCount = items.length;
  const recommendedReserveBytes = pendingCount > 0 ? computeRecommendedDiskReserve(estimatedBytes) : 0;
  const requiredWithReserveBytes =
    pendingCount === 0
      ? 0
      : estimatedBytes > 0
        ? estimatedBytes + recommendedReserveBytes
        : recommendedReserveBytes;

  const sufficientSpace =
    pendingCount === 0
      ? health.writable
      : health.writable && (freeBytes === null || freeBytes >= requiredWithReserveBytes);

  let warning: string | null = health.error;
  if (!warning && !health.writable) {
    warning = `Download destination "${health.resolvedPath}" is not writable.`;
  } else if (!warning && pendingCount > 0 && !sufficientSpace && freeBytes !== null) {
    warning = `Not enough free disk space at "${health.resolvedPath}": needs at least ${formatByteSize(requiredWithReserveBytes)} (including safety buffer), but only ${freeBytes <= 0 ? '0 B' : formatByteSize(freeBytes)} is available.`;
  }

  return {
    configuredPath: health.configuredPath,
    resolvedPath: health.resolvedPath,
    patchRepoMode,
    sharedPatchFolderPath,
    organizeByUpdateFolders: useFolders,
    exists: health.exists,
    writable: health.writable,
    freeBytes,
    estimatedBytes,
    recommendedReserveBytes,
    requiredWithReserveBytes,
    requestedCount: targetIds.length,
    pendingCount,
    alreadyStagedCount,
    skippedLinuxCount,
    unknownSizeCount,
    sufficientSpace,
    warning,
    items,
  };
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

  const manifest = getRequiredPatchManifest(db).filter(
    (m) => !updateIds?.length || updateIds.includes(m.updateId)
  );
  const useFolders = isUpdateFolderOrganizationEnabled(db);
  const catalogFn = options?.msCatalogDownloader ?? resolveAndDownloadFromMsCatalog;
  const urlFn = options?.urlDownloader ?? streamHttpsDownloadToDisk;
  const wingetFn =
    options?.wingetDownloader ??
    ((u: UpdateItem, dir: string) => tryWingetDownload(u, db.installedSoftware, dir));

  let alreadyStagedCount = 0;
  let downloadedCount = 0;
  let createdFoldersCount = 0;
  let skippedLinuxCount = 0;
  let stopped = false;
  const skippedLinuxIds: string[] = [];
  const folderPaths: string[] = [];
  const awaitingManualIds: string[] = [];
  const quarantinedIds: string[] = [];
  const downloadFailedIds: string[] = [];
  const notes: string[] = [];
  const total = manifest.length;

  options?.onProgress?.({
    phase: 'checking',
    current: 0,
    total,
    label: total > 0 ? `Checking ${total} update(s) against local storage…` : 'No pending updates matched.',
  });

  let batchSpaceChecked = false;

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
      notes.push(
        `Skipped Linux package ${upd.externalId} (auto-download is configured for Windows KBs, drivers, firmware, and third-party installers only).`
      );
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
      let stagedValid = true;
      let stagedDiskPath = '';
      try {
        stagedDiskPath = resolveSafeRepoRelativeFile(
          repoDir,
          item.stagedFile.relativePath || item.stagedFile.filename
        );
        if (fs.existsSync(stagedDiskPath)) {
          const actualSha = computeFileSha256(stagedDiskPath);
          const expectedSha = upd.expectedSha256?.trim().toLowerCase() || item.stagedFile.sha256.toLowerCase();
          if (actualSha.toLowerCase() !== expectedSha) {
            stagedValid = false;
            quarantinePatchFile(db, repoDir, stagedDiskPath, {
              updateId: upd.id,
              externalId: upd.externalId,
              filename: item.stagedFile.filename,
              expectedSha256: expectedSha,
              actualSha256: actualSha,
              reason: `Cached file SHA-256 mismatch (expected ${expectedSha.slice(0, 12)}..., got ${actualSha.slice(0, 12)}...)`,
              attempts: 1,
              terminalFailure: false,
            });
            db.stagedPatches = (db.stagedPatches ?? []).filter((s) => s.id !== item.stagedFile!.id);
            quarantinedIds.push(upd.externalId);
            notes.push(`Quarantined corrupted cached file ${item.stagedFile.filename} for ${upd.externalId} (SHA-256 mismatch); retrying download.`);
          }
        } else {
          stagedValid = false;
        }
      } catch {
        stagedValid = false;
      }

      if (stagedValid) {
        if (useFolders && item.stagedFile.folderName !== folderRel) {
          try {
            const nextRel = `${folderRel}/${item.stagedFile.filename}`;
            const newPath = resolveSafeRepoRelativeFile(repoDir, nextRel);
            if (stagedDiskPath && fs.existsSync(stagedDiskPath) && stagedDiskPath !== newPath) {
              replaceFileSafe(stagedDiskPath, newPath);
              sha256Cache.delete(stagedDiskPath);
              item.stagedFile.relativePath = nextRel;
              item.stagedFile.folderName = folderRel;
              notes.push(`Organized ${item.stagedFile.filename} into ${folderRel}/`);
            }
          } catch {
            /* keep existing */
          }
        }
        alreadyStagedCount++;
        options?.onProgress?.({
          phase: 'checking',
          current: idx + 1,
          total,
          externalId: upd.externalId,
          skippedExisting: true,
          label: `Verified existing file: ${item.stagedFile.filename} (${idx + 1}/${total})`,
        });
        continue;
      }
    }

    const preexisting = findPreexistingFileInDir(targetDir, folderRel, upd, db.stagedPatches ?? []);
    if (preexisting) {
      const expectedPre = upd.expectedSha256?.trim().toLowerCase() || null;
      if (expectedPre && preexisting.sha256.toLowerCase() !== expectedPre) {
        quarantinePatchFile(db, repoDir, preexisting.filePath, {
          updateId: upd.id,
          externalId: upd.externalId,
          filename: preexisting.filename,
          expectedSha256: expectedPre,
          actualSha256: preexisting.sha256,
          reason: `Existing local file SHA-256 mismatch (expected ${expectedPre.slice(0, 12)}..., got ${preexisting.sha256.slice(0, 12)}...)`,
          attempts: 1,
          terminalFailure: false,
        });
        quarantinedIds.push(upd.externalId);
        notes.push(`Quarantined mismatched local file ${preexisting.filename} for ${upd.externalId}; proceeding to download.`);
      } else {
        recordStagedArtifact(db, upd, folderRel, {
          filename: preexisting.filename,
          filePath: preexisting.filePath,
          sizeBytes: preexisting.sizeBytes,
          sha256: preexisting.sha256,
          sourceType: 'Manual Local File',
          sourceUrl: null,
        });
        alreadyStagedCount++;
        notes.push(
          `Found verified existing file ${preexisting.filename} for ${upd.externalId} in ${folderRel || 'repository root'} — skipped download.`
        );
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
    }

    const itemEstimatedBytes = resolvePatchSizeBytes({
      maxDownloadSizeBytes: item.estimatedSizeBytes,
      catalogUpdate: upd,
    });
    const willAttemptDownload =
      Boolean(upd.downloadUrl?.trim()) ||
      (!options?.skipNetworkLookups &&
        (Boolean(extractKbNumber(upd)) ||
          upd.updateType === 'Driver' ||
          (upd.updateType === 'Application Update' &&
            (process.platform === 'win32' || Boolean(options?.wingetDownloader)))));

    if (willAttemptDownload) {
      if (!batchSpaceChecked) {
        batchSpaceChecked = true;
        const remainingEstimatedBytes = manifest.slice(idx).reduce((sum, m) => {
          if (m.stagedFile) return sum;
          const u = db.updates.find((cand) => cand.id === m.updateId);
          if (!u || isLinuxOnlyUpdate(u)) return sum;
          const est = resolvePatchSizeBytes({ maxDownloadSizeBytes: m.estimatedSizeBytes, catalogUpdate: u });
          return sum + est;
        }, 0);
        assertSufficientDiskSpace(
          repoDir,
          remainingEstimatedBytes > 0 ? remainingEstimatedBytes : itemEstimatedBytes,
          `${total} required update(s)`,
          options?.getFreeBytes
        );
      } else {
        assertSufficientDiskSpace(
          targetDir,
          itemEstimatedBytes,
          upd.externalId,
          options?.getFreeBytes
        );
      }
    }

    options?.onProgress?.({
      phase: 'downloading',
      current: idx,
      total,
      externalId: upd.externalId,
      label: `Downloading ${upd.externalId} (${idx + 1}/${total})…`,
    });

    const affectedAssetIds = new Set(
      db.assetUpdates.filter((au) => au.updateId === upd.id).map((au) => au.assetId)
    );
    const affectedAssets = db.assets.filter((a) => affectedAssetIds.has(a.id));

    if (upd.downloadUrl?.trim()) {
      const expectedSha = upd.expectedSha256?.trim().toLowerCase() || undefined;
      let dlSuccess = false;
      let lastErr = '';
      for (let attempt = 1; attempt <= WORKFLOW_LIMITS.MAX_DOWNLOAD_RETRIES; attempt++) {
        if (options?.signal?.aborted) {
          stopped = true;
          break;
        }
        try {
          const dl = await urlFn(upd.downloadUrl.trim(), targetDir, {
            expectedSha256: expectedSha,
            estimatedBytes: itemEstimatedBytes,
            requireAllowedExtension: true,
            label: `${upd.externalId} vendor URL (attempt ${attempt}/${WORKFLOW_LIMITS.MAX_DOWNLOAD_RETRIES})`,
            getFreeBytes: options?.getFreeBytes,
          });
          if (expectedSha && dl.sha256.toLowerCase() !== expectedSha) {
            quarantinePatchFile(db, repoDir, dl.filePath, {
              updateId: upd.id,
              externalId: upd.externalId,
              filename: dl.filename,
              expectedSha256: expectedSha,
              actualSha256: dl.sha256,
              reason: `Downloaded SHA-256 mismatch on attempt ${attempt}/${WORKFLOW_LIMITS.MAX_DOWNLOAD_RETRIES}`,
              attempts: attempt,
              terminalFailure: attempt >= WORKFLOW_LIMITS.MAX_DOWNLOAD_RETRIES,
            });
            quarantinedIds.push(upd.externalId);
            lastErr = `SHA-256 mismatch (expected ${expectedSha.slice(0, 12)}..., got ${dl.sha256.slice(0, 12)}...)`;
            continue;
          }
          recordStagedArtifact(db, upd, folderRel, {
            filename: sanitizePatchFilename(dl.filename),
            filePath: dl.filePath,
            sizeBytes: dl.sizeBytes,
            sha256: dl.sha256,
            sourceType: 'HTTPS Fetch',
            sourceUrl: dl.finalUrl,
          });
          downloadedCount++;
          dlSuccess = true;
          notes.push(
            `Downloaded ${dl.filename} for ${upd.externalId} into ${folderRel || 'repository root'} from saved vendor HTTPS URL (attempt ${attempt}).`
          );
          options?.onProgress?.({
            phase: 'downloading',
            current: idx + 1,
            total,
            externalId: upd.externalId,
            label: `Downloaded ${dl.filename} (${idx + 1}/${total})`,
          });
          break;
        } catch (err) {
          lastErr = err instanceof Error ? err.message : 'failed';
          if (attempt >= WORKFLOW_LIMITS.MAX_DOWNLOAD_RETRIES) {
            quarantinePatchFile(db, repoDir, null, {
              updateId: upd.id,
              externalId: upd.externalId,
              filename: `${upd.externalId}.download-failed`,
              expectedSha256: expectedSha ?? null,
              actualSha256: null,
              reason: `Download failed after ${WORKFLOW_LIMITS.MAX_DOWNLOAD_RETRIES} attempts: ${lastErr}`,
              attempts: attempt,
              terminalFailure: true,
            });
          }
        }
      }
      if (dlSuccess) continue;
      if (!stopped) {
        downloadFailedIds.push(upd.externalId);
        notes.push(
          `Download failed for ${upd.externalId} after ${WORKFLOW_LIMITS.MAX_DOWNLOAD_RETRIES} attempt(s): ${lastErr}`
        );
        options?.onProgress?.({
          phase: 'downloading',
          current: idx + 1,
          total,
          externalId: upd.externalId,
          label: `Download failed for ${upd.externalId} (retry limit reached)`,
        });
        continue;
      }
    }

    const kbCode = extractKbNumber(upd);
    if (kbCode && !options?.skipNetworkLookups) {
      const catRes = await catalogFn(kbCode, targetDir, affectedAssets, { requireKbMatch: true });
      if (catRes.ok && catRes.downloaded) {
        recordStagedArtifact(db, upd, folderRel, {
          filename: sanitizePatchFilename(catRes.downloaded.filename),
          filePath: catRes.downloaded.filePath,
          sizeBytes: catRes.downloaded.sizeBytes,
          sha256: catRes.downloaded.sha256,
          sourceType: 'MS Update Catalog',
          sourceUrl: catRes.downloaded.finalUrl,
        });
        downloadedCount++;
        notes.push(
          `Downloaded ${catRes.downloaded.filename} for ${upd.externalId} (${catRes.matchedTitle || kbCode}) from Microsoft Update Catalog.`
        );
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
          recordStagedArtifact(db, upd, folderRel, {
            filename: sanitizePatchFilename(catRes.downloaded.filename),
            filePath: catRes.downloaded.filePath,
            sizeBytes: catRes.downloaded.sizeBytes,
            sha256: catRes.downloaded.sha256,
            sourceType: 'MS Update Catalog',
            sourceUrl: catRes.downloaded.finalUrl,
          });
          downloadedCount++;
          driverDownloaded = true;
          notes.push(
            `Downloaded driver ${catRes.downloaded.filename} for ${upd.externalId} (${catRes.matchedTitle || dq}) from Microsoft Update Catalog.`
          );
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
        notes.push(
          `No direct driver package found on Microsoft Update Catalog for ${upd.externalId}; save a vendor HTTPS download URL or place the installer in ${folderRel || 'repo root'}.`
        );
      }
    }

    if (
      upd.updateType === 'Application Update' &&
      !options?.skipNetworkLookups &&
      (process.platform === 'win32' || options?.wingetDownloader)
    ) {
      const wgRes = await wingetFn(upd, targetDir);
      if (wgRes.ok && wgRes.filename && wgRes.filePath && wgRes.sizeBytes && wgRes.sha256) {
        recordStagedArtifact(db, upd, folderRel, {
          filename: sanitizePatchFilename(wgRes.filename),
          filePath: wgRes.filePath,
          sizeBytes: wgRes.sizeBytes,
          sha256: wgRes.sha256,
          sourceType: 'Winget Collect',
          sourceUrl: null,
        });
        downloadedCount++;
        notes.push(
          `Downloaded third-party installer ${wgRes.filename} for ${upd.externalId} via Windows Package Manager (winget).`
        );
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
      notes.push(
        `Firmware update ${upd.externalId} needs a direct vendor HTTPS download URL (or manual file in ${folderRel || 'repo root'}).`
      );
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

  return {
    repoPath: repoDir,
    requiredCount: manifest.length,
    alreadyStagedCount,
    downloadedCount,
    createdFoldersCount,
    skippedLinuxCount,
    skippedLinuxIds,
    folderPaths,
    awaitingManualIds,
    quarantinedIds,
    downloadFailedIds,
    stopped,
    notes,
  };
}
