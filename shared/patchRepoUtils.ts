import type { StagedPatchFile, UpdateItem } from './types/index.ts';

/** Alert threshold (warning only, does not block download): flag any single package larger than 1 GB. */
export const LARGE_PATCH_ALERT_BYTES = 1024 * 1024 * 1024;

/**
 * Sanity ceiling for unverified Windows Update Agent (IUpdate.MaxDownloadSize) estimates.
 * Real standalone updates are typically a few MB (occasionally a few hundred MB). For Express/UUP
 * cumulative updates (e.g., Windows 10/11 KB5066791), WUA reports the worst-case sum across every
 * optional language/FOD/delta payload (often 70-150+ GB). Any unverified estimate > 1 GB is cleared
 * until verified directly from Microsoft Update Catalog or HTTPS Content-Length.
 */
export const MAX_PLAUSIBLE_WUA_SIZE_BYTES = 1024 * 1024 * 1024;
export const MAX_PLAUSIBLE_WUA_SIZE_MB = MAX_PLAUSIBLE_WUA_SIZE_BYTES / (1024 * 1024);

export function isLargePatchBytes(bytes?: number | null): boolean {
  return typeof bytes === 'number' && Number.isFinite(bytes) && bytes > LARGE_PATCH_ALERT_BYTES;
}

export function isSuspiciousWuaEstimateBytes(bytes?: number | null): boolean {
  return typeof bytes === 'number' && Number.isFinite(bytes) && bytes > MAX_PLAUSIBLE_WUA_SIZE_BYTES;
}

export function sanitizeWuaDownloadSizeBytes(bytes?: number | null): number | null {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes <= 0) return null;
  if (bytes > MAX_PLAUSIBLE_WUA_SIZE_BYTES) return null;
  return Math.round(bytes);
}

/**
 * Parse a human-readable size string from Microsoft Update Catalog (e.g., "642.5 MB", "1.2 GB").
 * Returns 0 if unparseable or non-positive.
 */
export function parseCatalogSizeTextToBytes(sizeText?: string | null): number {
  if (!sizeText || typeof sizeText !== 'string') return 0;
  const match = sizeText.trim().match(/(\d+(?:[.,]\d+)?)\s*(B|KB|MB|GB|TB)\b/i);
  if (!match) return 0;
  const value = Number(match[1].replace(',', '.'));
  if (!Number.isFinite(value) || value <= 0) return 0;
  const unit = match[2].toUpperCase();
  const multiplier =
    unit === 'TB'
      ? 1024 ** 4
      : unit === 'GB'
        ? 1024 ** 3
        : unit === 'MB'
          ? 1024 ** 2
          : unit === 'KB'
            ? 1024
            : 1;
  return Math.round(value * multiplier);
}

export function formatByteSize(bytes?: number | null): string {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes <= 0) return '—';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function canonicalRepoSourceKey(
  sourceUpdateId?: string | null,
  revisionNumber?: number | null
): string | null {
  const uid = sourceUpdateId?.trim().toLowerCase();
  if (!uid) return null;
  const rev =
    typeof revisionNumber === 'number' && Number.isFinite(revisionNumber) && revisionNumber >= 0
      ? Math.trunc(revisionNumber)
      : 0;
  return `${uid}::${rev}`;
}

export function findMatchingStagedPatch(
  staged: StagedPatchFile[],
  upd: {
    id?: string | null;
    externalId?: string | null;
    kbId?: string | null;
    sourceUpdateId?: string | null;
    revisionNumber?: number | null;
  }
): StagedPatchFile | null {
  if (!staged || staged.length === 0) return null;

  if (upd.id) {
    const byUpdateId = staged.find((s) => s.verified && s.updateId === upd.id);
    if (byUpdateId) return byUpdateId;
  }

  const updKey = canonicalRepoSourceKey(upd.sourceUpdateId, upd.revisionNumber);
  if (updKey) {
    const bySourceKey = staged.find(
      (s) => s.verified && canonicalRepoSourceKey(s.sourceUpdateId, s.revisionNumber) === updKey
    );
    if (bySourceKey) return bySourceKey;
  }

  const extNorm = upd.externalId?.trim().toUpperCase() || null;
  const kbNorm = upd.kbId?.trim().toUpperCase() || null;

  return (
    staged.find((s) => {
      if (!s.verified) return false;
      const stagedExt = s.externalId?.trim().toUpperCase() || '';
      const fileUpper = `${s.filename} ${s.relativePath || ''}`.toUpperCase();
      const matchesExt = extNorm ? stagedExt === extNorm : false;
      const matchesKb = kbNorm ? stagedExt === kbNorm || fileUpper.includes(kbNorm) : false;
      if (!matchesExt && !matchesKb) return false;
      const stagedKey = canonicalRepoSourceKey(s.sourceUpdateId, s.revisionNumber);
      if (updKey && stagedKey && updKey !== stagedKey) return false;
      return true;
    }) ?? null
  );
}

export function resolvePatchSizeBytes(opts: {
  stagedFile?: Pick<StagedPatchFile, 'sizeBytes'> | null;
  verifiedSizeBytes?: number | null;
  maxDownloadSizeBytes?: number | null;
  downloadSizeMb?: number | null;
  catalogUpdate?: Pick<UpdateItem, 'downloadSizeMb'> | null;
  allowLargeEstimate?: boolean;
}): number {
  if (opts.stagedFile?.sizeBytes && opts.stagedFile.sizeBytes > 0) {
    return opts.stagedFile.sizeBytes;
  }
  if (
    typeof opts.verifiedSizeBytes === 'number' &&
    Number.isFinite(opts.verifiedSizeBytes) &&
    opts.verifiedSizeBytes > 0
  ) {
    return Math.round(opts.verifiedSizeBytes);
  }
  if (
    typeof opts.maxDownloadSizeBytes === 'number' &&
    Number.isFinite(opts.maxDownloadSizeBytes) &&
    opts.maxDownloadSizeBytes > 0
  ) {
    if (opts.allowLargeEstimate || !isSuspiciousWuaEstimateBytes(opts.maxDownloadSizeBytes)) {
      return Math.round(opts.maxDownloadSizeBytes);
    }
  }
  const mb =
    typeof opts.downloadSizeMb === 'number' && opts.downloadSizeMb > 0
      ? opts.downloadSizeMb
      : opts.catalogUpdate?.downloadSizeMb ?? 0;
  if (typeof mb === 'number' && Number.isFinite(mb) && mb > 0) {
    const bytes = Math.round(mb * 1024 * 1024);
    if (opts.allowLargeEstimate || !isSuspiciousWuaEstimateBytes(bytes)) {
      return bytes;
    }
  }
  return 0;
}
