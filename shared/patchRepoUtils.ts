import type { StagedPatchFile, UpdateItem } from './types.ts';

export function formatByteSize(bytes?: number | null): string {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes <= 0) return '—';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function canonicalRepoSourceKey(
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
  maxDownloadSizeBytes?: number | null;
  downloadSizeMb?: number | null;
  catalogUpdate?: Pick<UpdateItem, 'downloadSizeMb'> | null;
}): number {
  if (opts.stagedFile?.sizeBytes && opts.stagedFile.sizeBytes > 0) {
    return opts.stagedFile.sizeBytes;
  }
  if (
    typeof opts.maxDownloadSizeBytes === 'number' &&
    Number.isFinite(opts.maxDownloadSizeBytes) &&
    opts.maxDownloadSizeBytes > 0
  ) {
    return Math.round(opts.maxDownloadSizeBytes);
  }
  const mb =
    typeof opts.downloadSizeMb === 'number' && opts.downloadSizeMb > 0
      ? opts.downloadSizeMb
      : opts.catalogUpdate?.downloadSizeMb ?? 0;
  if (typeof mb === 'number' && Number.isFinite(mb) && mb > 0) {
    return Math.round(mb * 1024 * 1024);
  }
  return 0;
}
