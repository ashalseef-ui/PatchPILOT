import { AlertCircle, CheckCircle2, HardDriveDownload, Info, Play } from 'lucide-react';
import { useState } from 'react';
import { formatByteSize, findMatchingStagedPatch, resolvePatchSizeBytes } from '../../../shared/patchRepoUtils.ts';
import type {
  Asset,
  AssetPendingUpdate,
  AssetUpdate,
  PendingUpdateCategory,
  StagedPatchFile,
  UpdateItem,
} from '../../../shared/types/index.ts';
import type { PatchDownloadProgressState } from '../../hooks/usePatchDownloadProgress.ts';
import { PatchDownloadProgressBar } from '../updates/PatchDownloadProgressBar.tsx';
import { formatShortDate } from '../ui/StatusBadge.tsx';

interface UnifiedMissingUpdateItem {
  id: string;
  category: PendingUpdateCategory;
  title: string;
  currentVersion: string | null;
  availableVersion: string | null;
  kbId: string | null;
  severity: string | null;
  source: 'Windows Update' | 'WinGet' | 'Catalog';
  rebootRequired: boolean;
  sourceUpdateId?: string | null;
  revisionNumber?: number | null;
  maxDownloadSizeBytes?: number | null;
  resolvedSizeBytes: number;
  stagedFile?: StagedPatchFile | null;
  catalogUpdate?: UpdateItem;
}

const NON_MISSING_STATUSES = new Set([
  'Compliant',
  'Excluded',
  'Not applicable',
  'Not assessed',
]);

function mapUpdateTypeToPendingCategory(updateType: UpdateItem['updateType']): PendingUpdateCategory | null {
  if (updateType === 'Firmware') return 'Firmware';
  if (updateType === 'Driver') return 'Driver';
  if (updateType === 'OS Patch') return 'OS Patch';
  if (updateType === 'Application Update') return 'Software';
  return null;
}

function findMatchingCatalogUpdate(
  item: {
    title: string;
    kbId: string | null;
    sourceUpdateId?: string | null;
    revisionNumber?: number | null;
    catalogUpdate?: UpdateItem;
  },
  updates: UpdateItem[] = []
): UpdateItem | undefined {
  if (item.catalogUpdate) return item.catalogUpdate;
  if (item.sourceUpdateId) {
    const uid = item.sourceUpdateId.trim().toLowerCase();
    const rev = typeof item.revisionNumber === 'number' ? item.revisionNumber : null;
    const byUidRev = updates.find(
      (u) =>
        u.sourceUpdateId?.trim().toLowerCase() === uid &&
        (rev === null || typeof u.revisionNumber !== 'number' || u.revisionNumber === rev)
    );
    if (byUidRev) return byUidRev;
  }
  return updates.find(
    (u) =>
      (item.kbId &&
        (u.externalId?.toUpperCase() === item.kbId ||
          u.bulletinId?.toUpperCase() === item.kbId ||
          u.title?.toUpperCase().includes(item.kbId))) ||
      u.title?.trim().toLowerCase() === item.title.trim().toLowerCase()
  );
}

export function collectMissingUpdatesForCategory(
  asset: Asset,
  category: PendingUpdateCategory,
  assetUpdates: AssetUpdate[] = [],
  updates: UpdateItem[] = [],
  stagedPatches: StagedPatchFile[] = []
): UnifiedMissingUpdateItem[] {
  const out: UnifiedMissingUpdateItem[] = [];
  const seenKbs = new Set<string>();
  const seenTitles = new Set<string>();
  const seenSourceKeys = new Set<string>();

  // 1. Live pending updates from Windows Update Agent / WinGet
  const live = (asset.pendingUpdates ?? []).filter((p) => p.category === category);
  for (const p of live) {
    const kbNorm = p.kbId?.trim().toUpperCase() || null;
    const titleNorm = p.title.trim().toLowerCase();
    const srcUid = p.sourceUpdateId?.trim().toLowerCase() || null;
    const revNum = typeof p.revisionNumber === 'number' ? p.revisionNumber : null;
    if (kbNorm) seenKbs.add(kbNorm);
    seenTitles.add(titleNorm);
    if (srcUid) seenSourceKeys.add(`${srcUid}::${revNum ?? 0}`);

    const matchedUpd = findMatchingCatalogUpdate(
      {
        title: p.title,
        kbId: kbNorm,
        sourceUpdateId: p.sourceUpdateId,
        revisionNumber: p.revisionNumber,
      },
      updates
    );
    const stagedFile = findMatchingStagedPatch(stagedPatches, {
      id: matchedUpd?.id ?? null,
      externalId: matchedUpd?.externalId ?? kbNorm,
      kbId: kbNorm,
      sourceUpdateId: p.sourceUpdateId ?? matchedUpd?.sourceUpdateId ?? null,
      revisionNumber: p.revisionNumber ?? matchedUpd?.revisionNumber ?? null,
    });
    const resolvedSizeBytes = resolvePatchSizeBytes({
      stagedFile,
      maxDownloadSizeBytes: p.maxDownloadSizeBytes,
      catalogUpdate: matchedUpd,
    });

    out.push({
      id: p.id,
      category: p.category,
      title: p.title,
      currentVersion: p.currentVersion ?? null,
      availableVersion: p.availableVersion ?? null,
      kbId: kbNorm,
      severity: p.severity ?? matchedUpd?.severity ?? null,
      source: p.source,
      rebootRequired: Boolean(p.rebootRequired || matchedUpd?.rebootRequired),
      sourceUpdateId: p.sourceUpdateId ?? matchedUpd?.sourceUpdateId ?? null,
      revisionNumber: p.revisionNumber ?? matchedUpd?.revisionNumber ?? null,
      maxDownloadSizeBytes: p.maxDownloadSizeBytes ?? null,
      resolvedSizeBytes,
      stagedFile,
      catalogUpdate: matchedUpd,
    });
  }

  // 2. Open/missing catalog assessments matching this category
  for (const au of assetUpdates) {
    if (NON_MISSING_STATUSES.has(au.status)) continue;
    const upd = updates.find((u) => u.id === au.updateId);
    if (!upd) continue;
    const mapped = mapUpdateTypeToPendingCategory(upd.updateType);
    if (mapped !== category) continue;

    const kbMatch = (upd.externalId || '').match(/\bKB\d{5,8}\b/i) || upd.title.match(/\bKB\d{5,8}\b/i);
    const kbNorm = kbMatch ? kbMatch[0].toUpperCase() : null;
    const titleNorm = upd.title.trim().toLowerCase();
    const srcUid = upd.sourceUpdateId?.trim().toLowerCase() || null;
    const srcKey = srcUid ? `${srcUid}::${typeof upd.revisionNumber === 'number' ? upd.revisionNumber : 0}` : null;
    if ((srcKey && seenSourceKeys.has(srcKey)) || (kbNorm && seenKbs.has(kbNorm)) || seenTitles.has(titleNorm)) {
      continue;
    }
    if (srcKey) seenSourceKeys.add(srcKey);
    if (kbNorm) seenKbs.add(kbNorm);
    seenTitles.add(titleNorm);

    const stagedFile = findMatchingStagedPatch(stagedPatches, upd);
    const resolvedSizeBytes = resolvePatchSizeBytes({
      stagedFile,
      catalogUpdate: upd,
    });

    out.push({
      id: `cat-${au.id}`,
      category,
      title: `${upd.externalId} — ${upd.title}`,
      currentVersion: au.detectedVersion ?? null,
      availableVersion: au.targetVersion ?? upd.targetVersion ?? null,
      kbId: kbNorm,
      severity: upd.severity ?? null,
      source: 'Catalog',
      rebootRequired: au.status === 'Reboot required' || Boolean(upd.rebootRequired),
      sourceUpdateId: upd.sourceUpdateId ?? null,
      revisionNumber: typeof upd.revisionNumber === 'number' ? upd.revisionNumber : null,
      resolvedSizeBytes,
      stagedFile,
      catalogUpdate: upd,
    });
  }

  return out;
}

export function getMissingCountsByCategory(
  asset: Asset,
  assetUpdates: AssetUpdate[] = [],
  updates: UpdateItem[] = []
): Record<PendingUpdateCategory, number> {
  return {
    'OS Patch': collectMissingUpdatesForCategory(asset, 'OS Patch', assetUpdates, updates).length,
    Driver: collectMissingUpdatesForCategory(asset, 'Driver', assetUpdates, updates).length,
    Software: collectMissingUpdatesForCategory(asset, 'Software', assetUpdates, updates).length,
    Firmware: collectMissingUpdatesForCategory(asset, 'Firmware', assetUpdates, updates).length,
  };
}

export function summarizeMissingCategorySizes(items: UnifiedMissingUpdateItem[]): {
  totalBytes: number;
  sizedCount: number;
  totalCount: number;
  label: string;
} {
  let totalBytes = 0;
  let sizedCount = 0;
  for (const item of items) {
    if (item.resolvedSizeBytes > 0) {
      totalBytes += item.resolvedSizeBytes;
      sizedCount++;
    }
  }
  const label =
    totalBytes > 0
      ? sizedCount < items.length
        ? `${formatByteSize(totalBytes)} (${sizedCount}/${items.length} sized)`
        : formatByteSize(totalBytes)
      : 'Size unknown';
  return {
    totalBytes,
    sizedCount,
    totalCount: items.length,
    label,
  };
}

function sourceBadgeClass(source: AssetPendingUpdate['source']): string {
  if (source === 'Windows Update') return 'border-amber-200 bg-amber-50 text-amber-900';
  if (source === 'WinGet') return 'border-blue-200 bg-blue-50 text-blue-900';
  return 'border-slate-200 bg-slate-100 text-slate-800';
}

export function MissingUpdatesBanner({
  category,
  downloadLabel,
  title,
  emptyLabel,
  items,
  scannedAt,
  note,
  wuaOk,
  rebootPending,
  updates,
  stagedPatches = [],
  canDownload = false,
  anyDownloadActive = false,
  isCategoryDownloading = false,
  precheckingExisting = false,
  downloadProgress,
  onDownloadCategory,
  onSelectUpdate,
  onScheduleDeployment,
}: {
  category?: PendingUpdateCategory;
  downloadLabel?: string;
  title: string;
  emptyLabel: string;
  items: UnifiedMissingUpdateItem[];
  scannedAt?: string | null;
  note?: string | null;
  wuaOk?: boolean | null;
  rebootPending?: boolean | null;
  updates?: UpdateItem[];
  stagedPatches?: StagedPatchFile[];
  canDownload?: boolean;
  anyDownloadActive?: boolean;
  isCategoryDownloading?: boolean;
  precheckingExisting?: boolean;
  downloadProgress?: PatchDownloadProgressState;
  onDownloadCategory?: (category: PendingUpdateCategory, pendingIds: string[]) => Promise<void>;
  onSelectUpdate?: (update: UpdateItem) => void;
  onScheduleDeployment?: (updateId: string) => void;
}) {
  const [selectedUpdateIds, setSelectedUpdateIds] = useState<string[]>([]);
  const isWarningNote = Boolean(
    note &&
      /reboot pending|reboot required|access denied|credentials|windows update:|returned no response|timed out|failed|stopped by user/i.test(
        note
      )
  );
  const scanIncompleteOrReboot = Boolean(rebootPending) || wuaOk === false || isWarningNote;

  if (items.length === 0) {
    if (scanIncompleteOrReboot) {
      const headline = rebootPending
        ? 'Restart required before missing updates can be re-checked.'
        : wuaOk === false
          ? 'Windows Update check did not complete — missing updates could not be verified.'
          : 'Last live update check reported a warning — review details below.';
      return (
        <div className="space-y-1.5">
          <div className="rounded-lg border border-amber-200 bg-amber-50/75 px-3 py-2 text-xs text-amber-950 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5">
              <AlertCircle className="w-3.5 h-3.5 text-amber-700 shrink-0" />
              <span className="font-medium">{headline}</span>
            </div>
            {scannedAt && (
              <span className="text-[11px] text-amber-900/80 font-mono">
                Checked {formatShortDate(scannedAt)}
              </span>
            )}
          </div>
          {note && (
            <div className="rounded-lg border border-amber-200/80 bg-amber-50/40 px-3 py-1.5 text-[11px] text-amber-900 flex items-start gap-1.5">
              <Info className="w-3.5 h-3.5 text-amber-700 shrink-0 mt-0.5" />
              <span className="break-words">{note}</span>
            </div>
          )}
        </div>
      );
    }

    return (
      <div className="space-y-1.5">
        <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 px-3 py-2 text-xs text-emerald-900 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-700 shrink-0" />
            <span>
              {scannedAt
                ? `No missing ${emptyLabel} reported on last scan.`
                : `No missing ${emptyLabel} reported yet — click Scan Device to check live.`}
            </span>
          </div>
          {scannedAt && (
            <span className="text-[11px] text-emerald-800/80 font-mono">
              Scanned {formatShortDate(scannedAt)}
            </span>
          )}
        </div>
        {note && (
          <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-[11px] text-slate-600 flex items-start gap-1.5">
            <Info className="w-3.5 h-3.5 text-slate-500 shrink-0 mt-0.5" />
            <span className="break-words">{note}</span>
          </div>
        )}
      </div>
    );
  }

  const sizeSummary = summarizeMissingCategorySizes(items);

  // Resolve staged & downloadable IDs cleanly per item
  const itemStates = items.map((item) => {
    const matchedUpdate = findMatchingCatalogUpdate(item, updates);
    const stagedFile =
      item.stagedFile ??
      findMatchingStagedPatch(stagedPatches, {
        id: matchedUpdate?.id ?? null,
        externalId: matchedUpdate?.externalId ?? item.kbId,
        kbId: item.kbId,
        sourceUpdateId: item.sourceUpdateId ?? matchedUpdate?.sourceUpdateId ?? null,
        revisionNumber: item.revisionNumber ?? matchedUpdate?.revisionNumber ?? null,
      });
    const sizeBytes =
      stagedFile?.sizeBytes && stagedFile.sizeBytes > 0
        ? stagedFile.sizeBytes
        : item.resolvedSizeBytes > 0
          ? item.resolvedSizeBytes
          : matchedUpdate?.downloadSizeMb && matchedUpdate.downloadSizeMb > 0
            ? Math.round(matchedUpdate.downloadSizeMb * 1024 * 1024)
            : 0;
    return { item, matchedUpdate, stagedFile, sizeBytes };
  });

  const pendingCatalogIds = Array.from(
    new Set(
      itemStates
        .filter((s) => s.matchedUpdate && !s.stagedFile)
        .map((s) => s.matchedUpdate!.id)
    )
  );
  const catalogMatchedCount = new Set(
    itemStates.filter((s) => s.matchedUpdate).map((s) => s.matchedUpdate!.id)
  ).size;
  const stagedCount = itemStates.filter((s) => Boolean(s.stagedFile)).length;
  const allDownloaded = catalogMatchedCount > 0 && pendingCatalogIds.length === 0;
  const noDownloadableMatch = catalogMatchedCount === 0 && !allDownloaded;

  const downloadableStates = itemStates.filter((s) => s.matchedUpdate && !s.stagedFile);
  const allSelectableChecked =
    downloadableStates.length > 0 &&
    downloadableStates.every((s) => selectedUpdateIds.includes(s.matchedUpdate!.id));

  const handleDownloadSelected = () => {
    if (!category || !onDownloadCategory || selectedUpdateIds.length === 0) return;
    void onDownloadCategory(category, selectedUpdateIds);
  };

  return (
    <div className="rounded-lg border border-amber-200 bg-amber-50/60 overflow-hidden text-xs">
      <div className="px-3 py-2 border-b border-amber-200 bg-amber-50 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <AlertCircle className="w-4 h-4 text-amber-700 shrink-0" />
          <span className="font-semibold text-amber-950">
            {title} ({items.length})
          </span>
          <span className="font-mono text-[11px] font-medium text-amber-900 bg-white/80 border border-amber-200 rounded px-1.5 py-0.5 tabular-nums">
            Total: {sizeSummary.label}
          </span>
          {stagedCount > 0 && (
            <span className="text-[11px] font-medium text-emerald-800 bg-emerald-50 border border-emerald-200 rounded px-1.5 py-0.5 tabular-nums">
              {stagedCount}/{items.length} in storage
            </span>
          )}
          {selectedUpdateIds.length > 0 && (
            <span className="text-[11px] font-medium text-blue-800 bg-blue-50 border border-blue-200 rounded px-1.5 py-0.5 tabular-nums">
              {selectedUpdateIds.length} selected
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {scannedAt && (
            <span className="text-[11px] text-amber-900/80 font-mono">
              Checked {formatShortDate(scannedAt)}
            </span>
          )}
          {category && onDownloadCategory && (
            <div className="flex items-center gap-1.5">
              {selectedUpdateIds.length > 0 && (
                <button
                  type="button"
                  disabled={!canDownload || anyDownloadActive}
                  onClick={handleDownloadSelected}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-blue-700 text-white text-[11px] font-medium hover:bg-blue-800 disabled:opacity-45"
                >
                  <HardDriveDownload className="w-3.5 h-3.5 shrink-0" />
                  <span>Download Selected ({selectedUpdateIds.length})</span>
                </button>
              )}
              <button
                type="button"
                disabled={
                  !canDownload ||
                  anyDownloadActive ||
                  allDownloaded ||
                  noDownloadableMatch
                }
                title={
                  allDownloaded
                    ? `All ${title.toLowerCase()} are already downloaded in local storage.`
                    : noDownloadableMatch
                      ? 'No matching catalog entry to auto-download — rescan or sync feeds first.'
                      : !canDownload
                        ? 'Operator or Administrator permissions required to download patches.'
                        : 'Checks existing files in storage first, then downloads missing files for this category.'
                }
                onClick={() => void onDownloadCategory(category, pendingCatalogIds)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] font-medium whitespace-nowrap transition-colors ${
                  allDownloaded
                    ? 'border border-emerald-300 bg-emerald-50 text-emerald-800 cursor-default'
                    : 'bg-slate-800 text-white hover:bg-slate-900 disabled:opacity-45 disabled:cursor-not-allowed'
                }`}
              >
                {allDownloaded ? (
                  <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                ) : (
                  <HardDriveDownload className="w-3.5 h-3.5 shrink-0" />
                )}
                <span>
                  {isCategoryDownloading
                    ? precheckingExisting
                      ? 'Checking existing files…'
                      : 'Downloading…'
                    : allDownloaded
                      ? `Downloaded (${stagedCount}/${items.length})`
                      : `${downloadLabel || `Download ${category}`} (${pendingCatalogIds.length})`}
                </span>
              </button>
            </div>
          )}
        </div>
      </div>

      {isCategoryDownloading && (
        <PatchDownloadProgressBar
          precheckingExisting={precheckingExisting}
          progress={downloadProgress}
          className="border-b border-blue-200"
        />
      )}

      <div className="overflow-x-auto bg-white">
        <table className="w-full text-left">
          <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
            <tr>
              <th scope="col" className="px-3 py-1.5 w-8">
                <input
                  type="checkbox"
                  aria-label="Select all downloadable missing patches"
                  disabled={downloadableStates.length === 0}
                  checked={allSelectableChecked}
                  onChange={() => {
                    if (allSelectableChecked) {
                      const visIds = new Set(downloadableStates.map((s) => s.matchedUpdate!.id));
                      setSelectedUpdateIds((prev) => prev.filter((id) => !visIds.has(id)));
                    } else {
                      setSelectedUpdateIds((prev) =>
                        Array.from(new Set([...prev, ...downloadableStates.map((s) => s.matchedUpdate!.id)]))
                      );
                    }
                  }}
                />
              </th>
              <th scope="col" className="px-3 py-1.5 font-medium">Update &amp; Repo Details</th>
              <th scope="col" className="px-3 py-1.5 font-medium whitespace-nowrap">Version</th>
              <th scope="col" className="px-3 py-1.5 font-medium whitespace-nowrap">KB</th>
              <th scope="col" className="px-3 py-1.5 font-medium whitespace-nowrap">Size</th>
              <th scope="col" className="px-3 py-1.5 font-medium whitespace-nowrap">Source</th>
              <th scope="col" className="px-3 py-1.5 font-medium whitespace-nowrap">Notes</th>
              {onScheduleDeployment && (
                <th scope="col" className="px-3 py-1.5 font-medium text-right whitespace-nowrap">Action</th>
              )}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 text-[11px]">
            {itemStates.map(({ item, matchedUpdate, stagedFile, sizeBytes }) => {
              const versionText =
                item.currentVersion && item.availableVersion
                  ? `${item.currentVersion} → ${item.availableVersion}`
                  : item.availableVersion
                    ? `→ ${item.availableVersion}`
                    : item.currentVersion || '—';
              const uidLabel = item.sourceUpdateId ? item.sourceUpdateId.slice(0, 8) : null;
              const revLabel =
                typeof item.revisionNumber === 'number' ? `Rev ${item.revisionNumber}` : null;
              const canSelect = Boolean(matchedUpdate && !stagedFile);
              const isChecked = Boolean(matchedUpdate && selectedUpdateIds.includes(matchedUpdate.id));

              return (
                <tr key={item.id} className={`hover:bg-slate-50 ${isChecked ? 'bg-blue-50/40' : ''}`}>
                  <td className="px-3 py-2 align-top">
                    {canSelect ? (
                      <input
                        type="checkbox"
                        aria-label={`Select ${item.title} for download`}
                        checked={isChecked}
                        onChange={() => {
                          if (!matchedUpdate) return;
                          setSelectedUpdateIds((prev) =>
                            prev.includes(matchedUpdate.id)
                              ? prev.filter((id) => id !== matchedUpdate.id)
                              : [...prev, matchedUpdate.id]
                          );
                        }}
                      />
                    ) : (
                      <span className="text-slate-300">—</span>
                    )}
                  </td>
                  <td className="px-3 py-2 text-slate-900 max-w-[340px]">
                    <div className="font-medium">
                      {matchedUpdate && onSelectUpdate ? (
                        <button
                          type="button"
                          onClick={() => onSelectUpdate(matchedUpdate)}
                          className="text-left text-blue-700 hover:underline"
                        >
                          {item.title}
                        </button>
                      ) : (
                        <span>{item.title}</span>
                      )}
                    </div>
                    <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10px] text-slate-500">
                      {matchedUpdate?.vendor && <span>{matchedUpdate.vendor}</span>}
                      {uidLabel && (
                        <span
                          title={`UpdateID: ${item.sourceUpdateId}${revLabel ? ` (${revLabel})` : ''}`}
                          className="font-mono text-slate-400"
                        >
                          {uidLabel}…{revLabel ? ` · ${revLabel}` : ''}
                        </span>
                      )}
                      {stagedFile ? (
                        <span className="font-medium text-emerald-700">
                          Ready in storage ({stagedFile.filename})
                        </span>
                      ) : matchedUpdate ? (
                        <span className="font-medium text-amber-700">Not downloaded in repo</span>
                      ) : (
                        <span className="text-slate-400">Live scan item</span>
                      )}
                    </div>
                  </td>
                  <td className="px-3 py-2 font-mono text-slate-700 tabular-nums whitespace-nowrap">
                    {versionText}
                  </td>
                  <td className="px-3 py-2 font-mono text-slate-700 whitespace-nowrap">
                    {item.kbId || '—'}
                  </td>
                  <td className="px-3 py-2 font-mono text-slate-800 tabular-nums whitespace-nowrap">
                    {formatByteSize(sizeBytes)}
                  </td>
                  <td className="px-3 py-2 whitespace-nowrap">
                    <span
                      className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-medium ${sourceBadgeClass(item.source)}`}
                    >
                      {item.source}
                    </span>
                  </td>
                  <td className="px-3 py-2 text-slate-600 whitespace-nowrap">
                    {[
                      item.severity,
                      item.rebootRequired ? 'Reboot required' : null,
                    ]
                      .filter(Boolean)
                      .join(' · ') || '—'}
                  </td>
                  {onScheduleDeployment && (
                    <td className="px-3 py-2 text-right whitespace-nowrap">
                      {matchedUpdate ? (
                        stagedFile ? (
                          <button
                            type="button"
                            onClick={() => onScheduleDeployment(matchedUpdate.id)}
                            title={`Deploy ${stagedFile.filename} from local Patch Storage`}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-blue-700 text-white hover:bg-blue-800 text-[11px] font-medium"
                          >
                            <Play className="w-2.5 h-2.5" />
                            <span>Patch</span>
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled
                            title="Download to local repo first — Patch does not install from online"
                            className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 bg-slate-100 text-slate-400 text-[11px] font-medium cursor-not-allowed"
                          >
                            <Play className="w-2.5 h-2.5" />
                            <span>Patch</span>
                          </button>
                        )
                      ) : (
                        <span className="text-slate-400" title="Not matched to catalog update">
                          —
                        </span>
                      )}
                    </td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {note && (
        <div className="px-3 py-1.5 border-t border-amber-200/80 bg-amber-50/40 text-[11px] text-amber-900/80 flex items-start gap-1.5">
          <Info className="w-3.5 h-3.5 shrink-0 mt-0.5" />
          <span className="break-words">{note}</span>
        </div>
      )}
    </div>
  );
}
