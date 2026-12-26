import {
  AlertTriangle,
  CheckCircle2,
  FolderOpen,
  HardDrive,
  HardDriveDownload,
  RefreshCw,
  Settings2,
  X,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { formatByteSize } from '../../../shared/patchRepoUtils.ts';
import type { PatchDownloadPreflight } from '../../../shared/types/index.ts';
import { api } from '../../api.ts';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';

export interface DownloadConfirmRequest {
  title: string;
  categoryLabel?: string;
  updateIds?: string[];
  url?: string;
  updateId?: string | null;
  filename?: string;
}

export function ConfirmDownloadModal({
  request,
  onResolve,
  onChangeLocation,
}: {
  request: DownloadConfirmRequest | null;
  onResolve: (outcome: 'confirm' | 'cancel' | 'change-location') => void;
  onChangeLocation?: () => void;
}) {
  const [loading, setLoading] = useState(false);
  const [preflight, setPreflight] = useState<PatchDownloadPreflight | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadPreflight = async (req: DownloadConfirmRequest) => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.preflightPatchDownload({
        updateIds: req.updateIds,
        url: req.url,
        updateId: req.updateId,
        filename: req.filename,
      });
      setPreflight(res);
    } catch (err) {
      setPreflight(null);
      setError(
        err instanceof Error
          ? err.message
          : 'Could not check destination folder and available disk space.'
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!request) {
      setPreflight(null);
      setError(null);
      setLoading(false);
      return;
    }
    void loadPreflight(request);
  }, [request]);

  useDialogA11y(Boolean(request), () => onResolve('cancel'));

  if (!request) return null;

  const canConfirm =
    !loading &&
    !error &&
    Boolean(preflight) &&
    Boolean(preflight?.writable) &&
    Boolean(preflight?.sufficientSpace);

  const hasRemainingSpaceAfter =
    preflight?.freeBytes !== null &&
    preflight?.freeBytes !== undefined &&
    preflight.estimatedBytes > 0
      ? Math.max(0, preflight.freeBytes - preflight.estimatedBytes)
      : null;

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onResolve('cancel');
      }}
      className="fixed inset-0 z-[60] flex items-center justify-center bg-slate-900/50 backdrop-blur-[1px] p-2 sm:p-4"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="confirm-download-title"
        className="w-full max-w-lg rounded-xl bg-white border border-slate-200 shadow-2xl overflow-hidden flex flex-col max-h-[94vh] max-h-[94dvh] sm:max-h-[90dvh] text-xs"
      >
        {/* Header */}
        <div className="px-4 py-3 border-b border-slate-200 flex items-start justify-between gap-3 bg-slate-50/70 shrink-0">
          <div className="flex items-start gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-blue-100 text-blue-700 flex items-center justify-center shrink-0 mt-0.5">
              <HardDriveDownload className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h3 id="confirm-download-title" className="text-sm font-semibold text-slate-900">
                Confirm Download Location &amp; Disk Space
              </h3>
              <p className="text-xs text-slate-600 mt-0.5 truncate">{request.title}</p>
            </div>
          </div>
          <button
            type="button"
            aria-label="Close download confirmation"
            onClick={() => onResolve('cancel')}
            className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-200/70 shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        <div className="p-3.5 sm:p-4 space-y-3 overflow-y-auto flex-1 min-h-0">
          {loading ? (
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-4 flex items-center gap-3 text-slate-700">
              <RefreshCw className="w-4 h-4 animate-spin text-blue-700 shrink-0" />
              <div>
                <div className="font-medium text-slate-900">
                  Checking storage path, free space &amp; real package sizes…
                </div>
                <div className="text-[11px] text-slate-500 mt-0.5">
                  Verifying folder permissions, available disk space, and actual file sizes before
                  starting transfer.
                </div>
              </div>
            </div>
          ) : error ? (
            <div className="rounded-lg border border-red-200 bg-red-50 p-3.5 text-red-900 space-y-2">
              <div className="flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 text-red-700 shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold">Pre-download check failed</div>
                  <p className="mt-0.5 text-[11px]">{error}</p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => void loadPreflight(request)}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-red-300 bg-white text-red-800 font-medium hover:bg-red-50"
              >
                <RefreshCw className="w-3 h-3" />
                <span>Retry Check</span>
              </button>
            </div>
          ) : preflight ? (
            <>
              {/* 1. Confirm Location */}
              <section className="rounded-lg border border-slate-200 bg-white p-3.5 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                    <FolderOpen className="w-4 h-4 text-blue-700 shrink-0" />
                    <span>Save Location</span>
                    <span className="text-[10px] font-medium px-1.5 py-0.5 rounded bg-slate-100 border border-slate-200 text-slate-700">
                      {preflight.patchRepoMode === 'shared'
                        ? 'Shared Folder'
                        : 'Server Local Folder'}
                    </span>
                  </div>
                  {onChangeLocation && (
                    <button
                      type="button"
                      onClick={() => {
                        onChangeLocation();
                        onResolve('change-location');
                      }}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-blue-700 hover:underline"
                    >
                      <Settings2 className="w-3 h-3" />
                      <span>Change Folder</span>
                    </button>
                  )}
                </div>

                <div className="rounded-md border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-[11px] text-slate-900 break-all">
                  {preflight.resolvedPath}
                </div>

                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-600">
                  <span
                    className={`font-medium ${
                      preflight.writable ? 'text-emerald-700' : 'text-red-700'
                    }`}
                  >
                    {!preflight.writable
                      ? 'Folder not writable'
                      : preflight.exists
                        ? 'Folder ready & writable'
                        : 'Folder does not exist yet (will be created)'}
                  </span>
                  {preflight.organizeByUpdateFolders && (
                    <span>· Saves inside per-update subfolders</span>
                  )}
                  {preflight.patchRepoMode === 'shared' && preflight.sharedPatchFolderPath && (
                    <span className="font-mono text-slate-500">
                      · Share: {preflight.sharedPatchFolderPath}
                    </span>
                  )}
                </div>
              </section>

              {/* 2. Disk Space & Size Check */}
              <section
                className={`rounded-lg border p-3.5 space-y-2.5 ${
                  preflight.sufficientSpace && preflight.writable
                    ? 'border-emerald-200 bg-emerald-50/40'
                    : 'border-red-200 bg-red-50/60'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                    <HardDrive className="w-4 h-4 text-slate-700 shrink-0" />
                    <span>Available Disk Space Check</span>
                  </div>
                  {preflight.sufficientSpace && preflight.writable ? (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-100 text-emerald-800 border border-emerald-200">
                      <CheckCircle2 className="w-3 h-3" />
                      <span>Enough Space</span>
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-red-100 text-red-800 border border-red-200">
                      <AlertTriangle className="w-3 h-3" />
                      <span>Space / Path Blocked</span>
                    </span>
                  )}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <div className="rounded-md border border-slate-200 bg-white px-2.5 py-2">
                    <div className="text-[10px] font-medium text-slate-500 uppercase">
                      Available Free
                    </div>
                    <div
                      className={`font-mono font-semibold text-sm tabular-nums mt-0.5 ${
                        !preflight.sufficientSpace ? 'text-red-700' : 'text-slate-900'
                      }`}
                    >
                      {preflight.freeBytes !== null
                        ? formatByteSize(preflight.freeBytes)
                        : 'Unknown'}
                    </div>
                  </div>
                  <div className="rounded-md border border-slate-200 bg-white px-2.5 py-2">
                    <div className="text-[10px] font-medium text-slate-500 uppercase">
                      Est. Download
                    </div>
                    <div className="font-mono font-semibold text-sm tabular-nums text-slate-900 mt-0.5">
                      {preflight.estimatedBytes > 0
                        ? formatByteSize(preflight.estimatedBytes)
                        : preflight.pendingCount === 0
                          ? '0 B'
                          : 'Unknown'}
                    </div>
                  </div>
                  <div className="rounded-md border border-slate-200 bg-white px-2.5 py-2">
                    <div className="text-[10px] font-medium text-slate-500 uppercase">
                      After Download
                    </div>
                    <div className="font-mono font-semibold text-sm tabular-nums text-slate-700 mt-0.5">
                      {hasRemainingSpaceAfter !== null
                        ? `~${formatByteSize(hasRemainingSpaceAfter)}`
                        : preflight.freeBytes !== null
                          ? `≤${formatByteSize(preflight.freeBytes)}`
                          : '—'}
                    </div>
                  </div>
                </div>

                <div className="text-[11px] text-slate-700 flex flex-wrap items-center gap-x-2 gap-y-0.5">
                  <span>
                    <strong className="font-semibold">{preflight.pendingCount}</strong> package
                    {preflight.pendingCount === 1 ? '' : 's'} queued for download
                  </span>
                  {preflight.alreadyStagedCount > 0 && (
                    <span className="text-emerald-700">
                      · {preflight.alreadyStagedCount} already in folder
                    </span>
                  )}
                  {preflight.skippedLinuxCount > 0 && (
                    <span className="text-slate-500">
                      · {preflight.skippedLinuxCount} Linux item(s) skipped
                    </span>
                  )}
                  {preflight.unknownSizeCount > 0 && preflight.pendingCount > 0 && (
                    <span className="text-amber-800">
                      · {preflight.unknownSizeCount} size pending live verification (requires at
                      least {formatByteSize(preflight.recommendedReserveBytes)} free; actual file
                      size is enforced before saving)
                    </span>
                  )}
                </div>

                {preflight.largePackageAlert && (
                  <div className="rounded-md border border-amber-400 bg-amber-100/90 px-3 py-2 text-[11px] text-amber-950 flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
                    <div>
                      <div className="font-semibold">Large Download Alert (&gt; 1 GB)</div>
                      <p className="mt-0.5">{preflight.largePackageAlert}</p>
                    </div>
                  </div>
                )}

                {preflight.verificationWarning && (
                  <div className="rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-[11px] text-amber-950 flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
                    <span>{preflight.verificationWarning}</span>
                  </div>
                )}

                {preflight.warning && (
                  <div className="rounded-md border border-red-300 bg-red-100/80 px-3 py-2 text-[11px] text-red-950 flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 text-red-700 shrink-0 mt-0.5" />
                    <span>{preflight.warning}</span>
                  </div>
                )}
              </section>

              {/* 3. Full unfiltered package list */}
              {preflight.items.length > 0 && (
                <div className="rounded-lg border border-slate-200 bg-slate-50/60 overflow-hidden">
                  <div className="px-3 py-1.5 border-b border-slate-200 text-[11px] font-medium text-slate-600 flex items-center justify-between gap-2">
                    <span>
                      All Packages ({preflight.items.length})
                      {preflight.sizeVerifiedAt ? ' · Sizes verified' : ''}
                    </span>
                    <span>Size</span>
                  </div>
                  <ul className="divide-y divide-slate-200 max-h-72 overflow-y-auto bg-white">
                    {preflight.items.map((item) => {
                      const status = item.status ?? 'pending';
                      const isStaged = status === 'already-staged';
                      const isLinux = status === 'skipped-linux';
                      const sourceLabel =
                        item.sizeSource === 'verified-http'
                          ? 'Verified'
                          : item.sizeSource === 'catalog'
                            ? 'Catalog'
                            : item.sizeSource === 'staged'
                              ? 'On disk'
                              : item.sizeSource === 'wua-estimate'
                                ? 'Est.'
                                : '';
                      return (
                        <li
                          key={`${status}-${item.updateId}`}
                          className={`px-3 py-2 flex items-start justify-between gap-2 text-[11px] ${
                            item.isLargePackage && !isStaged && !isLinux
                              ? 'bg-amber-50/70'
                              : isStaged || isLinux
                                ? 'bg-slate-50/70'
                                : ''
                          }`}
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-mono font-semibold text-slate-900">
                                {item.externalId}
                              </span>
                              {isStaged && (
                                <span className="px-1.5 py-0.5 rounded text-[10px] font-medium bg-emerald-100 text-emerald-800 border border-emerald-200">
                                  Already in folder
                                </span>
                              )}
                              {isLinux && (
                                <span className="px-1.5 py-0.5 rounded text-[10px] font-medium bg-slate-200 text-slate-700">
                                  Linux (skipped)
                                </span>
                              )}
                              {item.isLargePackage && !isStaged && !isLinux && (
                                <span className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded text-[10px] font-semibold bg-amber-100 text-amber-900 border border-amber-300">
                                  <AlertTriangle className="w-2.5 h-2.5" />
                                  <span>&gt; 1 GB</span>
                                </span>
                              )}
                            </div>
                            <div className="text-slate-600 mt-0.5 break-words">{item.title}</div>
                            {item.suspiciousEstimate && item.rawEstimatedBytes ? (
                              <div className="text-[10px] text-amber-800 mt-0.5">
                                Windows Update reported {formatByteSize(item.rawEstimatedBytes)} (inflated metadata — ignored until verified)
                              </div>
                            ) : null}
                          </div>
                          <div className="text-right shrink-0">
                            <div
                              className={`font-mono tabular-nums font-medium ${
                                item.isLargePackage && !isStaged && !isLinux
                                  ? 'text-amber-900'
                                  : 'text-slate-800'
                              }`}
                            >
                              {item.estimatedBytes > 0
                                ? formatByteSize(item.estimatedBytes)
                                : 'Pending check'}
                            </div>
                            {sourceLabel && item.estimatedBytes > 0 && (
                              <div className="text-[10px] text-slate-500">{sourceLabel}</div>
                            )}
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                </div>
              )}
            </>
          ) : null}
        </div>

        {/* Footer */}
        <div className="px-4 py-2.5 sm:py-3 border-t border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void loadPreflight(request)}
            disabled={loading}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-100 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Re-check Space</span>
          </button>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onResolve('cancel')}
              className="px-3.5 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-100 font-medium"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={!canConfirm}
              onClick={() => onResolve('confirm')}
              className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-blue-700 text-white hover:bg-blue-800 font-medium disabled:opacity-45 disabled:cursor-not-allowed"
            >
              <HardDriveDownload className="w-3.5 h-3.5" />
              <span>Confirm &amp; Download</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
