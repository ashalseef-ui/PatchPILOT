import { Square } from 'lucide-react';
import type { PatchDownloadProgressState } from '../../hooks/usePatchDownloadProgress.ts';

export function PatchDownloadProgressBar({
  precheckingExisting = false,
  progress,
  className = '',
}: {
  precheckingExisting?: boolean;
  progress?: PatchDownloadProgressState;
  className?: string;
}) {
  const pct = precheckingExisting ? 15 : Math.max(5, progress?.progressPct ?? 10);
  const countText =
    !precheckingExisting && progress && progress.totalCount > 0
      ? ` · ${progress.completedCount}/${progress.totalCount}`
      : '';

  return (
    <div className={`px-3 py-2 bg-blue-50/90 space-y-1.5 ${className}`}>
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
        <span className="font-medium text-blue-950 truncate">
          {precheckingExisting
            ? 'Checking local repository for existing files…'
            : progress?.statusText || 'Downloading updates to local storage…'}
        </span>
        <div className="flex items-center gap-2 shrink-0">
          <span className="font-mono font-semibold text-blue-900 tabular-nums">
            {precheckingExisting ? 'Pre-check…' : `${progress?.progressPct ?? 0}%${countText}`}
          </span>
          {!precheckingExisting && progress?.task?.status === 'running' && (
            <button
              type="button"
              disabled={progress.stopping}
              onClick={() => void progress.requestStop()}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-red-300 bg-white text-[10px] font-semibold text-red-700 hover:bg-red-50 disabled:opacity-50"
            >
              <Square className="w-2.5 h-2.5 fill-current" />
              <span>{progress.stopping ? 'Stopping…' : 'Stop'}</span>
            </button>
          )}
        </div>
      </div>
      <div className="h-1.5 w-full rounded-full bg-blue-200/80 overflow-hidden">
        <div
          className="h-full bg-blue-700 transition-all duration-300"
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  );
}
