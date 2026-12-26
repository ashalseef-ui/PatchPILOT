import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Loader2,
  Square,
  XCircle,
} from 'lucide-react';
import type { ActivityStatus, ActivityTask } from '../../../shared/types/index.ts';
import { formatActivityElapsed } from '../../utils/activityProgress.ts';

function ActivityStatusIcon({
  status,
  className = 'w-4 h-4 shrink-0',
}: {
  status: ActivityStatus;
  className?: string;
}) {
  if (status === 'running') return <Loader2 className={`${className} animate-spin text-blue-600`} />;
  if (status === 'completed') return <CheckCircle2 className={`${className} text-emerald-600`} />;
  if (status === 'warning') return <AlertTriangle className={`${className} text-amber-600`} />;
  return <XCircle className={`${className} text-red-600`} />;
}

export function WizardScanProgressCard({
  displayedTask,
  sweepingCidr,
  displayedPct,
  displayedCountText,
  nowMs,
  isScanning,
  stoppingScan,
  showSteps,
  onToggleSteps,
  onStopScan,
}: {
  displayedTask: ActivityTask | null;
  sweepingCidr: boolean;
  displayedPct: number | null;
  displayedCountText: string | null;
  nowMs: number;
  isScanning: boolean;
  stoppingScan: boolean;
  showSteps: boolean;
  onToggleSteps: () => void;
  onStopScan: () => void;
}) {
  const progressTone =
    displayedTask?.status === 'completed'
      ? 'border-emerald-200 bg-emerald-50/70'
      : displayedTask?.status === 'warning'
        ? 'border-amber-200 bg-amber-50/80'
        : displayedTask?.status === 'failed'
          ? 'border-red-200 bg-red-50/80'
          : 'border-blue-200 bg-blue-50/80';

  const progressFill =
    displayedTask?.status === 'completed'
      ? 'bg-emerald-600'
      : displayedTask?.status === 'warning'
        ? 'bg-amber-500'
        : displayedTask?.status === 'failed'
          ? 'bg-red-600'
          : 'bg-blue-600';

  return (
    <div
      role="status"
      aria-live="polite"
      className={`rounded-lg border p-3 space-y-2 ${displayedTask ? progressTone : 'border-blue-200 bg-blue-50/80'}`}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-start gap-2.5 min-w-0">
          {displayedTask ? (
            <ActivityStatusIcon status={displayedTask.status} className="w-4 h-4 mt-0.5 shrink-0" />
          ) : (
            <Loader2 className="w-4 h-4 mt-0.5 shrink-0 animate-spin text-blue-600" />
          )}
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
              <span className="font-semibold text-slate-900">
                {displayedTask?.title ??
                  (sweepingCidr
                    ? 'CIDR Discovery & Full Inventory'
                    : 'Adding & Scanning Manual Device')}
              </span>
              {displayedTask?.targetLabel && (
                <span className="font-mono text-[11px] text-slate-600 truncate max-w-[240px]">
                  {displayedTask.targetLabel}
                </span>
              )}
            </div>
            <p className="text-[11px] text-slate-700 mt-0.5 break-words">
              {displayedTask?.currentStep ?? 'Preparing scan…'}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5 shrink-0">
          <div className="text-right tabular-nums">
            {displayedPct !== null && (
              <div className="font-mono text-sm font-bold text-slate-900 leading-none">
                {displayedPct}%
              </div>
            )}
            <div className="font-mono text-[10px] text-slate-600 mt-0.5">
              {displayedCountText ? `${displayedCountText} · ` : ''}
              {displayedTask
                ? formatActivityElapsed(displayedTask.startedAt, displayedTask.finishedAt, nowMs)
                : '0s'}
            </div>
          </div>
          {isScanning && (
            <button
              type="button"
              disabled={stoppingScan}
              onClick={onStopScan}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-red-300 bg-white text-[11px] font-semibold text-red-700 hover:bg-red-50 disabled:opacity-60 whitespace-nowrap"
            >
              <Square className="w-2.5 h-2.5 fill-current" />
              <span>{stoppingScan ? 'Stopping…' : 'Stop'}</span>
            </button>
          )}
        </div>
      </div>

      <div className="h-2 w-full rounded-full bg-white/90 border border-slate-200/80 overflow-hidden">
        {displayedPct !== null ? (
          <div
            className={`h-full transition-all duration-300 ${displayedTask ? progressFill : 'bg-blue-600'}`}
            style={{ width: `${Math.max(displayedTask?.status === 'running' ? 3 : 0, displayedPct)}%` }}
          />
        ) : (
          <div className="h-full w-2/5 bg-blue-600 animate-pulse rounded-full" />
        )}
      </div>

      {displayedTask && displayedTask.steps.length > 0 && (
        <div className="pt-0.5">
          <button
            type="button"
            onClick={onToggleSteps}
            className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-700 hover:text-slate-900"
          >
            <span>
              {showSteps ? 'Hide' : 'Show'} steps ({displayedTask.steps.length})
            </span>
            {showSteps ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
          </button>
          {showSteps && (
            <div className="mt-2 rounded border border-slate-200/80 bg-white divide-y divide-slate-100 max-h-40 overflow-y-auto">
              {displayedTask.steps.map((step) => (
                <div key={step.id} className="px-2.5 py-1.5 flex items-start gap-2 text-[11px]">
                  <ActivityStatusIcon status={step.status} className="w-3.5 h-3.5 mt-0.5 shrink-0" />
                  <div className="min-w-0 flex-1">
                    <div className="font-medium text-slate-800">{step.label}</div>
                    {step.detail && (
                      <div className="text-[10px] text-slate-600 break-words">{step.detail}</div>
                    )}
                  </div>
                  <span className="font-mono text-[10px] text-slate-400 tabular-nums whitespace-nowrap">
                    {formatActivityElapsed(step.startedAt, step.finishedAt, nowMs)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
