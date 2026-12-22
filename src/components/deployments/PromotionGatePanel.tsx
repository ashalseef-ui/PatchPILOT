import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  GitBranch,
  Plus,
  ShieldAlert,
} from 'lucide-react';
import { useState } from 'react';
import type { PromotionGateReport } from '../../../shared/types.ts';
import type { WorkspacePayload } from '../../api.ts';

export function PromotionGatePanel({
  workspace,
  canOperate,
  busy,
  promoUpdateId,
  fromRingId,
  toRingId,
  gateReport,
  onPromoUpdateChange,
  onFromRingChange,
  onToRingChange,
  onOpenSchedule,
  onCaptureBackups,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  busy: boolean;
  promoUpdateId: string;
  fromRingId: string;
  toRingId: string;
  gateReport: PromotionGateReport | null;
  onPromoUpdateChange: (id: string) => void;
  onFromRingChange: (id: string) => void;
  onToRingChange: (id: string) => void;
  onOpenSchedule: (ringId?: string, updateId?: string) => void;
  onCaptureBackups: (assetIds: string[], kind: 'missing-gate' | 'network') => Promise<void>;
}) {
  const [gateOpen, setGateOpen] = useState(false);

  const missingBackupNetworkAssets = workspace.assets.filter(
    (a) =>
      ['Network Switch', 'Firewall', 'Router', 'Storage Array'].includes(a.assetType) &&
      !workspace.configurationBackups.some((b) => b.assetId === a.id && b.status === 'Verified')
  );

  return (
    <section className="rounded-lg border border-slate-200 bg-white p-3 space-y-2.5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <GitBranch className="w-4 h-4 text-blue-700" />
            <span>Deployment Rings &amp; Pre-Promotion Gate Check</span>
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Test → Pilot → Broad → All. Evaluates prerequisites, upgrade paths, backups, and
            previous ring health before promotion.
          </p>
        </div>
        {canOperate && (
          <button
            onClick={() => onOpenSchedule()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 whitespace-nowrap self-start sm:self-auto"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Schedule Deployment</span>
          </button>
        )}
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        {workspace.rings.map((ring) => {
          const count = workspace.assets.filter((a) => a.ringId === ring.id).length;
          return (
            <div
              key={ring.id}
              className="rounded-lg border border-slate-200 bg-slate-50/70 p-3 text-xs flex flex-col justify-between"
            >
              <div>
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-900">
                    {ring.order}. {ring.name}
                  </span>
                  <span className="font-mono text-slate-700 tabular-nums">{count} assets</span>
                </div>
                <p className="text-[11px] text-slate-500 mt-1">{ring.criteriaSummary}</p>
              </div>
              {canOperate && (
                <button
                  type="button"
                  onClick={() => onOpenSchedule(ring.id)}
                  className="mt-2.5 inline-flex items-center justify-center gap-1 w-full px-2 py-1 text-[11px] font-medium rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 transition-colors"
                >
                  <Plus className="w-3 h-3 text-blue-700" />
                  <span>Deploy to {ring.name}</span>
                </button>
              )}
            </div>
          );
        })}
      </div>

      <div className="pt-2 border-t border-slate-100">
        <button
          type="button"
          onClick={() => setGateOpen((v) => !v)}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 hover:text-slate-900"
        >
          <span>{gateOpen ? 'Hide pre-promotion gate check' : 'Check pre-promotion gate'}</span>
          {gateOpen ? (
            <ChevronUp className="w-3.5 h-3.5 text-slate-500" />
          ) : (
            <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
          )}
        </button>
      </div>

      {gateOpen && (
      <div className="grid grid-cols-1 md:grid-cols-4 gap-2.5 pt-2 border-t border-slate-100">
        <div className="md:col-span-2">
          <label className="block text-[11px] font-medium text-slate-600 mb-1">
            Verify Promotion Readiness For:
          </label>
          <select
            value={promoUpdateId}
            onChange={(e) => onPromoUpdateChange(e.target.value)}
            className="w-full text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
          >
            {workspace.updates.map((u) => (
              <option key={u.id} value={u.id}>
                {u.externalId} — {u.title}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label className="block text-[11px] font-medium text-slate-600 mb-1">From Ring</label>
          <select
            value={fromRingId}
            onChange={(e) => onFromRingChange(e.target.value)}
            className="w-full text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
          >
            {workspace.rings.map((r) => (
              <option key={r.id} value={r.id}>
                {r.name}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label className="block text-[11px] font-medium text-slate-600 mb-1">Promote To Ring</label>
          <select
            value={toRingId}
            onChange={(e) => onToRingChange(e.target.value)}
            className="w-full text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
          >
            {workspace.rings.map((r) => (
              <option key={r.id} value={r.id}>
                {r.name}
              </option>
            ))}
          </select>
        </div>
      </div>
      )}

      {gateOpen && gateReport && (
        <div
          className={`rounded-lg border p-3.5 text-xs space-y-2 ${
            gateReport.blocked
              ? 'border-red-200 bg-red-50/70 text-red-950'
              : 'border-slate-200 bg-slate-50 text-slate-800'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold">
              {gateReport.blocked ? (
                <ShieldAlert className="w-4 h-4 text-red-700" />
              ) : (
                <CheckCircle2 className="w-4 h-4 text-emerald-700" />
              )}
              <span>
                Promotion Gate: {gateReport.eligibleAssetCount} eligible target(s) in target ring
                {gateReport.blocked ? ' — Hard Blockers Detected' : ' — Ready to Schedule'}
              </span>
            </div>
            {canOperate && !gateReport.blocked && gateReport.eligibleAssetCount > 0 && (
              <button
                onClick={() => onOpenSchedule(toRingId, promoUpdateId)}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-blue-700 text-white font-medium hover:bg-blue-800"
              >
                <span>Promote to Ring</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px]">
            <div>
              <span className="font-semibold">Pending prerequisites / upgrade paths:</span>{' '}
              {gateReport.unsupportedUpgradePaths.length > 0
                ? gateReport.unsupportedUpgradePaths.join('; ')
                : 'None'}
            </div>
            <div>
              <span className="font-semibold">Reboots required:</span>{' '}
              <span className="font-mono tabular-nums">{gateReport.rebootRequiredCount}</span>{' '}
              target(s)
            </div>
            <div>
              <span className="font-semibold">Unreachable / failed assets:</span>{' '}
              {gateReport.unreachableOrFailedAssets.length > 0
                ? gateReport.unreachableOrFailedAssets
                    .map((x) => `${x.hostname} (${x.reason})`)
                    .join('; ')
                : 'None'}
            </div>
            <div>
              <span className="font-semibold">Missing config backups:</span>{' '}
              {gateReport.missingBackupAssets.length > 0
                ? gateReport.missingBackupAssets.map((b) => b.hostname).join(', ')
                : 'All required backups verified'}
            </div>
            {gateReport.missingStagedRepoArtifact && (
              <div className="md:col-span-2 text-red-800">
                <span className="font-semibold">Central repository gate:</span>{' '}
                {gateReport.missingStagedRepoArtifact}
              </div>
            )}
          </div>

          {gateReport.missingBackupAssets.length > 0 && canOperate && (
            <div className="pt-1">
              <button
                disabled={busy}
                onClick={() =>
                  onCaptureBackups(
                    gateReport.missingBackupAssets.map((b) => b.assetId),
                    'missing-gate'
                  )
                }
                className="px-3 py-1.5 rounded border border-amber-300 bg-amber-50 text-amber-900 font-medium hover:bg-amber-100"
              >
                Capture Missing Pre-Change Backups Now
              </button>
            </div>
          )}
        </div>
      )}

      {missingBackupNetworkAssets.length > 0 && canOperate && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-950">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0" />
            <span>
              {missingBackupNetworkAssets.length} network/storage asset(s) lack a recent verified
              configuration backup (e.g.,{' '}
              <span className="font-mono">
                {missingBackupNetworkAssets
                  .slice(0, 3)
                  .map((a) => a.hostname)
                  .join(', ')}
              </span>
              ).
            </span>
          </div>
          <button
            disabled={busy}
            onClick={() =>
              onCaptureBackups(
                missingBackupNetworkAssets.map((a) => a.id),
                'network'
              )
            }
            className="px-2.5 py-1 rounded bg-amber-700 text-white font-medium hover:bg-amber-800 whitespace-nowrap"
          >
            Backup All Missing
          </button>
        </div>
      )}
    </section>
  );
}
