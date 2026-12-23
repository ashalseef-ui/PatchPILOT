import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Plus,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useState } from 'react';
import type { DeploymentReadinessReport } from '../../../shared/types.ts';
import type { WorkspacePayload } from '../../api.ts';

export function DeploymentReadinessPanel({
  workspace,
  canOperate,
  busy,
  checkUpdateId,
  readinessReport,
  onCheckUpdateChange,
  onOpenSchedule,
  onCaptureBackups,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  busy: boolean;
  checkUpdateId: string;
  readinessReport: DeploymentReadinessReport | null;
  onCheckUpdateChange: (id: string) => void;
  onOpenSchedule: (updateId?: string) => void;
  onCaptureBackups: (assetIds: string[], kind: 'missing-gate' | 'network') => Promise<void>;
}) {
  const [checkOpen, setCheckOpen] = useState(false);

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
            <ShieldCheck className="w-4 h-4 text-blue-700" />
            <span>Deployments &amp; Readiness Check</span>
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Deploy verified updates directly to all eligible devices or choose specific devices.
            Checks prerequisites, backups, and storage availability before rollout.
          </p>
        </div>
        {canOperate && (
          <button
            onClick={() => onOpenSchedule()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 whitespace-nowrap self-start sm:self-auto"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Deploy Update</span>
          </button>
        )}
      </div>

      <div className="pt-2 border-t border-slate-100">
        <button
          type="button"
          onClick={() => setCheckOpen((v) => !v)}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 hover:text-slate-900"
        >
          <span>{checkOpen ? 'Hide readiness check' : 'Check deployment readiness'}</span>
          {checkOpen ? (
            <ChevronUp className="w-3.5 h-3.5 text-slate-500" />
          ) : (
            <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
          )}
        </button>
      </div>

      {checkOpen && (
        <div className="pt-2 border-t border-slate-100">
          <label className="block text-[11px] font-medium text-slate-600 mb-1">
            Verify Readiness For Update:
          </label>
          <select
            value={checkUpdateId}
            onChange={(e) => onCheckUpdateChange(e.target.value)}
            className="w-full max-w-xl text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
          >
            {workspace.updates.map((u) => (
              <option key={u.id} value={u.id}>
                {u.externalId} — {u.title}
              </option>
            ))}
          </select>
        </div>
      )}

      {checkOpen && readinessReport && (
        <div
          className={`rounded-lg border p-3.5 text-xs space-y-2 ${
            readinessReport.blocked
              ? 'border-red-200 bg-red-50/70 text-red-950'
              : 'border-slate-200 bg-slate-50 text-slate-800'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold">
              {readinessReport.blocked ? (
                <ShieldAlert className="w-4 h-4 text-red-700" />
              ) : (
                <CheckCircle2 className="w-4 h-4 text-emerald-700" />
              )}
              <span>
                Readiness: {readinessReport.eligibleAssetCount} eligible device(s) of{' '}
                {readinessReport.targetAssetCount}
                {readinessReport.blocked ? ' — Blockers Detected' : ' — Ready to Deploy'}
              </span>
            </div>
            {canOperate && !readinessReport.blocked && readinessReport.eligibleAssetCount > 0 && (
              <button
                onClick={() => onOpenSchedule(checkUpdateId)}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-blue-700 text-white font-medium hover:bg-blue-800"
              >
                <span>Deploy Now</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px]">
            <div>
              <span className="font-semibold">Pending prerequisites / upgrade paths:</span>{' '}
              {readinessReport.unsupportedUpgradePaths.length > 0
                ? readinessReport.unsupportedUpgradePaths.join('; ')
                : 'None'}
            </div>
            <div>
              <span className="font-semibold">Reboots required:</span>{' '}
              <span className="font-mono tabular-nums">{readinessReport.rebootRequiredCount}</span>{' '}
              device(s)
            </div>
            <div>
              <span className="font-semibold">Unreachable / failed devices:</span>{' '}
              {readinessReport.unreachableOrFailedAssets.length > 0
                ? readinessReport.unreachableOrFailedAssets
                    .map((x) => `${x.hostname} (${x.reason})`)
                    .join('; ')
                : 'None'}
            </div>
            <div>
              <span className="font-semibold">Missing config backups:</span>{' '}
              {readinessReport.missingBackupAssets.length > 0
                ? readinessReport.missingBackupAssets.map((b) => b.hostname).join(', ')
                : 'All required backups verified'}
            </div>
            {readinessReport.missingStagedRepoArtifact && (
              <div className="md:col-span-2 text-red-800">
                <span className="font-semibold">Central storage requirement:</span>{' '}
                {readinessReport.missingStagedRepoArtifact}
              </div>
            )}
          </div>

          {readinessReport.missingBackupAssets.length > 0 && canOperate && (
            <div className="pt-1">
              <button
                disabled={busy}
                onClick={() =>
                  onCaptureBackups(
                    readinessReport.missingBackupAssets.map((b) => b.assetId),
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
