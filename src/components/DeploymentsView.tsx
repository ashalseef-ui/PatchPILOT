import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  GitBranch,
  Play,
  Plus,
  ShieldAlert,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { validateMaintenanceWindowEligibility } from '../../shared/maintenance.ts';
import type { Deployment, PromotionGateReport } from '../../shared/types.ts';
import type { WorkspacePayload } from '../api.ts';
import { api } from '../api.ts';
import { formatShortDate, StatusBadge } from './StatusBadge.tsx';

export function DeploymentsView({
  workspace,
  canOperate,
  isAdmin,
  preselectedUpdateId,
  onSelectDeployment,
  onCreateDeployment,
  onRefresh,
  onNotify,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  isAdmin: boolean;
  preselectedUpdateId?: string | null;
  onSelectDeployment: (dep: Deployment) => void;
  onCreateDeployment: (payload: {
    name?: string;
    updateId: string;
    ringId: string;
    maintenanceWindowId?: string | null;
    outsideWindowOverride?: boolean;
    overrideReason?: string;
    rollbackPlan?: string;
  }) => Promise<void>;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}) {
  const [promoUpdateId, setPromoUpdateId] = useState(
    preselectedUpdateId || workspace.updates[0]?.id || ''
  );
  const [fromRingId, setFromRingId] = useState('ring-pilot');
  const [toRingId, setToRingId] = useState('ring-broad');
  const [gateReport, setGateReport] = useState<PromotionGateReport | null>(null);

  const [showSchedule, setShowSchedule] = useState(Boolean(preselectedUpdateId));
  const [schedUpdateId, setSchedUpdateId] = useState(
    preselectedUpdateId || workspace.updates[0]?.id || ''
  );
  const [schedRingId, setSchedRingId] = useState('ring-pilot');
  const [schedWindowId, setSchedWindowId] = useState(workspace.maintenanceWindows[0]?.id || '');
  const [outsideOverride, setOutsideOverride] = useState(false);
  const [overrideReason, setOverrideReason] = useState('');
  const [rollbackPlan, setRollbackPlan] = useState('');
  const [depStatusFilter, setDepStatusFilter] = useState('ALL');
  const [busy, setBusy] = useState(false);

  const selectedWindow = workspace.maintenanceWindows.find((m) => m.id === schedWindowId);
  const selectedWindowCheck = selectedWindow
    ? validateMaintenanceWindowEligibility(selectedWindow, outsideOverride, undefined, {
        checkTimeWindow: false,
      })
    : null;
  const selectedWindowBlockedReason =
    !outsideOverride && selectedWindowCheck && !selectedWindowCheck.valid
      ? selectedWindowCheck.reason || `Maintenance window "${selectedWindow?.name}" is ineligible.`
      : null;
  const selectedWindowSlotNotice =
    !outsideOverride &&
    selectedWindowCheck &&
    selectedWindowCheck.valid &&
    !selectedWindowCheck.inActiveSlot
      ? selectedWindowCheck.slotNotice || null
      : null;

  const schedRing = workspace.rings.find((r) => r.id === schedRingId);
  const schedPriorRingFailures = (() => {
    if (!schedUpdateId || !schedRing) return [];
    const earlierRings = workspace.rings
      .filter((r) => r.order < schedRing.order)
      .sort((a, b) => a.order - b.order);
    const failures: Array<{ hostname: string; ringName: string; status: string }> = [];
    const seen = new Set<string>();
    for (const pr of earlierRings) {
      const priorDeps = new Set(
        workspace.deployments
          .filter((d) => d.updateId === schedUpdateId && d.ringId === pr.id)
          .map((d) => d.id)
      );
      for (const a of workspace.assets.filter((x) => x.ringId === pr.id)) {
        if (seen.has(a.id)) continue;
        const au = workspace.assetUpdates.find(
          (x) => x.assetId === a.id && x.updateId === schedUpdateId
        );
        if (
          au &&
          (au.status === 'Failed' || au.status === 'Rolled back' || au.status === 'Verification pending')
        ) {
          seen.add(a.id);
          failures.push({ hostname: a.hostname, ringName: pr.name, status: au.status });
          continue;
        }
        if (au?.status !== 'Compliant') {
          const badTarget = workspace.deploymentTargets.find(
            (t) =>
              priorDeps.has(t.deploymentId) &&
              t.assetId === a.id &&
              (t.status === 'Failed' || t.status === 'Rolled Back')
          );
          if (badTarget) {
            seen.add(a.id);
            failures.push({ hostname: a.hostname, ringName: pr.name, status: badTarget.status });
          }
        }
      }
    }
    return failures;
  })();
  const priorRingBlockedReason =
    !outsideOverride && schedPriorRingFailures.length > 0
      ? `Prior ring failure gate: ${schedPriorRingFailures
          .slice(0, 4)
          .map((f) => `${f.hostname} in ${f.ringName} (${f.status})`)
          .join(', ')}${schedPriorRingFailures.length > 4 ? ` (+${schedPriorRingFailures.length - 4} more)` : ''}. Remediate prior ring or use an Administrator override.`
      : null;

  const filteredDeployments = workspace.deployments.filter(
    (d) => depStatusFilter === 'ALL' || d.status === depStatusFilter
  );

  useEffect(() => {
    if (preselectedUpdateId) {
      setSchedUpdateId(preselectedUpdateId);
      setPromoUpdateId(preselectedUpdateId);
      setShowSchedule(true);
    }
  }, [preselectedUpdateId]);

  useEffect(() => {
    if (!promoUpdateId && workspace.updates[0]?.id) {
      setPromoUpdateId(workspace.updates[0].id);
    }
    if (!schedUpdateId && workspace.updates[0]?.id) {
      setSchedUpdateId(workspace.updates[0].id);
    }
  }, [workspace.updates, promoUpdateId, schedUpdateId]);

  useEffect(() => {
    if (!promoUpdateId) {
      setGateReport(null);
      return;
    }
    let active = true;
    api
      .checkPromotionGate(promoUpdateId, fromRingId, toRingId)
      .then((res) => {
        if (active) setGateReport(res);
      })
      .catch(() => {
        if (active) setGateReport(null);
      });
    return () => {
      active = false;
    };
  }, [
    promoUpdateId,
    fromRingId,
    toRingId,
    workspace.assets,
    workspace.configurationBackups,
    workspace.assetUpdates,
    workspace.deployments,
    workspace.stagedPatches,
  ]);

  const missingBackupNetworkAssets = workspace.assets.filter(
    (a) =>
      ['Network Switch', 'Firewall', 'Router', 'Storage Array'].includes(a.assetType) &&
      !workspace.configurationBackups.some((b) => b.assetId === a.id && b.status === 'Verified')
  );

  return (
    <div className="space-y-6">
      {/* Deployment Rings & Promotion Gate Evaluator */}
      <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-4">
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
              onClick={() => setShowSchedule(true)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 whitespace-nowrap self-start sm:self-auto"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Schedule Deployment</span>
            </button>
          )}
        </div>

        {/* Ring Summary Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          {workspace.rings.map((ring) => {
            const count = workspace.assets.filter((a) => a.ringId === ring.id).length;
            return (
              <div
                key={ring.id}
                className="rounded-lg border border-slate-200 bg-slate-50/70 p-3 text-xs"
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-900">
                    {ring.order}. {ring.name}
                  </span>
                  <span className="font-mono text-slate-700 tabular-nums">{count} assets</span>
                </div>
                <p className="text-[11px] text-slate-500 mt-1">{ring.criteriaSummary}</p>
              </div>
            );
          })}
        </div>

        {/* Gate Evaluation Controls */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-2.5 pt-2 border-t border-slate-200">
          <div className="md:col-span-2">
            <label className="block text-[11px] font-medium text-slate-600 mb-1">
              Update / Firmware to Promote
            </label>
            <select
              value={promoUpdateId}
              onChange={(e) => setPromoUpdateId(e.target.value)}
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
              onChange={(e) => setFromRingId(e.target.value)}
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
            <label className="block text-[11px] font-medium text-slate-600 mb-1">Promote To</label>
            <select
              value={toRingId}
              onChange={(e) => setToRingId(e.target.value)}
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

        {/* Gate Evaluation Output */}
        {gateReport && (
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
                  onClick={() => {
                    setSchedUpdateId(promoUpdateId);
                    setSchedRingId(toRingId);
                    setShowSchedule(true);
                  }}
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
                  onClick={async () => {
                    setBusy(true);
                    try {
                      const res = await api.captureBackups(
                        gateReport.missingBackupAssets.map((b) => b.assetId)
                      );
                      await onRefresh();
                      onNotify(
                        res.errors.length > 0
                          ? `Captured ${res.created.length} backup(s); ${res.errors.length} failed (${res.errors[0]}).`
                          : `Captured ${res.created.length} verified pre-change configuration backup(s).`,
                        res.created.length === 0 && res.errors.length > 0
                      );
                    } catch (err) {
                      onNotify(err instanceof Error ? err.message : 'Backup failed', true);
                    } finally {
                      setBusy(false);
                    }
                  }}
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
              onClick={async () => {
                setBusy(true);
                try {
                  const res = await api.captureBackups(missingBackupNetworkAssets.map((a) => a.id));
                  await onRefresh();
                  onNotify(
                    res.errors.length > 0
                      ? `Captured ${res.created.length} backup(s); ${res.errors.length} failed (${res.errors[0]}).`
                      : `Captured ${res.created.length} verified configuration backup(s).`,
                    res.created.length === 0 && res.errors.length > 0
                  );
                } catch (err) {
                  onNotify(err instanceof Error ? err.message : 'Backup capture failed', true);
                } finally {
                  setBusy(false);
                }
              }}
              className="px-2.5 py-1 rounded bg-amber-700 text-white font-medium hover:bg-amber-800 whitespace-nowrap"
            >
              Backup All Missing
            </button>
          </div>
        )}
      </section>

      {/* Deployment Execution Jobs */}
      <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">
              Deployment Jobs ({filteredDeployments.length})
            </h3>
            <span className="text-xs text-slate-500">
              Inspect target logs, dispatch live execution, verify reboots, or roll back
            </span>
          </div>
          <select
            aria-label="Filter deployments by status"
            value={depStatusFilter}
            onChange={(e) => setDepStatusFilter(e.target.value)}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 self-start sm:self-auto"
          >
            <option value="ALL">All Statuses ({workspace.deployments.length})</option>
            <option value="Queued">Queued</option>
            <option value="Running">Running</option>
            <option value="Paused">Paused</option>
            <option value="Completed">Completed</option>
            <option value="Partially Completed">Partially Completed</option>
            <option value="Failed">Failed</option>
            <option value="Cancelled">Cancelled</option>
          </select>
        </div>

        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th className="px-3 py-2.5 font-medium">Deployment</th>
                <th className="px-3 py-2.5 font-medium">Update &amp; Ring</th>
                <th className="px-3 py-2.5 font-medium">Status</th>
                <th className="px-3 py-2.5 font-medium">Results</th>
                <th className="px-3 py-2.5 font-medium">Requester &amp; Created</th>
                <th className="px-3 py-2.5 font-medium text-right">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filteredDeployments.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-500 space-y-2">
                    <div>No deployment jobs match this status.</div>
                    {depStatusFilter !== 'ALL' && (
                      <button
                        onClick={() => setDepStatusFilter('ALL')}
                        className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                      >
                        Show All Jobs
                      </button>
                    )}
                  </td>
                </tr>
              ) : (
                filteredDeployments.map((dep) => {
                  const upd = workspace.updates.find((u) => u.id === dep.updateId);
                  const ring = workspace.rings.find((r) => r.id === dep.ringId);
                return (
                  <tr key={dep.id} className="hover:bg-slate-50">
                    <td className="px-3 py-2.5">
                      <button
                        onClick={() => onSelectDeployment(dep)}
                        className="font-semibold text-blue-700 hover:underline text-left"
                      >
                        {dep.name}
                      </button>
                      <div className="flex items-center gap-1.5 mt-0.5">
                        <span className="font-mono text-[11px] text-slate-500">
                          {dep.adapterMode}
                        </span>
                        {dep.outsideWindowOverride && (
                          <StatusBadge label="Window Override" toneOverride="warning" compact />
                        )}
                      </div>
                    </td>
                    <td className="px-3 py-2.5">
                      <div className="font-mono text-slate-900">{upd?.externalId}</div>
                      <div className="text-[11px] text-slate-500">{ring?.name} Ring</div>
                    </td>
                    <td className="px-3 py-2.5">
                      <StatusBadge label={dep.status} compact />
                      {dep.pausedReason && (
                        <div className="text-[11px] text-slate-600 max-w-xs truncate mt-0.5">
                          {dep.pausedReason}
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-2.5 font-mono tabular-nums text-slate-800">
                      <span className="text-emerald-700">{dep.successCount} ok</span> ·{' '}
                      <span className={dep.failureCount > 0 ? 'text-red-700 font-semibold' : ''}>
                        {dep.failureCount} fail
                      </span>
                    </td>
                    <td className="px-3 py-2.5 text-slate-600 tabular-nums">
                      <div>{dep.requestedByName}</div>
                      <div className="text-[11px] text-slate-500">
                        {formatShortDate(dep.createdAt)}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 text-right">
                      <button
                        onClick={() => onSelectDeployment(dep)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 text-slate-700 hover:bg-slate-100"
                      >
                        <Play className="w-3 h-3" />
                        <span>Manage</span>
                      </button>
                    </td>
                  </tr>
                );
              })
              )}
            </tbody>
          </table>
        </div>

        <div className="md:hidden divide-y divide-slate-200">
          {filteredDeployments.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500 space-y-2">
              <div>No deployment jobs match this status.</div>
              {depStatusFilter !== 'ALL' && (
                <button
                  onClick={() => setDepStatusFilter('ALL')}
                  className="px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 font-medium"
                >
                  Show All Jobs
                </button>
              )}
            </div>
          ) : (
            filteredDeployments.map((dep) => (
              <button
                key={dep.id}
                onClick={() => onSelectDeployment(dep)}
                className="w-full text-left p-3.5 space-y-1.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-blue-700">{dep.name}</span>
                  <StatusBadge label={dep.status} compact />
                </div>
                <div className="text-[11px] text-slate-600 font-mono tabular-nums">
                  {dep.successCount} ok · {dep.failureCount} fail · {dep.adapterMode}
                </div>
                {dep.pausedReason && (
                  <p className="text-[11px] text-slate-600">{dep.pausedReason}</p>
                )}
              </button>
            ))
          )}
        </div>
      </section>

      {/* Schedule Deployment Modal */}
      {showSchedule && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) setShowSchedule(false);
          }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-lg rounded-lg bg-white border border-slate-200 p-5 space-y-4 shadow-xl">
            <h3 className="text-base font-semibold text-slate-900">Schedule Deployment Wave</h3>
            <div className="space-y-3 text-xs">
              <div>
                <label className="block font-medium text-slate-700 mb-1">Update / Firmware</label>
                <select
                  value={schedUpdateId}
                  onChange={(e) => setSchedUpdateId(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-2.5 py-2"
                >
                  {workspace.updates.map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.externalId} — {u.title} ({u.severity})
                    </option>
                  ))}
                </select>
                {(() => {
                  const staged = workspace.stagedPatches.find(
                    (s) => s.updateId === schedUpdateId && s.verified
                  );
                  if (!schedUpdateId) return null;
                  if (staged) {
                    return (
                      <div className="mt-2 rounded border border-emerald-200 bg-emerald-50 px-3 py-2 text-emerald-900 space-y-0.5">
                        <div className="font-semibold">
                          Staged in Central Local Repository ({staged.filename})
                        </div>
                        <div className="font-mono text-[11px] text-emerald-800">
                          SHA-256 {staged.sha256.slice(0, 16)}… · Devices pull from central cache
                          instead of downloading individually over WAN
                        </div>
                      </div>
                    );
                  }
                  return (
                    <div className="mt-2 rounded border border-slate-200 bg-slate-50 px-3 py-2 text-slate-700 space-y-0.5">
                      <div className="font-medium">
                        Not yet staged in{' '}
                        <span className="font-mono">{workspace.resolvedPatchRepoPath}</span>
                      </div>
                      <div className="text-[11px] text-slate-500">
                        Stage the installer under Updates → Local Patch Storage to avoid per-device
                        WAN downloads.
                      </div>
                    </div>
                  );
                })()}
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <div>
                  <label className="block font-medium text-slate-700 mb-1">Target Ring</label>
                  <select
                    value={schedRingId}
                    onChange={(e) => setSchedRingId(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-2.5 py-2"
                  >
                    {workspace.rings.map((r) => (
                      <option key={r.id} value={r.id}>
                        {r.name} Ring
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block font-medium text-slate-700 mb-1">
                    Maintenance Window
                  </label>
                  <select
                    value={schedWindowId}
                    onChange={(e) => setSchedWindowId(e.target.value)}
                    disabled={outsideOverride}
                    className="w-full rounded-lg border border-slate-300 px-2.5 py-2 disabled:bg-slate-100"
                  >
                    <option value="">Immediate upon approval</option>
                    {workspace.maintenanceWindows.map((mw) => {
                      const winStatus = validateMaintenanceWindowEligibility(mw, false, undefined, {
                        checkTimeWindow: false,
                      });
                      const tags: string[] = [];
                      if (!mw.active) tags.push('Paused');
                      if (mw.blackoutDates.includes(winStatus.localDate)) tags.push('Blackout');
                      else if (mw.active && !winStatus.inActiveSlot) tags.push('Scheduled Slot');
                      return (
                        <option key={mw.id} value={mw.id}>
                          {mw.name}
                          {tags.length > 0 ? ` (${tags.join(', ')})` : ''}
                        </option>
                      );
                    })}
                  </select>
                </div>
              </div>

              {selectedWindowBlockedReason && (
                <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-red-900">
                  {selectedWindowBlockedReason}
                </div>
              )}

              {selectedWindowSlotNotice && (
                <div className="rounded border border-amber-200 bg-amber-50 px-3 py-2 text-amber-900">
                  {selectedWindowSlotNotice}
                </div>
              )}

              {priorRingBlockedReason && (
                <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-red-900">
                  {priorRingBlockedReason}
                </div>
              )}

              {isAdmin && (
                <div className="rounded border border-amber-200 bg-amber-50 p-3 space-y-2">
                  <label className="flex items-center gap-2 font-medium text-amber-950">
                    <input
                      type="checkbox"
                      checked={outsideOverride}
                      onChange={(e) => setOutsideOverride(e.target.checked)}
                    />
                    <span>Administrator Outside-Window Emergency Override</span>
                  </label>
                  {outsideOverride && (
                    <input
                      value={overrideReason}
                      onChange={(e) => setOverrideReason(e.target.value)}
                      placeholder="Mandatory audit reason (e.g. Emergency KEV remediation)"
                      className="w-full rounded border border-amber-300 bg-white px-2.5 py-1.5"
                    />
                  )}
                </div>
              )}

              <div>
                <label className="block font-medium text-slate-700 mb-1">Rollback Plan</label>
                <textarea
                  rows={2}
                  value={rollbackPlan}
                  onChange={(e) => setRollbackPlan(e.target.value)}
                  placeholder="Optional custom rollback procedure (defaults to adapter standard rollback)"
                  className="w-full rounded-lg border border-slate-300 p-2.5"
                />
              </div>
            </div>

            <div className="flex justify-end gap-2">
              <button
                onClick={() => setShowSchedule(false)}
                className="px-3.5 py-2 text-xs rounded-lg border border-slate-300 text-slate-700"
              >
                Cancel
              </button>
              <button
                disabled={
                  busy ||
                  !schedUpdateId ||
                  Boolean(selectedWindowBlockedReason) ||
                  Boolean(priorRingBlockedReason) ||
                  (outsideOverride && !overrideReason.trim())
                }
                onClick={async () => {
                  setBusy(true);
                  try {
                    await onCreateDeployment({
                      updateId: schedUpdateId,
                      ringId: schedRingId,
                      maintenanceWindowId: outsideOverride ? null : schedWindowId,
                      outsideWindowOverride: outsideOverride,
                      overrideReason: outsideOverride ? overrideReason.trim() : undefined,
                      rollbackPlan: rollbackPlan || undefined,
                    });
                    setShowSchedule(false);
                  } finally {
                    setBusy(false);
                  }
                }}
                className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45"
              >
                Submit for Approval &amp; Queue
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
