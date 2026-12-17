import { CalendarClock, CheckCircle2, Plus, ShieldCheck, XCircle } from 'lucide-react';
import React, { useState } from 'react';
import type { Deployment, MaintenanceWindow } from '../../shared/types.ts';
import type { WorkspacePayload } from '../api.ts';
import { formatShortDate, StatusBadge } from './StatusBadge.tsx';

export function ApprovalsView({
  workspace,
  canApprove,
  onDecide,
  onSelectDeployment,
}: {
  workspace: WorkspacePayload;
  canApprove: boolean;
  onDecide: (approvalId: string, decision: 'Approved' | 'Rejected', comment: string) => Promise<void>;
  onSelectDeployment: (dep: Deployment) => void;
}) {
  const [comments, setComments] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-slate-200 bg-white p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-blue-700" />
            <span>Change Approvals &amp; Dual-Signoff Queue</span>
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Critical updates and production network/storage firmware require 2 independent
            approvers. Requesters cannot approve their own high-risk changes.
          </p>
        </div>
        <div className="text-xs font-mono text-slate-700 tabular-nums">
          Pending: {workspace.approvals.filter((a) => a.status === 'Pending').length} · Total:{' '}
          {workspace.approvals.length}
        </div>
      </div>

      <div className="space-y-3">
        {workspace.approvals.map((apr) => {
          const dep = workspace.deployments.find((d) => d.id === apr.deploymentId);
          const upd = workspace.updates.find((u) => u.id === apr.updateId);
          const isRequester = apr.requestedByUserId === workspace.currentUser.id;
          const alreadyDecided = apr.decisions.some(
            (d) => d.approverUserId === workspace.currentUser.id
          );
          const selfBlocked = isRequester && apr.riskLevel !== 'Standard';

          return (
            <div
              key={apr.id}
              className="rounded-lg border border-slate-200 bg-white p-4 space-y-3 text-xs"
            >
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2 flex-wrap">
                    <button
                      onClick={() => dep && onSelectDeployment(dep)}
                      className="text-sm font-semibold text-blue-700 hover:underline text-left"
                    >
                      {dep?.name || apr.deploymentId}
                    </button>
                    <StatusBadge label={apr.status} compact />
                    <StatusBadge label={apr.riskLevel} compact />
                  </div>
                  <div className="text-slate-500 mt-0.5">
                    {upd?.externalId} · Requested by {apr.requestedByName} ·{' '}
                    {formatShortDate(apr.requestedAt)}
                  </div>
                </div>
                <div className="font-mono text-xs text-slate-700 tabular-nums">
                  Sign-offs: {apr.decisions.filter((d) => d.decision === 'Approved').length}/
                  {apr.requiredApprovals}
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 border-t border-slate-200 pt-3">
                <div>
                  <div className="font-semibold text-slate-700">Proposed Targets ({apr.targetCount})</div>
                  <p className="font-mono text-[11px] text-slate-600 mt-0.5">
                    {apr.proposedTargetsSummary}
                  </p>
                </div>
                <div>
                  <div className="font-semibold text-slate-700">Maintenance Window</div>
                  <p className="text-slate-600 mt-0.5">{apr.maintenanceWindowSummary}</p>
                </div>
                <div>
                  <div className="font-semibold text-slate-700">Validation Results</div>
                  <p className="text-slate-600 mt-0.5">{apr.validationResults}</p>
                </div>
                <div>
                  <div className="font-semibold text-slate-700">Rollback Plan</div>
                  <p className="text-slate-600 mt-0.5">{apr.rollbackPlan}</p>
                </div>
              </div>

              {apr.decisions.length > 0 && (
                <div className="border-t border-slate-200 pt-2.5 space-y-1.5">
                  <div className="font-semibold text-slate-700">Recorded Decisions</div>
                  {apr.decisions.map((d, i) => (
                    <div
                      key={`${d.approverUserId}-${i}`}
                      className="flex flex-wrap items-center justify-between gap-2 bg-slate-50 rounded border border-slate-200 px-3 py-1.5"
                    >
                      <span>
                        <span className="font-medium text-slate-900">{d.approverName}</span> (
                        {d.approverRole}) — {d.comment}
                      </span>
                      <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                        {d.decision} · {formatShortDate(d.decidedAt)}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              {apr.status === 'Pending' && canApprove && (
                <div className="border-t border-slate-200 pt-3 flex flex-col sm:flex-row gap-2 sm:items-center">
                  {selfBlocked ? (
                    <p className="text-red-700 font-medium">
                      Segregation of duties: You requested this {apr.riskLevel} change and cannot
                      approve it. Switch to another Approver or Administrator.
                    </p>
                  ) : alreadyDecided ? (
                    <p className="text-amber-800 font-medium">
                      You have already signed off. Awaiting a second independent Approver.
                    </p>
                  ) : (
                    <>
                      <input
                        value={comments[apr.id] || ''}
                        onChange={(e) =>
                          setComments((prev) => ({ ...prev, [apr.id]: e.target.value }))
                        }
                        placeholder="Approval / rejection justification..."
                        className="flex-1 rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
                      />
                      <div className="flex items-center gap-2">
                        <button
                          disabled={busyId === apr.id}
                          onClick={async () => {
                            setBusyId(apr.id);
                            try {
                              await onDecide(apr.id, 'Approved', comments[apr.id] || 'Approved');
                            } finally {
                              setBusyId(null);
                            }
                          }}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-emerald-700 text-white font-medium hover:bg-emerald-800 disabled:opacity-50"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>Approve</span>
                        </button>
                        <button
                          disabled={busyId === apr.id}
                          onClick={async () => {
                            setBusyId(apr.id);
                            try {
                              await onDecide(apr.id, 'Rejected', comments[apr.id] || 'Rejected');
                            } finally {
                              setBusyId(null);
                            }
                          }}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-red-300 text-red-700 hover:bg-red-50 disabled:opacity-50"
                        >
                          <XCircle className="w-3.5 h-3.5" />
                          <span>Reject</span>
                        </button>
                      </div>
                    </>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function MaintenanceView({
  workspace,
  canOperate,
  onCreateWindow,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  onCreateWindow: (payload: Partial<MaintenanceWindow>) => Promise<void>;
}) {
  const [showCreate, setShowCreate] = useState(false);
  const [name, setName] = useState('');
  const [assetGroup, setAssetGroup] = useState('MG-PROD-SERVERS-SUN');
  const [dayOfWeek, setDayOfWeek] = useState('Sunday');
  const [startTime, setStartTime] = useState('02:00');
  const [endTime, setEndTime] = useState('05:00');
  const [timezone, setTimezone] = useState('America/New_York');
  const [blackouts, setBlackouts] = useState('2026-12-25, 2027-01-01');
  const [maxConc, setMaxConc] = useState('4');
  const [threshold, setThreshold] = useState('20');
  const [seq, setSeq] = useState<MaintenanceWindow['sequencingStrategy']>('Rolling');

  return (
    <div className="space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-white border border-slate-200 rounded-lg p-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <CalendarClock className="w-4 h-4 text-blue-700" />
            <span>Maintenance Windows &amp; Sequencing Controls</span>
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            One-time and recurring schedules with blackout dates, concurrency limits, health
            checks, and auto-pause failure thresholds.
          </p>
        </div>
        {canOperate && (
          <button
            onClick={() => setShowCreate(true)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 whitespace-nowrap self-start sm:self-auto"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>New Maintenance Window</span>
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {workspace.maintenanceWindows.map((mw) => (
          <div key={mw.id} className="rounded-lg border border-slate-200 bg-white p-4 space-y-3 text-xs">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">{mw.name}</h3>
                <p className="font-mono text-[11px] text-slate-500 mt-0.5">{mw.assetGroup}</p>
              </div>
              <StatusBadge label={mw.active ? 'Healthy' : 'Paused'} toneOverride={mw.active ? 'success' : 'neutral'} compact />
            </div>

            <dl className="grid grid-cols-2 gap-2.5 border-t border-slate-200 pt-3">
              <div>
                <dt className="text-slate-500">Schedule &amp; Timezone</dt>
                <dd className="font-medium text-slate-900 mt-0.5 tabular-nums">
                  {mw.recurrence} · {mw.dayOfWeek} {mw.startTime}–{mw.endTime} ({mw.timezone})
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Sequencing / Reboot</dt>
                <dd className="font-medium text-slate-900 mt-0.5">
                  {mw.sequencingStrategy} · {mw.rebootCoordination}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Concurrency / Failure Auto-Pause</dt>
                <dd className="font-mono text-slate-900 mt-0.5 tabular-nums">
                  Max {mw.maxConcurrentJobs} jobs · Pause @ {mw.failureThresholdPercent}% fail
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Blackout Dates</dt>
                <dd className="font-mono text-slate-700 mt-0.5 tabular-nums">
                  {mw.blackoutDates.length > 0 ? mw.blackoutDates.join(', ') : 'None'}
                </dd>
              </div>
            </dl>

            <div className="border-t border-slate-200 pt-2.5 text-[11px] text-slate-600 space-y-1">
              <div>
                <span className="font-semibold text-slate-800">Pre-checks:</span>{' '}
                {mw.preHealthChecks.join(' · ')}
              </div>
              <div>
                <span className="font-semibold text-slate-800">Post-checks:</span>{' '}
                {mw.postHealthChecks.join(' · ')}
              </div>
            </div>
          </div>
        ))}
      </div>

      {showCreate && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4">
          <div className="w-full max-w-md rounded-lg bg-white border border-slate-200 p-5 space-y-3 shadow-xl text-xs">
            <h3 className="text-base font-semibold text-slate-900">Create Maintenance Window</h3>
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Window Name"
              className="w-full rounded-lg border border-slate-300 px-3 py-2"
            />
            <input
              value={assetGroup}
              onChange={(e) => setAssetGroup(e.target.value)}
              placeholder="Asset Group (e.g. MG-PROD-SERVERS-SUN)"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
            />
            <div className="grid grid-cols-3 gap-2">
              <input
                value={dayOfWeek}
                onChange={(e) => setDayOfWeek(e.target.value)}
                className="rounded-lg border border-slate-300 px-2.5 py-2"
              />
              <input
                value={startTime}
                onChange={(e) => setStartTime(e.target.value)}
                className="rounded-lg border border-slate-300 px-2.5 py-2 font-mono"
              />
              <input
                value={endTime}
                onChange={(e) => setEndTime(e.target.value)}
                className="rounded-lg border border-slate-300 px-2.5 py-2 font-mono"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <input
                value={timezone}
                onChange={(e) => setTimezone(e.target.value)}
                className="rounded-lg border border-slate-300 px-2.5 py-2"
              />
              <select
                value={seq}
                onChange={(e) => setSeq(e.target.value as MaintenanceWindow['sequencingStrategy'])}
                className="rounded-lg border border-slate-300 px-2.5 py-2"
              >
                <option value="Rolling">Rolling</option>
                <option value="Redundant-Pair">Redundant-Pair</option>
                <option value="Controller-Failover">Controller-Failover</option>
                <option value="Parallel">Parallel</option>
              </select>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <input
                value={maxConc}
                onChange={(e) => setMaxConc(e.target.value)}
                placeholder="Max concurrent"
                className="rounded-lg border border-slate-300 px-2.5 py-2 font-mono"
              />
              <input
                value={threshold}
                onChange={(e) => setThreshold(e.target.value)}
                placeholder="Pause threshold %"
                className="rounded-lg border border-slate-300 px-2.5 py-2 font-mono"
              />
            </div>
            <input
              value={blackouts}
              onChange={(e) => setBlackouts(e.target.value)}
              placeholder="Blackout dates (comma separated YYYY-MM-DD)"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
            />
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setShowCreate(false)}
                className="px-3.5 py-2 rounded-lg border border-slate-300 text-slate-700"
              >
                Cancel
              </button>
              <button
                onClick={async () => {
                  if (!name) return;
                  await onCreateWindow({
                    name,
                    assetGroup,
                    dayOfWeek,
                    startTime,
                    endTime,
                    timezone,
                    sequencingStrategy: seq,
                    maxConcurrentJobs: Number(maxConc) || 4,
                    failureThresholdPercent: Number(threshold) || 20,
                    blackoutDates: blackouts
                      .split(',')
                      .map((s) => s.trim())
                      .filter(Boolean),
                  });
                  setName('');
                  setShowCreate(false);
                }}
                className="px-4 py-2 font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800"
              >
                Create Window
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
