import { Play, RotateCw } from 'lucide-react';
import type { Deployment, DeploymentRing, UpdateItem } from '../../../shared/types.ts';
import { formatShortDate, StatusBadge } from '../ui/StatusBadge.tsx';

export function DeploymentsJobsTable({
  deployments,
  totalCount,
  updates,
  rings,
  statusFilter,
  canOperate = false,
  onStatusFilterChange,
  onSelectDeployment,
  onRetryFailed,
  onOpenSchedule,
}: {
  deployments: Deployment[];
  totalCount: number;
  updates: UpdateItem[];
  rings: DeploymentRing[];
  statusFilter: string;
  canOperate?: boolean;
  onStatusFilterChange: (value: string) => void;
  onSelectDeployment: (dep: Deployment) => void;
  onRetryFailed?: (dep: Deployment) => void;
  onOpenSchedule?: () => void;
}) {
  return (
    <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
      <div className="px-4 py-3 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">
            Deployment Jobs ({deployments.length})
          </h3>
          <span className="text-xs text-slate-500">
            Inspect target logs, dispatch live execution, verify reboots, or roll back
          </span>
        </div>
        <select
          aria-label="Filter deployments by status"
          value={statusFilter}
          onChange={(e) => onStatusFilterChange(e.target.value)}
          className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 self-start sm:self-auto"
        >
          <option value="ALL">All Statuses ({totalCount})</option>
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
            {deployments.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-3 py-8 text-center text-slate-500 space-y-2.5">
                  <div>
                    {totalCount === 0
                      ? 'No rollouts scheduled yet.'
                      : 'No rollouts match this status.'}
                  </div>
                  <div className="flex items-center justify-center gap-2">
                    {totalCount === 0 && canOperate && onOpenSchedule && (
                      <button
                        type="button"
                        onClick={onOpenSchedule}
                        className="px-3.5 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800"
                      >
                        Schedule First Rollout
                      </button>
                    )}
                    {statusFilter !== 'ALL' && (
                      <button
                        type="button"
                        onClick={() => onStatusFilterChange('ALL')}
                        className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                      >
                        Show All Jobs
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ) : (
              deployments.map((dep) => {
                const upd = updates.find((u) => u.id === dep.updateId);
                const ring = rings.find((r) => r.id === dep.ringId);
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
                      <div className="inline-flex items-center gap-1.5">
                        {canOperate &&
                          onRetryFailed &&
                          dep.failureCount > 0 &&
                          (dep.status === 'Failed' || dep.status === 'Partially Completed') && (
                            <button
                              type="button"
                              onClick={() => onRetryFailed(dep)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-amber-300 bg-amber-50 text-amber-900 font-medium hover:bg-amber-100 whitespace-nowrap"
                            >
                              <RotateCw className="w-3 h-3" />
                              <span>Retry failed</span>
                            </button>
                          )}
                        <button
                          type="button"
                          onClick={() => onSelectDeployment(dep)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 text-slate-700 hover:bg-slate-100"
                        >
                          <Play className="w-3 h-3" />
                          <span>Manage</span>
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      <div className="md:hidden divide-y divide-slate-200">
        {deployments.length === 0 ? (
          <div className="p-4 text-center text-xs text-slate-500 space-y-1.5">
            <div>No deployment jobs match this status.</div>
            {statusFilter !== 'ALL' && (
              <button
                onClick={() => onStatusFilterChange('ALL')}
                className="px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 font-medium"
              >
                Show All Jobs
              </button>
            )}
          </div>
        ) : (
          deployments.map((dep) => (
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
  );
}
