import { ChevronLeft, ChevronRight, Search, ShieldBan, Undo2 } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type { Asset, AssetUpdateStatus, UpdateItem } from '../../../shared/types/index.ts';
import type { WorkspacePayload } from '../../api.ts';
import { StatusBadge } from '../ui/StatusBadge.tsx';

const KEY_STATUSES: AssetUpdateStatus[] = [
  'Pending',
  'Compliant',
  'Failed',
  'Reboot required',
  'Excluded',
  'Not applicable',
];

export function ComplianceView({
  workspace,
  canManageExclusions,
  canRevokeExclusions,
  initialFilters,
  onSelectAsset,
  onSelectUpdate,
  onOpenExclude,
  onRevokeExclusion,
  onApproveExclusion,
  onRejectExclusion,
}: {
  workspace: WorkspacePayload;
  canManageExclusions: boolean;
  canRevokeExclusions: boolean;
  initialFilters?: Record<string, string>;
  onSelectAsset: (asset: Asset) => void;
  onSelectUpdate: (update: UpdateItem) => void;
  onOpenExclude: (assetId: string, updateId: string) => void;
  onRevokeExclusion: (exclusionId: string) => Promise<void>;
  onApproveExclusion?: (exclusionId: string) => Promise<void>;
  onRejectExclusion?: (exclusionId: string) => Promise<void>;
}) {
  const [tab, setTab] = useState<'matrix' | 'exclusions'>('matrix');
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState(initialFilters?.status || 'ALL');
  const [page, setPage] = useState(1);
  const pageSize = 20;

  useEffect(() => {
    if (!initialFilters) return;
    setStatusFilter(initialFilters.status || 'ALL');
    setPage(1);
  }, [initialFilters]);

  const assetMap = useMemo(
    () => new Map(workspace.assets.map((a) => [a.id, a])),
    [workspace.assets]
  );
  const updateMap = useMemo(
    () => new Map(workspace.updates.map((u) => [u.id, u])),
    [workspace.updates]
  );

  const filteredPairs = useMemo(() => {
    const q = search.trim().toLowerCase();
    return workspace.assetUpdates.filter((au) => {
      const asset = assetMap.get(au.assetId);
      const upd = updateMap.get(au.updateId);
      if (!asset || !upd) return false;
      if (
        q &&
        !asset.hostname.toLowerCase().includes(q) &&
        !upd.externalId.toLowerCase().includes(q) &&
        !upd.title.toLowerCase().includes(q)
      ) {
        return false;
      }
      if (statusFilter !== 'ALL' && au.status !== statusFilter) return false;
      return true;
    });
  }, [workspace.assetUpdates, assetMap, updateMap, search, statusFilter]);

  const totalPages = Math.max(1, Math.ceil(filteredPairs.length / pageSize));
  const currentPage = Math.min(page, totalPages);
  const pageItems = filteredPairs.slice((currentPage - 1) * pageSize, currentPage * pageSize);
  const activeExclusionsCount = workspace.exclusions.filter((e) => e.active).length;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2.5 bg-white border border-slate-200 rounded-lg p-3">
        <div className="flex flex-wrap items-center gap-2 flex-1">
          {tab === 'matrix' && (
            <>
              <div className="relative flex-1 min-w-[200px] max-w-xs">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2" />
                <input
                  type="text"
                  value={search}
                  onChange={(e) => {
                    setSearch(e.target.value);
                    setPage(1);
                  }}
                  placeholder="Search device or update…"
                  className="w-full pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-300"
                />
              </div>
              <select
                aria-label="Filter by status"
                value={statusFilter}
                onChange={(e) => {
                  setStatusFilter(e.target.value);
                  setPage(1);
                }}
                className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
              >
                <option value="ALL">All statuses</option>
                {KEY_STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </>
          )}
          <span className="text-xs text-slate-500 tabular-nums">
            <strong className="text-slate-900">{workspace.summary.overallCompliancePercent}%</strong> compliant ({workspace.summary.compliantPairs}/{workspace.summary.applicableNonExcludedPairs})
          </span>
        </div>

        <button
          type="button"
          onClick={() => setTab((t) => (t === 'matrix' ? 'exclusions' : 'matrix'))}
          className="text-xs font-medium text-blue-700 hover:underline whitespace-nowrap"
        >
          {tab === 'matrix'
            ? `Exclusions (${activeExclusionsCount}${workspace.exclusions.some((e) => e.status === 'Pending Approval') ? ` · ${workspace.exclusions.filter((e) => e.status === 'Pending Approval').length} pending` : ''})`
            : 'Back to Compliance List'}
        </button>
      </div>

      {tab === 'matrix' ? (
        <>
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                  <tr>
                    <th scope="col" className="px-3 py-2 font-medium">Device</th>
                    <th scope="col" className="px-3 py-2 font-medium">Update</th>
                    <th scope="col" className="px-3 py-2 font-medium w-36">Status</th>
                    <th scope="col" className="px-3 py-2 font-medium text-right w-24">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {pageItems.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="px-3 py-6 text-center text-slate-500">
                        No matching device-update records.
                      </td>
                    </tr>
                  ) : (
                    pageItems.map((au) => {
                      const asset = assetMap.get(au.assetId)!;
                      const upd = updateMap.get(au.updateId)!;
                      return (
                        <tr key={au.id} className="hover:bg-slate-50">
                          <td className="px-3 py-2.5">
                            <button
                              onClick={() => onSelectAsset(asset)}
                              className="font-mono font-medium text-blue-700 hover:underline"
                            >
                              {asset.hostname}
                            </button>
                            <div className="text-[11px] text-slate-500">{asset.site}</div>
                          </td>
                          <td className="px-3 py-2.5">
                            <button
                              onClick={() => onSelectUpdate(upd)}
                              className="font-medium text-slate-900 hover:text-blue-700 text-left"
                            >
                              <span className="font-mono text-slate-600">{upd.externalId}</span> · {upd.title}
                            </button>
                          </td>
                          <td className="px-3 py-2.5 whitespace-nowrap">
                            <StatusBadge label={au.status} compact />
                          </td>
                          <td className="px-3 py-2.5 text-right whitespace-nowrap">
                            {canManageExclusions &&
                              au.status !== 'Excluded' &&
                              au.status !== 'Compliant' && (
                                <button
                                  onClick={() => onOpenExclude(asset.id, upd.id)}
                                  className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 text-slate-700 hover:bg-slate-100"
                                >
                                  <ShieldBan className="w-3 h-3" />
                                  <span>Exclude</span>
                                </button>
                              )}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {totalPages > 1 && (
            <div className="flex items-center justify-between text-xs text-slate-600 bg-white border border-slate-200 rounded-lg px-3.5 py-2">
              <span className="tabular-nums">
                Page {currentPage} of {totalPages} ({filteredPairs.length} total)
              </span>
              <div className="flex items-center gap-1">
                <button
                  disabled={currentPage <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="p-1 rounded border border-slate-200 disabled:opacity-40"
                >
                  <ChevronLeft className="w-4 h-4" />
                </button>
                <button
                  disabled={currentPage >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  className="p-1 rounded border border-slate-200 disabled:opacity-40"
                >
                  <ChevronRight className="w-4 h-4" />
                </button>
              </div>
            </div>
          )}
        </>
      ) : (
        <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">Device / Update</th>
                  <th scope="col" className="px-3 py-2 font-medium">Reason</th>
                  <th scope="col" className="px-3 py-2 font-medium w-36">Status</th>
                  <th scope="col" className="px-3 py-2 font-medium w-28">Expires</th>
                  <th scope="col" className="px-3 py-2 font-medium text-right w-40">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {workspace.exclusions.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-3 py-6 text-center text-slate-500">
                      No exclusions recorded.
                    </td>
                  </tr>
                ) : (
                  workspace.exclusions.map((ex) => {
                    const a = assetMap.get(ex.assetId);
                    const u = updateMap.get(ex.updateId);
                    const statusLabel = ex.status || (ex.active ? 'Active' : 'Expired');
                    const isSelf = ex.requestedByUserId === workspace.currentUser.id;
                    return (
                      <tr key={ex.id}>
                        <td className="px-3 py-2.5">
                          <div className="font-mono font-medium text-slate-900">
                            {a?.hostname ?? ex.assetId}
                          </div>
                          <div className="font-mono text-[11px] text-slate-500">
                            {u?.externalId ?? ex.updateId}
                          </div>
                        </td>
                        <td className="px-3 py-2.5 text-slate-700">
                          <div>{ex.reason}</div>
                          {ex.soleAdminAutoApproved && (
                            <div className="text-[10px] text-slate-500 mt-0.5">
                              Auto-approved (sole active admin)
                            </div>
                          )}
                          {ex.rejectedReason && (
                            <div className="text-[10px] text-red-700 mt-0.5">
                              Rejected: {ex.rejectedReason}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-2.5 whitespace-nowrap">
                          <StatusBadge label={statusLabel} compact />
                        </td>
                        <td className="px-3 py-2.5 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                          {ex.expiresAt.slice(0, 10)}
                        </td>
                        <td className="px-3 py-2.5 text-right whitespace-nowrap">
                          <div className="inline-flex items-center justify-end gap-1.5">
                            {statusLabel === 'Pending Approval' && canRevokeExclusions && !isSelf && (
                              <>
                                {onApproveExclusion && (
                                  <button
                                    type="button"
                                    onClick={() => void onApproveExclusion(ex.id)}
                                    className="px-2 py-1 rounded bg-emerald-700 text-white text-[11px] font-medium hover:bg-emerald-800"
                                  >
                                    Approve
                                  </button>
                                )}
                                {onRejectExclusion && (
                                  <button
                                    type="button"
                                    onClick={() => void onRejectExclusion(ex.id)}
                                    className="px-2 py-1 rounded border border-red-200 bg-red-50 text-red-700 text-[11px] font-medium hover:bg-red-100"
                                  >
                                    Reject
                                  </button>
                                )}
                              </>
                            )}
                            {statusLabel === 'Pending Approval' && isSelf && (
                              <span className="text-[10px] text-slate-500">Awaiting peer</span>
                            )}
                            {ex.active && canRevokeExclusions && (
                              <button
                                type="button"
                                onClick={() => onRevokeExclusion(ex.id)}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-300 text-slate-700 hover:bg-slate-50"
                              >
                                <Undo2 className="w-3 h-3" />
                                <span>Revoke</span>
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
