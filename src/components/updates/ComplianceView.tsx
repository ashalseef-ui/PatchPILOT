import { ChevronLeft, ChevronRight, Search, ShieldBan, Undo2 } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type { Asset, AssetUpdateStatus, UpdateItem } from '../../../shared/types.ts';
import type { WorkspacePayload } from '../../api.ts';
import { formatShortDate, StatusBadge } from '../ui/StatusBadge.tsx';

const ALL_STATUSES: AssetUpdateStatus[] = [
  'Not assessed',
  'Not applicable',
  'Pending',
  'Approved',
  'Scheduled',
  'Downloading',
  'Installing',
  'Verification pending',
  'Compliant',
  'Failed',
  'Reboot required',
  'Rolled back',
  'Excluded',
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
}: {
  workspace: WorkspacePayload;
  canManageExclusions: boolean;
  canRevokeExclusions: boolean;
  initialFilters?: Record<string, string>;
  onSelectAsset: (asset: Asset) => void;
  onSelectUpdate: (update: UpdateItem) => void;
  onOpenExclude: (assetId: string, updateId: string) => void;
  onRevokeExclusion: (exclusionId: string) => Promise<void>;
}) {
  const [tab, setTab] = useState<'matrix' | 'exclusions'>('matrix');
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState(initialFilters?.status || 'ALL');
  const [severityFilter, setSeverityFilter] = useState(initialFilters?.severity || 'ALL');
  const [siteFilter, setSiteFilter] = useState('ALL');
  const [kevOnly, setKevOnly] = useState(initialFilters?.kevOnly === 'true');
  const [page, setPage] = useState(1);
  const pageSize = 20;

  useEffect(() => {
    if (!initialFilters) return;
    setStatusFilter(initialFilters.status || 'ALL');
    setSeverityFilter(initialFilters.severity || 'ALL');
    setKevOnly(initialFilters.kevOnly === 'true');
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
  const sites = useMemo(
    () => Array.from(new Set(workspace.assets.map((a) => a.site))).sort(),
    [workspace.assets]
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
        !upd.title.toLowerCase().includes(q) &&
        !au.evidence.toLowerCase().includes(q)
      ) {
        return false;
      }
      if (statusFilter !== 'ALL' && au.status !== statusFilter) return false;
      if (severityFilter !== 'ALL' && upd.severity !== severityFilter) return false;
      if (siteFilter !== 'ALL' && asset.site !== siteFilter) return false;
      if (kevOnly && !upd.knownExploited) return false;
      return true;
    });
  }, [workspace.assetUpdates, assetMap, updateMap, search, statusFilter, severityFilter, siteFilter, kevOnly]);

  const totalPages = Math.max(1, Math.ceil(filteredPairs.length / pageSize));
  const currentPage = Math.min(page, totalPages);
  const pageItems = filteredPairs.slice((currentPage - 1) * pageSize, currentPage * pageSize);

  const hasActiveFilters =
    Boolean(search.trim()) ||
    statusFilter !== 'ALL' ||
    severityFilter !== 'ALL' ||
    siteFilter !== 'ALL' ||
    kevOnly;

  const resetFilters = () => {
    setSearch('');
    setStatusFilter('ALL');
    setSeverityFilter('ALL');
    setSiteFilter('ALL');
    setKevOnly(false);
    setPage(1);
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3 bg-white border border-slate-200 rounded-lg p-3">
        <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg">
          <button
            onClick={() => setTab('matrix')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
              tab === 'matrix'
                ? 'bg-white text-slate-900 shadow-sm'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Assessment Matrix ({workspace.assetUpdates.length})
          </button>
          <button
            onClick={() => setTab('exclusions')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
              tab === 'exclusions'
                ? 'bg-white text-slate-900 shadow-sm'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Exclusions Ledger ({workspace.exclusions.filter((e) => e.active).length} active)
          </button>
        </div>

        <div className="flex items-center gap-3 flex-wrap">
          {tab === 'matrix' && hasActiveFilters && (
            <button
              onClick={resetFilters}
              className="px-2.5 py-1 text-xs font-medium rounded border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100"
            >
              Reset Filters
            </button>
          )}
          <div className="text-xs text-slate-600 tabular-nums">
            Verified Compliance:{' '}
            <span className="font-semibold text-slate-900">
              {workspace.summary.overallCompliancePercent}%
            </span>{' '}
            ({workspace.summary.compliantPairs}/{workspace.summary.applicableNonExcludedPairs},{' '}
            {workspace.summary.excludedPairs} excluded)
          </div>
        </div>
      </div>

      {tab === 'matrix' ? (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5 bg-white border border-slate-200 rounded-lg p-3.5">
            <div className="lg:col-span-2 relative">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
              <input
                type="text"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(1);
                }}
                placeholder="Search hostname, KB, CVE, evidence..."
                className="w-full pl-9 pr-3 py-1.5 text-xs rounded-lg border border-slate-300"
              />
            </div>
            <select
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value);
                setPage(1);
              }}
              className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
            >
              <option value="ALL">All 13 Statuses</option>
              {ALL_STATUSES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
            <select
              value={severityFilter}
              onChange={(e) => {
                setSeverityFilter(e.target.value);
                setPage(1);
              }}
              className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
            >
              <option value="ALL">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="Important">Important</option>
              <option value="Moderate">Moderate</option>
              <option value="Low">Low</option>
            </select>
            <div className="flex items-center justify-between gap-2">
              <select
                value={siteFilter}
                onChange={(e) => {
                  setSiteFilter(e.target.value);
                  setPage(1);
                }}
                className="flex-1 text-xs rounded-lg border border-slate-300 bg-white px-2 py-1.5"
              >
                <option value="ALL">All Sites</option>
                {sites.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
              <label className="inline-flex items-center gap-1 text-xs text-slate-700 whitespace-nowrap">
                <input
                  type="checkbox"
                  checked={kevOnly}
                  onChange={(e) => {
                    setKevOnly(e.target.checked);
                    setPage(1);
                  }}
                />
                <span>KEV</span>
              </label>
            </div>
          </div>

          <div className="hidden md:block rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                  <tr>
                    <th className="px-3 py-2.5 font-medium">Asset</th>
                    <th className="px-3 py-2.5 font-medium">Update</th>
                    <th className="px-3 py-2.5 font-medium">Status</th>
                    <th className="px-3 py-2.5 font-medium">Evidence &amp; Versions</th>
                    <th className="px-3 py-2.5 font-medium">Assessed / Verified</th>
                    <th className="px-3 py-2.5 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {pageItems.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-3 py-4 text-center text-slate-500 space-y-1.5">
                        <div>No asset-update compliance pairs match your active filters.</div>
                        {hasActiveFilters && (
                          <button
                            onClick={resetFilters}
                            className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                          >
                            Reset Filters
                          </button>
                        )}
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
                            className="font-mono font-semibold text-blue-700 hover:underline"
                          >
                            {asset.hostname}
                          </button>
                          <div className="text-[11px] text-slate-500">
                            {asset.site} · {asset.connectorHealth}
                          </div>
                        </td>
                        <td className="px-3 py-2.5">
                          <button
                            onClick={() => onSelectUpdate(upd)}
                            className="font-mono font-medium text-slate-900 hover:underline"
                          >
                            {upd.externalId}
                          </button>
                          <div className="text-[11px] text-slate-500 truncate max-w-[200px]">
                            {upd.severity}
                            {upd.knownExploited ? ' · KEV' : ''} · {upd.updateType}
                          </div>
                        </td>
                        <td className="px-3 py-2.5">
                          <StatusBadge label={au.status} compact />
                        </td>
                        <td className="px-3 py-2.5 max-w-xs">
                          <div className="text-slate-700 truncate">{au.evidence}</div>
                          <div className="font-mono text-[11px] text-slate-500 tabular-nums">
                            {au.detectedVersion ?? 'Unscanned'} → {au.targetVersion ?? 'N/A'}
                          </div>
                        </td>
                        <td className="px-3 py-2.5 font-mono text-[11px] text-slate-600 tabular-nums whitespace-nowrap">
                          <div>Assessed: {formatShortDate(au.assessedAt)}</div>
                          <div>Verified: {formatShortDate(au.verifiedAt)}</div>
                        </td>
                        <td className="px-3 py-2.5 text-right">
                          {!workspace.settings.readOnlyMode &&
                            canManageExclusions &&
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

          <div className="md:hidden space-y-2.5">
            {pageItems.length === 0 ? (
              <div className="rounded-lg border border-slate-200 bg-white p-4 text-center text-xs text-slate-500 space-y-1.5">
                <div>No asset-update pairs match your active filters.</div>
                {hasActiveFilters && (
                  <button
                    onClick={resetFilters}
                    className="px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 font-medium"
                  >
                    Reset Filters
                  </button>
                )}
              </div>
            ) : (
              pageItems.map((au) => {
                const asset = assetMap.get(au.assetId)!;
                const upd = updateMap.get(au.updateId)!;
                return (
                  <div
                    key={au.id}
                    className="rounded-lg border border-slate-200 bg-white p-3.5 space-y-2 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <button
                        onClick={() => onSelectAsset(asset)}
                        className="font-mono font-semibold text-blue-700 hover:underline"
                      >
                        {asset.hostname}
                      </button>
                      <StatusBadge label={au.status} compact />
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <button
                        onClick={() => onSelectUpdate(upd)}
                        className="font-mono text-slate-900 hover:text-blue-700 text-left"
                      >
                        {upd.externalId} · {upd.severity}
                        {upd.knownExploited ? ' · KEV' : ''}
                      </button>
                      {!workspace.settings.readOnlyMode &&
                        canManageExclusions &&
                        au.status !== 'Excluded' &&
                        au.status !== 'Compliant' && (
                          <button
                            onClick={() => onOpenExclude(asset.id, upd.id)}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 text-slate-700 hover:bg-slate-100 shrink-0"
                          >
                            <ShieldBan className="w-3 h-3" />
                            <span>Exclude</span>
                          </button>
                        )}
                    </div>
                    <p className="text-slate-600 text-[11px]">{au.evidence}</p>
                  </div>
                );
              })
            )}
          </div>

          <div className="flex items-center justify-between text-xs text-slate-600 bg-white border border-slate-200 rounded-lg px-4 py-2.5">
            <span className="tabular-nums">
              Showing {(currentPage - 1) * pageSize + (pageItems.length ? 1 : 0)}–
              {(currentPage - 1) * pageSize + pageItems.length} of {filteredPairs.length} pairs
            </span>
            <div className="flex items-center gap-1.5">
              <button
                disabled={currentPage <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="p-1.5 rounded border border-slate-200 disabled:opacity-40"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <span className="px-2 font-mono tabular-nums">
                {currentPage} / {totalPages}
              </span>
              <button
                disabled={currentPage >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="p-1.5 rounded border border-slate-200 disabled:opacity-40"
              >
                <ChevronRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        </>
      ) : (
        <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th className="px-3 py-2.5 font-medium">Asset / Update</th>
                  <th className="px-3 py-2.5 font-medium">Reason</th>
                  <th className="px-3 py-2.5 font-medium">Owner &amp; Approved By</th>
                  <th className="px-3 py-2.5 font-medium">Expiration</th>
                  <th className="px-3 py-2.5 font-medium">State</th>
                  <th className="px-3 py-2.5 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {workspace.exclusions.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-3 py-4 text-center text-slate-500">
                      No exclusions recorded in the compliance ledger.
                    </td>
                  </tr>
                ) : (
                  workspace.exclusions.map((ex) => {
                    const a = assetMap.get(ex.assetId);
                    const u = updateMap.get(ex.updateId);
                  return (
                    <tr key={ex.id}>
                      <td className="px-3 py-2.5">
                        <div className="font-mono font-semibold text-slate-900">
                          {a?.hostname ?? ex.assetId}
                        </div>
                        <div className="font-mono text-[11px] text-slate-500">
                          {u?.externalId ?? ex.updateId}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 max-w-sm text-slate-700">{ex.reason}</td>
                      <td className="px-3 py-2.5 text-slate-600">
                        <div>Owner: {ex.owner}</div>
                        <div className="text-[11px] text-slate-500">Approved: {ex.approvedBy}</div>
                      </td>
                      <td className="px-3 py-2.5 font-mono tabular-nums text-slate-700">
                        {ex.expiresAt.slice(0, 10)}
                      </td>
                      <td className="px-3 py-2.5">
                        <StatusBadge
                          label={ex.active ? 'Excluded' : 'Revoked'}
                          toneOverride={ex.active ? 'neutral' : 'warning'}
                          compact
                        />
                      </td>
                      <td className="px-3 py-2.5 text-right">
                        {ex.active && canRevokeExclusions && (
                          <button
                            onClick={() => onRevokeExclusion(ex.id)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 text-slate-700 hover:bg-slate-50"
                          >
                            <Undo2 className="w-3 h-3" />
                            <span>Revoke</span>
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
      )}
    </div>
  );
}
