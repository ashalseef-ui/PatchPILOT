import { DownloadCloud, Plus, Search } from 'lucide-react';
import { useMemo, useState } from 'react';
import type { UpdateItem } from '../../../shared/types.ts';
import type { WorkspacePayload } from '../../api.ts';
import { StatusBadge } from '../StatusBadge.tsx';

export function AdvisoryCatalogTab({
  workspace,
  canOperate,
  onSelectUpdate,
  onSyncFeeds,
  onOpenImport,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  onSelectUpdate: (update: UpdateItem) => void;
  onSyncFeeds: () => Promise<void>;
  onOpenImport: () => void;
}) {
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [kevOnly, setKevOnly] = useState(false);
  const [syncing, setSyncing] = useState(false);

  const stagedByUpdateId = useMemo(() => {
    const map = new Map<string, WorkspacePayload['stagedPatches'][number]>();
    for (const s of workspace.stagedPatches) {
      if (s.updateId && s.verified && !map.has(s.updateId)) {
        map.set(s.updateId, s);
      }
    }
    return map;
  }, [workspace.stagedPatches]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return workspace.updates.filter((u) => {
      if (
        q &&
        !u.externalId.toLowerCase().includes(q) &&
        !u.title.toLowerCase().includes(q) &&
        !u.vendor.toLowerCase().includes(q) &&
        !u.cves.some((c) => c.toLowerCase().includes(q))
      ) {
        return false;
      }
      if (typeFilter !== 'ALL' && u.updateType !== typeFilter) return false;
      if (severityFilter !== 'ALL' && u.severity !== severityFilter) return false;
      if (kevOnly && !u.knownExploited) return false;
      return true;
    });
  }, [workspace.updates, search, typeFilter, severityFilter, kevOnly]);

  const hasActiveFilters =
    Boolean(search.trim()) || typeFilter !== 'ALL' || severityFilter !== 'ALL' || kevOnly;

  const resetFilters = () => {
    setSearch('');
    setTypeFilter('ALL');
    setSeverityFilter('ALL');
    setKevOnly(false);
  };

  return (
    <>
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 bg-white border border-slate-200 rounded-lg p-3.5">
        <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5 flex-1">
          <div className="sm:col-span-2 relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search KB, CVE, vendor, firmware..."
              className="w-full pl-9 pr-3 py-1.5 text-xs rounded-lg border border-slate-300"
            />
          </div>
          <select
            aria-label="Filter by update type"
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
          >
            <option value="ALL">All Update Types</option>
            <option value="OS Patch">OS Patch</option>
            <option value="Application Update">Application Update</option>
            <option value="Driver">Driver</option>
            <option value="Firmware">Firmware</option>
            <option value="Config Backup">Config Backup</option>
          </select>
          <select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
          >
            <option value="ALL">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="Important">Important</option>
            <option value="Moderate">Moderate</option>
            <option value="Low">Low</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={kevOnly}
              onChange={(e) => setKevOnly(e.target.checked)}
            />
            <span>Known Exploited Only</span>
          </label>
          {hasActiveFilters && (
            <button
              onClick={resetFilters}
              className="px-2.5 py-1.5 text-xs font-medium rounded-lg border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 whitespace-nowrap"
            >
              Reset Filters
            </button>
          )}
          {canOperate && (
            <>
              <button
                disabled={syncing}
                onClick={async () => {
                  setSyncing(true);
                  try {
                    await onSyncFeeds();
                  } finally {
                    setSyncing(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 disabled:opacity-50 whitespace-nowrap"
              >
                <DownloadCloud className="w-3.5 h-3.5" />
                <span>{syncing ? 'Syncing Feeds...' : 'Sync Live CISA/MSRC Feeds'}</span>
              </button>
              <button
                onClick={onOpenImport}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 whitespace-nowrap"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Import Advisory</span>
              </button>
            </>
          )}
        </div>
      </div>

      {/* Desktop Table */}
      <div className="hidden md:block rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th className="px-3 py-2.5 font-medium">Bulletin / ID</th>
                <th className="px-3 py-2.5 font-medium">Update Title &amp; CVEs</th>
                <th className="px-3 py-2.5 font-medium">Type &amp; Vendor</th>
                <th className="px-3 py-2.5 font-medium">Severity / CVSS</th>
                <th className="px-3 py-2.5 font-medium">Prerequisites / Reboot</th>
                <th className="px-3 py-2.5 font-medium text-right">Compliance</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-3 py-4 text-center text-slate-500 space-y-1.5">
                    <div>No updates match your active filters.</div>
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
                filtered.map((upd) => {
                  const pairs = workspace.assetUpdates.filter((au) => au.updateId === upd.id);
                  const compliant = pairs.filter((p) => p.status === 'Compliant').length;
                  const applicable = pairs.filter(
                    (p) => p.status !== 'Not applicable' && p.status !== 'Excluded'
                  ).length;
                  const staged = stagedByUpdateId.get(upd.id);
                  return (
                    <tr key={upd.id} className="hover:bg-slate-50">
                      <td className="px-3 py-2.5 align-top">
                        <button
                          onClick={() => onSelectUpdate(upd)}
                          className="font-mono font-semibold text-blue-700 hover:underline"
                        >
                          {upd.externalId}
                        </button>
                        <div className="mt-1 flex flex-wrap gap-1">
                          <span className="inline-flex items-center rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[11px] font-mono text-slate-600 whitespace-nowrap shrink-0">
                            {upd.source}
                          </span>
                          {staged && (
                            <span
                              title={`Staged: ${staged.filename}`}
                              className="inline-flex items-center gap-1 rounded border border-emerald-200 bg-emerald-50 px-1.5 py-0.5 text-[11px] font-medium text-emerald-800 whitespace-nowrap shrink-0"
                            >
                              Staged Locally
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 align-top max-w-sm">
                        <button
                          onClick={() => onSelectUpdate(upd)}
                          className="font-medium text-slate-900 hover:text-blue-700 text-left"
                        >
                          {upd.title}
                        </button>
                        {upd.cves.length > 0 && (
                          <div className="font-mono text-[11px] text-slate-500 mt-0.5">
                            {upd.cves.join(', ')}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2.5 align-top text-slate-700">
                        <div>{upd.updateType}</div>
                        <div className="text-[11px] text-slate-500">{upd.vendor}</div>
                      </td>
                      <td className="px-3 py-2.5 align-top">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <StatusBadge label={upd.severity} compact />
                          {upd.knownRansomwareCampaign && (
                            <StatusBadge label="Ransomware" toneOverride="danger" compact />
                          )}
                          {upd.knownExploited && (
                            <StatusBadge label="KEV" toneOverride="danger" compact />
                          )}
                        </div>
                        <div className="font-mono text-[11px] text-slate-600 mt-0.5 tabular-nums">
                          CVSS {upd.cvssScore.toFixed(1)}
                          {typeof upd.epssScore === 'number'
                            ? ` · EPSS ${(upd.epssScore * 100).toFixed(1)}%`
                            : ''}
                          {` · ${upd.downloadSizeMb} MB`}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 align-top text-[11px] text-slate-600">
                        <div>{upd.rebootRequired ? 'Reboot required' : 'No reboot'}</div>
                        {upd.prerequisites.length > 0 && (
                          <div className="font-mono text-amber-800">
                            Prereq: {upd.prerequisites.join(', ')}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2.5 align-top text-right font-mono tabular-nums">
                        <div className="font-semibold text-slate-900">
                          {compliant}/{applicable}
                        </div>
                        <div className="text-[11px] text-slate-500">verified</div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Mobile Cards */}
      <div className="md:hidden space-y-2.5">
        {filtered.length === 0 ? (
          <div className="rounded-lg border border-slate-200 bg-white p-4 text-center text-xs text-slate-500 space-y-1.5">
            <div>No updates match your active filters.</div>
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
          filtered.map((upd) => {
            const pairs = workspace.assetUpdates.filter((au) => au.updateId === upd.id);
            const compliant = pairs.filter((p) => p.status === 'Compliant').length;
            const applicable = pairs.filter(
              (p) => p.status !== 'Not applicable' && p.status !== 'Excluded'
            ).length;
            const staged = stagedByUpdateId.get(upd.id);
            return (
              <button
                key={upd.id}
                onClick={() => onSelectUpdate(upd)}
                className="w-full text-left rounded-lg border border-slate-200 bg-white p-3.5 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-blue-700">
                    {upd.externalId}
                  </span>
                  <div className="flex items-center gap-1.5 flex-wrap justify-end">
                    {staged && (
                      <span className="rounded border border-emerald-200 bg-emerald-50 px-1.5 py-0.5 text-[10px] font-medium text-emerald-800">
                        Staged Locally
                      </span>
                    )}
                    <StatusBadge label={upd.severity} compact />
                    {upd.knownRansomwareCampaign && (
                      <StatusBadge label="Ransomware" toneOverride="danger" compact />
                    )}
                    {upd.knownExploited && (
                      <StatusBadge label="KEV" toneOverride="danger" compact />
                    )}
                  </div>
                </div>
                <div className="text-xs font-medium text-slate-900">{upd.title}</div>
                <div className="text-[11px] text-slate-500 flex items-center gap-2 flex-wrap">
                  <span>{upd.updateType}</span>
                  <span>·</span>
                  <span>{upd.vendor}</span>
                  <span>·</span>
                  <span className="font-mono tabular-nums">
                    CVSS {upd.cvssScore.toFixed(1)}
                    {typeof upd.epssScore === 'number'
                      ? ` · EPSS ${(upd.epssScore * 100).toFixed(1)}%`
                      : ''}
                  </span>
                  <span>·</span>
                  <span className="font-mono tabular-nums text-slate-700">
                    {compliant}/{applicable} verified
                  </span>
                  <span className="font-mono text-slate-500">{upd.source}</span>
                </div>
              </button>
            );
          })
        )}
      </div>
    </>
  );
}
