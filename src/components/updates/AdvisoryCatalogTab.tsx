import { DownloadCloud, Plus, Search, Square } from 'lucide-react';
import { useMemo, useState } from 'react';
import type { UpdateItem } from '../../../shared/types/index.ts';
import type { WorkspacePayload } from '../../api.ts';
import { useActiveScan } from '../../utils/activityStore.ts';
import { StatusBadge } from '../ui/StatusBadge.tsx';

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
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [syncing, setSyncing] = useState(false);
  const { activeScan, stoppingScan, stopActiveScan } = useActiveScan();
  const scanActive = syncing || Boolean(activeScan);

  const stagedSet = useMemo(() => {
    const s = new Set<string>();
    for (const file of workspace.stagedPatches) {
      if (file.updateId && file.verified) s.add(file.updateId);
    }
    return s;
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
      if (severityFilter !== 'ALL' && u.severity !== severityFilter) return false;
      return true;
    });
  }, [workspace.updates, search, severityFilter]);

  return (
    <div className="space-y-3">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 bg-white border border-slate-200 rounded-lg p-3">
        <div className="flex flex-wrap items-center gap-2 flex-1">
          <div className="relative flex-1 min-w-[200px] max-w-sm">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search update, CVE, or vendor…"
              className="w-full pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-300"
            />
          </div>
          <select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
          >
            <option value="ALL">All severities</option>
            <option value="Critical">Critical</option>
            <option value="Important">Important</option>
            <option value="Moderate">Moderate</option>
            <option value="Low">Low</option>
          </select>
        </div>

        {canOperate && (
          <div className="flex items-center gap-2 shrink-0">
            <button
              disabled={scanActive}
              onClick={async () => {
                setSyncing(true);
                try {
                  await onSyncFeeds();
                } finally {
                  setSyncing(false);
                }
              }}
              title={activeScan ? `${activeScan.title} is already running` : 'Sync threat feeds & refresh matches'}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
            >
              <DownloadCloud className="w-3.5 h-3.5" />
              <span>{syncing ? 'Checking…' : activeScan ? 'Scan Running…' : 'Run Threat Check'}</span>
            </button>
            {scanActive && (
              <button
                type="button"
                disabled={stoppingScan}
                onClick={() => void stopActiveScan()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-red-300 bg-red-50 text-red-800 hover:bg-red-100 disabled:opacity-60 whitespace-nowrap"
              >
                <Square className="w-3 h-3 fill-current" />
                <span>{stoppingScan ? 'Stopping…' : 'Stop Scan'}</span>
              </button>
            )}
            <button
              onClick={onOpenImport}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Add Update</span>
            </button>
          </div>
        )}
      </div>

      <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th scope="col" className="px-3 py-2 font-medium">Update</th>
                <th scope="col" className="px-3 py-2 font-medium w-32">Severity</th>
                <th scope="col" className="px-3 py-2 font-medium w-28">Storage</th>
                <th scope="col" className="px-3 py-2 font-medium text-right w-28">Fixed</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-3 py-6 text-center text-slate-500">
                    No updates match your search.
                  </td>
                </tr>
              ) : (
                filtered.map((upd) => {
                  const pairs = workspace.assetUpdates.filter((au) => au.updateId === upd.id);
                  const compliant = pairs.filter((p) => p.status === 'Compliant').length;
                  const applicable = pairs.filter(
                    (p) => p.status !== 'Not applicable' && p.status !== 'Excluded'
                  ).length;
                  return (
                    <tr key={upd.id} className="hover:bg-slate-50">
                      <td className="px-3 py-2.5">
                        <button
                          onClick={() => onSelectUpdate(upd)}
                          className="text-left group"
                        >
                          <div className="font-medium text-slate-900 group-hover:text-blue-700">
                            {upd.title}
                          </div>
                          <div className="text-[11px] text-slate-500 mt-0.5">
                            <span className="font-mono text-blue-700">{upd.externalId}</span>
                            <span aria-hidden="true"> · </span>
                            <span>{upd.vendor}</span>
                            <span aria-hidden="true"> · </span>
                            <span>{upd.updateType}</span>
                          </div>
                        </button>
                      </td>
                      <td className="px-3 py-2.5 whitespace-nowrap">
                        <StatusBadge label={upd.severity} compact />
                      </td>
                      <td className="px-3 py-2.5 whitespace-nowrap text-[11px]">
                        {stagedSet.has(upd.id) ? (
                          <StatusBadge label="Ready" toneOverride="success" compact />
                        ) : (
                          <span className="text-slate-400">Not downloaded</span>
                        )}
                      </td>
                      <td className="px-3 py-2.5 text-right font-mono tabular-nums text-slate-700 whitespace-nowrap">
                        {compliant}/{applicable}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
