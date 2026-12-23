import {
  ChevronLeft,
  ChevronRight,
  Download,
  Printer,
  Search,
} from "lucide-react";
import { useMemo, useState } from "react";
import { api, type WorkspacePayload } from "../../api.ts";
import { downloadBlob } from "../../utils/download.ts";
import { formatShortDate } from "../ui/StatusBadge.tsx";

function formatReadableAuditValue(val: string): string {
  const s = (val || '').trim();
  if (s.startsWith('{') && s.endsWith('}')) {
    try {
      const parsed = JSON.parse(s) as Record<string, unknown>;
      return Object.entries(parsed)
        .filter(([, v]) => v !== '' && v !== null && v !== undefined)
        .slice(0, 6)
        .map(([k, v]) => `${k}=${String(v)}`)
        .join(', ');
    } catch {
      return s;
    }
  }
  return s;
}

export function AuditLogView({
  workspace,
  isAdmin = false,
  onRefreshWorkspace,
  onNotify,
}: {
  workspace: WorkspacePayload;
  isAdmin?: boolean;
  onRefreshWorkspace?: () => Promise<void>;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [search, setSearch] = useState('');
  const [actionFilter, setActionFilter] = useState('ALL');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [exporting, setExporting] = useState(false);
  const [retentionDays, setRetentionDays] = useState(workspace.settings.auditRetentionDays || 365);
  const [archiving, setArchiving] = useState(false);
  const [showRetention, setShowRetention] = useState(false);
  const [page, setPage] = useState(1);
  const pageSize = 25;

  const actions = useMemo(
    () => Array.from(new Set(workspace.auditLog.map((e) => e.action))).sort(),
    [workspace.auditLog]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const fromTs = dateFrom ? new Date(dateFrom).getTime() : null;
    const toTs = dateTo ? new Date(`${dateTo}T23:59:59.999Z`).getTime() : null;
    return workspace.auditLog.filter((e) => {
      if (actionFilter !== 'ALL' && e.action !== actionFilter) return false;
      const ts = new Date(e.timestamp).getTime();
      if (fromTs && Number.isFinite(fromTs) && ts < fromTs) return false;
      if (toTs && Number.isFinite(toTs) && ts > toTs) return false;
      if (
        q &&
        !e.actorName.toLowerCase().includes(q) &&
        !e.targetLabel.toLowerCase().includes(q) &&
        !e.reason.toLowerCase().includes(q) &&
        !e.correlationId.toLowerCase().includes(q) &&
        !e.action.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [workspace.auditLog, search, actionFilter, dateFrom, dateTo]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const currentPage = Math.min(page, totalPages);
  const pageItems = filtered.slice((currentPage - 1) * pageSize, currentPage * pageSize);
  const hasActiveFilters =
    Boolean(search.trim()) || actionFilter !== 'ALL' || Boolean(dateFrom) || Boolean(dateTo);

  const resetFilters = () => {
    setSearch('');
    setActionFilter('ALL');
    setDateFrom('');
    setDateTo('');
    setPage(1);
  };

  return (
    <div className="space-y-3">
      <div className="no-print bg-white border border-slate-200 rounded-lg p-3.5 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs text-slate-600 tabular-nums">
            Showing <strong className="text-slate-900">{filtered.length}</strong> of{' '}
            {workspace.totalAuditCount} immutable audit event(s)
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {isAdmin && (
              <button
                type="button"
                onClick={() => setShowRetention((v) => !v)}
                className={`px-2.5 py-1.5 text-xs font-medium rounded-lg border ${
                  showRetention
                    ? 'border-blue-300 bg-blue-50 text-blue-800'
                    : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                Retention
              </button>
            )}
            <button
              disabled={exporting}
              onClick={async () => {
                setExporting(true);
                try {
                  const { blob, filename } = await api.exportAuditCsv({
                    search,
                    action: actionFilter,
                    dateFrom,
                    dateTo,
                  });
                  downloadBlob(blob, filename);
                  await onRefreshWorkspace?.();
                  onNotify?.(`Exported ${filename}`);
                } catch (err) {
                  onNotify?.(err instanceof Error ? err.message : 'Export failed', true);
                } finally {
                  setExporting(false);
                }
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{exporting ? 'Exporting…' : 'Export CSV'}</span>
            </button>
            <button
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
            >
              <Printer className="w-3.5 h-3.5" />
              <span>Print PDF</span>
            </button>
          </div>
        </div>
        {isAdmin && showRetention && (
          <div className="flex flex-wrap items-center gap-2 text-xs border-t border-slate-200 pt-2.5">
            <span className="text-slate-600">Keep events for</span>
            <input
              type="number"
              min={1}
              max={3650}
              value={retentionDays}
              onChange={(e) => setRetentionDays(Math.max(1, Number(e.target.value) || 365))}
              className="w-16 font-mono text-xs border border-slate-300 bg-white rounded px-2 py-1"
            />
            <span className="text-slate-600">days</span>
            <button
              disabled={archiving}
              onClick={async () => {
                setArchiving(true);
                try {
                  const res = await api.archiveAuditLog(retentionDays);
                  await onRefreshWorkspace?.();
                  onNotify?.(
                    `Retention applied (${res.retentionDays}d): pruned ${res.archivedCount}, kept ${res.retainedCount} event(s).`
                  );
                } catch (err) {
                  onNotify?.(err instanceof Error ? err.message : 'Archive failed', true);
                } finally {
                  setArchiving(false);
                }
              }}
              className="px-2.5 py-1 text-xs font-medium rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-45"
            >
              {archiving ? 'Archiving…' : 'Archive old events'}
            </button>
          </div>
        )}
        <div className="grid grid-cols-1 sm:grid-cols-5 gap-2">
          <div className="sm:col-span-2 relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2" />
            <input
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search user, action, target, reason..."
              className="w-full pl-9 pr-3 py-1.5 text-xs rounded-lg border border-slate-300"
            />
          </div>
          <select
            aria-label="Filter by audit action"
            value={actionFilter}
            onChange={(e) => {
              setActionFilter(e.target.value);
              setPage(1);
            }}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
          >
            <option value="ALL">All Actions ({workspace.auditLog.length})</option>
            {actions.map((a) => (
              <option key={a} value={a}>
                {a}
              </option>
            ))}
          </select>
          <input
            type="date"
            aria-label="Audit from date"
            value={dateFrom}
            onChange={(e) => {
              setDateFrom(e.target.value);
              setPage(1);
            }}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
          />
          <div className="flex items-center gap-2">
            <input
              type="date"
              aria-label="Audit to date"
              value={dateTo}
              onChange={(e) => {
                setDateTo(e.target.value);
                setPage(1);
              }}
              className="w-full min-w-0 text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
            />
            {hasActiveFilters && (
              <button
                onClick={resetFilters}
                className="text-xs font-medium text-blue-700 hover:underline whitespace-nowrap shrink-0"
              >
                Reset
              </button>
            )}
          </div>
        </div>
      </div>

      <div className="hidden md:block rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th scope="col" className="px-3 py-2.5 font-medium">Time</th>
                <th scope="col" className="px-3 py-2.5 font-medium">User</th>
                <th scope="col" className="px-3 py-2.5 font-medium">Action &amp; Target</th>
                <th scope="col" className="px-3 py-2.5 font-medium">Change</th>
                <th scope="col" className="px-3 py-2.5 font-medium">Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {pageItems.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-3 py-4 text-center text-slate-500 space-y-1.5">
                    <div>No audit events match your active filters.</div>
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
                pageItems.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-50 align-top">
                    <td className="px-3 py-2.5 font-mono text-[11px] text-slate-600 tabular-nums whitespace-nowrap">
                      {formatShortDate(ev.timestamp)}
                    </td>
                    <td className="px-3 py-2.5">
                      <div className="font-medium text-slate-900">{ev.actorName}</div>
                      <div className="text-[11px] text-slate-500">{ev.actorRole}</div>
                    </td>
                    <td className="px-3 py-2.5">
                      <div className="font-mono text-[11px] font-semibold text-blue-800">
                        {ev.action}
                      </div>
                      <div className="text-slate-700">{ev.targetLabel}</div>
                    </td>
                    <td className="px-3 py-2.5 text-[11px] text-slate-700 max-w-xs break-words">
                      <span className="text-slate-500">{formatReadableAuditValue(ev.previousValue)}</span>
                      {' → '}
                      <span className="font-medium text-slate-900">{formatReadableAuditValue(ev.newValue)}</span>
                    </td>
                    <td className="px-3 py-2.5 text-slate-700 max-w-xs">{ev.reason}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="md:hidden space-y-2.5">
        {pageItems.length === 0 ? (
          <div className="rounded-lg border border-slate-200 bg-white p-4 text-center text-xs text-slate-500 space-y-1.5">
            <div>No audit events match your active filters.</div>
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
          pageItems.map((ev) => (
            <div key={ev.id} className="rounded-lg border border-slate-200 bg-white p-3.5 space-y-1 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono font-semibold text-blue-800">{ev.action}</span>
                <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                  {formatShortDate(ev.timestamp)}
                </span>
              </div>
              <div className="font-medium text-slate-900">{ev.targetLabel}</div>
              <div className="text-[11px] text-slate-600">
                {ev.actorName} ({ev.actorRole}) · {ev.previousValue} → {ev.newValue}
              </div>
              <div className="text-[11px] text-slate-500">{ev.reason}</div>
            </div>
          ))
        )}
      </div>

      <div className="flex items-center justify-between text-xs text-slate-600 bg-white border border-slate-200 rounded-lg px-4 py-2.5">
        <span className="tabular-nums">
          Showing {(currentPage - 1) * pageSize + (pageItems.length ? 1 : 0)}–
          {(currentPage - 1) * pageSize + pageItems.length} of {filtered.length} events
        </span>
        <div className="flex items-center gap-1.5">
          <button
            disabled={currentPage <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            aria-label="Previous audit log page"
            className="p-1.5 rounded border border-slate-200 disabled:opacity-40 hover:bg-slate-50"
          >
            <ChevronLeft className="w-4 h-4" />
          </button>
          <span className="px-2 font-mono tabular-nums">
            {currentPage} / {totalPages}
          </span>
          <button
            disabled={currentPage >= totalPages}
            onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            aria-label="Next audit log page"
            className="p-1.5 rounded border border-slate-200 disabled:opacity-40 hover:bg-slate-50"
          >
            <ChevronRight className="w-4 h-4" />
          </button>
        </div>
      </div>
    </div>
  );
}
