import {
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Download,
  RefreshCw,
  Search,
} from 'lucide-react';
import { Fragment, useCallback, useEffect, useState } from 'react';
import type {
  LogSeverity,
  PaginationMeta,
  SystemActivityLogEntry,
} from '../../../shared/types/index.ts';
import { api } from '../../api.ts';
import { downloadBlob } from '../../utils/download.ts';
import { formatShortDate } from '../ui/StatusBadge.tsx';

function severityStyle(sev: LogSeverity): string {
  switch (sev) {
    case 'critical':
      return 'border-red-500/40 bg-red-500/15 text-red-700 dark:text-red-300';
    case 'error':
      return 'border-red-400/35 bg-red-500/10 text-red-600 dark:text-red-300';
    case 'warning':
      return 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300';
    default:
      return 'border-[var(--pp-border)] bg-[var(--pp-surface-muted)] text-[var(--pp-text-secondary)]';
  }
}

function outcomeStyle(outcome: SystemActivityLogEntry['outcome']): string {
  switch (outcome) {
    case 'failed':
      return 'text-red-600 dark:text-red-400';
    case 'denied':
      return 'text-red-600 dark:text-red-400';
    case 'warning':
      return 'text-amber-600 dark:text-amber-400';
    default:
      return 'text-emerald-600 dark:text-emerald-400';
  }
}

export function ActivitySystemLogsTab({
  onNotify,
}: {
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [search, setSearch] = useState('');
  const [sourceFilter, setSourceFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [outcomeFilter, setOutcomeFilter] = useState('ALL');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [page, setPage] = useState(1);
  const pageSize = 50;

  const [items, setItems] = useState<SystemActivityLogEntry[]>([]);
  const [pagination, setPagination] = useState<PaginationMeta>({
    page: 1,
    pageSize,
    total: 0,
    totalPages: 1,
  });
  const [loading, setLoading] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const fetchLogs = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.getSystemLogs({
        page,
        pageSize,
        ...(search.trim() ? { search: search.trim() } : {}),
        ...(sourceFilter !== 'ALL' ? { source: sourceFilter } : {}),
        ...(severityFilter !== 'ALL' ? { severity: severityFilter } : {}),
        ...(outcomeFilter !== 'ALL' ? { outcome: outcomeFilter } : {}),
        ...(dateFrom ? { dateFrom } : {}),
        ...(dateTo ? { dateTo } : {}),
      });
      setItems(res.items);
      setPagination(res.pagination);
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Failed to load activity logs', true);
    } finally {
      setLoading(false);
    }
  }, [page, pageSize, search, sourceFilter, severityFilter, outcomeFilter, dateFrom, dateTo, onNotify]);

  useEffect(() => {
    void fetchLogs();
  }, [fetchLogs]);

  const hasActiveFilters =
    Boolean(search.trim()) ||
    sourceFilter !== 'ALL' ||
    severityFilter !== 'ALL' ||
    outcomeFilter !== 'ALL' ||
    Boolean(dateFrom) ||
    Boolean(dateTo);

  const resetFilters = () => {
    setSearch('');
    setSourceFilter('ALL');
    setSeverityFilter('ALL');
    setOutcomeFilter('ALL');
    setDateFrom('');
    setDateTo('');
    setPage(1);
  };

  return (
    <div className="space-y-3">
      <div className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-3.5 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs text-[var(--pp-text-secondary)] tabular-nums">
            Showing <strong className="text-[var(--pp-text)]">{pagination.total}</strong> recorded
            system &amp; user activity event(s)
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={loading}
              onClick={() => void fetchLogs()}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)] disabled:opacity-45"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              disabled={exporting}
              onClick={async () => {
                setExporting(true);
                try {
                  const { blob, filename } = await api.exportSystemLogsCsv({
                    search,
                    source: sourceFilter,
                    severity: severityFilter,
                    outcome: outcomeFilter,
                    dateFrom,
                    dateTo,
                  });
                  downloadBlob(blob, filename);
                  onNotify?.(`Exported ${filename}`);
                } catch (err) {
                  onNotify?.(err instanceof Error ? err.message : 'Export failed', true);
                } finally {
                  setExporting(false);
                }
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg pp-accent-fill disabled:opacity-45"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{exporting ? 'Exporting…' : 'Export CSV'}</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-7 gap-2">
          <div className="sm:col-span-2 relative">
            <Search className="w-4 h-4 text-[var(--pp-text-muted)] absolute left-3 top-2" />
            <input
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search action, endpoint, device, actor, command..."
              className="w-full pl-9 pr-3 py-1.5 text-xs rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text)]"
            />
          </div>

          <select
            aria-label="Filter by log source"
            value={sourceFilter}
            onChange={(e) => {
              setSourceFilter(e.target.value);
              setPage(1);
            }}
            className="text-xs rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text)] px-2.5 py-1.5"
          >
            <option value="ALL">All Sources</option>
            <option value="activity">Live Tasks &amp; Scans</option>
            <option value="api">API Actions</option>
            <option value="audit">Audit Ledger</option>
            <option value="security">Security &amp; Auth</option>
            <option value="remote-pc">Remote PC Ops</option>
            <option value="connector">Connectors</option>
          </select>

          <select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => {
              setSeverityFilter(e.target.value);
              setPage(1);
            }}
            className="text-xs rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text)] px-2.5 py-1.5"
          >
            <option value="ALL">All Severities</option>
            <option value="info">Info</option>
            <option value="warning">Warning</option>
            <option value="error">Error</option>
            <option value="critical">Critical</option>
          </select>

          <select
            aria-label="Filter by outcome"
            value={outcomeFilter}
            onChange={(e) => {
              setOutcomeFilter(e.target.value);
              setPage(1);
            }}
            className="text-xs rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text)] px-2.5 py-1.5"
          >
            <option value="ALL">All Outcomes</option>
            <option value="success">Success</option>
            <option value="warning">Warning</option>
            <option value="denied">Denied</option>
            <option value="failed">Failed</option>
          </select>

          <input
            type="date"
            aria-label="Activity log from date"
            value={dateFrom}
            onChange={(e) => {
              setDateFrom(e.target.value);
              setPage(1);
            }}
            className="text-xs rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text)] px-2.5 py-1.5 font-mono"
          />

          <div className="flex items-center gap-2">
            <input
              type="date"
              aria-label="Activity log to date"
              value={dateTo}
              onChange={(e) => {
                setDateTo(e.target.value);
                setPage(1);
              }}
              className="w-full min-w-0 text-xs rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text)] px-2.5 py-1.5 font-mono"
            />
            {hasActiveFilters && (
              <button
                type="button"
                onClick={resetFilters}
                className="text-xs font-medium text-[var(--nw-accent-text)] hover:underline whitespace-nowrap shrink-0"
              >
                Reset
              </button>
            )}
          </div>
        </div>
      </div>

      <div className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-[var(--pp-surface-muted)] border-b border-[var(--pp-border)] text-[var(--pp-text-secondary)]">
              <tr>
                <th scope="col" className="px-3 py-2.5 font-medium">Time</th>
                <th scope="col" className="px-3 py-2.5 font-medium">Source &amp; Level</th>
                <th scope="col" className="px-3 py-2.5 font-medium">Activity &amp; Summary</th>
                <th scope="col" className="px-3 py-2.5 font-medium">Actor</th>
                <th scope="col" className="px-3 py-2.5 font-medium">Outcome</th>
                <th scope="col" className="px-3 py-2.5 font-medium w-8" />
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--pp-border-subtle)]">
              {items.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-3 py-6 text-center text-[var(--pp-text-muted)] space-y-2">
                    <div>{loading ? 'Loading activity logs…' : 'No activity logs match your active filters.'}</div>
                    {hasActiveFilters && (
                      <button
                        type="button"
                        onClick={resetFilters}
                        className="px-3 py-1.5 text-xs font-medium rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)]"
                      >
                        Reset Filters
                      </button>
                    )}
                  </td>
                </tr>
              ) : (
                items.map((entry) => {
                  const isOpen = expandedId === entry.id;
                  return (
                    <Fragment key={entry.id}>
                      <tr
                        onClick={() => setExpandedId(isOpen ? null : entry.id)}
                        className="hover:bg-[var(--pp-surface-hover)] align-top cursor-pointer"
                      >
                        <td className="px-3 py-2.5 font-mono text-[11px] text-[var(--pp-text-secondary)] tabular-nums whitespace-nowrap">
                          {formatShortDate(entry.timestamp)}
                        </td>
                        <td className="px-3 py-2.5 space-y-1 whitespace-nowrap">
                          <div className="flex items-center gap-1.5">
                            <span
                              className={`inline-block px-1.5 py-0.5 rounded border font-mono text-[10px] uppercase ${severityStyle(
                                entry.severity
                              )}`}
                            >
                              {entry.source}
                            </span>
                            <span className="text-[11px] text-[var(--pp-text-muted)]">
                              {entry.category}
                            </span>
                          </div>
                        </td>
                        <td className="px-3 py-2.5 max-w-md">
                          <div className="font-medium text-[var(--pp-text)]">{entry.title}</div>
                          <div className="text-[11px] text-[var(--pp-text-secondary)] break-words">
                            {entry.summary}
                          </div>
                          {entry.targetLabel && (
                            <div className="font-mono text-[10px] text-[var(--pp-text-muted)] mt-0.5 truncate">
                              Target: {entry.targetLabel}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-2.5">
                          <div className="font-medium text-[var(--pp-text)]">
                            {entry.actorName || 'System'}
                          </div>
                          {(entry.actorRole || entry.ip) && (
                            <div className="font-mono text-[10px] text-[var(--pp-text-muted)]">
                              {[entry.actorRole, entry.ip].filter(Boolean).join(' · ')}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-2.5 whitespace-nowrap">
                          <div className={`font-semibold capitalize ${outcomeStyle(entry.outcome)}`}>
                            {entry.outcome}
                          </div>
                          {(entry.statusCode !== undefined || entry.durationMs !== undefined) && (
                            <div className="font-mono text-[10px] text-[var(--pp-text-muted)] tabular-nums">
                              {[
                                entry.statusCode !== undefined ? `HTTP ${entry.statusCode}` : '',
                                entry.durationMs !== undefined ? `${entry.durationMs}ms` : '',
                              ]
                                .filter(Boolean)
                                .join(' · ')}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-2.5 text-[var(--pp-text-muted)]">
                          {isOpen ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="bg-[var(--pp-surface-muted)]">
                          <td colSpan={6} className="px-4 py-2.5 text-[11px] font-mono text-[var(--pp-text-secondary)] space-y-1">
                            <div className="flex flex-wrap gap-4">
                              <span>Action: {entry.action}</span>
                              {entry.correlationId && <span>Correlation: {entry.correlationId}</span>}
                              {entry.method && entry.path && (
                                <span>
                                  Request: {entry.method} {entry.path}
                                </span>
                              )}
                            </div>
                            {entry.command && (
                              <div className="rounded border border-[var(--pp-border)] bg-[var(--pp-surface)] px-2.5 py-1.5 text-[var(--pp-text)] break-all">
                                Command: {entry.command}
                              </div>
                            )}
                            {entry.details && (
                              <div className="text-[var(--pp-text-secondary)] break-words">
                                Details: {entry.details}
                              </div>
                            )}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="flex items-center justify-between text-xs text-[var(--pp-text-secondary)] bg-[var(--pp-surface)] border border-[var(--pp-border)] rounded-lg px-4 py-2.5">
        <span className="tabular-nums">
          Showing {(pagination.page - 1) * pagination.pageSize + (items.length ? 1 : 0)}–
          {(pagination.page - 1) * pagination.pageSize + items.length} of {pagination.total} entries
        </span>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={pagination.page <= 1 || loading}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            aria-label="Previous activity logs page"
            className="p-1.5 rounded border border-[var(--pp-border)] disabled:opacity-40 hover:bg-[var(--pp-surface-hover)]"
          >
            <ChevronLeft className="w-4 h-4" />
          </button>
          <span className="px-2 font-mono tabular-nums">
            {pagination.page} / {pagination.totalPages}
          </span>
          <button
            type="button"
            disabled={pagination.page >= pagination.totalPages || loading}
            onClick={() => setPage((p) => Math.min(pagination.totalPages, p + 1))}
            aria-label="Next activity logs page"
            className="p-1.5 rounded border border-[var(--pp-border)] disabled:opacity-40 hover:bg-[var(--pp-surface-hover)]"
          >
            <ChevronRight className="w-4 h-4" />
          </button>
        </div>
      </div>
    </div>
  );
}
