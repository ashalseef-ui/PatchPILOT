import {
  AlertTriangle,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Download,
  Printer,
  RefreshCw,
  Search,
  ShieldCheck,
} from 'lucide-react';
import { Fragment, useCallback, useEffect, useMemo, useState } from 'react';
import type {
  AuditChainIntegrityReport,
  AuditEvent,
  LogSeverity,
  PaginationMeta,
} from '../../../shared/types/index.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import { downloadBlob } from '../../utils/download.ts';
import { formatShortDate } from '../ui/StatusBadge.tsx';

const AUDIT_CATEGORIES = [
  'Auth',
  'Access Control',
  'Asset',
  'Scan',
  'Update',
  'Deployment',
  'Uninstall',
  'Rollback',
  'Reboot',
  'Credential',
  'Backup',
  'Settings',
  'Connector',
  'Exclusion',
  'Storage',
  'Report',
  'System',
] as const;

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

function severityTone(severity?: LogSeverity): string {
  switch (severity) {
    case 'critical':
      return 'border-red-500/40 bg-red-500/15 text-red-700 dark:text-red-300';
    case 'error':
      return 'border-red-400/40 bg-red-500/10 text-red-600 dark:text-red-300';
    case 'warning':
      return 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300';
    default:
      return 'border-[var(--pp-border)] bg-[var(--pp-surface-muted)] text-[var(--pp-text-secondary)]';
  }
}

export function AuditTrailTab({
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
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [page, setPage] = useState(1);
  const pageSize = 25;

  const [items, setItems] = useState<AuditEvent[]>(() => workspace.auditLog.slice(0, pageSize));
  const [pagination, setPagination] = useState<PaginationMeta>(() => ({
    page: 1,
    pageSize,
    total: workspace.totalAuditCount,
    totalPages: Math.max(1, Math.ceil(workspace.totalAuditCount / pageSize)),
  }));
  const [integrity, setIntegrity] = useState<AuditChainIntegrityReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [retentionDays, setRetentionDays] = useState(workspace.settings.auditRetentionDays || 365);
  const [archiving, setArchiving] = useState(false);
  const [showRetention, setShowRetention] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const actions = useMemo(
    () => Array.from(new Set(workspace.auditLog.map((e) => e.action))).sort(),
    [workspace.auditLog]
  );

  const fetchAuditPage = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.getAuditPage({
        page,
        pageSize,
        ...(search.trim() ? { search: search.trim() } : {}),
        ...(actionFilter !== 'ALL' ? { action: actionFilter } : {}),
        ...(categoryFilter !== 'ALL' ? { category: categoryFilter } : {}),
        ...(severityFilter !== 'ALL' ? { severity: severityFilter } : {}),
        ...(dateFrom ? { dateFrom } : {}),
        ...(dateTo ? { dateTo } : {}),
      });
      setItems(res.items);
      setPagination(res.pagination);
      if (res.integrity) setIntegrity(res.integrity);
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Failed to load audit events', true);
    } finally {
      setLoading(false);
    }
  }, [page, pageSize, search, actionFilter, categoryFilter, severityFilter, dateFrom, dateTo, onNotify]);

  useEffect(() => {
    void fetchAuditPage();
  }, [fetchAuditPage, workspace.totalAuditCount]);

  const hasActiveFilters =
    Boolean(search.trim()) ||
    actionFilter !== 'ALL' ||
    categoryFilter !== 'ALL' ||
    severityFilter !== 'ALL' ||
    Boolean(dateFrom) ||
    Boolean(dateTo);

  const resetFilters = () => {
    setSearch('');
    setActionFilter('ALL');
    setCategoryFilter('ALL');
    setSeverityFilter('ALL');
    setDateFrom('');
    setDateTo('');
    setPage(1);
  };

  const handleVerifyIntegrity = async () => {
    setVerifying(true);
    try {
      const report = await api.verifyAuditIntegrity(true);
      setIntegrity(report);
      await fetchAuditPage();
      await onRefreshWorkspace?.();
      onNotify?.(
        report.intact
          ? `Audit chain intact: ${report.verifiedCount} SHA-256 linked event(s) verified.`
          : `Integrity check found ${report.tamperedCount} discrepancy(s).`,
        !report.intact
      );
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Integrity verification failed', true);
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="space-y-3">
      {/* Integrity & Controls Header */}
      <div className="no-print rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-3.5 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <div className="text-[var(--pp-text-secondary)] tabular-nums">
              Showing <strong className="text-[var(--pp-text)]">{pagination.total}</strong> of{' '}
              <span className="font-mono">{workspace.totalAuditCount}</span> audit event(s)
            </div>
            {integrity && (
              <div
                className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-[11px] font-medium tabular-nums ${
                  integrity.intact
                    ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                    : 'border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300'
                }`}
              >
                {integrity.intact ? (
                  <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                ) : (
                  <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                )}
                <span>
                  {integrity.intact
                    ? `SHA-256 Chain Intact · ${integrity.verifiedCount} verified`
                    : `Integrity Issue (${integrity.tamperedCount})`}
                </span>
                {integrity.unlinkedLegacyCount > 0 && (
                  <span className="opacity-75">· {integrity.unlinkedLegacyCount} legacy</span>
                )}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={verifying}
              onClick={() => void handleVerifyIntegrity()}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)] disabled:opacity-45"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${verifying ? 'animate-spin' : ''}`} />
              <span>{verifying ? 'Verifying…' : 'Verify Chain'}</span>
            </button>

            {isAdmin && (
              <button
                type="button"
                onClick={() => setShowRetention((v) => !v)}
                className={`px-2.5 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
                  showRetention
                    ? 'border-[var(--nw-accent-border)] bg-[var(--nw-accent-soft)] text-[var(--pp-text)]'
                    : 'border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)]'
                }`}
              >
                Retention
              </button>
            )}

            <button
              type="button"
              disabled={exporting}
              onClick={async () => {
                setExporting(true);
                try {
                  const { blob, filename } = await api.exportAuditCsv({
                    search,
                    action: actionFilter,
                    category: categoryFilter,
                    severity: severityFilter,
                    dateFrom,
                    dateTo,
                  });
                  downloadBlob(blob, filename);
                  await fetchAuditPage();
                  await onRefreshWorkspace?.();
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

            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)]"
            >
              <Printer className="w-3.5 h-3.5" />
              <span>Print PDF</span>
            </button>
          </div>
        </div>

        {integrity && !integrity.intact && integrity.issues.length > 0 && (
          <div className="rounded-md border border-red-400/40 bg-red-500/10 px-3 py-2 text-xs text-red-700 dark:text-red-300 space-y-1">
            <div className="font-semibold">Tamper-evidence verification warnings:</div>
            {integrity.issues.slice(0, 5).map((iss, idx) => (
              <div key={`${iss.auditId}-${idx}`} className="font-mono text-[11px]">
                [{iss.auditId}] {iss.reason}
              </div>
            ))}
          </div>
        )}

        {isAdmin && showRetention && (
          <div className="flex flex-wrap items-center gap-2 text-xs border-t border-[var(--pp-border-subtle)] pt-2.5">
            <span className="text-[var(--pp-text-secondary)]">Keep events for</span>
            <input
              type="number"
              min={1}
              max={3650}
              value={retentionDays}
              onChange={(e) => setRetentionDays(Math.max(1, Number(e.target.value) || 365))}
              className="w-16 font-mono text-xs border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text)] rounded px-2 py-1"
            />
            <span className="text-[var(--pp-text-secondary)]">days</span>
            <button
              type="button"
              disabled={archiving}
              onClick={async () => {
                setArchiving(true);
                try {
                  const res = await api.archiveAuditLog(retentionDays);
                  await fetchAuditPage();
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
              className="px-2.5 py-1 text-xs font-medium rounded border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)] disabled:opacity-45"
            >
              {archiving ? 'Archiving…' : 'Archive old events'}
            </button>
          </div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-7 gap-2">
          <div className="sm:col-span-2 relative">
            <Search className="w-4 h-4 text-[var(--pp-text-muted)] absolute left-3 top-2" />
            <input
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search user, action, target, reason, ID..."
              className="w-full pl-9 pr-3 py-1.5 text-xs rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text)]"
            />
          </div>

          <select
            aria-label="Filter by category"
            value={categoryFilter}
            onChange={(e) => {
              setCategoryFilter(e.target.value);
              setPage(1);
            }}
            className="text-xs rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text)] px-2.5 py-1.5"
          >
            <option value="ALL">All Categories</option>
            {AUDIT_CATEGORIES.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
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
            aria-label="Filter by audit action"
            value={actionFilter}
            onChange={(e) => {
              setActionFilter(e.target.value);
              setPage(1);
            }}
            className="text-xs rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text)] px-2.5 py-1.5"
          >
            <option value="ALL">All Actions</option>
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
            className="text-xs rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text)] px-2.5 py-1.5 font-mono"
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

      {/* Desktop Table */}
      <div className="hidden md:block rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-[var(--pp-surface-muted)] border-b border-[var(--pp-border)] text-[var(--pp-text-secondary)]">
              <tr>
                <th scope="col" className="px-3 py-2.5 font-medium">Time</th>
                <th scope="col" className="px-3 py-2.5 font-medium">Actor</th>
                <th scope="col" className="px-3 py-2.5 font-medium">Category &amp; Action</th>
                <th scope="col" className="px-3 py-2.5 font-medium">Change</th>
                <th scope="col" className="px-3 py-2.5 font-medium">Reason</th>
                <th scope="col" className="px-3 py-2.5 font-medium w-8" />
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--pp-border-subtle)]">
              {items.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-3 py-6 text-center text-[var(--pp-text-muted)] space-y-2">
                    <div>{loading ? 'Loading audit trail…' : 'No audit events match your active filters.'}</div>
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
                items.map((ev) => {
                  const isOpen = expandedId === ev.id;
                  return (
                    <Fragment key={ev.id}>
                      <tr
                        onClick={() => setExpandedId(isOpen ? null : ev.id)}
                        className="hover:bg-[var(--pp-surface-hover)] align-top cursor-pointer"
                      >
                        <td className="px-3 py-2.5 font-mono text-[11px] text-[var(--pp-text-secondary)] tabular-nums whitespace-nowrap">
                          {formatShortDate(ev.timestamp)}
                        </td>
                        <td className="px-3 py-2.5">
                          <div className="font-medium text-[var(--pp-text)]">{ev.actorName}</div>
                          <div className="text-[11px] text-[var(--pp-text-muted)]">{ev.actorRole}</div>
                        </td>
                        <td className="px-3 py-2.5 space-y-0.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span
                              className={`inline-block px-1.5 py-0.5 rounded border text-[10px] font-medium ${severityTone(
                                ev.severity
                              )}`}
                            >
                              {ev.category || 'System'}
                            </span>
                            <span className="font-mono text-[11px] font-semibold text-[var(--nw-accent-text)]">
                              {ev.action}
                            </span>
                          </div>
                          <div className="text-[var(--pp-text-secondary)]">{ev.targetLabel}</div>
                        </td>
                        <td className="px-3 py-2.5 text-[11px] text-[var(--pp-text-secondary)] max-w-xs break-words">
                          <span className="text-[var(--pp-text-muted)]">
                            {formatReadableAuditValue(ev.previousValue)}
                          </span>
                          {' → '}
                          <span className="font-medium text-[var(--pp-text)]">
                            {formatReadableAuditValue(ev.newValue)}
                          </span>
                        </td>
                        <td className="px-3 py-2.5 text-[var(--pp-text-secondary)] max-w-xs">
                          {ev.reason}
                        </td>
                        <td className="px-3 py-2.5 text-[var(--pp-text-muted)]">
                          {isOpen ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="bg-[var(--pp-surface-muted)]">
                          <td colSpan={6} className="px-4 py-2.5 text-[11px] font-mono text-[var(--pp-text-secondary)]">
                            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
                              <div>
                                <span className="text-[var(--pp-text-muted)]">Event ID: </span>
                                {ev.id}
                              </div>
                              <div>
                                <span className="text-[var(--pp-text-muted)]">Target: </span>
                                {ev.targetType}:{ev.targetId}
                              </div>
                              <div>
                                <span className="text-[var(--pp-text-muted)]">Correlation: </span>
                                {ev.correlationId}
                              </div>
                              <div>
                                <span className="text-[var(--pp-text-muted)]">Outcome: </span>
                                {ev.outcome || 'success'} ({ev.severity || 'info'})
                              </div>
                              {ev.integrityHash && (
                                <div className="sm:col-span-2 lg:col-span-4 truncate">
                                  <span className="text-[var(--pp-text-muted)]">SHA-256 Digest: </span>
                                  {ev.integrityHash}
                                </div>
                              )}
                            </div>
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

      {/* Mobile Cards */}
      <div className="md:hidden space-y-2.5">
        {items.length === 0 ? (
          <div className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-4 text-center text-xs text-[var(--pp-text-muted)] space-y-2">
            <div>No audit events match your active filters.</div>
            {hasActiveFilters && (
              <button
                type="button"
                onClick={resetFilters}
                className="px-3 py-1.5 rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text)] font-medium"
              >
                Reset Filters
              </button>
            )}
          </div>
        ) : (
          items.map((ev) => (
            <div
              key={ev.id}
              className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-3.5 space-y-1 text-xs"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono font-semibold text-[var(--nw-accent-text)]">{ev.action}</span>
                <span className="font-mono text-[11px] text-[var(--pp-text-muted)] tabular-nums">
                  {formatShortDate(ev.timestamp)}
                </span>
              </div>
              <div className="font-medium text-[var(--pp-text)]">{ev.targetLabel}</div>
              <div className="text-[11px] text-[var(--pp-text-secondary)]">
                {ev.actorName} ({ev.actorRole}) · {ev.previousValue} → {ev.newValue}
              </div>
              <div className="text-[11px] text-[var(--pp-text-muted)]">{ev.reason}</div>
            </div>
          ))
        )}
      </div>

      {/* Pagination */}
      <div className="flex items-center justify-between text-xs text-[var(--pp-text-secondary)] bg-[var(--pp-surface)] border border-[var(--pp-border)] rounded-lg px-4 py-2.5">
        <span className="tabular-nums">
          Showing {(pagination.page - 1) * pagination.pageSize + (items.length ? 1 : 0)}–
          {(pagination.page - 1) * pagination.pageSize + items.length} of {pagination.total} events
        </span>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={pagination.page <= 1 || loading}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            aria-label="Previous audit log page"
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
            aria-label="Next audit log page"
            className="p-1.5 rounded border border-[var(--pp-border)] disabled:opacity-40 hover:bg-[var(--pp-surface-hover)]"
          >
            <ChevronRight className="w-4 h-4" />
          </button>
        </div>
      </div>
    </div>
  );
}
