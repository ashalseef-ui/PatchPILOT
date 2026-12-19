import {
  Activity,
  AlertTriangle,
  Archive,
  Ban,
  Cable,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  Download,
  Edit3,
  KeyRound,
  Plus,
  Printer,
  RefreshCw,
  Search,
  Send,
  Settings as SettingsIcon,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import React, { useEffect, useMemo, useState } from 'react';
import type {
  Connector,
  CredentialRef,
  GovernanceSettings,
  UserAccount,
  UserRole,
} from '../../shared/types.ts';
import { api, type WorkspacePayload } from '../api.ts';
import { formatShortDate, StatusBadge } from './StatusBadge.tsx';
import { TenantSaasSettings } from './TenantSaasSettings.tsx';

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
    <div className="space-y-4">
      <div className="no-print bg-white border border-slate-200 rounded-lg p-3.5 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs text-slate-600 tabular-nums">
            Showing <strong className="text-slate-900">{filtered.length}</strong> of{' '}
            {workspace.totalAuditCount} immutable audit event(s)
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {isAdmin && (
              <div className="inline-flex items-center gap-1.5 text-xs border border-slate-200 rounded-lg px-2 py-1 bg-slate-50">
                <span className="text-[11px] text-slate-500">Retention (d):</span>
                <input
                  type="number"
                  min={1}
                  max={3650}
                  value={retentionDays}
                  onChange={(e) => setRetentionDays(Math.max(1, Number(e.target.value) || 365))}
                  className="w-16 font-mono text-[11px] border border-slate-300 bg-white rounded px-1.5 py-0.5"
                />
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
                  className="px-2 py-0.5 text-[11px] font-medium rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-100 disabled:opacity-45"
                >
                  {archiving ? 'Archiving…' : 'Archive Old'}
                </button>
              </div>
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
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement('a');
                  a.href = url;
                  a.download = filename;
                  document.body.appendChild(a);
                  a.click();
                  a.remove();
                  setTimeout(() => URL.revokeObjectURL(url), 1000);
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
        <div className="grid grid-cols-1 sm:grid-cols-6 gap-2.5">
          <div className="sm:col-span-2 relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search actor, target, reason, correlation ID..."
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
          <input
            type="date"
            aria-label="Audit to date"
            value={dateTo}
            onChange={(e) => {
              setDateTo(e.target.value);
              setPage(1);
            }}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
          />
          {hasActiveFilters ? (
            <button
              onClick={resetFilters}
              className="px-3 py-1.5 text-xs font-medium rounded-lg border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100"
            >
              Reset Filters
            </button>
          ) : (
            <div className="flex items-center justify-end text-xs text-slate-400 px-1">
              Date &amp; action filters
            </div>
          )}
        </div>
      </div>

      <div className="hidden md:block rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th className="px-3 py-2.5 font-medium">Timestamp</th>
                <th className="px-3 py-2.5 font-medium">Actor &amp; Role</th>
                <th className="px-3 py-2.5 font-medium">Action &amp; Target</th>
                <th className="px-3 py-2.5 font-medium">State Transition</th>
                <th className="px-3 py-2.5 font-medium">Reason</th>
                <th className="px-3 py-2.5 font-medium">Correlation ID</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {pageItems.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-500 space-y-2">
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
                    <td className="px-3 py-2.5 text-[11px] text-slate-600 max-w-xs break-words">
                      <div>From: {formatReadableAuditValue(ev.previousValue)}</div>
                      <div className="font-medium text-slate-900">
                        To: {formatReadableAuditValue(ev.newValue)}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 text-slate-700 max-w-xs">{ev.reason}</td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                      {ev.correlationId}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="md:hidden space-y-2.5">
        {pageItems.length === 0 ? (
          <div className="rounded-lg border border-slate-200 bg-white p-6 text-center text-xs text-slate-500 space-y-2">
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

export function ConnectorsView({
  workspace,
  isAdmin,
  canOperate,
  onRegisterConnector,
  onRotateToken,
  onDeleteConnector,
  onCaptureBackups,
  onRefreshWorkspace,
  onNotify,
}: {
  workspace: WorkspacePayload;
  isAdmin: boolean;
  canOperate: boolean;
  onRegisterConnector: (payload: {
    name: string;
    site: string;
    hostname?: string;
  }) => Promise<{ connector: Connector; token: string; expiresAt: string }>;
  onRotateToken: (connectorId: string) => Promise<{ token: string; expiresAt: string }>;
  onDeleteConnector: (connectorId: string) => Promise<void>;
  onCaptureBackups: (assetIds: string[]) => Promise<void>;
  onRefreshWorkspace?: () => Promise<void>;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [issuedToken, setIssuedToken] = useState<{
    connectorId: string;
    token: string;
    expiresAt: string;
  } | null>(null);
  const [cmdTab, setCmdTab] = useState<'powershell' | 'bash' | 'node'>('powershell');
  const [agentBaseUrl, setAgentBaseUrl] = useState(window.location.origin);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [editingConnId, setEditingConnId] = useState<string | null>(null);
  const [editConnName, setEditConnName] = useState('');
  const [editConnSite, setEditConnSite] = useState('');
  const [editConnHost, setEditConnHost] = useState('');
  const [connName, setConnName] = useState('');
  const [connSite, setConnSite] = useState('');
  const [connHost, setConnHost] = useState('');
  const [jobConnFilter, setJobConnFilter] = useState('ALL');
  const [jobStateFilter, setJobStateFilter] = useState('ALL');

  const isLocalPreviewUrl = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])/i.test(
    agentBaseUrl.trim()
  );

  const backupEligibleAssets = workspace.assets.filter((a) =>
    ['Linux Server', 'Network Switch', 'Firewall', 'Router', 'Storage Array'].includes(a.assetType)
  );

  const filteredJobs = useMemo(
    () =>
      workspace.jobs.filter((j) => {
        if (jobConnFilter !== 'ALL' && j.connectorId !== jobConnFilter) return false;
        if (jobStateFilter !== 'ALL' && j.state !== jobStateFilter) return false;
        return true;
      }),
    [workspace.jobs, jobConnFilter, jobStateFilter]
  );

  return (
    <div className="space-y-6">
      <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <Cable className="w-4 h-4 text-blue-700" />
            <span>On-Premises Connectors (Outbound Encrypted Plane)</span>
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Connectors initiate outbound HTTPS sessions with short-lived signed tokens and execute
            OS, WinRM, SNMPv3, SSH, and Storage API jobs inside private segments.
          </p>
        </div>

        {isAdmin && (
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-2 text-xs bg-slate-50 border border-slate-200 rounded-lg p-3">
            <input
              value={connName}
              onChange={(e) => setConnName(e.target.value)}
              placeholder="Connector name (e.g. dc1-edge)"
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5"
            />
            <input
              value={connSite}
              onChange={(e) => setConnSite(e.target.value)}
              placeholder="Site / Segment (e.g. Primary Site)"
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5"
            />
            <input
              value={connHost}
              onChange={(e) => setConnHost(e.target.value)}
              placeholder="Hostname (optional)"
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
            />
            <button
              disabled={!connName.trim() || !connSite.trim()}
              onClick={async () => {
                if (!connName.trim() || !connSite.trim()) return;
                const res = await onRegisterConnector({
                  name: connName.trim(),
                  site: connSite.trim(),
                  hostname: connHost.trim() || undefined,
                });
                setIssuedToken({
                  connectorId: res.connector.id,
                  token: res.token,
                  expiresAt: res.expiresAt,
                });
                setConnName('');
                setConnSite('');
                setConnHost('');
              }}
              className="inline-flex items-center justify-center gap-1 px-3 py-1.5 rounded bg-blue-700 text-white font-medium hover:bg-blue-800 disabled:opacity-45 whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Register Connector</span>
            </button>
          </div>
        )}

        {issuedToken && (() => {
          const base = agentBaseUrl.trim().replace(/\/+$/, '') || window.location.origin;
          const cmd =
            cmdTab === 'powershell'
              ? `Invoke-WebRequest -Uri "${base}/api/connector/agent.mjs" -OutFile "patchpilot-agent.mjs"; node patchpilot-agent.mjs --url="${base}" --id="${issuedToken.connectorId}" --token="${issuedToken.token}"`
              : cmdTab === 'bash'
                ? `curl -sSL "${base}/api/connector/agent.mjs" -o patchpilot-agent.mjs && node patchpilot-agent.mjs --url="${base}" --id="${issuedToken.connectorId}" --token="${issuedToken.token}"`
                : `node patchpilot-agent.mjs --url="${base}" --id="${issuedToken.connectorId}" --token="${issuedToken.token}"`;
          return (
            <div className="rounded-lg border border-blue-200 bg-blue-50 p-3.5 text-xs space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-semibold text-blue-950">
                  One-Time Connector Token Issued ({issuedToken.connectorId})
                </div>
                <div className="inline-flex rounded border border-blue-200 bg-white overflow-hidden">
                  {(['powershell', 'bash', 'node'] as const).map((tab) => (
                    <button
                      key={tab}
                      type="button"
                      onClick={() => {
                        setCmdTab(tab);
                        setCopiedCmd(false);
                      }}
                      className={`px-2.5 py-1 text-[11px] font-medium ${
                        cmdTab === tab
                          ? 'bg-blue-700 text-white'
                          : 'text-slate-700 hover:bg-slate-50'
                      }`}
                    >
                      {tab === 'powershell'
                        ? 'Windows PowerShell'
                        : tab === 'bash'
                          ? 'Linux / macOS'
                          : 'Node.js Direct'}
                    </button>
                  ))}
                </div>
              </div>
              <div className="flex flex-col sm:flex-row sm:items-center gap-2">
                <label className="text-[11px] text-blue-900 shrink-0">Server URL:</label>
                <input
                  value={agentBaseUrl}
                  onChange={(e) => setAgentBaseUrl(e.target.value)}
                  className="flex-1 font-mono text-[11px] rounded border border-blue-200 bg-white px-2 py-1"
                />
              </div>
              {isLocalPreviewUrl && (
                <div className="text-[11px] text-amber-800 bg-amber-50 border border-amber-200 rounded px-2.5 py-1.5">
                  Warning: <span className="font-mono">{agentBaseUrl}</span> is only reachable from
                  this same machine. Replace with a LAN-reachable IP/FQDN or public HTTPS URL before
                  running on remote endpoints.
                </div>
              )}
              <div className="flex items-start gap-2">
                <p className="flex-1 font-mono text-[11px] break-all bg-white border border-blue-200 rounded p-2 text-slate-900">
                  {cmd}
                </p>
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(cmd);
                      setCopiedCmd(true);
                      onNotify?.('Connector command copied to clipboard.');
                      setTimeout(() => setCopiedCmd(false), 2000);
                    } catch {
                      onNotify?.('Clipboard permission denied — please copy manually.', true);
                    }
                  }}
                  className="inline-flex items-center gap-1 px-2.5 py-2 rounded border border-blue-300 bg-white text-blue-800 hover:bg-blue-100 shrink-0"
                >
                  {copiedCmd ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedCmd ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
              <p className="text-[11px] text-blue-900">
                Expires {formatShortDate(issuedToken.expiresAt)} (hidden after refresh — click
                Rotate Token anytime to issue a fresh command). Runs one manual, read-only scan with
                zero background polling.
              </p>
            </div>
          );
        })()}

        {workspace.connectors.length === 0 ? (
          <div className="rounded-lg border border-slate-200 bg-slate-50 p-6 text-center text-xs text-slate-500">
            No site connectors registered yet. Register a connector above to dispatch authenticated
            remote jobs over outbound HTTPS.
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {workspace.connectors.map((c) => (
              <div key={c.id} className="rounded-lg border border-slate-200 p-4 space-y-2.5 text-xs">
                {editingConnId === c.id ? (
                  <div className="space-y-2">
                    <input
                      value={editConnName}
                      onChange={(e) => setEditConnName(e.target.value)}
                      placeholder="Connector name"
                      className="w-full rounded border border-slate-300 px-2 py-1 text-xs"
                    />
                    <input
                      value={editConnSite}
                      onChange={(e) => setEditConnSite(e.target.value)}
                      placeholder="Site / Segment"
                      className="w-full rounded border border-slate-300 px-2 py-1 text-xs"
                    />
                    <input
                      value={editConnHost}
                      onChange={(e) => setEditConnHost(e.target.value)}
                      placeholder="Hostname"
                      className="w-full font-mono rounded border border-slate-300 px-2 py-1 text-xs"
                    />
                    <div className="flex justify-end gap-1.5">
                      <button
                        onClick={() => setEditingConnId(null)}
                        className="px-2 py-1 rounded border border-slate-300 text-slate-600"
                      >
                        Cancel
                      </button>
                      <button
                        onClick={async () => {
                          try {
                            await api.updateConnector(c.id, {
                              name: editConnName,
                              site: editConnSite,
                              hostname: editConnHost,
                            });
                            setEditingConnId(null);
                            await onRefreshWorkspace?.();
                            onNotify?.(`Updated connector "${editConnName}".`);
                          } catch (err) {
                            onNotify?.(
                              err instanceof Error ? err.message : 'Update failed',
                              true
                            );
                          }
                        }}
                        className="px-2.5 py-1 rounded bg-blue-700 text-white"
                      >
                        Save
                      </button>
                    </div>
                  </div>
                ) : (
                  <>
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="font-mono font-semibold text-slate-900">{c.name}</div>
                        <div className="text-[11px] text-slate-500">
                          {c.site} · {c.hostname}
                        </div>
                      </div>
                      <StatusBadge label={c.status} compact />
                    </div>

                    <div className="text-[11px] text-slate-600 space-y-1">
                      <div>
                        Version <span className="font-mono">{c.version}</span> ·{' '}
                        {c.managedAssetCount} assets
                      </div>
                      <div>Auth: {c.authMode}</div>
                      <div className="tabular-nums">
                        Heartbeat: {formatShortDate(c.lastHeartbeatAt)}
                      </div>
                      <div className="text-slate-500">Adapters: {c.capabilities.join(', ')}</div>
                    </div>

                    <div className="flex items-center justify-between gap-2 pt-2 border-t border-slate-200 flex-wrap">
                      <span className="font-mono text-[11px] text-slate-500">{c.id}</span>
                      {isAdmin && (
                        <div className="flex items-center gap-1">
                          <button
                            onClick={() => {
                              setEditingConnId(c.id);
                              setEditConnName(c.name);
                              setEditConnSite(c.site);
                              setEditConnHost(c.hostname);
                            }}
                            title="Edit connector"
                            className="p-1.5 rounded border border-slate-300 text-slate-600 hover:bg-slate-50"
                          >
                            <Edit3 className="w-3 h-3" />
                          </button>
                          <button
                            onClick={async () => {
                              const res = await onRotateToken(c.id);
                              setIssuedToken({
                                connectorId: c.id,
                                token: res.token,
                                expiresAt: res.expiresAt,
                              });
                            }}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-300 text-slate-700 hover:bg-slate-50"
                          >
                            <RefreshCw className="w-3 h-3" />
                            <span>Rotate</span>
                          </button>
                          <button
                            onClick={async () => {
                              try {
                                await api.revokeConnector(c.id);
                                await onRefreshWorkspace?.();
                                onNotify?.(`Revoked active token for ${c.name}.`);
                              } catch (err) {
                                onNotify?.(
                                  err instanceof Error ? err.message : 'Revoke failed',
                                  true
                                );
                              }
                            }}
                            title="Revoke active token without deleting connector"
                            className="p-1.5 rounded border border-amber-200 text-amber-700 hover:bg-amber-50"
                          >
                            <Ban className="w-3 h-3" />
                          </button>
                          <button
                            onClick={() => onDeleteConnector(c.id)}
                            className="p-1.5 rounded border border-red-200 text-red-700 hover:bg-red-50"
                            title="Remove connector & revoke token"
                          >
                            <Trash2 className="w-3 h-3" />
                          </button>
                        </div>
                      )}
                    </div>
                  </>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Connector & Execution Job Queue */}
      <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <Activity className="w-4 h-4 text-blue-700" />
              <span>Connector &amp; Execution Job Queue ({filteredJobs.length})</span>
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Tracks connector routing, idempotency keys, retry attempts, and execution timeouts.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter jobs by connector"
              value={jobConnFilter}
              onChange={(e) => setJobConnFilter(e.target.value)}
              className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
            >
              <option value="ALL">All Connectors</option>
              {workspace.connectors.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.site})
                </option>
              ))}
            </select>
            <select
              aria-label="Filter jobs by state"
              value={jobStateFilter}
              onChange={(e) => setJobStateFilter(e.target.value)}
              className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
            >
              <option value="ALL">All States</option>
              <option value="Queued">Queued</option>
              <option value="Running">Running</option>
              <option value="Paused">Paused</option>
              <option value="Completed">Completed</option>
              <option value="Partially Completed">Partially Completed</option>
              <option value="Failed">Failed</option>
              <option value="Cancelled">Cancelled</option>
            </select>
          </div>
        </div>

        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th className="px-3 py-2.5 font-medium">Job &amp; Type</th>
                <th className="px-3 py-2.5 font-medium">Connector</th>
                <th className="px-3 py-2.5 font-medium">State</th>
                <th className="px-3 py-2.5 font-medium">Retries / Timeout</th>
                <th className="px-3 py-2.5 font-medium">Idempotency Key</th>
                <th className="px-3 py-2.5 font-medium">Updated</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filteredJobs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-500 space-y-2">
                    <div>No execution jobs match the active filter.</div>
                    {(jobConnFilter !== 'ALL' || jobStateFilter !== 'ALL') && (
                      <button
                        onClick={() => {
                          setJobConnFilter('ALL');
                          setJobStateFilter('ALL');
                        }}
                        className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                      >
                        Reset Filters
                      </button>
                    )}
                  </td>
                </tr>
              ) : (
                filteredJobs.slice(0, 20).map((job) => {
                  const conn = workspace.connectors.find((c) => c.id === job.connectorId);
                  const dep = job.deploymentId
                    ? workspace.deployments.find((d) => d.id === job.deploymentId)
                    : null;
                  return (
                    <tr key={job.id} className="hover:bg-slate-50">
                      <td className="px-3 py-2.5">
                        <div className="font-medium text-slate-900">{job.jobType}</div>
                        <div className="text-[11px] text-slate-500 truncate max-w-xs">
                          {dep?.name ?? job.id}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-slate-700">
                        {conn?.name ?? job.connectorId}
                      </td>
                      <td className="px-3 py-2.5">
                        <StatusBadge label={job.state} compact />
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-slate-700 tabular-nums">
                        {job.attempts}/{job.maxRetries} · {job.timeoutSeconds}s
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-slate-500">
                        {job.idempotencyKey}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-slate-600 tabular-nums whitespace-nowrap">
                        {formatShortDate(job.updatedAt)}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        <div className="md:hidden divide-y divide-slate-200">
          {filteredJobs.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500">
              No execution jobs match the active filter.
            </div>
          ) : (
            filteredJobs.slice(0, 15).map((job) => (
              <div key={job.id} className="p-3.5 text-xs space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-900">{job.jobType}</span>
                  <StatusBadge label={job.state} compact />
                </div>
                <div className="font-mono text-[11px] text-slate-600 tabular-nums">
                  {job.connectorId} · Attempt {job.attempts}/{job.maxRetries} · {job.idempotencyKey}
                </div>
              </div>
            ))
          )}
        </div>
      </section>

      {/* Configuration Backups Ledger */}
      <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Archive className="w-4 h-4 text-blue-700" />
            <h3 className="text-sm font-semibold text-slate-900">
              Configuration Backups ({workspace.configurationBackups.length})
            </h3>
          </div>
          {canOperate && !workspace.settings.readOnlyMode && backupEligibleAssets.length > 0 && (
            <button
              onClick={() => onCaptureBackups(backupEligibleAssets.map((a) => a.id))}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 whitespace-nowrap shrink-0"
            >
              <Archive className="w-3.5 h-3.5" />
              <span>Capture Eligible Backups</span>
            </button>
          )}
        </div>
        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th className="px-3 py-2.5 font-medium">Asset</th>
                <th className="px-3 py-2.5 font-medium">Summary</th>
                <th className="px-3 py-2.5 font-medium">SHA-256 Checksum</th>
                <th className="px-3 py-2.5 font-medium">Captured</th>
                <th className="px-3 py-2.5 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {workspace.configurationBackups.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                    No configuration backups captured yet.
                  </td>
                </tr>
              ) : (
                workspace.configurationBackups.map((bak) => {
                  const asset = workspace.assets.find((a) => a.id === bak.assetId);
                  return (
                    <tr key={bak.id}>
                      <td className="px-3 py-2.5 font-mono font-semibold text-slate-900">
                        {asset?.hostname ?? bak.assetId}
                      </td>
                      <td className="px-3 py-2.5 text-slate-700">{bak.configSummary}</td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-slate-500">
                        {bak.checksumSha256.slice(0, 20)}...
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-slate-600 tabular-nums">
                        {formatShortDate(bak.createdAt)}
                      </td>
                      <td className="px-3 py-2.5">
                        <StatusBadge label={bak.status} compact />
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
        <div className="md:hidden divide-y divide-slate-200">
          {workspace.configurationBackups.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500">
              No configuration backups captured yet.
            </div>
          ) : (
            workspace.configurationBackups.map((bak) => {
              const asset = workspace.assets.find((a) => a.id === bak.assetId);
              return (
                <div key={bak.id} className="p-3.5 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-slate-900">
                      {asset?.hostname ?? bak.assetId}
                    </span>
                    <StatusBadge label={bak.status} compact />
                  </div>
                  <div className="text-slate-600">{bak.configSummary}</div>
                  <div className="font-mono text-[11px] text-slate-500 tabular-nums">
                    {bak.checksumSha256.slice(0, 16)}... · {formatShortDate(bak.createdAt)}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </section>
    </div>
  );
}

export function SettingsView({
  workspace,
  isAdmin,
  onRefreshWorkspace,
  onNotify,
  onUpdateSettings,
  onCreateCredentialRef,
  onRotateCredentialRef,
  onDeleteCredentialRef,
  onCreateUser,
  onToggleUserActive,
  onClearAll,
}: {
  workspace: WorkspacePayload;
  isAdmin: boolean;
  onRefreshWorkspace: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
  onUpdateSettings: (patch: Partial<GovernanceSettings>) => Promise<void>;
  onCreateCredentialRef: (payload: {
    name: string;
    protocol: CredentialRef['protocol'];
    scope: string;
    secretMaterial: string;
  }) => Promise<void>;
  onRotateCredentialRef: (id: string, secretMaterial: string) => Promise<void>;
  onDeleteCredentialRef: (id: string) => Promise<void>;
  onCreateUser: (payload: {
    name: string;
    email: string;
    role: UserRole;
    department: string;
    password: string;
  }) => Promise<void>;
  onToggleUserActive: (id: string, active: boolean) => Promise<void>;
  onClearAll: () => Promise<void>;
}) {
  const [settings, setSettings] = useState(workspace.settings);
  useEffect(() => {
    setSettings(workspace.settings);
  }, [workspace.settings]);
  const [credName, setCredName] = useState('');
  const [credProtocol, setCredProtocol] =
    useState<CredentialRef['protocol']>('WinRM / Kerberos');
  const [credScope, setCredScope] = useState('');
  const [credSecret, setCredSecret] = useState('');
  const [rotatingCredId, setRotatingCredId] = useState<string | null>(null);
  const [rotateSecretVal, setRotateSecretVal] = useState('');
  const [editingCredId, setEditingCredId] = useState<string | null>(null);
  const [editCredName, setEditCredName] = useState('');
  const [editCredProtocol, setEditCredProtocol] =
    useState<CredentialRef['protocol']>('WinRM / Kerberos');
  const [editCredScope, setEditCredScope] = useState('');

  const [userName, setUserName] = useState('');
  const [userEmail, setUserEmail] = useState('');
  const [userRole, setUserRole] = useState<UserRole>('Operator');
  const [userDept, setUserDept] = useState('Operations');
  const [userPassword, setUserPassword] = useState('');
  const [editingUserId, setEditingUserId] = useState<string | null>(null);
  const [editUserName, setEditUserName] = useState('');
  const [editUserDept, setEditUserDept] = useState('');
  const [editUserRole, setEditUserRole] = useState<UserRole>('Operator');

  const [clearModalOpen, setClearModalOpen] = useState(false);
  const [clearConfirmInput, setClearConfirmInput] = useState('');
  const [clearBusy, setClearBusy] = useState(false);
  const [clearError, setClearError] = useState<string | null>(null);

  const [managedModalOpen, setManagedModalOpen] = useState(false);
  const [managedAck, setManagedAck] = useState(false);
  const [webhookBusy, setWebhookBusy] = useState(false);
  const [webhookFeedback, setWebhookFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  return (
    <div className="space-y-6">
      <TenantSaasSettings
        workspace={workspace}
        isAdmin={isAdmin}
        onUpdated={onRefreshWorkspace}
        onNotify={onNotify}
      />

      {/* Governance Policies */}
      <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <SettingsIcon className="w-4 h-4 text-blue-700" />
            <span>Governance &amp; Compliance Policy</span>
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Enforced server-side across approvals, backups, failure auto-pause, and asset
            freshness.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="md:col-span-2">
            <label className="block text-[11px] text-slate-500 mb-1">Organization Name</label>
            <input
              type="text"
              disabled={!isAdmin}
              value={settings.orgName}
              onChange={(e) => setSettings({ ...settings, orgName: e.target.value })}
              className="w-full max-w-md text-xs border border-slate-300 rounded px-2.5 py-1.5"
            />
          </div>
          <label className="flex items-start gap-2.5 p-3 rounded border border-blue-200 bg-blue-50/50">
            <input
              type="checkbox"
              className="mt-0.5"
              disabled={!isAdmin}
              checked={settings.readOnlyMode}
              onChange={(e) => {
                if (!e.target.checked && settings.readOnlyMode) {
                  setManagedAck(false);
                  setManagedModalOpen(true);
                } else {
                  setSettings({ ...settings, readOnlyMode: true });
                }
              }}
            />
            <span>
              <span className="font-semibold text-slate-900 block">Read-Only Inventory Mode</span>
              <span className="text-[11px] text-slate-600">
                Blocks scheduling, deployments, backups, and patch staging server-side while keeping
                hardware/software scanning and asset management enabled.
              </span>
            </span>
          </label>
          <label className="flex items-start gap-2.5 p-3 rounded border border-blue-200 bg-blue-50/50">
            <input
              type="checkbox"
              className="mt-0.5"
              disabled={!isAdmin}
              checked={settings.manualScanOnly}
              onChange={(e) =>
                setSettings({ ...settings, manualScanOnly: e.target.checked })
              }
            />
            <span>
              <span className="font-semibold text-slate-900 block">Manual Scan Only</span>
              <span className="text-[11px] text-slate-600">
                Disables automatic background scanning and polling; scans only run when triggered
                manually.
              </span>
            </span>
          </label>
          <label className="flex items-center gap-2.5 p-3 rounded border border-slate-200">
            <input
              type="checkbox"
              disabled={!isAdmin}
              checked={settings.requireSecondApproverForCritical}
              onChange={(e) =>
                setSettings({ ...settings, requireSecondApproverForCritical: e.target.checked })
              }
            />
            <span>Require 2 independent approvers for Critical updates</span>
          </label>
          <label className="flex items-center gap-2.5 p-3 rounded border border-slate-200">
            <input
              type="checkbox"
              disabled={!isAdmin}
              checked={settings.requireSecondApproverForProdInfra}
              onChange={(e) =>
                setSettings({ ...settings, requireSecondApproverForProdInfra: e.target.checked })
              }
            />
            <span>Require 2 approvers for production network &amp; storage firmware</span>
          </label>
          <label className="flex items-center gap-2.5 p-3 rounded border border-slate-200">
            <input
              type="checkbox"
              disabled={!isAdmin}
              checked={settings.requireBackupBeforeFirmware}
              onChange={(e) =>
                setSettings({ ...settings, requireBackupBeforeFirmware: e.target.checked })
              }
            />
            <span>Block network/storage firmware deployment without recent verified backup</span>
          </label>
          <div className="grid grid-cols-2 gap-2">
            <div className="p-2.5 rounded border border-slate-200">
              <div className="text-[11px] text-slate-500">Default Failure Auto-Pause %</div>
              <input
                type="number"
                disabled={!isAdmin}
                value={settings.defaultFailureThresholdPercent}
                onChange={(e) =>
                  setSettings({
                    ...settings,
                    defaultFailureThresholdPercent: Number(e.target.value),
                  })
                }
                className="w-full mt-1 font-mono text-xs border border-slate-300 rounded px-2 py-1"
              />
            </div>
            <div className="p-2.5 rounded border border-slate-200">
              <div className="text-[11px] text-slate-500">Stale Asset Threshold (hrs)</div>
              <input
                type="number"
                disabled={!isAdmin}
                value={settings.staleAssetHours}
                onChange={(e) =>
                  setSettings({ ...settings, staleAssetHours: Number(e.target.value) })
                }
                className="w-full mt-1 font-mono text-xs border border-slate-300 rounded px-2 py-1"
              />
            </div>
            <div className="p-2.5 rounded border border-slate-200">
              <div className="text-[11px] text-slate-500">Connector Token TTL (min)</div>
              <input
                type="number"
                min={10}
                max={1440}
                disabled={!isAdmin}
                value={settings.connectorTokenTtlMinutes}
                onChange={(e) =>
                  setSettings({ ...settings, connectorTokenTtlMinutes: Number(e.target.value) })
                }
                className="w-full mt-1 font-mono text-xs border border-slate-300 rounded px-2 py-1"
              />
            </div>
            <div className="p-2.5 rounded border border-slate-200">
              <div className="text-[11px] text-slate-500">Audit Retention (days)</div>
              <input
                type="number"
                min={1}
                max={3650}
                disabled={!isAdmin}
                value={settings.auditRetentionDays ?? 365}
                onChange={(e) =>
                  setSettings({ ...settings, auditRetentionDays: Number(e.target.value) })
                }
                className="w-full mt-1 font-mono text-xs border border-slate-300 rounded px-2 py-1"
              />
            </div>
          </div>
        </div>

        <div className="border-t border-slate-200 pt-4 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-semibold text-slate-800">Alerting &amp; Notification Channels</div>
            {settings.alertLastDispatchStatus && (
              <span className="text-[11px] font-mono text-slate-600">
                Last webhook: {settings.alertLastDispatchStatus}
                {settings.alertLastDispatchAt
                  ? ` (${formatShortDate(settings.alertLastDispatchAt)})`
                  : ''}
              </span>
            )}
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="block text-[11px] text-slate-500 mb-1">
                Alert Digest Email Recipients
              </label>
              <input
                type="text"
                disabled={!isAdmin}
                value={settings.alertEmailRecipients}
                placeholder="secops@yourdomain.com"
                onChange={(e) =>
                  setSettings({ ...settings, alertEmailRecipients: e.target.value })
                }
                className="w-full font-mono text-xs border border-slate-300 rounded px-2.5 py-1.5"
              />
              <div className="mt-1 text-[11px] text-amber-700">
                {workspace.smtpConfigured
                  ? 'SMTP host detected — email digests active.'
                  : 'SMTP_HOST is not configured — email digests will not send until an SMTP relay is set. Use the live HTTPS webhook below for immediate alert delivery.'}
              </div>
            </div>
            <div>
              <label className="block text-[11px] text-slate-500 mb-1">
                SIEM / Slack / Teams Webhook URL (HTTPS)
              </label>
              <div className="flex gap-2">
                <input
                  type="url"
                  disabled={!isAdmin}
                  value={settings.alertWebhookUrl || ''}
                  placeholder="https://hooks.slack.com/services/..."
                  onChange={(e) => {
                    setWebhookFeedback(null);
                    setSettings({ ...settings, alertWebhookUrl: e.target.value });
                  }}
                  className="flex-1 min-w-0 font-mono text-xs border border-slate-300 rounded px-2.5 py-1.5"
                />
                {isAdmin && (
                  <button
                    type="button"
                    disabled={webhookBusy || !(settings.alertWebhookUrl || '').trim()}
                    onClick={async () => {
                      setWebhookBusy(true);
                      setWebhookFeedback(null);
                      try {
                        const res = await api.testAlertWebhook(settings.alertWebhookUrl || '');
                        setSettings(res.settings);
                        setWebhookFeedback({
                          ok: true,
                          msg: `Test delivered (HTTP ${res.result.statusCode}).`,
                        });
                        onNotify(`Alert webhook test delivered (HTTP ${res.result.statusCode}).`);
                      } catch (err) {
                        const msg = err instanceof Error ? err.message : 'Webhook test failed.';
                        setWebhookFeedback({ ok: false, msg });
                        onNotify(msg, true);
                      } finally {
                        setWebhookBusy(false);
                      }
                    }}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 disabled:opacity-45 shrink-0"
                  >
                    <Send className="w-3 h-3" />
                    <span>{webhookBusy ? 'Sending...' : 'Test'}</span>
                  </button>
                )}
              </div>
              {webhookFeedback && (
                <div
                  className={`mt-1 text-[11px] ${
                    webhookFeedback.ok ? 'text-emerald-700' : 'text-red-700'
                  }`}
                >
                  {webhookFeedback.msg}
                </div>
              )}
            </div>
            <label className="flex items-center gap-2.5 p-2.5 rounded border border-slate-200">
              <input
                type="checkbox"
                disabled={!isAdmin}
                checked={settings.alertWebhookEnabled}
                onChange={(e) =>
                  setSettings({ ...settings, alertWebhookEnabled: e.target.checked })
                }
              />
              <span>Dispatch critical alerts to configured HTTPS webhook</span>
            </label>
            <label className="flex items-center gap-2.5 p-2.5 rounded border border-slate-200">
              <input
                type="checkbox"
                disabled={!isAdmin}
                checked={settings.alertOnKevMissing}
                onChange={(e) =>
                  setSettings({ ...settings, alertOnKevMissing: e.target.checked })
                }
              />
              <span>Alert on unpatched Known Exploited Vulnerabilities (KEV)</span>
            </label>
            <label className="flex items-center gap-2.5 p-2.5 rounded border border-slate-200">
              <input
                type="checkbox"
                disabled={!isAdmin}
                checked={settings.alertOnDeploymentFailure}
                onChange={(e) =>
                  setSettings({ ...settings, alertOnDeploymentFailure: e.target.checked })
                }
              />
              <span>Alert on failed or auto-paused deployments</span>
            </label>
            <label className="flex items-center gap-2.5 p-2.5 rounded border border-slate-200">
              <input
                type="checkbox"
                disabled={!isAdmin}
                checked={settings.alertOnStaleConnector}
                onChange={(e) =>
                  setSettings({ ...settings, alertOnStaleConnector: e.target.checked })
                }
              />
              <span>Alert on unreachable assets &amp; degraded connectors</span>
            </label>
          </div>
        </div>

        <div className="border-t border-slate-200 pt-4 space-y-3 text-xs">
          <div className="font-semibold text-slate-800">
            Central Local Patch Storage &amp; Bandwidth Optimization
          </div>
          <p className="text-[11px] text-slate-500">
            Collect or drop required patches once into a manual local storage directory so 500+
            devices update from central storage instead of downloading separately over WAN.
          </p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="md:col-span-2">
              <label className="block text-[11px] text-slate-500 mb-1">
                Manual Local Storage Path
              </label>
              <input
                type="text"
                disabled={!isAdmin}
                value={settings.localPatchRepoPath}
                placeholder="./patch-repository"
                onChange={(e) =>
                  setSettings({ ...settings, localPatchRepoPath: e.target.value })
                }
                className="w-full max-w-lg font-mono text-xs border border-slate-300 rounded px-2.5 py-1.5"
              />
              <div className="text-[11px] text-slate-500 font-mono mt-1">
                Resolved path: {workspace.resolvedPatchRepoPath}
              </div>
            </div>
            <label className="flex items-center gap-2.5 p-2.5 rounded border border-slate-200">
              <input
                type="checkbox"
                disabled={!isAdmin}
                checked={settings.preferLocalPatchRepo}
                onChange={(e) =>
                  setSettings({ ...settings, preferLocalPatchRepo: e.target.checked })
                }
              />
              <span>Deliver updates from staged local patch storage first (save WAN bandwidth)</span>
            </label>
            <label className="flex items-center gap-2.5 p-2.5 rounded border border-slate-200">
              <input
                type="checkbox"
                disabled={!isAdmin}
                checked={settings.requireStagedPackageChecksum}
                onChange={(e) =>
                  setSettings({ ...settings, requireStagedPackageChecksum: e.target.checked })
                }
              />
              <span>Require SHA-256 checksum verification before delivering staged files</span>
            </label>
          </div>
        </div>

        {isAdmin && (
          <button
            onClick={() => onUpdateSettings(settings)}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800"
          >
            Save Policy Settings
          </button>
        )}
      </section>

      {/* Restricted Credential References */}
      <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-blue-700" />
            <span>Restricted Credential References (Server-Side AES-256-GCM Vault)</span>
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Secrets are encrypted server-side and never transmitted to browser state, logs, or CSV
            exports.
          </p>
        </div>

        {isAdmin && (
          <div className="grid grid-cols-1 sm:grid-cols-5 gap-2 text-xs bg-slate-50 border border-slate-200 rounded-lg p-3">
            <input
              value={credName}
              onChange={(e) => setCredName(e.target.value)}
              placeholder="Profile name"
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5"
            />
            <select
              value={credProtocol}
              onChange={(e) => setCredProtocol(e.target.value as CredentialRef['protocol'])}
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5"
            >
              <option value="WinRM / Kerberos">WinRM / Kerberos</option>
              <option value="SNMPv3">SNMPv3</option>
              <option value="SSH Ed25519">SSH Ed25519</option>
              <option value="Vendor API Token">Vendor API Token</option>
            </select>
            <input
              value={credScope}
              onChange={(e) => setCredScope(e.target.value)}
              placeholder="Target scope"
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5"
            />
            <input
              type="password"
              value={credSecret}
              onChange={(e) => setCredSecret(e.target.value)}
              placeholder="Secret material (vaulted)"
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5"
            />
            <button
              onClick={async () => {
                if (!credName || !credSecret) return;
                await onCreateCredentialRef({
                  name: credName,
                  protocol: credProtocol,
                  scope: credScope,
                  secretMaterial: credSecret,
                });
                setCredName('');
                setCredScope('');
                setCredSecret('');
              }}
              className="inline-flex items-center justify-center gap-1 px-3 py-1.5 rounded bg-blue-700 text-white font-medium hover:bg-blue-800"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Store Ref</span>
            </button>
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border border-slate-200">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th className="px-3 py-2 font-medium">Profile Name</th>
                <th className="px-3 py-2 font-medium">Protocol</th>
                <th className="px-3 py-2 font-medium">Scope</th>
                <th className="px-3 py-2 font-medium">Vault Key ID</th>
                <th className="px-3 py-2 font-medium">Status</th>
                <th className="px-3 py-2 font-medium">Last Rotated</th>
                {isAdmin && <th className="px-3 py-2 font-medium text-right">Actions</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {workspace.credentialRefs.length === 0 ? (
                <tr>
                  <td colSpan={isAdmin ? 7 : 6} className="px-4 py-6 text-center text-slate-500">
                    No vaulted credential profiles stored yet.
                  </td>
                </tr>
              ) : (
                workspace.credentialRefs.map((cr) => (
                  <tr key={cr.id}>
                    <td className="px-3 py-2 font-medium text-slate-900">
                      {editingCredId === cr.id ? (
                        <input
                          value={editCredName}
                          onChange={(e) => setEditCredName(e.target.value)}
                          className="w-full rounded border border-slate-300 px-2 py-1 text-xs"
                        />
                      ) : (
                        cr.name
                      )}
                    </td>
                    <td className="px-3 py-2">
                      {editingCredId === cr.id ? (
                        <select
                          value={editCredProtocol}
                          onChange={(e) =>
                            setEditCredProtocol(e.target.value as CredentialRef['protocol'])
                          }
                          className="rounded border border-slate-300 px-2 py-1 text-xs bg-white"
                        >
                          <option value="WinRM / Kerberos">WinRM / Kerberos</option>
                          <option value="SNMPv3">SNMPv3</option>
                          <option value="SSH Ed25519">SSH Ed25519</option>
                          <option value="Vendor API Token">Vendor API Token</option>
                        </select>
                      ) : (
                        cr.protocol
                      )}
                    </td>
                    <td className="px-3 py-2 text-slate-600">
                      {editingCredId === cr.id ? (
                        <input
                          value={editCredScope}
                          onChange={(e) => setEditCredScope(e.target.value)}
                          className="w-full rounded border border-slate-300 px-2 py-1 text-xs"
                        />
                      ) : (
                        cr.scope
                      )}
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] text-slate-500">
                      {cr.vaultKeyId}
                      {cr.keyVersion ? ` (v${cr.keyVersion})` : ''}
                    </td>
                    <td className="px-3 py-2">
                      <StatusBadge
                        label={cr.secretPresent === false ? 'Missing' : 'Persisted'}
                        toneOverride={cr.secretPresent === false ? 'danger' : 'success'}
                        compact
                      />
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] text-slate-600 tabular-nums">
                      {formatShortDate(cr.rotatedAt)}
                    </td>
                    {isAdmin && (
                      <td className="px-3 py-2 text-right">
                        {editingCredId === cr.id ? (
                          <div className="inline-flex items-center gap-1">
                            <button
                              onClick={async () => {
                                try {
                                  await api.updateCredentialRef(cr.id, {
                                    name: editCredName,
                                    protocol: editCredProtocol,
                                    scope: editCredScope,
                                  });
                                  setEditingCredId(null);
                                  await onRefreshWorkspace();
                                  onNotify('Credential profile updated.');
                                } catch (err) {
                                  onNotify(
                                    err instanceof Error ? err.message : 'Update failed',
                                    true
                                  );
                                }
                              }}
                              className="px-2 py-1 rounded bg-blue-700 text-white text-[11px]"
                            >
                              Save
                            </button>
                            <button
                              onClick={() => setEditingCredId(null)}
                              className="px-2 py-1 rounded border border-slate-300 text-slate-600 text-[11px]"
                            >
                              Cancel
                            </button>
                          </div>
                        ) : rotatingCredId === cr.id ? (
                          <div className="inline-flex items-center gap-1">
                            <input
                              type="password"
                              value={rotateSecretVal}
                              onChange={(e) => setRotateSecretVal(e.target.value)}
                              placeholder="New secret"
                              className="w-28 rounded border border-slate-300 px-2 py-1 text-[11px]"
                            />
                            <button
                              disabled={!rotateSecretVal.trim()}
                              onClick={async () => {
                                await onRotateCredentialRef(cr.id, rotateSecretVal.trim());
                                setRotatingCredId(null);
                                setRotateSecretVal('');
                              }}
                              className="px-2 py-1 rounded bg-blue-700 text-white text-[11px] disabled:opacity-45"
                            >
                              Save
                            </button>
                            <button
                              onClick={() => {
                                setRotatingCredId(null);
                                setRotateSecretVal('');
                              }}
                              className="px-2 py-1 rounded border border-slate-300 text-slate-600 text-[11px]"
                            >
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <div className="inline-flex items-center gap-1">
                            <button
                              onClick={async () => {
                                try {
                                  const res = await api.testCredentialRef(cr.id);
                                  onNotify(
                                    `Vault decrypt OK for ${cr.name} (v${res.keyVersion}, ${res.byteLength} bytes).`
                                  );
                                } catch (err) {
                                  onNotify(
                                    err instanceof Error ? err.message : 'Vault test failed',
                                    true
                                  );
                                }
                              }}
                              title="Verify vault encryption integrity"
                              className="p-1.5 rounded border border-emerald-200 text-emerald-700 hover:bg-emerald-50"
                            >
                              <ShieldCheck className="w-3 h-3" />
                            </button>
                            <button
                              onClick={() => {
                                setEditingCredId(cr.id);
                                setEditCredName(cr.name);
                                setEditCredProtocol(cr.protocol);
                                setEditCredScope(cr.scope);
                              }}
                              title="Edit metadata"
                              className="p-1.5 rounded border border-slate-300 text-slate-600 hover:bg-slate-50"
                            >
                              <Edit3 className="w-3 h-3" />
                            </button>
                            <button
                              onClick={() => setRotatingCredId(cr.id)}
                              className="px-2 py-1 rounded border border-slate-300 text-slate-700 hover:bg-slate-50"
                            >
                              Rotate
                            </button>
                            <button
                              onClick={() => onDeleteCredentialRef(cr.id)}
                              className="p-1.5 rounded border border-red-200 text-red-700 hover:bg-red-50"
                              title="Delete secret"
                            >
                              <Trash2 className="w-3 h-3" />
                            </button>
                          </div>
                        )}
                      </td>
                    )}
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Role-Based Access Directory */}
      <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">
            Authorized Accounts &amp; RBAC Matrix
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Provision independent Operator, Approver, Auditor, and Administrator accounts to enforce
            dual-approval segregation of duties.
          </p>
        </div>

        {isAdmin && (
          <div className="grid grid-cols-1 sm:grid-cols-6 gap-2 text-xs bg-slate-50 border border-slate-200 rounded-lg p-3">
            <input
              value={userName}
              onChange={(e) => setUserName(e.target.value)}
              placeholder="Full name"
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5"
            />
            <input
              type="email"
              value={userEmail}
              onChange={(e) => setUserEmail(e.target.value)}
              placeholder="Email address"
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5"
            />
            <select
              value={userRole}
              onChange={(e) => setUserRole(e.target.value as UserRole)}
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5"
            >
              <option value="Administrator">Administrator</option>
              <option value="Operator">Operator</option>
              <option value="Approver">Approver</option>
              <option value="Auditor">Auditor</option>
              <option value="Read-only user">Read-only user</option>
            </select>
            <input
              value={userDept}
              onChange={(e) => setUserDept(e.target.value)}
              placeholder="Department"
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5"
            />
            <input
              type="password"
              value={userPassword}
              onChange={(e) => setUserPassword(e.target.value)}
              placeholder="Initial password (8+)"
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5"
            />
            <button
              disabled={!userName.trim() || !userEmail.trim() || userPassword.length < 8}
              onClick={async () => {
                if (!userName.trim() || !userEmail.trim() || userPassword.length < 8) return;
                await onCreateUser({
                  name: userName.trim(),
                  email: userEmail.trim(),
                  role: userRole,
                  department: userDept.trim() || 'Operations',
                  password: userPassword,
                });
                setUserName('');
                setUserEmail('');
                setUserPassword('');
              }}
              className="inline-flex items-center justify-center gap-1 px-3 py-1.5 rounded bg-blue-700 text-white font-medium hover:bg-blue-800 disabled:opacity-45"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Add Account</span>
            </button>
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border border-slate-200">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th className="px-3 py-2 font-medium">User</th>
                <th className="px-3 py-2 font-medium">Email</th>
                <th className="px-3 py-2 font-medium">Role</th>
                <th className="px-3 py-2 font-medium">Department</th>
                <th className="px-3 py-2 font-medium">Status</th>
                {isAdmin && <th className="px-3 py-2 font-medium text-right">Action</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {workspace.users.map((u: UserAccount) => (
                <tr key={u.id}>
                  <td className="px-3 py-2 font-medium text-slate-900">
                    {editingUserId === u.id ? (
                      <input
                        value={editUserName}
                        onChange={(e) => setEditUserName(e.target.value)}
                        className="w-full rounded border border-slate-300 px-2 py-1 text-xs"
                      />
                    ) : (
                      u.name
                    )}
                  </td>
                  <td className="px-3 py-2 font-mono text-[11px] text-slate-600">{u.email}</td>
                  <td className="px-3 py-2 font-semibold text-blue-800">
                    {editingUserId === u.id ? (
                      <select
                        value={editUserRole}
                        onChange={(e) => setEditUserRole(e.target.value as UserRole)}
                        className="rounded border border-slate-300 px-2 py-1 text-xs bg-white font-normal text-slate-800"
                      >
                        <option value="Administrator">Administrator</option>
                        <option value="Operator">Operator</option>
                        <option value="Approver">Approver</option>
                        <option value="Auditor">Auditor</option>
                        <option value="Read-only user">Read-only user</option>
                      </select>
                    ) : (
                      u.role
                    )}
                  </td>
                  <td className="px-3 py-2 text-slate-600">
                    {editingUserId === u.id ? (
                      <input
                        value={editUserDept}
                        onChange={(e) => setEditUserDept(e.target.value)}
                        className="w-full rounded border border-slate-300 px-2 py-1 text-xs"
                      />
                    ) : (
                      u.department
                    )}
                  </td>
                  <td className="px-3 py-2">
                    <StatusBadge label={u.active ? 'Online' : 'Offline'} compact />
                  </td>
                  {isAdmin && (
                    <td className="px-3 py-2 text-right">
                      {editingUserId === u.id ? (
                        <div className="inline-flex items-center gap-1">
                          <button
                            onClick={async () => {
                              try {
                                await api.updateUser(u.id, {
                                  name: editUserName,
                                  department: editUserDept,
                                  role: editUserRole,
                                });
                                setEditingUserId(null);
                                await onRefreshWorkspace();
                                onNotify(`Updated account for ${editUserName}.`);
                              } catch (err) {
                                onNotify(
                                  err instanceof Error ? err.message : 'Update failed',
                                  true
                                );
                              }
                            }}
                            className="px-2 py-1 rounded bg-blue-700 text-white text-[11px]"
                          >
                            Save
                          </button>
                          <button
                            onClick={() => setEditingUserId(null)}
                            className="px-2 py-1 rounded border border-slate-300 text-slate-600 text-[11px]"
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <div className="inline-flex items-center gap-1">
                          <button
                            onClick={() => {
                              setEditingUserId(u.id);
                              setEditUserName(u.name);
                              setEditUserDept(u.department);
                              setEditUserRole(u.role);
                            }}
                            title="Edit user profile & role"
                            className="p-1.5 rounded border border-slate-300 text-slate-600 hover:bg-slate-50"
                          >
                            <Edit3 className="w-3 h-3" />
                          </button>
                          <button
                            onClick={() => onToggleUserActive(u.id, !u.active)}
                            className="px-2 py-1 rounded border border-slate-300 text-slate-700 hover:bg-slate-50"
                          >
                            {u.active ? 'Deactivate' : 'Activate'}
                          </button>
                          {u.id !== workspace.currentUser.id && (
                            <button
                              onClick={async () => {
                                try {
                                  await api.deleteUser(u.id);
                                  await onRefreshWorkspace();
                                  onNotify(`Deleted account ${u.email}.`);
                                } catch (err) {
                                  onNotify(
                                    err instanceof Error ? err.message : 'Delete failed',
                                    true
                                  );
                                }
                              }}
                              title="Delete account"
                              className="p-1.5 rounded border border-red-200 text-red-700 hover:bg-red-50"
                            >
                              <Trash2 className="w-3 h-3" />
                            </button>
                          )}
                        </div>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Database Backup & Clear All */}
      {isAdmin && (
        <section className="rounded-lg border border-red-200 bg-white p-4 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
                <Trash2 className="w-4 h-4 text-red-700" />
                <span>Database Backup &amp; Reset</span>
              </h3>
              <p className="text-xs text-slate-600 mt-0.5">
                Clear All first exports every database table to a multi-sheet Excel (
                <span className="font-mono">.xlsx</span>) workbook and only wipes the database after
                the download succeeds. Your active Administrator account and default rings are kept.
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                setClearConfirmInput('');
                setClearError(null);
                setClearModalOpen(true);
              }}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg border border-red-300 bg-red-50 text-red-800 hover:bg-red-100 whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Clear All</span>
            </button>
          </div>
          <div className="text-[11px] text-slate-500 tabular-nums">
            Current database: {workspace.assets.length} assets · {workspace.installedSoftware.length}{' '}
            software items · {workspace.updates.length} updates · {workspace.auditLog.length} audit
            events
          </div>
        </section>
      )}

      {clearModalOpen && (
        <div
          onClick={(e) => {
            if (!clearBusy && e.target === e.currentTarget) setClearModalOpen(false);
          }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-md rounded-lg bg-white border border-slate-200 p-5 space-y-3 shadow-xl text-xs">
            <h3 className="text-base font-semibold text-slate-900">Export Excel &amp; Clear All</h3>
            <p className="text-slate-600 leading-relaxed">
              This will automatically download a full Excel backup (
              <span className="font-mono">.xlsx</span>) of all assets, hardware specs, software
              versions, updates, settings, and audit logs first. Only after the Excel export
              completes will the database be cleared.
            </p>
            <p className="text-[11px] text-slate-500">
              Vaulted secret values are never included in exports (metadata only). If the Excel
              export fails, no data will be deleted.
            </p>
            <div>
              <label className="block font-medium text-slate-700 mb-1">
                Type <span className="font-mono text-red-700">CLEAR ALL</span> to confirm
              </label>
              <input
                type="text"
                autoFocus
                disabled={clearBusy}
                value={clearConfirmInput}
                onChange={(e) => setClearConfirmInput(e.target.value)}
                placeholder="CLEAR ALL"
                className="w-full font-mono text-xs rounded-lg border border-slate-300 px-3 py-2"
              />
            </div>
            {clearError && (
              <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-red-800">
                {clearError}
              </div>
            )}
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                disabled={clearBusy}
                onClick={() => setClearModalOpen(false)}
                className="px-3.5 py-2 rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50 disabled:opacity-45"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={clearBusy || clearConfirmInput.trim() !== 'CLEAR ALL'}
                onClick={async () => {
                  setClearBusy(true);
                  setClearError(null);
                  try {
                    await onClearAll();
                    setClearModalOpen(false);
                    setClearConfirmInput('');
                  } catch (err) {
                    setClearError(
                      err instanceof Error
                        ? err.message
                        : 'Export or reset failed. Database was not cleared.'
                    );
                  } finally {
                    setClearBusy(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-4 py-2 font-medium rounded-lg bg-red-700 text-white hover:bg-red-800 disabled:opacity-45"
              >
                <Download className="w-3.5 h-3.5" />
                <span>{clearBusy ? 'Exporting & Clearing...' : 'Export Excel & Clear All'}</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {managedModalOpen && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) setManagedModalOpen(false);
          }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-md rounded-lg bg-white border border-slate-200 p-5 space-y-3 shadow-xl text-xs">
            <h3 className="text-base font-semibold text-slate-900 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-600" />
              <span>Disable Read-Only Mode?</span>
            </h3>
            <p className="text-slate-600 leading-relaxed">
              Disabling Read-Only Inventory Mode unlocks <strong>Managed Mode</strong>, enabling
              Deployments, Approvals, Maintenance Windows, Configuration Backups, and Local Patch
              Storage modifications (collecting, uploading, replacing, and deleting staged files).
            </p>
            <div className="rounded border border-slate-200 bg-slate-50 p-3 space-y-1.5">
              <div className="font-semibold text-slate-800">Prerequisite Checklist</div>
              <div className="flex items-center justify-between">
                <span className="text-slate-600">Dual-approver gate for Critical updates</span>
                <span
                  className={
                    settings.requireSecondApproverForCritical
                      ? 'text-emerald-700 font-medium'
                      : 'text-amber-700 font-medium'
                  }
                >
                  {settings.requireSecondApproverForCritical ? 'Enabled' : 'Disabled (Warning)'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-600">Vaulted credential references</span>
                <span
                  className={
                    workspace.credentialRefs.length > 0
                      ? 'text-emerald-700 font-medium'
                      : 'text-amber-700 font-medium'
                  }
                >
                  {workspace.credentialRefs.length} configured
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-600">Online site connectors</span>
                <span
                  className={
                    workspace.connectors.some((c) => c.status === 'Online')
                      ? 'text-emerald-700 font-medium'
                      : 'text-amber-700 font-medium'
                  }
                >
                  {workspace.connectors.filter((c) => c.status === 'Online').length} online
                </span>
              </div>
            </div>
            <label className="flex items-start gap-2 pt-1 text-slate-700">
              <input
                type="checkbox"
                checked={managedAck}
                onChange={(e) => setManagedAck(e.target.checked)}
                className="mt-0.5"
              />
              <span>
                I understand this enables write operations and patch staging/deployment controls.
              </span>
            </label>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setManagedModalOpen(false)}
                className="px-3.5 py-2 rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50"
              >
                Keep Read-Only
              </button>
              <button
                type="button"
                disabled={!managedAck}
                onClick={async () => {
                  const next = { ...settings, readOnlyMode: false };
                  setSettings(next);
                  setManagedModalOpen(false);
                  await onUpdateSettings({ readOnlyMode: false });
                }}
                className="px-4 py-2 font-medium rounded-lg bg-amber-600 text-white hover:bg-amber-700 disabled:opacity-45"
              >
                Enable Managed Mode
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
