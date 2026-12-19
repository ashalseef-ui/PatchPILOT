import {
  Activity,
  Archive,
  Cable,
  ChevronLeft,
  ChevronRight,
  Download,
  KeyRound,
  Plus,
  RefreshCw,
  Search,
  Settings as SettingsIcon,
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
import type { WorkspacePayload } from '../api.ts';
import { formatShortDate, StatusBadge } from './StatusBadge.tsx';

export function AuditLogView({ workspace }: { workspace: WorkspacePayload }) {
  const [search, setSearch] = useState('');
  const [actionFilter, setActionFilter] = useState('ALL');
  const [page, setPage] = useState(1);
  const pageSize = 25;

  const actions = useMemo(
    () => Array.from(new Set(workspace.auditLog.map((e) => e.action))).sort(),
    [workspace.auditLog]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return workspace.auditLog.filter((e) => {
      if (actionFilter !== 'ALL' && e.action !== actionFilter) return false;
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
  }, [workspace.auditLog, search, actionFilter]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const currentPage = Math.min(page, totalPages);
  const pageItems = filtered.slice((currentPage - 1) * pageSize, currentPage * pageSize);
  const hasActiveFilters = Boolean(search.trim()) || actionFilter !== 'ALL';

  const resetFilters = () => {
    setSearch('');
    setActionFilter('ALL');
    setPage(1);
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5 bg-white border border-slate-200 rounded-lg p-3.5">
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
        {hasActiveFilters ? (
          <button
            onClick={resetFilters}
            className="px-3 py-1.5 text-xs font-medium rounded-lg border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100"
          >
            Reset Filters
          </button>
        ) : (
          <div className="flex items-center justify-end text-xs text-slate-500 tabular-nums px-1">
            {filtered.length} immutable event(s)
          </div>
        )}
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
                    <td className="px-3 py-2.5 text-[11px] text-slate-600 max-w-xs">
                      <div>From: {ev.previousValue}</div>
                      <div className="font-medium text-slate-900">To: {ev.newValue}</div>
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
  onCaptureBackups,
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
  onCaptureBackups: (assetIds: string[]) => Promise<void>;
}) {
  const [issuedToken, setIssuedToken] = useState<{
    connectorId: string;
    token: string;
    expiresAt: string;
  } | null>(null);
  const [connName, setConnName] = useState('');
  const [connSite, setConnSite] = useState('');
  const [connHost, setConnHost] = useState('');
  const [jobConnFilter, setJobConnFilter] = useState('ALL');
  const [jobStateFilter, setJobStateFilter] = useState('ALL');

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

        {issuedToken && (
          <div className="rounded-lg border border-blue-200 bg-blue-50 p-3.5 text-xs space-y-2">
            <div className="font-semibold text-blue-950">
              One-Time Short-Lived Connector Token Issued ({issuedToken.connectorId})
            </div>
            <p className="font-mono text-[11px] break-all bg-white border border-blue-200 rounded p-2 text-slate-900">
              curl -sSL &quot;{window.location.origin}/api/connector/agent.mjs&quot; -o
              patchpilot-agent.mjs &amp;&amp; node patchpilot-agent.mjs
              --url=&quot;{window.location.origin}&quot; --id=&quot;{issuedToken.connectorId}&quot;
              --token=&quot;{issuedToken.token}&quot;
            </p>
            <p className="text-[11px] text-blue-900">
              Expires {formatShortDate(issuedToken.expiresAt)}. Runs one manual, read-only scan
              (zero background polling) with zero external dependencies on Linux, macOS, or Windows
              and sends hardware + registry/on-device software versions back to this console.
            </p>
          </div>
        )}

        {workspace.connectors.length === 0 ? (
          <div className="rounded-lg border border-slate-200 bg-slate-50 p-6 text-center text-xs text-slate-500">
            No site connectors registered yet. Register a connector above to dispatch authenticated
            remote jobs over outbound HTTPS.
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {workspace.connectors.map((c) => (
              <div key={c.id} className="rounded-lg border border-slate-200 p-4 space-y-2.5 text-xs">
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
                    Version <span className="font-mono">{c.version}</span> · {c.managedAssetCount}{' '}
                    assets
                  </div>
                  <div>Auth: {c.authMode}</div>
                  <div className="tabular-nums">Heartbeat: {formatShortDate(c.lastHeartbeatAt)}</div>
                  <div className="text-slate-500">Adapters: {c.capabilities.join(', ')}</div>
                </div>

                <div className="flex items-center justify-between pt-2 border-t border-slate-200">
                  <span className="font-mono text-[11px] text-slate-500">{c.id}</span>
                  {isAdmin && (
                    <button
                      onClick={async () => {
                        const res = await onRotateToken(c.id);
                        setIssuedToken({
                          connectorId: c.id,
                          token: res.token,
                          expiresAt: res.expiresAt,
                        });
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 text-slate-700 hover:bg-slate-50"
                    >
                      <RefreshCw className="w-3 h-3" />
                      <span>Rotate Token</span>
                    </button>
                  )}
                </div>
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
  onUpdateSettings,
  onCreateCredentialRef,
  onCreateUser,
  onToggleUserActive,
  onClearAll,
}: {
  workspace: WorkspacePayload;
  isAdmin: boolean;
  onUpdateSettings: (patch: Partial<GovernanceSettings>) => Promise<void>;
  onCreateCredentialRef: (payload: {
    name: string;
    protocol: CredentialRef['protocol'];
    scope: string;
    secretMaterial: string;
  }) => Promise<void>;
  onCreateUser: (payload: {
    name: string;
    email: string;
    role: UserRole;
    department: string;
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

  const [userName, setUserName] = useState('');
  const [userEmail, setUserEmail] = useState('');
  const [userRole, setUserRole] = useState<UserRole>('Operator');
  const [userDept, setUserDept] = useState('Operations');

  const [clearModalOpen, setClearModalOpen] = useState(false);
  const [clearConfirmInput, setClearConfirmInput] = useState('');
  const [clearBusy, setClearBusy] = useState(false);
  const [clearError, setClearError] = useState<string | null>(null);

  return (
    <div className="space-y-6">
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
              onChange={(e) =>
                setSettings({ ...settings, readOnlyMode: e.target.checked })
              }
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
          </div>
        </div>

        <div className="border-t border-slate-200 pt-4 space-y-3 text-xs">
          <div className="font-semibold text-slate-800">Alerting &amp; Notification Channels</div>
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
              <span>Dispatch critical alerts to SIEM / Slack webhook</span>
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
                <th className="px-3 py-2 font-medium">Last Rotated</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {workspace.credentialRefs.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                    No vaulted credential profiles stored yet.
                  </td>
                </tr>
              ) : (
                workspace.credentialRefs.map((cr) => (
                  <tr key={cr.id}>
                    <td className="px-3 py-2 font-medium text-slate-900">{cr.name}</td>
                    <td className="px-3 py-2">{cr.protocol}</td>
                    <td className="px-3 py-2 text-slate-600">{cr.scope}</td>
                    <td className="px-3 py-2 font-mono text-[11px] text-slate-500">
                      {cr.vaultKeyId}
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] text-slate-600 tabular-nums">
                      {formatShortDate(cr.rotatedAt)}
                    </td>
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
          <div className="grid grid-cols-1 sm:grid-cols-5 gap-2 text-xs bg-slate-50 border border-slate-200 rounded-lg p-3">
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
            <button
              disabled={!userName.trim() || !userEmail.trim()}
              onClick={async () => {
                if (!userName.trim() || !userEmail.trim()) return;
                await onCreateUser({
                  name: userName.trim(),
                  email: userEmail.trim(),
                  role: userRole,
                  department: userDept.trim() || 'Operations',
                });
                setUserName('');
                setUserEmail('');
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
                  <td className="px-3 py-2 font-medium text-slate-900">{u.name}</td>
                  <td className="px-3 py-2 font-mono text-[11px] text-slate-600">{u.email}</td>
                  <td className="px-3 py-2 font-semibold text-blue-800">{u.role}</td>
                  <td className="px-3 py-2 text-slate-600">{u.department}</td>
                  <td className="px-3 py-2">
                    <StatusBadge label={u.active ? 'Online' : 'Offline'} compact />
                  </td>
                  {isAdmin && (
                    <td className="px-3 py-2 text-right">
                      <button
                        onClick={() => onToggleUserActive(u.id, !u.active)}
                        className="px-2 py-1 rounded border border-slate-300 text-slate-700 hover:bg-slate-50"
                      >
                        {u.active ? 'Deactivate' : 'Activate'}
                      </button>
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
    </div>
  );
}
