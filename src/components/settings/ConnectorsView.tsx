import {
  Activity,
  Archive,
  Ban,
  Cable,
  Check,
  Copy,
  Edit3,
  Plus,
  RefreshCw,
  Trash2,
} from "lucide-react";
import { useMemo, useState } from "react";
import type { Connector } from "../../../shared/types.ts";
import { api, type WorkspacePayload } from "../../api.ts";
import { formatShortDate, StatusBadge } from "../ui/StatusBadge.tsx";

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
  }) => Promise<{ connector: Connector; token: string; payloadSigningKey?: string; expiresAt: string }>;
  onRotateToken: (connectorId: string) => Promise<{ token: string; payloadSigningKey?: string; expiresAt: string }>;
  onDeleteConnector: (connectorId: string) => Promise<void>;
  onCaptureBackups: (assetIds: string[]) => Promise<void>;
  onRefreshWorkspace?: () => Promise<void>;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [issuedToken, setIssuedToken] = useState<{
    connectorId: string;
    token: string;
    payloadSigningKey?: string;
    expiresAt: string;
  } | null>(null);
  const [cmdTab, setCmdTab] = useState<'powershell' | 'bash' | 'node'>('powershell');
  const [includeExecuteJobs, setIncludeExecuteJobs] = useState(true);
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
  const [busyConn, setBusyConn] = useState<string | null>(null);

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
    <div className="space-y-3">
      <section className="rounded-lg border border-slate-200 bg-white p-3 space-y-2.5">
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
              disabled={!connName.trim() || !connSite.trim() || busyConn === 'register'}
              onClick={async () => {
                if (!connName.trim() || !connSite.trim() || busyConn === 'register') return;
                setBusyConn('register');
                try {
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
                } catch (err) {
                  onNotify?.(
                    err instanceof Error ? err.message : 'Connector registration failed',
                    true
                  );
                } finally {
                  setBusyConn(null);
                }
              }}
              className="inline-flex items-center justify-center gap-1 px-3 py-1.5 rounded bg-blue-700 text-white font-medium hover:bg-blue-800 disabled:opacity-45 whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>{busyConn === 'register' ? 'Registering...' : 'Register Connector'}</span>
            </button>
          </div>
        )}

        {issuedToken && (() => {
          const base = agentBaseUrl.trim().replace(/\/+$/, '') || window.location.origin;
          const jobFlags =
            includeExecuteJobs && issuedToken.payloadSigningKey
              ? ` --execute-jobs --signing-key="${issuedToken.payloadSigningKey}"`
              : '';
          const cmd =
            cmdTab === 'powershell'
              ? `Invoke-WebRequest -Uri "${base}/api/connector/agent.mjs" -OutFile "patchpilot-agent.mjs"; node patchpilot-agent.mjs --url="${base}" --id="${issuedToken.connectorId}" --token="${issuedToken.token}"${jobFlags}`
              : cmdTab === 'bash'
                ? `curl -sSL "${base}/api/connector/agent.mjs" -o patchpilot-agent.mjs && node patchpilot-agent.mjs --url="${base}" --id="${issuedToken.connectorId}" --token="${issuedToken.token}"${jobFlags}`
                : `node patchpilot-agent.mjs --url="${base}" --id="${issuedToken.connectorId}" --token="${issuedToken.token}"${jobFlags}`;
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
              {issuedToken.payloadSigningKey && (
                <label className="flex items-center gap-2 text-[11px] text-blue-950 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={includeExecuteJobs}
                    onChange={(e) => setIncludeExecuteJobs(e.target.checked)}
                  />
                  <span>
                    Include <span className="font-mono">--execute-jobs --signing-key</span> so this
                    agent executes queued remote uninstall jobs (requires Admin/root on target host)
                  </span>
                </label>
              )}
              <p className="text-[11px] text-blue-900">
                Expires {formatShortDate(issuedToken.expiresAt)} (hidden after refresh — click
                Rotate Token anytime to issue a fresh command). Add <span className="font-mono">--watch</span> for
                continuous job polling.
              </p>
            </div>
          );
        })()}

        {workspace.connectors.length === 0 ? (
          <div className="rounded-lg border border-slate-200 bg-slate-50 p-4 text-center text-xs text-slate-500">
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
                            disabled={busyConn === c.id}
                            onClick={async () => {
                              setBusyConn(c.id);
                              try {
                                const res = await onRotateToken(c.id);
                                setIssuedToken({
                                  connectorId: c.id,
                                  token: res.token,
                                  expiresAt: res.expiresAt,
                                });
                              } catch (err) {
                                onNotify?.(
                                  err instanceof Error ? err.message : 'Token rotation failed',
                                  true
                                );
                              } finally {
                                setBusyConn(null);
                              }
                            }}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-300 text-slate-700 hover:bg-slate-50 disabled:opacity-45"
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
                  <td colSpan={6} className="px-3 py-4 text-center text-slate-500 space-y-1.5">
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
            <div className="p-4 text-center text-xs text-slate-500">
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
                  <td colSpan={5} className="px-3 py-4 text-center text-slate-500">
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
            <div className="p-4 text-center text-xs text-slate-500">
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
