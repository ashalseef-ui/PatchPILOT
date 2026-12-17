import {
  Archive,
  Cable,
  KeyRound,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Settings as SettingsIcon,
} from 'lucide-react';
import React, { useMemo, useState } from 'react';
import type { CredentialRef, GovernanceSettings } from '../../shared/types.ts';
import type { WorkspacePayload } from '../api.ts';
import { formatShortDate, SimulatedTag, StatusBadge } from './StatusBadge.tsx';

export function AuditLogView({ workspace }: { workspace: WorkspacePayload }) {
  const [search, setSearch] = useState('');
  const [actionFilter, setActionFilter] = useState('ALL');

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

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 bg-white border border-slate-200 rounded-lg p-3.5">
        <div className="sm:col-span-2 relative">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search actor, target, reason, correlation ID..."
            className="w-full pl-9 pr-3 py-1.5 text-xs rounded-lg border border-slate-300"
          />
        </div>
        <select
          value={actionFilter}
          onChange={(e) => setActionFilter(e.target.value)}
          className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
        >
          <option value="ALL">All Actions ({workspace.auditLog.length})</option>
          {actions.map((a) => (
            <option key={a} value={a}>
              {a}
            </option>
          ))}
        </select>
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
              {filtered.map((ev) => (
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
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="md:hidden space-y-2.5">
        {filtered.map((ev) => (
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
        ))}
      </div>
    </div>
  );
}

export function ConnectorsView({
  workspace,
  isAdmin,
  canOperate,
  onRotateToken,
  onCaptureBackups,
}: {
  workspace: WorkspacePayload;
  isAdmin: boolean;
  canOperate: boolean;
  onRotateToken: (connectorId: string) => Promise<{ token: string; expiresAt: string }>;
  onCaptureBackups: (assetIds: string[]) => Promise<void>;
}) {
  const [issuedToken, setIssuedToken] = useState<{
    connectorId: string;
    token: string;
    expiresAt: string;
  } | null>(null);

  const networkAndStorageAssets = workspace.assets.filter((a) =>
    ['Network Switch', 'Firewall', 'Router', 'Storage Array'].includes(a.assetType)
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
            WinRM, SNMPv3, SSH, and Storage API jobs inside private networks.
          </p>
        </div>

        {issuedToken && (
          <div className="rounded-lg border border-blue-200 bg-blue-50 p-3.5 text-xs space-y-1.5">
            <div className="font-semibold text-blue-950">
              One-Time Short-Lived Connector Token Issued ({issuedToken.connectorId})
            </div>
            <p className="font-mono text-[11px] break-all bg-white border border-blue-200 rounded p-2 text-slate-900">
              PATCHPILOT_CONNECTOR_TOKEN=&quot;{issuedToken.token}&quot;
            </p>
            <p className="text-[11px] text-blue-900">
              Expires {formatShortDate(issuedToken.expiresAt)}. Run{' '}
              <span className="font-mono">npx tsx connector/onprem-connector.ts</span> inside the
              target segment.
            </p>
          </div>
        )}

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
                {c.isSimulated && <SimulatedTag />}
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
      </section>

      {/* Configuration Backups Ledger */}
      <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Archive className="w-4 h-4 text-blue-700" />
            <h3 className="text-sm font-semibold text-slate-900">
              Network &amp; Storage Configuration Backups ({workspace.configurationBackups.length})
            </h3>
          </div>
          {canOperate && (
            <button
              onClick={() => onCaptureBackups(networkAndStorageAssets.map((a) => a.id))}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800"
            >
              <Archive className="w-3.5 h-3.5" />
              <span>Backup All Network &amp; Storage (Simulated)</span>
            </button>
          )}
        </div>
        <div className="overflow-x-auto">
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
              {workspace.configurationBackups.map((bak) => {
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
                      <div className="flex items-center gap-1.5">
                        <StatusBadge label={bak.status} compact />
                        {bak.isSimulated && <SimulatedTag />}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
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
  onResetDemo,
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
  onResetDemo: () => Promise<void>;
}) {
  const [settings, setSettings] = useState(workspace.settings);
  const [credName, setCredName] = useState('');
  const [credProtocol, setCredProtocol] =
    useState<CredentialRef['protocol']>('WinRM / Kerberos');
  const [credScope, setCredScope] = useState('');
  const [credSecret, setCredSecret] = useState('');

  return (
    <div className="space-y-6">
      {/* Governance Policies */}
      <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-4">
        <div className="flex items-center justify-between">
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
          {isAdmin && (
            <button
              onClick={onResetDemo}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Reset Demo Dataset</span>
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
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
              {workspace.credentialRefs.map((cr) => (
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
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Role-Based Access Directory */}
      <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
        <h3 className="text-sm font-semibold text-slate-900">
          Authorized Accounts &amp; RBAC Matrix
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left border border-slate-200">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th className="px-3 py-2 font-medium">User</th>
                <th className="px-3 py-2 font-medium">Email</th>
                <th className="px-3 py-2 font-medium">Role</th>
                <th className="px-3 py-2 font-medium">Department</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {workspace.users.map((u) => (
                <tr key={u.id}>
                  <td className="px-3 py-2 font-medium text-slate-900">{u.name}</td>
                  <td className="px-3 py-2 font-mono text-[11px] text-slate-600">{u.email}</td>
                  <td className="px-3 py-2 font-semibold text-blue-800">{u.role}</td>
                  <td className="px-3 py-2 text-slate-600">{u.department}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
