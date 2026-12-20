import {
  AlertTriangle,
  Download,
  Edit3,
  KeyRound,
  Plus,
  Send,
  Settings as SettingsIcon,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { useEffect, useState } from "react";
import { DEFAULT_RISK_SLA_DAYS, type RiskTier } from "../../shared/risk.ts";
import type {
  CredentialRef,
  GovernanceSettings,
  UserAccount,
  UserRole,
} from "../../shared/types.ts";
import { api, type WorkspacePayload } from "../api.ts";
import { formatShortDate, StatusBadge } from "./StatusBadge.tsx";
import { TenantSaasSettings } from "./TenantSaasSettings.tsx";
import { SectionTabs } from "./ui/SectionTabs.tsx";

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
  const [activeTab, setActiveTab] = useState<'general' | 'alerts' | 'access' | 'vault' | 'workspace'>('general');
  const [webhookBusy, setWebhookBusy] = useState(false);
  const [webhookFeedback, setWebhookFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  return (
    <div className="space-y-6">
      <SectionTabs
        ariaLabel="Settings sections"
        active={activeTab}
        onChange={setActiveTab}
        tabs={[
          { id: 'general', label: 'General' },
          { id: 'alerts', label: 'Alerts' },
          { id: 'access', label: 'Access', count: workspace.users.length },
          { id: 'vault', label: 'Vault', count: workspace.credentialRefs.length },
          { id: 'workspace', label: 'Workspace' },
        ]}
      />

      {activeTab === 'workspace' && (
        <TenantSaasSettings
          workspace={workspace}
          isAdmin={isAdmin}
          onUpdated={onRefreshWorkspace}
          onNotify={onNotify}
        />
      )}

      {/* Governance Policies */}
      {activeTab === 'general' && (
      <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-5">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <SettingsIcon className="w-4 h-4 text-blue-700" />
            <span>Governance &amp; Safety Policy</span>
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Enforced server-side across approvals, backups, failure auto-pause, and asset freshness.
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
            <div className="col-span-2 p-2.5 rounded border border-slate-200">
              <div className="flex items-center justify-between gap-2">
                <div className="text-[11px] text-slate-500">
                  Auto Vulnerability Feed Sync (hrs, 0 = manual only)
                </div>
                {settings.lastFeedSyncAt && (
                  <span className="text-[10px] font-mono text-slate-500">
                    Last sync: {formatShortDate(settings.lastFeedSyncAt)}
                  </span>
                )}
              </div>
              <input
                type="number"
                min={0}
                max={168}
                disabled={!isAdmin}
                value={settings.autoSyncFeedsHours ?? 0}
                onChange={(e) =>
                  setSettings({ ...settings, autoSyncFeedsHours: Number(e.target.value) })
                }
                className="w-full mt-1 font-mono text-xs border border-slate-300 rounded px-2 py-1"
              />
              {settings.manualScanOnly && (settings.autoSyncFeedsHours ?? 0) > 0 && (
                <div className="mt-1 text-[10px] text-amber-700">
                  Paused while &ldquo;Manual Scan Only&rdquo; is enabled above.
                </div>
              )}
            </div>
            <div className="col-span-2 p-2.5 rounded border border-slate-200">
              <div className="text-[11px] text-slate-500 mb-1.5">
                Risk Remediation SLA Targets (days)
              </div>
              <div className="grid grid-cols-4 gap-2">
                {(['Critical', 'High', 'Medium', 'Low'] as RiskTier[]).map((tier) => (
                  <div key={tier}>
                    <div className="text-[10px] text-slate-500">{tier}</div>
                    <input
                      type="number"
                      min={1}
                      max={365}
                      disabled={!isAdmin}
                      value={settings.riskSlaDays?.[tier] ?? DEFAULT_RISK_SLA_DAYS[tier]}
                      onChange={(e) =>
                        setSettings({
                          ...settings,
                          riskSlaDays: {
                            ...DEFAULT_RISK_SLA_DAYS,
                            ...settings.riskSlaDays,
                            [tier]: Number(e.target.value),
                          },
                        })
                      }
                      className="w-full mt-0.5 font-mono text-xs border border-slate-300 rounded px-2 py-1"
                    />
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>

        <p className="text-xs text-slate-500 border-t border-slate-100 pt-3">
          Staged patch storage path and SHA-256 verification settings are managed in{' '}
          <span className="font-medium text-slate-700">Updates → Storage</span>.
        </p>

        {isAdmin && (
          <button
            onClick={() => onUpdateSettings(settings)}
            className="px-4 py-2 text-xs font-medium rounded-md bg-blue-700 text-white hover:bg-blue-800"
          >
            Save policy settings
          </button>
        )}
      </section>
      )}

      {activeTab === 'alerts' && (
      <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">Alerting &amp; Notifications</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Configure outbound email digests and HTTPS webhooks for security and rollout events.
              </p>
            </div>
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
        {isAdmin && (
          <div className="pt-2">
            <button
              onClick={() => onUpdateSettings(settings)}
              className="px-4 py-2 text-xs font-medium rounded-md bg-blue-700 text-white hover:bg-blue-800"
            >
              Save alert settings
            </button>
          </div>
        )}
      </section>
      )}

      {/* Restricted Credential References */}
      {activeTab === 'vault' && (
      <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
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
              disabled={!credName.trim() || !credSecret}
              onClick={async () => {
                if (!credName.trim() || !credSecret) return;
                await onCreateCredentialRef({
                  name: credName.trim(),
                  protocol: credProtocol,
                  scope: credScope,
                  secretMaterial: credSecret,
                });
                setCredName('');
                setCredScope('');
                setCredSecret('');
              }}
              className="inline-flex items-center justify-center gap-1 px-3 py-1.5 rounded bg-blue-700 text-white font-medium hover:bg-blue-800 disabled:opacity-45"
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
      )}

      {/* Role-Based Access Directory */}
      {activeTab === 'access' && (
      <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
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
                            disabled={u.id === workspace.currentUser.id && u.active}
                            title={
                              u.id === workspace.currentUser.id && u.active
                                ? 'Cannot deactivate your own active session'
                                : undefined
                            }
                            onClick={() => onToggleUserActive(u.id, !u.active)}
                            className="px-2 py-1 rounded border border-slate-300 text-slate-700 hover:bg-slate-50 disabled:opacity-45 disabled:cursor-not-allowed"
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
      )}

      {/* Database Backup & Clear All */}
      {activeTab === 'general' && isAdmin && (
        <section className="rounded-lg border border-red-200 bg-white p-5 space-y-3">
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

