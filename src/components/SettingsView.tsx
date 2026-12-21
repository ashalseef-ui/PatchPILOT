import {
  AlertTriangle,
  Download,
  Send,
  Settings as SettingsIcon,
  Trash2,
} from "lucide-react";
import { useEffect, useState } from "react";
import { DEFAULT_RISK_SLA_DAYS, type RiskTier } from "../../shared/risk.ts";
import type { GovernanceSettings } from "../../shared/types.ts";
import { api, type WorkspacePayload } from "../api.ts";
import { AuditLogView } from "./AuditLogView.tsx";
import { ConnectorsView } from "./ConnectorsView.tsx";
import { CredentialsView } from "./CredentialsView.tsx";
import { ReportsView } from "./ReportsView.tsx";
import { formatShortDate } from "./StatusBadge.tsx";
import { SectionTabs } from "./ui/SectionTabs.tsx";

export type SettingsTab = 'general' | 'alerts' | 'connectors' | 'credentials' | 'audit';

export function SettingsView({
  workspace,
  isAdmin,
  canOperate = false,
  initialTab = 'general',
  initialAuditSubTab = 'log',
  onNotify,
  onUpdateSettings,
  onClearAll,
  onRefreshWorkspace,
  onRegisterConnector,
  onRotateToken,
  onDeleteConnector,
  onCaptureBackups,
  onExportCsv,
}: {
  workspace: WorkspacePayload;
  isAdmin: boolean;
  canOperate?: boolean;
  initialTab?: SettingsTab;
  initialAuditSubTab?: 'log' | 'reports';
  onNotify: (msg: string, isError?: boolean) => void;
  onUpdateSettings: (patch: Partial<GovernanceSettings>) => Promise<void>;
  onClearAll: () => Promise<void>;
  onRefreshWorkspace?: () => Promise<void>;
  onRegisterConnector?: (payload: { name: string; site: string; allowedCidrs?: string }) => Promise<any>;
  onRotateToken?: (connId: string) => Promise<any>;
  onDeleteConnector?: (connId: string) => Promise<void>;
  onCaptureBackups?: (assetIds: string[]) => Promise<void>;
  onExportCsv?: (reportType: string, filters: Record<string, string>) => Promise<void>;
}) {
  const [settings, setSettings] = useState(workspace.settings);
  useEffect(() => {
    setSettings(workspace.settings);
  }, [workspace.settings]);

  const [clearModalOpen, setClearModalOpen] = useState(false);
  const [clearConfirmInput, setClearConfirmInput] = useState('');
  const [clearBusy, setClearBusy] = useState(false);
  const [clearError, setClearError] = useState<string | null>(null);

  const [managedModalOpen, setManagedModalOpen] = useState(false);
  const [managedAck, setManagedAck] = useState(false);
  const [activeTab, setActiveTab] = useState<SettingsTab>(initialTab);
  const [auditSubTab, setAuditSubTab] = useState<'log' | 'reports'>(initialAuditSubTab);
  const [webhookBusy, setWebhookBusy] = useState(false);
  const [webhookFeedback, setWebhookFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  useEffect(() => {
    if (initialTab) setActiveTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    if (initialAuditSubTab) setAuditSubTab(initialAuditSubTab);
  }, [initialAuditSubTab]);

  return (
    <div className="space-y-3">
      <SectionTabs
        ariaLabel="Settings sections"
        active={activeTab}
        onChange={setActiveTab}
        tabs={[
          { id: 'general', label: 'Policy & Safety' },
          { id: 'alerts', label: 'Webhooks & Alerts' },
          { id: 'connectors', label: 'Connectors', count: workspace.connectors.length },
          { id: 'credentials', label: 'Credentials', count: workspace.credentialRefs.length },
          { id: 'audit', label: 'Audit & Reports', count: workspace.totalAuditCount },
        ]}
      />

      {/* Governance Policies */}
      {activeTab === 'general' && (
      <section className="rounded-lg border border-slate-200 bg-white p-3.5 space-y-3">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <SettingsIcon className="w-4 h-4 text-blue-700" />
            <span>Governance &amp; Safety Policy</span>
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Enforced server-side across backups, failure auto-pause, and asset freshness.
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
            <div className="col-span-2 p-2.5 rounded border border-slate-200 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-[11px] font-medium text-slate-700">
                  Auto Network Endpoint Discovery (Laptops, Servers, VMs &amp; Mobile)
                </div>
                {settings.lastAutoDiscoveryAt && (
                  <span className="text-[10px] font-mono text-slate-500">
                    Last sweep: {formatShortDate(settings.lastAutoDiscoveryAt)}
                    {settings.lastAutoDiscoverySummary ? ` · ${settings.lastAutoDiscoverySummary}` : ''}
                  </span>
                )}
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <div>
                  <div className="text-[10px] text-slate-500">Interval (hrs, 0 = manual)</div>
                  <input
                    type="number"
                    min={0}
                    max={168}
                    disabled={!isAdmin}
                    value={settings.autoDiscoveryIntervalHours ?? 0}
                    onChange={(e) =>
                      setSettings({
                        ...settings,
                        autoDiscoveryIntervalHours: Number(e.target.value),
                      })
                    }
                    className="w-full mt-0.5 font-mono text-xs border border-slate-300 rounded px-2 py-1"
                  />
                </div>
                <div className="sm:col-span-2">
                  <div className="text-[10px] text-slate-500">
                    Target CIDRs / IP Ranges (blank = local server subnets)
                  </div>
                  <input
                    type="text"
                    disabled={!isAdmin}
                    placeholder="e.g. 192.168.1.0/24, 10.20.0.0/24"
                    value={settings.autoDiscoveryCidrs ?? ''}
                    onChange={(e) =>
                      setSettings({ ...settings, autoDiscoveryCidrs: e.target.value })
                    }
                    className="w-full mt-0.5 font-mono text-xs border border-slate-300 rounded px-2 py-1"
                  />
                </div>
              </div>
              <label className="inline-flex items-center gap-2 text-[11px] text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  disabled={!isAdmin}
                  checked={Boolean(settings.autoImportDiscoveredHosts)}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      autoImportDiscoveredHosts: e.target.checked,
                    })
                  }
                />
                <span>
                  Automatically enroll newly discovered endpoints into Asset Inventory (applies saved Auto-Group rules)
                </span>
              </label>
              {settings.manualScanOnly && (settings.autoDiscoveryIntervalHours ?? 0) > 0 && (
                <div className="text-[10px] text-amber-700">
                  Scheduled discovery sweeps remain paused while &ldquo;Manual Scan Only&rdquo; is enabled above.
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
      <section className="rounded-lg border border-slate-200 bg-white p-3.5 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">Alerting &amp; Notifications</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Configure HTTPS webhooks for security and rollout events.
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
            <div className="md:col-span-2">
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


      {/* Database Backup & Clear All */}
      {activeTab === 'general' && isAdmin && (
        <section className="rounded-lg border border-red-200 bg-white p-3.5 space-y-2.5">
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

      {activeTab === 'connectors' && (
        <ConnectorsView
          workspace={workspace}
          isAdmin={isAdmin}
          canOperate={canOperate}
          onRefreshWorkspace={onRefreshWorkspace ?? (async () => {})}
          onNotify={onNotify}
          onRegisterConnector={onRegisterConnector ?? (async () => ({} as any))}
          onRotateToken={onRotateToken ?? (async () => ({} as any))}
          onDeleteConnector={onDeleteConnector ?? (async () => {})}
          onCaptureBackups={onCaptureBackups ?? (async () => {})}
        />
      )}

      {activeTab === 'credentials' && (
        <CredentialsView
          workspace={workspace}
          isAdmin={isAdmin}
          canOperate={canOperate}
          onRefreshWorkspace={onRefreshWorkspace ?? (async () => {})}
          onNotify={onNotify}
        />
      )}

      {activeTab === 'audit' && (
        <div className="space-y-4">
          <div className="flex items-center gap-2 border-b border-slate-200 pb-2">
            <button
              type="button"
              onClick={() => setAuditSubTab('log')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                auditSubTab === 'log'
                  ? 'bg-blue-50 text-blue-800'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-50'
              }`}
            >
              Audit Trail ({workspace.totalAuditCount})
            </button>
            <button
              type="button"
              onClick={() => setAuditSubTab('reports')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                auditSubTab === 'reports'
                  ? 'bg-blue-50 text-blue-800'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-50'
              }`}
            >
              Compliance Reports &amp; CSV Export
            </button>
          </div>

          {auditSubTab === 'log' ? (
            <AuditLogView
              workspace={workspace}
              isAdmin={isAdmin}
              onRefreshWorkspace={onRefreshWorkspace}
              onNotify={onNotify}
            />
          ) : (
            <ReportsView
              workspace={workspace}
              onExportCsv={onExportCsv ?? (async () => {})}
            />
          )}
        </div>
      )}

      {clearModalOpen && (
        <div
          onClick={(e) => {
            if (!clearBusy && e.target === e.currentTarget) setClearModalOpen(false);
          }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-md rounded-lg bg-white border border-slate-200 p-4 space-y-3 shadow-xl text-xs">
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
          <div className="w-full max-w-md rounded-lg bg-white border border-slate-200 p-4 space-y-3 shadow-xl text-xs">
            <h3 className="text-base font-semibold text-slate-900 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-600" />
              <span>Disable Read-Only Mode?</span>
            </h3>
            <p className="text-slate-600 leading-relaxed">
              Disabling Read-Only Inventory Mode unlocks <strong>Managed Mode</strong>, enabling
              Deployments, Configuration Backups, and Local Patch Storage modifications
              (collecting, uploading, replacing, and deleting staged files).
            </p>
            <div className="rounded border border-slate-200 bg-slate-50 p-3 space-y-1.5">
              <div className="font-semibold text-slate-800">Prerequisite Checklist</div>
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

