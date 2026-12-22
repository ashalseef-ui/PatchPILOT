import { Download, HelpCircle, Settings as SettingsIcon, Trash2 } from 'lucide-react';
import { DEFAULT_RISK_SLA_DAYS, type RiskTier } from '../../../shared/risk.ts';
import type { GovernanceSettings } from '../../../shared/types.ts';
import type { WorkspacePayload } from '../../api.ts';
import { formatShortDate } from '../StatusBadge.tsx';

export function GovernancePolicyTab({
  workspace,
  settings,
  isAdmin,
  onSettingsChange,
  onRequestDisableReadOnly,
  onSave,
  onOpenClearModal,
}: {
  workspace: WorkspacePayload;
  settings: GovernanceSettings;
  isAdmin: boolean;
  onSettingsChange: (next: GovernanceSettings) => void;
  onRequestDisableReadOnly: () => void;
  onSave: () => Promise<void>;
  onOpenClearModal: () => void;
}) {
  return (
    <div className="space-y-3 max-w-5xl mx-auto">
      <section className="rounded-lg border border-slate-200 bg-white p-3.5 space-y-3">
        <div className="flex items-center justify-between border-b border-slate-100 pb-2.5">
          <div>
            <h2 className="text-xs font-bold text-slate-900 flex items-center gap-1.5 uppercase tracking-wider">
              <SettingsIcon className="w-3.5 h-3.5 text-blue-700" />
              <span>Governance &amp; Safety Policy</span>
            </h2>
            <p className="text-[11px] text-slate-500">
              Enforced server-side across backups, failure auto-pause, and asset freshness.
            </p>
          </div>
          {isAdmin && (
            <button
              onClick={onSave}
              className="px-3 py-1.5 text-xs font-semibold rounded bg-blue-700 text-white hover:bg-blue-800 shadow-sm"
            >
              Save Changes
            </button>
          )}
        </div>

        <div className="space-y-2.5 text-xs">
          {/* Organization Name */}
          <div className="flex items-center gap-3 bg-slate-50/80 p-2.5 rounded border border-slate-200">
            <div className="flex items-center gap-1 shrink-0 w-36">
              <label className="text-[11px] font-medium text-slate-700">Organization Name</label>
              <span title="The display name of your enterprise tenant or organization used across reports and audit logs." className="cursor-help text-slate-400">
                <HelpCircle className="w-3 h-3" />
              </span>
            </div>
            <input
              type="text"
              disabled={!isAdmin}
              value={settings.orgName}
              onChange={(e) => onSettingsChange({ ...settings, orgName: e.target.value })}
              className="flex-1 text-xs border border-slate-300 rounded px-2.5 py-1.5 bg-white font-medium text-slate-900"
            />
          </div>

          {/* Mode Toggles */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            <label title="Blocks scheduling, deployments, backups, and patch staging server-side while keeping scanning active." className="flex items-start gap-2.5 p-2.5 rounded border border-blue-200 bg-blue-50/30 cursor-pointer">
              <input
                type="checkbox"
                className="mt-0.5"
                disabled={!isAdmin}
                checked={settings.readOnlyMode}
                onChange={(e) => {
                  if (!e.target.checked && settings.readOnlyMode) {
                    onRequestDisableReadOnly();
                  } else {
                    onSettingsChange({ ...settings, readOnlyMode: true });
                  }
                }}
              />
              <span>
                <span className="font-semibold text-slate-900 block flex items-center gap-1">
                  Read-Only Inventory Mode
                  <HelpCircle className="w-3 h-3 text-slate-400" />
                </span>
                <span className="text-[10px] text-slate-600 leading-tight block mt-0.5">
                  Blocks scheduling, deployments, backups, and patch staging server-side.
                </span>
              </span>
            </label>

            <label title="Disables automatic background scanning and polling; scans only run when triggered manually." className="flex items-start gap-2.5 p-2.5 rounded border border-blue-200 bg-blue-50/30 cursor-pointer">
              <input
                type="checkbox"
                className="mt-0.5"
                disabled={!isAdmin}
                checked={settings.manualScanOnly}
                onChange={(e) => onSettingsChange({ ...settings, manualScanOnly: e.target.checked })}
              />
              <span>
                <span className="font-semibold text-slate-900 block flex items-center gap-1">
                  Manual Scan Only
                  <HelpCircle className="w-3 h-3 text-slate-400" />
                </span>
                <span className="text-[10px] text-slate-600 leading-tight block mt-0.5">
                  Disables automatic background polling; scans run on manual trigger only.
                </span>
              </span>
            </label>
          </div>

          <label title="Prevents firmware deployment to network switches or storage arrays unless a recent verified configuration backup exists." className="flex items-center gap-2.5 p-2.5 rounded border border-slate-200 bg-slate-50/50 cursor-pointer">
            <input
              type="checkbox"
              disabled={!isAdmin}
              checked={settings.requireBackupBeforeFirmware}
              onChange={(e) =>
                onSettingsChange({ ...settings, requireBackupBeforeFirmware: e.target.checked })
              }
            />
            <span className="text-slate-800 font-medium text-[11px] flex items-center gap-1.5">
              Block network/storage firmware deployment without recent verified configuration backup
              <HelpCircle className="w-3 h-3 text-slate-400 shrink-0" title="Prevents updating device firmware without a rollback backup." />
            </span>
          </label>

          {/* Core Numeric Thresholds (4-column compact row) */}
          <div className="rounded border border-slate-200 bg-slate-50/60 p-2.5 space-y-2">
            <div className="text-[11px] font-semibold text-slate-800 flex items-center gap-1">
              <span>Operational Thresholds &amp; Retention</span>
              <HelpCircle className="w-3 h-3 text-slate-400" title="Key automation and security expiration parameters." />
            </div>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
              {(
                [
                  ['defaultFailureThresholdPercent', 'Auto-Pause %', 'Percentage of target failures that automatically pauses rollouts.'],
                  ['staleAssetHours', 'Stale Threshold (hrs)', 'Hours without check-in before an asset is marked Stale.'],
                  ['connectorTokenTtlMinutes', 'Token TTL (min)', 'Expiration duration for site connector authentication tokens.'],
                  ['auditRetentionDays', 'Audit Retention (d)', 'Number of days audit logs are retained before cleanup.'],
                ] as const
              ).map(([key, label, tooltip]) => (
                <div key={key} className="flex items-center justify-between p-2 rounded border border-slate-200 bg-white" title={tooltip}>
                  <div className="text-[11px] text-slate-700 font-medium flex items-center gap-1 pr-1">
                    <span>{label}</span>
                    <HelpCircle className="w-2.5 h-2.5 text-slate-400 shrink-0" />
                  </div>
                  <input
                    type="number"
                    disabled={!isAdmin}
                    value={settings[key] ?? 0}
                    onChange={(e) =>
                      onSettingsChange({ ...settings, [key]: Number(e.target.value) })
                    }
                    className="w-20 font-mono text-xs border border-slate-300 rounded px-1.5 py-1 text-right bg-slate-50/50"
                  />
                </div>
              ))}
            </div>
          </div>

          {/* Auto Vulnerability Feed Sync */}
          <div className="flex items-center justify-between p-2.5 rounded border border-slate-200 bg-slate-50/60 gap-3" title="Frequency of automatic vulnerability feed and KEV database synchronization (0 = manual only).">
            <div className="flex items-center gap-2">
              <span className="text-[11px] font-semibold text-slate-800">Auto Vulnerability Feed Sync (hrs, 0 = manual)</span>
              <HelpCircle className="w-3 h-3 text-slate-400 shrink-0" />
            </div>
            <div className="flex items-center gap-3">
              {settings.lastFeedSyncAt && (
                <span className="text-[10px] font-mono text-slate-400 hidden sm:inline">
                  Last sync: {formatShortDate(settings.lastFeedSyncAt)}
                </span>
              )}
              <input
                type="number"
                min={0}
                max={168}
                disabled={!isAdmin}
                value={settings.autoSyncFeedsHours ?? 0}
                onChange={(e) =>
                  onSettingsChange({ ...settings, autoSyncFeedsHours: Number(e.target.value) })
                }
                className="w-24 font-mono text-xs border border-slate-300 rounded px-2 py-1 bg-white text-right"
              />
            </div>
          </div>

          {/* Auto Network Endpoint Discovery */}
          <div className="rounded border border-slate-200 bg-slate-50/60 p-2.5 space-y-2">
            <div className="flex items-center justify-between">
              <div className="text-[11px] font-semibold text-slate-800 flex items-center gap-1">
                <span>Auto Network Endpoint Discovery (Laptops, Servers, VMs &amp; Mobile)</span>
                <HelpCircle className="w-3 h-3 text-slate-400" title="Periodic subnet sweeps to detect new network assets automatically." />
              </div>
              {settings.lastAutoDiscoveryAt && (
                <span className="text-[10px] font-mono text-slate-500 hidden sm:inline">
                  Last sweep: {formatShortDate(settings.lastAutoDiscoveryAt)}
                  {settings.lastAutoDiscoverySummary ? ` · ${settings.lastAutoDiscoverySummary}` : ''}
                </span>
              )}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-center">
              <div className="sm:col-span-4 flex items-center justify-between sm:justify-start gap-2 bg-white p-2 rounded border border-slate-200">
                <span className="text-[11px] text-slate-700 font-medium">Interval (hrs, 0=manual)</span>
                <input
                  type="number"
                  min={0}
                  max={168}
                  disabled={!isAdmin}
                  value={settings.autoDiscoveryIntervalHours ?? 0}
                  onChange={(e) =>
                    onSettingsChange({
                      ...settings,
                      autoDiscoveryIntervalHours: Number(e.target.value),
                    })
                  }
                  className="w-20 font-mono text-xs border border-slate-300 rounded px-2 py-1 text-right"
                />
              </div>
              <div className="sm:col-span-8">
                <input
                  type="text"
                  disabled={!isAdmin}
                  placeholder="Target CIDRs / IP Ranges e.g. 192.168.1.0/24, 10.20.0.0/24"
                  value={settings.autoDiscoveryCidrs ?? ''}
                  onChange={(e) =>
                    onSettingsChange({ ...settings, autoDiscoveryCidrs: e.target.value })
                  }
                  className="w-full font-mono text-xs border border-slate-300 rounded px-2.5 py-1.5 bg-white"
                />
              </div>
            </div>
            <label className="inline-flex items-center gap-2 text-[11px] text-slate-700 cursor-pointer pt-0.5" title="Automatically add newly discovered hosts to inventory and apply auto-grouping rules.">
              <input
                type="checkbox"
                disabled={!isAdmin}
                checked={Boolean(settings.autoImportDiscoveredHosts)}
                onChange={(e) =>
                  onSettingsChange({
                    ...settings,
                    autoImportDiscoveredHosts: e.target.checked,
                  })
                }
              />
              <span>Automatically enroll discovered endpoints into Asset Inventory (applies Auto-Group rules)</span>
            </label>
          </div>

          {/* Risk Remediation SLA Targets */}
          <div className="rounded border border-slate-200 bg-slate-50/60 p-2.5 space-y-2" title="Target remediation deadlines in days for each vulnerability severity tier.">
            <div className="text-[11px] font-semibold text-slate-800 flex items-center gap-1">
              <span>Risk Remediation SLA Targets (days)</span>
              <HelpCircle className="w-3 h-3 text-slate-400" />
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {(['Critical', 'High', 'Medium', 'Low'] as RiskTier[]).map((tier) => (
                <div key={tier} className="flex items-center justify-between p-2 rounded border border-slate-200 bg-white">
                  <div className="text-[11px] font-medium text-slate-700">{tier}</div>
                  <input
                    type="number"
                    min={1}
                    max={365}
                    disabled={!isAdmin}
                    value={settings.riskSlaDays?.[tier] ?? DEFAULT_RISK_SLA_DAYS[tier]}
                    onChange={(e) =>
                      onSettingsChange({
                        ...settings,
                        riskSlaDays: {
                          ...DEFAULT_RISK_SLA_DAYS,
                          ...settings.riskSlaDays,
                          [tier]: Number(e.target.value),
                        },
                      })
                    }
                    className="w-20 font-mono text-xs border border-slate-300 rounded px-1.5 py-1 text-right bg-slate-50/50"
                  />
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="flex items-center justify-between border-t border-slate-100 pt-2.5 text-[11px] text-slate-500">
          <span>Staged patch repository and SHA-256 verification settings are managed under Updates → Storage.</span>
          {isAdmin && (
            <button
              onClick={onSave}
              className="px-3 py-1.5 text-xs font-semibold rounded bg-blue-700 text-white hover:bg-blue-800 shadow-sm"
            >
              Save Changes
            </button>
          )}
        </div>
      </section>

      {isAdmin && (
        <section className="rounded-lg border border-red-200 bg-white p-3 space-y-2">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h3 className="text-xs font-bold text-slate-900 flex items-center gap-1.5 uppercase tracking-wider">
                <Trash2 className="w-3.5 h-3.5 text-red-700" />
                <span>Database Backup &amp; Reset</span>
              </h3>
              <p className="text-[11px] text-slate-600">
                Clear All exports a full Excel (<span className="font-mono">.xlsx</span>) workbook backup and clears records upon successful download.
              </p>
            </div>
            <button
              type="button"
              onClick={onOpenClearModal}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded border border-red-300 bg-red-50 text-red-800 hover:bg-red-100 whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Clear All Database</span>
            </button>
          </div>
          <div className="text-[10px] text-slate-400 font-mono">
            Active Records: {workspace.assets.length} assets · {workspace.installedSoftware.length} software items · {workspace.updates.length} updates · {workspace.auditLog.length} audit logs
          </div>
        </section>
      )}
    </div>
  );
}
