import { Download, Settings as SettingsIcon, Trash2 } from 'lucide-react';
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
    <>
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
              onChange={(e) => onSettingsChange({ ...settings, orgName: e.target.value })}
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
                  onRequestDisableReadOnly();
                } else {
                  onSettingsChange({ ...settings, readOnlyMode: true });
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
              onChange={(e) => onSettingsChange({ ...settings, manualScanOnly: e.target.checked })}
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
                onSettingsChange({ ...settings, requireBackupBeforeFirmware: e.target.checked })
              }
            />
            <span>Block network/storage firmware deployment without recent verified backup</span>
          </label>
          <div className="grid grid-cols-2 gap-2">
            {(
              [
                ['defaultFailureThresholdPercent', 'Default Failure Auto-Pause %', undefined, undefined, undefined],
                ['staleAssetHours', 'Stale Asset Threshold (hrs)', undefined, undefined, undefined],
                ['connectorTokenTtlMinutes', 'Connector Token TTL (min)', 10, 1440, undefined],
                ['auditRetentionDays', 'Audit Retention (days)', 1, 3650, 365],
              ] as const
            ).map(([key, label, min, max, fallback]) => (
              <div key={key} className="p-2.5 rounded border border-slate-200">
                <div className="text-[11px] text-slate-500">{label}</div>
                <input
                  type="number"
                  min={min}
                  max={max}
                  disabled={!isAdmin}
                  value={settings[key] ?? fallback ?? 0}
                  onChange={(e) =>
                    onSettingsChange({ ...settings, [key]: Number(e.target.value) })
                  }
                  className="w-full mt-1 font-mono text-xs border border-slate-300 rounded px-2 py-1"
                />
              </div>
            ))}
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
                  onSettingsChange({ ...settings, autoSyncFeedsHours: Number(e.target.value) })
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
                    {settings.lastAutoDiscoverySummary
                      ? ` · ${settings.lastAutoDiscoverySummary}`
                      : ''}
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
                      onSettingsChange({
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
                      onSettingsChange({ ...settings, autoDiscoveryCidrs: e.target.value })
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
                    onSettingsChange({
                      ...settings,
                      autoImportDiscoveredHosts: e.target.checked,
                    })
                  }
                />
                <span>
                  Automatically enroll newly discovered endpoints into Asset Inventory (applies
                  saved Auto-Group rules)
                </span>
              </label>
              {settings.manualScanOnly && (settings.autoDiscoveryIntervalHours ?? 0) > 0 && (
                <div className="text-[10px] text-amber-700">
                  Scheduled discovery sweeps remain paused while &ldquo;Manual Scan Only&rdquo; is
                  enabled above.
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
                        onSettingsChange({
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
            onClick={onSave}
            className="px-4 py-2 text-xs font-medium rounded-md bg-blue-700 text-white hover:bg-blue-800"
          >
            Save policy settings
          </button>
        )}
      </section>

      {isAdmin && (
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
              onClick={onOpenClearModal}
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
    </>
  );
}
