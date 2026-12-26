import { ChevronDown, ChevronUp, Download, Settings as SettingsIcon, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { DEFAULT_RISK_SLA_DAYS, type RiskTier } from '../../../shared/risk.ts';
import type { GovernanceSettings } from '../../../shared/types/index.ts';
import { formatShortDate } from '../ui/StatusBadge.tsx';

export function GovernancePolicyTab({
  settings,
  isAdmin,
  onSettingsChange,
  onSave,
  onOpenClearModal,
  onCreateSqliteBackup,
}: {
  settings: GovernanceSettings;
  isAdmin: boolean;
  onSettingsChange: (next: GovernanceSettings) => void;
  onSave: () => Promise<void>;
  onOpenClearModal: () => void;
  onCreateSqliteBackup?: () => Promise<void>;
}) {
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [backingUp, setBackingUp] = useState(false);

  return (
    <div className="space-y-3 max-w-4xl">
      <section className="rounded-lg border border-slate-200 bg-white p-3 sm:p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2.5">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <SettingsIcon className="w-4 h-4 text-blue-700" />
              <span>Policy &amp; Safety</span>
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Core safety switches for scanning, backups, and patch rollouts.
            </p>
          </div>
          {isAdmin && (
            <button
              type="button"
              onClick={onSave}
              className="px-3.5 py-1.5 text-xs font-medium rounded-md bg-blue-700 text-white hover:bg-blue-800 whitespace-nowrap"
            >
              Save Changes
            </button>
          )}
        </div>

        <div className="space-y-3 text-xs">
          {/* Organization Name */}
          <div className="space-y-1">
            <label className="block text-xs font-medium text-slate-700">Organization Name</label>
            <input
              type="text"
              disabled={!isAdmin}
              value={settings.orgName}
              onChange={(e) => onSettingsChange({ ...settings, orgName: e.target.value })}
              className="w-full max-w-md text-xs border border-slate-300 rounded-md px-3 py-1.5 bg-white text-slate-900 disabled:bg-slate-50"
            />
          </div>

          {/* Core Scan Mode Toggle */}
          <label className="flex items-start gap-2.5 p-3 rounded-lg border border-slate-200 bg-slate-50/50 cursor-pointer">
            <input
              type="checkbox"
              className="mt-0.5"
              disabled={!isAdmin}
              checked={settings.manualScanOnly}
              onChange={(e) => onSettingsChange({ ...settings, manualScanOnly: e.target.checked })}
            />
            <span>
              <span className="font-semibold text-slate-900 block">Manual Scan Only</span>
              <span className="text-[11px] text-slate-600 block mt-0.5">
                Disables automatic background sweeps; scans run only when you trigger them.
              </span>
            </span>
          </label>

          <label className="flex items-center gap-2.5 p-3 rounded-lg border border-slate-200 cursor-pointer">
            <input
              type="checkbox"
              disabled={!isAdmin}
              checked={settings.requireBackupBeforeFirmware}
              onChange={(e) =>
                onSettingsChange({ ...settings, requireBackupBeforeFirmware: e.target.checked })
              }
            />
            <span className="text-slate-800 font-medium">
              Require a verified backup before network/storage firmware updates
            </span>
          </label>

          {/* Collapsible Advanced Policy & Automation */}
          <div className="border border-slate-200 rounded-lg overflow-hidden">
            <button
              type="button"
              onClick={() => setShowAdvanced((v) => !v)}
              className="w-full px-3.5 py-2.5 bg-slate-50/70 flex items-center justify-between text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <span>Advanced policy, automation &amp; SLA thresholds</span>
              {showAdvanced ? (
                <ChevronUp className="w-4 h-4 text-slate-500" />
              ) : (
                <ChevronDown className="w-4 h-4 text-slate-500" />
              )}
            </button>

            {showAdvanced && (
              <div className="p-3.5 border-t border-slate-200 space-y-3">
                {/* Numeric Thresholds */}
                <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5">
                  {(
                    [
                      ['defaultFailureThresholdPercent', 'Auto-Pause (%)'],
                      ['staleAssetHours', 'Stale After (hrs)'],
                      ['connectorTokenTtlMinutes', 'Token TTL (min)'],
                      ['auditRetentionDays', 'Audit Retention (d)'],
                    ] as const
                  ).map(([key, label]) => (
                    <div key={key} className="space-y-1">
                      <label className="block text-[11px] font-medium text-slate-600">{label}</label>
                      <input
                        type="number"
                        disabled={!isAdmin}
                        value={settings[key] ?? 0}
                        onChange={(e) =>
                          onSettingsChange({ ...settings, [key]: Number(e.target.value) })
                        }
                        className="w-full font-mono text-xs border border-slate-300 rounded-md px-2.5 py-1.5 bg-white text-right disabled:bg-slate-50"
                      />
                    </div>
                  ))}
                </div>

                {/* Auto Vulnerability Feed Sync */}
                <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-100">
                  <div>
                    <div className="text-xs font-medium text-slate-800">
                      Auto Vulnerability Feed Sync (hrs)
                    </div>
                    <div className="text-[11px] text-slate-500">
                      0 = manual only
                      {settings.lastFeedSyncAt ? ` · Last sync ${formatShortDate(settings.lastFeedSyncAt)}` : ''}
                    </div>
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
                    className="w-24 font-mono text-xs border border-slate-300 rounded-md px-2 py-1.5 bg-white text-right disabled:bg-slate-50"
                  />
                </div>

                {/* Auto Network Discovery */}
                <div className="space-y-2 pt-2 border-t border-slate-100">
                  <div>
                    <div className="text-xs font-medium text-slate-800">
                      Scheduled Network Discovery
                    </div>
                    {settings.lastAutoDiscoveryAt && (
                      <div className="text-[11px] text-slate-500">
                        Last sweep {formatShortDate(settings.lastAutoDiscoveryAt)}
                        {settings.lastAutoDiscoverySummary ? ` · ${settings.lastAutoDiscoverySummary}` : ''}
                      </div>
                    )}
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-center">
                    <div className="sm:col-span-4 flex items-center gap-2">
                      <span className="text-[11px] text-slate-600 whitespace-nowrap">Every (hrs)</span>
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
                        className="w-full font-mono text-xs border border-slate-300 rounded-md px-2 py-1.5 text-right bg-white disabled:bg-slate-50"
                      />
                    </div>
                    <div className="sm:col-span-8">
                      <input
                        type="text"
                        disabled={!isAdmin}
                        placeholder="Target CIDRs e.g. 192.168.1.0/24, 10.20.0.0/24"
                        value={settings.autoDiscoveryCidrs ?? ''}
                        onChange={(e) =>
                          onSettingsChange({ ...settings, autoDiscoveryCidrs: e.target.value })
                        }
                        className="w-full font-mono text-xs border border-slate-300 rounded-md px-2.5 py-1.5 bg-white disabled:bg-slate-50"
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
                    <span>Automatically add discovered hosts to Endpoints</span>
                  </label>
                </div>

                {/* Rollout Protection & Signature Policy */}
                <div className="space-y-2 pt-2 border-t border-slate-100">
                  <div className="text-xs font-medium text-slate-800">
                    Rollout Protection &amp; Package Integrity
                  </div>
                  <div className="space-y-2">
                    <label className="flex items-start gap-2.5 text-[11px] text-slate-700 cursor-pointer">
                      <input
                        type="checkbox"
                        className="mt-0.5"
                        disabled={!isAdmin}
                        checked={Boolean(settings.autoRollbackOnFailure)}
                        onChange={(e) =>
                          onSettingsChange({
                            ...settings,
                            autoRollbackOnFailure: e.target.checked,
                          })
                        }
                      />
                      <span>
                        <span className="font-medium text-slate-900 block">
                          Automatic rollback on rollout halt
                        </span>
                        <span className="text-slate-500 block">
                          Reverts endpoints updated in the same run if the failure threshold pauses deployment.
                        </span>
                      </span>
                    </label>

                    <label className="flex items-start gap-2.5 text-[11px] text-slate-700 cursor-pointer">
                      <input
                        type="checkbox"
                        className="mt-0.5"
                        disabled={!isAdmin}
                        checked={Boolean(settings.requireRebootApproval)}
                        onChange={(e) =>
                          onSettingsChange({
                            ...settings,
                            requireRebootApproval: e.target.checked,
                          })
                        }
                      />
                      <span>
                        <span className="font-medium text-slate-900 block">
                          Require explicit approval for reboot-required updates
                        </span>
                        <span className="text-slate-500 block">
                          Pauses restart waves until an administrator explicitly confirms reboot approval.
                        </span>
                      </span>
                    </label>

                    <label className="flex items-start gap-2.5 text-[11px] text-slate-700 cursor-pointer">
                      <input
                        type="checkbox"
                        className="mt-0.5"
                        disabled={!isAdmin}
                        checked={Boolean(settings.requireAuthenticodeSignature)}
                        onChange={(e) =>
                          onSettingsChange({
                            ...settings,
                            requireAuthenticodeSignature: e.target.checked,
                          })
                        }
                      />
                      <span>
                        <span className="font-medium text-slate-900 block">
                          Require valid Authenticode signatures on Windows installers
                        </span>
                        <span className="text-slate-500 block">
                          Blocks unsigned or untrusted .msi, .msu, .cab, and .exe packages (tampered hashes are always blocked).
                        </span>
                      </span>
                    </label>

                    <label className="flex items-start gap-2.5 text-[11px] text-slate-700 cursor-pointer">
                      <input
                        type="checkbox"
                        className="mt-0.5"
                        disabled={!isAdmin}
                        checked={Boolean(settings.requireRestorePointBeforeOsPatch)}
                        onChange={(e) =>
                          onSettingsChange({
                            ...settings,
                            requireRestorePointBeforeOsPatch: e.target.checked,
                          })
                        }
                      />
                      <span>
                        <span className="font-medium text-slate-900 block">
                          Create Windows System Restore checkpoint before OS &amp; Driver patches
                        </span>
                        <span className="text-slate-500 block">
                          Reuses any checkpoint taken within the last 24 hours or creates one before deploying to Windows endpoints.
                        </span>
                      </span>
                    </label>

                    <label className="flex items-start gap-2.5 text-[11px] text-slate-700 cursor-pointer">
                      <input
                        type="checkbox"
                        className="mt-0.5"
                        disabled={!isAdmin}
                        checked={Boolean(settings.suspendBitlockerForFirmware)}
                        onChange={(e) =>
                          onSettingsChange({
                            ...settings,
                            suspendBitlockerForFirmware: e.target.checked,
                          })
                        }
                      />
                      <span>
                        <span className="font-medium text-slate-900 block">
                          Auto-suspend BitLocker for 1 reboot during BIOS &amp; Firmware updates
                        </span>
                        <span className="text-slate-500 block">
                          Prevents BitLocker recovery lockouts during BIOS/TPM firmware updates; protection automatically resumes on next boot.
                        </span>
                      </span>
                    </label>

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                      <div>
                        <div className="text-[11px] font-medium text-slate-900">
                          Post-Patch Reboot Policy
                        </div>
                        <div className="text-[11px] text-slate-500">
                          Controls default reboot orchestration for pending restart deployments.
                        </div>
                      </div>
                      <select
                        aria-label="Post-Patch Reboot Policy"
                        disabled={!isAdmin}
                        value={settings.postPatchRebootMode ?? 'Manual'}
                        onChange={(e) =>
                          onSettingsChange({
                            ...settings,
                            postPatchRebootMode: e.target.value as 'Manual' | 'Auto Staggered' | 'Suppress',
                          })
                        }
                        className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 disabled:bg-slate-50"
                      >
                        <option value="Manual">Manual / Operator Triggered</option>
                        <option value="Auto Staggered">Auto Staggered Waves</option>
                        <option value="Suppress">Suppress Remote Reboots</option>
                      </select>
                    </div>
                  </div>
                </div>

                {/* Risk SLA Targets */}
                <div className="space-y-2 pt-2 border-t border-slate-100">
                  <div className="text-xs font-medium text-slate-800">
                    Remediation SLA Targets (days)
                  </div>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                    {(['Critical', 'High', 'Medium', 'Low'] as RiskTier[]).map((tier) => (
                      <div key={tier} className="space-y-1">
                        <label className="block text-[11px] text-slate-600">{tier}</label>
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
                          className="w-full font-mono text-xs border border-slate-300 rounded-md px-2 py-1.5 text-right bg-white disabled:bg-slate-50"
                        />
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      </section>

      {isAdmin && (
        <section className="rounded-lg border border-slate-200 bg-white p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="text-xs font-semibold text-slate-900">
              WAL-Safe Database Backup
            </h3>
            <p className="text-[11px] text-slate-600 mt-0.5">
              Creates a consistent snapshot of the live SQLite (WAL) database inside the server backup folder.
            </p>
          </div>
          {onCreateSqliteBackup && (
            <button
              type="button"
              disabled={backingUp}
              onClick={async () => {
                setBackingUp(true);
                try {
                  await onCreateSqliteBackup();
                } finally {
                  setBackingUp(false);
                }
              }}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{backingUp ? 'Backing up…' : 'Create WAL Backup'}</span>
            </button>
          )}
        </section>
      )}

      {isAdmin && (
        <section className="rounded-lg border border-red-200 bg-white p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="text-xs font-semibold text-slate-900 flex items-center gap-1.5">
              <Trash2 className="w-3.5 h-3.5 text-red-700" />
              <span>Export &amp; Reset Database</span>
            </h3>
            <p className="text-[11px] text-slate-600 mt-0.5">
              Downloads an Excel (.xlsx) backup before clearing records.
            </p>
          </div>
          <button
            type="button"
            onClick={onOpenClearModal}
            className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-red-300 bg-red-50 text-red-800 hover:bg-red-100 whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Clear Database</span>
          </button>
        </section>
      )}
    </div>
  );
}
