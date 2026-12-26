import { resolveRiskSlaTargets } from '../../../shared/risk.ts';
import type { GovernanceSettings } from '../../../shared/types/index.ts';
import { redactWebhookUrl } from '../../services/alerts.ts';

export function normalizeSettingsPatch(
  patch: Partial<GovernanceSettings>,
  existingSettings: GovernanceSettings
): Partial<GovernanceSettings> {
  const {
    alertLastDispatchAt: _a,
    alertLastDispatchStatus: _b,
    lastFeedSyncAt: _c,
    lastAutoDiscoveryAt: _d,
    lastAutoDiscoverySummary: _e,
    ...safePatch
  } = patch;

  if (typeof safePatch.orgName === 'string') {
    safePatch.orgName = safePatch.orgName.trim().slice(0, 120);
  }
  if (typeof safePatch.localPatchRepoPath === 'string') {
    safePatch.localPatchRepoPath = safePatch.localPatchRepoPath.trim();
  }
  if (safePatch.patchRepoMode !== undefined) {
    safePatch.patchRepoMode = safePatch.patchRepoMode === 'shared' ? 'shared' : 'local';
  }
  if (typeof safePatch.sharedPatchFolderPath === 'string') {
    safePatch.sharedPatchFolderPath = safePatch.sharedPatchFolderPath.trim().slice(0, 260);
  }
  if (safePatch.organizeByUpdateFolders !== undefined) {
    safePatch.organizeByUpdateFolders = Boolean(safePatch.organizeByUpdateFolders);
  }
  if (safePatch.autoSyncFeedsHours !== undefined) {
    const hrs = Number(safePatch.autoSyncFeedsHours);
    safePatch.autoSyncFeedsHours =
      Number.isFinite(hrs) && hrs > 0 ? Math.min(168, Math.round(hrs)) : 0;
  }
  if (safePatch.autoDiscoveryIntervalHours !== undefined) {
    const hrs = Number(safePatch.autoDiscoveryIntervalHours);
    safePatch.autoDiscoveryIntervalHours =
      Number.isFinite(hrs) && hrs > 0 ? Math.min(168, Math.round(hrs)) : 0;
  }
  if (typeof safePatch.autoDiscoveryCidrs === 'string') {
    safePatch.autoDiscoveryCidrs = safePatch.autoDiscoveryCidrs.trim().slice(0, 240);
  }
  if (safePatch.autoImportDiscoveredHosts !== undefined) {
    safePatch.autoImportDiscoveredHosts = Boolean(safePatch.autoImportDiscoveredHosts);
  }
  if (safePatch.requireAuthenticodeSignature !== undefined) {
    safePatch.requireAuthenticodeSignature = Boolean(safePatch.requireAuthenticodeSignature);
  }
  if (safePatch.autoRollbackOnFailure !== undefined) {
    safePatch.autoRollbackOnFailure = Boolean(safePatch.autoRollbackOnFailure);
  }
  if (safePatch.postPatchRebootMode !== undefined) {
    safePatch.postPatchRebootMode =
      safePatch.postPatchRebootMode === 'Auto Staggered' || safePatch.postPatchRebootMode === 'Suppress'
        ? safePatch.postPatchRebootMode
        : 'Manual';
  }
  if (safePatch.requireRestorePointBeforeOsPatch !== undefined) {
    safePatch.requireRestorePointBeforeOsPatch = Boolean(safePatch.requireRestorePointBeforeOsPatch);
  }
  if (safePatch.suspendBitlockerForFirmware !== undefined) {
    safePatch.suspendBitlockerForFirmware = Boolean(safePatch.suspendBitlockerForFirmware);
  }
  if (safePatch.requireRebootApproval !== undefined) {
    safePatch.requireRebootApproval = Boolean(safePatch.requireRebootApproval);
  }
  if (safePatch.defaultFailureThresholdPercent !== undefined) {
    const pct = Number(safePatch.defaultFailureThresholdPercent);
    safePatch.defaultFailureThresholdPercent = Number.isFinite(pct)
      ? Math.min(100, Math.max(1, Math.round(pct)))
      : existingSettings.defaultFailureThresholdPercent;
  }
  if (safePatch.staleAssetHours !== undefined) {
    const hrs = Number(safePatch.staleAssetHours);
    safePatch.staleAssetHours = Number.isFinite(hrs)
      ? Math.min(8760, Math.max(1, Math.round(hrs)))
      : existingSettings.staleAssetHours;
  }
  if (safePatch.connectorTokenTtlMinutes !== undefined) {
    const mins = Number(safePatch.connectorTokenTtlMinutes);
    safePatch.connectorTokenTtlMinutes = Number.isFinite(mins)
      ? Math.min(10080, Math.max(5, Math.round(mins)))
      : existingSettings.connectorTokenTtlMinutes;
  }
  if (safePatch.auditRetentionDays !== undefined) {
    const days = Number(safePatch.auditRetentionDays);
    safePatch.auditRetentionDays = Number.isFinite(days)
      ? Math.min(3650, Math.max(1, Math.round(days)))
      : existingSettings.auditRetentionDays;
  }
  if (safePatch.riskSlaDays !== undefined) {
    safePatch.riskSlaDays = resolveRiskSlaTargets({
      ...existingSettings.riskSlaDays,
      ...safePatch.riskSlaDays,
    });
  }

  return safePatch;
}

const SETTING_LABELS: Partial<Record<keyof GovernanceSettings, string>> = {
  orgName: 'Organization',
  manualScanOnly: 'Manual Scan Only',
  requireSecondApproverForCritical: '2-Approver Critical',
  requireSecondApproverForProdInfra: '2-Approver Prod Infra',
  requireBackupBeforeFirmware: 'Require Backup Before Firmware',
  defaultFailureThresholdPercent: 'Failure Auto-Pause %',
  staleAssetHours: 'Stale Asset Hours',
  connectorTokenTtlMinutes: 'Connector Token TTL (min)',
  alertEmailRecipients: 'Alert Email Recipients',
  alertWebhookEnabled: 'Alert Webhook Enabled',
  alertWebhookUrl: 'Alert Webhook URL',
  alertOnKevMissing: 'Alert on KEV Missing',
  alertOnDeploymentFailure: 'Alert on Deployment Failure',
  alertOnStaleConnector: 'Alert on Stale Connector',
  localPatchRepoPath: 'Local Patch Repo Path',
  patchRepoMode: 'Patch Storage Mode',
  sharedPatchFolderPath: 'Shared Network Path (UNC / Client)',
  organizeByUpdateFolders: 'Organize Into Per-Update Folders',
  preferLocalPatchRepo: 'Prefer Local Patch Repo',
  requireCentralRepoOnly: 'Require Central Repo Only',
  requireStagedPackageChecksum: 'Require SHA-256 Checksum',
  requireAuthenticodeSignature: 'Require Authenticode Signature',
  autoRollbackOnFailure: 'Auto-Rollback on Failure Halt',
  auditRetentionDays: 'Audit Retention (days)',
  autoSyncFeedsHours: 'Auto Feed Sync (hrs)',
  autoDiscoveryIntervalHours: 'Auto Network Discovery (hrs)',
  autoDiscoveryCidrs: 'Auto-Discovery CIDRs',
  autoImportDiscoveredHosts: 'Auto-Enroll Discovered Hosts',
  riskSlaDays: 'Risk SLA Targets (days)',
  postPatchRebootMode: 'Post-Patch Reboot Policy',
  requireRestorePointBeforeOsPatch: 'Pre-Patch System Restore Point',
  suspendBitlockerForFirmware: 'Auto-Suspend BitLocker for Firmware',
  requireRebootApproval: 'Require Reboot Approval',
};

export function diffGovernanceSettings(
  prev: GovernanceSettings,
  next: GovernanceSettings
): { previousSummary: string; newSummary: string; changedCount: number } {
  const keys = Object.keys(SETTING_LABELS) as Array<keyof GovernanceSettings>;
  const prevParts: string[] = [];
  const nextParts: string[] = [];

  const formatVal = (key: keyof GovernanceSettings, v: unknown): string => {
    if (v === undefined || v === '') return '(empty)';
    if (key === 'alertWebhookUrl' && typeof v === 'string') return redactWebhookUrl(v);
    if (typeof v === 'object' && v !== null) return JSON.stringify(v);
    return String(v);
  };

  for (const key of keys) {
    const a = prev[key];
    const b = next[key];
    const aSer = typeof a === 'object' && a !== null ? JSON.stringify(a) : a;
    const bSer = typeof b === 'object' && b !== null ? JSON.stringify(b) : b;
    if (aSer === bSer) continue;
    const label = SETTING_LABELS[key] || key;
    prevParts.push(`${label}: ${formatVal(key, a)}`);
    nextParts.push(`${label}: ${formatVal(key, b)}`);
  }

  return {
    previousSummary: prevParts.length > 0 ? prevParts.join('; ') : 'No policy values changed',
    newSummary: nextParts.length > 0 ? nextParts.join('; ') : 'Unchanged',
    changedCount: prevParts.length,
  };
}
