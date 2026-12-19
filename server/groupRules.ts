import type { Asset, AutoGroupRule, GovernanceSettings } from '../shared/types.ts';

function fieldValueForRule(asset: Asset, field: AutoGroupRule['field']): string {
  switch (field) {
    case 'hostname':
      return asset.hostname || '';
    case 'ip':
      return (asset.ipAddresses || []).join(' ');
    case 'os':
      return asset.osOrFirmwareVersion || '';
    case 'vendor':
      return asset.manufacturer || '';
    case 'domain':
      return asset.hardware?.domainOrWorkgroup || '';
    case 'assetType':
      return asset.assetType || '';
    case 'site':
      return asset.site || '';
    default:
      return '';
  }
}

export function doesRuleMatchAsset(rule: AutoGroupRule, asset: Asset): boolean {
  if (!rule.enabled || !rule.pattern.trim() || !rule.targetGroup.trim()) return false;
  const pat = rule.pattern.trim().toLowerCase();

  if (rule.op === 'cidrPrefix' || (rule.field === 'ip' && rule.op === 'startsWith')) {
    return (asset.ipAddresses || []).some((ip) => ip.toLowerCase().startsWith(pat));
  }

  const val = fieldValueForRule(asset, rule.field).toLowerCase();
  if (!val) return false;
  switch (rule.op) {
    case 'startsWith':
      return val.startsWith(pat);
    case 'endsWith':
      return val.endsWith(pat);
    case 'contains':
      return val.includes(pat);
    case 'equals':
      return val === pat;
    default:
      return false;
  }
}

/**
 * Applies saved Auto-Group rules to newly imported/discovered assets (or all assets when invoked manually).
 * Returns the number of assets whose group changed.
 */
export function applySavedAutoGroupRules(
  rules: AutoGroupRule[],
  assets: Asset[],
  onlyUngrouped = true
): Array<{ assetId: string; hostname: string; previousGroupTag: string; newGroupTag: string }> {
  const activeRules = rules.filter((r) => r.enabled);
  if (activeRules.length === 0) return [];
  const changes: Array<{
    assetId: string;
    hostname: string;
    previousGroupTag: string;
    newGroupTag: string;
  }> = [];

  for (const asset of assets) {
    if (onlyUngrouped && asset.groupTag && asset.groupTag.trim()) continue;
    for (const rule of activeRules) {
      if (doesRuleMatchAsset(rule, asset)) {
        const prev = asset.groupTag || '';
        const next = rule.targetGroup.trim();
        if (prev !== next) {
          asset.groupTag = next;
          if (rule.addTag?.trim()) {
            asset.tags = Array.from(new Set([...(asset.tags || []), rule.addTag.trim()])).slice(
              0,
              20
            );
          }
          changes.push({
            assetId: asset.id,
            hostname: asset.hostname,
            previousGroupTag: prev || 'Ungrouped',
            newGroupTag: next,
          });
        }
        break; // First matching rule wins
      }
    }
  }
  return changes;
}

const SETTING_LABELS: Partial<Record<keyof GovernanceSettings, string>> = {
  orgName: 'Organization',
  readOnlyMode: 'Read-Only Mode',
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
  preferLocalPatchRepo: 'Prefer Local Patch Repo',
  requireStagedPackageChecksum: 'Require SHA-256 Checksum',
  auditRetentionDays: 'Audit Retention (days)',
};

export function diffGovernanceSettings(
  prev: GovernanceSettings,
  next: GovernanceSettings
): { previousSummary: string; newSummary: string; changedCount: number } {
  const keys = Object.keys(SETTING_LABELS) as Array<keyof GovernanceSettings>;
  const prevParts: string[] = [];
  const nextParts: string[] = [];

  for (const key of keys) {
    const a = prev[key];
    const b = next[key];
    if (a === b) continue;
    const label = SETTING_LABELS[key] || key;
    prevParts.push(`${label}: ${a === undefined || a === '' ? '(empty)' : String(a)}`);
    nextParts.push(`${label}: ${b === undefined || b === '' ? '(empty)' : String(b)}`);
  }

  return {
    previousSummary: prevParts.length > 0 ? prevParts.join('; ') : 'No policy values changed',
    newSummary: nextParts.length > 0 ? nextParts.join('; ') : 'Unchanged',
    changedCount: prevParts.length,
  };
}
