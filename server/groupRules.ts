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
    case 'department':
      return asset.department || '';
    case 'criticality':
      return asset.criticality || '';
    case 'environment':
      return asset.environment || '';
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
  patchRepoMode: 'Patch Storage Mode',
  sharedPatchFolderPath: 'Shared Network Path (UNC / Client)',
  organizeByUpdateFolders: 'Organize Into Per-Update Folders',
  preferLocalPatchRepo: 'Prefer Local Patch Repo',
  requireCentralRepoOnly: 'Require Central Repo Only',
  requireStagedPackageChecksum: 'Require SHA-256 Checksum',
  auditRetentionDays: 'Audit Retention (days)',
  autoSyncFeedsHours: 'Auto Feed Sync (hrs)',
  autoDiscoveryIntervalHours: 'Auto Network Discovery (hrs)',
  autoDiscoveryCidrs: 'Auto-Discovery CIDRs',
  autoImportDiscoveredHosts: 'Auto-Enroll Discovered Hosts',
  riskSlaDays: 'Risk SLA Targets (days)',
};

export function diffGovernanceSettings(
  prev: GovernanceSettings,
  next: GovernanceSettings
): { previousSummary: string; newSummary: string; changedCount: number } {
  const keys = Object.keys(SETTING_LABELS) as Array<keyof GovernanceSettings>;
  const prevParts: string[] = [];
  const nextParts: string[] = [];

  const formatVal = (v: unknown): string => {
    if (v === undefined || v === '') return '(empty)';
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
    prevParts.push(`${label}: ${formatVal(a)}`);
    nextParts.push(`${label}: ${formatVal(b)}`);
  }

  return {
    previousSummary: prevParts.length > 0 ? prevParts.join('; ') : 'No policy values changed',
    newSummary: nextParts.length > 0 ? nextParts.join('; ') : 'Unchanged',
    changedCount: prevParts.length,
  };
}

export type AutoGroupSkipReason =
  | 'invalid_asset_id'
  | 'missing_asset'
  | 'blank_group'
  | 'duplicate_asset';

export interface AutoGroupAssignmentInput {
  assetId: string;
  groupTag: string;
  addTag?: string;
}

export interface AutoGroupSkippedItem {
  index: number;
  assetId: string;
  reason: AutoGroupSkipReason;
}

export interface AutoGroupConflictItem {
  assetId: string;
  hostname: string;
  firstGroup: string;
  conflictingGroup: string;
}

export interface AutoGroupBatchResult {
  updatedCount: number;
  groupCount: number;
  skippedCount: number;
  conflictCount: number;
  skipped: AutoGroupSkippedItem[];
  conflicts: AutoGroupConflictItem[];
  undoEntries: Array<{ assetId: string; hostname: string; previousGroupTag: string }>;
  transitionSamples: string[];
}

/**
 * Validates and applies auto-group assignments with explicit tracking of
 * skipped rows, invalid asset IDs, blank group names, and conflicting duplicates.
 */
export function applyAutoGroupAssignments(
  assets: Asset[],
  assignments: AutoGroupAssignmentInput[]
): AutoGroupBatchResult {
  const byId = new Map(assets.map((a) => [a.id, a]));
  const seenGroupByAsset = new Map<string, string>();
  const groupsTouched = new Set<string>();
  const undoEntries: Array<{ assetId: string; hostname: string; previousGroupTag: string }> = [];
  const transitionSamples: string[] = [];
  const skipped: AutoGroupSkippedItem[] = [];
  const conflicts: AutoGroupConflictItem[] = [];
  let updatedCount = 0;

  for (let i = 0; i < assignments.length; i++) {
    const item = assignments[i];
    const assetId = typeof item?.assetId === 'string' ? item.assetId.trim() : '';
    if (!assetId) {
      skipped.push({ index: i, assetId: '', reason: 'invalid_asset_id' });
      continue;
    }

    const cleanGroup = typeof item?.groupTag === 'string' ? item.groupTag.trim() : '';
    if (!cleanGroup) {
      skipped.push({ index: i, assetId, reason: 'blank_group' });
      continue;
    }

    const asset = byId.get(assetId);
    if (!asset) {
      skipped.push({ index: i, assetId, reason: 'missing_asset' });
      continue;
    }

    const priorAssigned = seenGroupByAsset.get(asset.id);
    if (priorAssigned !== undefined) {
      skipped.push({ index: i, assetId: asset.id, reason: 'duplicate_asset' });
      if (priorAssigned !== cleanGroup) {
        conflicts.push({
          assetId: asset.id,
          hostname: asset.hostname,
          firstGroup: priorAssigned,
          conflictingGroup: cleanGroup,
        });
      }
      continue;
    }

    seenGroupByAsset.set(asset.id, cleanGroup);
    const prevGroup = asset.groupTag || '';
    undoEntries.push({
      assetId: asset.id,
      hostname: asset.hostname,
      previousGroupTag: prevGroup,
    });
    if (transitionSamples.length < 10) {
      transitionSamples.push(`${asset.hostname}: ${prevGroup || 'Ungrouped'} → ${cleanGroup}`);
    }
    asset.groupTag = cleanGroup;
    groupsTouched.add(cleanGroup);
    if (typeof item.addTag === 'string' && item.addTag.trim()) {
      const cleanTag = item.addTag.trim();
      asset.tags = Array.from(new Set([...(asset.tags || []), cleanTag])).slice(0, 20);
    }
    updatedCount++;
  }

  return {
    updatedCount,
    groupCount: groupsTouched.size,
    skippedCount: skipped.length,
    conflictCount: conflicts.length,
    skipped,
    conflicts,
    undoEntries,
    transitionSamples,
  };
}

