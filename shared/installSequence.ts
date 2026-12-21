import { rankVulnerabilitiesByRisk, type RankedVulnerabilityRow } from './risk.ts';
import type { Asset, AssetUpdate, StagedPatchFile, UpdateItem } from './types.ts';

export type FixSelectionMode = 'all' | 'urgent' | 'important' | 'risky';

export type InstallPhaseKey =
  | 'prerequisites'
  | 'firmware'
  | 'drivers'
  | 'os_patches'
  | 'applications';

export interface InstallPhaseMeta {
  key: InstallPhaseKey;
  order: number;
  label: string;
  rationale: string;
}

export const INSTALL_PHASES: Record<InstallPhaseKey, InstallPhaseMeta> = {
  prerequisites: {
    key: 'prerequisites',
    order: 1,
    label: 'Phase 1: Servicing Stack & Prerequisites',
    rationale:
      'Install Servicing Stack Updates (SSU), .NET/installer prerequisites, and explicitly required base packages first so later Windows KBs do not fail.',
  },
  firmware: {
    key: 'firmware',
    order: 2,
    label: 'Phase 2: BIOS & Firmware',
    rationale:
      'Apply BIOS/UEFI and hardware firmware before OS rollups. Verify AC power and configuration backups on servers before rebooting.',
  },
  drivers: {
    key: 'drivers',
    order: 3,
    label: 'Phase 3: Hardware Drivers',
    rationale:
      'Update chipset, network, storage, and display drivers so devices are stable prior to cumulative OS patching.',
  },
  os_patches: {
    key: 'os_patches',
    order: 4,
    label: 'Phase 4: Windows OS & Cumulative Updates',
    rationale:
      'Install applicable Windows KB security and cumulative updates in dependency order, skipping obsolete superseded releases.',
  },
  applications: {
    key: 'applications',
    order: 5,
    label: 'Phase 5: Third-Party Apps & Runtimes',
    rationale:
      'Update browsers, compression tools, runtimes, and third-party agents after OS updates finish to avoid Windows Installer lock conflicts.',
  },
};

export interface InstallSequenceStep {
  stepNumber: number;
  phase: InstallPhaseKey;
  update: UpdateItem;
  riskScore: number;
  riskTier: RankedVulnerabilityRow['risk']['tier'];
  isUrgent: boolean;
  isImportant: boolean;
  isRisky: boolean;
  urgentReasons: string[];
  importantReasons: string[];
  riskyReasons: string[];
  includedAsPrerequisite: boolean;
  dependsOn: string[];
  prerequisiteFor: string[];
  supersededByExternalId: string | null;
  affectedAssetCount: number;
  affectedAssetNames: string[];
  serverAssetCount: number;
  hasStagedArtifact: boolean;
  stagedFilename: string | null;
  needsReboot: boolean;
}

export interface InstallSequencePhaseGroup {
  meta: InstallPhaseMeta;
  steps: InstallSequenceStep[];
  rebootCheckpointAfter: boolean;
  hasServerTargets: boolean;
}

export interface InstallSequenceSummary {
  totalMissingCount: number;
  selectedStepCount: number;
  urgentCount: number;
  importantCount: number;
  riskyCount: number;
  prerequisiteAddedCount: number;
  supersededHiddenCount: number;
  stagedReadyCount: number;
  missingArtifactCount: number;
  rebootCheckpoints: number;
  serverTargetCount: number;
}

export interface InstallSequencePlan {
  phases: InstallSequencePhaseGroup[];
  steps: InstallSequenceStep[];
  summary: InstallSequenceSummary;
}

export type EndpointScope = 'all' | 'windows_servers' | 'windows_clients' | `asset:${string}`;

const ACTIONABLE_STATUSES = new Set<AssetUpdate['status']>([
  'Pending',
  'Approved',
  'Scheduled',
  'Failed',
  'Reboot required',
]);

function isServerAsset(asset: Asset): boolean {
  const txt = `${asset.assetType} ${asset.osOrFirmwareVersion}`.toLowerCase();
  return txt.includes('server') || txt.includes('domain controller');
}

function isWindowsAsset(asset: Asset): boolean {
  const txt = `${asset.assetType} ${asset.osOrFirmwareVersion}`.toLowerCase();
  return txt.includes('windows');
}

export function filterAssetsByScope(assets: Asset[], scope: EndpointScope): Asset[] {
  if (scope.startsWith('asset:')) {
    const targetId = scope.slice('asset:'.length);
    return assets.filter((a) => a.id === targetId);
  }
  if (scope === 'windows_servers') {
    return assets.filter((a) => isWindowsAsset(a) && isServerAsset(a));
  }
  if (scope === 'windows_clients') {
    return assets.filter((a) => isWindowsAsset(a) && !isServerAsset(a));
  }
  return assets;
}

function isServicingStackOrPrereqTitle(upd: UpdateItem): boolean {
  const text = `${upd.externalId} ${upd.title} ${upd.category}`.toLowerCase();
  return (
    text.includes('servicing stack') ||
    /\bssu\b/.test(text) ||
    text.includes('prerequisite') ||
    text.includes('windows update client') ||
    text.includes('installer update')
  );
}

export function classifyInstallPhase(
  upd: UpdateItem,
  isReferencedAsPrereq: boolean
): InstallPhaseKey {
  if (isReferencedAsPrereq || isServicingStackOrPrereqTitle(upd)) {
    return 'prerequisites';
  }
  if (upd.updateType === 'Firmware') return 'firmware';
  if (upd.updateType === 'Driver') return 'drivers';
  if (upd.updateType === 'Application Update') return 'applications';
  return 'os_patches';
}

function classifyFixFlags(row: RankedVulnerabilityRow): {
  isUrgent: boolean;
  isImportant: boolean;
  isRisky: boolean;
  urgentReasons: string[];
  importantReasons: string[];
  riskyReasons: string[];
} {
  const upd = row.update;
  const urgentReasons: string[] = [];
  const importantReasons: string[] = [];
  const riskyReasons: string[] = [];

  if (upd.knownRansomwareCampaign) urgentReasons.push('Ransomware-linked');
  if (upd.knownExploited) urgentReasons.push('Active exploitation (KEV)');
  if (row.risk.isOverdueKev) urgentReasons.push('Overdue KEV due date');
  if (row.risk.score >= 80) urgentReasons.push(`Critical risk score (${row.risk.score}/100)`);
  if (upd.severity === 'Critical' && row.risk.score >= 70 && urgentReasons.length === 0) {
    urgentReasons.push('Critical severity advisory');
  }
  const isUrgent = urgentReasons.length > 0;

  if (isUrgent) importantReasons.push('Includes urgent fix');
  if (upd.severity === 'Critical' || upd.severity === 'Important') {
    importantReasons.push(`${upd.severity} severity`);
  }
  if (row.risk.tier === 'Critical' || row.risk.tier === 'High') {
    importantReasons.push(`${row.risk.tier} risk tier (${row.risk.score}/100)`);
  }
  if (upd.category?.toLowerCase().includes('security')) {
    importantReasons.push('Security category');
  }
  const isImportant = importantReasons.length > 0;

  if (upd.serviceDisruption) riskyReasons.push('Potential service disruption');
  if (upd.rebootRequired) riskyReasons.push('Requires reboot');
  if (upd.updateType === 'Firmware') riskyReasons.push('BIOS / firmware flash');
  if (upd.prerequisites.length > 0) riskyReasons.push(`Has ${upd.prerequisites.length} prerequisite(s)`);
  if (upd.intermediateReleases.length > 0) {
    riskyReasons.push(`Multi-step upgrade (${upd.intermediateReleases.length} intermediate)`);
  }
  if (
    upd.updateType === 'OS Patch' &&
    /cumulative|rollup|feature update|upgrade|2[345]h[12]/i.test(upd.title)
  ) {
    riskyReasons.push('Major OS cumulative / feature update');
  }
  const isRisky = riskyReasons.length > 0;

  return {
    isUrgent,
    isImportant,
    isRisky,
    urgentReasons,
    importantReasons,
    riskyReasons,
  };
}

function topologicalSortSteps(steps: InstallSequenceStep[]): InstallSequenceStep[] {
  const byExtId = new Map<string, InstallSequenceStep>();
  for (const s of steps) {
    if (s.update.externalId) {
      byExtId.set(s.update.externalId.toUpperCase(), s);
    }
  }

  const cmpBase = (a: InstallSequenceStep, b: InstallSequenceStep): number => {
    const phaseDiff = INSTALL_PHASES[a.phase].order - INSTALL_PHASES[b.phase].order;
    if (phaseDiff !== 0) return phaseDiff;
    // Older prerequisites/releases first within the same phase when both exist, else higher risk first
    if (a.isUrgent !== b.isUrgent) return a.isUrgent ? -1 : 1;
    const scoreDiff = b.riskScore - a.riskScore;
    if (scoreDiff !== 0) return scoreDiff;
    const timeA = Date.parse(a.update.releaseDate) || 0;
    const timeB = Date.parse(b.update.releaseDate) || 0;
    if (timeA !== timeB) return timeA - timeB;
    return a.update.externalId.localeCompare(b.update.externalId);
  };

  const remaining = new Map<string, InstallSequenceStep>();
  const inDegree = new Map<string, number>();
  const dependents = new Map<string, string[]>();

  for (const s of steps) {
    remaining.set(s.update.id, s);
    inDegree.set(s.update.id, 0);
    dependents.set(s.update.id, []);
  }

  for (const s of steps) {
    for (const preExtId of s.update.prerequisites) {
      const preStep = byExtId.get(preExtId.toUpperCase());
      if (!preStep || preStep.update.id === s.update.id) continue;
      inDegree.set(s.update.id, (inDegree.get(s.update.id) ?? 0) + 1);
      dependents.get(preStep.update.id)?.push(s.update.id);
    }
  }

  const sorted: InstallSequenceStep[] = [];
  while (remaining.size > 0) {
    const ready = Array.from(remaining.values()).filter(
      (s) => (inDegree.get(s.update.id) ?? 0) === 0
    );
    // Break any circular dependency cleanly by picking the highest-priority remaining step
    const pool = ready.length > 0 ? ready : Array.from(remaining.values());
    pool.sort(cmpBase);
    const next = pool[0];
    sorted.push(next);
    remaining.delete(next.update.id);
    for (const depId of dependents.get(next.update.id) ?? []) {
      if (remaining.has(depId)) {
        inDegree.set(depId, Math.max(0, (inDegree.get(depId) ?? 1) - 1));
      }
    }
  }

  return sorted;
}

export function buildInstallSequencePlan(input: {
  assets: Asset[];
  updates: UpdateItem[];
  assetUpdates: AssetUpdate[];
  stagedPatches: StagedPatchFile[];
  scope?: EndpointScope;
  mode?: FixSelectionMode;
  includePrerequisites?: boolean;
  hideSuperseded?: boolean;
  staleHours?: number;
}): InstallSequencePlan {
  const scope: EndpointScope = input.scope ?? 'all';
  const mode: FixSelectionMode = input.mode ?? 'all';
  const includePrerequisites = input.includePrerequisites ?? true;
  const hideSuperseded = input.hideSuperseded ?? true;

  const scopedAssets = filterAssetsByScope(input.assets, scope);
  const scopedAssetMap = new Map(scopedAssets.map((a) => [a.id, a]));
  const scopedAssetIds = new Set(scopedAssets.map((a) => a.id));

  // Filter assetUpdates to scoped endpoints that need action
  const actionablePairsByUpdate = new Map<string, AssetUpdate[]>();
  for (const au of input.assetUpdates) {
    if (!scopedAssetIds.has(au.assetId)) continue;
    if (!ACTIONABLE_STATUSES.has(au.status)) continue;
    const list = actionablePairsByUpdate.get(au.updateId);
    if (list) list.push(au);
    else actionablePairsByUpdate.set(au.updateId, [au]);
  }

  const scopedAssetUpdates = input.assetUpdates.filter((au) => scopedAssetIds.has(au.assetId));
  const ranked = rankVulnerabilitiesByRisk({
    assets: scopedAssets,
    updates: input.updates,
    assetUpdates: scopedAssetUpdates,
    stagedPatches: input.stagedPatches,
    staleHours: input.staleHours ?? 72,
  }).rows;

  const rankedById = new Map(ranked.map((r) => [r.update.id, r]));
  const rankedByExtId = new Map(
    ranked.map((r) => [r.update.externalId.toUpperCase(), r])
  );

  // Only updates with actionable missing pairs in scope
  const missingRows = ranked.filter((r) => (actionablePairsByUpdate.get(r.update.id)?.length ?? 0) > 0);
  const missingIds = new Set(missingRows.map((r) => r.update.id));

  // Precompute which updates are explicitly referenced as prerequisites by missing updates
  const prerequisiteForMap = new Map<string, string[]>();
  for (const r of missingRows) {
    for (const preExtId of r.update.prerequisites) {
      const key = preExtId.toUpperCase();
      const list = prerequisiteForMap.get(key);
      if (list) list.push(r.update.externalId);
      else prerequisiteForMap.set(key, [r.update.externalId]);
    }
  }

  const flagsById = new Map(missingRows.map((r) => [r.update.id, classifyFixFlags(r)]));

  let urgentCount = 0;
  let importantCount = 0;
  let riskyCount = 0;
  for (const r of missingRows) {
    const f = flagsById.get(r.update.id)!;
    if (f.isUrgent) urgentCount++;
    if (f.isImportant) importantCount++;
    if (f.isRisky) riskyCount++;
  }

  // Filter by selected fix mode
  const selectedIds = new Set<string>();
  const addedAsPrereqIds = new Set<string>();
  for (const r of missingRows) {
    const f = flagsById.get(r.update.id)!;
    if (
      mode === 'all' ||
      (mode === 'urgent' && f.isUrgent) ||
      (mode === 'important' && f.isImportant) ||
      (mode === 'risky' && f.isRisky)
    ) {
      selectedIds.add(r.update.id);
    }
  }

  // Pull in transitive prerequisites if enabled
  if (includePrerequisites) {
    const queue = Array.from(selectedIds);
    const seen = new Set(queue);
    while (queue.length > 0) {
      const currId = queue.shift()!;
      const row = rankedById.get(currId);
      if (!row) continue;
      for (const preExtId of row.update.prerequisites) {
        const preRow = rankedByExtId.get(preExtId.toUpperCase());
        if (!preRow || !missingIds.has(preRow.update.id)) continue;
        if (!selectedIds.has(preRow.update.id)) {
          selectedIds.add(preRow.update.id);
          addedAsPrereqIds.add(preRow.update.id);
        }
        if (!seen.has(preRow.update.id)) {
          seen.add(preRow.update.id);
          queue.push(preRow.update.id);
        }
      }
    }
  }

  // Track superseded releases
  let supersededHiddenCount = 0;
  const activeSteps: InstallSequenceStep[] = [];
  for (const id of selectedIds) {
    const row = rankedById.get(id);
    if (!row) continue;
    const upd = row.update;
    const supersededBy = upd.supersededBy?.trim() || null;
    const isSupersededBySelected =
      supersededBy !== null &&
      Array.from(selectedIds).some((otherId) => {
        const other = rankedById.get(otherId)?.update;
        return (
          other &&
          (other.externalId.toUpperCase() === supersededBy.toUpperCase() ||
            other.id === supersededBy)
        );
      });

    if (hideSuperseded && isSupersededBySelected && !addedAsPrereqIds.has(id)) {
      supersededHiddenCount++;
      continue;
    }

    const flags = flagsById.get(id)!;
    const pairs = actionablePairsByUpdate.get(id) ?? [];
    const affectedAssets = Array.from(
      new Set(pairs.map((p) => p.assetId))
    )
      .map((aid) => scopedAssetMap.get(aid))
      .filter((a): a is Asset => Boolean(a));

    const serverAssetCount = affectedAssets.filter(isServerAsset).length;
    const prereqFor = (prerequisiteForMap.get(upd.externalId.toUpperCase()) ?? []).filter((ext) =>
      Array.from(selectedIds).some((sid) => rankedById.get(sid)?.update.externalId === ext)
    );
    const isReferencedPrereq = prereqFor.length > 0 || addedAsPrereqIds.has(id);

    activeSteps.push({
      stepNumber: 0,
      phase: classifyInstallPhase(upd, isReferencedPrereq),
      update: upd,
      riskScore: row.risk.score,
      riskTier: row.risk.tier,
      isUrgent: flags.isUrgent,
      isImportant: flags.isImportant,
      isRisky: flags.isRisky,
      urgentReasons: flags.urgentReasons,
      importantReasons: flags.importantReasons,
      riskyReasons: flags.riskyReasons,
      includedAsPrerequisite: addedAsPrereqIds.has(id),
      dependsOn: upd.prerequisites.filter((pre) => {
        const hit = rankedByExtId.get(pre.toUpperCase());
        return Boolean(hit && selectedIds.has(hit.update.id));
      }),
      prerequisiteFor: prereqFor,
      supersededByExternalId: isSupersededBySelected ? supersededBy : null,
      affectedAssetCount: affectedAssets.length,
      affectedAssetNames: affectedAssets.map((a) => a.hostname),
      serverAssetCount,
      hasStagedArtifact: row.hasStagedArtifact,
      stagedFilename: row.stagedFilename,
      needsReboot: Boolean(upd.rebootRequired || upd.updateType === 'Firmware'),
    });
  }

  const ordered = topologicalSortSteps(activeSteps).map((step, idx) => ({
    ...step,
    stepNumber: idx + 1,
  }));

  const phaseOrder: InstallPhaseKey[] = [
    'prerequisites',
    'firmware',
    'drivers',
    'os_patches',
    'applications',
  ];

  const phases: InstallSequencePhaseGroup[] = [];
  let rebootCheckpoints = 0;
  for (const key of phaseOrder) {
    const phaseSteps = ordered.filter((s) => s.phase === key);
    if (phaseSteps.length === 0) continue;
    const hasReboot = phaseSteps.some((s) => s.needsReboot);
    // Add reboot checkpoint whenever a phase needs a reboot and another phase follows (or firmware/OS needs restart)
    const rebootCheckpointAfter = hasReboot && key !== 'applications';
    if (rebootCheckpointAfter) rebootCheckpoints++;
    phases.push({
      meta: INSTALL_PHASES[key],
      steps: phaseSteps,
      rebootCheckpointAfter,
      hasServerTargets: phaseSteps.some((s) => s.serverAssetCount > 0),
    });
  }

  const serverTargetIds = new Set<string>();
  for (const s of ordered) {
    const pairs = actionablePairsByUpdate.get(s.update.id) ?? [];
    for (const p of pairs) {
      const asset = scopedAssetMap.get(p.assetId);
      if (asset && isServerAsset(asset)) serverTargetIds.add(asset.id);
    }
  }

  const stagedReadyCount = ordered.filter((s) => s.hasStagedArtifact).length;

  return {
    phases,
    steps: ordered,
    summary: {
      totalMissingCount: missingRows.length,
      selectedStepCount: ordered.length,
      urgentCount,
      importantCount,
      riskyCount,
      prerequisiteAddedCount: addedAsPrereqIds.size,
      supersededHiddenCount,
      stagedReadyCount,
      missingArtifactCount: ordered.length - stagedReadyCount,
      rebootCheckpoints,
      serverTargetCount: serverTargetIds.size,
    },
  };
}
