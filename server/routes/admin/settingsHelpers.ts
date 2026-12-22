import { resolveRiskSlaTargets } from '../../../shared/risk.ts';
import type { GovernanceSettings } from '../../../shared/types.ts';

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
  if (safePatch.riskSlaDays !== undefined) {
    safePatch.riskSlaDays = resolveRiskSlaTargets({
      ...existingSettings.riskSlaDays,
      ...safePatch.riskSlaDays,
    });
  }

  return safePatch;
}
