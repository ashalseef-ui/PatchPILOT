import type {
  Asset,
  AssetUpdate,
  GovernanceSettings,
  MaintenanceWindow,
  StagedPatchFile,
  UpdateItem,
} from './types/index.ts';

export interface PatchImpactEstimateInput {
  update: UpdateItem;
  targetAssets: Asset[];
  stagedPatches?: StagedPatchFile[];
  allUpdates?: UpdateItem[];
  assetUpdates?: AssetUpdate[];
  maintenanceWindow?: MaintenanceWindow | null;
  settings?: Partial<GovernanceSettings> | null;
}

export interface PatchImpactEstimate {
  totalTargets: number;
  onlineTargets: number;
  offlineTargets: number;
  perDeviceDownloadMb: number;
  perDeviceDownloadBytes: number;
  totalFleetTransferBytes: number;
  stagedReady: boolean;
  stagedFilename: string | null;
  rebootRequiredCount: number;
  rebootCoordinationLabel: string;
  serviceDisruptionCount: number;
  lowDiskTargets: Array<{ assetId: string; hostname: string; freeGb: number }>;
  missingPrereqTargets: Array<{ assetId: string; hostname: string; missingPrereq: string }>;
  backupRequiredCount: number;
  restorePointRecommendedCount: number;
  estimatedMinutesMin: number;
  estimatedMinutesMax: number;
  riskLevel: 'Standard' | 'High-Risk' | 'Critical Production';
  requiredApprovals: 1 | 2;
}

function getMinimumFreeSystemGb(asset: Asset): number | null {
  const disks = asset.hardware?.disks;
  if (!Array.isArray(disks) || disks.length === 0) return null;
  const sysDisks = disks.filter((d) => {
    if (!Number.isFinite(d.totalGb) || d.totalGb <= 0) return false;
    const m = (d.mount || '').trim();
    return disks.length === 1 || m === '/' || m === '/var' || /^c:/i.test(m);
  });
  if (sysDisks.length === 0) return null;
  return Math.min(...sysDisks.map((d) => d.freeGb));
}

export function estimateDeploymentImpact(input: PatchImpactEstimateInput): PatchImpactEstimate {
  const { update, targetAssets, stagedPatches = [], allUpdates = [], assetUpdates = [], maintenanceWindow, settings } =
    input;

  const totalTargets = targetAssets.length;
  const onlineTargets = targetAssets.filter((a) => a.connectorHealth === 'Healthy').length;
  const offlineTargets = Math.max(0, totalTargets - onlineTargets);

  const staged = stagedPatches.find(
    (s) => s.verified && (s.updateId === update.id || s.externalId.toLowerCase() === update.externalId.toLowerCase())
  );
  const perDeviceDownloadBytes = staged?.sizeBytes
    ? staged.sizeBytes
    : Math.max(0, Math.round((Number(update.downloadSizeMb) || 0) * 1024 * 1024));
  const perDeviceDownloadMb = Number((perDeviceDownloadBytes / (1024 * 1024)).toFixed(1));

  // If staged locally in central repo, WAN transfer is already done; otherwise each endpoint pulls payload.
  const totalFleetTransferBytes = staged ? perDeviceDownloadBytes : perDeviceDownloadBytes * Math.max(1, totalTargets);

  const rebootRequiredCount = update.rebootRequired ? totalTargets : 0;
  const serviceDisruptionCount = update.serviceDisruption ? totalTargets : 0;

  const requiredSpaceGb = Math.max(0.5, (perDeviceDownloadMb * 2) / 1024);
  const lowDiskTargets: PatchImpactEstimate['lowDiskTargets'] = [];
  for (const asset of targetAssets) {
    const minFree = getMinimumFreeSystemGb(asset);
    if (minFree !== null && minFree < requiredSpaceGb) {
      lowDiskTargets.push({ assetId: asset.id, hostname: asset.hostname, freeGb: Number(minFree.toFixed(1)) });
    }
  }

  const missingPrereqTargets: PatchImpactEstimate['missingPrereqTargets'] = [];
  if (update.prerequisites.length > 0 && allUpdates.length > 0) {
    const updByExt = new Map(allUpdates.map((u) => [u.externalId.toLowerCase(), u]));
    const auKey = new Map(assetUpdates.map((au) => [`${au.assetId}|${au.updateId}`, au]));
    for (const asset of targetAssets) {
      for (const preExt of update.prerequisites) {
        const preUpd = updByExt.get(preExt.toLowerCase());
        const preAu = preUpd ? auKey.get(`${asset.id}|${preUpd.id}`) : undefined;
        if (preAu && preAu.status !== 'Compliant') {
          missingPrereqTargets.push({ assetId: asset.id, hostname: asset.hostname, missingPrereq: preExt });
        }
      }
    }
  }

  const backupRequiredCount =
    update.updateType === 'Firmware' && settings?.requireBackupBeforeFirmware !== false
      ? targetAssets.filter((a) => ['Network Switch', 'Firewall', 'Router', 'Storage Array'].includes(a.assetType)).length
      : 0;

  const restorePointRecommendedCount =
    update.updateType === 'OS Patch' || update.updateType === 'Driver'
      ? targetAssets.filter((a) =>
          ['Windows Desktop', 'Windows Laptop', 'Windows Server'].includes(a.assetType)
        ).length
      : 0;

  const concurrency = Math.max(1, maintenanceWindow?.maxConcurrentJobs || 5);
  const waves = Math.max(1, Math.ceil(Math.max(1, totalTargets) / concurrency));
  const basePerWaveMin =
    update.updateType === 'Firmware'
      ? 6
      : update.updateType === 'OS Patch'
        ? 4
        : update.updateType === 'Driver'
          ? 2
          : 1.5;
  const downloadTimeMin = staged ? 0.5 : Math.min(8, Math.max(0.5, perDeviceDownloadMb / 120));
  const rebootTimeMin = update.rebootRequired ? 4 : 0;

  const estimatedMinutesMin =
    totalTargets === 0 ? 0 : Math.max(1, Math.round(waves * (basePerWaveMin + downloadTimeMin + rebootTimeMin * 0.75)));
  const estimatedMinutesMax =
    totalTargets === 0
      ? 0
      : Math.max(estimatedMinutesMin + 1, Math.round(waves * (basePerWaveMin * 1.6 + downloadTimeMin * 1.5 + rebootTimeMin * 1.4)));

  const touchesProdInfra = targetAssets.some(
    (a) =>
      a.environment === 'Production' &&
      (a.criticality === 'Critical' || ['Network Switch', 'Firewall', 'Router', 'Storage Array', 'Hypervisor'].includes(a.assetType))
  );
  const isCriticalSeverity = update.severity === 'Critical' || update.knownExploited;
  const riskLevel: PatchImpactEstimate['riskLevel'] =
    touchesProdInfra && isCriticalSeverity
      ? 'Critical Production'
      : isCriticalSeverity || touchesProdInfra || update.updateType === 'Firmware'
        ? 'High-Risk'
        : 'Standard';

  const requiresDual =
    (isCriticalSeverity && settings?.requireSecondApproverForCritical !== false) ||
    (touchesProdInfra && settings?.requireSecondApproverForProdInfra !== false);

  const rebootCoordinationLabel = !update.rebootRequired
    ? 'No reboot expected'
    : maintenanceWindow?.rebootCoordination === 'Suppress'
      ? 'Reboots suppressed by window'
      : maintenanceWindow?.rebootCoordination === 'Staggered' || settings?.postPatchRebootMode === 'Auto Staggered'
        ? 'Staggered post-patch reboot'
        : 'Manual / controlled reboot';

  return {
    totalTargets,
    onlineTargets,
    offlineTargets,
    perDeviceDownloadMb,
    perDeviceDownloadBytes,
    totalFleetTransferBytes,
    stagedReady: Boolean(staged),
    stagedFilename: staged?.filename || null,
    rebootRequiredCount,
    rebootCoordinationLabel,
    serviceDisruptionCount,
    lowDiskTargets,
    missingPrereqTargets,
    backupRequiredCount,
    restorePointRecommendedCount,
    estimatedMinutesMin,
    estimatedMinutesMax,
    riskLevel,
    requiredApprovals: requiresDual ? 2 : 1,
  };
}
