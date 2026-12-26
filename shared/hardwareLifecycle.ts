import type { Asset } from './types/index.ts';

export type WarrantyHealthStatus = 'Active' | 'Expiring Soon' | 'Expired' | 'Unset';
export type BiosHealthStatus = 'Current' | 'Aging' | 'Outdated' | 'Unknown';
export type DiskHealthFlag = 'Healthy' | 'Low Space' | 'SMART Warning' | 'Unknown';
export type LifecycleOverallHealth = 'Healthy' | 'Attention Needed' | 'Action Required';

export interface AssetLifecycleAssessment {
  assetId: string;
  hostname: string;
  site: string;
  assetType: Asset['assetType'];
  manufacturer: string;
  model: string;
  serialNumber: string;
  warrantyStatus: WarrantyHealthStatus;
  warrantyEndDate: string | null;
  warrantyDaysRemaining: number | null;
  purchaseDate: string | null;
  ageYears: number | null;
  osSupportStatus: Asset['supportStatus'];
  eolDate: string | null;
  biosVersion: string | null;
  biosReleaseDate: string | null;
  biosAgeYears: number | null;
  biosHealth: BiosHealthStatus;
  minDiskFreeGb: number | null;
  maxDiskUsedPct: number | null;
  unhealthyPhysicalDisks: number;
  diskHealth: DiskHealthFlag;
  overallHealth: LifecycleOverallHealth;
  reasons: string[];
}

export interface FleetLifecycleSummary {
  totalAssets: number;
  warrantyActiveCount: number;
  warrantyExpiringSoonCount: number;
  warrantyExpiredCount: number;
  warrantyUnsetCount: number;
  osNearEolOrEolCount: number;
  biosOutdatedCount: number;
  lowDiskOrSmartCount: number;
  actionRequiredCount: number;
  assessments: AssetLifecycleAssessment[];
}

const MS_PER_DAY = 86_400_000;

function parseIsoDateMs(raw: string | null | undefined): number | null {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const ms = Date.parse(trimmed.length === 10 ? `${trimmed}T00:00:00Z` : trimmed);
  return Number.isFinite(ms) ? ms : null;
}

export function assessAssetHardwareLifecycle(
  asset: Asset,
  nowMs: number = Date.now()
): AssetLifecycleAssessment {
  const reasons: string[] = [];

  const warrantyMs = parseIsoDateMs(asset.warrantyEndDate);
  let warrantyStatus: WarrantyHealthStatus = 'Unset';
  let warrantyDaysRemaining: number | null = null;
  if (warrantyMs !== null) {
    warrantyDaysRemaining = Math.ceil((warrantyMs - nowMs) / MS_PER_DAY);
    if (warrantyDaysRemaining < 0) {
      warrantyStatus = 'Expired';
      reasons.push(`Warranty expired ${Math.abs(warrantyDaysRemaining)}d ago`);
    } else if (warrantyDaysRemaining <= 90) {
      warrantyStatus = 'Expiring Soon';
      reasons.push(`Warranty expires in ${warrantyDaysRemaining}d`);
    } else {
      warrantyStatus = 'Active';
    }
  }

  const purchaseMs = parseIsoDateMs(asset.purchaseDate);
  const ageYears = purchaseMs !== null ? Number(((nowMs - purchaseMs) / (MS_PER_DAY * 365.25)).toFixed(1)) : null;

  const biosDateRaw = asset.hardware?.biosReleaseDate ?? null;
  const biosMs = parseIsoDateMs(biosDateRaw);
  const biosAgeYears = biosMs !== null ? Number(((nowMs - biosMs) / (MS_PER_DAY * 365.25)).toFixed(1)) : null;
  let biosHealth: BiosHealthStatus = 'Unknown';
  if (biosAgeYears !== null) {
    if (biosAgeYears >= 5) {
      biosHealth = 'Outdated';
      reasons.push(`BIOS is ${biosAgeYears} yrs old`);
    } else if (biosAgeYears >= 3) {
      biosHealth = 'Aging';
    } else {
      biosHealth = 'Current';
    }
  }

  const disks = (asset.hardware?.disks ?? []).filter((d) => {
    if (!Number.isFinite(d.totalGb) || d.totalGb <= 0) return false;
    const fsLower = (d.filesystem || '').toLowerCase();
    return fsLower !== 'squashfs' && fsLower !== 'tmpfs' && fsLower !== 'devtmpfs';
  });
  const minDiskFreeGb =
    disks.length > 0 ? Number(Math.min(...disks.map((d) => d.freeGb)).toFixed(1)) : null;
  const maxDiskUsedPct =
    disks.length > 0
      ? Math.max(
          ...disks.map((d) =>
            typeof d.usedPercent === 'number'
              ? Math.round(d.usedPercent)
              : d.totalGb > 0
                ? Math.round(((d.totalGb - d.freeGb) / d.totalGb) * 100)
                : 0
          )
        )
      : null;

  const physDisks = asset.hardware?.physicalDisks ?? [];
  const unhealthyPhysicalDisks = physDisks.filter((pd) => {
    const hs = (pd.healthStatus || '').trim().toLowerCase();
    return Boolean(hs && hs !== 'healthy' && hs !== 'ok' && hs !== 'online');
  }).length;

  let diskHealth: DiskHealthFlag = 'Unknown';
  if (unhealthyPhysicalDisks > 0) {
    diskHealth = 'SMART Warning';
    reasons.push(`${unhealthyPhysicalDisks} drive(s) report non-healthy SMART status`);
  } else if (minDiskFreeGb !== null && (minDiskFreeGb < 10 || (maxDiskUsedPct !== null && maxDiskUsedPct >= 90))) {
    diskHealth = 'Low Space';
    reasons.push(`Low free disk (${minDiskFreeGb} GB free)`);
  } else if (disks.length > 0 || physDisks.length > 0) {
    diskHealth = 'Healthy';
  }

  if (asset.supportStatus === 'End of Life') {
    reasons.push('OS / firmware reached End-of-Life');
  } else if (asset.supportStatus === 'End of Support Soon') {
    reasons.push('OS / firmware nearing End-of-Life');
  }

  const hasCritical =
    warrantyStatus === 'Expired' ||
    asset.supportStatus === 'End of Life' ||
    diskHealth === 'SMART Warning';
  const hasAttention =
    warrantyStatus === 'Expiring Soon' ||
    asset.supportStatus === 'End of Support Soon' ||
    biosHealth === 'Outdated' ||
    diskHealth === 'Low Space';

  const overallHealth: LifecycleOverallHealth = hasCritical
    ? 'Action Required'
    : hasAttention
      ? 'Attention Needed'
      : 'Healthy';

  return {
    assetId: asset.id,
    hostname: asset.hostname,
    site: asset.site,
    assetType: asset.assetType,
    manufacturer: asset.hardware?.systemManufacturer || asset.manufacturer || 'Unknown',
    model: asset.hardware?.systemModel || asset.model || 'Unknown',
    serialNumber: asset.serialNumber,
    warrantyStatus,
    warrantyEndDate: asset.warrantyEndDate ?? null,
    warrantyDaysRemaining,
    purchaseDate: asset.purchaseDate ?? null,
    ageYears,
    osSupportStatus: asset.supportStatus,
    eolDate: asset.eolDate,
    biosVersion: asset.hardware?.biosVersion ?? null,
    biosReleaseDate: biosDateRaw,
    biosAgeYears,
    biosHealth,
    minDiskFreeGb,
    maxDiskUsedPct,
    unhealthyPhysicalDisks,
    diskHealth,
    overallHealth,
    reasons,
  };
}

export function summarizeFleetHardwareLifecycle(
  assets: Asset[],
  nowMs: number = Date.now()
): FleetLifecycleSummary {
  const assessments = assets.map((a) => assessAssetHardwareLifecycle(a, nowMs));
  return {
    totalAssets: assessments.length,
    warrantyActiveCount: assessments.filter((a) => a.warrantyStatus === 'Active').length,
    warrantyExpiringSoonCount: assessments.filter((a) => a.warrantyStatus === 'Expiring Soon').length,
    warrantyExpiredCount: assessments.filter((a) => a.warrantyStatus === 'Expired').length,
    warrantyUnsetCount: assessments.filter((a) => a.warrantyStatus === 'Unset').length,
    osNearEolOrEolCount: assessments.filter(
      (a) => a.osSupportStatus === 'End of Life' || a.osSupportStatus === 'End of Support Soon'
    ).length,
    biosOutdatedCount: assessments.filter((a) => a.biosHealth === 'Outdated').length,
    lowDiskOrSmartCount: assessments.filter(
      (a) => a.diskHealth === 'Low Space' || a.diskHealth === 'SMART Warning'
    ).length,
    actionRequiredCount: assessments.filter((a) => a.overallHealth === 'Action Required').length,
    assessments,
  };
}
