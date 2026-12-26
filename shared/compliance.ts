import type { Asset, AssetUpdate } from './types/index.ts';

/**
 * Single source of truth for asset reachability, freshness, and verified compliance.
 * Used identically by the backend Dashboard summary and the frontend Reports view.
 */
export function isAssetReachableAndFresh(
  asset: Pick<Asset, 'connectorHealth' | 'lastCheckInAt'>,
  staleHours: number,
  nowMs: number = Date.now()
): boolean {
  if (asset.connectorHealth === 'Unreachable' || asset.connectorHealth === 'Stale') {
    return false;
  }
  if (!asset.lastCheckInAt) return false;
  const ageHours = (nowMs - new Date(asset.lastCheckInAt).getTime()) / 3600_000;
  return Number.isFinite(ageHours) && ageHours <= staleHours;
}

export function isPairVerifiedCompliant(
  pair: Pick<AssetUpdate, 'status' | 'verifiedAt'>,
  asset: Pick<Asset, 'connectorHealth' | 'lastCheckInAt'>,
  staleHours: number,
  nowMs: number = Date.now()
): boolean {
  return (
    pair.status === 'Compliant' &&
    Boolean(pair.verifiedAt) &&
    isAssetReachableAndFresh(asset, staleHours, nowMs)
  );
}

/**
 * Never fakes 100% compliance when there are zero applicable asset-update pairs.
 */
export function computeCompliancePercent(
  compliant: number,
  applicable: number,
  decimals: 0 | 1 = 1
): number {
  if (applicable <= 0) return 0;
  const ratio = (compliant / applicable) * 100;
  if (decimals === 0) return Math.round(ratio);
  return Math.round(ratio * 10) / 10;
}
