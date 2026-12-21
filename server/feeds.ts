import crypto from 'node:crypto';
import type { Asset, AssetUpdate, InstalledSoftware, PatchPilotDatabase, UpdateItem } from '../shared/types.ts';
import { isAssetReachableAndFresh } from '../shared/compliance.ts';
import {
  compareComparableVersions,
  doesAssetMatchAffectedProduct,
  extractVersionAfterProduct,
  findExactInstalledPackage,
  isComparableVersion,
} from './adapters.ts';
import { syncThreatIntelFeeds } from './feeds/threatFeeds.ts';

export { discoverLiveLocalHost, upsertConnectorHostAsset, type HostTelemetryPayload } from './feeds/telemetry.ts';
export { enrichUpdatesWithEpss, enrichUpdatesWithNvdCvss, selectKevsForImport, type CisaKevEntry } from './feeds/threatFeeds.ts';

const REASSESSABLE_STATUSES = new Set<AssetUpdate['status']>(['Pending', 'Not assessed', 'Compliant']);

function extractKbCode(upd: Pick<UpdateItem, 'externalId' | 'bulletinId'>): string | null {
  return (upd.externalId?.match(/\b(KB\d{4,})\b/i)?.[1] || upd.bulletinId?.match(/\b(KB\d{4,})\b/i)?.[1])?.toUpperCase() ?? null;
}

function findMatchingBiosTarget(asset: Asset, upd: UpdateItem): string | null {
  if (upd.updateType !== 'Firmware' || !asset.hardware?.biosVersion) return null;
  const hwTokens = [
    `${asset.manufacturer || ''} ${asset.model || ''}`.trim(),
    asset.hardware.systemModel || '',
    asset.hardware.boardProduct || '',
    asset.hardware.biosVendor ? `${asset.hardware.biosVendor} BIOS` : '',
  ].map((s) => s.trim().toLowerCase()).filter((s) => s.length >= 3);

  return upd.affectedProducts.find((prod) => {
    const norm = prod.trim().toLowerCase();
    return norm.length >= 3 && (hwTokens.some((tok) => tok.includes(norm) || norm.includes(tok)) || doesAssetMatchAffectedProduct(asset, prod));
  }) ?? null;
}

function findMatchingHardwareDriver(asset: Asset, upd: UpdateItem) {
  const drivers = asset.hardware?.drivers;
  if (upd.updateType !== 'Driver' || !drivers?.length) return null;
  for (const prod of upd.affectedProducts) {
    const norm = prod.trim().toLowerCase();
    if (norm.length < 3) continue;
    const hit = drivers.find((d) => {
      const nameLower = d.deviceName.toLowerCase();
      const hwIdLower = (d.hardwareId || '').toLowerCase();
      const provAndName = `${d.provider || ''} ${d.deviceName}`.trim().toLowerCase();
      return nameLower === norm || nameLower.includes(norm) || norm.includes(nameLower) || (hwIdLower && (hwIdLower.includes(norm) || norm.includes(hwIdLower))) || provAndName.includes(norm);
    });
    if (hit) return { driver: hit, matchedProduct: prod };
  }
  return null;
}

export function assessAllAssetsAgainstUpdates(db: PatchPilotDatabase): number {
  const now = new Date().toISOString();
  const staleHours = db.settings.staleAssetHours || 72;
  let createdOrUpdated = 0;

  const softwareByAsset = new Map<string, InstalledSoftware[]>();
  for (const s of db.installedSoftware) {
    const list = softwareByAsset.get(s.assetId);
    if (list) list.push(s);
    else softwareByAsset.set(s.assetId, [s]);
  }
  const pairByKey = new Map(db.assetUpdates.map((au) => [`${au.assetId}::${au.updateId}`, au]));

  for (const asset of db.assets) {
    const sw = softwareByAsset.get(asset.id) ?? [];
    const isFresh = isAssetReachableAndFresh(asset, staleHours);

    for (const upd of db.updates) {
      const pairKey = `${asset.id}::${upd.id}`;
      const existingPair = pairByKey.get(pairKey);
      if (existingPair && !REASSESSABLE_STATUSES.has(existingPair.status)) continue;

      const matchedSw = findExactInstalledPackage(sw, upd);
      const kbCode = extractKbCode(upd);
      const matchedKbSw = !matchedSw && kbCode ? sw.find((s) => s.version.trim().toUpperCase() === kbCode || s.name.toUpperCase().includes(kbCode)) : undefined;
      const matchedDriver = !matchedSw && !matchedKbSw ? findMatchingHardwareDriver(asset, upd) : null;
      const matchedBiosProduct = !matchedSw && !matchedKbSw && !matchedDriver ? findMatchingBiosTarget(asset, upd) : null;
      const matchedProduct =
        matchedSw || matchedKbSw || matchedDriver || matchedBiosProduct
          ? null
          : upd.affectedProducts.find((prod) => doesAssetMatchAffectedProduct(asset, prod)) ?? null;

      if (!matchedSw && !matchedKbSw && !matchedDriver && !matchedBiosProduct && !matchedProduct) continue;

      let detectedVersion: string;
      let matchLabel: string;
      let forceKbCompliant = false;
      if (matchedSw) {
        detectedVersion = matchedSw.version;
        matchLabel = `Exact package match: ${matchedSw.name} (${detectedVersion})`;
      } else if (matchedKbSw && kbCode) {
        detectedVersion = matchedKbSw.version || kbCode;
        matchLabel = `Windows Hotfix ${kbCode} installed (${matchedKbSw.source})`;
        forceKbCompliant = true;
      } else if (matchedDriver) {
        detectedVersion = matchedDriver.driver.driverVersion || 'Unknown';
        matchLabel = `Driver match: ${matchedDriver.driver.deviceName} (${detectedVersion})`;
      } else if (matchedBiosProduct && asset.hardware?.biosVersion) {
        detectedVersion = asset.hardware.biosVersion;
        matchLabel = `BIOS firmware match: ${asset.hardware.biosVendor || asset.manufacturer} BIOS (${detectedVersion})`;
      } else {
        detectedVersion = extractVersionAfterProduct(asset.osOrFirmwareVersion, matchedProduct!) ?? asset.osOrFirmwareVersion;
        matchLabel = `Exact product match: ${matchedProduct} (${detectedVersion})`;
      }

      const targetComparable = isComparableVersion(upd.targetVersion);
      const cmp = targetComparable ? compareComparableVersions(detectedVersion, upd.targetVersion) : null;
      let status: AssetUpdate['status'];
      let verifiedAt: string | null = null;
      let evidence: string;

      if (!isFresh) {
        status = 'Not assessed';
        evidence = `${matchLabel} for ${upd.externalId}; host is unreachable or stale awaiting fresh check-in.`;
      } else if (forceKbCompliant) {
        status = 'Compliant';
        verifiedAt = now;
        evidence = `${matchLabel} verified present on host for ${upd.externalId}.`;
      } else if (cmp !== null && cmp >= 0) {
        status = 'Compliant';
        verifiedAt = now;
        evidence = `${matchLabel} meets or exceeds target version ${upd.targetVersion} for ${upd.externalId}.`;
      } else if (cmp !== null && cmp < 0) {
        const prereqCmp = upd.minRequiredVersion && isComparableVersion(upd.minRequiredVersion) ? compareComparableVersions(detectedVersion, upd.minRequiredVersion) : null;
        status = 'Pending';
        evidence = `${matchLabel} is below target version ${upd.targetVersion}${prereqCmp !== null && prereqCmp < 0 ? ` (below prerequisite ${upd.minRequiredVersion})` : ''} for ${upd.externalId}.`;
      } else if (existingPair?.status === 'Pending' && existingPair.evidence.includes('was uninstalled')) {
        status = 'Pending';
        evidence = existingPair.evidence;
      } else if (existingPair?.status === 'Compliant' && existingPair.verifiedAt) {
        status = 'Compliant';
        verifiedAt = existingPair.verifiedAt;
        evidence = existingPair.evidence;
      } else {
        status = 'Not assessed';
        evidence = `${matchLabel} for ${upd.externalId}; fixed version (${upd.targetVersion || 'unspecified'}) cannot be compared automatically — manual verification required.`;
      }

      const nextTarget = targetComparable ? upd.targetVersion : null;
      if (existingPair) {
        if (existingPair.status === status && existingPair.detectedVersion === detectedVersion && existingPair.targetVersion === nextTarget) continue;
        Object.assign(existingPair, { status, evidence, detectedVersion, targetVersion: nextTarget, assessedAt: now, updatedAt: now, verifiedAt });
        createdOrUpdated++;
        continue;
      }

      const newAu: AssetUpdate = { id: `au-${crypto.randomUUID().slice(0, 8)}`, assetId: asset.id, updateId: upd.id, status, evidence, detectedVersion, targetVersion: nextTarget, assessedAt: now, updatedAt: now, verifiedAt, exclusionId: null };
      db.assetUpdates.push(newAu);
      pairByKey.set(pairKey, newAu);
      createdOrUpdated++;
    }
  }
  return createdOrUpdated;
}

export function syncLiveVulnerabilityFeeds(db: PatchPilotDatabase) {
  return syncThreatIntelFeeds(db, assessAllAssetsAgainstUpdates);
}
