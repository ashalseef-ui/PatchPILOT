import crypto from 'node:crypto';
import type { Asset, AssetUpdate, InstalledSoftware, PatchPilotDatabase, UpdateItem } from '../../shared/types/index.ts';
import { isAssetReachableAndFresh } from '../../shared/compliance.ts';
import {
  findMatchingStagedPatch,
  isSuspiciousWuaEstimateBytes,
  sanitizeWuaDownloadSizeBytes,
} from '../../shared/patchRepoUtils.ts';
import {
  compareComparableVersions,
  doesAssetMatchAffectedProduct,
  extractComparableFirmwareOrBiosVersion,
  extractVersionAfterProduct,
  findExactInstalledPackage,
  isComparableVersion,
} from '../adapters/index.ts';
import { syncThreatIntelFeeds } from './threatFeeds.ts';

const REASSESSABLE_STATUSES = new Set<AssetUpdate['status']>(['Pending', 'Not assessed', 'Compliant']);

function extractKbCode(upd: Pick<UpdateItem, 'externalId' | 'bulletinId'> & { title?: string }): string | null {
  return (
    upd.externalId?.match(/\b(KB\d{4,})\b/i)?.[1] ||
    upd.bulletinId?.match(/\b(KB\d{4,})\b/i)?.[1] ||
    upd.title?.match(/\b(KB\d{4,})\b/i)?.[1]
  )?.toUpperCase() ?? null;
}

function normalizeLiveSeverity(
  raw: string | null | undefined,
  category: string
): UpdateItem['severity'] {
  const s = (raw || '').toLowerCase();
  if (s.includes('critical')) return 'Critical';
  if (s.includes('important') || s.includes('high')) return 'Important';
  if (s.includes('moderate') || s.includes('medium')) return 'Moderate';
  if (s.includes('low')) return 'Low';
  return category === 'OS Patch' ? 'Important' : 'Moderate';
}

function inferLiveVendor(title: string, source: string): string {
  const lower = title.toLowerCase();
  if (lower.includes('intel')) return 'Intel';
  if (lower.includes('nvidia')) return 'NVIDIA';
  if (lower.includes('amd') || lower.includes('radeon')) return 'AMD';
  if (lower.includes('realtek')) return 'Realtek';
  if (lower.includes('dell')) return 'Dell';
  if (lower.includes('hewlett') || /\bhp\b/.test(lower)) return 'HP';
  if (lower.includes('lenovo')) return 'Lenovo';
  if (lower.includes('qualcomm')) return 'Qualcomm';
  if (lower.includes('broadcom')) return 'Broadcom';
  if (lower.includes('cisco')) return 'Cisco';
  if (lower.includes('vmware')) return 'VMware';
  if (lower.includes('fortinet') || lower.includes('forti')) return 'Fortinet';
  if (lower.includes('palo alto') || lower.includes('pan-os')) return 'Palo Alto Networks';
  if (lower.includes('google') || lower.includes('chrome')) return 'Google';
  if (lower.includes('mozilla') || lower.includes('firefox')) return 'Mozilla';
  if (lower.includes('adobe')) return 'Adobe';
  if (lower.includes('7-zip') || lower.includes('7zip')) return '7-Zip';
  if (lower.includes('microsoft') || lower.includes('edge') || lower.includes('windows') || lower.includes('.net')) return 'Microsoft';
  if (source === 'Windows Update') return 'Microsoft';
  return 'Third-Party Vendor';
}

function canonicalSourceKey(
  sourceUpdateId?: string | null,
  revisionNumber?: number | null
): string | null {
  const uid = sourceUpdateId?.trim().toLowerCase();
  if (!uid) return null;
  const rev =
    typeof revisionNumber === 'number' && Number.isFinite(revisionNumber) && revisionNumber >= 0
      ? Math.trunc(revisionNumber)
      : 0;
  return `${uid}::${rev}`;
}

function hasConflictingSourceRevision(
  upd: Pick<UpdateItem, 'sourceUpdateId' | 'revisionNumber'>,
  sourceUpdateId?: string | null,
  revisionNumber?: number | null
): boolean {
  const incomingKey = canonicalSourceKey(sourceUpdateId, revisionNumber);
  if (!incomingKey) return false;
  const existingKey = canonicalSourceKey(upd.sourceUpdateId, upd.revisionNumber);
  if (!existingKey) return false;
  return existingKey !== incomingKey;
}

function stableLiveUpdateId(
  kb: string | null,
  normalizedTitle: string,
  sourceKey?: string | null
): string {
  if (sourceKey) {
    const hash = crypto.createHash('sha256').update(sourceKey).digest('hex').slice(0, 12);
    return `upd-live-${hash}`;
  }
  if (kb) return `upd-live-${kb.toLowerCase()}`;
  const hash = crypto.createHash('sha256').update(normalizedTitle).digest('hex').slice(0, 10);
  return `upd-live-${hash}`;
}

/**
 * Promotes live Windows Update / WinGet findings stored on each asset (`asset.pendingUpdates`)
 * into real Advisory Catalog items and `assetUpdates` assessment pairs, canonically merged by
 * `UpdateID + RevisionNumber` (falling back to KB / title) so every unique file is tracked and
 * downloaded once across the entire fleet.
 */
export function syncPendingUpdatesToCatalog(
  db: PatchPilotDatabase,
  livePendingKeysOut?: Set<string>
): number {
  const now = new Date().toISOString();
  let changed = 0;

  const updateById = new Map<string, UpdateItem>();
  const updateBySourceKey = new Map<string, UpdateItem>();
  const updateByKb = new Map<string, UpdateItem>();
  const updateByTitle = new Map<string, UpdateItem>();
  const stagedPatches = db.stagedPatches ?? [];
  for (const u of db.updates) {
    if (
      u.downloadSizeMb > 0 &&
      isSuspiciousWuaEstimateBytes(u.downloadSizeMb * 1024 * 1024) &&
      !findMatchingStagedPatch(stagedPatches, u)
    ) {
      u.downloadSizeMb = 0;
      changed++;
    }
    updateById.set(u.id, u);
    const sk = canonicalSourceKey(u.sourceUpdateId, u.revisionNumber);
    if (sk && !updateBySourceKey.has(sk)) updateBySourceKey.set(sk, u);
    const kb = extractKbCode(u);
    if (kb && !updateByKb.has(kb)) updateByKb.set(kb, u);
    const t = u.title.trim().toLowerCase();
    if (t && !updateByTitle.has(t)) updateByTitle.set(t, u);
  }

  const pairByKey = new Map<string, AssetUpdate>(
    db.assetUpdates.map((au) => [`${au.assetId}::${au.updateId}`, au])
  );
  const pairsByAsset = new Map<string, AssetUpdate[]>();
  for (const au of db.assetUpdates) {
    const list = pairsByAsset.get(au.assetId);
    if (list) list.push(au);
    else pairsByAsset.set(au.assetId, [au]);
  }

  for (const asset of db.assets) {
    const pendingList = asset.pendingUpdates ?? [];
    const seenLiveIds = new Set<string>();

    for (const p of pendingList) {
      const cleanTitle = (p.title || '').trim();
      if (!cleanTitle) continue;
      const normTitle = cleanTitle.toLowerCase();
      const kb =
        p.kbId?.match(/\b(KB\d{4,})\b/i)?.[1]?.toUpperCase() ??
        cleanTitle.match(/\b(KB\d{4,})\b/i)?.[1]?.toUpperCase() ??
        null;
      const sourceUpdateId = p.sourceUpdateId?.trim() || null;
      const revisionNumber =
        sourceUpdateId &&
        typeof p.revisionNumber === 'number' &&
        Number.isFinite(p.revisionNumber) &&
        p.revisionNumber >= 0
          ? Math.trunc(p.revisionNumber)
          : sourceUpdateId
            ? 0
            : null;
      const sourceKey = canonicalSourceKey(sourceUpdateId, revisionNumber);
      const sizeBytes = sanitizeWuaDownloadSizeBytes(p.maxDownloadSizeBytes) ?? 0;
      const sizeMb = sizeBytes > 0 ? Math.round((sizeBytes / (1024 * 1024)) * 100) / 100 : 0;
      const liveId = stableLiveUpdateId(kb, normTitle, sourceKey);

      const kbCandidate = kb ? updateByKb.get(kb) : undefined;
      const titleCandidate = updateByTitle.get(normTitle);
      let upd =
        (sourceKey ? updateBySourceKey.get(sourceKey) : undefined) ??
        updateById.get(liveId) ??
        (kbCandidate && !hasConflictingSourceRevision(kbCandidate, sourceUpdateId, revisionNumber)
          ? kbCandidate
          : undefined) ??
        (titleCandidate && !hasConflictingSourceRevision(titleCandidate, sourceUpdateId, revisionNumber)
          ? titleCandidate
          : undefined);

      if (!upd) {
        const severity = normalizeLiveSeverity(p.severity, p.category);
        const shortHash = crypto
          .createHash('sha256')
          .update(sourceKey || normTitle)
          .digest('hex')
          .slice(0, 6)
          .toUpperCase();
        const prefix = p.category === 'Driver' ? 'DRV' : p.category === 'Firmware' ? 'FW' : 'PKG';
        const updateType: UpdateItem['updateType'] =
          p.category === 'OS Patch'
            ? 'OS Patch'
            : p.category === 'Driver'
              ? 'Driver'
              : p.category === 'Firmware'
                ? 'Firmware'
                : 'Application Update';
        upd = {
          id: liveId,
          externalId: kb ?? `${prefix}-${shortHash}`,
          title: cleanTitle,
          updateType,
          vendor: inferLiveVendor(cleanTitle, p.source),
          category: p.category,
          bulletinId: kb ?? p.source,
          cves: [],
          severity,
          cvssScore: severity === 'Critical' ? 9.0 : severity === 'Important' ? 7.5 : severity === 'Moderate' ? 5.5 : 3.5,
          knownExploited: false,
          affectedProducts: [cleanTitle],
          targetVersion: p.availableVersion?.trim() || 'Latest',
          minRequiredVersion: null,
          intermediateReleases: [],
          releaseDate: now.slice(0, 10),
          downloadSizeMb: sizeMb,
          source: p.source === 'Windows Update' ? 'Microsoft MSRC Live' : 'OS Package Repo',
          supersededBy: null,
          prerequisites: [],
          rebootRequired: Boolean(p.rebootRequired),
          serviceDisruption: Boolean(p.rebootRequired),
          upgradePathNotes: `Detected directly on endpoint via ${p.source} live scan.`,
          downloadUrl: null,
          expectedSha256: null,
          sourceUpdateId,
          revisionNumber,
          supportStatus: 'Supported',
          eolDate: null,
        };
        db.updates.push(upd);
        updateById.set(upd.id, upd);
        if (sourceKey) updateBySourceKey.set(sourceKey, upd);
        if (kb && !updateByKb.has(kb)) updateByKb.set(kb, upd);
        if (!updateByTitle.has(normTitle)) updateByTitle.set(normTitle, upd);
        changed++;
      } else {
        if (!upd.sourceUpdateId && sourceUpdateId && sourceKey) {
          upd.sourceUpdateId = sourceUpdateId;
          upd.revisionNumber = revisionNumber;
          updateBySourceKey.set(sourceKey, upd);
          changed++;
        }
        const currentBytes = (upd.downloadSizeMb || 0) * 1024 * 1024;
        const hasVerifiedStaged = Boolean(findMatchingStagedPatch(db.stagedPatches ?? [], upd));
        if (!hasVerifiedStaged && isSuspiciousWuaEstimateBytes(currentBytes)) {
          upd.downloadSizeMb = sizeMb;
          changed++;
        } else if ((upd.downloadSizeMb || 0) === 0 && sizeMb > 0) {
          upd.downloadSizeMb = sizeMb;
          changed++;
        }
        if (p.rebootRequired && !upd.rebootRequired) {
          upd.rebootRequired = true;
          upd.serviceDisruption = true;
          changed++;
        }
      }

      seenLiveIds.add(upd.id);
      const pairKey = `${asset.id}::${upd.id}`;
      livePendingKeysOut?.add(pairKey);
      const existingPair = pairByKey.get(pairKey);
      const detectedVersion = p.currentVersion?.trim() || asset.osOrFirmwareVersion || 'Detected';
      const targetVersion = p.availableVersion?.trim() || null;
      const evidence = `Reported missing by ${p.source} scan on ${asset.hostname}.`;

      if (!existingPair) {
        const newAu: AssetUpdate = {
          id: `au-${crypto.randomUUID().slice(0, 8)}`,
          assetId: asset.id,
          updateId: upd.id,
          status: 'Pending',
          evidence,
          detectedVersion,
          targetVersion,
          assessedAt: asset.pendingUpdatesScannedAt || now,
          updatedAt: now,
          verifiedAt: null,
          exclusionId: null,
        };
        db.assetUpdates.push(newAu);
        pairByKey.set(pairKey, newAu);
        const list = pairsByAsset.get(asset.id);
        if (list) list.push(newAu);
        else pairsByAsset.set(asset.id, [newAu]);
        changed++;
      } else if (
        existingPair.status === 'Not assessed' ||
        (existingPair.status === 'Compliant' && upd.id.startsWith('upd-live-'))
      ) {
        Object.assign(existingPair, {
          status: 'Pending',
          evidence,
          detectedVersion,
          targetVersion,
          assessedAt: asset.pendingUpdatesScannedAt || now,
          updatedAt: now,
          verifiedAt: null,
        });
        changed++;
      }
    }

    // If a live scan completed cleanly (no WUA error or pending reboot blocking detection) and a previously auto-synced live item is no longer pending, mark it Compliant
    if (
      asset.pendingUpdatesScannedAt &&
      asset.pendingUpdatesWuaOk !== false &&
      !asset.pendingUpdatesRebootPending
    ) {
      for (const au of pairsByAsset.get(asset.id) ?? []) {
        if (
          au.updateId.startsWith('upd-live-') &&
          (au.status === 'Pending' || au.status === 'Reboot required') &&
          !seenLiveIds.has(au.updateId)
        ) {
          au.status = 'Compliant';
          au.verifiedAt = asset.pendingUpdatesScannedAt;
          au.updatedAt = now;
          au.evidence = `No longer reported missing on latest live scan (${asset.pendingUpdatesScannedAt.slice(0, 10)}).`;
          changed++;
        }
      }
    }
  }

  return changed;
}

function findMatchingBiosTarget(asset: Asset, upd: UpdateItem): string | null {
  if (upd.updateType !== 'Firmware' || !asset.hardware?.biosVersion) return null;
  const cleanModel =
    asset.model && !/^(unknown|auto-discovered endpoint|managed endpoint)$/i.test(asset.model.trim())
      ? asset.model.trim()
      : '';
  const modelVariants = [cleanModel, asset.hardware.systemModel || '', asset.hardware.boardProduct || '']
    .map((m) => m.trim())
    .filter((m) => m.length >= 3);
  const hwTokens = [
    `${asset.manufacturer || ''} ${cleanModel}`.trim(),
    `${asset.manufacturer || ''} ${asset.hardware.systemModel || ''}`.trim(),
    ...modelVariants,
    ...modelVariants.map((m) => `${m} BIOS`),
    ...modelVariants.map((m) => `${m} System BIOS`),
    ...modelVariants.map((m) => `${m} Firmware`),
    asset.hardware.biosVendor ? `${asset.hardware.biosVendor} BIOS` : '',
  ]
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s.length >= 3);

  return upd.affectedProducts.find((prod) => {
    const norm = prod.trim().toLowerCase();
    return (
      norm.length >= 3 &&
      (hwTokens.some((tok) => tok.includes(norm) || norm.includes(tok)) ||
        doesAssetMatchAffectedProduct(asset, prod))
    );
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
  const livePendingKeys = new Set<string>();
  let createdOrUpdated = syncPendingUpdatesToCatalog(db, livePendingKeys);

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
      // Live endpoint findings (Windows Update / WinGet) are authoritative for Pending status
      if (upd.id.startsWith('upd-live-')) continue;
      const pairKey = `${asset.id}::${upd.id}`;
      if (livePendingKeys.has(pairKey)) continue;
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
        const rawDrvVer = matchedDriver.driver.driverVersion || '';
        detectedVersion = extractComparableFirmwareOrBiosVersion(rawDrvVer) ?? (rawDrvVer || 'Unknown');
        matchLabel = `Driver match: ${matchedDriver.driver.deviceName} (${rawDrvVer || 'Unknown'})`;
      } else if (matchedBiosProduct && asset.hardware?.biosVersion) {
        const rawBiosVer = asset.hardware.biosVersion;
        detectedVersion = extractComparableFirmwareOrBiosVersion(rawBiosVer) ?? rawBiosVer;
        matchLabel = `BIOS firmware match: ${asset.hardware.biosVendor || asset.manufacturer} BIOS (${rawBiosVer})`;
      } else {
        detectedVersion =
          extractVersionAfterProduct(asset.osOrFirmwareVersion, matchedProduct!) ??
          extractComparableFirmwareOrBiosVersion(asset.osOrFirmwareVersion) ??
          asset.osOrFirmwareVersion;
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

export function syncLiveVulnerabilityFeeds(db: PatchPilotDatabase, signal?: AbortSignal) {
  return syncThreatIntelFeeds(db, assessAllAssetsAgainstUpdates, signal);
}
