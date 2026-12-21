import crypto from 'node:crypto';
import type {
  Asset,
  AssetHardwareDetails,
  AssetUpdate,
  InstalledSoftware,
  PatchPilotDatabase,
  SoftwareSourceCategory,
  UpdateItem,
} from '../shared/types.ts';
import { isAssetReachableAndFresh } from '../shared/compliance.ts';
import {
  compareComparableVersions,
  doesAssetMatchAffectedProduct,
  extractFixedVersionFromText,
  extractVersionAfterProduct,
  findExactInstalledPackage,
  isComparableVersion,
  UNSPECIFIED_TARGET_VERSION,
} from './adapters.ts';
import { collectLocalHostInventory } from './inventory/index.ts';

export interface HostTelemetryPayload {
  hostname: string;
  ipAddresses?: string[];
  macAddress?: string;
  serialNumber?: string;
  osOrFirmwareVersion?: string;
  assetType?: Asset['assetType'];
  manufacturer?: string;
  model?: string;
  hardware?: AssetHardwareDetails | null;
  packages?: Array<{
    name: string;
    vendor: string;
    version: string;
    source?: string;
    sourceCategory?: SoftwareSourceCategory;
    architecture?: string;
    installPath?: string;
    sizeMb?: number;
  }>;
}

export async function discoverLiveLocalHost(
  db: PatchPilotDatabase,
  targetAsset?: Asset
): Promise<{
  asset: Asset;
  softwareCount: number;
  created: boolean;
}> {
  const now = new Date().toISOString();
  const inv = await collectLocalHostInventory();

  let existing =
    targetAsset ??
    db.assets.find(
      (a) =>
        a.connectionMethod === 'Local Host Agent' ||
        a.connectorId === 'local-host' ||
        a.hostname.toLowerCase() === inv.hostname.toLowerCase() ||
        a.hostname.toLowerCase() === 'localhost'
    );
  const created = !existing;

  if (!existing) {
    existing = {
      id: `ast-local-${crypto.randomUUID().slice(0, 8)}`,
      hostname: inv.hostname,
      ipAddresses: inv.primaryIps,
      macAddress: inv.primaryMac,
      serialNumber: inv.serialNumber,
      assetType: inv.suggestedAssetType,
      manufacturer: inv.manufacturer,
      model: inv.model,
      osOrFirmwareVersion: inv.osOrFirmwareVersion,
      site: 'Local Control Plane',
      department: 'Platform Operations',
      owner: db.users[0]?.name || 'System Administrator',
      environment: 'Production',
      criticality: 'High',
      ringId: 'ring-pilot',
      maintenanceGroup: 'MG-LOCAL-HOST',
      groupTag: 'Control Plane',
      tags: ['local-host', 'read-only-scan'],
      hardware: inv.hardware,
      lastDiscoveryAt: now,
      lastCheckInAt: now,
      lastScanAt: now,
      lastSuccessfulUpdateAt: null,
      connectionMethod: 'Local Host Agent',
      connectorId: 'local-host',
      connectorHealth: 'Healthy',
      discoveryError: null,
      supportStatus: 'Supported',
      eolDate: null,
      credentialRefId: null,
    };
    db.assets.unshift(existing);
    db.ringMembers.push({
      id: `rm-${crypto.randomUUID().slice(0, 8)}`,
      ringId: existing.ringId,
      assetId: existing.id,
      assignedBy: 'Rule',
      assignedAt: now,
    });
  } else {
    existing.hostname = inv.hostname;
    existing.assetType = inv.suggestedAssetType;
    existing.ipAddresses = Array.from(new Set([...inv.primaryIps, ...existing.ipAddresses])).slice(
      0,
      4
    );
    if (inv.primaryMac !== '00:00:00:00:00:00') {
      existing.macAddress = inv.primaryMac;
    }
    if (inv.serialNumber && !inv.serialNumber.startsWith('HOST-')) {
      existing.serialNumber = inv.serialNumber;
    } else if (!existing.serialNumber) {
      existing.serialNumber = inv.serialNumber;
    }
    if (inv.manufacturer) existing.manufacturer = inv.manufacturer;
    if (inv.model) existing.model = inv.model;
    existing.osOrFirmwareVersion = inv.osOrFirmwareVersion;
    existing.hardware = inv.hardware;
    existing.connectorId = 'local-host';
    existing.lastDiscoveryAt = now;
    existing.lastCheckInAt = now;
    existing.lastScanAt = now;
    existing.connectorHealth = 'Healthy';
    existing.discoveryError = null;
  }

  // Replace installed software inventory with full read-only snapshot (both registry/package manager & on-device)
  db.installedSoftware = db.installedSoftware.filter((s) => s.assetId !== existing!.id);
  const trackedPkgs: InstalledSoftware[] = inv.software.slice(0, 2000).map((p) => ({
    id: `sw-${crypto.randomUUID().slice(0, 8)}`,
    assetId: existing!.id,
    name: p.name,
    vendor: p.vendor,
    version: p.version,
    installDate: now,
    source: p.source,
    sourceCategory: p.sourceCategory,
    architecture: p.architecture,
    installPath: p.installPath,
    sizeMb: p.sizeMb,
  }));
  db.installedSoftware.push(...trackedPkgs);

  return { asset: existing, softwareCount: trackedPkgs.length, created };
}

export function upsertConnectorHostAsset(
  db: PatchPilotDatabase,
  connectorId: string,
  site: string,
  telemetry: HostTelemetryPayload
): { asset: Asset; softwareCount: number } {
  const now = new Date().toISOString();
  const hostname = telemetry.hostname.trim();
  const ips =
    telemetry.ipAddresses && telemetry.ipAddresses.length > 0
      ? telemetry.ipAddresses.filter(Boolean).slice(0, 4)
      : ['127.0.0.1'];

  let existing = db.assets.find(
    (a) =>
      a.connectorId === connectorId &&
      a.hostname.toLowerCase() === hostname.toLowerCase()
  );

  if (!existing) {
    existing = {
      id: `ast-conn-${crypto.randomUUID().slice(0, 8)}`,
      hostname,
      ipAddresses: ips,
      macAddress: telemetry.macAddress || '00:00:00:00:00:00',
      serialNumber:
        telemetry.serialNumber ||
        `CONN-${crypto.createHash('sha256').update(`${connectorId}:${hostname}`).digest('hex').slice(0, 8).toUpperCase()}`,
      assetType: telemetry.assetType || 'Linux Server',
      manufacturer: telemetry.manufacturer || 'Endpoint',
      model: telemetry.model || 'Managed Endpoint',
      osOrFirmwareVersion: telemetry.osOrFirmwareVersion || 'Unknown OS',
      site,
      department: 'Endpoint & Local Segment',
      owner: db.users[0]?.name || 'System Administrator',
      environment: 'Production',
      criticality: 'High',
      ringId: 'ring-pilot',
      maintenanceGroup: `MG-${site.toUpperCase().replace(/[^A-Z0-9]+/g, '-').slice(0, 12)}`,
      groupTag: site,
      tags: ['connector-scan', 'read-only'],
      hardware: telemetry.hardware ?? null,
      lastDiscoveryAt: now,
      lastCheckInAt: now,
      lastScanAt: now,
      lastSuccessfulUpdateAt: null,
      connectionMethod: 'Local Host Agent',
      connectorId,
      connectorHealth: 'Healthy',
      discoveryError: null,
      supportStatus: 'Supported',
      eolDate: null,
      credentialRefId: null,
    };
    db.assets.unshift(existing);
    db.ringMembers.push({
      id: `rm-${crypto.randomUUID().slice(0, 8)}`,
      ringId: existing.ringId,
      assetId: existing.id,
      assignedBy: 'Rule',
      assignedAt: now,
    });
  } else {
    existing.ipAddresses = ips;
    if (telemetry.macAddress) existing.macAddress = telemetry.macAddress;
    if (telemetry.serialNumber) existing.serialNumber = telemetry.serialNumber;
    if (telemetry.osOrFirmwareVersion) existing.osOrFirmwareVersion = telemetry.osOrFirmwareVersion;
    if (telemetry.manufacturer) existing.manufacturer = telemetry.manufacturer;
    if (telemetry.model) existing.model = telemetry.model;
    if (telemetry.hardware) existing.hardware = telemetry.hardware;
    existing.lastDiscoveryAt = now;
    existing.lastCheckInAt = now;
    existing.lastScanAt = now;
    existing.connectorHealth = 'Healthy';
    existing.discoveryError = null;
  }

  let softwareCount = 0;
  if (Array.isArray(telemetry.packages) && telemetry.packages.length > 0) {
    db.installedSoftware = db.installedSoftware.filter((s) => s.assetId !== existing!.id);
    const swRows: InstalledSoftware[] = telemetry.packages.slice(0, 2000).map((p) => ({
      id: `sw-${crypto.randomUUID().slice(0, 8)}`,
      assetId: existing!.id,
      name: String(p.name || 'package').slice(0, 120),
      vendor: String(p.vendor || 'OS / Vendor').slice(0, 120),
      version: String(p.version || '0').slice(0, 80),
      installDate: now,
      source: String(p.source || 'On-Premises Connector').slice(0, 80),
      sourceCategory: p.sourceCategory || 'On-Device',
      architecture: p.architecture ? String(p.architecture).slice(0, 32) : undefined,
      installPath: p.installPath ? String(p.installPath).slice(0, 240) : undefined,
      sizeMb: typeof p.sizeMb === 'number' && Number.isFinite(p.sizeMb) ? p.sizeMb : undefined,
    }));
    db.installedSoftware.push(...swRows);
    softwareCount = swRows.length;
  }

  return { asset: existing, softwareCount };
}

const REASSESSABLE_STATUSES = new Set<AssetUpdate['status']>([
  'Pending',
  'Not assessed',
  'Compliant',
]);

function extractKbCode(upd: Pick<UpdateItem, 'externalId' | 'bulletinId'>): string | null {
  const m1 = upd.externalId?.match(/\b(KB\d{4,})\b/i);
  if (m1?.[1]) return m1[1].toUpperCase();
  const m2 = upd.bulletinId?.match(/\b(KB\d{4,})\b/i);
  if (m2?.[1]) return m2[1].toUpperCase();
  return null;
}

function findMatchingHotfixSoftware(sw: InstalledSoftware[], kbCode: string): InstalledSoftware | undefined {
  const upperKb = kbCode.toUpperCase();
  return sw.find(
    (s) =>
      s.version.trim().toUpperCase() === upperKb ||
      s.name.toUpperCase().includes(upperKb)
  );
}

function findMatchingBiosTarget(asset: Asset, upd: UpdateItem): string | null {
  if (upd.updateType !== 'Firmware' || !asset.hardware?.biosVersion) return null;
  const hwTokens = [
    `${asset.manufacturer || ''} ${asset.model || ''}`.trim(),
    asset.hardware.systemModel || '',
    asset.hardware.boardProduct || '',
    asset.hardware.biosVendor ? `${asset.hardware.biosVendor} BIOS` : '',
  ]
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s.length >= 3);

  for (const prod of upd.affectedProducts) {
    const norm = prod.trim().toLowerCase();
    if (norm.length < 3) continue;
    if (
      hwTokens.some((tok) => tok.includes(norm) || norm.includes(tok)) ||
      doesAssetMatchAffectedProduct(asset, prod)
    ) {
      return prod;
    }
  }
  return null;
}

function findMatchingHardwareDriver(asset: Asset, upd: UpdateItem) {
  const drivers = asset.hardware?.drivers;
  if (upd.updateType !== 'Driver' || !drivers || drivers.length === 0) return null;
  for (const prod of upd.affectedProducts) {
    const norm = prod.trim().toLowerCase();
    if (norm.length < 3) continue;
    const hit = drivers.find((d) => {
      const nameLower = d.deviceName.toLowerCase();
      const hwIdLower = (d.hardwareId || '').toLowerCase();
      const provAndName = `${d.provider || ''} ${d.deviceName}`.trim().toLowerCase();
      return (
        nameLower === norm ||
        nameLower.includes(norm) ||
        norm.includes(nameLower) ||
        (hwIdLower && (hwIdLower.includes(norm) || norm.includes(hwIdLower))) ||
        provAndName.includes(norm)
      );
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

  const pairByKey = new Map<string, AssetUpdate>();
  for (const au of db.assetUpdates) {
    pairByKey.set(`${au.assetId}::${au.updateId}`, au);
  }

  for (const asset of db.assets) {
    const sw = softwareByAsset.get(asset.id) ?? [];
    const isFresh = isAssetReachableAndFresh(asset, staleHours);

    for (const upd of db.updates) {
      const pairKey = `${asset.id}::${upd.id}`;
      const existingPair = pairByKey.get(pairKey);
      if (existingPair && !REASSESSABLE_STATUSES.has(existingPair.status)) {
        continue;
      }

      const matchedSw = findExactInstalledPackage(sw, upd);
      const kbCode = extractKbCode(upd);
      const matchedKbSw = !matchedSw && kbCode ? findMatchingHotfixSoftware(sw, kbCode) : undefined;
      const matchedDriver =
        !matchedSw && !matchedKbSw ? findMatchingHardwareDriver(asset, upd) : null;
      const matchedBiosProduct =
        !matchedSw && !matchedKbSw && !matchedDriver ? findMatchingBiosTarget(asset, upd) : null;
      const matchedProduct =
        matchedSw || matchedKbSw || matchedDriver || matchedBiosProduct
          ? null
          : upd.affectedProducts.find((prod) => doesAssetMatchAffectedProduct(asset, prod)) ?? null;

      if (!matchedSw && !matchedKbSw && !matchedDriver && !matchedBiosProduct && !matchedProduct) {
        continue;
      }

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
        detectedVersion =
          extractVersionAfterProduct(asset.osOrFirmwareVersion, matchedProduct!) ??
          asset.osOrFirmwareVersion;
        matchLabel = `Exact product match: ${matchedProduct} (${detectedVersion})`;
      }

      const targetComparable = isComparableVersion(upd.targetVersion);
      const cmp = targetComparable
        ? compareComparableVersions(detectedVersion, upd.targetVersion)
        : null;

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
        const prereqCmp =
          upd.minRequiredVersion && isComparableVersion(upd.minRequiredVersion)
            ? compareComparableVersions(detectedVersion, upd.minRequiredVersion)
            : null;
        const prereqNote =
          prereqCmp !== null && prereqCmp < 0
            ? ` (below prerequisite ${upd.minRequiredVersion})`
            : '';
        status = 'Pending';
        evidence = `${matchLabel} is below target version ${upd.targetVersion}${prereqNote} for ${upd.externalId}.`;
      } else if (
        existingPair?.status === 'Pending' &&
        existingPair.evidence.includes('was uninstalled')
      ) {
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

      if (existingPair) {
        const nextTarget = targetComparable ? upd.targetVersion : null;
        const changed =
          existingPair.status !== status ||
          existingPair.detectedVersion !== detectedVersion ||
          existingPair.targetVersion !== nextTarget;
        if (!changed) continue;
        existingPair.status = status;
        existingPair.evidence = evidence;
        existingPair.detectedVersion = detectedVersion;
        existingPair.targetVersion = nextTarget;
        existingPair.assessedAt = now;
        existingPair.updatedAt = now;
        existingPair.verifiedAt = verifiedAt;
        createdOrUpdated++;
        continue;
      }

      const newAu: AssetUpdate = {
        id: `au-${crypto.randomUUID().slice(0, 8)}`,
        assetId: asset.id,
        updateId: upd.id,
        status,
        evidence,
        detectedVersion,
        targetVersion: targetComparable ? upd.targetVersion : null,
        assessedAt: now,
        updatedAt: now,
        verifiedAt,
        exclusionId: null,
      };
      db.assetUpdates.push(newAu);
      pairByKey.set(pairKey, newAu);
      createdOrUpdated++;
    }
  }

  return createdOrUpdated;
}

export interface CisaKevEntry {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  dueDate: string;
  knownRansomwareCampaignUse?: string;
  cwes?: string[];
}

interface CisaKevResponse {
  vulnerabilities?: CisaKevEntry[];
}

interface EpssApiResponse {
  data?: Array<{
    cve: string;
    epss: string;
    percentile: string;
    date: string;
  }>;
}

interface MsrcUpdatesResponse {
  value?: Array<{
    ID: string;
    Alias: string;
    DocumentTitle: string;
    Severity: string | null;
    InitialReleaseDate: string;
    CurrentReleaseDate: string;
  }>;
}

interface MsrcCvrfDocResponse {
  Vulnerability?: Array<{
    CVE?: string;
  }>;
}

const GENERIC_FLEET_VALUES = new Set([
  'unknown',
  'unknown os',
  'endpoint',
  'managed endpoint',
  'other',
  'n/a',
  'none',
  'generic',
  'linux',
  'windows',
]);

export function selectKevsForImport(
  allKevs: CisaKevEntry[],
  assets: Asset[],
  installedSoftware: InstalledSoftware[],
  existingExternalIds: Set<string>,
  recentLimit = 60
): CisaKevEntry[] {
  const sorted = allKevs
    .slice()
    .filter((k) => Boolean(k.cveID))
    .sort((a, b) => (b.dateAdded || '').localeCompare(a.dateAdded || ''));

  const selected: CisaKevEntry[] = [];
  const seen = new Set<string>();

  for (const k of sorted.slice(0, Math.max(0, recentLimit))) {
    const id = k.cveID.trim().toUpperCase();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    if (!existingExternalIds.has(id)) {
      selected.push(k);
    }
  }

  const fleetValues: string[] = [];
  for (const a of assets) {
    for (const raw of [a.manufacturer, a.model, a.osOrFirmwareVersion]) {
      const norm = (raw || '').trim().toLowerCase();
      if (norm.length >= 4 && !GENERIC_FLEET_VALUES.has(norm)) {
        fleetValues.push(norm);
      }
    }
  }
  for (const s of installedSoftware) {
    for (const raw of [s.name, s.vendor]) {
      const norm = (raw || '').trim().toLowerCase();
      if (norm.length >= 4 && !GENERIC_FLEET_VALUES.has(norm)) {
        fleetValues.push(norm);
      }
    }
  }

  if (fleetValues.length > 0) {
    for (const k of sorted) {
      const id = k.cveID.trim().toUpperCase();
      if (!id || seen.has(id) || existingExternalIds.has(id)) continue;
      const product = (k.product || '').trim().toLowerCase();
      const vendor = (k.vendorProject || '').trim().toLowerCase();
      const matchesProduct =
        product.length >= 4 &&
        !GENERIC_FLEET_VALUES.has(product) &&
        fleetValues.some((fv) => fv.includes(product) || product.includes(fv));
      const matchesVendor =
        vendor.length >= 4 &&
        !GENERIC_FLEET_VALUES.has(vendor) &&
        fleetValues.some((fv) => fv.includes(vendor) || vendor === fv);
      if (matchesProduct || matchesVendor) {
        seen.add(id);
        selected.push(k);
      }
    }
  }

  return selected;
}

export async function enrichUpdatesWithEpss(
  db: PatchPilotDatabase
): Promise<{ enrichedCount: number; error: string | null }> {
  const cveSet = new Set<string>();
  for (const upd of db.updates) {
    const candidates = [...(upd.cves || []), upd.externalId || ''];
    for (const cve of candidates) {
      const normalized = cve.trim().toUpperCase();
      if (/^CVE-\d{4}-\d{4,}$/.test(normalized)) {
        cveSet.add(normalized);
      }
    }
  }
  const cves = Array.from(cveSet);
  if (cves.length === 0) {
    return { enrichedCount: 0, error: null };
  }

  const epssMap = new Map<string, { epss: number; percentile: number }>();
  const batchSize = 80;
  let lastError: string | null = null;

  for (let i = 0; i < cves.length; i += batchSize) {
    const batch = cves.slice(i, i + batchSize);
    try {
      const res = await fetch(
        `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(batch.join(','))}`,
        { signal: AbortSignal.timeout(8000) }
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as EpssApiResponse;
      for (const row of json.data ?? []) {
        const epss = Number.parseFloat(row.epss);
        const percentile = Number.parseFloat(row.percentile);
        if (row.cve && Number.isFinite(epss)) {
          epssMap.set(row.cve.toUpperCase(), {
            epss,
            percentile: Number.isFinite(percentile) ? percentile : 0,
          });
        }
      }
    } catch (err) {
      lastError = `EPSS feed error: ${err instanceof Error ? err.message : 'fetch failed'}`;
    }
  }

  const now = new Date().toISOString();
  let enrichedCount = 0;
  for (const upd of db.updates) {
    let best: { epss: number; percentile: number } | null = null;
    const candidates = [...(upd.cves || []), upd.externalId || ''];
    for (const cve of candidates) {
      const hit = epssMap.get(cve.trim().toUpperCase());
      if (hit && (!best || hit.epss > best.epss)) {
        best = hit;
      }
    }
    if (best) {
      upd.epssScore = best.epss;
      upd.epssPercentile = best.percentile;
      upd.threatIntelUpdatedAt = now;
      enrichedCount++;
    }
  }

  return { enrichedCount, error: lastError };
}

interface NvdCveResponse {
  vulnerabilities?: Array<{
    cve?: {
      id?: string;
      metrics?: {
        cvssMetricV31?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
        cvssMetricV30?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
      };
    };
  }>;
}

function mapCvssToSeverity(score: number): UpdateItem['severity'] {
  if (score >= 9.0) return 'Critical';
  if (score >= 7.0) return 'Important';
  if (score >= 4.0) return 'Moderate';
  return 'Low';
}

export async function enrichUpdatesWithNvdCvss(
  db: PatchPilotDatabase,
  cveIds: string[],
  maxLookups?: number
): Promise<{ enrichedCount: number }> {
  const nvdApiKey = (process.env.NVD_API_KEY || '').trim();
  const limit =
    typeof maxLookups === 'number' && maxLookups > 0
      ? maxLookups
      : nvdApiKey
        ? 35
        : 8;

  const uniqueCves = Array.from(
    new Set(
      cveIds
        .map((c) => c.trim().toUpperCase())
        .filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c))
    )
  ).slice(0, limit);

  if (uniqueCves.length === 0) return { enrichedCount: 0 };

  const headers: Record<string, string> = { Accept: 'application/json' };
  if (nvdApiKey) {
    headers.apiKey = nvdApiKey;
  }

  const scoresByCve = new Map<string, number>();
  for (const cve of uniqueCves) {
    try {
      const res = await fetch(
        `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cve)}`,
        {
          headers,
          signal: AbortSignal.timeout(3500),
        }
      );
      if (!res.ok) break; // Stop cleanly if NVD rate-limits or blocks
      const json = (await res.json()) as NvdCveResponse;
      const metrics = json.vulnerabilities?.[0]?.cve?.metrics;
      const score =
        metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ??
        metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore;
      if (typeof score === 'number' && Number.isFinite(score) && score > 0) {
        scoresByCve.set(cve, Math.min(10, Math.max(0, score)));
      }
    } catch {
      break; // Network unavailable or timed out — keep CISA baseline scores
    }
  }

  let enrichedCount = 0;
  for (const upd of db.updates) {
    const candidates = [...(upd.cves || []), upd.externalId || ''];
    let bestScore: number | null = null;
    for (const c of candidates) {
      const s = scoresByCve.get(c.trim().toUpperCase());
      if (typeof s === 'number' && (bestScore === null || s > bestScore)) {
        bestScore = s;
      }
    }
    if (bestScore !== null) {
      upd.cvssScore = bestScore;
      upd.severity = mapCvssToSeverity(bestScore);
      enrichedCount++;
    }
  }

  return { enrichedCount };
}

async function fetchMsrcBulletinCves(releaseId: string): Promise<string[]> {
  try {
    const res = await fetch(
      `https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/${encodeURIComponent(releaseId)}`,
      {
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(4000),
      }
    );
    if (!res.ok) return [];
    const doc = (await res.json()) as MsrcCvrfDocResponse;
    const cves = new Set<string>();
    for (const v of doc.Vulnerability ?? []) {
      const id = (v.CVE || '').trim().toUpperCase();
      if (/^CVE-\d{4}-\d{4,}$/.test(id)) {
        cves.add(id);
        if (cves.size >= 50) break;
      }
    }
    return Array.from(cves);
  } catch {
    return [];
  }
}

export async function syncLiveVulnerabilityFeeds(db: PatchPilotDatabase): Promise<{
  importedCount: number;
  kevFetched: number;
  msrcFetched: number;
  ransomwareLinkedCount: number;
  epssEnrichedCount: number;
  nvdEnrichedCount: number;
  matchedPairs: number;
  errors: string[];
}> {
  let importedCount = 0;
  let kevFetched = 0;
  let msrcFetched = 0;
  let ransomwareLinkedCount = 0;
  const newlyImportedCves: string[] = [];
  const errors: string[] = [];

  // 1. Fetch Live Microsoft MSRC Security Update Guide Feed (ordered before KEV/EPSS enrichment)
  try {
    const res = await fetch('https://api.msrc.microsoft.com/cvrf/v3.0/updates', {
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as MsrcUpdatesResponse;
    const recentMsrc = (data.value ?? [])
      .slice()
      .sort((a, b) => (b.CurrentReleaseDate || '').localeCompare(a.CurrentReleaseDate || ''))
      .slice(0, 10);

    msrcFetched = recentMsrc.length;

    let cvrfLookupsRemaining = 2;
    for (const rel of recentMsrc) {
      if (!rel.ID) continue;
      const extId = `MSRC-${rel.ID}`;
      const existing = db.updates.find((u) => u.externalId === extId);
      if (existing) {
        if ((!existing.cves || existing.cves.length === 0) && cvrfLookupsRemaining > 0) {
          cvrfLookupsRemaining--;
          const extractedCves = await fetchMsrcBulletinCves(rel.ID);
          if (extractedCves.length > 0) {
            existing.cves = extractedCves;
          }
        }
        continue;
      }

      let extractedCves: string[] = [];
      if (cvrfLookupsRemaining > 0) {
        cvrfLookupsRemaining--;
        extractedCves = await fetchMsrcBulletinCves(rel.ID);
      }

      const item: UpdateItem = {
        id: `upd-${crypto.randomUUID().slice(0, 8)}`,
        externalId: extId,
        title: rel.DocumentTitle || `Microsoft Security Updates ${rel.ID}`,
        updateType: 'OS Patch',
        vendor: 'Microsoft',
        category: 'Monthly Security Release',
        bulletinId: rel.ID,
        cves: extractedCves,
        severity: rel.Severity === 'Critical' ? 'Critical' : 'Important',
        cvssScore: rel.Severity === 'Critical' ? 8.8 : 7.5,
        knownExploited: false,
        affectedProducts: ['Windows Server', 'Windows 10', 'Windows 11', 'Microsoft Edge'],
        targetVersion: rel.ID,
        minRequiredVersion: null,
        intermediateReleases: [],
        releaseDate: rel.CurrentReleaseDate || rel.InitialReleaseDate || new Date().toISOString(),
        downloadSizeMb: 0,
        source: 'Microsoft MSRC Live',
        supersededBy: null,
        prerequisites: [],
        rebootRequired: true,
        serviceDisruption: false,
        upgradePathNotes: `Live Microsoft Security Response Center release bulletin ${rel.ID}${
          extractedCves.length > 0 ? ` (${extractedCves.length} mapped CVEs)` : ''
        }.`,
        supportStatus: 'Supported',
        eolDate: null,
      };
      db.updates.unshift(item);
      importedCount++;
    }
  } catch (err) {
    errors.push(`Microsoft MSRC feed error: ${err instanceof Error ? err.message : 'fetch failed'}`);
  }

  // 2. Fetch Live CISA Known Exploited Vulnerabilities (KEV) Catalog
  try {
    const res = await fetch(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      { signal: AbortSignal.timeout(10000) }
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as CisaKevResponse;
    const allKevs = data.vulnerabilities ?? [];
    const kevByCve = new Map<string, CisaKevEntry>();
    for (const v of allKevs) {
      if (v.cveID) kevByCve.set(v.cveID.toUpperCase(), v);
    }

    // Backfill active KEV / ransomware / dueDate metadata onto already-imported updates (including MSRC bulletins)
    const nowIso = new Date().toISOString();
    for (const existing of db.updates) {
      const hit =
        kevByCve.get((existing.externalId || '').trim().toUpperCase()) ||
        (existing.cves || []).map((c) => kevByCve.get(c.trim().toUpperCase())).find(Boolean);
      if (hit) {
        existing.knownExploited = true;
        existing.knownRansomwareCampaign =
          (hit.knownRansomwareCampaignUse || '').toLowerCase() === 'known';
        existing.kevDueDate = hit.dueDate || existing.kevDueDate || null;
        if (Array.isArray(hit.cwes) && hit.cwes.length > 0) {
          existing.cwes = hit.cwes;
        }
        existing.threatIntelUpdatedAt = nowIso;
        if (existing.knownRansomwareCampaign) ransomwareLinkedCount++;
      }
    }

    const existingExtIds = new Set(
      db.updates.map((u) => (u.externalId || '').trim().toUpperCase()).filter(Boolean)
    );
    const kevsToImport = selectKevsForImport(
      allKevs,
      db.assets,
      db.installedSoftware,
      existingExtIds,
      60
    );
    kevFetched = allKevs.length;

    for (const vuln of kevsToImport) {
      const cveKey = vuln.cveID.trim().toUpperCase();
      if (!cveKey || existingExtIds.has(cveKey)) continue;
      existingExtIds.add(cveKey);
      const isRansomware = (vuln.knownRansomwareCampaignUse || '').toLowerCase() === 'known';
      if (isRansomware) ransomwareLinkedCount++;

      const prodLower = `${vuln.vendorProject} ${vuln.product}`.toLowerCase();
      const updateType: UpdateItem['updateType'] =
        prodLower.includes('windows')
          ? 'OS Patch'
          : prodLower.includes('cisco') ||
              prodLower.includes('fortinet') ||
              prodLower.includes('palo alto') ||
              prodLower.includes('juniper') ||
              prodLower.includes('firmware') ||
              prodLower.includes('router') ||
              prodLower.includes('switch')
            ? 'Firmware'
            : 'Application Update';

      const item: UpdateItem = {
        id: `upd-${crypto.randomUUID().slice(0, 8)}`,
        externalId: vuln.cveID,
        title: vuln.vulnerabilityName || `${vuln.vendorProject} ${vuln.product}`,
        updateType,
        vendor: vuln.vendorProject || 'Vendor Advisory',
        category: 'CISA Known Exploited Vulnerability',
        bulletinId: vuln.cveID,
        cves: [vuln.cveID],
        severity: 'Critical',
        cvssScore: isRansomware ? 9.8 : 9.0,
        knownExploited: true,
        knownRansomwareCampaign: isRansomware,
        kevDueDate: vuln.dueDate || null,
        cwes: Array.isArray(vuln.cwes) ? vuln.cwes : [],
        epssScore: null,
        epssPercentile: null,
        threatIntelUpdatedAt: nowIso,
        affectedProducts: [vuln.product].filter(Boolean),
        targetVersion:
          extractFixedVersionFromText(`${vuln.requiredAction || ''} ${vuln.shortDescription || ''}`) ??
          UNSPECIFIED_TARGET_VERSION,
        minRequiredVersion: null,
        intermediateReleases: [],
        releaseDate: vuln.dateAdded ? new Date(vuln.dateAdded).toISOString() : nowIso,
        downloadSizeMb: 0,
        source: 'CISA KEV Live',
        supersededBy: null,
        prerequisites: [],
        rebootRequired: updateType !== 'Application Update',
        serviceDisruption: updateType === 'Firmware',
        upgradePathNotes: `${vuln.shortDescription} Required action: ${vuln.requiredAction} (Due: ${vuln.dueDate || 'Immediate'}).${isRansomware ? ' Known to be used in ransomware campaigns.' : ''}`,
        supportStatus: 'Supported',
        eolDate: null,
      };
      db.updates.unshift(item);
      importedCount++;
      newlyImportedCves.push(vuln.cveID);
    }
  } catch (err) {
    errors.push(`CISA KEV feed error: ${err instanceof Error ? err.message : 'fetch failed'}`);
  }

  // 3. Enrich CVE advisories with live FIRST.org EPSS exploitation probabilities
  const epssRes = await enrichUpdatesWithEpss(db);
  if (epssRes.error) {
    errors.push(epssRes.error);
  }

  // 4. Enrich newly imported KEV advisories with real NVD CVSS v3 scores (uses NVD_API_KEY when set)
  const nvdRes = await enrichUpdatesWithNvdCvss(db, newlyImportedCves);

  const matchedPairs = assessAllAssetsAgainstUpdates(db);

  return {
    importedCount,
    kevFetched,
    msrcFetched,
    ransomwareLinkedCount,
    epssEnrichedCount: epssRes.enrichedCount,
    nvdEnrichedCount: nvdRes.enrichedCount,
    matchedPairs,
    errors,
  };
}
