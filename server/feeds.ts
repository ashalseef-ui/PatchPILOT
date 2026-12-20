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

export function assessAllAssetsAgainstUpdates(db: PatchPilotDatabase): number {
  const now = new Date().toISOString();
  const staleHours = db.settings.staleAssetHours || 72;
  let createdOrUpdated = 0;

  for (const asset of db.assets) {
    const sw = db.installedSoftware.filter((s) => s.assetId === asset.id);
    const isFresh = isAssetReachableAndFresh(asset, staleHours);

    for (const upd of db.updates) {
      const existingPair = db.assetUpdates.find(
        (au) => au.assetId === asset.id && au.updateId === upd.id
      );
      if (existingPair) continue;

      const matchedSw = findExactInstalledPackage(sw, upd);
      const matchedProduct = matchedSw
        ? null
        : upd.affectedProducts.find((prod) => doesAssetMatchAffectedProduct(asset, prod)) ?? null;

      if (!matchedSw && !matchedProduct) {
        continue;
      }

      const detectedVersion = matchedSw
        ? matchedSw.version
        : extractVersionAfterProduct(asset.osOrFirmwareVersion, matchedProduct!) ??
          asset.osOrFirmwareVersion;

      const targetComparable = isComparableVersion(upd.targetVersion);
      const cmp = targetComparable
        ? compareComparableVersions(detectedVersion, upd.targetVersion)
        : null;

      const matchLabel = matchedSw
        ? `Exact package match: ${matchedSw.name} (${detectedVersion})`
        : `Exact product match: ${matchedProduct} (${detectedVersion})`;

      let status: AssetUpdate['status'];
      let verifiedAt: string | null = null;
      let evidence: string;

      if (!isFresh) {
        status = 'Not assessed';
        evidence = `${matchLabel} for ${upd.externalId}; host is unreachable or stale awaiting fresh check-in.`;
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
      } else {
        status = 'Not assessed';
        evidence = `${matchLabel} for ${upd.externalId}; fixed version (${upd.targetVersion || 'unspecified'}) cannot be compared automatically — manual verification required.`;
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
      createdOrUpdated++;
    }
  }

  return createdOrUpdated;
}

interface CisaKevResponse {
  vulnerabilities?: Array<{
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
  }>;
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

export async function syncLiveVulnerabilityFeeds(db: PatchPilotDatabase): Promise<{
  importedCount: number;
  kevFetched: number;
  msrcFetched: number;
  ransomwareLinkedCount: number;
  epssEnrichedCount: number;
  matchedPairs: number;
  errors: string[];
}> {
  let importedCount = 0;
  let kevFetched = 0;
  let msrcFetched = 0;
  let ransomwareLinkedCount = 0;
  const errors: string[] = [];

  // 1. Fetch Live CISA Known Exploited Vulnerabilities (KEV) Catalog
  try {
    const res = await fetch(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      { signal: AbortSignal.timeout(10000) }
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as CisaKevResponse;
    const allKevs = data.vulnerabilities ?? [];
    const kevByCve = new Map<string, (typeof allKevs)[number]>();
    for (const v of allKevs) {
      if (v.cveID) kevByCve.set(v.cveID.toUpperCase(), v);
    }

    // Backfill active KEV / ransomware / dueDate metadata onto already-imported updates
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

    const recentKevs = allKevs
      .slice()
      .sort((a, b) => (b.dateAdded || '').localeCompare(a.dateAdded || ''))
      .slice(0, 25);

    kevFetched = recentKevs.length;

    for (const vuln of recentKevs) {
      if (!vuln.cveID || db.updates.some((u) => u.externalId === vuln.cveID)) continue;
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
    }
  } catch (err) {
    errors.push(`CISA KEV feed error: ${err instanceof Error ? err.message : 'fetch failed'}`);
  }

  // 2. Fetch Live Microsoft MSRC Security Update Guide Feed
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

    for (const rel of recentMsrc) {
      const extId = `MSRC-${rel.ID}`;
      if (!rel.ID || db.updates.some((u) => u.externalId === extId)) continue;
      const item: UpdateItem = {
        id: `upd-${crypto.randomUUID().slice(0, 8)}`,
        externalId: extId,
        title: rel.DocumentTitle || `Microsoft Security Updates ${rel.ID}`,
        updateType: 'OS Patch',
        vendor: 'Microsoft',
        category: 'Monthly Security Release',
        bulletinId: rel.ID,
        cves: [],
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
        upgradePathNotes: `Live Microsoft Security Response Center release bulletin ${rel.ID}.`,
        supportStatus: 'Supported',
        eolDate: null,
      };
      db.updates.unshift(item);
      importedCount++;
    }
  } catch (err) {
    errors.push(`Microsoft MSRC feed error: ${err instanceof Error ? err.message : 'fetch failed'}`);
  }

  // 3. Enrich CVE advisories with live FIRST.org EPSS exploitation probabilities
  const epssRes = await enrichUpdatesWithEpss(db);
  if (epssRes.error) {
    errors.push(epssRes.error);
  }

  const matchedPairs = assessAllAssetsAgainstUpdates(db);

  return {
    importedCount,
    kevFetched,
    msrcFetched,
    ransomwareLinkedCount,
    epssEnrichedCount: epssRes.enrichedCount,
    matchedPairs,
    errors,
  };
}
