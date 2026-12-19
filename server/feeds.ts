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
import { collectLocalHostInventory } from './inventory.ts';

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
      assetType: inv.hardware.platform === 'win32' ? 'Windows Desktop' : 'Linux Server',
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
    existing.ipAddresses = Array.from(new Set([...inv.primaryIps, ...existing.ipAddresses])).slice(
      0,
      4
    );
    if (inv.primaryMac !== '00:00:00:00:00:00') {
      existing.macAddress = inv.primaryMac;
    }
    if (!existing.serialNumber || existing.serialNumber.startsWith('AST-') || existing.serialNumber.startsWith('HOST-')) {
      existing.serialNumber = inv.serialNumber;
    }
    if (!existing.manufacturer || existing.manufacturer === 'Generic' || existing.manufacturer === 'Unknown') {
      existing.manufacturer = inv.manufacturer;
    }
    if (!existing.model || existing.model === 'Managed Endpoint') {
      existing.model = inv.model;
    }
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
  const trackedPkgs: InstalledSoftware[] = inv.software.slice(0, 600).map((p) => ({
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
    const swRows: InstalledSoftware[] = telemetry.packages.slice(0, 600).map((p) => ({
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
  let createdOrUpdated = 0;

  for (const asset of db.assets) {
    const sw = db.installedSoftware.filter((s) => s.assetId === asset.id);
    const assetFingerprint = `${asset.assetType} ${asset.manufacturer} ${asset.model} ${asset.osOrFirmwareVersion}`.toLowerCase();

    for (const upd of db.updates) {
      const existingPair = db.assetUpdates.find(
        (au) => au.assetId === asset.id && au.updateId === upd.id
      );
      if (existingPair) continue;

      const productTokens = [
        ...upd.affectedProducts,
        upd.vendor,
        upd.title,
      ]
        .join(' ')
        .toLowerCase();

      const matchedSw = sw.find(
        (pkg) =>
          upd.affectedProducts.some((p) => p.toLowerCase() === pkg.name.toLowerCase()) ||
          upd.title.toLowerCase().includes(pkg.name.toLowerCase())
      );

      const matchesAssetPlatform =
        (asset.assetType.includes('Windows') && productTokens.includes('windows')) ||
        (asset.assetType === 'Linux Server' &&
          (productTokens.includes('linux') ||
            productTokens.includes('debian') ||
            productTokens.includes('ubuntu') ||
            productTokens.includes('openssl') ||
            Boolean(matchedSw))) ||
        (asset.manufacturer &&
          asset.manufacturer !== 'Generic' &&
          asset.manufacturer !== 'Unknown' &&
          productTokens.includes(asset.manufacturer.toLowerCase())) ||
        upd.affectedProducts.some((p) => assetFingerprint.includes(p.toLowerCase()));

      if (!matchedSw && !matchesAssetPlatform) {
        continue;
      }

      const detectedVersion = matchedSw ? matchedSw.version : asset.osOrFirmwareVersion;
      const newAu: AssetUpdate = {
        id: `au-${crypto.randomUUID().slice(0, 8)}`,
        assetId: asset.id,
        updateId: upd.id,
        status:
          asset.connectorHealth === 'Unreachable' || asset.connectorHealth === 'Stale'
            ? 'Not assessed'
            : 'Pending',
        evidence: matchedSw
          ? `Live inventory matched installed package ${matchedSw.name} (${matchedSw.version}) against ${upd.externalId}`
          : `Platform/vendor match (${asset.osOrFirmwareVersion}) against ${upd.externalId}`,
        detectedVersion,
        targetVersion: upd.targetVersion,
        assessedAt: now,
        updatedAt: now,
        verifiedAt: null,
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

export async function syncLiveVulnerabilityFeeds(db: PatchPilotDatabase): Promise<{
  importedCount: number;
  kevFetched: number;
  msrcFetched: number;
  matchedPairs: number;
  errors: string[];
}> {
  let importedCount = 0;
  let kevFetched = 0;
  let msrcFetched = 0;
  const errors: string[] = [];

  // 1. Fetch Live CISA Known Exploited Vulnerabilities (KEV) Catalog
  try {
    const res = await fetch(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      { signal: AbortSignal.timeout(10000) }
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as CisaKevResponse;
    const recentKevs = (data.vulnerabilities ?? [])
      .slice()
      .sort((a, b) => (b.dateAdded || '').localeCompare(a.dateAdded || ''))
      .slice(0, 25);

    kevFetched = recentKevs.length;

    for (const vuln of recentKevs) {
      if (!vuln.cveID || db.updates.some((u) => u.externalId === vuln.cveID)) continue;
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
        cvssScore: 9.0,
        knownExploited: true,
        affectedProducts: [vuln.product].filter(Boolean),
        targetVersion: 'Latest Patched Release',
        minRequiredVersion: null,
        intermediateReleases: [],
        releaseDate: vuln.dateAdded ? new Date(vuln.dateAdded).toISOString() : new Date().toISOString(),
        downloadSizeMb: 0,
        source: 'CISA KEV Live',
        supersededBy: null,
        prerequisites: [],
        rebootRequired: updateType !== 'Application Update',
        serviceDisruption: updateType === 'Firmware',
        upgradePathNotes: `${vuln.shortDescription} Required action: ${vuln.requiredAction} (Due: ${vuln.dueDate || 'Immediate'}).`,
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

  const matchedPairs = assessAllAssetsAgainstUpdates(db);

  return { importedCount, kevFetched, msrcFetched, matchedPairs, errors };
}
