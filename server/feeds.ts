import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import { promisify } from 'node:util';
import type {
  Asset,
  AssetUpdate,
  InstalledSoftware,
  PatchPilotDatabase,
  UpdateItem,
} from '../shared/types.ts';

const execFileAsync = promisify(execFile);

function readOsPrettyName(): string {
  try {
    if (fs.existsSync('/etc/os-release')) {
      const content = fs.readFileSync('/etc/os-release', 'utf8');
      const m = content.match(/^PRETTY_NAME="?(.*?)"?$/m);
      if (m?.[1]) return `${m[1]} (Kernel ${os.release()})`;
    }
  } catch {
    // Fallback
  }
  return `${os.type()} ${os.release()} (${os.arch()})`;
}

export interface HostTelemetryPayload {
  hostname: string;
  ipAddresses?: string[];
  macAddress?: string;
  osOrFirmwareVersion?: string;
  assetType?: Asset['assetType'];
  manufacturer?: string;
  model?: string;
  packages?: Array<{ name: string; vendor: string; version: string }>;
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
  const hostname = os.hostname();
  const nets = os.networkInterfaces();
  const ipv4s: string[] = [];
  let macAddress = '00:00:00:00:00:00';

  for (const entries of Object.values(nets)) {
    if (!entries) continue;
    for (const entry of entries) {
      if (entry.family === 'IPv4' && !entry.internal) {
        ipv4s.push(entry.address);
        if (entry.mac && entry.mac !== '00:00:00:00:00:00') {
          macAddress = entry.mac;
        }
      }
    }
  }
  if (ipv4s.length === 0) {
    ipv4s.push('127.0.0.1');
  }

  const osPretty = readOsPrettyName();
  const cpus = os.cpus();
  const cpuModel = cpus[0]?.model?.trim() || `${os.arch()} Virtual CPU`;
  const memGb = Math.max(1, Math.round(os.totalmem() / 1024 ** 3));

  let pkgs: Array<{ name: string; vendor: string; version: string }> = [];
  try {
    const { stdout } = await execFileAsync(
      'dpkg-query',
      ['-W', '-f=${Package}\t${Version}\t${Maintainer}\n'],
      { timeout: 5000, maxBuffer: 4 * 1024 * 1024 }
    );
    pkgs = stdout
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => {
        const [name, version, maintainer] = line.split('\t');
        const vendor =
          (maintainer || 'OS Distribution').replace(/<[^>]+>/g, '').trim() || 'OS Distribution';
        return { name, vendor, version };
      });
  } catch {
    pkgs = [
      {
        name: 'nodejs',
        vendor: 'Node.js Foundation',
        version: process.version.replace(/^v/, ''),
      },
    ];
  }

  let existing =
    targetAsset ??
    db.assets.find(
      (a) =>
        a.connectionMethod === 'Local Host Agent' ||
        a.connectorId === 'local-host' ||
        a.hostname.toLowerCase() === hostname.toLowerCase() ||
        a.hostname.toLowerCase() === 'localhost'
    );
  const created = !existing;
  const manufacturer = cpus[0]?.model?.includes('AMD')
    ? 'AMD'
    : cpus[0]?.model?.includes('Intel')
      ? 'Intel'
      : os.platform();

  if (!existing) {
    existing = {
      id: `ast-local-${crypto.randomUUID().slice(0, 8)}`,
      hostname,
      ipAddresses: ipv4s,
      macAddress,
      serialNumber: `HOST-${crypto.createHash('sha256').update(hostname).digest('hex').slice(0, 8).toUpperCase()}`,
      assetType: 'Linux Server',
      manufacturer,
      model: `${cpuModel} · ${memGb} GB RAM`,
      osOrFirmwareVersion: osPretty,
      site: 'Local Control Plane',
      department: 'Platform Operations',
      owner: db.users[0]?.name || 'System Administrator',
      environment: 'Production',
      criticality: 'High',
      ringId: 'ring-pilot',
      maintenanceGroup: 'MG-LOCAL-HOST',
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
    existing.ipAddresses = Array.from(new Set([...ipv4s, ...existing.ipAddresses])).slice(0, 4);
    existing.macAddress = macAddress !== '00:00:00:00:00:00' ? macAddress : existing.macAddress;
    if (!existing.manufacturer || existing.manufacturer === 'Generic') {
      existing.manufacturer = manufacturer;
    }
    if (!existing.model || existing.model === 'Managed Endpoint') {
      existing.model = `${cpuModel} · ${memGb} GB RAM`;
    }
    existing.osOrFirmwareVersion = osPretty;
    existing.connectorId = 'local-host';
    existing.lastDiscoveryAt = now;
    existing.lastCheckInAt = now;
    existing.lastScanAt = now;
    existing.connectorHealth = 'Healthy';
    existing.discoveryError = null;
  }

  // Replace installed software inventory for this asset with fresh dpkg-query snapshot (top 80 packages + runtime)
  db.installedSoftware = db.installedSoftware.filter((s) => s.assetId !== existing!.id);
  const trackedPkgs: InstalledSoftware[] = pkgs.slice(0, 80).map((p) => ({
    id: `sw-${crypto.randomUUID().slice(0, 8)}`,
    assetId: existing!.id,
    name: p.name,
    vendor: p.vendor,
    version: p.version,
    installDate: now,
    source: 'dpkg-query',
  }));
  // Ensure Node.js runtime version is recorded cleanly
  if (!trackedPkgs.some((p) => p.name.toLowerCase() === 'nodejs')) {
    trackedPkgs.unshift({
      id: `sw-${crypto.randomUUID().slice(0, 8)}`,
      assetId: existing.id,
      name: 'nodejs',
      vendor: 'Node.js Foundation',
      version: process.version.replace(/^v/, ''),
      installDate: now,
      source: 'process.version',
    });
  }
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
      serialNumber: `CONN-${crypto.createHash('sha256').update(`${connectorId}:${hostname}`).digest('hex').slice(0, 8).toUpperCase()}`,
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
    if (telemetry.osOrFirmwareVersion) existing.osOrFirmwareVersion = telemetry.osOrFirmwareVersion;
    if (telemetry.manufacturer) existing.manufacturer = telemetry.manufacturer;
    if (telemetry.model) existing.model = telemetry.model;
    existing.lastDiscoveryAt = now;
    existing.lastCheckInAt = now;
    existing.lastScanAt = now;
    existing.connectorHealth = 'Healthy';
    existing.discoveryError = null;
  }

  let softwareCount = 0;
  if (Array.isArray(telemetry.packages) && telemetry.packages.length > 0) {
    db.installedSoftware = db.installedSoftware.filter((s) => s.assetId !== existing!.id);
    const swRows: InstalledSoftware[] = telemetry.packages.slice(0, 80).map((p) => ({
      id: `sw-${crypto.randomUUID().slice(0, 8)}`,
      assetId: existing!.id,
      name: String(p.name || 'package').slice(0, 100),
      vendor: String(p.vendor || 'OS / Vendor').slice(0, 100),
      version: String(p.version || '0').slice(0, 60),
      installDate: now,
      source: 'On-Premises Connector',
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
