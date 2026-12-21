import crypto from 'node:crypto';
import type {
  Asset,
  AssetHardwareDetails,
  InstalledSoftware,
  PatchPilotDatabase,
  SoftwareSourceCategory,
} from '../../shared/types.ts';
import { collectLocalHostInventory } from '../inventory/index.ts';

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

function registerNewManagedAsset(
  db: PatchPilotDatabase,
  now: string,
  fields: Pick<
    Asset,
    | 'id'
    | 'hostname'
    | 'ipAddresses'
    | 'macAddress'
    | 'serialNumber'
    | 'assetType'
    | 'manufacturer'
    | 'model'
    | 'osOrFirmwareVersion'
    | 'site'
    | 'department'
    | 'maintenanceGroup'
    | 'groupTag'
    | 'tags'
    | 'hardware'
    | 'connectorId'
  >
): Asset {
  const asset: Asset = {
    ...fields,
    owner: db.users[0]?.name || 'System Administrator',
    environment: 'Production',
    criticality: 'High',
    ringId: 'ring-pilot',
    lastDiscoveryAt: now,
    lastCheckInAt: now,
    lastScanAt: now,
    lastSuccessfulUpdateAt: null,
    connectionMethod: 'Local Host Agent',
    connectorHealth: 'Healthy',
    discoveryError: null,
    supportStatus: 'Supported',
    eolDate: null,
    credentialRefId: null,
  };
  db.assets.unshift(asset);
  db.ringMembers.push({
    id: `rm-${crypto.randomUUID().slice(0, 8)}`,
    ringId: asset.ringId,
    assetId: asset.id,
    assignedBy: 'Rule',
    assignedAt: now,
  });
  return asset;
}

function replaceAssetSoftwareRows(
  db: PatchPilotDatabase,
  assetId: string,
  rows: Omit<InstalledSoftware, 'id' | 'assetId' | 'installDate'>[],
  now: string
): number {
  db.installedSoftware = db.installedSoftware.filter((s) => s.assetId !== assetId);
  const mapped: InstalledSoftware[] = rows.slice(0, 2000).map((p) => ({
    ...p,
    id: `sw-${crypto.randomUUID().slice(0, 8)}`,
    assetId,
    installDate: now,
  }));
  db.installedSoftware.push(...mapped);
  return mapped.length;
}

export async function discoverLiveLocalHost(
  db: PatchPilotDatabase,
  targetAsset?: Asset
): Promise<{ asset: Asset; softwareCount: number; created: boolean }> {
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
    existing = registerNewManagedAsset(db, now, {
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
      maintenanceGroup: 'MG-LOCAL-HOST',
      groupTag: 'Control Plane',
      tags: ['local-host', 'read-only-scan'],
      hardware: inv.hardware,
      connectorId: 'local-host',
    });
  } else {
    existing.hostname = inv.hostname;
    existing.assetType = inv.suggestedAssetType;
    existing.ipAddresses = Array.from(new Set([...inv.primaryIps, ...existing.ipAddresses])).slice(0, 4);
    if (inv.primaryMac !== '00:00:00:00:00:00') existing.macAddress = inv.primaryMac;
    if ((inv.serialNumber && !inv.serialNumber.startsWith('HOST-')) || !existing.serialNumber) {
      existing.serialNumber = inv.serialNumber;
    }
    if (inv.manufacturer) existing.manufacturer = inv.manufacturer;
    if (inv.model) existing.model = inv.model;
    existing.osOrFirmwareVersion = inv.osOrFirmwareVersion;
    existing.hardware = inv.hardware;
    existing.connectorId = 'local-host';
    existing.lastDiscoveryAt = existing.lastCheckInAt = existing.lastScanAt = now;
    existing.connectorHealth = 'Healthy';
    existing.discoveryError = null;
  }

  const softwareCount = replaceAssetSoftwareRows(db, existing.id, inv.software, now);
  return { asset: existing, softwareCount, created };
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
    telemetry.ipAddresses?.filter(Boolean).length ? telemetry.ipAddresses.filter(Boolean).slice(0, 4) : ['127.0.0.1'];

  let existing = db.assets.find(
    (a) => a.connectorId === connectorId && a.hostname.toLowerCase() === hostname.toLowerCase()
  );

  if (!existing) {
    existing = registerNewManagedAsset(db, now, {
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
      maintenanceGroup: `MG-${site.toUpperCase().replace(/[^A-Z0-9]+/g, '-').slice(0, 12)}`,
      groupTag: site,
      tags: ['connector-scan', 'read-only'],
      hardware: telemetry.hardware ?? null,
      connectorId,
    });
  } else {
    existing.ipAddresses = ips;
    if (telemetry.macAddress) existing.macAddress = telemetry.macAddress;
    if (telemetry.serialNumber) existing.serialNumber = telemetry.serialNumber;
    if (telemetry.osOrFirmwareVersion) existing.osOrFirmwareVersion = telemetry.osOrFirmwareVersion;
    if (telemetry.manufacturer) existing.manufacturer = telemetry.manufacturer;
    if (telemetry.model) existing.model = telemetry.model;
    if (telemetry.hardware) existing.hardware = telemetry.hardware;
    existing.lastDiscoveryAt = existing.lastCheckInAt = existing.lastScanAt = now;
    existing.connectorHealth = 'Healthy';
    existing.discoveryError = null;
  }

  let softwareCount = 0;
  if (Array.isArray(telemetry.packages) && telemetry.packages.length > 0) {
    softwareCount = replaceAssetSoftwareRows(
      db,
      existing.id,
      telemetry.packages.map((p) => ({
        name: String(p.name || 'package').slice(0, 120),
        vendor: String(p.vendor || 'OS / Vendor').slice(0, 120),
        version: String(p.version || '0').slice(0, 80),
        source: String(p.source || 'On-Premises Connector').slice(0, 80),
        sourceCategory: p.sourceCategory || 'On-Device',
        architecture: p.architecture ? String(p.architecture).slice(0, 32) : undefined,
        installPath: p.installPath ? String(p.installPath).slice(0, 240) : undefined,
        sizeMb: typeof p.sizeMb === 'number' && Number.isFinite(p.sizeMb) ? p.sizeMb : undefined,
      })),
      now
    );
  }
  return { asset: existing, softwareCount };
}
