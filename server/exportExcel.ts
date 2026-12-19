import * as XLSX from 'xlsx';
import type { PatchPilotDatabase } from '../shared/types.ts';

const MAX_CELL_LENGTH = 32000;

function safeCell(value: unknown): string | number | boolean {
  if (value === null || value === undefined) return '';
  if (typeof value === 'number') return Number.isFinite(value) ? value : '';
  if (typeof value === 'boolean') return value;
  let str: string;
  if (Array.isArray(value)) {
    str = value.map((v) => (typeof v === 'object' ? JSON.stringify(v) : String(v))).join('; ');
  } else if (typeof value === 'object') {
    str = JSON.stringify(value);
  } else {
    str = String(value);
  }
  if (str.length > MAX_CELL_LENGTH) {
    str = `${str.slice(0, MAX_CELL_LENGTH)}...[truncated]`;
  }
  // Neutralize spreadsheet formula injection
  if (/^[=+\-@\t\r]/.test(str)) {
    return `'${str}`;
  }
  return str;
}

function sanitizeRows<T extends Record<string, unknown>>(rows: T[]): Array<Record<string, string | number | boolean>> {
  return rows.map((row) => {
    const out: Record<string, string | number | boolean> = {};
    for (const [k, v] of Object.entries(row)) {
      out[k] = safeCell(v);
    }
    return out;
  });
}

function appendSheet(
  wb: XLSX.WorkBook,
  sheetName: string,
  rows: Array<Record<string, unknown>>,
  emptyHeaders: string[] = ['Status']
): void {
  const safeName = sheetName.slice(0, 31);
  const ws =
    rows.length > 0
      ? XLSX.utils.json_to_sheet(sanitizeRows(rows))
      : XLSX.utils.aoa_to_sheet([emptyHeaders, ['No records']]);
  XLSX.utils.book_append_sheet(wb, ws, safeName);
}

/**
 * Exports all non-secret PatchPilot database collections into a multi-sheet .xlsx workbook buffer.
 */
export function buildFullDatabaseExcelBuffer(
  db: PatchPilotDatabase,
  exportedBy: string
): { buffer: Buffer; filename: string; sheetCount: number } {
  const exportedAt = new Date().toISOString();
  const stamp = exportedAt.replace(/[:.]/g, '-').slice(0, 19);
  const filename = `patchpilot-full-backup-${stamp}.xlsx`;

  const assetHostById = new Map(db.assets.map((a) => [a.id, a.hostname]));
  const wb = XLSX.utils.book_new();

  appendSheet(wb, 'Summary', [
    { Field: 'Exported At (UTC)', Value: exportedAt },
    { Field: 'Exported By', Value: exportedBy },
    { Field: 'Organization', Value: db.settings.orgName },
    { Field: 'Assets', Value: db.assets.length },
    { Field: 'Installed Software', Value: db.installedSoftware.length },
    { Field: 'Updates', Value: db.updates.length },
    { Field: 'Asset Updates', Value: db.assetUpdates.length },
    { Field: 'Staged Patches', Value: db.stagedPatches?.length ?? 0 },
    { Field: 'Rings', Value: db.rings.length },
    { Field: 'Ring Members', Value: db.ringMembers.length },
    { Field: 'Maintenance Windows', Value: db.maintenanceWindows.length },
    { Field: 'Deployments', Value: db.deployments.length },
    { Field: 'Deployment Targets', Value: db.deploymentTargets.length },
    { Field: 'Approvals', Value: db.approvals.length },
    { Field: 'Exclusions', Value: db.exclusions.length },
    { Field: 'Connectors', Value: db.connectors.length },
    { Field: 'Jobs', Value: db.jobs.length },
    { Field: 'Job Events', Value: db.jobEvents.length },
    { Field: 'Config Backups', Value: db.configurationBackups.length },
    { Field: 'Credential Refs (Metadata)', Value: db.credentialRefs.length },
    { Field: 'Users', Value: db.users.length },
    { Field: 'Saved Filters', Value: db.savedFilters.length },
    { Field: 'Trend History', Value: db.trendHistory.length },
    { Field: 'Audit Log', Value: db.auditLog.length },
  ]);

  appendSheet(
    wb,
    'Assets',
    db.assets.map((a) => ({
      id: a.id,
      hostname: a.hostname,
      ipAddresses: a.ipAddresses,
      macAddress: a.macAddress,
      serialNumber: a.serialNumber,
      assetType: a.assetType,
      groupTag: a.groupTag ?? '',
      tags: a.tags ?? [],
      manufacturer: a.manufacturer,
      model: a.model,
      osOrFirmwareVersion: a.osOrFirmwareVersion,
      site: a.site,
      department: a.department,
      owner: a.owner,
      environment: a.environment,
      criticality: a.criticality,
      ringId: a.ringId,
      maintenanceGroup: a.maintenanceGroup,
      connectionMethod: a.connectionMethod,
      connectorId: a.connectorId,
      connectorHealth: a.connectorHealth,
      credentialRefId: a.credentialRefId ?? '',
      lastDiscoveryAt: a.lastDiscoveryAt,
      lastCheckInAt: a.lastCheckInAt,
      lastScanAt: a.lastScanAt,
      lastSuccessfulUpdateAt: a.lastSuccessfulUpdateAt,
      supportStatus: a.supportStatus,
      eolDate: a.eolDate,
      discoveryError: a.discoveryError,
      cpuModel: a.hardware?.cpuModel ?? '',
      cpuManufacturer: a.hardware?.cpuManufacturer ?? '',
      cpuSocket: a.hardware?.cpuSocket ?? '',
      cpuCores: a.hardware?.cpuCores ?? '',
      cpuThreads: a.hardware?.cpuThreads ?? '',
      cpuSpeedMhz: a.hardware?.cpuSpeedMhz ?? '',
      cpuMaxClockMhz: a.hardware?.cpuMaxClockMhz ?? '',
      architecture: a.hardware?.architecture ?? '',
      ramTotalMb: a.hardware?.ramTotalMb ?? '',
      ramTotalGb: a.hardware?.ramTotalGb ?? '',
      ramAvailableGb: a.hardware?.ramAvailableGb ?? '',
      chassisType: a.hardware?.chassisType ?? '',
      domainOrWorkgroup: a.hardware?.domainOrWorkgroup ?? '',
      biosVendor: a.hardware?.biosVendor ?? '',
      biosVersion: a.hardware?.biosVersion ?? '',
      biosReleaseDate: a.hardware?.biosReleaseDate ?? '',
      boardManufacturer: a.hardware?.boardManufacturer ?? '',
      boardProduct: a.hardware?.boardProduct ?? '',
      boardSerial: a.hardware?.boardSerial ?? '',
      systemUuid: a.hardware?.systemUuid ?? '',
      osName: a.hardware?.osName ?? '',
      osVersion: a.hardware?.osVersion ?? '',
      osDisplayVersion: a.hardware?.osDisplayVersion ?? '',
      osBuild: a.hardware?.osBuild ?? '',
      osInstallDate: a.hardware?.osInstallDate ?? '',
      kernelVersion: a.hardware?.kernelVersion ?? '',
      uptimeHours: a.hardware?.uptimeHours ?? '',
      virtualization: a.hardware?.virtualization ?? '',
      batteryPercent: a.hardware?.battery?.chargePercent ?? '',
      batteryStatus: a.hardware?.battery?.status ?? '',
      hardwareCollectedAt: a.hardware?.collectedAt ?? '',
      collectionSources: a.hardware?.collectionSources ?? [],
    })),
    ['id', 'hostname']
  );

  const diskRows: Array<Record<string, unknown>> = [];
  const physDiskRows: Array<Record<string, unknown>> = [];
  const ramModRows: Array<Record<string, unknown>> = [];
  const gpuRows: Array<Record<string, unknown>> = [];
  const nicRows: Array<Record<string, unknown>> = [];
  for (const a of db.assets) {
    for (const d of a.hardware?.disks ?? []) {
      diskRows.push({
        assetId: a.id,
        hostname: a.hostname,
        mount: d.mount,
        label: d.label ?? '',
        device: d.device,
        filesystem: d.filesystem,
        totalGb: d.totalGb,
        usedGb: d.usedGb,
        freeGb: d.freeGb,
        usedPercent: d.usedPercent ?? '',
      });
    }
    for (const p of a.hardware?.physicalDisks ?? []) {
      physDiskRows.push({
        assetId: a.id,
        hostname: a.hostname,
        model: p.model,
        mediaType: p.mediaType,
        busType: p.busType,
        sizeGb: p.sizeGb,
        serialNumber: p.serialNumber ?? '',
        healthStatus: p.healthStatus ?? '',
        firmwareVersion: p.firmwareVersion ?? '',
      });
    }
    for (const m of a.hardware?.ramModules ?? []) {
      ramModRows.push({
        assetId: a.id,
        hostname: a.hostname,
        slot: m.slot,
        capacityGb: m.capacityGb,
        speedMhz: m.speedMhz ?? '',
        memoryType: m.memoryType,
        manufacturer: m.manufacturer ?? '',
        partNumber: m.partNumber ?? '',
        serialNumber: m.serialNumber ?? '',
      });
    }
    for (const g of a.hardware?.gpus ?? []) {
      gpuRows.push({
        assetId: a.id,
        hostname: a.hostname,
        name: g.name,
        vendor: g.vendor ?? '',
        vramMb: g.vramMb ?? '',
        driverVersion: g.driverVersion ?? '',
        driverDate: g.driverDate ?? '',
      });
    }
    for (const n of a.hardware?.networkInterfaces ?? []) {
      nicRows.push({
        assetId: a.id,
        hostname: a.hostname,
        name: n.name,
        description: n.description ?? '',
        ip: n.ip,
        mac: n.mac,
        family: n.family,
        internal: n.internal,
        speedMbps: n.speedMbps ?? '',
        status: n.status ?? '',
        gateway: n.gateway ?? '',
        dnsServers: n.dnsServers ?? [],
      });
    }
  }
  appendSheet(wb, 'Disks', diskRows, ['assetId', 'hostname', 'mount']);
  appendSheet(wb, 'PhysicalDisks', physDiskRows, ['assetId', 'hostname', 'model']);
  appendSheet(wb, 'MemoryModules', ramModRows, ['assetId', 'hostname', 'slot']);
  appendSheet(wb, 'GPUs', gpuRows, ['assetId', 'hostname', 'name']);
  appendSheet(wb, 'NetworkInterfaces', nicRows, ['assetId', 'hostname', 'ip']);

  appendSheet(
    wb,
    'Software',
    db.installedSoftware.map((s) => ({
      id: s.id,
      assetId: s.assetId,
      hostname: assetHostById.get(s.assetId) ?? '',
      name: s.name,
      vendor: s.vendor,
      version: s.version,
      source: s.source,
      sourceCategory: s.sourceCategory ?? '',
      architecture: s.architecture ?? '',
      sizeMb: s.sizeMb ?? '',
      installPath: s.installPath ?? '',
      installDate: s.installDate ?? '',
    })),
    ['id', 'assetId', 'name', 'version']
  );

  appendSheet(wb, 'Updates', db.updates.map((u) => ({ ...u })), ['id', 'externalId', 'title']);
  appendSheet(
    wb,
    'AssetUpdates',
    db.assetUpdates.map((au) => ({
      ...au,
      hostname: assetHostById.get(au.assetId) ?? '',
    })),
    ['id', 'assetId', 'updateId', 'status']
  );
  appendSheet(wb, 'StagedPatches', (db.stagedPatches ?? []).map((p) => ({ ...p })), [
    'id',
    'filename',
    'sha256',
  ]);
  appendSheet(wb, 'Rings', db.rings.map((r) => ({ ...r })), ['id', 'name']);
  appendSheet(wb, 'RingMembers', db.ringMembers.map((rm) => ({ ...rm })), ['ringId', 'assetId']);
  appendSheet(wb, 'MaintenanceWindows', db.maintenanceWindows.map((m) => ({ ...m })), ['id', 'name']);
  appendSheet(wb, 'Deployments', db.deployments.map((d) => ({ ...d })), ['id', 'name', 'status']);
  appendSheet(wb, 'DeploymentTargets', db.deploymentTargets.map((t) => ({ ...t })), [
    'id',
    'deploymentId',
    'assetId',
  ]);
  appendSheet(wb, 'Approvals', db.approvals.map((a) => ({ ...a })), ['id', 'deploymentId', 'status']);
  appendSheet(wb, 'Exclusions', db.exclusions.map((e) => ({ ...e })), ['id', 'assetId', 'updateId']);
  appendSheet(wb, 'Connectors', db.connectors.map((c) => ({ ...c })), ['id', 'name', 'status']);
  appendSheet(wb, 'Jobs', db.jobs.map((j) => ({ ...j })), ['id', 'connectorId', 'state']);
  appendSheet(wb, 'JobEvents', db.jobEvents.map((je) => ({ ...je })), ['id', 'jobId', 'message']);
  appendSheet(wb, 'ConfigBackups', db.configurationBackups.map((b) => ({ ...b })), [
    'id',
    'assetId',
    'checksumSha256',
  ]);
  // Metadata only — vaulted secrets are never included in exports
  appendSheet(wb, 'CredentialRefs', db.credentialRefs.map((cr) => ({ ...cr })), [
    'id',
    'name',
    'protocol',
  ]);
  appendSheet(wb, 'Users', db.users.map((u) => ({ ...u })), ['id', 'name', 'email', 'role']);
  appendSheet(wb, 'SavedFilters', db.savedFilters.map((f) => ({ ...f })), ['id', 'view', 'name']);
  appendSheet(wb, 'TrendHistory', db.trendHistory.map((t) => ({ ...t })), ['date']);
  appendSheet(wb, 'AuditLog', db.auditLog.map((a) => ({ ...a })), ['id', 'timestamp', 'action']);
  appendSheet(
    wb,
    'Settings',
    Object.entries(db.settings).map(([key, value]) => ({ key, value })),
    ['key', 'value']
  );

  const buffer = XLSX.write(wb, { type: 'buffer', bookType: 'xlsx' }) as Buffer;
  return { buffer, filename, sheetCount: wb.SheetNames.length };
}
