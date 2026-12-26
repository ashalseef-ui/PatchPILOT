import type { Router } from 'express';
import type { Asset, AssetType } from '../../../shared/types/index.ts';
import { isLocalHostAsset } from '../../adapters/index.ts';
import { resolveDiscoveryCredentialId } from '../../domain-scan/scheduler.ts';
import { appendAudit, getDatabase, persistDatabase } from '../../engine/context.ts';
import { resolveWindowsDeployCredentialContext } from '../../engine/deploymentHelpers.ts';
import { createPrePatchRestorePoint } from '../../engine/preInstallChecks.ts';
import { assessAllAssetsAgainstUpdates } from '../../feeds/index.ts';
import { applySavedAutoGroupRules } from '../../domain-scan/groupRules.ts';
import {
  addActivityStep,
  finishActivity,
  startActivity,
  updateActivityStep,
} from '../../logging-audit/index.ts';
import {
  type AuthedRequest,
  VALID_ASSET_TYPES,
  VALID_CRITICALITIES,
  VALID_ENVIRONMENTS,
  requireRole,
  asyncHandler,
} from '../../security/middleware.ts';
import { buildPaginatedAssetsResult, buildSoftwareCountsByAsset } from '../../storage/index.ts';
import { sendWakeOnLanPacket } from '../../services/wol.ts';
import { resolveActionCredentials } from '../actionHelpers.ts';
import { isDisallowedProbeHost, isMetadataTargetHost } from '../credentials/helpers.ts';

function parseOptionalIsoDate(
  raw: unknown,
  fieldLabel: string
): { ok: true; value: string | null | undefined } | { ok: false; error: string } {
  if (raw === undefined) return { ok: true, value: undefined };
  if (raw === null || raw === '') return { ok: true, value: null };
  if (typeof raw !== 'string') {
    return { ok: false, error: `${fieldLabel} must be a YYYY-MM-DD string.` };
  }
  const trimmed = raw.trim();
  if (!trimmed) return { ok: true, value: null };
  if (!/^\d{4}-\d{2}-\d{2}$/.test(trimmed) || !Number.isFinite(Date.parse(`${trimmed}T00:00:00Z`))) {
    return { ok: false, error: `${fieldLabel} must use valid YYYY-MM-DD date format.` };
  }
  return { ok: true, value: trimmed };
}

export function registerAssetCrudRoutes(router: Router): void {
  router.get('/assets', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const counts = buildSoftwareCountsByAsset(db.installedSoftware);
    const result = buildPaginatedAssetsResult(db.assets, counts, {
      page: Number(req.query.page),
      pageSize: Number(req.query.pageSize),
      search: String(req.query.search || ''),
      groupTag: String(req.query.groupTag || 'ALL'),
      subGroupTag: String(req.query.subGroupTag || 'ALL'),
      site: String(req.query.site || 'ALL'),
      department: String(req.query.department || 'ALL'),
      assetType: String(req.query.assetType || 'ALL'),
      environment: String(req.query.environment || 'ALL'),
      criticality: String(req.query.criticality || 'ALL'),
      health: String(req.query.health || 'ALL'),
      sortBy: String(req.query.sortBy || 'hostname'),
      sortDir: String(req.query.sortDir || 'asc'),
    });
    res.json({ ...result, softwareCountsByAsset: counts });
  });

  router.get('/assets/:id/software', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const asset = db.assets.find((a) => a.id === req.params.id);
    if (!asset) {
      res.status(404).json({ error: 'Asset not found.' });
      return;
    }
    const q = String(req.query.search || '').trim().toLowerCase();
    const category = String(req.query.category || 'ALL');
    const filtered = db.installedSoftware.filter((sw) => {
      if (sw.assetId !== asset.id) return false;
      if (category !== 'ALL' && (sw.sourceCategory || 'On-Device') !== category) return false;
      if (
        q &&
        !sw.name.toLowerCase().includes(q) &&
        !sw.version.toLowerCase().includes(q) &&
        !sw.vendor.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
    const pageSize = Math.min(500, Math.max(1, Number(req.query.pageSize) || 50));
    const total = filtered.length;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const page = Math.min(totalPages, Math.max(1, Number(req.query.page) || 1));
    res.json({
      items: filtered.slice((page - 1) * pageSize, page * pageSize),
      pagination: { page, pageSize, total, totalPages },
    });
  });

  router.post('/assets', requireRole(['Administrator', 'Operator']), (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const body = (req.body || {}) as Partial<Asset>;
    const cleanIpAddresses = Array.isArray(body.ipAddresses)
      ? Array.from(
          new Set(
            body.ipAddresses
              .filter((ip): ip is string => typeof ip === 'string')
              .map((ip) => ip.trim())
              .filter(Boolean)
          )
        )
      : [];
    if (!body.hostname?.trim() || cleanIpAddresses.length === 0 || !body.assetType) {
      res.status(400).json({ error: 'hostname, ipAddresses, and assetType are required.' });
      return;
    }
    if (!VALID_ASSET_TYPES.includes(body.assetType)) {
      res.status(400).json({ error: 'Invalid assetType value.' });
      return;
    }
    if (body.environment !== undefined && !VALID_ENVIRONMENTS.includes(body.environment)) {
      res.status(400).json({ error: 'Invalid environment value.' });
      return;
    }
    if (body.criticality !== undefined && !VALID_CRITICALITIES.includes(body.criticality)) {
      res.status(400).json({ error: 'Invalid criticality value.' });
      return;
    }
    if (isMetadataTargetHost(body.hostname) || cleanIpAddresses.some((ip) => isDisallowedProbeHost(ip))) {
      res.status(400).json({ error: 'Hostname or IP address is invalid or restricted.' });
      return;
    }

    const isLoopbackTarget =
      body.connectionMethod === 'Local Host Agent' ||
      ['localhost', '127.0.0.1', '::1'].includes(body.hostname.trim().toLowerCase()) ||
      cleanIpAddresses.some((ip) =>
        ['localhost', '127.0.0.1', '::1', '0.0.0.0'].includes(ip.toLowerCase())
      );

    const eolCheck = parseOptionalIsoDate(body.eolDate, 'eolDate');
    if (!eolCheck.ok) {
      res.status(400).json({ error: eolCheck.error });
      return;
    }
    const warrantyCheck = parseOptionalIsoDate(body.warrantyEndDate, 'warrantyEndDate');
    if (!warrantyCheck.ok) {
      res.status(400).json({ error: warrantyCheck.error });
      return;
    }
    const purchaseCheck = parseOptionalIsoDate(body.purchaseDate, 'purchaseDate');
    if (!purchaseCheck.ok) {
      res.status(400).json({ error: purchaseCheck.error });
      return;
    }

    const credRes = resolveDiscoveryCredentialId(db, body.credentialRefId);
    if (credRes.error) {
      res.status(400).json({ error: credRes.error });
      return;
    }
    const validCredId = credRes.credentialRefId;

    const newAsset: Asset = {
      id: `ast-${crypto.randomUUID().slice(0, 8)}`,
      hostname: body.hostname.trim(),
      ipAddresses: cleanIpAddresses,
      macAddress: body.macAddress || '00:00:00:00:00:00',
      serialNumber: body.serialNumber || `AST-${Date.now().toString().slice(-6)}`,
      assetType: body.assetType,
      manufacturer: '',
      model: body.model || 'Managed Endpoint',
      osOrFirmwareVersion: body.osOrFirmwareVersion || 'Unknown',
      site: body.site || 'Primary Site',
      department: body.department || 'Infrastructure',
      owner: body.owner || actor.name,
      environment: body.environment || 'Production',
      criticality: body.criticality || 'Medium',
      maintenanceGroup: body.maintenanceGroup || 'MG-DEFAULT',
      lastDiscoveryAt: new Date().toISOString(),
      lastCheckInAt: null,
      lastScanAt: null,
      lastSuccessfulUpdateAt: null,
      connectionMethod: body.connectionMethod || (isLoopbackTarget ? 'Local Host Agent' : 'SSH'),
      connectorId:
        body.connectorId ||
        (body.connectionMethod === 'Local Host Agent' || (!body.connectionMethod && isLoopbackTarget)
          ? 'local-host'
          : db.connectors[0]?.id || 'direct-probe'),
      connectorHealth: 'Stale',
      discoveryError: 'Pending initial live connectivity probe',
      supportStatus: body.supportStatus || 'Supported',
      eolDate: eolCheck.value ?? null,
      warrantyEndDate: warrantyCheck.value ?? null,
      purchaseDate: purchaseCheck.value ?? null,
      credentialRefId: validCredId,
    };

    db.assets.unshift(newAsset);
    applySavedAutoGroupRules(db.autoGroupRules ?? [], [newAsset], true);
    assessAllAssetsAgainstUpdates(db);

    appendAudit(
      db,
      actor,
      'ASSET_CREATED',
      'Asset',
      newAsset.id,
      newAsset.hostname,
      'None',
      `${newAsset.assetType} (${newAsset.site})`,
      'Manual asset registration'
    );
    persistDatabase();

    res.status(201).json({ asset: newAsset });
  });

  router.post(
    '/assets/import-csv',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { rows } = (req.body || {}) as {
        rows: Array<{
          hostname: string;
          ip: string;
          assetType: Asset['assetType'];
          site?: string;
          department?: string;
          osOrFirmwareVersion?: string;
          model?: string;
        }>;
      };
      if (!Array.isArray(rows) || rows.length === 0) {
        res.status(400).json({ error: 'Provide at least one asset row to import.' });
        return;
      }
      if (rows.length > 5000) {
        res.status(400).json({ error: 'CSV import is limited to 5,000 devices per batch.' });
        return;
      }
      const validRows = rows.filter(
        (r) =>
          r &&
          typeof r.hostname === 'string' &&
          r.hostname.trim().length > 0 &&
          typeof r.ip === 'string' &&
          r.ip.trim().length > 0
      );
      if (validRows.length === 0) {
        res.status(400).json({ error: 'No valid asset rows found (both hostname and ip are required).' });
        return;
      }

      const imported: Asset[] = [];
      for (const r of validRows) {
        const cleanHostname = r.hostname.trim();
        const cleanIp = r.ip.trim();
        if (isMetadataTargetHost(cleanHostname) || isDisallowedProbeHost(cleanIp)) {
          res.status(400).json({ error: `CSV row contains invalid or restricted host/IP: ${cleanHostname}` });
          return;
        }
        const safeAssetType: AssetType =
          r.assetType && VALID_ASSET_TYPES.includes(r.assetType) ? r.assetType : 'Linux Server';
        const asset: Asset = {
          id: `ast-${crypto.randomUUID().slice(0, 8)}`,
          hostname: cleanHostname,
          ipAddresses: [cleanIp],
          macAddress: '00:00:00:00:00:00',
          serialNumber: `CSV-${crypto.randomUUID().slice(0, 6).toUpperCase()}`,
          assetType: safeAssetType,
          manufacturer: '',
          model:
            typeof r.model === 'string' && r.model.trim()
              ? r.model.trim()
              : 'CSV Imported Device',
          osOrFirmwareVersion:
            typeof r.osOrFirmwareVersion === 'string' && r.osOrFirmwareVersion.trim()
              ? r.osOrFirmwareVersion.trim()
              : 'Unscanned',
          site: typeof r.site === 'string' && r.site.trim() ? r.site.trim() : 'Primary Site',
          department:
            typeof r.department === 'string' && r.department.trim()
              ? r.department.trim()
              : 'IT Operations',
          owner: actor.name,
          environment: 'Production',
          criticality: 'Medium',
          maintenanceGroup: 'MG-DEFAULT',
          lastDiscoveryAt: new Date().toISOString(),
          lastCheckInAt: null,
          lastScanAt: null,
          lastSuccessfulUpdateAt: null,
          connectionMethod:
            safeAssetType === 'Windows Desktop' ||
            safeAssetType === 'Windows Laptop' ||
            safeAssetType === 'Windows Server'
              ? 'AD / WinRM'
              : safeAssetType === 'Network Switch' ||
                  safeAssetType === 'Router' ||
                  safeAssetType === 'Wireless AP' ||
                  safeAssetType === 'UPS'
                ? 'SNMPv3'
                : safeAssetType === 'Firewall' ||
                    safeAssetType === 'Storage Array' ||
                    safeAssetType === 'Backup Appliance' ||
                    safeAssetType === 'Hypervisor' ||
                    safeAssetType === 'Mobile Device'
                  ? 'Vendor REST API'
                  : 'SSH',
          connectorId:
            db.connectors[0]?.id ||
            (['localhost', '127.0.0.1', '::1'].includes(cleanIp.toLowerCase())
              ? 'local-host'
              : 'direct-probe'),
          connectorHealth: 'Stale',
          discoveryError: 'Imported via CSV — pending connectivity probe',
          supportStatus: 'Supported',
          eolDate: null,
          credentialRefId: null,
        };
        applySavedAutoGroupRules(db.autoGroupRules ?? [], [asset], true);
        db.assets.unshift(asset);
        imported.push(asset);
      }
      assessAllAssetsAgainstUpdates(db);

      appendAudit(
        db,
        actor,
        'ASSET_CSV_IMPORTED',
        'AssetBatch',
        'csv-import',
        `${imported.length} CSV assets`,
        '0',
        `${imported.length} assets imported (Unscanned)`,
        'CSV asset inventory import'
      );
      persistDatabase();

      res.status(201).json({ importedCount: imported.length, assets: imported });
    }
  );

  router.patch('/assets/:id', requireRole(['Administrator', 'Operator']), (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const asset = db.assets.find((a) => a.id === req.params.id);
    if (!asset) {
      res.status(404).json({ error: 'Asset not found.' });
      return;
    }
    const patch = (req.body || {}) as Partial<
      Pick<
        Asset,
        | 'groupTag'
        | 'subGroupTag'
        | 'tags'
        | 'internetFacing'
        | 'site'
        | 'department'
        | 'owner'
        | 'environment'
        | 'criticality'
        | 'maintenanceGroup'
        | 'assetType'
        | 'credentialRefId'
        | 'warrantyEndDate'
        | 'purchaseDate'
        | 'eolDate'
      >
    >;
    if (patch.environment !== undefined && !VALID_ENVIRONMENTS.includes(patch.environment)) {
      res.status(400).json({ error: 'Invalid environment value.' });
      return;
    }
    if (patch.criticality !== undefined && !VALID_CRITICALITIES.includes(patch.criticality)) {
      res.status(400).json({ error: 'Invalid criticality value.' });
      return;
    }
    if (patch.assetType !== undefined && !VALID_ASSET_TYPES.includes(patch.assetType)) {
      res.status(400).json({ error: 'Invalid assetType value.' });
      return;
    }
    const warrantyCheck = parseOptionalIsoDate(patch.warrantyEndDate, 'warrantyEndDate');
    if (!warrantyCheck.ok) {
      res.status(400).json({ error: warrantyCheck.error });
      return;
    }
    const purchaseCheck = parseOptionalIsoDate(patch.purchaseDate, 'purchaseDate');
    if (!purchaseCheck.ok) {
      res.status(400).json({ error: purchaseCheck.error });
      return;
    }
    const eolCheck = parseOptionalIsoDate(patch.eolDate, 'eolDate');
    if (!eolCheck.ok) {
      res.status(400).json({ error: eolCheck.error });
      return;
    }
    if (
      patch.credentialRefId !== undefined &&
      patch.credentialRefId !== null &&
      patch.credentialRefId !== '' &&
      !db.credentialRefs.some((c) => c.id === patch.credentialRefId)
    ) {
      res.status(400).json({ error: 'Invalid credentialRefId.' });
      return;
    }
    const prev = `${asset.groupTag || 'Ungrouped'}${asset.subGroupTag ? ` › ${asset.subGroupTag}` : ''} | ${asset.site} | ${asset.department} | ${asset.criticality}${asset.internetFacing ? ' | DMZ' : ''}`;
    if (typeof patch.groupTag === 'string') asset.groupTag = patch.groupTag.trim() || undefined;
    if (typeof patch.subGroupTag === 'string') asset.subGroupTag = patch.subGroupTag.trim() || undefined;
    if (Array.isArray(patch.tags)) {
      asset.tags = Array.from(
        new Set(
          patch.tags
            .map((t) => String(t).trim())
            .filter(Boolean)
            .slice(0, 20)
        )
      );
    }
    if (typeof patch.internetFacing === 'boolean') {
      asset.internetFacing = patch.internetFacing;
    }
    if (typeof patch.site === 'string' && patch.site.trim()) asset.site = patch.site.trim();
    if (typeof patch.department === 'string' && patch.department.trim()) {
      asset.department = patch.department.trim();
    }
    if (typeof patch.owner === 'string' && patch.owner.trim()) asset.owner = patch.owner.trim();
    if (patch.environment) asset.environment = patch.environment;
    if (patch.criticality) asset.criticality = patch.criticality;
    if (typeof patch.maintenanceGroup === 'string' && patch.maintenanceGroup.trim()) {
      asset.maintenanceGroup = patch.maintenanceGroup.trim();
    }
    if (patch.assetType) asset.assetType = patch.assetType;
    if (patch.credentialRefId !== undefined) {
      asset.credentialRefId = patch.credentialRefId ? patch.credentialRefId : null;
    }
    if (warrantyCheck.value !== undefined) asset.warrantyEndDate = warrantyCheck.value;
    if (purchaseCheck.value !== undefined) asset.purchaseDate = purchaseCheck.value;
    if (eolCheck.value !== undefined) asset.eolDate = eolCheck.value;

    appendAudit(
      db,
      actor,
      'ASSET_METADATA_UPDATED',
      'Asset',
      asset.id,
      asset.hostname,
      prev,
      `${asset.groupTag || 'Ungrouped'}${asset.subGroupTag ? ` › ${asset.subGroupTag}` : ''} | ${asset.site} | ${asset.department} | ${asset.criticality}${asset.internetFacing ? ' | DMZ' : ''}`,
      'Asset inventory grouping/metadata updated (no device changes)'
    );
    persistDatabase();
    res.json({ asset });
  });

  router.post(
    '/assets/bulk-update',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const {
        assetIds,
        groupTag,
        subGroupTag,
        site,
        department,
        environment,
        criticality,
        addTag,
        credentialRefId,
      } = (req.body || {}) as {
        assetIds?: string[];
        groupTag?: string;
        subGroupTag?: string;
        site?: string;
        department?: string;
        environment?: Asset['environment'];
        criticality?: Asset['criticality'];
        addTag?: string;
        credentialRefId?: string | null;
      };
      if (!Array.isArray(assetIds) || assetIds.length === 0) {
        res.status(400).json({ error: 'Select at least one asset to update.' });
        return;
      }
      if (environment !== undefined && !VALID_ENVIRONMENTS.includes(environment)) {
        res.status(400).json({ error: 'Invalid environment value.' });
        return;
      }
      if (criticality !== undefined && !VALID_CRITICALITIES.includes(criticality)) {
        res.status(400).json({ error: 'Invalid criticality value.' });
        return;
      }
      if (
        credentialRefId !== undefined &&
        credentialRefId !== null &&
        credentialRefId !== '' &&
        !db.credentialRefs.some((c) => c.id === credentialRefId)
      ) {
        res.status(400).json({ error: 'Invalid credentialRefId.' });
        return;
      }

      let updatedCount = 0;
      const missingAssetIds: string[] = [];
      const seenIds = new Set<string>();
      const cleanTag = typeof addTag === 'string' ? addTag.trim() : '';
      const byId = new Map(db.assets.map((a) => [a.id, a]));
      for (const rawId of assetIds) {
        const id = typeof rawId === 'string' ? rawId.trim() : '';
        if (!id || seenIds.has(id)) continue;
        seenIds.add(id);
        const asset = byId.get(id);
        if (!asset) {
          missingAssetIds.push(id);
          continue;
        }
        if (typeof groupTag === 'string') {
          asset.groupTag = groupTag.trim() || undefined;
        }
        if (typeof subGroupTag === 'string') {
          asset.subGroupTag = subGroupTag.trim() || undefined;
        }
        if (typeof site === 'string' && site.trim()) asset.site = site.trim();
        if (typeof department === 'string' && department.trim()) asset.department = department.trim();
        if (environment) asset.environment = environment;
        if (criticality) asset.criticality = criticality;
        if (credentialRefId !== undefined) {
          asset.credentialRefId = credentialRefId ? credentialRefId : null;
        }
        if (cleanTag) {
          asset.tags = Array.from(new Set([...(asset.tags || []), cleanTag])).slice(0, 20);
        }
        updatedCount++;
      }

      if (updatedCount === 0 && missingAssetIds.length > 0) {
        res.status(400).json({
          error: 'No matching assets found to update.',
          updatedCount: 0,
          skippedCount: missingAssetIds.length,
          missingAssetIds: missingAssetIds.slice(0, 25),
        });
        return;
      }

      appendAudit(
        db,
        actor,
        'ASSET_BULK_UPDATED',
        'AssetBatch',
        'bulk-update',
        `${updatedCount} asset(s)`,
        'Prior metadata',
        `group=${groupTag ?? '-'}, site=${site ?? '-'}, dept=${department ?? '-'}, tag=${cleanTag || '-'}${missingAssetIds.length > 0 ? `, skipped=${missingAssetIds.length}` : ''}`,
        'Bulk asset grouping and metadata organization'
      );
      persistDatabase();
      res.json({
        updatedCount,
        skippedCount: missingAssetIds.length,
        missingAssetIds: missingAssetIds.slice(0, 25),
      });
    }
  );

  router.post(
    '/assets/bulk-delete',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assetIds } = (req.body || {}) as { assetIds?: string[] };
      if (!Array.isArray(assetIds) || assetIds.length === 0) {
        res.status(400).json({ error: 'Select at least one asset to remove.' });
        return;
      }
      const existingIds = new Set(db.assets.map((a) => a.id));
      const idSet = new Set<string>();
      const missingAssetIds: string[] = [];
      for (const rawId of assetIds) {
        const id = typeof rawId === 'string' ? rawId.trim() : '';
        if (!id) continue;
        if (!existingIds.has(id)) {
          missingAssetIds.push(id);
          continue;
        }
        idSet.add(id);
      }
      const before = db.assets.length;
      db.assets = db.assets.filter((a) => !idSet.has(a.id));
      const deletedCount = before - db.assets.length;
      db.installedSoftware = db.installedSoftware.filter((s) => !idSet.has(s.assetId));
      db.assetUpdates = db.assetUpdates.filter((au) => !idSet.has(au.assetId));
      for (const exc of db.exclusions) {
        if (exc.active && idSet.has(exc.assetId)) {
          exc.active = false;
        }
      }

      appendAudit(
        db,
        actor,
        'ASSET_BULK_REMOVED',
        'AssetBatch',
        'bulk-delete',
        `${deletedCount} asset(s)`,
        `${before} total assets`,
        `${db.assets.length} total assets${missingAssetIds.length > 0 ? ` (${missingAssetIds.length} missing ID skipped)` : ''}`,
        'Removed selected assets from inventory catalog'
      );
      persistDatabase();
      res.json({
        deletedCount,
        skippedCount: missingAssetIds.length,
        missingAssetIds: missingAssetIds.slice(0, 25),
      });
    }
  );

  router.post(
    '/assets/wake-on-lan',
    requireRole(['Administrator', 'Operator']),
    asyncHandler(async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assetIds, macAddresses } = (req.body || {}) as {
        assetIds?: string[];
        macAddresses?: string[];
      };
      const macList: string[] = [];
      const assetMap = new Map(db.assets.map((a) => [a.id, a]));

      if (Array.isArray(assetIds)) {
        for (const id of assetIds) {
          const asset = assetMap.get(id);
          if (asset && asset.macAddress && asset.macAddress !== '00:00:00:00:00:00') {
            macList.push(asset.macAddress);
          }
        }
      }
      if (Array.isArray(macAddresses)) {
        for (const m of macAddresses) {
          if (typeof m === 'string' && m.trim()) macList.push(m.trim());
        }
      }

      const uniqueMacs = Array.from(new Set(macList));
      if (uniqueMacs.length === 0) {
        res.status(400).json({ error: 'No valid MAC addresses or target assets with configured MAC addresses provided for Wake-on-LAN.' });
        return;
      }

      const results = [];
      for (const mac of uniqueMacs) {
        const outcome = await sendWakeOnLanPacket(mac);
        results.push(outcome);
      }

      const successCount = results.filter((r) => r.success).length;
      appendAudit(
        db,
        actor,
        'WAKE_ON_LAN_SENT',
        'AssetBatch',
        'wol',
        `${successCount}/${results.length} WoL packet(s) sent`,
        'Sleep state',
        'Wake-on-LAN Magic Packet broadcast',
        `Broadcasted WoL magic packets to ${successCount} MAC address(es)`
      );
      persistDatabase();
      res.json({ successCount, totalCount: results.length, results });
    })
  );

  router.post(
    '/assets/:id/restore-point',
    requireRole(['Administrator', 'Operator']),
    asyncHandler(async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const asset = db.assets.find((a) => a.id === req.params.id);
      if (!asset) {
        res.status(404).json({ error: 'Asset not found.' });
        return;
      }

      const { suspendBitlocker, credentialRefId, domainUsername, domainPassword } = (req.body || {}) as {
        suspendBitlocker?: boolean;
        credentialRefId?: string;
        domainUsername?: string;
        domainPassword?: string;
      };

      const isLocal = isLocalHostAsset(asset);
      const resolvedCreds = resolveActionCredentials(
        db,
        req.tenantId!,
        res,
        { credentialRefId, domainUsername, domainPassword },
        { allowWithoutVault: isLocal }
      );
      if (!resolvedCreds) return;

      const credCtx = isLocal
        ? null
        : resolveWindowsDeployCredentialContext(db, req.tenantId!, asset, {
            overrideCredentialRefId: resolvedCreds.overrideCredentialRefId,
            ephemeralDomainCtx: resolvedCreds.ephemeralDomainCtx,
          });

      const tenantId = req.tenantId || 'tenant-default';
      const actId = startActivity(tenantId, {
        kind: 'restore-point',
        title: 'Pre-Patch Restore Point Check',
        targetLabel: asset.hostname,
        currentStep: suspendBitlocker
          ? 'Creating System Restore point & checking BitLocker'
          : 'Checking disk health & System Restore checkpoint',
        targetView: 'assets',
        totalCount: 1,
      });
      const stepId = addActivityStep(tenantId, actId, {
        label: `Probing ${asset.hostname}`,
        status: 'running',
      });

      let safetyCheck: Awaited<ReturnType<typeof createPrePatchRestorePoint>>;
      try {
        safetyCheck = await createPrePatchRestorePoint(asset, {
          isLocal,
          credCtx,
          suspendBitlocker: Boolean(suspendBitlocker),
        });
        const statusLabel = safetyCheck.restorePointStatus || (safetyCheck.safe ? 'Checked' : 'Blocked');
        const detail =
          safetyCheck.restorePointDetail ||
          safetyCheck.reason ||
          'Pre-patch safety & restore point check executed';
        updateActivityStep(tenantId, actId, stepId, {
          status: safetyCheck.safe ? 'completed' : 'warning',
          detail,
        });
        finishActivity(
          tenantId,
          actId,
          safetyCheck.safe ? 'completed' : 'warning',
          `${asset.hostname}: Restore point ${statusLabel}${safetyCheck.bitlockerSuspended ? ' · BitLocker suspended 1 reboot' : ''}`
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Restore point check failed.';
        updateActivityStep(tenantId, actId, stepId, { status: 'failed', detail: msg });
        finishActivity(tenantId, actId, 'failed', msg);
        throw err;
      }

      appendAudit(
        db,
        actor,
        'PRE_PATCH_RESTORE_POINT',
        'Asset',
        asset.id,
        asset.hostname,
        'Pre-patch check',
        safetyCheck.restorePointStatus || (safetyCheck.safe ? 'Checked' : 'Blocked'),
        safetyCheck.restorePointDetail || safetyCheck.reason || 'Pre-patch safety & restore point check executed'
      );
      persistDatabase();
      res.json({ safetyCheck });
    })
  );
}
