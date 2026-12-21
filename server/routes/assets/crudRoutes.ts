import type { Router } from 'express';
import type { Asset, AssetType } from '../../../shared/types.ts';
import { appendAudit, getDatabase, persistDatabase } from '../../engine/context.ts';
import { assessAllAssetsAgainstUpdates } from '../../feeds.ts';
import { applySavedAutoGroupRules } from '../../groupRules.ts';
import {
  type AuthedRequest,
  VALID_ASSET_TYPES,
  VALID_CRITICALITIES,
  VALID_ENVIRONMENTS,
  requireRole,
  upsertRingMember,
} from '../../middleware.ts';
import { buildPaginatedAssetsResult, buildSoftwareCountsByAsset } from '../../storage.ts';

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
    const body = req.body as Partial<Asset>;
    if (!body.hostname || !body.ipAddresses?.length || !body.assetType) {
      res.status(400).json({ error: 'hostname, ipAddresses, and assetType are required.' });
      return;
    }

    const isLoopbackTarget =
      body.connectionMethod === 'Local Host Agent' ||
      ['localhost', '127.0.0.1', '::1'].includes(body.hostname.trim().toLowerCase()) ||
      body.ipAddresses.some((ip) =>
        ['localhost', '127.0.0.1', '::1', '0.0.0.0'].includes(ip.trim().toLowerCase())
      );

    let validCredId: string | null = null;
    if (typeof body.credentialRefId === 'string' && body.credentialRefId.trim()) {
      const candidate = body.credentialRefId.trim();
      if (!db.credentialRefs.some((c) => c.id === candidate)) {
        res.status(400).json({ error: 'Selected vaulted credential profile was not found.' });
        return;
      }
      validCredId = candidate;
    }

    const newAsset: Asset = {
      id: `ast-${crypto.randomUUID().slice(0, 8)}`,
      hostname: body.hostname.trim(),
      ipAddresses: body.ipAddresses,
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
      ringId: body.ringId || 'ring-test',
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
      eolDate: body.eolDate ?? null,
      credentialRefId: validCredId,
    };

    db.assets.unshift(newAsset);
    applySavedAutoGroupRules(db.autoGroupRules ?? [], [newAsset], true);
    db.ringMembers.push({
      id: `rm-${crypto.randomUUID().slice(0, 8)}`,
      ringId: newAsset.ringId,
      assetId: newAsset.id,
      assignedBy: 'Manual',
      assignedAt: new Date().toISOString(),
    });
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
      const { rows } = req.body as {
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
          ringId: 'ring-test',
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
        upsertRingMember(db, asset.id, asset.ringId);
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
        | 'ringId'
        | 'maintenanceGroup'
        | 'assetType'
        | 'credentialRefId'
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
    if (patch.ringId !== undefined && !db.rings.some((r) => r.id === patch.ringId)) {
      res.status(400).json({ error: 'Invalid deployment ringId.' });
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
    if (patch.ringId) {
      asset.ringId = patch.ringId;
      upsertRingMember(db, asset.id, patch.ringId);
    }
    if (patch.credentialRefId !== undefined) {
      asset.credentialRefId = patch.credentialRefId ? patch.credentialRefId : null;
    }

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
        ringId,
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
        ringId?: string;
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
      if (ringId !== undefined && !db.rings.some((r) => r.id === ringId)) {
        res.status(400).json({ error: 'Invalid deployment ringId.' });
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
        if (ringId) {
          asset.ringId = ringId;
          upsertRingMember(db, asset.id, ringId);
        }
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
      db.ringMembers = db.ringMembers.filter((rm) => !idSet.has(rm.assetId));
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
}
