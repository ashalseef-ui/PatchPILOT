import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import type {
  ApprovalRequest,
  Asset,
  AssetUpdate,
  AssetUpdateStatus,
  DeploymentTarget,
  UpdateItem,
  UserAccount,
  UserRole,
} from './shared/types.ts';
import { isLocalHostAsset, resolveAdapterForAsset } from './server/adapters.ts';
import {
  appendAudit,
  applyConnectorJobResult,
  computeAlerts,
  computeDashboardSummary,
  determineApprovalRequirement,
  evaluatePromotionGate,
  getDatabase,
  hasRecentVerifiedBackup,
  persistDatabase,
  resetDatabase,
  rollbackDeployment,
  runDeploymentExecution,
  sanitizeForExport,
  validateMaintenanceWindowEligibility,
  verifyRebootedDeployment,
} from './server/engine.ts';
import { buildFullDatabaseExcelBuffer } from './server/exportExcel.ts';
import {
  assessAllAssetsAgainstUpdates,
  discoverLiveLocalHost,
  syncLiveVulnerabilityFeeds,
  upsertConnectorHostAsset,
  type HostTelemetryPayload,
} from './server/feeds.ts';
import {
  collectRequiredPatchesToRepo,
  computeFileSha256,
  deleteStagedPatchFile,
  downloadPatchFromVerifiedUrl,
  ensurePatchRepoDir,
  getRequiredPatchManifest,
  resolvePatchRepoDir,
  resolveSafeRepoFile,
  scanLocalPatchRepository,
  stagePatchBuffer,
} from './server/patchRepo.ts';
import {
  issueConnectorToken,
  signSessionToken,
  storeVaultSecret,
  verifyConnectorToken,
  verifySessionToken,
} from './server/vault.ts';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);

interface AuthedRequest extends Request {
  user?: UserAccount;
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required (missing Bearer session token).' });
    return;
  }
  const token = authHeader.slice(7).trim();
  const claims = verifySessionToken(token);
  if (!claims) {
    res.status(401).json({ error: 'Session token invalid or expired. Please sign in again.' });
    return;
  }
  const db = getDatabase();
  const user = db.users.find((u) => u.id === claims.userId && u.active);
  if (!user) {
    res.status(401).json({ error: 'Account inactive or not found.' });
    return;
  }
  req.user = user;
  next();
}

function requireRole(allowedRoles: UserRole[]) {
  return (req: AuthedRequest, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    if (req.user.role === 'Administrator' || allowedRoles.includes(req.user.role)) {
      next();
      return;
    }
    res.status(403).json({
      error: `Access denied for role "${req.user.role}". Required role: ${allowedRoles.join(' or ')}.`,
    });
  };
}

function requireWritableMode(_req: AuthedRequest, res: Response, next: NextFunction): void {
  const db = getDatabase();
  if (db.settings.readOnlyMode) {
    res.status(403).json({
      error:
        'Read-Only Inventory Mode is active. Scheduling, deployments, and device changes are disabled.',
    });
    return;
  }
  next();
}

function requireConnectorAuth(req: Request, res: Response, next: NextFunction): void {
  const token = req.headers['x-connector-token'];
  if (typeof token !== 'string') {
    res.status(401).json({ error: 'Missing X-Connector-Token header.' });
    return;
  }
  const claims = verifyConnectorToken(token);
  if (!claims) {
    res.status(401).json({ error: 'Connector token invalid or expired.' });
    return;
  }
  const headerId = req.headers['x-connector-id'];
  if (typeof headerId === 'string' && headerId !== claims.connectorId) {
    res.status(403).json({ error: 'Connector ID mismatch.' });
    return;
  }
  (req as Request & { connectorClaims?: { connectorId: string; site: string } }).connectorClaims =
    claims;
  next();
}

async function createServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '35mb' }));

  // =========================================================================
  // Auth & Session Endpoints (HMAC Bearer Token held in React memory)
  // =========================================================================
  app.get('/api/auth/personas', (_req, res) => {
    const db = getDatabase();
    res.json({
      users: db.users.map((u) => ({
        id: u.id,
        name: u.name,
        email: u.email,
        role: u.role,
        department: u.department,
        active: u.active,
      })),
    });
  });

  app.post('/api/auth/session', (req, res) => {
    const { userId, passcode } = req.body as { userId?: string; passcode?: string };
    const db = getDatabase();
    const user = db.users.find((u) => u.id === userId && u.active) ?? db.users[0];
    if (!user) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }

    const enforcePasswords = process.env.PATCHPILOT_ENFORCE_PASSWORDS === 'true';
    const configuredAdminPasscode = process.env.PATCHPILOT_ADMIN_PASSCODE;
    if (enforcePasswords && configuredAdminPasscode && user.role === 'Administrator') {
      if (!passcode || passcode !== configuredAdminPasscode) {
        res.status(401).json({ error: 'Invalid administrator passcode.' });
        return;
      }
    }

    const token = signSessionToken({
      userId: user.id,
      role: user.role,
      name: user.name,
      email: user.email,
    });

    appendAudit(
      db,
      user,
      'USER_SESSION_STARTED',
      'User',
      user.id,
      `${user.name} (${user.role})`,
      'Signed out',
      `Active session (${user.role})`,
      'User authenticated into PatchPilot console'
    );
    persistDatabase();

    res.json({ token, user });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
    res.json({ user: req.user });
  });

  // =========================================================================
  // Dashboard & Full Workspace Snapshot
  // =========================================================================
  app.get('/api/workspace', requireAuth, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const summary = computeDashboardSummary(db);
    res.json({
      summary,
      users: db.users,
      assets: db.assets,
      installedSoftware: db.installedSoftware,
      updates: db.updates,
      stagedPatches: db.stagedPatches ?? [],
      requiredPatchManifest: getRequiredPatchManifest(db),
      resolvedPatchRepoPath: (() => {
        try {
          return resolvePatchRepoDir(db.settings.localPatchRepoPath);
        } catch {
          return db.settings.localPatchRepoPath;
        }
      })(),
      assetUpdates: db.assetUpdates,
      rings: db.rings,
      ringMembers: db.ringMembers,
      maintenanceWindows: db.maintenanceWindows,
      deployments: db.deployments,
      deploymentTargets: db.deploymentTargets,
      approvals: db.approvals,
      exclusions: db.exclusions,
      connectors: db.connectors,
      jobs: db.jobs,
      jobEvents: db.jobEvents,
      configurationBackups: db.configurationBackups,
      auditLog: db.auditLog,
      credentialRefs: db.credentialRefs,
      savedFilters: db.savedFilters,
      settings: db.settings,
      alerts: computeAlerts(db),
      currentUser: req.user,
    });
  });

  app.get('/api/dashboard', requireAuth, (_req, res) => {
    const db = getDatabase();
    res.json(computeDashboardSummary(db));
  });

  // =========================================================================
  // Assets & Discovery
  // =========================================================================
  app.post(
    '/api/assets/discover-local',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { asset, softwareCount, created } = await discoverLiveLocalHost(db);
      const matchedPairs = assessAllAssetsAgainstUpdates(db);

      appendAudit(
        db,
        actor,
        'LOCAL_HOST_DISCOVERED',
        'Asset',
        asset.id,
        asset.hostname,
        created ? 'Not inventoried' : 'Prior host snapshot',
        `${asset.osOrFirmwareVersion} (${softwareCount} packages inventoried)`,
        'Live local host OS, network, and dpkg package discovery'
      );
      persistDatabase();

      res.status(created ? 201 : 200).json({
        asset,
        softwareCount,
        created,
        matchedPairs,
      });
    }
  );

  app.post(
    '/api/assets/discover',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assetIds } = (req.body || {}) as {
        assetIds?: string[];
      };

      const targets =
        assetIds && assetIds.length > 0
          ? db.assets.filter((a) => assetIds.includes(a.id))
          : db.assets;

      let discoveredCount = 0;
      let unreachableCount = 0;

      for (const asset of targets) {
        if (isLocalHostAsset(asset)) {
          await discoverLiveLocalHost(db, asset);
          discoveredCount++;
          continue;
        }
        const adapter = resolveAdapterForAsset(asset);
        const result = await adapter.discover(asset);
        asset.lastDiscoveryAt = result.timestamp;
        asset.lastScanAt = result.timestamp;
        if (result.reachable) {
          asset.lastCheckInAt = result.timestamp;
          asset.connectorHealth = 'Healthy';
          asset.discoveryError = null;
          discoveredCount++;
        } else {
          asset.connectorHealth = 'Unreachable';
          asset.discoveryError = result.error ?? 'Device unreachable during live TCP network probe';
          unreachableCount++;
        }
      }

      const matchedPairs = assessAllAssetsAgainstUpdates(db);

      appendAudit(
        db,
        actor,
        'DISCOVERY_SCAN_EXECUTED',
        'Discovery',
        'scan-batch',
        `${targets.length} infrastructure asset(s)`,
        'Prior scan state',
        `${discoveredCount} reachable, ${unreachableCount} unreachable`,
        'On-demand live host & TCP network probe scan'
      );
      persistDatabase();

      res.json({
        discoveredCount,
        unreachableCount,
        matchedPairs,
        timestamp: new Date().toISOString(),
      });
    }
  );

  app.post(
    '/api/assets',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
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

      const newAsset: Asset = {
        id: `ast-${crypto.randomUUID().slice(0, 8)}`,
        hostname: body.hostname.trim(),
        ipAddresses: body.ipAddresses,
        macAddress: body.macAddress || '00:00:00:00:00:00',
        serialNumber: body.serialNumber || `AST-${Date.now().toString().slice(-6)}`,
        assetType: body.assetType,
        manufacturer: body.manufacturer || 'Generic',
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
          body.connectorId || (isLoopbackTarget ? 'local-host' : db.connectors[0]?.id || 'direct-probe'),
        connectorHealth: 'Stale',
        discoveryError: 'Pending initial live connectivity probe',
        supportStatus: body.supportStatus || 'Supported',
        eolDate: body.eolDate ?? null,
        credentialRefId: null,
      };

      db.assets.unshift(newAsset);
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
    }
  );

  app.post(
    '/api/assets/import-csv',
    requireAuth,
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
          manufacturer?: string;
          model?: string;
        }>;
      };
      if (!Array.isArray(rows) || rows.length === 0) {
        res.status(400).json({ error: 'Provide at least one asset row to import.' });
        return;
      }

      const imported: Asset[] = [];
      for (const r of rows.slice(0, 100)) {
        if (!r.hostname || !r.ip) continue;
        const asset: Asset = {
          id: `ast-${crypto.randomUUID().slice(0, 8)}`,
          hostname: r.hostname.trim(),
          ipAddresses: [r.ip.trim()],
          macAddress: '00:00:00:00:00:00',
          serialNumber: `CSV-${crypto.randomUUID().slice(0, 6).toUpperCase()}`,
          assetType: r.assetType || 'Linux Server',
          manufacturer: r.manufacturer || 'Unknown',
          model: r.model || 'CSV Imported Device',
          osOrFirmwareVersion: r.osOrFirmwareVersion || 'Unscanned',
          site: r.site || 'Primary Site',
          department: r.department || 'IT Operations',
          owner: actor.name,
          environment: 'Production',
          criticality: 'Medium',
          ringId: 'ring-test',
          maintenanceGroup: 'MG-DEFAULT',
          lastDiscoveryAt: new Date().toISOString(),
          lastCheckInAt: null,
          lastScanAt: null,
          lastSuccessfulUpdateAt: null,
          connectionMethod: 'Manual / CSV',
          connectorId: db.connectors[0]?.id || 'local-host',
          connectorHealth: 'Stale',
          discoveryError: 'Imported via CSV — pending connectivity probe',
          supportStatus: 'Supported',
          eolDate: null,
          credentialRefId: null,
        };
        db.assets.unshift(asset);
        db.ringMembers.push({
          id: `rm-${crypto.randomUUID().slice(0, 8)}`,
          ringId: asset.ringId,
          assetId: asset.id,
          assignedBy: 'Manual',
          assignedAt: new Date().toISOString(),
        });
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

  app.patch(
    '/api/assets/:id',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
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
          | 'tags'
          | 'site'
          | 'department'
          | 'owner'
          | 'environment'
          | 'criticality'
          | 'ringId'
          | 'maintenanceGroup'
          | 'assetType'
        >
      >;
      const prev = `${asset.groupTag || 'Ungrouped'} | ${asset.site} | ${asset.department} | ${asset.criticality}`;
      if (typeof patch.groupTag === 'string') asset.groupTag = patch.groupTag.trim() || undefined;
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
      if (patch.ringId && db.rings.some((r) => r.id === patch.ringId)) {
        asset.ringId = patch.ringId;
        const rm = db.ringMembers.find((m) => m.assetId === asset.id);
        if (rm) {
          rm.ringId = patch.ringId;
          rm.assignedBy = 'Manual';
          rm.assignedAt = new Date().toISOString();
        }
      }

      appendAudit(
        db,
        actor,
        'ASSET_METADATA_UPDATED',
        'Asset',
        asset.id,
        asset.hostname,
        prev,
        `${asset.groupTag || 'Ungrouped'} | ${asset.site} | ${asset.department} | ${asset.criticality}`,
        'Asset inventory grouping/metadata updated (no device changes)'
      );
      persistDatabase();
      res.json({ asset });
    }
  );

  app.post(
    '/api/assets/bulk-update',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assetIds, groupTag, site, department, environment, criticality, ringId, addTag } = (
        req.body || {}
      ) as {
        assetIds?: string[];
        groupTag?: string;
        site?: string;
        department?: string;
        environment?: Asset['environment'];
        criticality?: Asset['criticality'];
        ringId?: string;
        addTag?: string;
      };
      if (!Array.isArray(assetIds) || assetIds.length === 0) {
        res.status(400).json({ error: 'Select at least one asset to update.' });
        return;
      }

      let updatedCount = 0;
      const cleanTag = typeof addTag === 'string' ? addTag.trim() : '';
      for (const id of assetIds) {
        const asset = db.assets.find((a) => a.id === id);
        if (!asset) continue;
        if (typeof groupTag === 'string') {
          asset.groupTag = groupTag.trim() || undefined;
        }
        if (typeof site === 'string' && site.trim()) asset.site = site.trim();
        if (typeof department === 'string' && department.trim()) asset.department = department.trim();
        if (environment) asset.environment = environment;
        if (criticality) asset.criticality = criticality;
        if (ringId && db.rings.some((r) => r.id === ringId)) {
          asset.ringId = ringId;
          const rm = db.ringMembers.find((m) => m.assetId === asset.id);
          if (rm) {
            rm.ringId = ringId;
            rm.assignedBy = 'Manual';
            rm.assignedAt = new Date().toISOString();
          }
        }
        if (cleanTag) {
          asset.tags = Array.from(new Set([...(asset.tags || []), cleanTag])).slice(0, 20);
        }
        updatedCount++;
      }

      appendAudit(
        db,
        actor,
        'ASSET_BULK_UPDATED',
        'AssetBatch',
        'bulk-update',
        `${updatedCount} asset(s)`,
        'Prior metadata',
        `group=${groupTag ?? '-'}, site=${site ?? '-'}, dept=${department ?? '-'}, tag=${cleanTag || '-'}`,
        'Bulk asset grouping and metadata organization'
      );
      persistDatabase();
      res.json({ updatedCount });
    }
  );

  app.post(
    '/api/assets/bulk-delete',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assetIds } = (req.body || {}) as { assetIds?: string[] };
      if (!Array.isArray(assetIds) || assetIds.length === 0) {
        res.status(400).json({ error: 'Select at least one asset to remove.' });
        return;
      }
      const idSet = new Set(assetIds);
      const before = db.assets.length;
      db.assets = db.assets.filter((a) => !idSet.has(a.id));
      const deletedCount = before - db.assets.length;
      db.installedSoftware = db.installedSoftware.filter((s) => !idSet.has(s.assetId));
      db.assetUpdates = db.assetUpdates.filter((au) => !idSet.has(au.assetId));
      db.ringMembers = db.ringMembers.filter((rm) => !idSet.has(rm.assetId));

      appendAudit(
        db,
        actor,
        'ASSET_BULK_REMOVED',
        'AssetBatch',
        'bulk-delete',
        `${deletedCount} asset(s)`,
        `${before} total assets`,
        `${db.assets.length} total assets`,
        'Removed selected assets from inventory catalog'
      );
      persistDatabase();
      res.json({ deletedCount });
    }
  );

  // =========================================================================
  // Updates Catalog, Live Feeds & Metadata Import
  // =========================================================================
  app.post(
    '/api/updates/sync-feeds',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const result = await syncLiveVulnerabilityFeeds(db);

      appendAudit(
        db,
        actor,
        'LIVE_FEEDS_SYNCED',
        'UpdateCatalog',
        'cisa-msrc',
        'CISA KEV & Microsoft MSRC Live Feeds',
        'Prior catalog',
        `+${result.importedCount} updates imported (${result.matchedPairs} asset assessments created)`,
        result.errors.length > 0
          ? `Synced with warnings: ${result.errors.join('; ')}`
          : 'Live HTTPS sync completed cleanly'
      );
      persistDatabase();
      res.json(result);
    }
  );

  app.post(
    '/api/updates/import',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const body = req.body as Partial<UpdateItem>;
      if (!body.externalId || !body.title || !body.updateType) {
        res.status(400).json({ error: 'externalId, title, and updateType are required.' });
        return;
      }

      const item: UpdateItem = {
        id: `upd-${crypto.randomUUID().slice(0, 8)}`,
        externalId: body.externalId.trim(),
        title: body.title.trim(),
        updateType: body.updateType,
        vendor: body.vendor || 'Manual Vendor',
        category: body.category || 'Imported Metadata',
        bulletinId: body.bulletinId || body.externalId.trim(),
        cves: Array.isArray(body.cves) ? body.cves : [],
        severity: body.severity || 'Important',
        cvssScore: Number(body.cvssScore ?? 7.0),
        knownExploited: Boolean(body.knownExploited),
        affectedProducts: body.affectedProducts ?? [body.vendor || body.title.trim()],
        targetVersion: body.targetVersion || '1.0.0',
        minRequiredVersion: body.minRequiredVersion ?? null,
        intermediateReleases: body.intermediateReleases ?? [],
        releaseDate: body.releaseDate || new Date().toISOString(),
        downloadSizeMb: Number(body.downloadSizeMb ?? 0),
        source: 'Manual Import',
        supersededBy: null,
        prerequisites: body.prerequisites ?? [],
        rebootRequired: Boolean(body.rebootRequired),
        serviceDisruption: Boolean(body.serviceDisruption),
        upgradePathNotes: body.upgradePathNotes || 'Imported manually; verify vendor release notes.',
        supportStatus: 'Supported',
        eolDate: null,
      };
      db.updates.unshift(item);
      assessAllAssetsAgainstUpdates(db);

      appendAudit(
        db,
        actor,
        'UPDATE_CATALOG_IMPORTED',
        'Update',
        item.id,
        `${item.externalId} — ${item.title}`,
        'None',
        `${item.severity} (${item.source})`,
        'Manual update catalog metadata import'
      );
      persistDatabase();
      res.status(201).json({ update: item });
    }
  );

  // =========================================================================
  // Central Local Patch Storage & Staging Repository
  // =========================================================================
  app.post(
    '/api/patch-repo/scan',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      try {
        const result = scanLocalPatchRepository(db);
        appendAudit(
          db,
          actor,
          'PATCH_REPO_SCANNED',
          'PatchRepository',
          'local-repo',
          result.repoPath,
          'Prior index',
          `${result.scannedCount} staged file(s), ${result.matchedCount} linked to updates`,
          'Operator scanned configured local patch storage directory'
        );
        persistDatabase();
        res.json({
          ...result,
          requiredPatchManifest: getRequiredPatchManifest(db),
        });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Failed to scan local patch repository.',
        });
      }
    }
  );

  app.post(
    '/api/patch-repo/collect',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { updateIds } = (req.body || {}) as { updateIds?: string[] };
      try {
        const result = await collectRequiredPatchesToRepo(db, updateIds);
        appendAudit(
          db,
          actor,
          'REQUIRED_PATCHES_COLLECTED',
          'PatchRepository',
          'local-repo',
          result.repoPath,
          'Pending collection',
          `${result.downloadedCount} downloaded, ${result.alreadyStagedCount} staged, ${result.awaitingManualIds.length} awaiting file`,
          'Collected required patch artifacts into central local storage'
        );
        persistDatabase();
        res.json({
          ...result,
          stagedPatches: db.stagedPatches ?? [],
          requiredPatchManifest: getRequiredPatchManifest(db),
        });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Failed to collect required patches.',
        });
      }
    }
  );

  app.post(
    '/api/patch-repo/stage-file',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { filename, contentBase64, updateId, expectedSha256 } = (req.body || {}) as {
        filename?: string;
        contentBase64?: string;
        updateId?: string | null;
        expectedSha256?: string;
      };
      if (!filename || !contentBase64) {
        res.status(400).json({ error: 'filename and contentBase64 are required.' });
        return;
      }
      try {
        const buffer = Buffer.from(contentBase64, 'base64');
        if (buffer.byteLength === 0 || buffer.byteLength > 25 * 1024 * 1024) {
          res.status(400).json({ error: 'File must be between 1 byte and 25 MB.' });
          return;
        }
        const staged = stagePatchBuffer(
          db,
          filename,
          buffer,
          updateId || null,
          'Uploaded',
          null,
          expectedSha256
        );
        appendAudit(
          db,
          actor,
          'PATCH_ARTIFACT_STAGED',
          'StagedPatchFile',
          staged.id,
          staged.filename,
          'None',
          `${staged.externalId} (SHA-256 ${staged.sha256.slice(0, 12)}...)`,
          'Staged verified patch artifact into local repository'
        );
        persistDatabase();
        res.status(201).json({ staged });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Failed to stage local patch file.',
        });
      }
    }
  );

  app.post(
    '/api/patch-repo/collect-url',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { url, updateId, filename, expectedSha256 } = (req.body || {}) as {
        url?: string;
        updateId?: string | null;
        filename?: string;
        expectedSha256?: string;
      };
      if (!url) {
        res.status(400).json({ error: 'HTTPS vendor download url is required.' });
        return;
      }
      try {
        const staged = await downloadPatchFromVerifiedUrl(
          db,
          url,
          updateId || null,
          filename,
          expectedSha256
        );
        appendAudit(
          db,
          actor,
          'PATCH_ARTIFACT_DOWNLOADED',
          'StagedPatchFile',
          staged.id,
          staged.filename,
          'Remote vendor URL',
          `${staged.externalId} (SHA-256 ${staged.sha256.slice(0, 12)}...)`,
          'Downloaded and SHA-256 verified central patch artifact into local storage'
        );
        persistDatabase();
        res.status(201).json({ staged });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Failed to download remote patch artifact.',
        });
      }
    }
  );

  app.delete(
    '/api/patch-repo/:id',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const removed = deleteStagedPatchFile(db, req.params.id);
      if (!removed) {
        res.status(404).json({ error: 'Staged patch artifact not found.' });
        return;
      }
      appendAudit(
        db,
        actor,
        'PATCH_ARTIFACT_REMOVED',
        'StagedPatchFile',
        removed.id,
        removed.filename,
        `SHA-256 ${removed.sha256.slice(0, 12)}...`,
        'Removed from local storage',
        'Operator cleaned up staged patch artifact'
      );
      persistDatabase();
      res.json({ ok: true, removed });
    }
  );

  app.get('/api/patch-repo/files/:filename', (req: Request, res: Response) => {
    // Allow either authenticated On-Premises Connector or authenticated console session
    const connToken = req.headers['x-connector-token'];
    const authHeader = req.headers.authorization;
    const db = getDatabase();

    let authorized = false;
    if (typeof connToken === 'string' && verifyConnectorToken(connToken)) {
      authorized = true;
    } else if (authHeader && authHeader.startsWith('Bearer ')) {
      const claims = verifySessionToken(authHeader.slice(7).trim());
      if (claims && db.users.some((u) => u.id === claims.userId && u.active)) {
        authorized = true;
      }
    }
    if (!authorized) {
      res.status(401).json({ error: 'Authentication required to fetch staged patch artifact.' });
      return;
    }

    try {
      const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath);
      const safePath = resolveSafeRepoFile(repoDir, String(req.params.filename || ''));
      if (!fs.existsSync(safePath)) {
        res.status(404).json({ error: 'Staged patch file not found in local repository.' });
        return;
      }
      const sha256 = computeFileSha256(safePath);
      res.setHeader('X-Patch-Sha256', sha256);
      res.sendFile(safePath);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Invalid staged patch request.',
      });
    }
  });

  // =========================================================================
  // Compliance Matrix & Exclusions
  // =========================================================================
  app.post(
    '/api/exclusions',
    requireAuth,
    requireRole(['Administrator', 'Operator', 'Approver']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assetId, updateId, reason, owner, expiresAt } = req.body as {
        assetId?: string;
        updateId?: string;
        reason?: string;
        owner?: string;
        expiresAt?: string;
      };
      if (!assetId || !updateId || !reason || !owner || !expiresAt) {
        res.status(400).json({
          error: 'assetId, updateId, reason, owner, and expiresAt are all required for exclusions.',
        });
        return;
      }

      const asset = db.assets.find((a) => a.id === assetId);
      const upd = db.updates.find((u) => u.id === updateId);
      if (!asset || !upd) {
        res.status(404).json({ error: 'Asset or Update not found.' });
        return;
      }

      const excId = `exc-${crypto.randomUUID().slice(0, 8)}`;
      const exclusion = {
        id: excId,
        assetId,
        updateId,
        reason: reason.trim(),
        owner: owner.trim(),
        approvedBy: `${actor.name} (${actor.role})`,
        createdAt: new Date().toISOString(),
        expiresAt,
        active: true,
      };
      db.exclusions.unshift(exclusion);

      let au: AssetUpdate | undefined = db.assetUpdates.find(
        (x) => x.assetId === assetId && x.updateId === updateId
      );
      const prevStatus: AssetUpdateStatus = au?.status ?? 'Not assessed';
      if (au) {
        au.status = 'Excluded';
        au.exclusionId = excId;
        au.evidence = `Excluded: ${reason.trim()} (expires ${expiresAt.slice(0, 10)})`;
        au.updatedAt = new Date().toISOString();
      } else {
        au = {
          id: `au-${crypto.randomUUID().slice(0, 8)}`,
          assetId,
          updateId,
          status: 'Excluded',
          evidence: `Excluded: ${reason.trim()}`,
          detectedVersion: asset.osOrFirmwareVersion,
          targetVersion: upd.targetVersion,
          assessedAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
          verifiedAt: null,
          exclusionId: excId,
        };
        db.assetUpdates.push(au);
      }

      appendAudit(
        db,
        actor,
        'EXCLUSION_CREATED',
        'Exclusion',
        excId,
        `${asset.hostname} / ${upd.externalId}`,
        prevStatus,
        `Excluded (until ${expiresAt.slice(0, 10)})`,
        reason.trim()
      );
      persistDatabase();

      res.status(201).json({ exclusion, assetUpdate: au });
    }
  );

  app.post(
    '/api/exclusions/:id/revoke',
    requireAuth,
    requireRole(['Administrator', 'Approver']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const exc = db.exclusions.find((e) => e.id === req.params.id);
      if (!exc) {
        res.status(404).json({ error: 'Exclusion not found.' });
        return;
      }
      exc.active = false;
      const au = db.assetUpdates.find((x) => x.exclusionId === exc.id);
      if (au) {
        au.status = 'Pending';
        au.exclusionId = null;
        au.evidence = 'Exclusion revoked; re-queued as Pending';
        au.updatedAt = new Date().toISOString();
      }
      appendAudit(
        db,
        actor,
        'EXCLUSION_REVOKED',
        'Exclusion',
        exc.id,
        `${exc.assetId} / ${exc.updateId}`,
        'Excluded',
        'Pending',
        'Exclusion manually revoked'
      );
      persistDatabase();
      res.json({ exclusion: exc });
    }
  );

  // =========================================================================
  // Rings & Promotion Gate Evaluation
  // =========================================================================
  app.get('/api/rings/promotion-check', requireAuth, (req, res) => {
    const db = getDatabase();
    const { updateId, fromRingId, toRingId } = req.query as {
      updateId?: string;
      fromRingId?: string;
      toRingId?: string;
    };
    if (!updateId || !fromRingId || !toRingId) {
      res.status(400).json({ error: 'updateId, fromRingId, and toRingId are required.' });
      return;
    }
    const report = evaluatePromotionGate(db, updateId, fromRingId, toRingId);
    res.json(report);
  });

  app.post(
    '/api/rings/assign',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assetIds, ringId } = req.body as { assetIds: string[]; ringId: string };
      const ring = db.rings.find((r) => r.id === ringId);
      if (!ring || !Array.isArray(assetIds) || assetIds.length === 0) {
        res.status(400).json({ error: 'Valid ringId and assetIds required.' });
        return;
      }
      for (const aid of assetIds) {
        const asset = db.assets.find((a) => a.id === aid);
        if (asset) {
          const prevRing = db.rings.find((r) => r.id === asset.ringId)?.name ?? asset.ringId;
          asset.ringId = ringId;
          const rm = db.ringMembers.find((m) => m.assetId === aid);
          if (rm) {
            rm.ringId = ringId;
            rm.assignedBy = 'Manual';
            rm.assignedAt = new Date().toISOString();
          }
          appendAudit(
            db,
            actor,
            'RING_ASSIGNMENT_UPDATED',
            'Asset',
            asset.id,
            asset.hostname,
            prevRing,
            ring.name,
            'Bulk ring reassignment'
          );
        }
      }
      persistDatabase();
      res.json({ updated: assetIds.length, ringName: ring.name });
    }
  );

  // =========================================================================
  // Configuration Backups (Network & Storage Pre-Change Gate)
  // =========================================================================
  app.post(
    '/api/backups/capture',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assetIds } = req.body as { assetIds: string[] };
      if (!Array.isArray(assetIds) || assetIds.length === 0) {
        res.status(400).json({ error: 'assetIds required.' });
        return;
      }
      const created = [];
      const errors: string[] = [];

      for (const aid of assetIds) {
        const asset = db.assets.find((a) => a.id === aid);
        if (!asset) continue;
        const adapter = resolveAdapterForAsset(asset);
        if (!adapter.captureBackup) {
          errors.push(`${asset.hostname}: adapter does not support config backup`);
          continue;
        }
        const bRes = await adapter.captureBackup(asset, actor.name);
        if (bRes.success && bRes.backup) {
          const rec = { id: `bak-${crypto.randomUUID().slice(0, 8)}`, ...bRes.backup };
          db.configurationBackups.unshift(rec);
          created.push(rec);
          appendAudit(
            db,
            actor,
            'CONFIG_BACKUP_CAPTURED',
            'Asset',
            asset.id,
            asset.hostname,
            'Missing / Aged',
            `Verified (${rec.id})`,
            'Pre-change configuration backup captured and SHA-256 verified'
          );
        } else {
          errors.push(bRes.error ?? `${asset.hostname}: backup failed`);
        }
      }
      persistDatabase();
      res.status(201).json({ created, errors });
    }
  );

  // =========================================================================
  // Maintenance Windows
  // =========================================================================
  app.post(
    '/api/maintenance-windows',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const body = req.body as Partial<(typeof db.maintenanceWindows)[number]>;
      if (!body.name || !body.assetGroup || !body.startTime || !body.endTime) {
        res.status(400).json({ error: 'name, assetGroup, startTime, and endTime are required.' });
        return;
      }
      const win = {
        id: `mw-${crypto.randomUUID().slice(0, 8)}`,
        name: body.name,
        assetGroup: body.assetGroup,
        recurrence: body.recurrence || 'Weekly',
        dayOfWeek: body.dayOfWeek || 'Sunday',
        startTime: body.startTime,
        endTime: body.endTime,
        nextRunAt: body.nextRunAt || new Date(Date.now() + 86400_000).toISOString(),
        timezone: body.timezone || 'America/New_York',
        blackoutDates: body.blackoutDates || [],
        maxConcurrentJobs: Number(body.maxConcurrentJobs ?? 5),
        preHealthChecks: body.preHealthChecks || ['Connector reachable', 'Disk space check'],
        postHealthChecks: body.postHealthChecks || ['Verification scan'],
        failureThresholdPercent: Number(body.failureThresholdPercent ?? 20),
        rebootCoordination: body.rebootCoordination || 'Staggered',
        sequencingStrategy: body.sequencingStrategy || 'Rolling',
        active: true,
      };
      db.maintenanceWindows.unshift(win);
      appendAudit(
        db,
        actor,
        'MAINTENANCE_WINDOW_CREATED',
        'MaintenanceWindow',
        win.id,
        win.name,
        'None',
        `${win.dayOfWeek} ${win.startTime}-${win.endTime} ${win.timezone}`,
        'Maintenance schedule configured'
      );
      persistDatabase();
      res.status(201).json({ maintenanceWindow: win });
    }
  );

  app.patch(
    '/api/maintenance-windows/:id',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const win = db.maintenanceWindows.find((m) => m.id === req.params.id);
      if (!win) {
        res.status(404).json({ error: 'Maintenance window not found.' });
        return;
      }
      const { active, blackoutDates, maxConcurrentJobs, sequencingStrategy } = req.body as {
        active?: boolean;
        blackoutDates?: string[];
        maxConcurrentJobs?: number;
        sequencingStrategy?: (typeof db.maintenanceWindows)[number]['sequencingStrategy'];
      };
      const prev = `active=${win.active}, blackouts=${win.blackoutDates.join(',') || 'none'}, maxConc=${win.maxConcurrentJobs}, seq=${win.sequencingStrategy}`;
      if (typeof active === 'boolean') win.active = active;
      if (Array.isArray(blackoutDates)) {
        win.blackoutDates = blackoutDates
          .map((d) => String(d).trim())
          .filter((d) => /^\d{4}-\d{2}-\d{2}$/.test(d));
      }
      if (typeof maxConcurrentJobs === 'number' && Number.isFinite(maxConcurrentJobs)) {
        win.maxConcurrentJobs = Math.max(1, Math.min(50, Math.round(maxConcurrentJobs)));
      }
      if (
        sequencingStrategy &&
        ['Parallel', 'Rolling', 'Redundant-Pair', 'Controller-Failover'].includes(
          sequencingStrategy
        )
      ) {
        win.sequencingStrategy = sequencingStrategy;
      }
      const nextState = `active=${win.active}, blackouts=${win.blackoutDates.join(',') || 'none'}, maxConc=${win.maxConcurrentJobs}, seq=${win.sequencingStrategy}`;
      appendAudit(
        db,
        actor,
        'MAINTENANCE_WINDOW_UPDATED',
        'MaintenanceWindow',
        win.id,
        win.name,
        prev,
        nextState,
        'Operator updated maintenance window controls'
      );
      persistDatabase();
      res.json({ maintenanceWindow: win });
    }
  );

  // =========================================================================
  // Deployments & Approvals (with Dual Approver & Self-Approval Block)
  // =========================================================================
  app.post(
    '/api/deployments',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const {
        name,
        updateId,
        ringId,
        targetAssetIds,
        maintenanceWindowId,
        outsideWindowOverride,
        overrideReason,
        rollbackPlan,
      } = req.body as {
        name?: string;
        updateId: string;
        ringId: string;
        targetAssetIds?: string[];
        maintenanceWindowId?: string | null;
        outsideWindowOverride?: boolean;
        overrideReason?: string;
        rollbackPlan?: string;
      };

      const update = db.updates.find((u) => u.id === updateId);
      const ring = db.rings.find((r) => r.id === ringId);
      if (!update || !ring) {
        res.status(400).json({ error: 'Valid updateId and ringId are required.' });
        return;
      }

      if (outsideWindowOverride) {
        if (actor.role !== 'Administrator') {
          res.status(403).json({
            error: 'Outside-window override requires Administrator permission.',
          });
          return;
        }
      }
      const effectiveOverrideReason = outsideWindowOverride
        ? overrideReason?.trim() || 'Administrator full-authority outside-window override'
        : null;

      const candidateAssets =
        targetAssetIds && targetAssetIds.length > 0
          ? db.assets.filter((a) => targetAssetIds.includes(a.id))
          : db.assets.filter((a) => {
              if (a.ringId !== ringId) return false;
              const au = db.assetUpdates.find((x) => x.assetId === a.id && x.updateId === updateId);
              return Boolean(au && au.status !== 'Not applicable' && au.status !== 'Excluded');
            });

      if (candidateAssets.length === 0) {
        res.status(400).json({ error: 'No applicable non-excluded target assets in selected ring.' });
        return;
      }

      // Check prerequisites & backups before allowing firmware deployment creation
      const isFirmware = update.updateType === 'Firmware';
      if (isFirmware && db.settings.requireBackupBeforeFirmware) {
        const missingBackups = candidateAssets.filter(
          (a) =>
            ['Network Switch', 'Firewall', 'Router', 'Storage Array'].includes(a.assetType) &&
            !hasRecentVerifiedBackup(db, a.id)
        );
        if (missingBackups.length > 0) {
          res.status(400).json({
            error: `Pre-change configuration backup required before scheduling firmware for: ${missingBackups
              .map((a) => a.hostname)
              .join(', ')}. Capture backups first.`,
          });
          return;
        }
      }

      // Check intermediate firmware prerequisites
      if (update.prerequisites.length > 0) {
        for (const asset of candidateAssets) {
          for (const preExtId of update.prerequisites) {
            const preUpd = db.updates.find((u) => u.externalId === preExtId);
            const preAu = preUpd
              ? db.assetUpdates.find((x) => x.assetId === asset.id && x.updateId === preUpd.id)
              : null;
            if (preAu && preAu.status !== 'Compliant') {
              res.status(400).json({
                error: `Prerequisite blocked: ${asset.hostname} must install ${preExtId} before ${update.externalId}.`,
              });
              return;
            }
          }
        }
      }

      const mw = maintenanceWindowId
        ? db.maintenanceWindows.find((m) => m.id === maintenanceWindowId)
        : null;
      if (maintenanceWindowId && !outsideWindowOverride && !mw) {
        res.status(404).json({ error: 'Selected maintenance window not found.' });
        return;
      }
      const winCheck = validateMaintenanceWindowEligibility(mw, Boolean(outsideWindowOverride));
      if (!winCheck.valid) {
        res.status(400).json({ error: winCheck.reason });
        return;
      }

      const { riskLevel, requiredApprovals } = determineApprovalRequirement(
        db,
        updateId,
        candidateAssets
      );

      const depId = `dep-${crypto.randomUUID().slice(0, 8)}`;

      const allLocal = candidateAssets.every((a) => isLocalHostAsset(a));
      const hasOnlineConn = candidateAssets.some((a) =>
        db.connectors.some((c) => c.id === a.connectorId && c.status === 'Online')
      );
      const adapterMode: 'Local Host Agent' | 'On-Premises Connector' | 'Direct Network Probe' = allLocal
        ? 'Local Host Agent'
        : hasOnlineConn
          ? 'On-Premises Connector'
          : 'Direct Network Probe';

      const depName = name?.trim() || `${update.externalId} → ${ring.name} Ring`;
      const deployment = {
        id: depId,
        name: depName,
        updateId,
        ringId,
        maintenanceWindowId: mw?.id ?? null,
        status: 'Queued' as const,
        requestedByUserId: actor.id,
        requestedByName: actor.name,
        outsideWindowOverride: Boolean(outsideWindowOverride),
        overrideReason: effectiveOverrideReason,
        requirePreBackup: isFirmware,
        adapterMode,
        createdAt: new Date().toISOString(),
        startedAt: null,
        completedAt: null,
        failureCount: 0,
        successCount: 0,
        pausedReason: `Awaiting ${requiredApprovals} approval(s) (${riskLevel})`,
        rollbackPlan:
          rollbackPlan?.trim() ||
          (isFirmware
            ? 'Revert bootvar to prior firmware image and restore verified running-config backup.'
            : 'Revert package version via OS package manager or restore VM snapshot.'),
        validationSummary: `${candidateAssets.length} target(s) in ${ring.name} ring via ${adapterMode}.`,
      };

      db.deployments.unshift(deployment);

      for (const asset of candidateAssets) {
        const latestBak = db.configurationBackups.find(
          (b) => b.assetId === asset.id && b.status === 'Verified'
        );
        const target: DeploymentTarget = {
          id: `dt-${crypto.randomUUID().slice(0, 8)}`,
          deploymentId: depId,
          assetId: asset.id,
          status: 'Queued',
          progressPercent: 0,
          preBackupId: latestBak?.id ?? null,
          attempts: 0,
          lastError: null,
          verifiedByScanAt: null,
        };
        db.deploymentTargets.push(target);

        const au = db.assetUpdates.find((x) => x.assetId === asset.id && x.updateId === updateId);
        if (au && au.status === 'Pending') {
          au.status = 'Scheduled';
          au.updatedAt = new Date().toISOString();
        }
      }

      const approval: ApprovalRequest = {
        id: `apr-${crypto.randomUUID().slice(0, 8)}`,
        deploymentId: depId,
        updateId,
        targetCount: candidateAssets.length,
        riskLevel,
        requiredApprovals,
        status: 'Pending',
        requestedByUserId: actor.id,
        requestedByName: actor.name,
        requestedAt: new Date().toISOString(),
        proposedTargetsSummary: candidateAssets.map((a) => a.hostname).join(', '),
        maintenanceWindowSummary: outsideWindowOverride
          ? `OUTSIDE-WINDOW OVERRIDE (${effectiveOverrideReason})`
          : mw
            ? `${mw.name} (${mw.dayOfWeek} ${mw.startTime}-${mw.endTime} ${mw.timezone})`
            : 'Immediate upon approval',
        rollbackPlan: deployment.rollbackPlan,
        validationResults: `Risk: ${riskLevel} · Requires ${requiredApprovals} independent approval(s) (or Administrator authorization) · Unreachable targets in batch: ${
          candidateAssets.filter((a) => a.connectorHealth !== 'Healthy').length
        }`,
        decisions: [],
      };
      db.approvals.unshift(approval);

      appendAudit(
        db,
        actor,
        outsideWindowOverride ? 'DEPLOYMENT_CREATED_OVERRIDE' : 'DEPLOYMENT_CREATED',
        'Deployment',
        depId,
        depName,
        'None',
        `Queued (${riskLevel}, ${requiredApprovals} approvals required)`,
        outsideWindowOverride ? effectiveOverrideReason! : `Scheduled for ${ring.name} ring`
      );
      persistDatabase();

      res.status(201).json({ deployment, approval });
    }
  );

  app.post(
    '/api/approvals/:id/decide',
    requireAuth,
    requireRole(['Administrator', 'Approver']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { decision, comment } = req.body as {
        decision: 'Approved' | 'Rejected';
        comment?: string;
      };
      const approval = db.approvals.find((a) => a.id === req.params.id);
      if (!approval) {
        res.status(404).json({ error: 'Approval request not found.' });
        return;
      }
      if (approval.status !== 'Pending') {
        res.status(400).json({ error: `Approval already finalized as ${approval.status}.` });
        return;
      }

      const isAdmin = actor.role === 'Administrator';

      // Segregation of duties applies to standard Approvers; Administrators hold full authority
      if (
        !isAdmin &&
        decision === 'Approved' &&
        approval.requestedByUserId === actor.id &&
        approval.riskLevel !== 'Standard'
      ) {
        res.status(403).json({
          error:
            'Segregation of duties enforced: The requester cannot approve their own high-risk or critical production deployment.',
        });
        return;
      }

      if (!isAdmin && approval.decisions.some((d) => d.approverUserId === actor.id)) {
        res.status(400).json({
          error:
            'You have already recorded a decision on this request. A second independent approver is required.',
        });
        return;
      }

      const prevState = `${approval.status} (${approval.decisions.length}/${approval.requiredApprovals})`;
      approval.decisions.push({
        approverUserId: actor.id,
        approverName: actor.name,
        approverRole: actor.role,
        decision,
        comment: comment?.trim() || `${decision} by ${actor.role}`,
        decidedAt: new Date().toISOString(),
      });

      const deployment = db.deployments.find((d) => d.id === approval.deploymentId);

      if (decision === 'Rejected') {
        approval.status = 'Rejected';
        if (deployment) {
          deployment.status = 'Cancelled';
          deployment.pausedReason = `Rejected by ${actor.name}: ${comment || 'No reason provided'}`;
          db.deploymentTargets
            .filter((t) => t.deploymentId === deployment.id)
            .forEach((t) => {
              if (t.status === 'Queued') t.status = 'Cancelled';
            });
        }
      } else {
        const approveCount = approval.decisions.filter((d) => d.decision === 'Approved').length;
        if (isAdmin || approveCount >= approval.requiredApprovals) {
          approval.status = 'Approved';
          if (deployment) {
            deployment.pausedReason = null;
            if (deployment.status === 'Paused') {
              deployment.status = 'Queued';
            }
            const targets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
            for (const t of targets) {
              const au = db.assetUpdates.find(
                (x) => x.assetId === t.assetId && x.updateId === deployment.updateId
              );
              if (au && (au.status === 'Pending' || au.status === 'Scheduled')) {
                au.status = 'Approved';
                au.updatedAt = new Date().toISOString();
              }
            }
          }
        }
      }

      appendAudit(
        db,
        actor,
        decision === 'Rejected' ? 'APPROVAL_REJECTED' : 'APPROVAL_RECORDED',
        'Approval',
        approval.id,
        deployment?.name || approval.id,
        prevState,
        `${approval.status} (${approval.decisions.length}/${approval.requiredApprovals})`,
        comment?.trim() || `${decision} via approval workflow`
      );
      persistDatabase();

      res.json({ approval, deployment });
    }
  );

  app.post(
    '/api/deployments/:id/execute',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      try {
        const result = await runDeploymentExecution(db, req.params.id, actor);
        res.json(result);
      } catch (err) {
        res.status(400).json({ error: err instanceof Error ? err.message : 'Execution failed' });
      }
    }
  );

  app.post(
    '/api/deployments/:id/cancel',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const deployment = db.deployments.find((d) => d.id === req.params.id);
      if (!deployment) {
        res.status(404).json({ error: 'Deployment not found.' });
        return;
      }
      const prevStatus = deployment.status;
      const nowCancel = new Date().toISOString();
      deployment.status = 'Cancelled';
      deployment.completedAt = nowCancel;
      deployment.pausedReason = `Cancelled by ${actor.name} without marking pending targets successful.`;

      // Non-negotiable: Cancel pending targets & queued jobs without falsely marking them successful!
      for (const j of db.jobs) {
        if (j.deploymentId === deployment.id && (j.state === 'Queued' || j.state === 'Running')) {
          j.state = 'Cancelled';
          j.updatedAt = nowCancel;
        }
      }
      for (const t of db.deploymentTargets.filter((x) => x.deploymentId === deployment.id)) {
        if (t.status === 'Queued' || t.status === 'Paused' || t.status === 'Installing') {
          t.status = 'Cancelled';
          t.lastError = 'Cancelled before verified completion';
          const au = db.assetUpdates.find(
            (x) => x.assetId === t.assetId && x.updateId === deployment.updateId
          );
          if (au && au.status === 'Scheduled') {
            au.status = 'Pending';
            au.updatedAt = nowCancel;
          }
        }
      }

      appendAudit(
        db,
        actor,
        'DEPLOYMENT_CANCELLED',
        'Deployment',
        deployment.id,
        deployment.name,
        prevStatus,
        'Cancelled',
        'Pending jobs cancelled without marking targets compliant'
      );
      persistDatabase();
      res.json({ deployment });
    }
  );

  app.post(
    '/api/deployments/:id/reboot-verify',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      try {
        const result = await verifyRebootedDeployment(db, req.params.id, actor);
        res.json(result);
      } catch (err) {
        res.status(400).json({ error: err instanceof Error ? err.message : 'Reboot verification failed' });
      }
    }
  );

  app.post(
    '/api/deployments/:id/rollback',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { reason } = (req.body || {}) as { reason?: string };
      try {
        const result = rollbackDeployment(db, req.params.id, actor, reason);
        res.json(result);
      } catch (err) {
        res.status(400).json({ error: err instanceof Error ? err.message : 'Rollback failed' });
      }
    }
  );

  app.post(
    '/api/alerts/:id/acknowledge',
    requireAuth,
    requireRole(['Administrator', 'Operator', 'Approver', 'Auditor']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const alertId = req.params.id;
      db.acknowledgedAlerts = db.acknowledgedAlerts ?? {};
      const now = new Date().toISOString();
      db.acknowledgedAlerts[alertId] = { by: `${actor.name} (${actor.role})`, at: now };
      appendAudit(
        db,
        actor,
        'ALERT_ACKNOWLEDGED',
        'Alert',
        alertId,
        alertId,
        'Unacknowledged',
        'Acknowledged',
        'Operational alert acknowledged in PatchPilot console'
      );
      persistDatabase();
      res.json({ ok: true, alerts: computeAlerts(db) });
    }
  );

  // =========================================================================
  // Reports & CSV Exports (logged to Audit Log!)
  // =========================================================================
  app.post(
    '/api/reports/export-csv',
    requireAuth,
    requireRole(['Administrator', 'Operator', 'Approver', 'Auditor', 'Read-only user']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { reportType, filters } = req.body as {
        reportType: string;
        filters?: Record<string, string>;
      };

      let headers: string[] = [];
      let rows: Array<Array<string | number>> = [];

      const filterSite = filters?.site && filters.site !== 'ALL' ? filters.site : null;
      const filterDept = filters?.department && filters.department !== 'ALL' ? filters.department : null;
      const filterType = filters?.assetType && filters.assetType !== 'ALL' ? filters.assetType : null;
      const filterSeverity = filters?.severity && filters.severity !== 'ALL' ? filters.severity : null;
      const filterUpdateType = filters?.updateType && filters.updateType !== 'ALL' ? filters.updateType : null;
      const filterRing = filters?.ringId && filters.ringId !== 'ALL' ? filters.ringId : null;
      const filterStatus = filters?.status && filters.status !== 'ALL' ? filters.status : null;
      const filterFrom = filters?.dateFrom ? new Date(filters.dateFrom).getTime() : null;
      const filterTo = filters?.dateTo ? new Date(`${filters.dateTo}T23:59:59Z`).getTime() : null;

      const matchesDateRange = (iso: string | null | undefined) => {
        if (!iso) return true;
        const ts = new Date(iso).getTime();
        if (filterFrom && ts < filterFrom) return false;
        if (filterTo && ts > filterTo) return false;
        return true;
      };

      const matchesAssetFilter = (a: Asset) => {
        if (filterSite && a.site !== filterSite) return false;
        if (filterDept && a.department !== filterDept) return false;
        if (filterType && a.assetType !== filterType) return false;
        if (filterRing && a.ringId !== filterRing) return false;
        return true;
      };

      if (reportType === 'missing-updates') {
        headers = ['Hostname', 'Site', 'Department', 'Asset Type', 'Ring', 'Update ID', 'Type', 'Severity', 'KEV', 'Status', 'Evidence'];
        for (const au of db.assetUpdates) {
          if (au.status === 'Compliant' || au.status === 'Not applicable') continue;
          const a = db.assets.find((x) => x.id === au.assetId);
          const u = db.updates.find((x) => x.id === au.updateId);
          if (!a || !u || !matchesAssetFilter(a)) continue;
          if (filterSeverity && u.severity !== filterSeverity) continue;
          if (filterUpdateType && u.updateType !== filterUpdateType) continue;
          if (filterStatus && au.status !== filterStatus) continue;
          if (!matchesDateRange(au.updatedAt)) continue;
          const ringName = db.rings.find((r) => r.id === a.ringId)?.name ?? a.ringId;
          rows.push([
            a.hostname,
            a.site,
            a.department,
            a.assetType,
            ringName,
            u.externalId,
            u.updateType,
            u.severity,
            u.knownExploited ? 'Yes' : 'No',
            au.status,
            au.evidence,
          ]);
        }
      } else if (reportType === 'failed-unreachable') {
        headers = ['Hostname', 'IP Address', 'Site', 'Asset Type', 'Health', 'Last Check-in', 'Discovery Error'];
        for (const a of db.assets) {
          if (!matchesAssetFilter(a)) continue;
          if (a.connectorHealth === 'Healthy') continue;
          rows.push([
            a.hostname,
            a.ipAddresses[0] || '',
            a.site,
            a.assetType,
            a.connectorHealth,
            a.lastCheckInAt || 'Never',
            a.discoveryError || 'Unhealthy connector',
          ]);
        }
      } else if (reportType === 'exclusions') {
        headers = ['Exclusion ID', 'Hostname', 'Update', 'Reason', 'Owner', 'Approved By', 'Expires At', 'Active'];
        for (const e of db.exclusions) {
          const a = db.assets.find((x) => x.id === e.assetId);
          const u = db.updates.find((x) => x.id === e.updateId);
          if (a && !matchesAssetFilter(a)) continue;
          rows.push([
            e.id,
            a?.hostname || e.assetId,
            u?.externalId || e.updateId,
            e.reason,
            e.owner,
            e.approvedBy,
            e.expiresAt.slice(0, 10),
            e.active ? 'Active' : 'Revoked',
          ]);
        }
      } else if (reportType === 'approvals') {
        headers = ['Approval ID', 'Deployment', 'Risk Level', 'Status', 'Requester', 'Decisions', 'Maintenance Window'];
        for (const ap of db.approvals) {
          const dep = db.deployments.find((d) => d.id === ap.deploymentId);
          rows.push([
            ap.id,
            dep?.name || ap.deploymentId,
            ap.riskLevel,
            ap.status,
            ap.requestedByName,
            ap.decisions.map((d) => `${d.approverName}:${d.decision}`).join(' | '),
            ap.maintenanceWindowSummary,
          ]);
        }
      } else if (reportType === 'eol-inventory') {
        headers = ['Hostname', 'Asset Type', 'Model', 'OS / Firmware', 'Site', 'Support Status', 'EOL Date'];
        for (const a of db.assets) {
          if (!matchesAssetFilter(a)) continue;
          if (a.supportStatus === 'Supported') continue;
          rows.push([
            a.hostname,
            a.assetType,
            a.model,
            a.osOrFirmwareVersion,
            a.site,
            a.supportStatus,
            a.eolDate || 'Unknown',
          ]);
        }
      } else if (reportType === 'deployments') {
        headers = ['Deployment ID', 'Name', 'Status', 'Mode', 'Verified Targets', 'Failed Targets', 'Requester', 'Summary'];
        for (const d of db.deployments) {
          rows.push([
            d.id,
            d.name,
            d.status,
            d.adapterMode,
            d.successCount,
            d.failureCount,
            d.requestedByName,
            d.pausedReason || d.validationSummary,
          ]);
        }
      } else {
        // compliance-summary default
        const summary = computeDashboardSummary(db);
        headers = ['Metric', 'Value', 'Context'];
        rows = [
          ['Organization', db.settings.orgName, 'PatchPilot Enterprise'],
          ['Total Assets', summary.totalAssets, `${summary.reachableAssets} reachable, ${summary.unreachableAssets} unreachable, ${summary.staleAssets} stale`],
          ['Overall Compliance %', `${summary.overallCompliancePercent}%`, `${summary.compliantPairs}/${summary.applicableNonExcludedPairs} verified pairs (excludes ${summary.excludedPairs} exclusions)`],
          ['Missing Critical Pairs', summary.missingCriticalCount, `${summary.missingKevCount} known-exploited`],
          ['EOL / Support Ending Soon', summary.eolAssets, 'Assets requiring lifecycle replacement'],
        ];
      }

      const csvLines = [
        headers.map(sanitizeForExport).join(','),
        ...rows.map((r) => r.map(sanitizeForExport).join(',')),
      ];
      const csvContent = csvLines.join('\n');

      appendAudit(
        db,
        actor,
        'REPORT_EXPORTED_CSV',
        'Report',
        reportType,
        `CSV Export: ${reportType}`,
        'N/A',
        `${rows.length} rows exported`,
        `Filters: ${JSON.stringify(filters || {})}`
      );
      persistDatabase();

      res.json({
        filename: `patchpilot-${reportType}-${new Date().toISOString().slice(0, 10)}.csv`,
        csv: csvContent,
        rowCount: rows.length,
      });
    }
  );

  // =========================================================================
  // On-Premises Connector Protocol Endpoints
  // =========================================================================
  app.post(
    '/api/connectors',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { name, site, hostname } = (req.body || {}) as {
        name?: string;
        site?: string;
        hostname?: string;
      };
      if (!name?.trim() || !site?.trim()) {
        res.status(400).json({ error: 'Connector name and site are required.' });
        return;
      }
      const connId = `conn-${crypto.randomUUID().slice(0, 8)}`;
      const { token, expiresAt } = issueConnectorToken(
        connId,
        site.trim(),
        db.settings.connectorTokenTtlMinutes
      );
      const connector = {
        id: connId,
        name: name.trim(),
        site: site.trim(),
        hostname: hostname?.trim() || `${site.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-')}-conn`,
        version: 'Pending connection',
        status: 'Offline' as const,
        authMode: 'Short-Lived Signed Token (HTTPS Outbound)',
        tokenExpiresAt: expiresAt,
        lastHeartbeatAt: new Date().toISOString(),
        capabilities: ['Local Host Agent', 'AD / WinRM', 'WMI / CIM', 'SNMPv3', 'SSH', 'Vendor REST API'],
        managedAssetCount: db.assets.filter((a) => a.site === site.trim()).length,
      };
      db.connectors.unshift(connector);

      appendAudit(
        db,
        actor,
        'CONNECTOR_REGISTERED',
        'Connector',
        connId,
        connector.name,
        'None',
        `Site ${connector.site} (awaiting outbound heartbeat)`,
        'Administrator registered new On-Premises Connector'
      );
      persistDatabase();
      res.status(201).json({ connector, token, expiresAt });
    }
  );

  app.post(
    '/api/connectors/:id/rotate-token',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const conn = db.connectors.find((c) => c.id === req.params.id);
      if (!conn) {
        res.status(404).json({ error: 'Connector not found.' });
        return;
      }
      const { token, expiresAt } = issueConnectorToken(
        conn.id,
        conn.site,
        db.settings.connectorTokenTtlMinutes
      );
      conn.tokenExpiresAt = expiresAt;
      appendAudit(
        db,
        actor,
        'CONNECTOR_TOKEN_ROTATED',
        'Connector',
        conn.id,
        conn.name,
        'Previous token',
        `New short-lived token (expires ${expiresAt})`,
        'Administrator rotated short-lived connector token'
      );
      persistDatabase();
      res.json({ connectorId: conn.id, token, expiresAt });
    }
  );

  app.get('/api/connector/agent.mjs', (_req, res) => {
    res.setHeader('Content-Type', 'text/javascript; charset=utf-8');
    res.setHeader('Content-Disposition', 'inline; filename="patchpilot-agent.mjs"');
    res.send(`#!/usr/bin/env node
// PatchPilot Standalone READ-ONLY Manual Inventory Scanner (Zero External Dependencies)
// Default mode runs a SINGLE manual hardware + software (registry & on-device) scan and exits.
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const args = Object.fromEntries(
  process.argv.slice(2).map((a) => {
    const idx = a.indexOf('=');
    return idx > 0 ? [a.slice(0, idx).replace(/^--/, ''), a.slice(idx + 1)] : [a.replace(/^--/, ''), 'true'];
  })
);

const CONTROL_PLANE_URL = (args.url || process.env.PATCHPILOT_URL || 'http://localhost:3000').replace(/\\/$/, '');
const CONNECTOR_ID = args.id || process.env.PATCHPILOT_CONNECTOR_ID || '';
const CONNECTOR_TOKEN = args.token || process.env.PATCHPILOT_CONNECTOR_TOKEN || '';

async function apiRequest(reqPath, method = 'GET', body) {
  const res = await fetch(\`\${CONTROL_PLANE_URL}\${reqPath}\`, {
    method,
    headers: {
      'Content-Type': 'application/json',
      'X-Connector-Token': CONNECTOR_TOKEN,
      'X-Connector-Id': CONNECTOR_ID,
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    throw new Error(\`Control plane \${method} \${reqPath} failed (\${res.status}): \${await res.text()}\`);
  }
  return res.json();
}

function readTrimmed(filePath) {
  try {
    if (!fs.existsSync(filePath)) return null;
    const raw = fs.readFileSync(filePath, 'utf8').trim();
    return raw.length > 0 ? raw : null;
  } catch {
    return null;
  }
}

async function detectOsDetails() {
  const platform = os.platform();
  if (platform === 'linux') {
    const raw = readTrimmed('/etc/os-release') || '';
    const map = {};
    for (const line of raw.split('\\n')) {
      const idx = line.indexOf('=');
      if (idx > 0) map[line.slice(0, idx).trim()] = line.slice(idx + 1).trim().replace(/^"(.*)"$/, '$1');
    }
    return {
      osName: map.PRETTY_NAME || map.NAME || os.type(),
      osVersion: map.VERSION_ID || os.release(),
      osBuild: map.BUILD_ID || map.VERSION_CODENAME || null,
      kernelVersion: os.release(),
    };
  }
  if (platform === 'win32') {
    try {
      const { stdout } = await execFileAsync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', '$os=Get-CimInstance Win32_OperatingSystem;$cv=Get-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";[PSCustomObject]@{Caption=$os.Caption;Version=$os.Version;Build=$os.BuildNumber;UBR=$cv.UBR}|ConvertTo-Json -Compress'],
        { timeout: 6000 }
      );
      const info = JSON.parse(stdout || '{}');
      const build = info.UBR ? \`\${info.Build}.\${info.UBR}\` : info.Build || null;
      return {
        osName: String(info.Caption || 'Windows'),
        osVersion: String(info.Version || os.release()),
        osBuild: build ? String(build) : null,
        kernelVersion: os.release(),
      };
    } catch {}
  }
  if (platform === 'darwin') {
    try {
      const { stdout } = await execFileAsync('sw_vers', [], { timeout: 3000 });
      const name = (stdout.match(/ProductName:\\s*(.+)/) || [])[1] || 'macOS';
      const ver = (stdout.match(/ProductVersion:\\s*(.+)/) || [])[1] || os.release();
      const build = (stdout.match(/BuildVersion:\\s*(.+)/) || [])[1] || null;
      return { osName: name.trim(), osVersion: ver.trim(), osBuild: build ? build.trim() : null, kernelVersion: os.release() };
    } catch {}
  }
  return { osName: os.type(), osVersion: os.release(), osBuild: null, kernelVersion: os.release() };
}

async function collectWindowsHardwareAndSoftware() {
  const psHw = '$cs=Get-CimInstance Win32_ComputerSystem;$bios=Get-CimInstance Win32_BIOS;$bb=Get-CimInstance Win32_BaseBoard;$disks=@(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3"|ForEach-Object{[PSCustomObject]@{device=$_.DeviceID;mount=$_.DeviceID;filesystem=[string]$_.FileSystem;totalGb=[math]::Round($_.Size/1GB,2);freeGb=[math]::Round($_.FreeSpace/1GB,2);usedGb=[math]::Round(($_.Size-$_.FreeSpace)/1GB,2)}});[PSCustomObject]@{manufacturer=$cs.Manufacturer;model=$cs.Model;biosVendor=$bios.Manufacturer;biosVersion=$bios.SMBIOSBIOSVersion;biosReleaseDate=[string]$bios.ReleaseDate;serial=$bios.SerialNumber;boardManufacturer=$bb.Manufacturer;boardProduct=$bb.Product;disks=$disks}|ConvertTo-Json -Compress -Depth 4';
  let hwExtra = {};
  try {
    const { stdout } = await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psHw], { timeout: 8000 });
    hwExtra = JSON.parse(stdout || '{}');
  } catch {}

  const psSw = '$items=@();$paths=@(@{P="HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*";L="Registry (HKLM 64-bit)"},@{P="HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*";L="Registry (HKLM 32-bit)"},@{P="HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*";L="Registry (HKCU User)"});foreach($r in $paths){Get-ItemProperty -Path $r.P -ErrorAction SilentlyContinue|Where-Object{$_.DisplayName}|ForEach-Object{$items+=[PSCustomObject]@{name=[string]$_.DisplayName;version=[string]$_.DisplayVersion;vendor=[string]$_.Publisher;installPath=[string]$_.InstallLocation;source=$r.L;sourceCategory="Registry"}}};Get-AppxPackage -ErrorAction SilentlyContinue|Select-Object -First 150|ForEach-Object{$items+=[PSCustomObject]@{name=[string]$_.Name;version=[string]$_.Version;vendor=[string]$_.Publisher;installPath=[string]$_.InstallLocation;architecture=[string]$_.Architecture;source="AppxPackage (On-Device)";sourceCategory="On-Device"}};Get-CimInstance Win32_QuickFixEngineering -ErrorAction SilentlyContinue|Select-Object -First 100|ForEach-Object{$items+=[PSCustomObject]@{name="Hotfix "+[string]$_.HotFixID;version=[string]$_.HotFixID;vendor="Microsoft";source="Win32_QuickFixEngineering";sourceCategory="On-Device"}};$items|ConvertTo-Json -Compress -Depth 3';
  let software = [];
  try {
    const { stdout } = await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psSw], { timeout: 15000, maxBuffer: 8 * 1024 * 1024 });
    const parsed = JSON.parse(stdout || '[]');
    software = (Array.isArray(parsed) ? parsed : [parsed]).filter((x) => x && x.name).slice(0, 600);
  } catch {}
  return { hwExtra, software };
}

async function collectPosixSoftware() {
  const items = [];
  const platform = os.platform();
  if (platform === 'linux') {
    try {
      const { stdout } = await execFileAsync('dpkg-query', ['-W', '-f=\${Package}\\t\${Version}\\t\${Architecture}\\t\${Installed-Size}\\t\${Maintainer}\\n'], { timeout: 6000, maxBuffer: 8 * 1024 * 1024 });
      for (const l of stdout.split('\\n').filter(Boolean)) {
        const [name, version, architecture, sizeKb, vendor] = l.split('\\t');
        items.push({
          name,
          version,
          architecture: architecture || undefined,
          sizeMb: Number(sizeKb) > 0 ? Number((Number(sizeKb) / 1024).toFixed(2)) : undefined,
          vendor: (vendor || 'Linux Distro').replace(/<[^>]+>/g, '').trim(),
          source: 'dpkg-query',
          sourceCategory: 'Package Manager',
        });
      }
    } catch {}
    if (items.length === 0) {
      try {
        const { stdout } = await execFileAsync('rpm', ['-qa', '--qf', '%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{VENDOR}\\n'], { timeout: 6000, maxBuffer: 8 * 1024 * 1024 });
        for (const l of stdout.split('\\n').filter(Boolean)) {
          const [name, version, architecture, vendor] = l.split('\\t');
          items.push({ name, version, architecture, vendor: vendor || 'RPM', source: 'rpm', sourceCategory: 'Package Manager' });
        }
      } catch {}
    }
  } else if (platform === 'darwin') {
    try {
      const apps = fs.readdirSync('/Applications').filter((f) => f.endsWith('.app'));
      for (const app of apps.slice(0, 150)) {
        const plist = path.join('/Applications', app, 'Contents', 'Info.plist');
        if (!fs.existsSync(plist)) continue;
        try {
          const { stdout } = await execFileAsync('defaults', ['read', plist, 'CFBundleShortVersionString'], { timeout: 2000 });
          items.push({ name: app.replace(/\\.app$/, ''), version: stdout.trim(), vendor: 'macOS App', installPath: path.join('/Applications', app), source: '/Applications Info.plist', sourceCategory: 'On-Device' });
        } catch {}
      }
    } catch {}
  }
  const probes = [
    ['node', ['--version'], 'Node.js'],
    ['python3', ['--version'], 'Python 3'],
    ['git', ['--version'], 'Git'],
    ['openssl', ['version'], 'OpenSSL'],
    ['curl', ['--version'], 'curl'],
    ['docker', ['--version'], 'Docker CLI'],
  ];
  for (const [bin, bArgs, label] of probes) {
    try {
      const { stdout, stderr } = await execFileAsync(bin, bArgs, { timeout: 2500 });
      const first = (stdout || stderr || '').trim().split('\\n')[0];
      if (first) items.unshift({ name: label, version: first.slice(0, 80), vendor: 'On-Device Runtime', source: \`On-Device CLI (\${bin})\`, sourceCategory: 'On-Device' });
    } catch {}
  }
  return items.slice(0, 600);
}

async function collectDisksPosix() {
  try {
    const { stdout } = await execFileAsync('df', ['-P', '-k'], { timeout: 4000 });
    return stdout.split('\\n').slice(1).map((l) => l.trim().split(/\\s+/)).filter((p) => p.length >= 6 && Number(p[1]) > 0 && p[0] !== 'tmpfs').slice(0, 16).map((p) => ({
      device: p[0],
      mount: p[5],
      filesystem: 'POSIX',
      totalGb: Number((Number(p[1]) / (1024 * 1024)).toFixed(2)),
      usedGb: Number((Number(p[2]) / (1024 * 1024)).toFixed(2)),
      freeGb: Number((Number(p[3]) / (1024 * 1024)).toFixed(2)),
    }));
  } catch {
    return [];
  }
}

async function collectTelemetry() {
  const nets = os.networkInterfaces();
  const ips = [];
  const networkInterfaces = [];
  let mac = '00:00:00:00:00:00';
  for (const [name, entries] of Object.entries(nets)) {
    for (const e of entries || []) {
      networkInterfaces.push({ name, ip: e.address, mac: e.mac || '00:00:00:00:00:00', family: e.family, internal: e.internal });
      if (e.family === 'IPv4' && !e.internal) {
        ips.push(e.address);
        if (e.mac && e.mac !== '00:00:00:00:00:00') mac = e.mac;
      }
    }
  }
  if (ips.length === 0) ips.push('127.0.0.1');
  const cpus = os.cpus();
  const ramTotalMb = Math.round(os.totalmem() / (1024 * 1024));
  const ramTotalGb = Number((os.totalmem() / 1024 ** 3).toFixed(2));
  const platform = os.platform();
  const osInfo = await detectOsDetails();

  let packages = [];
  let hwExtra = {};
  let disks = [];
  if (platform === 'win32') {
    const win = await collectWindowsHardwareAndSoftware();
    packages = win.software;
    hwExtra = win.hwExtra || {};
    disks = Array.isArray(hwExtra.disks) ? hwExtra.disks : [];
  } else {
    packages = await collectPosixSoftware();
    disks = await collectDisksPosix();
  }

  return {
    hostname: os.hostname(),
    ipAddresses: ips,
    macAddress: mac,
    serialNumber: hwExtra.serial || readTrimmed('/sys/class/dmi/id/product_serial') || undefined,
    assetType: platform === 'win32' ? 'Windows Desktop' : 'Linux Server',
    manufacturer: hwExtra.manufacturer || readTrimmed('/sys/class/dmi/id/sys_vendor') || (cpus[0]?.model?.includes('AMD') ? 'AMD' : cpus[0]?.model?.includes('Intel') ? 'Intel' : platform),
    model: hwExtra.model || readTrimmed('/sys/class/dmi/id/product_name') || \`\${cpus[0]?.model?.trim() || os.arch()} · \${ramTotalGb} GB RAM\`,
    osOrFirmwareVersion: \`\${osInfo.osName} \${osInfo.osVersion}\${osInfo.osBuild ? \` (Build \${osInfo.osBuild})\` : ''}\`,
    hardware: {
      cpuModel: cpus[0]?.model?.trim() || os.arch(),
      cpuCores: cpus.length,
      cpuThreads: cpus.length,
      cpuSpeedMhz: cpus[0]?.speed || 0,
      architecture: os.arch(),
      ramTotalMb,
      ramTotalGb,
      disks,
      networkInterfaces,
      biosVendor: hwExtra.biosVendor || readTrimmed('/sys/class/dmi/id/bios_vendor') || null,
      biosVersion: hwExtra.biosVersion || readTrimmed('/sys/class/dmi/id/bios_version') || null,
      biosReleaseDate: hwExtra.biosReleaseDate || readTrimmed('/sys/class/dmi/id/bios_date') || null,
      boardManufacturer: hwExtra.boardManufacturer || readTrimmed('/sys/class/dmi/id/board_vendor') || null,
      boardProduct: hwExtra.boardProduct || readTrimmed('/sys/class/dmi/id/board_name') || null,
      systemUuid: readTrimmed('/sys/class/dmi/id/product_uuid') || null,
      osName: osInfo.osName,
      osVersion: osInfo.osVersion,
      osBuild: osInfo.osBuild,
      kernelVersion: osInfo.kernelVersion,
      uptimeHours: Number((os.uptime() / 3600).toFixed(1)),
      platform,
      virtualization: null,
      collectedAt: new Date().toISOString(),
      collectionSources: platform === 'win32' ? ['Windows Registry (HKLM/HKCU)', 'AppxPackage', 'Win32_QFE', 'CIM Hardware'] : ['Package Manager', 'On-Device CLI Probes', 'OS/DMI'],
    },
    packages,
  };
}

async function runManualReadOnlyScan() {
  const hostTelemetry = await collectTelemetry();
  await apiRequest('/api/connector/heartbeat', 'POST', {
    connectorId: CONNECTOR_ID,
    version: '3.0.0-readonly',
    capabilities: ['Manual Read-Only Scan', 'Hardware Inventory', 'Registry + On-Device Software'],
    timestamp: new Date().toISOString(),
    hostTelemetry,
  });
  console.log(\`Manual read-only scan uploaded for \${hostTelemetry.hostname}: \${hostTelemetry.packages.length} software entries, \${hostTelemetry.hardware.ramTotalGb} GB RAM, \${hostTelemetry.hardware.cpuCores} CPU threads.\`);
}

if (!CONNECTOR_ID || !CONNECTOR_TOKEN) {
  console.error('Set PATCHPILOT_CONNECTOR_ID and PATCHPILOT_CONNECTOR_TOKEN (or pass --id=... --token=...).');
  process.exit(1);
}
console.log(\`PatchPilot Read-Only Manual Scanner (\${CONNECTOR_ID}) -> \${CONTROL_PLANE_URL}\`);
runManualReadOnlyScan().catch((e) => {
  console.error('Scan error:', e.message);
  process.exit(1);
});
`);
  });

  app.post('/api/connector/heartbeat', requireConnectorAuth, (req, res) => {
    const db = getDatabase();
    const claims = (req as Request & { connectorClaims: { connectorId: string } }).connectorClaims;
    const conn = db.connectors.find((c) => c.id === claims.connectorId);
    if (!conn) {
      res.status(404).json({ error: 'Connector not registered.' });
      return;
    }
    const { version, capabilities, hostTelemetry } = (req.body || {}) as {
      version?: unknown;
      capabilities?: unknown;
      hostTelemetry?: HostTelemetryPayload;
    };
    if (typeof version === 'string' && version.trim().length > 0 && version.trim().length <= 32) {
      conn.version = version.trim();
    }
    if (Array.isArray(capabilities)) {
      const cleaned = capabilities
        .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
        .map((item) => item.trim().slice(0, 48))
        .slice(0, 10);
      if (cleaned.length > 0) {
        conn.capabilities = cleaned;
      }
    }
    if (hostTelemetry && typeof hostTelemetry.hostname === 'string' && hostTelemetry.hostname.trim()) {
      upsertConnectorHostAsset(db, conn.id, conn.site, hostTelemetry);
      assessAllAssetsAgainstUpdates(db);
    }
    conn.status = 'Online';
    conn.lastHeartbeatAt = new Date().toISOString();
    conn.managedAssetCount = db.assets.filter((a) => a.connectorId === conn.id).length;
    persistDatabase();
    res.json({ ok: true, serverTime: conn.lastHeartbeatAt, managedAssetCount: conn.managedAssetCount });
  });

  app.get('/api/connector/jobs', requireConnectorAuth, (req, res) => {
    const db = getDatabase();
    const claims = (req as Request & { connectorClaims: { connectorId: string } }).connectorClaims;
    const jobs = db.jobs.filter((j) => j.connectorId === claims.connectorId && j.state === 'Queued');
    res.json({ jobs });
  });

  app.post('/api/connector/jobs/:jobId/result', requireConnectorAuth, (req, res) => {
    const db = getDatabase();
    const claims = (req as Request & { connectorClaims: { connectorId: string } }).connectorClaims;
    const job = db.jobs.find((j) => j.id === req.params.jobId && j.connectorId === claims.connectorId);
    if (!job) {
      res.status(404).json({ error: 'Job not found for connector.' });
      return;
    }
    if (job.state === 'Completed' || job.state === 'Failed' || job.state === 'Cancelled') {
      res.status(409).json({ error: `Job already finalized as ${job.state}; replay rejected.` });
      return;
    }

    const { status, completedAt, summary, signature } = (req.body || {}) as {
      status?: string;
      completedAt?: string;
      summary?: string;
      signature?: string;
    };
    if (status !== 'Completed' && status !== 'Failed') {
      res.status(400).json({ error: 'status must be "Completed" or "Failed".' });
      return;
    }
    if (typeof signature !== 'string' || !/^[a-f0-9]{64}$/i.test(signature) || !completedAt || !summary) {
      res.status(401).json({ error: 'Invalid or missing connector payload HMAC signature.' });
      return;
    }

    const connectorToken = String(req.headers['x-connector-token'] || '');
    const canonical = JSON.stringify({
      jobId: job.id,
      connectorId: claims.connectorId,
      status,
      completedAt,
      summary,
    });
    const expectedSig = crypto
      .createHmac('sha256', connectorToken)
      .update(canonical)
      .digest('hex');
    const sigBuf = Buffer.from(signature.toLowerCase(), 'utf8');
    const expBuf = Buffer.from(expectedSig.toLowerCase(), 'utf8');
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      res.status(401).json({ error: 'Connector payload HMAC signature verification failed.' });
      return;
    }

    applyConnectorJobResult(db, job, status, summary);
    persistDatabase();
    res.json({ ok: true });
  });

  // =========================================================================
  // Settings, Credentials, RBAC Users & Saved Filters
  // =========================================================================
  app.put(
    '/api/settings',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const patch = (req.body || {}) as Partial<typeof db.settings>;
      if (typeof patch.localPatchRepoPath === 'string') {
        try {
          resolvePatchRepoDir(patch.localPatchRepoPath);
        } catch (err) {
          res.status(400).json({
            error: err instanceof Error ? err.message : 'Invalid local patch storage path.',
          });
          return;
        }
      }
      const prev = JSON.stringify(db.settings);
      db.settings = { ...db.settings, ...patch };
      if (typeof patch.localPatchRepoPath === 'string') {
        try {
          scanLocalPatchRepository(db);
        } catch {
          // Directory will be initialized on first scan/collection
        }
      }
      appendAudit(
        db,
        actor,
        'GOVERNANCE_SETTINGS_UPDATED',
        'Settings',
        'global',
        'Governance Policy',
        prev,
        JSON.stringify(db.settings),
        'Administrator updated governance settings'
      );
      persistDatabase();
      res.json({ settings: db.settings });
    }
  );

  app.get(
    '/api/admin/export-all-excel',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { buffer, filename, sheetCount } = buildFullDatabaseExcelBuffer(
        db,
        `${actor.name} (${actor.email})`
      );
      appendAudit(
        db,
        actor,
        'DATABASE_FULL_EXCEL_EXPORTED',
        'Database',
        'global',
        filename,
        `${db.assets.length} assets, ${db.installedSoftware.length} software`,
        `${sheetCount} worksheets (${buffer.byteLength} bytes)`,
        'Administrator exported full database Excel backup'
      );
      persistDatabase();
      res.setHeader(
        'Content-Type',
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
      );
      res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
      res.setHeader('X-Export-Filename', filename);
      res.setHeader('X-Export-Sheets', String(sheetCount));
      res.send(buffer);
    }
  );

  app.post(
    '/api/admin/clear-all',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const actor = req.user!;
      const body = (req.body || {}) as { confirmText?: string; exportVerified?: boolean };
      if (body.confirmText !== 'CLEAR ALL') {
        res.status(400).json({ error: 'Confirmation phrase must equal "CLEAR ALL".' });
        return;
      }
      if (!body.exportVerified) {
        res.status(400).json({
          error: 'Full Excel export must complete before clearing the database.',
        });
        return;
      }
      resetDatabase(actor);
      res.json({
        ok: true,
        clearedAt: new Date().toISOString(),
        preservedAdminId: actor.id,
      });
    }
  );

  app.post(
    '/api/users',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { name, email, role, department } = (req.body || {}) as Partial<UserAccount>;
      if (!name?.trim() || !email?.trim() || !role) {
        res.status(400).json({ error: 'name, email, and role are required.' });
        return;
      }
      if (db.users.some((u) => u.email.toLowerCase() === email.trim().toLowerCase())) {
        res.status(409).json({ error: 'An account with this email already exists.' });
        return;
      }
      const user: UserAccount = {
        id: `usr-${crypto.randomUUID().slice(0, 8)}`,
        name: name.trim(),
        email: email.trim().toLowerCase(),
        role,
        department: department?.trim() || 'Operations',
        active: true,
      };
      db.users.push(user);
      appendAudit(
        db,
        actor,
        'USER_CREATED',
        'User',
        user.id,
        `${user.name} (${user.role})`,
        'None',
        `${user.email} (${user.role})`,
        'Administrator provisioned authorized console account'
      );
      persistDatabase();
      res.status(201).json({ user });
    }
  );

  app.patch(
    '/api/users/:id',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const target = db.users.find((u) => u.id === req.params.id);
      if (!target) {
        res.status(404).json({ error: 'User not found.' });
        return;
      }
      const { active, role } = (req.body || {}) as { active?: boolean; role?: UserRole };
      if (active === false && target.role === 'Administrator') {
        const activeAdmins = db.users.filter((u) => u.active && u.role === 'Administrator').length;
        if (activeAdmins <= 1) {
          res.status(400).json({ error: 'Cannot deactivate the last active Administrator account.' });
          return;
        }
      }
      const prev = `${target.role}, active=${target.active}`;
      if (typeof active === 'boolean') target.active = active;
      if (role) target.role = role;
      appendAudit(
        db,
        actor,
        'USER_UPDATED',
        'User',
        target.id,
        target.name,
        prev,
        `${target.role}, active=${target.active}`,
        'Administrator updated user role/status'
      );
      persistDatabase();
      res.json({ user: target });
    }
  );

  app.post(
    '/api/credentials',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { name, protocol, scope, secretMaterial } = req.body as {
        name: string;
        protocol: (typeof db.credentialRefs)[number]['protocol'];
        scope: string;
        secretMaterial: string;
      };
      if (!name || !protocol || !secretMaterial) {
        res.status(400).json({ error: 'name, protocol, and secretMaterial are required.' });
        return;
      }
      const vaultKeyId = `vault-${crypto.randomUUID().slice(0, 8)}`;
      storeVaultSecret(vaultKeyId, secretMaterial);
      const ref = {
        id: `cred-${crypto.randomUUID().slice(0, 8)}`,
        name: name.trim(),
        protocol,
        scope: scope?.trim() || 'Assigned Site Assets',
        rotatedAt: new Date().toISOString(),
        vaultKeyId,
      };
      db.credentialRefs.unshift(ref);
      appendAudit(
        db,
        actor,
        'CREDENTIAL_REF_CREATED',
        'CredentialRef',
        ref.id,
        ref.name,
        'None',
        `${ref.protocol} (${ref.vaultKeyId})`,
        'Encrypted credential reference stored in server-side vault'
      );
      persistDatabase();
      res.status(201).json({ credentialRef: ref });
    }
  );

  app.post('/api/saved-filters', requireAuth, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const { view, name, criteria } = req.body as {
      view: string;
      name: string;
      criteria: Record<string, string>;
    };
    if (!view || !name) {
      res.status(400).json({ error: 'view and name are required.' });
      return;
    }
    const sf = {
      id: `sf-${crypto.randomUUID().slice(0, 8)}`,
      view,
      name: name.trim(),
      criteria: criteria || {},
    };
    db.savedFilters.unshift(sf);
    persistDatabase();
    res.status(201).json({ savedFilter: sf });
  });

  // =========================================================================
  // Vite Dev Middleware or Static Production Build
  // =========================================================================
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`PatchPilot control plane listening on http://0.0.0.0:${PORT}`);
  });
}

createServer().catch((err) => {
  console.error('Failed to start PatchPilot server:', err);
  process.exit(1);
});
