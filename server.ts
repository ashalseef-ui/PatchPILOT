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
import { resolveAdapterForAsset } from './server/adapters.ts';
import {
  appendAudit,
  computeAlerts,
  computeDashboardSummary,
  determineApprovalRequirement,
  evaluatePromotionGate,
  getDatabase,
  hasRecentVerifiedBackup,
  persistDatabase,
  resetDatabaseToSeed,
  rollbackDeployment,
  runDeploymentExecution,
  sanitizeForExport,
  validateMaintenanceWindowEligibility,
  verifyRebootedDeployment,
} from './server/engine.ts';
import {
  initDefaultVaultEntries,
  issueConnectorToken,
  signSessionToken,
  storeVaultSecret,
  verifyConnectorToken,
  verifySessionToken,
} from './server/vault.ts';

dotenv.config();
initDefaultVaultEntries();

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
    if (!allowedRoles.includes(req.user.role)) {
      res.status(403).json({
        error: `Access denied for role "${req.user.role}". Required role: ${allowedRoles.join(' or ')}.`,
      });
      return;
    }
    next();
  };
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
  app.use(express.json({ limit: '2mb' }));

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
    '/api/assets/discover',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assetIds, scenario } = req.body as {
        assetIds?: string[];
        scenario?: 'default' | 'acceptance-bundle';
      };

      const targets =
        assetIds && assetIds.length > 0
          ? db.assets.filter((a) => assetIds.includes(a.id))
          : db.assets;

      let discoveredCount = 0;
      let unreachableCount = 0;

      for (const asset of targets) {
        const adapter = resolveAdapterForAsset(asset);
        const result = await adapter.discover(asset);
        asset.lastDiscoveryAt = result.timestamp;
        asset.lastScanAt = result.timestamp;
        if (result.reachable) {
          asset.lastCheckInAt = result.timestamp;
          asset.discoveryError = null;
          discoveredCount++;
        } else {
          asset.discoveryError = result.error ?? 'Device unreachable during simulated discovery';
          unreachableCount++;
        }
      }

      const label =
        scenario === 'acceptance-bundle'
          ? 'Windows Server, Desktop, Switch & Storage Discovery'
          : `${targets.length} infrastructure assets`;

      appendAudit(
        db,
        actor,
        'DISCOVERY_SCAN_EXECUTED',
        'Discovery',
        'scan-batch',
        label,
        'Prior scan state',
        `${discoveredCount} reachable, ${unreachableCount} unreachable (Simulated)`,
        'On-demand simulated adapter discovery scan'
      );
      persistDatabase();

      res.json({
        discoveredCount,
        unreachableCount,
        isSimulated: true,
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

      const newAsset: Asset = {
        id: `ast-${crypto.randomUUID().slice(0, 8)}`,
        hostname: body.hostname.trim(),
        ipAddresses: body.ipAddresses,
        macAddress: body.macAddress || '00:00:00:00:00:00',
        serialNumber: body.serialNumber || `MAN-${Date.now().toString().slice(-6)}`,
        assetType: body.assetType,
        manufacturer: body.manufacturer || 'Generic',
        model: body.model || 'Manual Entry',
        osOrFirmwareVersion: body.osOrFirmwareVersion || 'Unknown',
        site: body.site || 'HQ-NYC',
        department: body.department || 'Infrastructure',
        owner: body.owner || actor.name,
        environment: body.environment || 'Production',
        criticality: body.criticality || 'Medium',
        ringId: body.ringId || 'ring-test',
        maintenanceGroup: body.maintenanceGroup || 'MG-PROD-SERVERS-SUN',
        lastDiscoveryAt: new Date().toISOString(),
        lastCheckInAt: null,
        lastScanAt: null,
        lastSuccessfulUpdateAt: null,
        connectionMethod: body.connectionMethod || 'Manual / CSV',
        connectorId: body.connectorId || 'conn-nyc',
        connectorHealth: 'Stale', // Honest: manual entry has not been scanned yet!
        discoveryError: 'Pending initial assessment scan',
        supportStatus: body.supportStatus || 'Supported',
        eolDate: body.eolDate ?? null,
        credentialRefId: null,
        isSimulated: true,
      };

      db.assets.unshift(newAsset);
      db.ringMembers.push({
        id: `rm-${crypto.randomUUID().slice(0, 8)}`,
        ringId: newAsset.ringId,
        assetId: newAsset.id,
        assignedBy: 'Manual',
        assignedAt: new Date().toISOString(),
      });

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
          assetType: r.assetType || 'Windows Server',
          manufacturer: r.manufacturer || 'Unknown',
          model: r.model || 'CSV Imported Device',
          osOrFirmwareVersion: r.osOrFirmwareVersion || 'Unscanned',
          site: r.site || 'HQ-NYC',
          department: r.department || 'IT Operations',
          owner: actor.name,
          environment: 'Production',
          criticality: 'Medium',
          ringId: 'ring-test',
          maintenanceGroup: 'MG-PROD-SERVERS-SUN',
          lastDiscoveryAt: new Date().toISOString(),
          lastCheckInAt: null,
          lastScanAt: null,
          lastSuccessfulUpdateAt: null,
          connectionMethod: 'Manual / CSV',
          connectorId: 'conn-nyc',
          connectorHealth: 'Stale',
          discoveryError: 'Imported via CSV — not yet scanned by connector',
          supportStatus: 'Supported',
          eolDate: null,
          credentialRefId: null,
          isSimulated: true,
        };
        db.assets.unshift(asset);
        imported.push(asset);
      }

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

  // =========================================================================
  // Updates Catalog & Metadata Import
  // =========================================================================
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
        affectedProducts: body.affectedProducts ?? ['Manual Selection'],
        targetVersion: body.targetVersion || '1.0.0',
        minRequiredVersion: body.minRequiredVersion ?? null,
        intermediateReleases: body.intermediateReleases ?? [],
        releaseDate: body.releaseDate || new Date().toISOString(),
        downloadSizeMb: Number(body.downloadSizeMb ?? 50),
        source: 'Manual Import',
        isSampleData: true,
        supersededBy: null,
        prerequisites: body.prerequisites ?? [],
        rebootRequired: Boolean(body.rebootRequired),
        serviceDisruption: Boolean(body.serviceDisruption),
        upgradePathNotes: body.upgradePathNotes || 'Imported manually; verify vendor release notes.',
        supportStatus: 'Supported',
        eolDate: null,
      };
      db.updates.unshift(item);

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
          const cfgPair = db.assetUpdates.find(
            (au) => au.assetId === asset.id && au.updateId === 'upd-net-cfg-backup'
          );
          if (cfgPair) {
            cfgPair.status = 'Compliant';
            cfgPair.verifiedAt = rec.createdAt;
            cfgPair.evidence = `[Simulated] Verified SHA-256 config backup (${rec.checksumSha256.slice(0, 12)}...)`;
            cfgPair.updatedAt = rec.createdAt;
          }
          appendAudit(
            db,
            actor,
            'CONFIG_BACKUP_CAPTURED',
            'Asset',
            asset.id,
            asset.hostname,
            'Missing / Aged',
            `Verified (${rec.id})`,
            'Pre-change configuration backup captured via simulated adapter'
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
        if (actor.role !== 'Administrator' && !overrideReason) {
          res.status(403).json({
            error: 'Outside-window override requires Administrator permission and a documented reason.',
          });
          return;
        }
        if (!overrideReason || overrideReason.trim().length < 8) {
          res.status(400).json({
            error: 'An explicit audit reason (min 8 chars) is required for outside-window override.',
          });
          return;
        }
      }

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
        overrideReason: overrideReason?.trim() || null,
        requirePreBackup: isFirmware,
        adapterMode: 'Simulated' as const,
        isSimulated: true,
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
            : 'Uninstall update package via Windows Update Agent or restore VM snapshot.'),
        validationSummary: `${candidateAssets.length} target(s) in ${ring.name} ring; simulated adapter pre-checks passed.`,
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
          isSimulated: true,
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
          ? `OUTSIDE-WINDOW OVERRIDE (${overrideReason})`
          : mw
            ? `${mw.name} (${mw.dayOfWeek} ${mw.startTime}-${mw.endTime} ${mw.timezone})`
            : 'Immediate upon approval',
        rollbackPlan: deployment.rollbackPlan,
        validationResults: `Risk: ${riskLevel} · Requires ${requiredApprovals} independent approval(s) · Unreachable targets in batch: ${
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
        outsideWindowOverride ? overrideReason!.trim() : `Scheduled for ${ring.name} ring`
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

      // Non-negotiable rule: Requester CANNOT approve their own high-risk / critical deployment!
      if (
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

      if (approval.decisions.some((d) => d.approverUserId === actor.id)) {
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
        if (approveCount >= approval.requiredApprovals) {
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
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { simulateFailureAssetId } = (req.body || {}) as {
        simulateFailureAssetId?: string;
      };
      try {
        const result = await runDeploymentExecution(db, req.params.id, actor, {
          simulateFailureAssetId,
        });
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
      // Token returned once on rotation for operator provisioning; never stored in db JSON!
      res.json({ connectorId: conn.id, token, expiresAt });
    }
  );

  app.post('/api/connector/heartbeat', requireConnectorAuth, (req, res) => {
    const db = getDatabase();
    const claims = (req as Request & { connectorClaims: { connectorId: string } }).connectorClaims;
    const conn = db.connectors.find((c) => c.id === claims.connectorId);
    if (!conn) {
      res.status(404).json({ error: 'Connector not registered.' });
      return;
    }
    const { version, capabilities } = (req.body || {}) as {
      version?: unknown;
      capabilities?: unknown;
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
    conn.status = 'Online';
    conn.lastHeartbeatAt = new Date().toISOString();
    persistDatabase();
    res.json({ ok: true, serverTime: conn.lastHeartbeatAt });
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

    const { status, isSimulated, completedAt, summary, signature } = (req.body || {}) as {
      status?: string;
      isSimulated?: boolean;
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
      isSimulated: Boolean(isSimulated),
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

    job.state = status;
    job.updatedAt = new Date().toISOString();
    db.jobEvents.unshift({
      id: `je-${crypto.randomUUID().slice(0, 8)}`,
      jobId: job.id,
      deploymentId: job.deploymentId,
      assetId: null,
      timestamp: job.updatedAt,
      level: status === 'Completed' ? 'INFO' : 'ERROR',
      message: `${summary} [hmac:verified]`,
      isSimulated: Boolean(isSimulated ?? true),
    });
    persistDatabase();
    res.json({ ok: true });
  });

  // =========================================================================
  // Settings, Credentials & Saved Filters
  // =========================================================================
  app.put(
    '/api/settings',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const prev = JSON.stringify(db.settings);
      db.settings = { ...db.settings, ...req.body };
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
      // Secret material encrypted in server-side AES-256-GCM vault; never stored in db JSON or returned!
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

  app.post(
    '/api/demo/reset',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = resetDatabaseToSeed();
      appendAudit(
        db,
        req.user!,
        'DEMO_DATASET_RESET',
        'System',
        'seed',
        '60-Asset Enterprise Dataset',
        'Modified state',
        'Fresh seed restored',
        'Administrator reset demonstration dataset'
      );
      persistDatabase();
      res.json({ ok: true });
    }
  );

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
