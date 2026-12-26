import crypto from 'node:crypto';
import { Router } from 'express';
import { rankVulnerabilitiesByRisk } from '../../shared/risk.ts';
import { getDatabase, persistDatabase } from '../engine/context.ts';
import {
  computeAlerts,
  computeDashboardSummary,
} from '../engine/reporting.ts';
import { type AuthedRequest, requireAuth, requireRole } from '../security/middleware.ts';
import {
  getPatchRepoHealth,
  getRequiredPatchManifest,
  resolvePatchRepoDir,
} from '../patch-repo/index.ts';
import {
  buildSoftwareCountsByAsset,
  computeTenantUsage,
  getCurrentTenant,
  getStorageHealth,
  sanitizeUserForClient,
} from '../storage/index.ts';
import { getProtocolDefinition } from '../../shared/credentials.ts';
import {
  enrichAuditEvent,
  filterAuditEvents,
  getActivitySnapshot,
  requestStopActivity,
  requestStopAllActive,
} from '../logging-audit/index.ts';
import { hasVaultSecret } from '../security/vault.ts';

export { filterAuditEvents };

export function createWorkspaceRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  router.get('/activity', (req: AuthedRequest, res) => {
    res.json(getActivitySnapshot(req.tenantId!));
  });

  router.post(
    '/activity/stop-all',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const stoppedCount = requestStopAllActive(req.tenantId!);
      res.json({ ok: true, stoppedCount });
    }
  );

  router.post(
    '/activity/:id/stop',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const taskId = String(req.params.id || '').trim();
      if (!taskId) {
        res.status(400).json({ error: 'Activity task id is required.' });
        return;
      }
      const outcome = requestStopActivity(req.tenantId!, taskId);
      if (!outcome.found) {
        res.status(404).json({ error: outcome.message });
        return;
      }
      res.json({
        ok: true,
        alreadyFinished: Boolean(outcome.alreadyFinished),
        status: outcome.status,
        message: outcome.message,
      });
    }
  );

  router.get('/workspace', (req: AuthedRequest, res) => {
    const tenantId = req.tenantId!;
    const tenant = getCurrentTenant();
    const db = getDatabase();
    const summary = computeDashboardSummary(db);
    const softwareCountsByAsset = buildSoftwareCountsByAsset(db.installedSoftware);
    const includeFullSoftware = req.query.lite !== 'true';
    const auditLimit = Math.min(500, Math.max(50, Number(req.query.auditLimit) || 200));

    res.json({
      summary,
      tenant,
      usage: computeTenantUsage(tenantId),
      storageHealth: getStorageHealth(tenantId),
      users: db.users.map((u) => sanitizeUserForClient(u, tenantId)),
      assets: db.assets,
      installedSoftware: includeFullSoftware ? db.installedSoftware : [],
      softwareCountsByAsset,
      totalSoftwareCount: db.installedSoftware.length,
      updates: db.updates,
      stagedPatches: db.stagedPatches ?? [],
      customUpdateSources: db.customUpdateSources ?? [],
      requiredPatchManifest: getRequiredPatchManifest(db),
      resolvedPatchRepoPath: (() => {
        try {
          return resolvePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
        } catch {
          return db.settings.localPatchRepoPath;
        }
      })(),
      patchRepoHealth: getPatchRepoHealth(db.settings.localPatchRepoPath, tenantId),
      assetUpdates: db.assetUpdates,
      maintenanceWindows: db.maintenanceWindows,
      deployments: db.deployments,
      deploymentTargets: db.deploymentTargets,
      approvals: db.approvals,
      exclusions: db.exclusions,
      connectors: db.connectors,
      jobs: db.jobs,
      jobEvents: db.jobEvents,
      configurationBackups: db.configurationBackups,
      auditLog: db.auditLog.slice(0, auditLimit).map(enrichAuditEvent),
      totalAuditCount: db.auditLog.length,
      credentialRefs: db.credentialRefs.map((cr) => {
        const def = getProtocolDefinition(cr.protocol);
        return {
          ...cr,
          category: cr.category || def.category,
          authType: cr.authType || def.authType,
          port: cr.port ?? (cr.useTls && def.tlsPort ? def.tlsPort : def.defaultPort),
          useTls: cr.useTls ?? def.defaultTls,
          rotationIntervalDays: cr.rotationIntervalDays ?? 90,
          secretPresent: hasVaultSecret(cr.vaultKeyId, tenantId),
        };
      }),
      savedFilters: db.savedFilters,
      settings: db.settings,
      alerts: computeAlerts(db),
      autoGroupRules: db.autoGroupRules ?? [],
      lastAutoGroupUndo: db.lastAutoGroupUndo ?? null,
      discoveryProfiles: db.discoveryProfiles ?? [],
      domainScanJobSummaries: (db.domainScanJobs ?? [])
        .slice(0, 20)
        .map(({ result: _r, ...meta }) => meta),
      uninstallJobs: db.uninstallJobs ?? [],
      quarantinedPatches: db.quarantinedPatches ?? [],
      wizardProgress: db.wizardProgress ?? null,
      currentUser: sanitizeUserForClient(req.user!, tenantId),
    });
  });

  router.get('/dashboard', (_req, res) => {
    const db = getDatabase();
    res.json(computeDashboardSummary(db));
  });

  router.get('/risk/prioritization', (_req: AuthedRequest, res) => {
    const db = getDatabase();
    const ranked = rankVulnerabilitiesByRisk({
      assets: db.assets,
      updates: db.updates,
      assetUpdates: db.assetUpdates,
      stagedPatches: db.stagedPatches ?? [],
      staleHours: db.settings.staleAssetHours || 72,
      riskSlaDays: db.settings.riskSlaDays,
    });
    res.json(ranked);
  });

function sanitizeSavedFilterCriteria(raw: unknown): Record<string, string> {
  const cleanCriteria: Record<string, string> = {};
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return cleanCriteria;
  }
  let count = 0;
  for (const [k, v] of Object.entries(raw)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    const key = k.trim().slice(0, 64);
    if (!key || key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    if (typeof v === 'string') {
      Object.defineProperty(cleanCriteria, key, {
        value: v.slice(0, 200),
        enumerable: true,
        writable: true,
        configurable: true,
      });
      count++;
      if (count >= 25) break;
    }
  }
  return cleanCriteria;
}

  router.post(
    '/saved-filters',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const { view, name, criteria } = (req.body || {}) as {
        view?: unknown;
        name?: unknown;
        criteria?: Record<string, string>;
      };
      if (typeof view !== 'string' || !view.trim() || typeof name !== 'string' || !name.trim()) {
        res.status(400).json({ error: 'view and name are required.' });
        return;
      }
      const cleanCriteria = sanitizeSavedFilterCriteria(criteria);
      const sf = {
        id: `sf-${crypto.randomUUID().slice(0, 8)}`,
        view: view.trim().slice(0, 64),
        name: name.trim().slice(0, 80),
        criteria: cleanCriteria,
      };
      db.savedFilters.unshift(sf);
      persistDatabase();
      res.status(201).json({ savedFilter: sf });
    }
  );

  router.patch(
    '/saved-filters/:id',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const sf = db.savedFilters.find((f) => f.id === req.params.id);
      if (!sf) {
        res.status(404).json({ error: 'Saved filter not found.' });
        return;
      }
      const { name, criteria } = (req.body || {}) as {
        name?: string;
        criteria?: Record<string, string>;
      };
      if (name?.trim()) sf.name = name.trim().slice(0, 80);
      if (criteria && typeof criteria === 'object' && !Array.isArray(criteria)) {
        sf.criteria = sanitizeSavedFilterCriteria(criteria);
      }
      persistDatabase();
      res.json({ savedFilter: sf });
    }
  );

  router.delete(
    '/saved-filters/:id',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const before = db.savedFilters.length;
      db.savedFilters = db.savedFilters.filter((f) => f.id !== req.params.id);
      if (db.savedFilters.length === before) {
        res.status(404).json({ error: 'Saved filter not found.' });
        return;
      }
      persistDatabase();
      res.json({ ok: true });
    }
  );

  return router;
}
