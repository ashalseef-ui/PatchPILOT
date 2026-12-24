import crypto from 'node:crypto';
import { Router } from 'express';
import { rankVulnerabilitiesByRisk } from '../../shared/risk.ts';
import { appendAudit, getDatabase, persistDatabase } from '../engine/context.ts';
import { sweepExpiredExclusions } from '../engine/exclusions.ts';
import {
  computeAlerts,
  computeDashboardSummary,
  sanitizeForExport,
} from '../engine/reporting.ts';
import { syncPendingUpdatesToCatalog } from '../feeds.ts';
import { type AuthedRequest, requireAuth, requireRole } from '../security/middleware.ts';
import {
  getPatchRepoHealth,
  getRequiredPatchManifest,
  resolvePatchRepoDir,
} from '../patchRepo.ts';
import {
  buildSoftwareCountsByAsset,
  computeTenantUsage,
  getCurrentTenant,
  getStorageHealth,
  sanitizeUserForClient,
} from '../storage.ts';
import { getProtocolDefinition } from '../../shared/credentials.ts';
import type { AuditEvent } from '../../shared/types.ts';
import {
  getActivitySnapshot,
  requestStopActivity,
  requestStopAllActive,
} from '../services/activityTracker.ts';
import { hasVaultSecret } from '../security/vault.ts';

export function filterAuditEvents(
  auditLog: AuditEvent[],
  query: {
    search?: string;
    action?: string;
    dateFrom?: string;
    dateTo?: string;
  }
): AuditEvent[] {
  const q = String(query.search || '').trim().toLowerCase();
  const action = String(query.action || 'ALL');
  const dateFrom = String(query.dateFrom || '').trim();
  const dateTo = String(query.dateTo || '').trim();
  const fromTs = dateFrom
    ? new Date(/^\d{4}-\d{2}-\d{2}$/.test(dateFrom) ? `${dateFrom}T00:00:00.000Z` : dateFrom).getTime()
    : null;
  const toTs = dateTo
    ? new Date(/^\d{4}-\d{2}-\d{2}$/.test(dateTo) ? `${dateTo}T23:59:59.999Z` : dateTo).getTime()
    : null;

  return auditLog.filter((e) => {
    if (action !== 'ALL' && e.action !== action) return false;
    const ts = new Date(e.timestamp).getTime();
    if (fromTs && Number.isFinite(fromTs) && ts < fromTs) return false;
    if (toTs && Number.isFinite(toTs) && ts > toTs) return false;
    if (
      q &&
      !e.actorName.toLowerCase().includes(q) &&
      !e.targetLabel.toLowerCase().includes(q) &&
      !e.action.toLowerCase().includes(q) &&
      !e.reason.toLowerCase().includes(q) &&
      !e.correlationId.toLowerCase().includes(q)
    ) {
      return false;
    }
    return true;
  });
}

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
    const syncedUpdates = syncPendingUpdatesToCatalog(db);
    const expiredExclusions = sweepExpiredExclusions(db);
    if (syncedUpdates > 0 || expiredExclusions > 0) {
      persistDatabase();
    }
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
      auditLog: db.auditLog.slice(0, auditLimit),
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

  router.get('/audit', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const filtered = filterAuditEvents(db.auditLog, {
      search: String(req.query.search || ''),
      action: String(req.query.action || 'ALL'),
      dateFrom: String(req.query.dateFrom || ''),
      dateTo: String(req.query.dateTo || ''),
    });
    const pageSize = Math.min(200, Math.max(1, Number(req.query.pageSize) || 25));
    const total = filtered.length;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const page = Math.min(totalPages, Math.max(1, Number(req.query.page) || 1));
    res.json({
      items: filtered.slice((page - 1) * pageSize, page * pageSize),
      pagination: { page, pageSize, total, totalPages },
    });
  });

  router.get('/audit/export-csv', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const action = String(req.query.action || 'ALL');
    const dateFrom = String(req.query.dateFrom || '').trim();
    const dateTo = String(req.query.dateTo || '').trim();
    const filtered = filterAuditEvents(db.auditLog, {
      search: String(req.query.search || ''),
      action,
      dateFrom,
      dateTo,
    });

    const header = [
      'Timestamp',
      'Actor',
      'Role',
      'Action',
      'TargetType',
      'TargetLabel',
      'PreviousValue',
      'NewValue',
      'Reason',
      'CorrelationId',
    ].join(',');
    const lines = filtered.map((e) =>
      [
        e.timestamp,
        e.actorName,
        e.actorRole,
        e.action,
        e.targetType,
        e.targetLabel,
        e.previousValue,
        e.newValue,
        e.reason,
        e.correlationId,
      ]
        .map(sanitizeForExport)
        .join(',')
    );
    const csv = [header, ...lines].join('\r\n');
    const filename = `patchpilot-audit-log-${new Date().toISOString().slice(0, 10)}.csv`;

    appendAudit(
      db,
      actor,
      'AUDIT_LOG_EXPORTED',
      'AuditLog',
      'audit',
      filename,
      `${filtered.length} matching event(s)`,
      'Sanitized CSV exported',
      `Exported filtered audit log (${action}${dateFrom ? `, from ${dateFrom}` : ''}${dateTo ? `, to ${dateTo}` : ''})`
    );
    persistDatabase();

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.send(csv);
  });

  router.post('/audit/archive', requireRole(['Administrator']), (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const rawDays = Number((req.body as { retentionDays?: number })?.retentionDays);
    const retentionDays =
      Number.isFinite(rawDays) && rawDays >= 1 && rawDays <= 3650
        ? Math.floor(rawDays)
        : db.settings.auditRetentionDays || 365;
    const cutoff = Date.now() - retentionDays * 86400_000;
    const before = db.auditLog.length;
    const kept = db.auditLog.filter((e) => new Date(e.timestamp).getTime() >= cutoff);
    const archivedCount = before - kept.length;
    db.auditLog = kept;
    db.settings.auditRetentionDays = retentionDays;
    appendAudit(
      db,
      actor,
      'AUDIT_LOG_ARCHIVED',
      'AuditLog',
      'retention',
      `Retention ${retentionDays}d`,
      `${before} events`,
      `${kept.length} retained (${archivedCount} pruned)`,
      'Administrator ran audit retention policy cleanup'
    );
    persistDatabase();
    res.json({ ok: true, retentionDays, archivedCount, retainedCount: kept.length });
  });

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
      const cleanCriteria: Record<string, string> = {};
      if (criteria && typeof criteria === 'object' && !Array.isArray(criteria)) {
        for (const [k, v] of Object.entries(criteria)) {
          if (typeof v === 'string') cleanCriteria[k.slice(0, 64)] = v.slice(0, 200);
        }
      }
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
        const cleanCriteria: Record<string, string> = {};
        for (const [k, v] of Object.entries(criteria)) {
          if (typeof v === 'string') cleanCriteria[k.slice(0, 64)] = v.slice(0, 200);
        }
        sf.criteria = cleanCriteria;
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
