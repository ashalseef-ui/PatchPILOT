import { Router } from 'express';
import { getDatabase, persistDatabase } from '../engine/context.ts';
import {
  approveUninstallJob,
  cancelUninstallJob,
  createUninstallJob,
  executeUninstallJob,
} from '../engine/uninstalls.ts';
import {
  type AuthedRequest,
  requireAuth,
  requireRole,
  requireWritableMode,
} from '../middleware.ts';
import { buildEphemeralDomainCredentialContext } from '../remoteScan.ts';

export function createUninstallsRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  router.get('/', (_req: AuthedRequest, res) => {
    const db = getDatabase();
    res.json({ uninstallJobs: db.uninstallJobs ?? [] });
  });

  // All mutating uninstall actions enforce writable mode centrally
  router.use(requireWritableMode);

  router.post('/', requireRole(['Administrator', 'Operator']), async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const body = (req.body || {}) as {
      packageName?: string;
      targetAssetIds?: string[];
      sourceCategory?: 'Registry' | 'Package Manager' | 'On-Device' | 'Runtime';
      maintenanceWindowId?: string | null;
      outsideWindowOverride?: boolean;
      overrideReason?: string;
      reason?: string;
      executeNow?: boolean;
      credentialRefId?: string | null;
      domainUsername?: unknown;
      domainPassword?: unknown;
    };
    const overrideCredentialRefId =
      typeof body.credentialRefId === 'string' && body.credentialRefId.trim()
        ? body.credentialRefId.trim()
        : null;
    if (
      overrideCredentialRefId &&
      !db.credentialRefs.some((c) => c.id === overrideCredentialRefId)
    ) {
      res.status(400).json({ error: 'Selected vaulted credential profile was not found.' });
      return;
    }
    const { ctx: ephemeralDomainCtx, error: domainCredError } =
      buildEphemeralDomainCredentialContext(body.domainUsername, body.domainPassword);
    if (domainCredError) {
      res.status(400).json({ error: domainCredError });
      return;
    }
    try {
      let job = createUninstallJob(
        db,
        {
          packageName: body.packageName || '',
          targetAssetIds: Array.isArray(body.targetAssetIds) ? body.targetAssetIds : [],
          sourceCategory: body.sourceCategory,
          maintenanceWindowId: body.maintenanceWindowId,
          outsideWindowOverride: body.outsideWindowOverride,
          overrideReason: body.overrideReason,
          reason: body.reason,
        },
        actor
      );
      if (body.executeNow) {
        const activeAdmins = db.users.filter((u) => u.active && u.role === 'Administrator');
        if (
          job.status === 'Pending Approval' &&
          job.requiredApprovals === 1 &&
          activeAdmins.length === 1 &&
          actor.role === 'Administrator'
        ) {
          job = approveUninstallJob(db, job.id, actor);
        }
        if (job.status === 'Queued') {
          job = await executeUninstallJob(db, job.id, actor, {
            tenantId: req.tenantId,
            ephemeralDomainCtx,
            overrideCredentialRefId,
          });
        }
      }
      persistDatabase();
      res.status(201).json({ uninstallJob: job });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to create uninstall job.',
      });
    }
  });

  router.post('/:id/approve', requireRole(['Administrator']), async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const {
      executeIfReady = true,
      domainUsername,
      domainPassword,
    } = (req.body || {}) as {
      executeIfReady?: boolean;
      domainUsername?: unknown;
      domainPassword?: unknown;
    };
    const { ctx: ephemeralDomainCtx, error: domainCredError } =
      buildEphemeralDomainCredentialContext(domainUsername, domainPassword);
    if (domainCredError) {
      res.status(400).json({ error: domainCredError });
      return;
    }
    try {
      let job = approveUninstallJob(db, req.params.id, actor);
      if (executeIfReady && job.status === 'Queued') {
        job = await executeUninstallJob(db, job.id, actor, {
          tenantId: req.tenantId,
          ephemeralDomainCtx,
        });
      }
      persistDatabase();
      res.json({ uninstallJob: job });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to approve uninstall job.',
      });
    }
  });

  router.post(
    '/:id/execute',
    requireRole(['Administrator', 'Operator']),
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { credentialRefId, domainUsername, domainPassword } = (req.body || {}) as {
        credentialRefId?: string | null;
        domainUsername?: unknown;
        domainPassword?: unknown;
      };
      const overrideCredentialRefId =
        typeof credentialRefId === 'string' && credentialRefId.trim()
          ? credentialRefId.trim()
          : null;
      if (
        overrideCredentialRefId &&
        !db.credentialRefs.some((c) => c.id === overrideCredentialRefId)
      ) {
        res.status(400).json({ error: 'Selected vaulted credential profile was not found.' });
        return;
      }
      const { ctx: ephemeralDomainCtx, error: domainCredError } =
        buildEphemeralDomainCredentialContext(domainUsername, domainPassword);
      if (domainCredError) {
        res.status(400).json({ error: domainCredError });
        return;
      }
      try {
        const job = await executeUninstallJob(db, req.params.id, actor, {
          tenantId: req.tenantId,
          ephemeralDomainCtx,
          overrideCredentialRefId,
        });
        persistDatabase();
        res.json({ uninstallJob: job });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Failed to execute uninstall job.',
        });
      }
    }
  );

  router.post('/:id/cancel', requireRole(['Administrator', 'Operator']), (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    try {
      const job = cancelUninstallJob(db, req.params.id, actor);
      persistDatabase();
      res.json({ uninstallJob: job });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to cancel uninstall job.',
      });
    }
  });

  return router;
}
