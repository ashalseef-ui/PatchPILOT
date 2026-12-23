import { Router } from 'express';
import type { UninstallJob, UserAccount } from '../../shared/types.ts';
import {
  getDatabase,
  persistDatabase,
  requireVaultCredentials,
} from '../engine/context.ts';
import {
  approveUninstallJob,
  cancelUninstallJob,
  createUninstallJob,
  executeUninstallJob,
} from '../engine/uninstalls.ts';
import {
  type AuthedRequest,
  asyncHandler,
  requireAuth,
  requireRole,
} from '../security/middleware.ts';
import { buildEphemeralDomainCredentialContext, type VaultedCredentialContext } from '../remoteScan.ts';
import { DEFAULT_TENANT_ID, runInTenantContext } from '../storage.ts';

const ASYNC_UNINSTALL_FAST_WINDOW_MS = 2_500;

async function executeUninstallWithAsyncWindow(
  tenantId: string | undefined,
  job: UninstallJob,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  options: {
    asyncExecution?: boolean;
    ephemeralDomainCtx?: VaultedCredentialContext | null;
    overrideCredentialRefId?: string | null;
  }
): Promise<{ uninstallJob: UninstallJob; inProgress: boolean }> {
  const effectiveTenantId = tenantId || DEFAULT_TENANT_ID;
  const execPromise = runInTenantContext(effectiveTenantId, () => {
    const tenantDb = getDatabase();
    return executeUninstallJob(tenantDb, job.id, actor, {
      tenantId: effectiveTenantId,
      ephemeralDomainCtx: options.ephemeralDomainCtx,
      overrideCredentialRefId: options.overrideCredentialRefId,
    });
  }).finally(() => {
    try {
      runInTenantContext(effectiveTenantId, () => {
        persistDatabase();
      });
    } catch (persistErr) {
      console.error('[uninstalls] Failed persisting uninstall job outcome:', persistErr);
    }
  });

  if (!options.asyncExecution) {
    const completedJob = await execPromise;
    return { uninstallJob: completedJob, inProgress: false };
  }

  let timer: ReturnType<typeof setTimeout> | null = null;
  const outcome = await Promise.race<
    | { kind: 'done'; job: UninstallJob }
    | { kind: 'error'; err: unknown }
    | { kind: 'pending' }
  >([
    execPromise.then(
      (doneJob) => ({ kind: 'done' as const, job: doneJob }),
      (err) => ({ kind: 'error' as const, err })
    ),
    new Promise<{ kind: 'pending' }>((resolve) => {
      timer = setTimeout(() => resolve({ kind: 'pending' }), ASYNC_UNINSTALL_FAST_WINDOW_MS);
      if (typeof timer.unref === 'function') timer.unref();
    }),
  ]);
  if (timer) clearTimeout(timer);

  if (outcome.kind === 'error') {
    throw outcome.err;
  }
  if (outcome.kind === 'done') {
    return { uninstallJob: outcome.job, inProgress: false };
  }
  // Keep any rejection handled silently since status updates are recorded on the job itself
  execPromise.catch(() => {});
  return { uninstallJob: job, inProgress: true };
}

export function createUninstallsRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  router.get('/', (_req: AuthedRequest, res) => {
    const db = getDatabase();
    res.json({ uninstallJobs: db.uninstallJobs ?? [] });
  });

  router.get('/:id', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const job = (db.uninstallJobs ?? []).find((j) => j.id === req.params.id);
    if (!job) {
      res.status(404).json({ error: 'Uninstall job not found.' });
      return;
    }
    res.json({ uninstallJob: job });
  });

  router.post('/', requireRole(['Administrator', 'Operator']), asyncHandler(async (req: AuthedRequest, res) => {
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
      asyncExecution?: boolean;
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
    if (!requireVaultCredentials(db, req.tenantId!, res, { allowInline: Boolean(ephemeralDomainCtx) })) {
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
        persistDatabase();
        if (job.status === 'Queued') {
          const result = await executeUninstallWithAsyncWindow(req.tenantId, job, actor, {
            asyncExecution: Boolean(body.asyncExecution),
            ephemeralDomainCtx,
            overrideCredentialRefId,
          });
          res.status(201).json(result);
          return;
        }
      }
      persistDatabase();
      res.status(201).json({ uninstallJob: job, inProgress: false });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to create uninstall job.',
      });
    }
  }));

  router.post('/:id/approve', requireRole(['Administrator']), asyncHandler(async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const {
      executeIfReady = true,
      asyncExecution = false,
      domainUsername,
      domainPassword,
    } = (req.body || {}) as {
      executeIfReady?: boolean;
      asyncExecution?: boolean;
      domainUsername?: unknown;
      domainPassword?: unknown;
    };
    const { ctx: ephemeralDomainCtx, error: domainCredError } =
      buildEphemeralDomainCredentialContext(domainUsername, domainPassword);
    if (domainCredError) {
      res.status(400).json({ error: domainCredError });
      return;
    }
    if (
      executeIfReady &&
      !requireVaultCredentials(db, req.tenantId!, res, { allowInline: Boolean(ephemeralDomainCtx) })
    ) {
      return;
    }
    try {
      const job = approveUninstallJob(db, req.params.id, actor);
      persistDatabase();
      if (executeIfReady && job.status === 'Queued') {
        const result = await executeUninstallWithAsyncWindow(req.tenantId, job, actor, {
          asyncExecution: Boolean(asyncExecution),
          ephemeralDomainCtx,
        });
        res.json(result);
        return;
      }
      res.json({ uninstallJob: job, inProgress: false });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to approve uninstall job.',
      });
    }
  }));

  router.post(
    '/:id/execute',
    requireRole(['Administrator', 'Operator']),
    asyncHandler(async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { credentialRefId, domainUsername, domainPassword, asyncExecution = false } = (req.body || {}) as {
        credentialRefId?: string | null;
        domainUsername?: unknown;
        domainPassword?: unknown;
        asyncExecution?: boolean;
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
      const job = (db.uninstallJobs ?? []).find((j) => j.id === req.params.id);
      if (!job) {
        res.status(404).json({ error: 'Uninstall job not found.' });
        return;
      }
      if (!requireVaultCredentials(db, req.tenantId!, res, { allowInline: Boolean(ephemeralDomainCtx) })) {
        return;
      }
      try {
        const result = await executeUninstallWithAsyncWindow(req.tenantId, job, actor, {
          asyncExecution: Boolean(asyncExecution),
          ephemeralDomainCtx,
          overrideCredentialRefId,
        });
        res.json(result);
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Failed to execute uninstall job.',
        });
      }
    })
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
