import type { Router } from 'express';
import type { DomainScanRequest } from '../../../shared/types/index.ts';
import {
  addActivityStep,
  finishActivity,
  getActivityAbortSignal,
  requestStopActivity,
  reserveScanSlot,
  setActivityProgress,
  startActivity,
  updateActivityStep,
} from '../../services/activityTracker.ts';
import {
  detectLocalDomainContext,
  parseIpv4TargetSpans,
  scanDomainAndNetwork,
} from '../../domain-scan/index.ts';
import {
  appendAudit,
  getDatabase,
  persistDatabase,
  requireVaultCredentials,
} from '../../engine/context.ts';
import {
  type AuthedRequest,
  activeDomainScanControllers,
  asyncHandler,
  requireRole,
} from '../../security/middleware.ts';
import { runInTenantContext } from '../../storage/index.ts';
import {
  activeDomainJobActivityIds,
  buildAdAuthForDomainScan,
  describeDomainScanCommand,
  sanitizeDomainScanRequestPayload,
} from './helpers.ts';

export function registerAssetDomainDiscoveryRoutes(router: Router): void {
  router.get(
    '/assets/domain-info',
    requireRole(['Administrator', 'Operator', 'Auditor', 'Read-only user']),
    asyncHandler(async (_req, res) => {
      try {
        const info = await detectLocalDomainContext();
        res.json(info);
      } catch (err) {
        res.status(500).json({
          error: err instanceof Error ? err.message : 'Failed to detect domain context.',
        });
      }
    })
  );

  router.post(
    '/assets/domain-scan',
    requireRole(['Administrator', 'Operator']),
    asyncHandler(async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const body = (req.body || {}) as Partial<DomainScanRequest> & {
        bindUsername?: unknown;
        bindPassword?: unknown;
      };
      const reqPayload = sanitizeDomainScanRequestPayload(body);
      const { auth: ephemeralAdAuth, error: authErr } = buildAdAuthForDomainScan(
        db,
        tenantId,
        reqPayload.mode,
        body
      );
      if (authErr) {
        res.status(400).json({ error: authErr });
        return;
      }
      if (!requireVaultCredentials(db, tenantId, res, { allowInline: Boolean(ephemeralAdAuth?.password) })) {
        return;
      }

      const slot = reserveScanSlot(tenantId);
      if (!slot.ok) {
        res.status(409).json({ error: slot.message, activeScan: slot.activeTask });
        return;
      }

      const abortController = new AbortController();
      const onClose = () => {
        if (!res.writableEnded) abortController.abort();
      };
      res.on('close', onClose);

      const dsTarget = reqPayload.domain || reqPayload.cidr || reqPayload.mode;
      const dsCmd = describeDomainScanCommand(reqPayload);
      const dsActId = startActivity(tenantId, {
        kind: 'domain-scan',
        title: 'Domain & Network Discovery',
        targetLabel: dsTarget,
        currentStep: `Running ${reqPayload.mode.toUpperCase()} discovery`,
        currentCommand: dsCmd,
      });
      const dsStepId = addActivityStep(tenantId, dsActId, {
        label: `Discovering hosts (${reqPayload.mode.toUpperCase()})`,
        command: dsCmd,
      });
      const dsActivitySignal = getActivityAbortSignal(tenantId, dsActId);
      const onActivityAbort = () => abortController.abort();
      dsActivitySignal?.addEventListener('abort', onActivityAbort, { once: true });

      try {
        const result = await scanDomainAndNetwork(
          reqPayload,
          db.assets,
          abortController.signal,
          ephemeralAdAuth
        );
        const summary = `${result.totalFound} host(s) found (${result.reachableCount} reachable, ${result.newCount} new)`;
        updateActivityStep(tenantId, dsActId, dsStepId, {
          status: result.aborted ? 'warning' : 'completed',
          detail: summary,
        });
        finishActivity(tenantId, dsActId, result.aborted ? 'warning' : 'completed', summary);
        if (res.writableEnded || res.destroyed) return;
        appendAudit(
          db,
          actor,
          'DOMAIN_SCAN_EXECUTED',
          'Discovery',
          'domain-scan',
          result.domainQueried || result.cidrScanned || result.mode,
          'Manual trigger',
          `${summary}${ephemeralAdAuth?.credentialName ? ` [vault: ${ephemeralAdAuth.credentialName}]` : ''}${result.aborted ? ' [stopped early]' : ''}`,
          'Manual read-only domain and/or subnet discovery scan'
        );
        persistDatabase();
        res.json(result);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Domain scan failed.';
        updateActivityStep(tenantId, dsActId, dsStepId, { status: 'failed', detail: msg });
        finishActivity(tenantId, dsActId, 'failed', msg);
        if (res.writableEnded || res.destroyed) return;
        res.status(400).json({ error: msg });
      } finally {
        dsActivitySignal?.removeEventListener('abort', onActivityAbort);
        res.off('close', onClose);
        slot.release();
      }
    })
  );

  router.post(
    '/assets/domain-scan/jobs',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const body = (req.body || {}) as Partial<DomainScanRequest> & {
        bindUsername?: unknown;
        bindPassword?: unknown;
      };
      const mode = body.mode || 'both';
      if (mode !== 'ad' && mode !== 'subnet' && mode !== 'both') {
        res.status(400).json({ error: 'Invalid domain scan mode.' });
        return;
      }
      const cidrTrimmed = typeof body.cidr === 'string' ? body.cidr.trim() : '';
      if (mode === 'subnet' && !cidrTrimmed) {
        res.status(400).json({ error: 'Provide a CIDR range (for example 192.168.1.0/24) for subnet discovery.' });
        return;
      }
      if ((mode === 'subnet' || mode === 'both') && cidrTrimmed) {
        try {
          parseIpv4TargetSpans(cidrTrimmed);
        } catch (err) {
          res.status(400).json({
            error: err instanceof Error ? err.message : 'Invalid CIDR or IPv4 range target.',
          });
          return;
        }
      }

      const reqPayload = sanitizeDomainScanRequestPayload(body);
      const { auth: ephemeralAdAuth, error: authErr } = buildAdAuthForDomainScan(
        db,
        tenantId,
        reqPayload.mode,
        body
      );
      if (authErr) {
        res.status(400).json({ error: authErr });
        return;
      }
      if (!requireVaultCredentials(db, tenantId, res, { allowInline: Boolean(ephemeralAdAuth?.password) })) {
        return;
      }

      const slot = reserveScanSlot(tenantId);
      if (!slot.ok) {
        res.status(409).json({ error: slot.message, activeScan: slot.activeTask });
        return;
      }

      const jobId = `dscan-${crypto.randomUUID().slice(0, 8)}`;
      const label = reqPayload.domain || reqPayload.cidr || reqPayload.mode.toUpperCase();
      const job = {
        id: jobId,
        status: 'Running' as 'Running' | 'Completed' | 'Cancelled' | 'Failed',
        startedAt: new Date().toISOString(),
        completedAt: null as string | null,
        label,
        request: reqPayload,
        totalFound: 0,
        reachableCount: 0,
        newCount: 0,
        existingCount: 0,
        durationMs: 0,
        warnings: [] as string[],
        error: null as string | null,
        progress: null as { checked: number; total: number; found: number; phase: 'ad' | 'subnet' } | null,
        result: null as Awaited<ReturnType<typeof scanDomainAndNetwork>> | null,
      };
      db.domainScanJobs = [job, ...(db.domainScanJobs ?? [])].slice(0, 20);
      persistDatabase();

      const controller = new AbortController();
      const bgActId = startActivity(tenantId, {
        kind: 'domain-scan',
        title: 'Domain & Network Discovery',
        targetLabel: label,
        currentStep: `Starting ${reqPayload.mode.toUpperCase()} scan job`,
        currentCommand: describeDomainScanCommand(reqPayload),
      });
      const bgActivitySignal = getActivityAbortSignal(tenantId, bgActId);
      const onBgAbort = () => controller.abort();
      bgActivitySignal?.addEventListener('abort', onBgAbort, { once: true });
      activeDomainScanControllers.set(`${tenantId}:${jobId}`, controller);
      activeDomainJobActivityIds.set(`${tenantId}:${jobId}`, bgActId);

      setImmediate(() => {
        void runInTenantContext(tenantId, async () => {
          const startedMs = Date.now();
          try {
            const tenantDb = getDatabase();
            const activeJob = (tenantDb.domainScanJobs ?? []).find((j) => j.id === jobId);
            const result = await scanDomainAndNetwork(
              reqPayload,
              tenantDb.assets,
              controller.signal,
              ephemeralAdAuth,
              (progress) => {
                if (activeJob && activeJob.status === 'Running') {
                  activeJob.progress = progress;
                  activeJob.totalFound = progress.found;
                }
                setActivityProgress(tenantId, bgActId, {
                  currentStep: `Scanning ${progress.phase.toUpperCase()} (${progress.found} host(s) found)`,
                  completedCount: progress.checked,
                  totalCount: progress.total,
                });
              }
            );
            const target = (tenantDb.domainScanJobs ?? []).find((j) => j.id === jobId);
            if (target) {
              target.status = result.aborted ? 'Cancelled' : 'Completed';
              target.completedAt = new Date().toISOString();
              target.totalFound = result.totalFound;
              target.reachableCount = result.reachableCount;
              target.newCount = result.newCount;
              target.existingCount = result.existingCount;
              target.durationMs = result.durationMs;
              target.warnings = result.warnings;
              target.progress = null;
              target.result = result;
            }
            const summary = `${result.totalFound} host(s) found (${result.reachableCount} reachable, ${result.newCount} new)`;
            finishActivity(
              tenantId,
              bgActId,
              result.aborted ? 'warning' : 'completed',
              `${result.aborted ? 'Stopped by user · ' : ''}${summary}`
            );
            appendAudit(
              tenantDb,
              actor,
              'DOMAIN_SCAN_EXECUTED',
              'Discovery',
              jobId,
              result.domainQueried || result.cidrScanned || result.mode,
              'Background scan job',
              `${summary}${ephemeralAdAuth?.credentialName ? ` [vault: ${ephemeralAdAuth.credentialName}]` : ''}${result.aborted ? ' [stopped early]' : ''}`,
              'Manual read-only domain/subnet discovery job'
            );
            persistDatabase();
          } catch (err) {
            const msg = err instanceof Error ? err.message : 'Domain scan failed.';
            try {
              const tenantDb = getDatabase();
              const target = (tenantDb.domainScanJobs ?? []).find((j) => j.id === jobId);
              if (target) {
                target.status = controller.signal.aborted ? 'Cancelled' : 'Failed';
                target.completedAt = new Date().toISOString();
                target.durationMs = Date.now() - startedMs;
                target.error = msg;
              }
              finishActivity(
                tenantId,
                bgActId,
                controller.signal.aborted ? 'warning' : 'failed',
                controller.signal.aborted ? 'Stopped by user' : msg
              );
              persistDatabase();
            } catch (persistErr) {
              console.error('[domain-scan] Failed updating error state for background scan job:', persistErr);
            }
          } finally {
            bgActivitySignal?.removeEventListener('abort', onBgAbort);
            activeDomainScanControllers.delete(`${tenantId}:${jobId}`);
            activeDomainJobActivityIds.delete(`${tenantId}:${jobId}`);
            slot.release();
          }
        }).catch((ctxErr) => {
          console.error('[domain-scan] Background tenant execution failed:', ctxErr);
          bgActivitySignal?.removeEventListener('abort', onBgAbort);
          activeDomainScanControllers.delete(`${tenantId}:${jobId}`);
          activeDomainJobActivityIds.delete(`${tenantId}:${jobId}`);
          slot.release();
        });
      });

      res.status(202).json({ jobId, job: { ...job, result: null } });
    }
  );

  router.get('/assets/domain-scan/jobs', (_req: AuthedRequest, res) => {
    const db = getDatabase();
    const items = (db.domainScanJobs ?? []).map(({ result: _r, ...meta }) => meta);
    res.json({ jobs: items });
  });

  router.get('/assets/domain-scan/jobs/:jobId', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const job = (db.domainScanJobs ?? []).find((j) => j.id === req.params.jobId);
    if (!job) {
      res.status(404).json({ error: 'Domain scan job not found.' });
      return;
    }
    res.json({ job });
  });

  router.post(
    '/assets/domain-scan/jobs/:jobId/cancel',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const key = `${req.tenantId!}:${req.params.jobId}`;
      activeDomainScanControllers.get(key)?.abort();
      const linkedActId = activeDomainJobActivityIds.get(key);
      if (linkedActId) requestStopActivity(req.tenantId!, linkedActId);
      const db = getDatabase();
      const job = (db.domainScanJobs ?? []).find((j) => j.id === req.params.jobId);
      if (job && job.status === 'Running') {
        job.status = 'Cancelled';
        job.completedAt = new Date().toISOString();
        persistDatabase();
      }
      res.json({ ok: true });
    }
  );

  router.get('/discovery-profiles', (_req, res) => {
    res.json({ profiles: getDatabase().discoveryProfiles ?? [] });
  });

  router.post(
    '/discovery-profiles',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const { name, request } = (req.body || {}) as {
        name?: string;
        request?: DomainScanRequest;
      };
      if (!name?.trim() || !request) {
        res.status(400).json({ error: 'Profile name and scan request settings are required.' });
        return;
      }
      const sanitizedReq = sanitizeDomainScanRequestPayload(request);
      if (
        sanitizedReq.adCredentialRefId &&
        !db.credentialRefs.some((c) => c.id === sanitizedReq.adCredentialRefId)
      ) {
        res.status(400).json({ error: 'Referenced vaulted AD credential profile does not exist.' });
        return;
      }
      const profile = {
        id: `dp-${crypto.randomUUID().slice(0, 8)}`,
        name: name.trim().slice(0, 80),
        request: sanitizedReq,
        createdAt: new Date().toISOString(),
        lastRunAt: null,
      };
      db.discoveryProfiles = [profile, ...(db.discoveryProfiles ?? [])].slice(0, 50);
      persistDatabase();
      res.status(201).json({ profile });
    }
  );

  router.delete(
    '/discovery-profiles/:id',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const before = (db.discoveryProfiles ?? []).length;
      db.discoveryProfiles = (db.discoveryProfiles ?? []).filter((p) => p.id !== req.params.id);
      if (db.discoveryProfiles.length === before) {
        res.status(404).json({ error: 'Discovery profile not found.' });
        return;
      }
      persistDatabase();
      res.json({ ok: true });
    }
  );
}
