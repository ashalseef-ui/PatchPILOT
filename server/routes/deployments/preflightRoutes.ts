import type { Router } from 'express';
import { WORKFLOW_LIMITS } from '../../../shared/workflowLimits.ts';
import { appendAudit, getDatabase, persistDatabase } from '../../engine/context.ts';
import {
  isDeploymentCredentialReentryRequired,
  isTransportSupportedForAsset,
  retrySaveDeployment,
} from '../../engine/deployments/index.ts';
import { evaluateDeploymentReadiness } from '../../engine/gates.ts';
import { type AuthedRequest, asyncHandler, requireRole } from '../../security/middleware.ts';
import { sendWakeOnLanPacket } from '../../services/wol.ts';

export function registerDeploymentPreflightRoutes(router: Router): void {
  // Deployment Readiness Check
  router.get('/deployments/readiness-check', (req, res) => {
    const db = getDatabase();
    const { updateId, assetIds } = req.query as {
      updateId?: string;
      assetIds?: string;
    };
    if (!updateId) {
      res.status(400).json({ error: 'updateId is required.' });
      return;
    }
    const parsedIds =
      typeof assetIds === 'string' && assetIds.trim()
        ? assetIds
            .split(',')
            .map((id) => id.trim())
            .filter(Boolean)
        : undefined;
    const report = evaluateDeploymentReadiness(db, updateId, parsedIds);
    res.json(report);
  });

  // Pre-credential transport & reachability check (Fix #18, #20, #6)
  router.post('/deployments/:id/preflight-targets', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const dep = db.deployments.find((d) => d.id === req.params.id);
    if (!dep) {
      res.status(404).json({ error: 'Deployment not found.' });
      return;
    }
    const targets = db.deploymentTargets.filter((t) => t.deploymentId === dep.id);
    const results = targets.map((t) => {
      const asset = db.assets.find((a) => a.id === t.assetId);
      if (!asset) {
        return {
          assetId: t.assetId,
          hostname: t.assetId,
          state: 'unsupported' as const,
          reason: 'Asset record no longer exists.',
          macAddress: null,
          canWol: false,
        };
      }
      const tr = isTransportSupportedForAsset(db, asset);
      if (!tr.supported) {
        return {
          assetId: asset.id,
          hostname: asset.hostname,
          state: 'unsupported' as const,
          reason: tr.reason || 'Unsupported transport',
          macAddress: asset.macAddress || null,
          canWol: false,
        };
      }
      const isOffline = asset.connectorHealth === 'Unreachable' || asset.connectorHealth === 'Stale';
      if (isOffline) {
        return {
          assetId: asset.id,
          hostname: asset.hostname,
          state: 'offline' as const,
          reason: `Device is currently ${asset.connectorHealth}.`,
          macAddress: asset.macAddress || null,
          canWol: Boolean(asset.macAddress?.trim()),
        };
      }
      return {
        assetId: asset.id,
        hostname: asset.hostname,
        state: 'online' as const,
        reason: null,
        macAddress: asset.macAddress || null,
        canWol: false,
      };
    });
    res.json({
      deploymentId: dep.id,
      requiresCredentialReentry: isDeploymentCredentialReentryRequired(dep),
      targets: results,
    });
  });

  // Wake-on-LAN trigger for offline targets (Fix #20)
  router.post(
    '/deployments/:id/wol',
    requireRole(['Administrator', 'Operator']),
    asyncHandler(async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const dep = db.deployments.find((d) => d.id === req.params.id);
      if (!dep) {
        res.status(404).json({ error: 'Deployment not found.' });
        return;
      }
      const { assetIds } = (req.body || {}) as { assetIds?: string[] };
      const targetFilter = Array.isArray(assetIds) && assetIds.length > 0 ? new Set(assetIds) : null;
      const targets = db.deploymentTargets.filter(
        (t) => t.deploymentId === dep.id && (!targetFilter || targetFilter.has(t.assetId))
      );
      const nowMs = Date.now();
      const deadlineIso = new Date(nowMs + WORKFLOW_LIMITS.WOL_WAIT_TIMEOUT_MS).toISOString();
      const results: Array<{ assetId: string; hostname: string; mac: string; success: boolean; error?: string; deadlineAt: string }> = [];

      for (const t of targets) {
        const asset = db.assets.find((a) => a.id === t.assetId);
        if (!asset || !asset.macAddress?.trim()) continue;
        const wolRes = await sendWakeOnLanPacket(asset.macAddress);
        t.status = wolRes.success ? 'Waiting WoL' : 'Failed';
        t.wolAttemptedAt = new Date(nowMs).toISOString();
        t.wolDeadlineAt = wolRes.success ? deadlineIso : null;
        t.lastError = wolRes.success ? `Waiting up to 3 min for ${asset.hostname} to wake.` : wolRes.error || 'WoL failed';
        results.push({
          assetId: asset.id,
          hostname: asset.hostname,
          mac: asset.macAddress,
          success: wolRes.success,
          error: wolRes.error,
          deadlineAt: deadlineIso,
        });
      }
      appendAudit(
        db,
        actor,
        'DEPLOYMENT_WOL_SENT',
        'Deployment',
        dep.id,
        dep.name,
        'Offline targets',
        `${results.filter((r) => r.success).length}/${results.length} WoL packet(s) sent`,
        'Wake-on-LAN triggered with 3-minute wait window'
      );
      persistDatabase();
      res.json({ ok: true, results, timeoutMs: WORKFLOW_LIMITS.WOL_WAIT_TIMEOUT_MS });
    })
  );

  // Immediate audit when user cancels confirm or credential popup (Fix #16)
  router.post(
    '/deployments/:id/cancel-confirm',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const dep = db.deployments.find((d) => d.id === req.params.id);
      if (!dep) {
        res.status(404).json({ error: 'Deployment not found.' });
        return;
      }
      const { stage } = (req.body || {}) as { stage?: string };
      appendAudit(
        db,
        actor,
        'DEPLOYMENT_CONFIRM_CANCELLED',
        'Deployment',
        dep.id,
        dep.name,
        dep.status,
        'Cancelled before execution',
        `User cancelled at ${stage || 'confirmation'} step; nothing executed and selections kept`
      );
      persistDatabase();
      res.json({ ok: true });
    }
  );

  // Save-only retry for Unsaved deployment results (Fix #19)
  router.post(
    '/deployments/:id/retry-save',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const outcome = retrySaveDeployment(req.tenantId!, req.params.id, req.user!);
      if (!outcome.ok) {
        res.status(outcome.status).json({ error: outcome.error });
        return;
      }
      res.json({ ok: true, deployment: outcome.deployment });
    }
  );
}
