import crypto from 'node:crypto';
import { Router } from 'express';
import type { AssetUpdate, AssetUpdateStatus, UpdateItem } from '../../shared/types.ts';
import {
  appendAudit,
  getDatabase,
  persistDatabase,
  requireVaultCredentials,
} from '../engine/context.ts';
import { recordDailyTrendSnapshot } from '../engine/reporting.ts';
import { assessAllAssetsAgainstUpdates, syncLiveVulnerabilityFeeds } from '../feeds.ts';
import {
  type AuthedRequest,
  asyncHandler,
  requireAuth,
  requireRole,
  triggerAlertWebhookAsync,
} from '../security/middleware.ts';
import {
  addActivityStep,
  finishActivity,
  getActivityAbortSignal,
  isActivityCancelled,
  reserveScanSlot,
  startActivity,
  updateActivityStep,
} from '../services/activityTracker.ts';
import { validateSafeHttpsUrl } from '../security/sso.ts';

export function createUpdatesRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  router.post(
    '/updates/sync-feeds',
    requireRole(['Administrator', 'Operator']),
    asyncHandler(async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      if (!requireVaultCredentials(db, tenantId, res)) return;
      const slot = reserveScanSlot(tenantId);
      if (!slot.ok) {
        res.status(409).json({ error: slot.message, activeScan: slot.activeTask });
        return;
      }

      const actId = startActivity(tenantId, {
        kind: 'feed-sync',
        title: 'Threat Feed & Compliance Scan',
        targetLabel: 'CISA KEV · MSRC · NVD · EPSS',
        currentStep: 'Fetching live threat advisories and matching fleet compliance',
        currentCommand: 'syncLiveVulnerabilityFeeds (MSRC + CISA KEV + FIRST EPSS + NVD)',
      });
      const stepId = addActivityStep(tenantId, actId, {
        label: 'Syncing CISA KEV, Microsoft MSRC, EPSS & NVD feeds',
        command: 'HTTPS GET -> MSRC, CISA KEV, EPSS, NVD + assessAllAssetsAgainstUpdates(db)',
      });
      const signal = getActivityAbortSignal(tenantId, actId) ?? undefined;

      try {
        const result = await syncLiveVulnerabilityFeeds(db, signal);
        const stopped = Boolean(result.stopped || isActivityCancelled(tenantId, actId));
        db.settings.lastFeedSyncAt = new Date().toISOString();

        const summary = stopped
          ? `Stopped by user · +${result.importedCount} updates imported, ${result.matchedPairs} asset assessment(s)`
          : `+${result.importedCount} updates imported (${result.fixedVersionsResolvedCount ?? 0} fixed versions resolved, ${result.matchedPairs} asset assessments, ${result.ransomwareLinkedCount} ransomware-linked, ${result.epssEnrichedCount} EPSS-scored, ${result.nvdEnrichedCount} NVD CVSS-scored)`;

        updateActivityStep(tenantId, actId, stepId, {
          status: stopped || result.errors.length > 0 ? 'warning' : 'completed',
          detail: summary,
        });
        finishActivity(
          tenantId,
          actId,
          stopped || result.errors.length > 0 ? 'warning' : 'completed',
          summary
        );

        appendAudit(
          db,
          actor,
          'LIVE_FEEDS_SYNCED',
          'UpdateCatalog',
          'cisa-msrc-epss',
          'CISA KEV, Microsoft MSRC, NVD & FIRST EPSS Live Feeds',
          'Prior catalog',
          summary,
          stopped
            ? 'Live threat feed sync cancelled early by user'
            : result.errors.length > 0
              ? `Synced with warnings: ${result.errors.join('; ')}`
              : 'Live HTTPS sync completed cleanly'
        );
        recordDailyTrendSnapshot(db);
        persistDatabase();
        if (!stopped && (result.importedCount > 0 || result.matchedPairs > 0)) {
          triggerAlertWebhookAsync(tenantId, 'KEV / Vulnerability Feed Match', 'Vulnerability', actor);
        }
        res.json({ ...result, stopped });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Threat feed sync failed.';
        updateActivityStep(tenantId, actId, stepId, { status: 'failed', detail: msg });
        finishActivity(tenantId, actId, 'failed', msg);
        if (!res.headersSent) {
          res.status(500).json({ error: msg });
        }
      } finally {
        slot.release();
      }
    })
  );

  router.post(
    '/updates/import',
    requireRole(['Administrator', 'Operator']),
    asyncHandler(async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const body = (req.body || {}) as Partial<UpdateItem>;
      if (!body.externalId?.trim() || !body.title?.trim() || !body.updateType) {
        res.status(400).json({ error: 'externalId, title, and updateType are required.' });
        return;
      }

      const externalId = body.externalId.trim();
      const rawCves = Array.isArray(body.cves) ? body.cves : [];
      const normalizedCveSet = new Set(
        rawCves
          .map((c) => String(c || '').trim().toUpperCase())
          .filter(Boolean)
      );
      if (/^CVE-\d{4}-\d{4,}$/i.test(externalId)) {
        normalizedCveSet.add(externalId.toUpperCase());
      }
      const rawCvss = Number(body.cvssScore ?? 7.0);
      const cvssScore = Number.isFinite(rawCvss) ? Math.min(10, Math.max(0, rawCvss)) : 7.0;
      const rawEpss =
        body.epssScore === null || body.epssScore === undefined || body.epssScore === ('' as unknown)
          ? null
          : Number(body.epssScore);
      const epssScore =
        rawEpss !== null && Number.isFinite(rawEpss) ? Math.min(1, Math.max(0, rawEpss)) : null;
      const rawPct =
        body.epssPercentile === null || body.epssPercentile === undefined
          ? null
          : Number(body.epssPercentile);
      const epssPercentile =
        rawPct !== null && Number.isFinite(rawPct) ? Math.min(1, Math.max(0, rawPct)) : null;
      const knownRansomwareCampaign = Boolean(body.knownRansomwareCampaign);
      const knownExploited = Boolean(body.knownExploited) || knownRansomwareCampaign;
      const kevDueDate =
        typeof body.kevDueDate === 'string' && body.kevDueDate.trim()
          ? body.kevDueDate.trim()
          : null;
      const cwes = Array.isArray(body.cwes)
        ? body.cwes.map((c) => String(c || '').trim().toUpperCase()).filter(Boolean)
        : [];

      let downloadUrl: string | null = null;
      if (typeof body.downloadUrl === 'string' && body.downloadUrl.trim()) {
        try {
          const parsed = await validateSafeHttpsUrl(body.downloadUrl.trim(), 'Update Download URL');
          downloadUrl = parsed.toString();
        } catch (err) {
          res.status(400).json({
            error: err instanceof Error ? err.message : 'Invalid HTTPS download URL.',
          });
          return;
        }
      }
      const expectedSha256 =
        typeof body.expectedSha256 === 'string' && /^[a-fA-F0-9]{64}$/.test(body.expectedSha256.trim())
          ? body.expectedSha256.trim().toLowerCase()
          : null;

      const item: UpdateItem = {
        id: `upd-${crypto.randomUUID().slice(0, 8)}`,
        externalId,
        title: body.title.trim(),
        updateType: body.updateType,
        vendor: body.vendor || 'Manual Vendor',
        category: body.category || 'Imported Metadata',
        bulletinId: body.bulletinId || externalId,
        cves: Array.from(normalizedCveSet),
        severity: body.severity || 'Important',
        cvssScore,
        knownExploited,
        knownRansomwareCampaign,
        kevDueDate,
        cwes,
        epssScore,
        epssPercentile,
        threatIntelUpdatedAt:
          knownExploited || epssScore !== null ? new Date().toISOString() : null,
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
        downloadUrl,
        expectedSha256,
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
    })
  );

  router.put(
    '/updates/:id/download-url',
    requireRole(['Administrator', 'Operator']),
    asyncHandler(async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const upd = db.updates.find((u) => u.id === req.params.id);
      if (!upd) {
        res.status(404).json({ error: 'Update not found.' });
        return;
      }
      const { downloadUrl, expectedSha256 } = (req.body || {}) as {
        downloadUrl?: string | null;
        expectedSha256?: string | null;
      };
      let safeUrl: string | null = null;
      if (typeof downloadUrl === 'string' && downloadUrl.trim()) {
        try {
          const parsed = await validateSafeHttpsUrl(downloadUrl.trim(), 'Update Download URL');
          safeUrl = parsed.toString();
        } catch (err) {
          res.status(400).json({
            error: err instanceof Error ? err.message : 'Invalid HTTPS download URL.',
          });
          return;
        }
      }
      let safeSha: string | null = null;
      if (typeof expectedSha256 === 'string' && expectedSha256.trim()) {
        const clean = expectedSha256.trim().toLowerCase();
        if (!/^[a-f0-9]{64}$/.test(clean)) {
          res.status(400).json({ error: 'Expected SHA-256 must be a 64-character hex digest.' });
          return;
        }
        safeSha = clean;
      }

      const prevUrl = upd.downloadUrl || 'None';
      upd.downloadUrl = safeUrl;
      upd.expectedSha256 = safeSha;
      appendAudit(
        db,
        actor,
        'UPDATE_DOWNLOAD_URL_SET',
        'Update',
        upd.id,
        upd.externalId,
        prevUrl,
        safeUrl || 'Cleared',
        'Updated verified vendor HTTPS download URL for automatic local repository collection'
      );
      persistDatabase();
      res.json({ update: upd });
    })
  );

  router.post(
    '/exclusions',
    requireRole(['Administrator', 'Operator', 'Approver']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assetId, updateId, reason, owner, expiresAt } = (req.body || {}) as {
        assetId?: unknown;
        updateId?: unknown;
        reason?: unknown;
        owner?: unknown;
        expiresAt?: unknown;
      };
      if (
        typeof assetId !== 'string' ||
        typeof updateId !== 'string' ||
        typeof reason !== 'string' ||
        typeof owner !== 'string' ||
        typeof expiresAt !== 'string' ||
        !assetId.trim() ||
        !updateId.trim() ||
        !reason.trim() ||
        !owner.trim() ||
        !expiresAt.trim()
      ) {
        res.status(400).json({
          error: 'assetId, updateId, reason, owner, and expiresAt are all required for exclusions.',
        });
        return;
      }
      if (!Number.isFinite(Date.parse(expiresAt.trim()))) {
        res.status(400).json({ error: 'expiresAt must be a valid date.' });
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

  router.post(
    '/exclusions/:id/revoke',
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

  return router;
}
