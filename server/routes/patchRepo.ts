import fs from 'node:fs';
import path from 'node:path';
import { type Request, type Response, Router } from 'express';
import {
  addActivityStep,
  finishActivity,
  getActivityAbortSignal,
  setActivityProgress,
  startActivity,
  updateActivityStep,
} from '../logging-audit/index.ts';
import {
  appendAudit,
  checkpointDatabaseBestEffort,
  getDatabase,
  persistDatabase,
  requireVaultCredentials,
} from '../engine/context.ts';
import { syncPendingUpdatesToCatalog } from '../feeds/index.ts';
import { diffGovernanceSettings } from './admin/settingsHelpers.ts';
import {
  type AuthedRequest,
  asyncHandler,
  authenticateConsoleToken,
  isAuthBypassed,
  requireAuth,
  requireRole,
} from '../security/middleware.ts';
import {
  collectRequiredPatchesToRepo,
  computeFileSha256Async,
  deleteQuarantinedPatchFile,
  deleteStagedPatchFile,
  downloadPatchFromVerifiedUrl,
  ensurePatchRepoDir,
  getPatchRepoHealth,
  getRequiredPatchManifest,
  quarantinePatchFile,
  verifyPatchDownloadPreflight,
  resolveSafeRepoRelativeFile,
  scanLocalPatchRepository,
  stagePatchBuffer,
  validateAndConfigurePatchRepoPath,
} from '../patch-repo/index.ts';
import {
  getPlatformState,
  getTenantById,
  runInTenantContext,
  verifyConnectorRegistration,
} from '../storage/index.ts';
import { verifyConnectorToken } from '../security/vault.ts';

const MAX_STAGE_BYTES = 25 * 1024 * 1024;
const MAX_STAGE_BASE64_CHARS = Math.ceil((MAX_STAGE_BYTES * 4) / 3) + 64;

export function createPatchRepoRouter(): Router {
  const router = Router();

  // Dual-auth download endpoint (accepts active On-Premises Connector OR active console session)
  router.get('/files/*', (req: Request, res: Response) => {
    const connToken = req.headers['x-connector-token'];
    const authHeader = req.headers.authorization;
    let resolvedTenantId: string | null = null;

    if (typeof connToken === 'string' && connToken.trim()) {
      const claims = verifyConnectorToken(connToken.trim());
      if (
        claims &&
        verifyConnectorRegistration(claims.connectorId, claims.tenantId, claims.tokenVersion)
      ) {
        const tenant = getTenantById(claims.tenantId);
        if (tenant && tenant.subscriptionStatus !== 'Suspended') {
          resolvedTenantId = claims.tenantId;
        }
      }
    } else if (authHeader && authHeader.startsWith('Bearer ')) {
      const auth = authenticateConsoleToken(authHeader.slice(7).trim());
      if (auth.ok) {
        resolvedTenantId = auth.tenantId;
      } else {
        res.status(auth.status).json({ error: auth.error });
        return;
      }
    } else if (isAuthBypassed()) {
      resolvedTenantId = getPlatformState().tenants[0]?.id || null;
    }

    if (!resolvedTenantId) {
      res.status(401).json({ error: 'Authentication required to fetch staged patch artifact.' });
      return;
    }

    const activeTenantId = resolvedTenantId;
    runInTenantContext(activeTenantId, () => {
      void (async () => {
        try {
          const db = getDatabase();
          const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, activeTenantId);
          const rawRequested = decodeURIComponent(String(req.params[0] || ''));
          let safePath = '';
          try {
            safePath = resolveSafeRepoRelativeFile(repoDir, rawRequested);
          } catch (err) {
            res.status(400).json({
              error: err instanceof Error ? err.message : 'Invalid staged patch request.',
            });
            return;
          }
          if (!fs.existsSync(safePath) && !rawRequested.includes('/') && !rawRequested.includes('\\')) {
            const indexedByName = (db.stagedPatches ?? []).find(
              (s) => s.filename === rawRequested && s.relativePath
            );
            if (indexedByName?.relativePath) {
              safePath = resolveSafeRepoRelativeFile(repoDir, indexedByName.relativePath);
            }
          }
          if (!fs.existsSync(safePath)) {
            res.status(404).json({ error: 'Staged patch file not found in local repository.' });
            return;
          }
          const sha256 = await computeFileSha256Async(safePath);
          if (db.settings.requireStagedPackageChecksum) {
            const relFromRepo = path.relative(repoDir, safePath).split(path.sep).join('/');
            const indexed = (db.stagedPatches ?? []).find(
              (s) => (s.relativePath || s.filename) === relFromRepo || s.filename === path.basename(safePath)
            );
            if (indexed && indexed.sha256 !== sha256) {
              quarantinePatchFile(db, repoDir, safePath, {
                updateId: indexed.updateId,
                externalId: indexed.externalId,
                filename: indexed.filename,
                expectedSha256: indexed.sha256,
                actualSha256: sha256,
                reason: 'Serving aborted: staged file failed SHA-256 verification and was quarantined',
                attempts: 1,
                terminalFailure: false,
              });
              db.stagedPatches = (db.stagedPatches ?? []).filter((s) => s.id !== indexed.id);
              appendAudit(
                db,
                { id: 'repo-guard', name: 'Patch Integrity Guard', role: 'Administrator' },
                'PATCH_QUARANTINED',
                'StagedPatchFile',
                indexed.id,
                indexed.filename,
                `Expected ${indexed.sha256.slice(0, 12)}...`,
                `Quarantined (got ${sha256.slice(0, 12)}...)`,
                'Staged artifact hash mismatch detected during download serving'
              );
              persistDatabase();
              res.status(409).json({
                error: `SHA-256 mismatch for staged artifact ${indexed.filename}; file quarantined. Re-download before serving.`,
              });
              return;
            }
          }
          const downloadName = path.basename(safePath).replace(/["\\\r\n]/g, '_');
          res.setHeader('X-Patch-Sha256', sha256);
          res.setHeader('X-Content-Type-Options', 'nosniff');
          res.setHeader('Cache-Control', 'no-store');
          res.setHeader('Content-Disposition', `attachment; filename="${downloadName}"`);
          res.type('application/octet-stream');
          res.sendFile(safePath);
        } catch (err) {
          if (!res.headersSent) {
            res.status(400).json({
              error: err instanceof Error ? err.message : 'Invalid staged patch request.',
            });
          }
        }
      })();
    });
  });

  // All remaining central patch-repo endpoints enforce console auth centrally
  router.use(requireAuth);

  router.get('/status', (req: AuthedRequest, res) => {
    const db = getDatabase();
    if (syncPendingUpdatesToCatalog(db) > 0) {
      persistDatabase();
    }
    const tenantId = req.tenantId!;
    res.json({
      patchRepoHealth: getPatchRepoHealth(db.settings.localPatchRepoPath, tenantId),
      localPatchRepoPath: db.settings.localPatchRepoPath,
      patchRepoMode: db.settings.patchRepoMode ?? 'local',
      sharedPatchFolderPath: db.settings.sharedPatchFolderPath ?? '',
      organizeByUpdateFolders: Boolean(db.settings.organizeByUpdateFolders),
      preferLocalPatchRepo: db.settings.preferLocalPatchRepo,
      requireCentralRepoOnly: Boolean(db.settings.requireCentralRepoOnly),
      requireStagedPackageChecksum: db.settings.requireStagedPackageChecksum,
      stagedPatches: db.stagedPatches ?? [],
      requiredPatchManifest: getRequiredPatchManifest(db),
    });
  });

  router.post('/preflight', asyncHandler(async (req: AuthedRequest, res) => {
    const db = getDatabase();
    if (syncPendingUpdatesToCatalog(db) > 0) {
      persistDatabase();
    }
    const tenantId = req.tenantId!;
    const body = (req.body || {}) as {
      updateIds?: string[];
      url?: string;
      updateId?: string | null;
      filename?: string;
      expectedSizeBytes?: number;
    };
    const result = await verifyPatchDownloadPreflight(db, body, tenantId);
    res.json(result);
  }));

  router.get('/checksums', asyncHandler(async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const tenantId = req.tenantId!;
    const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
    const entries = await Promise.all(
      (db.stagedPatches ?? []).map(async (s) => {
        let exists = false;
        let integrityOk = false;
        let actualSha256: string | null = null;
        const relPath = s.relativePath || s.filename;
        try {
          const safePath = resolveSafeRepoRelativeFile(repoDir, relPath);
          exists = fs.existsSync(safePath);
          if (exists) {
            actualSha256 = await computeFileSha256Async(safePath);
            integrityOk = actualSha256 === s.sha256;
          }
        } catch {
          exists = false;
          integrityOk = false;
        }
        const encodedDownloadPath = relPath
          .split('/')
          .map((seg) => encodeURIComponent(seg))
          .join('/');
        return {
          filename: s.filename,
          relativePath: relPath,
          folderName: s.folderName || '',
          updateId: s.updateId,
          externalId: s.externalId,
          sha256: s.sha256,
          actualSha256,
          exists,
          integrityOk,
          sizeBytes: s.sizeBytes,
          stagedAt: s.stagedAt,
          downloadPath: `/api/patch-repo/files/${encodedDownloadPath}`,
        };
      })
    );

    if (String(req.query.format || '').toLowerCase() === 'text') {
      const lines = entries.map((e) => `${e.sha256}  ${e.relativePath}`);
      res.type('text/plain; charset=utf-8').send(lines.join('\n') + (lines.length ? '\n' : ''));
      return;
    }

    res.json({
      generatedAt: new Date().toISOString(),
      repoPath: repoDir,
      count: entries.length,
      checksums: entries,
    });
  }));

  router.put('/config', requireRole(['Administrator']), (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const body = (req.body || {}) as {
      localPatchRepoPath?: string;
      patchRepoMode?: 'local' | 'shared';
      sharedPatchFolderPath?: string;
      organizeByUpdateFolders?: boolean;
      preferLocalPatchRepo?: boolean;
      requireCentralRepoOnly?: boolean;
      requireStagedPackageChecksum?: boolean;
      requireAuthenticodeSignature?: boolean;
    };
    const prevSettings = { ...db.settings };
    let health = getPatchRepoHealth(db.settings.localPatchRepoPath, tenantId);
    let scannedCount = (db.stagedPatches ?? []).length;
    let matchedCount = (db.stagedPatches ?? []).filter((s) => Boolean(s.updateId)).length;

    try {
      if (typeof body.localPatchRepoPath === 'string') {
        const result = validateAndConfigurePatchRepoPath(db, body.localPatchRepoPath, tenantId);
        health = result.health;
        scannedCount = result.scan.scannedCount;
        matchedCount = result.scan.matchedCount;
      }
      if (body.patchRepoMode === 'local' || body.patchRepoMode === 'shared') {
        db.settings.patchRepoMode = body.patchRepoMode;
        if (body.patchRepoMode === 'shared' && body.organizeByUpdateFolders === undefined) {
          db.settings.organizeByUpdateFolders = true;
        }
      }
      if (typeof body.sharedPatchFolderPath === 'string') {
        db.settings.sharedPatchFolderPath = body.sharedPatchFolderPath.trim().slice(0, 260);
      }
      if (typeof body.organizeByUpdateFolders === 'boolean') {
        db.settings.organizeByUpdateFolders = body.organizeByUpdateFolders;
      }
      if (typeof body.preferLocalPatchRepo === 'boolean') {
        db.settings.preferLocalPatchRepo = body.preferLocalPatchRepo;
      }
      if (typeof body.requireCentralRepoOnly === 'boolean') {
        db.settings.requireCentralRepoOnly = body.requireCentralRepoOnly;
      }
      if (typeof body.requireStagedPackageChecksum === 'boolean') {
        db.settings.requireStagedPackageChecksum = body.requireStagedPackageChecksum;
      }
      if (typeof body.requireAuthenticodeSignature === 'boolean') {
        db.settings.requireAuthenticodeSignature = body.requireAuthenticodeSignature;
      }
      if (db.settings.requireCentralRepoOnly) {
        db.settings.preferLocalPatchRepo = true;
      }
    } catch (err) {
      db.settings = prevSettings;
      res.status(400).json({
        error:
          err instanceof Error
            ? err.message
            : 'Failed to configure central patch repository folder.',
      });
      return;
    }

    const diff = diffGovernanceSettings(prevSettings, db.settings);
    appendAudit(
      db,
      actor,
      'PATCH_REPO_CONFIG_UPDATED',
      'PatchRepository',
      'local-repo',
      health.resolvedPath,
      diff.previousSummary || prevSettings.localPatchRepoPath,
      diff.newSummary || `${db.settings.localPatchRepoPath} (${scannedCount} file(s))`,
      'Administrator configured central patch repository path and delivery policy'
    );
    persistDatabase();
    res.json({
      resolvedPatchRepoPath: health.resolvedPath,
      patchRepoHealth: health,
      scannedCount,
      matchedCount,
      settings: db.settings,
      stagedPatches: db.stagedPatches ?? [],
      requiredPatchManifest: getRequiredPatchManifest(db),
    });
  });

  router.post('/scan', requireRole(['Administrator', 'Operator']), (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    if (!requireVaultCredentials(db, tenantId, res)) return;
    const actId = startActivity(tenantId, {
      kind: 'manual-scan',
      title: 'Scan Local Patch Storage',
      targetLabel: 'Patch Repository',
      currentStep: 'Scanning local patch folder and verifying SHA-256 hashes',
      totalCount: 1,
    });
    const stepId = addActivityStep(tenantId, actId, {
      label: 'Indexing staged installers and matching catalog updates',
      status: 'running',
    });
    try {
      const result = scanLocalPatchRepository(db, tenantId);
      const summary = `${result.scannedCount} staged file(s), ${result.matchedCount} linked to updates`;
      updateActivityStep(tenantId, actId, stepId, { status: 'completed', detail: summary });
      finishActivity(tenantId, actId, 'completed', summary);
      appendAudit(
        db,
        actor,
        'PATCH_REPO_SCANNED',
        'PatchRepository',
        'local-repo',
        result.repoPath,
        'Prior index',
        summary,
        'Operator scanned configured local patch storage directory'
      );
      persistDatabase();
      res.json({
        ...result,
        requiredPatchManifest: getRequiredPatchManifest(db),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to scan local patch repository.';
      updateActivityStep(tenantId, actId, stepId, { status: 'failed', detail: msg });
      finishActivity(tenantId, actId, 'failed', msg);
      res.status(400).json({ error: msg });
    }
  });

  router.get('/quarantine', (_req: AuthedRequest, res) => {
    const db = getDatabase();
    res.json({ quarantinedPatches: db.quarantinedPatches ?? [] });
  });

  // Mutating artifact staging/downloading/deletion enforces Operator/Admin role
  router.use(requireRole(['Administrator', 'Operator']));

  router.post('/collect', asyncHandler(async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    if (!requireVaultCredentials(db, tenantId, res)) return;
    syncPendingUpdatesToCatalog(db);
    const { updateIds, categoryLabel } = (req.body || {}) as {
      updateIds?: string[];
      categoryLabel?: string;
    };
    const label = categoryLabel?.trim() || 'Required patches';
    const activityId = startActivity(tenantId, {
      kind: 'patch-collect',
      title: `Download ${label}`,
      targetLabel: updateIds?.length ? `${updateIds.length} update(s)` : 'Patch Storage',
      currentStep: 'Checking existing files in local repository…',
      totalCount: updateIds?.length || undefined,
    });
    const precheckStepId = addActivityStep(tenantId, activityId, {
      label: 'Check local repository for existing files',
      status: 'running',
    });
    let finishedStatus: 'completed' | 'warning' | 'failed' = 'failed';
    let finishSummary = 'Patch collection failed.';

    try {
      const result = await collectRequiredPatchesToRepo(db, updateIds, tenantId, {
        signal: getActivityAbortSignal(tenantId, activityId) ?? undefined,
        onCheckpoint: () => checkpointDatabaseBestEffort(),
        onProgress: (info) => {
          setActivityProgress(tenantId, activityId, {
            currentStep: info.label,
            completedCount: info.current,
            totalCount: info.total,
          });
          if (info.phase === 'downloading' && precheckStepId) {
            updateActivityStep(tenantId, activityId, precheckStepId, { status: 'completed' });
          }
        },
      });
      if (precheckStepId) {
        updateActivityStep(tenantId, activityId, precheckStepId, {
          status: 'completed',
          detail: `${result.alreadyStagedCount} already in storage`,
        });
      }
      const skipNote =
        result.skippedLinuxCount > 0 ? `, ${result.skippedLinuxCount} Linux skipped` : '';
      const failNote =
        result.downloadFailedIds.length > 0 ? `, ${result.downloadFailedIds.length} failed (retry limit)` : '';
      const stopNote = result.stopped ? ' (stopped by operator)' : '';
      finishSummary = `${result.downloadedCount} downloaded, ${result.alreadyStagedCount} already in storage${skipNote}${failNote}, ${result.awaitingManualIds.length} awaiting file${stopNote}`;
      finishedStatus =
        result.downloadFailedIds.length > 0
          ? 'failed'
          : result.stopped || result.awaitingManualIds.length > 0 || result.quarantinedIds.length > 0
            ? 'warning'
            : 'completed';

      appendAudit(
        db,
        actor,
        result.downloadFailedIds.length > 0 ? 'REQUIRED_PATCHES_DOWNLOAD_FAILED' : 'REQUIRED_PATCHES_COLLECTED',
        'PatchRepository',
        'local-repo',
        result.repoPath,
        'Pending collection',
        `${result.downloadedCount} downloaded, ${result.alreadyStagedCount} staged, ${result.quarantinedIds.length} quarantined, ${result.downloadFailedIds.length} terminal failure(s)${skipNote}, ${result.awaitingManualIds.length} awaiting file${stopNote}`,
        'Collected required Windows patch artifacts with SHA-256 verification into central local storage'
      );
      persistDatabase();
      res.json({
        ...result,
        activityId,
        stagedPatches: db.stagedPatches ?? [],
        quarantinedPatches: db.quarantinedPatches ?? [],
        requiredPatchManifest: getRequiredPatchManifest(db),
      });
    } catch (err) {
      finishSummary = err instanceof Error ? err.message : 'Failed to collect required patches.';
      finishedStatus = 'failed';
      res.status(400).json({
        error: finishSummary,
      });
    } finally {
      finishActivity(tenantId, activityId, finishedStatus, finishSummary);
    }
  }));

  router.post('/stage-file', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    if (!requireVaultCredentials(db, tenantId, res)) return;
    const { filename, contentBase64, updateId, expectedSha256 } = (req.body || {}) as {
      filename?: string;
      contentBase64?: string;
      updateId?: string | null;
      expectedSha256?: string;
    };
    if (!filename || typeof contentBase64 !== 'string' || !contentBase64) {
      res.status(400).json({ error: 'filename and contentBase64 are required.' });
      return;
    }
    if (contentBase64.length > MAX_STAGE_BASE64_CHARS) {
      res.status(400).json({ error: 'Encoded payload exceeds 25 MB staging limit.' });
      return;
    }
    try {
      const buffer = Buffer.from(contentBase64, 'base64');
      if (buffer.byteLength === 0 || buffer.byteLength > MAX_STAGE_BYTES) {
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
        expectedSha256,
        tenantId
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
  });

  router.post('/collect-url', asyncHandler(async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    if (!requireVaultCredentials(db, tenantId, res)) return;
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
    const actId = startActivity(tenantId, {
      kind: 'patch-collect',
      title: 'Download Patch from URL',
      targetLabel: filename?.trim() || url.slice(0, 64),
      currentStep: 'Downloading and verifying SHA-256 checksum',
      currentCommand: url,
      totalCount: 1,
    });
    const stepId = addActivityStep(tenantId, actId, {
      label: `Fetching ${filename?.trim() || url}`,
      command: url,
      status: 'running',
    });
    try {
      const staged = await downloadPatchFromVerifiedUrl(
        db,
        url,
        updateId || null,
        filename,
        expectedSha256,
        tenantId
      );
      if (staged.updateId) {
        const linked = db.updates.find((u) => u.id === staged.updateId);
        if (linked) {
          linked.downloadUrl = staged.sourceUrl || url.trim();
          if (expectedSha256?.trim() && /^[a-fA-F0-9]{64}$/.test(expectedSha256.trim())) {
            linked.expectedSha256 = expectedSha256.trim().toLowerCase();
          }
        }
      }
      const summary = `${staged.filename} (${staged.externalId} · SHA-256 ${staged.sha256.slice(0, 12)}...)`;
      updateActivityStep(tenantId, actId, stepId, { status: 'completed', detail: summary });
      finishActivity(tenantId, actId, 'completed', `Downloaded & verified ${staged.filename}`);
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
      const msg = err instanceof Error ? err.message : 'Failed to download remote patch artifact.';
      updateActivityStep(tenantId, actId, stepId, { status: 'failed', detail: msg });
      finishActivity(tenantId, actId, 'failed', msg);
      res.status(400).json({ error: msg });
    }
  }));

  router.delete('/quarantine/:id', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const removed = deleteQuarantinedPatchFile(db, req.params.id, tenantId);
    if (!removed) {
      res.status(404).json({ error: 'Quarantined artifact not found.' });
      return;
    }
    appendAudit(
      db,
      actor,
      'QUARANTINE_FILE_DELETED',
      'QuarantinedPatchFile',
      removed.id,
      removed.filename,
      removed.reason,
      'Deleted from quarantine',
      'Operator removed quarantined patch artifact'
    );
    persistDatabase();
    res.json({ ok: true, removed });
  });

  router.delete('/:id', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const removed = deleteStagedPatchFile(db, req.params.id, tenantId);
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
  });

  return router;
}
