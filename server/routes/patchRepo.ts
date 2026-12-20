import fs from 'node:fs';
import path from 'node:path';
import { type Request, type Response, Router } from 'express';
import { appendAudit, getDatabase, persistDatabase } from '../engine/context.ts';
import { diffGovernanceSettings } from '../groupRules.ts';
import {
  type AuthedRequest,
  requireAuth,
  requireRole,
  requireWritableMode,
} from '../middleware.ts';
import {
  collectRequiredPatchesToRepo,
  computeFileSha256,
  deleteStagedPatchFile,
  downloadPatchFromVerifiedUrl,
  ensurePatchRepoDir,
  getPatchRepoHealth,
  getRequiredPatchManifest,
  resolveSafeRepoFile,
  scanLocalPatchRepository,
  stagePatchBuffer,
  validateAndConfigurePatchRepoPath,
} from '../patchRepo.ts';
import {
  getTenantById,
  getTenantDatabase,
  getUserCredential,
  isSessionJtiRevoked,
  runInTenantContext,
  verifyConnectorRegistration,
} from '../storage.ts';
import { verifyConnectorToken, verifySessionToken } from '../vault.ts';

export function createPatchRepoRouter(): Router {
  const router = Router();

  // Dual-auth download endpoint (accepts active On-Premises Connector OR active console session)
  router.get('/files/:filename', (req: Request, res: Response) => {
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
      const claims = verifySessionToken(authHeader.slice(7).trim());
      if (claims && !isSessionJtiRevoked(claims.jti)) {
        const tenant = getTenantById(claims.tenantId);
        if (tenant && tenant.subscriptionStatus !== 'Suspended') {
          const tenantDb = getTenantDatabase(claims.tenantId);
          const user = tenantDb.users.find((u) => u.id === claims.userId && u.active);
          if (user) {
            const cred = getUserCredential(claims.tenantId, user.id);
            if (!cred || claims.tokenVersion === cred.tokenVersion) {
              resolvedTenantId = claims.tenantId;
            }
          }
        }
      }
    }

    if (!resolvedTenantId) {
      res.status(401).json({ error: 'Authentication required to fetch staged patch artifact.' });
      return;
    }

    runInTenantContext(resolvedTenantId, () => {
      try {
        const db = getDatabase();
        const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath);
        const safePath = resolveSafeRepoFile(repoDir, String(req.params.filename || ''));
        if (!fs.existsSync(safePath)) {
          res.status(404).json({ error: 'Staged patch file not found in local repository.' });
          return;
        }
        const sha256 = computeFileSha256(safePath);
        if (db.settings.requireStagedPackageChecksum) {
          const indexed = (db.stagedPatches ?? []).find(
            (s) => s.filename === path.basename(safePath)
          );
          if (indexed && indexed.sha256 !== sha256) {
            res.status(409).json({
              error: `SHA-256 mismatch for staged artifact ${indexed.filename}; re-stage or re-scan the central repository before serving.`,
            });
            return;
          }
        }
        res.setHeader('X-Patch-Sha256', sha256);
        res.sendFile(safePath);
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Invalid staged patch request.',
        });
      }
    });
  });

  // All remaining central patch-repo endpoints enforce console auth centrally
  router.use(requireAuth);

  router.get('/status', (_req: AuthedRequest, res) => {
    const db = getDatabase();
    res.json({
      patchRepoHealth: getPatchRepoHealth(db.settings.localPatchRepoPath),
      localPatchRepoPath: db.settings.localPatchRepoPath,
      preferLocalPatchRepo: db.settings.preferLocalPatchRepo,
      requireCentralRepoOnly: Boolean(db.settings.requireCentralRepoOnly),
      requireStagedPackageChecksum: db.settings.requireStagedPackageChecksum,
      stagedPatches: db.stagedPatches ?? [],
      requiredPatchManifest: getRequiredPatchManifest(db),
    });
  });

  router.get('/checksums', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath);
    const entries = (db.stagedPatches ?? []).map((s) => {
      let exists = false;
      let integrityOk = false;
      let actualSha256: string | null = null;
      try {
        const safePath = resolveSafeRepoFile(repoDir, s.filename);
        exists = fs.existsSync(safePath);
        if (exists) {
          actualSha256 = computeFileSha256(safePath);
          integrityOk = actualSha256 === s.sha256;
        }
      } catch {
        exists = false;
        integrityOk = false;
      }
      return {
        filename: s.filename,
        updateId: s.updateId,
        externalId: s.externalId,
        sha256: s.sha256,
        actualSha256,
        exists,
        integrityOk,
        sizeBytes: s.sizeBytes,
        stagedAt: s.stagedAt,
        downloadPath: `/api/patch-repo/files/${encodeURIComponent(s.filename)}`,
      };
    });

    if (String(req.query.format || '').toLowerCase() === 'text') {
      const lines = entries.map((e) => `${e.sha256}  ${e.filename}`);
      res.type('text/plain; charset=utf-8').send(lines.join('\n') + (lines.length ? '\n' : ''));
      return;
    }

    res.json({
      generatedAt: new Date().toISOString(),
      repoPath: repoDir,
      count: entries.length,
      checksums: entries,
    });
  });

  router.put('/config', requireRole(['Administrator']), (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const body = (req.body || {}) as {
      localPatchRepoPath?: string;
      preferLocalPatchRepo?: boolean;
      requireCentralRepoOnly?: boolean;
      requireStagedPackageChecksum?: boolean;
    };
    const prevSettings = { ...db.settings };
    let health = getPatchRepoHealth(db.settings.localPatchRepoPath);
    let scannedCount = (db.stagedPatches ?? []).length;
    let matchedCount = (db.stagedPatches ?? []).filter((s) => Boolean(s.updateId)).length;

    try {
      if (typeof body.localPatchRepoPath === 'string') {
        const result = validateAndConfigurePatchRepoPath(db, body.localPatchRepoPath);
        health = result.health;
        scannedCount = result.scan.scannedCount;
        matchedCount = result.scan.matchedCount;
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
      if (db.settings.requireCentralRepoOnly) {
        db.settings.preferLocalPatchRepo = true;
      }
    } catch (err) {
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
  });

  // Mutating artifact staging/downloading/deletion enforces Operator/Admin + writable mode
  router.use(requireRole(['Administrator', 'Operator']), requireWritableMode);

  router.post('/collect', async (req: AuthedRequest, res) => {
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
  });

  router.post('/stage-file', (req: AuthedRequest, res) => {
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
  });

  router.post('/collect-url', async (req: AuthedRequest, res) => {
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
  });

  router.delete('/:id', (req: AuthedRequest, res) => {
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
  });

  return router;
}
