import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import type { UserAccount } from './shared/types/index.ts';
import { getErrorMessage } from './shared/utils.ts';
import { startDiscoveryScheduler } from './server/domain-scan/scheduler.ts';
import { appendAudit, getDatabase, persistDatabase } from './server/engine/context.ts';
import { recordDailyTrendSnapshot } from './server/engine/reporting.ts';
import { syncLiveVulnerabilityFeeds } from './server/feeds/index.ts';
import { triggerAlertWebhookAsync } from './server/security/middleware.ts';
import { createAdminRouter } from './server/routes/admin/index.ts';
import { createAssetsRouter } from './server/routes/assets/index.ts';
import { createAuthRouter } from './server/routes/auth.ts';
import { createBackupsRouter } from './server/routes/backups.ts';
import { createConnectorRouter } from './server/routes/connector.ts';
import { createCredentialsRouter } from './server/routes/credentials/index.ts';
import { createDeploymentsRouter } from './server/routes/deployments/index.ts';
import { createPatchRepoRouter } from './server/routes/patchRepo.ts';
import { createTenantRouter } from './server/routes/tenant.ts';
import { createUninstallsRouter } from './server/routes/uninstalls.ts';
import { createUpdatesRouter } from './server/routes/updates.ts';
import { createUpdateSourcesRouter } from './server/routes/updateSources.ts';
import { createWorkspaceRouter } from './server/routes/workspace.ts';
import { startBackupScheduler } from './server/services/backup/index.ts';
import { closeStorage, getPlatformState, runInTenantContext } from './server/storage/index.ts';

const PORT = Number(process.env.PORT || 3000);

function jsonErrorHandler(err: unknown, _req: Request, res: Response, _next: NextFunction): void {
  console.error('[server] Request error:', err);
  if (res.headersSent) return;
  const candidate = err as { status?: number; statusCode?: number } | null;
  const status =
    typeof candidate?.status === 'number'
      ? candidate.status
      : typeof candidate?.statusCode === 'number'
        ? candidate.statusCode
        : 500;
  const isProdServerErr = status >= 500 && process.env.NODE_ENV === 'production';
  const message = isProdServerErr
    ? 'Internal server error.'
    : getErrorMessage(err, 'Internal server error.');
  res.status(status).json({ error: message });
}

export function createApiApp(): express.Express {
  const app = express();
  app.disable('x-powered-by');
  const rawTrustProxy = (process.env.PATCHPILOT_TRUST_PROXY || '').trim().toLowerCase();
  if (rawTrustProxy === 'true') {
    app.set('trust proxy', true);
  } else if (/^\d+$/.test(rawTrustProxy)) {
    app.set('trust proxy', Number(rawTrustProxy));
  } else {
    app.set('trust proxy', false);
  }

  // Safe HTTP security headers (intentionally omits X-Frame-Options so embedded previews keep working)
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (req.secure || req.headers['x-forwarded-proto'] === 'https') {
      res.setHeader('Strict-Transport-Security', 'max-age=15552000; includeSubDomains');
    }
    next();
  });

  // Generous per-IP API rate limit (300 req/min) to stop runaway loops without affecting normal UI polling
  const apiHits = new Map<string, { count: number; resetAt: number }>();
  app.use('/api', (req, res, next) => {
    if (req.path === '/connector/heartbeat') {
      next();
      return;
    }
    const now = Date.now();
    if (apiHits.size > 1000) {
      for (const [k, v] of apiHits.entries()) {
        if (v.resetAt <= now) apiHits.delete(k);
      }
    }
    const ip = req.ip || 'local';
    const entry = apiHits.get(ip);
    if (!entry || entry.resetAt <= now) {
      apiHits.set(ip, { count: 1, resetAt: now + 60_000 });
      next();
      return;
    }
    if (entry.count >= 300) {
      res.setHeader('Retry-After', String(Math.max(1, Math.ceil((entry.resetAt - now) / 1000))));
      res.status(429).json({ error: 'Too many API requests. Please wait a moment and retry.' });
      return;
    }
    entry.count++;
    next();
  });

  const standardJson = express.json({ limit: '2mb' });
  const stageJson = express.json({ limit: '40mb' });
  const backupJson = express.json({ limit: '50mb' });
  const msiUploadJson = express.json({ limit: '150mb' });
  const heartbeatJson = express.json({ limit: '10mb' });

  const MAX_CONCURRENT_UPLOADS = 2;
  let activeUploads = 0;
  const guardUpload = (parser: express.RequestHandler): express.RequestHandler => (req, res, next) => {
    if (activeUploads >= MAX_CONCURRENT_UPLOADS) {
      res.setHeader('Retry-After', '10');
      res.status(429).json({
        error: 'Too many large uploads in progress. Please wait a moment and try again.',
      });
      return;
    }
    activeUploads++;
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      activeUploads = Math.max(0, activeUploads - 1);
    };
    res.once('finish', release);
    res.once('close', release);
    parser(req, res, (err) => {
      if (err) {
        release();
        next(err);
        return;
      }
      next();
    });
  };
  const guardedStageJson = guardUpload(stageJson);
  const guardedBackupJson = guardUpload(backupJson);
  const guardedMsiJson = guardUpload(msiUploadJson);

  app.use((req, res, next) => {
    if (req.path === '/api/patch-repo/stage-file') {
      guardedStageJson(req, res, next);
      return;
    }
    if (req.path === '/api/admin/backups/preview' || req.path === '/api/admin/backups/restore') {
      guardedBackupJson(req, res, next);
      return;
    }
    if (req.path.endsWith('/install-msi') || req.path.includes('/install-msi')) {
      guardedMsiJson(req, res, next);
      return;
    }
    if (req.path === '/api/connector/heartbeat') {
      heartbeatJson(req, res, next);
      return;
    }
    standardJson(req, res, next);
  });

  // Public auth, dual-auth patch repository, uninstalls, and connector protocol routes
  // must mount before shared /api session-gated routers so agent & auth calls never hit requireAuth prematurely.
  app.use('/api/auth', createAuthRouter());
  app.use('/api/patch-repo', createPatchRepoRouter());
  app.use('/api/uninstalls', createUninstallsRouter());
  app.use('/api', createConnectorRouter());

  // Session-authenticated domain routers (each enforces requireAuth and role/mode guards at boundary)
  app.use('/api', createTenantRouter());
  app.use('/api', createWorkspaceRouter());
  app.use('/api', createAssetsRouter());
  app.use('/api', createUpdatesRouter());
  app.use('/api', createUpdateSourcesRouter());
  app.use('/api', createDeploymentsRouter());
  app.use('/api', createCredentialsRouter());
  app.use('/api', createBackupsRouter());
  app.use('/api', createAdminRouter());

  // Return structured JSON 404 for unknown API endpoints instead of falling through to SPA HTML
  app.all('/api/*', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Structured JSON error handler for API routes (active in both standalone tests and full server)
  app.use(jsonErrorHandler);

  return app;
}

function startFeedSyncScheduler(): void {
  const syncingTenants = new Set<string>();
  const runScheduledFeedSyncCheck = async () => {
    const tenants = getPlatformState().tenants;
    for (const tenant of tenants) {
      if (syncingTenants.has(tenant.id)) continue;
      try {
        await runInTenantContext(tenant.id, async () => {
          const db = getDatabase();
          const intervalHours = db.settings.autoSyncFeedsHours || 0;
          if (db.settings.manualScanOnly || intervalHours <= 0) return;

          const lastMs = db.settings.lastFeedSyncAt ? Date.parse(db.settings.lastFeedSyncAt) : NaN;
          const due =
            !Number.isFinite(lastMs) || Date.now() - lastMs >= intervalHours * 3_600_000;
          if (!due) return;

          syncingTenants.add(tenant.id);
          try {
            const result = await syncLiveVulnerabilityFeeds(db);
            db.settings.lastFeedSyncAt = new Date().toISOString();
            const sysActor: UserAccount = db.users.find((u) => u.role === 'Administrator') || {
              id: 'usr-scheduler',
              name: 'Scheduled Feed Sync',
              email: 'scheduler@seefpatchpulse.local',
              role: 'Administrator',
              department: 'System',
              active: true,
            };
            appendAudit(
              db,
              sysActor,
              'SCHEDULED_FEEDS_SYNCED',
              'UpdateCatalog',
              'cisa-msrc-epss',
              'Scheduled Threat Intel Feed Sync',
              'Prior catalog',
              `+${result.importedCount} updates imported (${result.matchedPairs} asset assessments, ${result.epssEnrichedCount} EPSS-scored, ${result.nvdEnrichedCount} NVD CVSS-scored)`,
              result.errors.length > 0
                ? `Scheduled sync warnings: ${result.errors.join('; ')}`
                : `Automatic ${intervalHours}h schedule completed cleanly`
            );
            recordDailyTrendSnapshot(db);
            persistDatabase();
            if (result.importedCount > 0 || result.matchedPairs > 0) {
              triggerAlertWebhookAsync(
                tenant.id,
                'KEV / Vulnerability Feed Match',
                'Vulnerability',
                sysActor
              );
            }
          } catch (err) {
            console.error(`[feeds] Scheduled sync failed for tenant ${tenant.id}:`, err);
          } finally {
            syncingTenants.delete(tenant.id);
          }
        });
      } catch (err) {
        syncingTenants.delete(tenant.id);
        console.error(`[feeds] Tenant feed sync context error for ${tenant.id}:`, err);
      }
    }
  };

  setInterval(() => {
    void runScheduledFeedSyncCheck().catch((err) => {
      console.error('[feeds] Scheduled feed check error:', err);
    });
  }, 15 * 60_000).unref();
}

async function createServer(): Promise<void> {
  const app = createApiApp();

  const isProductionBundle =
    process.env.NODE_ENV === 'production' ||
    (import.meta.url.includes('dist-server') &&
      fs.existsSync(path.resolve(process.cwd(), 'dist', 'index.html')));

  if (!isProductionBundle) {
    const disableHmr = process.env.DISABLE_HMR === 'true';
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        ...(disableHmr ? { hmr: false, ws: false } : {}),
      },
      appType: 'spa',
    });
    if (disableHmr) {
      app.get('/@vite/client', async (_req, res, next) => {
        try {
          const transformed = await vite.transformRequest('/@vite/client');
          if (!transformed) {
            next();
            return;
          }
          const code = transformed.code.replace(
            'transport.connect(createHMRHandler(handleMessage));',
            '/* HMR WebSocket disabled via DISABLE_HMR=true */'
          );
          res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
          res.setHeader('Cache-Control', 'no-cache');
          res.send(code);
        } catch (err) {
          next(err);
        }
      });
    }
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  // Global JSON error handler — ensures storage/write errors never masquerade as 200 OK
  app.use(jsonErrorHandler);

  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`SeefPatchPulse control plane listening on http://0.0.0.0:${PORT}`);
  });

  let shuttingDown = false;
  const handleShutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.info(`[server] Received ${signal}; checkpointing storage and shutting down.`);
    const forceExitTimer = setTimeout(() => {
      closeStorage();
      process.exit(1);
    }, 5000);
    forceExitTimer.unref();
    server.close(() => {
      clearTimeout(forceExitTimer);
      closeStorage();
      process.exit(0);
    });
  };
  process.once('SIGTERM', () => handleShutdown('SIGTERM'));
  process.once('SIGINT', () => handleShutdown('SIGINT'));

  startFeedSyncScheduler();
  startDiscoveryScheduler();
  startBackupScheduler();
}

const isMainEntry =
  typeof process.argv[1] === 'string' &&
  path.basename(process.argv[1]).replace(/\.(ts|js|mjs)$/, '') === 'server';

if (isMainEntry) {
  process.on('unhandledRejection', (reason) => {
    console.error('[server] Unhandled promise rejection:', reason);
  });
  createServer().catch((err) => {
    console.error('Failed to start SeefPatchPulse server:', err);
    process.exit(1);
  });
}
