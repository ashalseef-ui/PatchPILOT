import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import type { UserAccount } from './shared/types.ts';
import { startDiscoveryScheduler } from './server/domainScan/scheduler.ts';
import { appendAudit, getDatabase, persistDatabase } from './server/engine/context.ts';
import { recordDailyTrendSnapshot } from './server/engine/reporting.ts';
import { syncLiveVulnerabilityFeeds } from './server/feeds.ts';
import { triggerAlertWebhookAsync } from './server/security/middleware.ts';
import { createAdminRouter } from './server/routes/admin.ts';
import { createAssetsRouter } from './server/routes/assets.ts';
import { createAuthRouter } from './server/routes/auth.ts';
import { createConnectorRouter } from './server/routes/connector.ts';
import { createCredentialsRouter } from './server/routes/credentials.ts';
import { createDeploymentsRouter } from './server/routes/deployments.ts';
import { createPatchRepoRouter } from './server/routes/patchRepo.ts';
import { createTenantRouter } from './server/routes/tenant.ts';
import { createUninstallsRouter } from './server/routes/uninstalls.ts';
import { createUpdatesRouter } from './server/routes/updates.ts';
import { createUpdateSourcesRouter } from './server/routes/updateSources.ts';
import { createWorkspaceRouter } from './server/routes/workspace.ts';
import { getPlatformState, runInTenantContext } from './server/storage.ts';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);

export function createApiApp(): express.Express {
  const app = express();
  app.set('trust proxy', 1);
  const standardJson = express.json({ limit: '2mb' });
  const largeUploadJson = express.json({ limit: '300mb' });
  const heartbeatJson = express.json({ limit: '10mb' });
  app.use((req, res, next) => {
    if (
      req.path === '/api/patch-repo/stage-file' ||
      req.path.endsWith('/install-msi') ||
      req.path.includes('/install-msi')
    ) {
      largeUploadJson(req, res, next);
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
  app.use('/api', createAdminRouter());

  // Return structured JSON 404 for unknown API endpoints instead of falling through to SPA HTML
  app.all('/api/*', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Structured JSON error handler for API routes (active in both standalone tests and full server)
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    console.error('[server] API route error:', err);
    if (res.headersSent) return;
    const status =
      typeof (err as { status?: number })?.status === 'number'
        ? (err as { status?: number }).status!
        : typeof (err as { statusCode?: number })?.statusCode === 'number'
          ? (err as { statusCode?: number }).statusCode!
          : 500;
    const isProdServerErr = status >= 500 && process.env.NODE_ENV === 'production';
    const message =
      !isProdServerErr && err instanceof Error && err.message
        ? err.message
        : 'Internal server error.';
    res.status(status).json({ error: message });
  });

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
              email: 'scheduler@patchpilot.local',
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
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    console.error('[server] Unhandled route error:', err);
    if (res.headersSent) return;
    const status =
      typeof (err as { status?: number })?.status === 'number'
        ? (err as { status?: number }).status!
        : typeof (err as { statusCode?: number })?.statusCode === 'number'
          ? (err as { statusCode?: number }).statusCode!
          : 500;
    const isProdServerErr = status >= 500 && process.env.NODE_ENV === 'production';
    const message =
      !isProdServerErr && err instanceof Error && err.message
        ? err.message
        : 'Internal server error.';
    res.status(status).json({ error: message });
  });

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`PatchPilot control plane listening on http://0.0.0.0:${PORT}`);
  });

  startFeedSyncScheduler();
  startDiscoveryScheduler();
}

const isMainEntry =
  typeof process.argv[1] === 'string' &&
  path.basename(process.argv[1]).replace(/\.(ts|js|mjs)$/, '') === 'server';

if (isMainEntry) {
  process.on('unhandledRejection', (reason) => {
    console.error('[server] Unhandled promise rejection:', reason);
  });
  createServer().catch((err) => {
    console.error('Failed to start PatchPilot server:', err);
    process.exit(1);
  });
}
