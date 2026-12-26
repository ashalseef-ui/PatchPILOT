import crypto from 'node:crypto';
import https from 'node:https';
import net from 'node:net';
import { Router } from 'express';
import {
  type CustomUpdateSource,
  normalizeHostInput,
  PATCH_FEED_URLS,
  UPDATE_SOURCE_CATEGORIES,
  UPDATE_SOURCE_ENTRIES,
  type UpdateSourceCategoryId,
  type UpdateSourceCheckResult,
  type UpdateSourceProtocol,
} from '../../shared/update-sources/index.ts';
import { appendAudit, getDatabase, persistDatabase } from '../engine/context.ts';
import { type AuthedRequest, asyncHandler, requireAuth, requireRole } from '../security/middleware.ts';
import { validateAndResolveSafeHttpsUrl, validateSafeHttpsUrl } from '../security/sso.ts';

async function probeHttpsReachability(
  rawUrl: string,
  label: string,
  timeoutMs = 5000
): Promise<{ statusCode: number; reachable: boolean }> {
  const { url, address, family } = await validateAndResolveSafeHttpsUrl(rawUrl, label);
  const rawHost = url.hostname.toLowerCase();
  const hostname = rawHost.startsWith('[') && rawHost.endsWith(']') ? rawHost.slice(1, -1) : rawHost;

  const sendProbe = (method: 'HEAD' | 'GET') =>
    new Promise<number>((resolve, reject) => {
      let settled = false;
      const done = (fn: () => void) => {
        if (settled) return;
        settled = true;
        fn();
      };
      const req = https.request(
        {
          protocol: 'https:',
          hostname,
          port: url.port ? Number(url.port) : 443,
          path: `${url.pathname}${url.search}`,
          method,
          headers: {
            'User-Agent': 'SeefPatchPulse-UpdateSourceCheck/1.0',
            ...(method === 'GET' ? { Range: 'bytes=0-0' } : {}),
          },
          servername: net.isIP(hostname) ? undefined : hostname,
          lookup: (_host, opts, cb) => {
            if (typeof opts === 'object' && opts !== null && opts.all) {
              cb(null, [{ address, family }]);
              return;
            }
            cb(null, address, family);
          },
        },
        (res) => {
          const status = res.statusCode || 0;
          res.destroy();
          req.destroy();
          done(() => resolve(status));
        }
      );
      req.setTimeout(timeoutMs, () => {
        req.destroy(new Error(`${label} timed out.`));
      });
      req.on('error', (err) => done(() => reject(err)));
      req.end();
    });

  let statusCode = await sendProbe('HEAD');
  if (statusCode === 405 || statusCode === 403 || statusCode === 400) {
    statusCode = await sendProbe('GET');
  }
  return { statusCode, reachable: statusCode >= 200 && statusCode < 400 };
}

const VALID_CATEGORIES = new Set<UpdateSourceCategoryId>(
  UPDATE_SOURCE_CATEGORIES.map((c) => c.id)
);
const VALID_PROTOCOLS = new Set<UpdateSourceProtocol>(['HTTPS', 'HTTP/HTTPS', 'API']);

function isCheckableConcreteUrl(raw?: string): raw is string {
  if (!raw) return false;
  const trimmed = raw.trim();
  if (!trimmed.startsWith('https://')) return false;
  if (trimmed.includes('{') || trimmed.includes('}') || trimmed.includes('*')) return false;
  return true;
}

export function createUpdateSourcesRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  router.get('/update-sources', (_req, res) => {
    const db = getDatabase();
    res.json({
      categories: UPDATE_SOURCE_CATEGORIES,
      sources: UPDATE_SOURCE_ENTRIES,
      customSources: db.customUpdateSources ?? [],
      feedUrls: {
        msrcUpdatesUrl: PATCH_FEED_URLS.msrcUpdatesUrl,
        cisaKevUrl: PATCH_FEED_URLS.cisaKevUrl,
        firstEpssBaseUrl: PATCH_FEED_URLS.firstEpssBaseUrl,
        nvdCveBaseUrl: PATCH_FEED_URLS.nvdCveBaseUrl,
        msCatalogSearchBaseUrl: PATCH_FEED_URLS.msCatalogSearchBaseUrl,
        msCatalogDownloadDialogUrl: PATCH_FEED_URLS.msCatalogDownloadDialogUrl,
      },
      lastFeedSyncAt: db.settings.lastFeedSyncAt ?? null,
    });
  });

  router.post(
    '/update-sources/check',
    requireRole(['Administrator', 'Operator']),
    asyncHandler(async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const requestedIds = Array.isArray(req.body?.sourceIds)
        ? (req.body.sourceIds as unknown[]).map((id) => String(id || '').trim()).filter(Boolean)
        : [];
      const customSources = db.customUpdateSources ?? [];
      const allEntries: Array<{
        id: string;
        label: string;
        hostPattern: string;
        url?: string;
      }> = [
        ...UPDATE_SOURCE_ENTRIES,
        ...customSources.filter((c) => c.enabled),
      ];

      const targets =
        requestedIds.length > 0
          ? allEntries.filter((e) => requestedIds.includes(e.id))
          : allEntries.filter((e) => isCheckableConcreteUrl(e.url));

      const limited = targets.slice(0, 20);
      const checkedAt = new Date().toISOString();

      const results: UpdateSourceCheckResult[] = await Promise.all(
        limited.map(async (entry): Promise<UpdateSourceCheckResult> => {
          const rawUrl = entry.url?.trim() || null;
          if (!rawUrl || !isCheckableConcreteUrl(rawUrl)) {
            return {
              id: entry.id,
              label: entry.label,
              hostPattern: entry.hostPattern,
              url: rawUrl,
              checked: false,
              reachable: false,
              statusCode: null,
              latencyMs: null,
              checkedAt,
              reason: entry.hostPattern.startsWith('*.')
                ? 'Wildcard allowlist domain (no single URL to ping)'
                : 'Template or non-HTTPS endpoint',
            };
          }

          const started = Date.now();
          try {
            const probe = await probeHttpsReachability(rawUrl, entry.label, 5000);
            return {
              id: entry.id,
              label: entry.label,
              hostPattern: entry.hostPattern,
              url: rawUrl,
              checked: true,
              reachable: probe.reachable,
              statusCode: probe.statusCode,
              latencyMs: Date.now() - started,
              checkedAt,
              error: probe.reachable ? undefined : `HTTP ${probe.statusCode}`,
            };
          } catch (err) {
            return {
              id: entry.id,
              label: entry.label,
              hostPattern: entry.hostPattern,
              url: rawUrl,
              checked: true,
              reachable: false,
              statusCode: null,
              latencyMs: Date.now() - started,
              checkedAt,
              error: err instanceof Error ? err.message : 'Network error',
            };
          }
        })
      );

      res.json({ checkedAt, results });
    })
  );

  router.post(
    '/update-sources/custom',
    requireRole(['Administrator']),
    asyncHandler(async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const body = (req.body ?? {}) as Partial<CustomUpdateSource>;

      const label = String(body.label || '').trim().slice(0, 120);
      const description = String(body.description || '').trim().slice(0, 320);
      const category = String(body.category || 'ms-catalog') as UpdateSourceCategoryId;
      const protocol = String(body.protocol || 'HTTPS') as UpdateSourceProtocol;
      const rawUrl = String(body.url || '').trim();
      const rawHost = String(body.hostPattern || '').trim();

      if (!label) {
        res.status(400).json({ error: 'Source name is required.' });
        return;
      }
      if (!VALID_CATEGORIES.has(category)) {
        res.status(400).json({ error: 'Invalid update source category.' });
        return;
      }
      if (!VALID_PROTOCOLS.has(protocol)) {
        res.status(400).json({ error: 'Invalid protocol value.' });
        return;
      }

      let validatedUrl: string | undefined;
      let hostPattern = rawHost ? normalizeHostInput(rawHost) : null;
      if (rawUrl) {
        try {
          const parsed = await validateSafeHttpsUrl(rawUrl, 'Update Source URL');
          validatedUrl = parsed.toString();
          if (!hostPattern) {
            hostPattern = normalizeHostInput(parsed.hostname);
          }
        } catch (err) {
          res.status(400).json({
            error: err instanceof Error ? err.message : 'Invalid HTTPS update source URL.',
          });
          return;
        }
      }

      if (!hostPattern) {
        res.status(400).json({
          error:
            'Enter a valid domain (for example, download.vendor.com or *.vendorcdn.com) or an HTTPS URL.',
        });
        return;
      }

      const now = new Date().toISOString();
      const entry: CustomUpdateSource = {
        id: `custom-src-${crypto.randomUUID().slice(0, 8)}`,
        category,
        label,
        hostPattern,
        ...(validatedUrl ? { url: validatedUrl } : {}),
        description: description || 'Custom administrator-configured update or vendor download endpoint.',
        protocol,
        allowBinaryDownload: Boolean(body.allowBinaryDownload),
        enabled: body.enabled !== false,
        createdAt: now,
        updatedAt: now,
      };

      if (!db.customUpdateSources) db.customUpdateSources = [];
      db.customUpdateSources.push(entry);

      appendAudit(
        db,
        actor,
        'UPDATE_SOURCE_ADDED',
        'UpdateSources',
        entry.id,
        entry.label,
        'None',
        `${entry.hostPattern}${entry.url ? ` (${entry.url})` : ''}`,
        'Added custom update source endpoint'
      );
      persistDatabase();
      res.status(201).json(entry);
    })
  );

  router.patch(
    '/update-sources/custom/:id',
    requireRole(['Administrator']),
    asyncHandler(async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const list = db.customUpdateSources ?? [];
      const existing = list.find((s) => s.id === req.params.id);
      if (!existing) {
        res.status(404).json({ error: 'Custom update source not found.' });
        return;
      }

      const body = (req.body ?? {}) as Partial<CustomUpdateSource>;
      const before = `${existing.label} (${existing.hostPattern}, enabled=${existing.enabled})`;

      if (body.label !== undefined) {
        const label = String(body.label).trim().slice(0, 120);
        if (!label) {
          res.status(400).json({ error: 'Source name cannot be empty.' });
          return;
        }
        existing.label = label;
      }
      if (body.description !== undefined) {
        existing.description = String(body.description).trim().slice(0, 320);
      }
      if (body.category !== undefined) {
        if (!VALID_CATEGORIES.has(body.category)) {
          res.status(400).json({ error: 'Invalid update source category.' });
          return;
        }
        existing.category = body.category;
      }
      if (body.protocol !== undefined) {
        if (!VALID_PROTOCOLS.has(body.protocol)) {
          res.status(400).json({ error: 'Invalid protocol value.' });
          return;
        }
        existing.protocol = body.protocol;
      }
      if (body.url !== undefined) {
        const rawUrl = String(body.url || '').trim();
        if (!rawUrl) {
          delete existing.url;
        } else {
          try {
            const parsed = await validateSafeHttpsUrl(rawUrl, 'Update Source URL');
            existing.url = parsed.toString();
          } catch (err) {
            res.status(400).json({
              error: err instanceof Error ? err.message : 'Invalid HTTPS update source URL.',
            });
            return;
          }
        }
      }
      if (body.hostPattern !== undefined) {
        const normalized = normalizeHostInput(String(body.hostPattern));
        if (!normalized) {
          res.status(400).json({ error: 'Invalid host pattern.' });
          return;
        }
        existing.hostPattern = normalized;
      }
      if (body.allowBinaryDownload !== undefined) {
        existing.allowBinaryDownload = Boolean(body.allowBinaryDownload);
      }
      if (body.enabled !== undefined) {
        existing.enabled = Boolean(body.enabled);
      }
      existing.updatedAt = new Date().toISOString();

      appendAudit(
        db,
        actor,
        'UPDATE_SOURCE_UPDATED',
        'UpdateSources',
        existing.id,
        existing.label,
        before,
        `${existing.label} (${existing.hostPattern}, enabled=${existing.enabled})`,
        'Updated custom update source endpoint'
      );
      persistDatabase();
      res.json(existing);
    })
  );

  router.delete(
    '/update-sources/custom/:id',
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const list = db.customUpdateSources ?? [];
      const idx = list.findIndex((s) => s.id === req.params.id);
      if (idx === -1) {
        res.status(404).json({ error: 'Custom update source not found.' });
        return;
      }
      const [removed] = list.splice(idx, 1);
      appendAudit(
        db,
        actor,
        'UPDATE_SOURCE_DELETED',
        'UpdateSources',
        removed.id,
        removed.label,
        `${removed.label} (${removed.hostPattern})`,
        'Deleted',
        'Removed custom update source endpoint'
      );
      persistDatabase();
      res.json({ ok: true, id: removed.id });
    }
  );

  return router;
}
