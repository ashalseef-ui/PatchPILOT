import crypto from 'node:crypto';
import type { NextFunction, RequestHandler, Response } from 'express';
import { inferAuditCategory } from '../../shared/logging.ts';
import type { AuditOutcome, LogSeverity, SystemActivitySource } from '../../shared/types/index.ts';
import type { AuthedRequest, ConnectorAuthedRequest } from '../security/middleware.ts';
import {
  DEFAULT_TENANT_ID,
  getTenantDatabase,
  persistTenantDatabase,
  runInTenantContext,
} from '../storage/index.ts';
import {
  appendAudit,
  runWithAuditTracker,
  wasRequestAudited,
} from './auditService.ts';
import { redactSecrets } from './redact.ts';
import { recordSystemLog } from './systemLog.ts';

const NOISY_READ_PATHS = new Set([
  '/api/activity',
  '/api/workspace',
  '/api/dashboard',
  '/api/auth/status',
  '/api/logs-audit/system-logs',
  '/api/logs-audit/events',
]);

function stripQuerySecrets(rawUrl: string): string {
  const clean = (rawUrl || '/').split('?')[0] || '/';
  return redactSecrets(clean);
}

function classifyApiAction(method: string, routePath: string): {
  action: string;
  targetType: string;
  title: string;
} {
  const clean = routePath.replace(/^\/api\/?/, '');
  const segs = clean.split('/').filter(Boolean);
  const resource = segs[0] || 'api';

  if (clean.startsWith('auth/login')) {
    return { action: 'USER_LOGIN_ATTEMPT', targetType: 'Session', title: 'Sign-in attempt' };
  }
  if (clean.startsWith('auth/logout')) {
    return { action: 'USER_LOGOUT', targetType: 'Session', title: 'User signed out' };
  }
  if (clean.startsWith('assets/wake-on-lan')) {
    return { action: 'WAKE_ON_LAN_TRIGGERED', targetType: 'Asset', title: 'Wake-on-LAN triggered' };
  }
  if (clean.includes('/restore-point')) {
    return { action: 'RESTORE_POINT_TRIGGERED', targetType: 'Asset', title: 'System Restore Point action' };
  }
  if (clean.startsWith('activity/') && clean.endsWith('/stop')) {
    return { action: 'ACTIVITY_STOP_REQUESTED', targetType: 'Activity', title: 'Stopped running activity' };
  }
  if (clean === 'activity/stop-all') {
    return { action: 'ACTIVITY_STOP_ALL_REQUESTED', targetType: 'Activity', title: 'Stopped all running activities' };
  }
  if (clean.startsWith('update-sources/check')) {
    return { action: 'UPDATE_SOURCES_CHECKED', targetType: 'UpdateSources', title: 'Checked update source reachability' };
  }
  if (clean.startsWith('deployments/readiness-check')) {
    return { action: 'DEPLOYMENT_READINESS_CHECKED', targetType: 'Deployment', title: 'Checked deployment readiness' };
  }

  const normalizedSlug = segs
    .slice(0, 3)
    .map((s) => s.replace(/[^a-zA-Z0-9]+/g, '_').toUpperCase())
    .join('_');

  return {
    action: `API_${method}_${normalizedSlug || 'ENDPOINT'}`.slice(0, 64),
    targetType: resource.charAt(0).toUpperCase() + resource.slice(1),
    title: `${method} /${clean}`,
  };
}

function resolveOutcomeAndSeverity(
  statusCode: number
): { source: SystemActivitySource; outcome: AuditOutcome; severity: LogSeverity } {
  if (statusCode === 401 || statusCode === 403) {
    return { source: 'security', outcome: 'denied', severity: 'warning' };
  }
  if (statusCode === 429) {
    return { source: 'security', outcome: 'warning', severity: 'warning' };
  }
  if (statusCode >= 500) {
    return { source: 'api', outcome: 'failed', severity: 'error' };
  }
  if (statusCode >= 400) {
    return { source: 'api', outcome: 'failed', severity: 'warning' };
  }
  return { source: 'api', outcome: 'success', severity: 'info' };
}

/**
 * Express middleware mounted on `/api` that wraps every request in an AsyncLocalStorage
 * audit tracker, logs every activity/mutation/export/error to the unified system log,
 * and ensures authenticated mutating requests that didn't emit a domain AuditEvent get
 * an automatic fallback audit record so zero activity goes unlogged.
 */
export function createAuditLoggingMiddleware(): RequestHandler {
  return (req, res, next) => {
    const rawReqId = req.headers['x-request-id'];
    const correlationId =
      typeof rawReqId === 'string' && rawReqId.trim()
        ? rawReqId.trim().slice(0, 64)
        : `req-${crypto.randomUUID().slice(0, 8)}`;
    const startedAt = Date.now();
    res.setHeader('X-Correlation-Id', correlationId);

    runWithAuditTracker(correlationId, () => {
      res.once('finish', () => {
        const method = req.method.toUpperCase();
        const routePath = stripQuerySecrets(req.originalUrl || req.url);
        const statusCode = res.statusCode || 200;
        const durationMs = Math.max(0, Date.now() - startedAt);
        const authedReq = req as AuthedRequest & ConnectorAuthedRequest;
        const tenantId =
          authedReq.tenantId ||
          authedReq.connectorClaims?.tenantId ||
          DEFAULT_TENANT_ID;
        const actor = authedReq.user;

        const isHeartbeat = routePath === '/api/connector/heartbeat';
        const isMutation = method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS';
        const isDownloadOrExport =
          routePath.includes('export') ||
          routePath.includes('/download') ||
          routePath.startsWith('/api/patch-repo/files') ||
          routePath.startsWith('/api/logs-audit/remote-pc/file');
        const isAuthRoute = routePath.startsWith('/api/auth/');
        const isConnectorRoute = routePath.startsWith('/api/connector');

        const shouldSkipNoise =
          (isHeartbeat && statusCode < 400) ||
          (!isMutation &&
            !isDownloadOrExport &&
            !isAuthRoute &&
            statusCode < 400 &&
            (NOISY_READ_PATHS.has(routePath) || method === 'GET'));

        const classified = classifyApiAction(method, routePath);
        const { source, outcome, severity } = resolveOutcomeAndSeverity(statusCode);
        const resolvedSource: SystemActivitySource =
          isConnectorRoute && source === 'api' ? 'connector' : source;
        const category = inferAuditCategory(classified.action, classified.targetType);

        if (!shouldSkipNoise) {
          recordSystemLog({
            tenantId,
            source: resolvedSource,
            category,
            severity,
            outcome,
            action: classified.action,
            title: classified.title,
            summary: `HTTP ${statusCode} · ${method} ${routePath} (${durationMs}ms)`,
            actorUserId: actor?.id,
            actorName:
              actor?.name ||
              (authedReq.connectorClaims?.connectorId
                ? `Connector:${authedReq.connectorClaims.connectorId}`
                : undefined),
            actorRole: actor?.role,
            targetLabel: routePath,
            method,
            path: routePath,
            statusCode,
            durationMs,
            ip: req.ip || undefined,
            correlationId,
          });
        }

        // Emit automatic audit fallback for authenticated mutations that did not emit a domain audit event
        if (
          isMutation &&
          !isHeartbeat &&
          !wasRequestAudited() &&
          actor &&
          authedReq.tenantId &&
          statusCode < 500 &&
          routePath !== '/api/auth/login'
        ) {
          try {
            runInTenantContext(authedReq.tenantId, () => {
              const db = getTenantDatabase(authedReq.tenantId!);
              appendAudit(
                db,
                actor,
                classified.action,
                classified.targetType,
                routePath,
                classified.title,
                `${method} ${routePath}`,
                `HTTP ${statusCode} (${durationMs}ms)`,
                statusCode >= 400
                  ? `Request completed with status ${statusCode}`
                  : `API mutation recorded automatically via unified audit middleware`,
                correlationId
              );
              persistTenantDatabase(authedReq.tenantId!);
            });
          } catch {
            // Never disrupt post-response processing on fallback audit error
          }
        }
      });

      next();
    });
  };
}
