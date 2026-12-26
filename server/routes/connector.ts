import crypto from 'node:crypto';
import { Router } from 'express';
import { buildStandaloneAgentScript } from '../services/agentScript.ts';
import { appendAudit, getDatabase, persistDatabase } from '../engine/context.ts';
import { applyConnectorJobResult } from '../engine/deployments/index.ts';
import { recordDailyTrendSnapshot } from '../engine/reporting.ts';
import {
  assessAllAssetsAgainstUpdates,
  upsertConnectorHostAsset,
  type HostTelemetryPayload,
} from '../feeds/index.ts';
import {
  type AuthedRequest,
  type ConnectorAuthedRequest,
  requireAuth,
  requireConnectorAuth,
  requireRole,
  triggerAlertWebhookAsync,
} from '../security/middleware.ts';
import {
  getPlatformState,
  persistPlatformState,
  registerConnectorInPlatform,
  removeConnectorFromPlatform,
  revokeConnectorInPlatform,
} from '../storage/index.ts';
import { deriveConnectorHmacKey, issueConnectorToken } from '../security/vault.ts';

export function createConnectorRouter(): Router {
  const router = Router();

  // Admin console connector management (strictly requires console session + Administrator)
  const adminRouter = Router();
  adminRouter.use(requireAuth, requireRole(['Administrator']));

  adminRouter.post('/', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const { name, site, hostname } = (req.body || {}) as {
      name?: string;
      site?: string;
      hostname?: string;
    };
    if (!name?.trim() || !site?.trim()) {
      res.status(400).json({ error: 'Connector name and site are required.' });
      return;
    }
    const connId = `conn-${crypto.randomUUID().slice(0, 8)}`;
    const tenantId = req.tenantId!;
    const tokenVersion = registerConnectorInPlatform(connId, tenantId, site.trim());
    const { token, expiresAt } = issueConnectorToken(
      connId,
      site.trim(),
      db.settings.connectorTokenTtlMinutes,
      tenantId,
      tokenVersion
    );
    const payloadSigningKey = deriveConnectorHmacKey(connId, tenantId, tokenVersion);
    const connector = {
      id: connId,
      name: name.trim(),
      site: site.trim(),
      hostname: hostname?.trim() || `${site.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-')}-conn`,
      version: 'Pending connection',
      status: 'Offline' as const,
      authMode: 'Short-Lived Signed Token (HTTPS Outbound)',
      tokenExpiresAt: expiresAt,
      lastHeartbeatAt: new Date().toISOString(),
      capabilities: ['Local Host Agent', 'AD / WinRM', 'WMI / CIM', 'SNMPv3', 'SSH', 'Vendor REST API'],
      managedAssetCount: db.assets.filter((a) => a.site === site.trim()).length,
    };
    db.connectors.unshift(connector);

    appendAudit(
      db,
      actor,
      'CONNECTOR_REGISTERED',
      'Connector',
      connId,
      connector.name,
      'None',
      `Site ${connector.site} (awaiting outbound heartbeat)`,
      'Administrator registered new On-Premises Connector'
    );
    persistDatabase();
    res.status(201).json({ connector, token, payloadSigningKey, expiresAt });
  });

  adminRouter.post('/:id/rotate-token', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const conn = db.connectors.find((c) => c.id === req.params.id);
    if (!conn) {
      res.status(404).json({ error: 'Connector not found.' });
      return;
    }
    const nextVersion = registerConnectorInPlatform(conn.id, tenantId, conn.site);
    const { token, expiresAt } = issueConnectorToken(
      conn.id,
      conn.site,
      db.settings.connectorTokenTtlMinutes,
      tenantId,
      nextVersion
    );
    const payloadSigningKey = deriveConnectorHmacKey(conn.id, tenantId, nextVersion);
    conn.tokenExpiresAt = expiresAt;
    appendAudit(
      db,
      actor,
      'CONNECTOR_TOKEN_ROTATED',
      'Connector',
      conn.id,
      conn.name,
      'Previous token',
      `New short-lived token v${nextVersion} (expires ${expiresAt})`,
      'Administrator rotated short-lived connector token (prior token revoked)'
    );
    persistDatabase();
    res.json({ connectorId: conn.id, token, payloadSigningKey, expiresAt });
  });

  adminRouter.patch('/:id', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const conn = db.connectors.find((c) => c.id === req.params.id);
    if (!conn) {
      res.status(404).json({ error: 'Connector not found.' });
      return;
    }
    const { name, site, hostname } = (req.body || {}) as {
      name?: string;
      site?: string;
      hostname?: string;
    };
    const prev = `${conn.name} (${conn.site}, ${conn.hostname})`;
    if (name?.trim()) conn.name = name.trim().slice(0, 80);
    if (site?.trim()) {
      conn.site = site.trim().slice(0, 80);
      const reg = getPlatformState().connectorRegistry[conn.id];
      if (reg && reg.tenantId === req.tenantId!) {
        reg.site = conn.site;
        persistPlatformState();
      }
      conn.managedAssetCount = db.assets.filter(
        (a) => a.connectorId === conn.id || (!a.connectorId && a.site === conn.site)
      ).length;
    }
    if (hostname?.trim()) conn.hostname = hostname.trim().slice(0, 120);
    appendAudit(
      db,
      actor,
      'CONNECTOR_UPDATED',
      'Connector',
      conn.id,
      conn.name,
      prev,
      `${conn.name} (${conn.site}, ${conn.hostname})`,
      'Administrator updated connector metadata'
    );
    persistDatabase();
    res.json({ connector: conn });
  });

  adminRouter.post('/:id/revoke', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const conn = db.connectors.find((c) => c.id === req.params.id);
    if (!conn) {
      res.status(404).json({ error: 'Connector not found.' });
      return;
    }
    revokeConnectorInPlatform(conn.id, req.tenantId!);
    conn.status = 'Offline';
    conn.tokenExpiresAt = new Date(0).toISOString();
    appendAudit(
      db,
      actor,
      'CONNECTOR_TOKEN_REVOKED',
      'Connector',
      conn.id,
      conn.name,
      'Active token',
      'Revoked (Offline)',
      'Administrator revoked active connector token without deleting connector history'
    );
    persistDatabase();
    res.json({ connector: conn });
  });

  adminRouter.delete('/:id', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const idx = db.connectors.findIndex((c) => c.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Connector not found.' });
      return;
    }
    const [removed] = db.connectors.splice(idx, 1);
    removeConnectorFromPlatform(removed.id, req.tenantId!);
    appendAudit(
      db,
      actor,
      'CONNECTOR_REVOKED',
      'Connector',
      removed.id,
      removed.name,
      'Registered',
      'Removed & token revoked',
      'Administrator removed connector and revoked its credentials'
    );
    persistDatabase();
    res.json({ ok: true });
  });

  router.use('/connectors', adminRouter);

  // Public standalone inventory & job-executor agent download
  router.get('/connector/agent.mjs', (_req, res) => {
    res.setHeader('Content-Type', 'text/javascript; charset=utf-8');
    res.setHeader('Content-Disposition', 'inline; filename="seefpatchpulse-agent.mjs"');
    res.send(buildStandaloneAgentScript());
  });

  // Outbound connector protocol endpoints (centrally guarded by requireConnectorAuth)
  const agentProtocolRouter = Router();
  agentProtocolRouter.use(requireConnectorAuth);

  agentProtocolRouter.post('/heartbeat', (req: ConnectorAuthedRequest, res) => {
    const db = getDatabase();
    const claims = req.connectorClaims!;
    const conn = db.connectors.find((c) => c.id === claims.connectorId);
    if (!conn) {
      res.status(404).json({ error: 'Connector not registered.' });
      return;
    }
    const { version, capabilities, hostTelemetry } = (req.body || {}) as {
      version?: unknown;
      capabilities?: unknown;
      hostTelemetry?: HostTelemetryPayload;
    };
    if (typeof version === 'string' && version.trim().length > 0 && version.trim().length <= 32) {
      conn.version = version.trim();
    }
    if (Array.isArray(capabilities)) {
      const cleaned = capabilities
        .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
        .map((item) => item.trim().slice(0, 48))
        .slice(0, 10);
      if (cleaned.length > 0) {
        conn.capabilities = cleaned;
      }
    }
    if (hostTelemetry && typeof hostTelemetry.hostname === 'string' && hostTelemetry.hostname.trim()) {
      upsertConnectorHostAsset(db, conn.id, conn.site, hostTelemetry);
      assessAllAssetsAgainstUpdates(db);
    }
    conn.status = 'Online';
    conn.lastHeartbeatAt = new Date().toISOString();
    conn.managedAssetCount = db.assets.filter((a) => a.connectorId === conn.id).length;
    persistDatabase();
    res.json({ ok: true, serverTime: conn.lastHeartbeatAt, managedAssetCount: conn.managedAssetCount });
  });

  agentProtocolRouter.get('/jobs', (req: ConnectorAuthedRequest, res) => {
    const db = getDatabase();
    const claims = req.connectorClaims!;
    const jobs = db.jobs.filter((j) => j.connectorId === claims.connectorId && j.state === 'Queued');
    res.json({ jobs });
  });

  agentProtocolRouter.post('/jobs/:jobId/result', (req: ConnectorAuthedRequest, res) => {
    const db = getDatabase();
    const claims = req.connectorClaims!;
    const job = db.jobs.find((j) => j.id === req.params.jobId && j.connectorId === claims.connectorId);
    if (!job) {
      res.status(404).json({ error: 'Job not found for connector.' });
      return;
    }
    if (job.state === 'Completed' || job.state === 'Failed' || job.state === 'Cancelled') {
      res.status(409).json({ error: `Job already finalized as ${job.state}; replay rejected.` });
      return;
    }

    const { status, completedAt, summary, signature } = (req.body || {}) as {
      status?: string;
      completedAt?: string;
      summary?: string;
      signature?: string;
    };
    if (status !== 'Completed' && status !== 'Failed') {
      res.status(400).json({ error: 'status must be "Completed" or "Failed".' });
      return;
    }
    if (typeof summary !== 'string' || !summary.trim() || summary.length > 2000) {
      res.status(400).json({ error: 'summary must be a non-empty string of at most 2000 characters.' });
      return;
    }
    if (typeof signature !== 'string' || !/^[a-f0-9]{64}$/i.test(signature) || !completedAt) {
      res.status(401).json({ error: 'Invalid or missing connector payload HMAC signature.' });
      return;
    }

    const completedMs = Date.parse(completedAt);
    if (
      !Number.isFinite(completedMs) ||
      completedMs > Date.now() + 5 * 60_000 ||
      Date.now() - completedMs > 24 * 60 * 60_000
    ) {
      res.status(400).json({ error: 'completedAt timestamp is invalid or outside the accepted replay window.' });
      return;
    }

    const payloadSigningKey = deriveConnectorHmacKey(
      claims.connectorId,
      claims.tenantId,
      claims.tokenVersion
    );
    const canonical = JSON.stringify({
      jobId: job.id,
      connectorId: claims.connectorId,
      status,
      completedAt,
      summary,
    });
    const expectedSig = crypto
      .createHmac('sha256', payloadSigningKey)
      .update(canonical)
      .digest('hex');
    const sigBuf = Buffer.from(signature.toLowerCase(), 'utf8');
    const expBuf = Buffer.from(expectedSig.toLowerCase(), 'utf8');
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      res.status(401).json({ error: 'Connector payload HMAC signature verification failed.' });
      return;
    }

    applyConnectorJobResult(db, job, status, summary);
    recordDailyTrendSnapshot(db);
    persistDatabase();
    if (job.deploymentId) {
      const dep = db.deployments.find((d) => d.id === job.deploymentId);
      if (dep && (dep.status === 'Failed' || dep.status === 'Partially Completed' || dep.status === 'Paused')) {
        const connName = db.connectors.find((c) => c.id === claims.connectorId)?.name || claims.connectorId;
        const alertLabel =
          job.jobType === 'Rollback'
            ? `Connector Rollback ${status}: ${dep.name}`
            : 'Deployment Execution Alert';
        triggerAlertWebhookAsync(claims.tenantId, alertLabel, 'Deployment', {
          id: claims.connectorId,
          name: connName,
          role: 'Operator',
        });
      }
    }
    res.json({ ok: true });
  });

  router.use('/connector', agentProtocolRouter);
  return router;
}
