import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import type {
  AssetType,
  Criticality,
  EnvironmentType,
  TenantRecord,
  UserAccount,
  UserRole,
} from '../shared/types.ts';
import { dispatchAlertWebhook } from './alerts.ts';
import { appendAudit, getDatabase, persistDatabase } from './engine/context.ts';
import { computeAlerts } from './engine/reporting.ts';
import {
  getPlatformState,
  getTenantById,
  getTenantDatabase,
  getUserCredential,
  isSessionJtiRevoked,
  runInTenantContext,
  verifyConnectorRegistration,
} from './storage.ts';
import { verifyConnectorToken, verifySessionToken } from './vault.ts';

export interface AuthedRequest extends Request {
  user?: UserAccount;
  tenantId?: string;
  sessionJti?: string;
  sessionExp?: number;
}

export interface ConnectorClaims {
  connectorId: string;
  tenantId: string;
  site: string;
  tokenVersion: number;
}

export interface ConnectorAuthedRequest extends Request {
  connectorClaims?: ConnectorClaims;
}

export const VALID_USER_ROLES: UserRole[] = [
  'Administrator',
  'Operator',
  'Approver',
  'Auditor',
  'Read-only user',
];

export const VALID_SSO_PROVIDERS: TenantRecord['ssoConfig']['provider'][] = [
  'OIDC',
  'Azure AD / Entra ID',
  'Okta',
  'Google Workspace',
  'SAML (Planned)',
];

export const VALID_ASSET_TYPES: AssetType[] = [
  'Linux Server',
  'Windows Server',
  'Windows Desktop',
  'Windows Laptop',
  'macOS Laptop',
  'macOS Desktop',
  'Virtual Machine',
  'Mobile Device',
  'Network Switch',
  'Firewall',
  'Router',
  'Wireless AP',
  'Storage Array',
  'Hypervisor',
  'UPS',
  'Backup Appliance',
];

export const VALID_ENVIRONMENTS: EnvironmentType[] = ['Production', 'Staging', 'Lab', 'Corporate'];
export const VALID_CRITICALITIES: Criticality[] = ['Critical', 'High', 'Medium', 'Low'];
export const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// In-memory brute-force throttle for auth routes with bounded sweep
const loginAttempts = new Map<string, { count: number; resetAt: number }>();

export function checkAuthRateLimit(key: string, maxAttempts = 10, windowMs = 15 * 60_000): boolean {
  const now = Date.now();
  if (loginAttempts.size > 500) {
    for (const [k, v] of loginAttempts.entries()) {
      if (v.resetAt < now) loginAttempts.delete(k);
    }
  }
  const entry = loginAttempts.get(key);
  if (!entry || entry.resetAt < now) {
    loginAttempts.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (entry.count >= maxAttempts) return false;
  entry.count++;
  return true;
}

export function clearAuthRateLimit(key: string): void {
  loginAttempts.delete(key);
}

export function isAuthBypassed(): boolean {
  if (process.env.NODE_ENV === 'production') {
    return false;
  }
  return process.env.PATCHPILOT_REQUIRE_AUTH !== 'true';
}

export type ConsoleAuthResult =
  | {
      ok: true;
      tenantId: string;
      user: UserAccount;
      jti: string;
      exp: number;
    }
  | {
      ok: false;
      status: 401 | 403;
      error: string;
    };

export function authenticateConsoleToken(token: string): ConsoleAuthResult {
  const claims = verifySessionToken(token);
  if (!claims) {
    return { ok: false, status: 401, error: 'Session token invalid or expired. Please sign in again.' };
  }
  if (isSessionJtiRevoked(claims.jti)) {
    return { ok: false, status: 401, error: 'Session has been signed out or revoked.' };
  }
  const tenant = getTenantById(claims.tenantId);
  if (!tenant) {
    return { ok: false, status: 401, error: 'Workspace no longer exists.' };
  }
  if (tenant.subscriptionStatus === 'Suspended') {
    return { ok: false, status: 403, error: 'Workspace is suspended. Contact your administrator.' };
  }

  const db = getTenantDatabase(claims.tenantId);
  const user = db.users.find((u) => u.id === claims.userId && u.active);
  if (!user) {
    return { ok: false, status: 401, error: 'Account inactive or not found.' };
  }

  const cred = getUserCredential(claims.tenantId, user.id);
  if (cred) {
    if (claims.tokenVersion !== cred.tokenVersion) {
      return {
        ok: false,
        status: 401,
        error: 'Session invalidated after password or role change.',
      };
    }
  } else {
    const envAdminPasscode = process.env.PATCHPILOT_ADMIN_PASSCODE?.trim() || '';
    const primaryTenantId = getPlatformState().tenants[0]?.id;
    const allowedEnvAdmin =
      Boolean(envAdminPasscode) &&
      user.role === 'Administrator' &&
      claims.tenantId === primaryTenantId &&
      claims.tokenVersion === 1;
    if (!allowedEnvAdmin) {
      return {
        ok: false,
        status: 401,
        error: 'Session invalid: account credential record missing.',
      };
    }
  }

  return {
    ok: true,
    tenantId: claims.tenantId,
    user,
    jti: claims.jti,
    exp: claims.exp,
  };
}

function attachBypassedAdmin(req: AuthedRequest, res: Response, next: NextFunction): void {
  const p = getPlatformState();
  const tenant = p.tenants[0];
  if (!tenant) {
    res.status(500).json({ error: 'Default workspace not initialized.' });
    return;
  }
  runInTenantContext(tenant.id, () => {
    const db = getTenantDatabase(tenant.id);
    const adminUser =
      db.users.find((u) => u.role === 'Administrator' && u.active) ||
      db.users.find((u) => u.active) ||
      db.users[0];
    if (!adminUser) {
      res.status(500).json({ error: 'Default workspace user missing.' });
      return;
    }
    req.user = adminUser;
    req.tenantId = tenant.id;
    next();
  });
}

export function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (req.user && req.tenantId) {
    next();
    return;
  }
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    if (isAuthBypassed()) {
      attachBypassedAdmin(req, res, next);
      return;
    }
    res.status(401).json({ error: 'Authentication required (missing Bearer session token).' });
    return;
  }
  const token = authHeader.slice(7).trim();
  const auth = authenticateConsoleToken(token);
  if (!auth.ok) {
    res.status(auth.status).json({ error: auth.error });
    return;
  }

  runInTenantContext(auth.tenantId, () => {
    req.user = auth.user;
    req.tenantId = auth.tenantId;
    req.sessionJti = auth.jti;
    req.sessionExp = auth.exp;
    next();
  });
}

export function requireRole(allowedRoles: UserRole[]) {
  return (req: AuthedRequest, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    if (req.user.role === 'Administrator' || allowedRoles.includes(req.user.role)) {
      next();
      return;
    }
    res.status(403).json({
      error: `Access denied for role "${req.user.role}". Required role: ${allowedRoles.join(' or ')}.`,
    });
  };
}

export function requireWritableMode(_req: AuthedRequest, res: Response, next: NextFunction): void {
  const db = getDatabase();
  if (db.settings.readOnlyMode) {
    res.status(403).json({
      error:
        'Read-Only Inventory Mode is active. Scheduling, deployments, and device changes are disabled.',
    });
    return;
  }
  next();
}

export function requireConnectorAuth(
  req: ConnectorAuthedRequest,
  res: Response,
  next: NextFunction
): void {
  const token = req.headers['x-connector-token'];
  if (typeof token !== 'string') {
    res.status(401).json({ error: 'Missing X-Connector-Token header.' });
    return;
  }
  const claims = verifyConnectorToken(token);
  if (!claims) {
    res.status(401).json({ error: 'Connector token invalid or expired.' });
    return;
  }
  const headerId = req.headers['x-connector-id'];
  if (typeof headerId === 'string' && headerId !== claims.connectorId) {
    res.status(403).json({ error: 'Connector ID mismatch.' });
    return;
  }
  if (!verifyConnectorRegistration(claims.connectorId, claims.tenantId, claims.tokenVersion)) {
    res.status(401).json({ error: 'Connector token revoked or connector removed.' });
    return;
  }
  req.connectorClaims = claims;
  runInTenantContext(claims.tenantId, next);
}

export const exportReceipts = new Map<
  string,
  { tenantId: string; userId: string; filename: string; expiresAt: number }
>();

export const activeDomainScanControllers = new Map<string, AbortController>();

export function pruneExportReceipts(): void {
  const now = Date.now();
  for (const [key, val] of exportReceipts.entries()) {
    if (val.expiresAt < now) exportReceipts.delete(key);
  }
}

export function abortTenantDomainScans(tenantId: string): void {
  for (const [scanKey, ctrl] of activeDomainScanControllers.entries()) {
    if (scanKey.startsWith(`${tenantId}:`)) {
      ctrl.abort();
      activeDomainScanControllers.delete(scanKey);
    }
  }
}

export function upsertRingMember(
  db: ReturnType<typeof getDatabase>,
  assetId: string,
  ringId: string
): void {
  const existing = db.ringMembers.find((m) => m.assetId === assetId);
  const now = new Date().toISOString();
  if (existing) {
    existing.ringId = ringId;
    existing.assignedBy = 'Manual';
    existing.assignedAt = now;
  } else {
    db.ringMembers.push({
      id: `rm-${crypto.randomUUID().slice(0, 8)}`,
      ringId,
      assetId,
      assignedBy: 'Manual',
      assignedAt: now,
    });
  }
}

export function triggerAlertWebhookAsync(
  tenantId: string,
  eventLabel: string,
  categoryFilter: 'Vulnerability' | 'Deployment' | 'Connector',
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>
): void {
  setImmediate(() => {
    runInTenantContext(tenantId, async () => {
      try {
        const db = getDatabase();
        if (!db.settings.alertWebhookEnabled || !db.settings.alertWebhookUrl?.trim()) return;
        const shouldSend =
          (categoryFilter === 'Vulnerability' && db.settings.alertOnKevMissing) ||
          (categoryFilter === 'Deployment' && db.settings.alertOnDeploymentFailure) ||
          (categoryFilter === 'Connector' && db.settings.alertOnStaleConnector);
        if (!shouldSend) return;

        const matching = computeAlerts(db).filter(
          (a) => a.category === categoryFilter && !a.acknowledged
        );
        if (matching.length === 0) return;

        const res = await dispatchAlertWebhook(db, eventLabel, matching);
        appendAudit(
          db,
          actor,
          res.ok ? 'ALERT_WEBHOOK_DISPATCHED' : 'ALERT_WEBHOOK_FAILED',
          'Alerting',
          'webhook',
          eventLabel,
          `${matching.length} active alert(s)`,
          res.ok ? `HTTP ${res.statusCode}` : res.error || 'Delivery failed',
          `Automatic outbound webhook dispatch for ${categoryFilter}`
        );
        persistDatabase();
      } catch (err) {
        console.error('[alerts] Async webhook dispatch error:', err);
      }
    });
  });
}
