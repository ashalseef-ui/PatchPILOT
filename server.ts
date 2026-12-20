import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import type {
  ApprovalRequest,
  Asset,
  AssetType,
  AssetUpdate,
  AssetUpdateStatus,
  Criticality,
  DeploymentTarget,
  DomainDiscoveredHost,
  DomainScanRequest,
  EnvironmentType,
  TenantRecord,
  UpdateItem,
  UserAccount,
  UserRole,
} from './shared/types.ts';
import { rankVulnerabilitiesByRisk, resolveRiskSlaTargets } from './shared/risk.ts';
import { isLocalHostAsset, resolveAdapterForAsset } from './server/adapters.ts';
import {
  dispatchAlertWebhook,
  isSmtpConfigured,
  validateAlertWebhookUrl,
} from './server/alerts.ts';
import {
  applyAutoGroupAssignments,
  applySavedAutoGroupRules,
  diffGovernanceSettings,
} from './server/groupRules.ts';
import {
  appendAudit,
  applyApprovalDecision,
  applyConnectorJobResult,
  approveUninstallJob,
  cancelUninstallJob,
  computeAlerts,
  computeDashboardSummary,
  countActiveEligibleApprovers,
  createUninstallJob,
  determineApprovalRequirement,
  evaluatePromotionGate,
  executeUninstallJob,
  getDatabase,
  hasRecentVerifiedBackup,
  persistDatabase,
  recordDailyTrendSnapshot,
  resetDatabase,
  rollbackDeployment,
  runDeploymentExecution,
  sanitizeForExport,
  validateMaintenanceWindowEligibility,
  verifyRebootedDeployment,
} from './server/engine.ts';
import { buildStandaloneReadOnlyAgentScript } from './server/connectorAgent.ts';
import {
  detectLocalDomainContext,
  parseIpv4TargetSpans,
  scanDomainAndNetwork,
} from './server/domainScan.ts';
import { buildFullDatabaseExcelBuffer } from './server/exportExcel.ts';
import {
  assessAllAssetsAgainstUpdates,
  discoverLiveLocalHost,
  syncLiveVulnerabilityFeeds,
  upsertConnectorHostAsset,
  type HostTelemetryPayload,
} from './server/feeds.ts';
import {
  collectRequiredPatchesToRepo,
  computeFileSha256,
  deleteStagedPatchFile,
  downloadPatchFromVerifiedUrl,
  ensurePatchRepoDir,
  findVerifiedStagedPatchForUpdate,
  getPatchRepoHealth,
  getRequiredPatchManifest,
  resolvePatchRepoDir,
  resolveSafeRepoFile,
  scanLocalPatchRepository,
  stagePatchBuffer,
  validateAndConfigurePatchRepoPath,
} from './server/patchRepo.ts';
import { testOidcDiscovery, validateSafeHttpsUrl } from './server/sso.ts';
import {
  PLAN_CATALOG,
  buildPaginatedAssetsResult,
  buildSoftwareCountsByAsset,
  bumpUserTokenVersion,
  checkAssetQuota,
  checkSeatQuota,
  computeTenantUsage,
  getCurrentTenant,
  getCurrentTenantId,
  getPlatformState,
  getStorageHealth,
  getTenantById,
  getTenantDatabase,
  getUserCredential,
  isSessionJtiRevoked,
  issuePasswordResetToken,
  persistPlatformState,
  registerConnectorInPlatform,
  registerNewTenant,
  removeConnectorFromPlatform,
  revokeSessionJti,
  runInTenantContext,
  sanitizeUserForClient,
  setUserCredential,
  verifyConnectorRegistration,
} from './server/storage.ts';
import {
  deleteVaultSecret,
  getVaultSecret,
  hashOpaqueToken,
  hashPassword,
  hasVaultSecret,
  issueConnectorToken,
  signSessionToken,
  storeVaultSecret,
  verifyConnectorToken,
  verifyPassword,
  verifySessionToken,
} from './server/vault.ts';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);

interface AuthedRequest extends Request {
  user?: UserAccount;
  tenantId?: string;
  sessionJti?: string;
  sessionExp?: number;
}

// In-memory brute-force throttle for auth routes
const loginAttempts = new Map<string, { count: number; resetAt: number }>();

function checkAuthRateLimit(key: string, maxAttempts = 10, windowMs = 15 * 60_000): boolean {
  const now = Date.now();
  const entry = loginAttempts.get(key);
  if (!entry || entry.resetAt < now) {
    loginAttempts.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (entry.count >= maxAttempts) return false;
  entry.count++;
  return true;
}

function clearAuthRateLimit(key: string): void {
  loginAttempts.delete(key);
}

function isAuthBypassed(): boolean {
  return process.env.PATCHPILOT_REQUIRE_AUTH !== 'true';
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

const VALID_USER_ROLES: UserRole[] = [
  'Administrator',
  'Operator',
  'Approver',
  'Auditor',
  'Read-only user',
];
const VALID_SSO_PROVIDERS: TenantRecord['ssoConfig']['provider'][] = [
  'OIDC',
  'Azure AD / Entra ID',
  'Okta',
  'Google Workspace',
  'SAML (Planned)',
];
const VALID_ASSET_TYPES: AssetType[] = [
  'Linux Server',
  'Windows Server',
  'Windows Desktop',
  'Network Switch',
  'Firewall',
  'Router',
  'Wireless AP',
  'Storage Array',
  'Hypervisor',
  'UPS',
  'Backup Appliance',
];
const VALID_ENVIRONMENTS: EnvironmentType[] = ['Production', 'Staging', 'Lab', 'Corporate'];
const VALID_CRITICALITIES: Criticality[] = ['Critical', 'High', 'Medium', 'Low'];
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function upsertRingMember(db: ReturnType<typeof getDatabase>, assetId: string, ringId: string): void {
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

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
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
  const claims = verifySessionToken(token);
  if (!claims) {
    if (isAuthBypassed()) {
      attachBypassedAdmin(req, res, next);
      return;
    }
    res.status(401).json({ error: 'Session token invalid or expired. Please sign in again.' });
    return;
  }
  if (isSessionJtiRevoked(claims.jti)) {
    res.status(401).json({ error: 'Session has been signed out or revoked.' });
    return;
  }
  const tenant = getTenantById(claims.tenantId);
  if (!tenant) {
    res.status(401).json({ error: 'Workspace no longer exists.' });
    return;
  }
  if (tenant.subscriptionStatus === 'Suspended') {
    res.status(403).json({ error: 'Workspace is suspended. Contact your administrator.' });
    return;
  }

  runInTenantContext(claims.tenantId, () => {
    const db = getTenantDatabase(claims.tenantId);
    const user = db.users.find((u) => u.id === claims.userId && u.active);
    if (!user) {
      res.status(401).json({ error: 'Account inactive or not found.' });
      return;
    }
    const cred = getUserCredential(claims.tenantId, user.id);
    if (cred && claims.tokenVersion !== cred.tokenVersion) {
      res.status(401).json({ error: 'Session invalidated after password or role change.' });
      return;
    }
    req.user = user;
    req.tenantId = claims.tenantId;
    req.sessionJti = claims.jti;
    req.sessionExp = claims.exp;
    next();
  });
}

function requireRole(allowedRoles: UserRole[]) {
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

const exportReceipts = new Map<
  string,
  { tenantId: string; userId: string; filename: string; expiresAt: number }
>();

const activeDomainScanControllers = new Map<string, AbortController>();

function pruneExportReceipts(): void {
  const now = Date.now();
  for (const [key, val] of exportReceipts.entries()) {
    if (val.expiresAt < now) exportReceipts.delete(key);
  }
}

function triggerAlertWebhookAsync(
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

function requireWritableMode(_req: AuthedRequest, res: Response, next: NextFunction): void {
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

function requireConnectorAuth(req: Request, res: Response, next: NextFunction): void {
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
  (
    req as Request & {
      connectorClaims?: { connectorId: string; tenantId: string; site: string; tokenVersion: number };
    }
  ).connectorClaims = claims;
  runInTenantContext(claims.tenantId, next);
}

async function createServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '35mb' }));

  // =========================================================================
  // Auth, Bootstrap, Multi-Tenant Signup & Session Endpoints
  // =========================================================================
  app.get('/api/auth/status', (_req, res) => {
    const p = getPlatformState();
    const hasAnyPassword = Object.keys(p.userCredentials).length > 0;
    const envAdminPasscode = process.env.PATCHPILOT_ADMIN_PASSCODE?.trim() || '';
    const allowSelfSignup = process.env.PATCHPILOT_ALLOW_SIGNUP !== 'false';
    const firstSso = p.tenants.find((t) => t.ssoConfig?.enabled)?.ssoConfig || null;
    const authDisabled = isAuthBypassed();
    res.json({
      needsBootstrap: !authDisabled && !p.bootstrapClaimed && !hasAnyPassword && !envAdminPasscode,
      envAdminPasscodeSet: Boolean(envAdminPasscode),
      allowSelfSignup,
      tenantCount: p.tenants.length,
      authDisabled,
      ssoHint: firstSso
        ? {
            enabled: true,
            provider: firstSso.provider,
            domainHint: firstSso.domainHint,
          }
        : null,
    });
  });

  app.post('/api/auth/bootstrap', (req, res) => {
    const p = getPlatformState();
    const envAdminPasscode = process.env.PATCHPILOT_ADMIN_PASSCODE?.trim() || '';
    const hasAnyPassword = Object.keys(p.userCredentials).length > 0;
    if (p.bootstrapClaimed || hasAnyPassword || envAdminPasscode) {
      res.status(409).json({ error: 'Initial administrator setup has already been completed.' });
      return;
    }

    const ipKey = `bootstrap:${req.ip || 'local'}`;
    if (!checkAuthRateLimit(ipKey, 8, 15 * 60_000)) {
      res.status(429).json({ error: 'Too many setup attempts. Please wait and retry.' });
      return;
    }

    const { orgName, name, email, password } = (req.body || {}) as {
      orgName?: string;
      name?: string;
      email?: string;
      password?: string;
    };
    const cleanEmail = (email || '').trim().toLowerCase();
    const cleanName = (name || '').trim();
    const cleanOrg = (orgName || '').trim();

    if (!cleanOrg || !cleanName || !cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      res.status(400).json({ error: 'Organization name, full name, and valid email are required.' });
      return;
    }
    if (!password || password.length < 8) {
      res.status(400).json({ error: 'Administrator password must be at least 8 characters.' });
      return;
    }

    const tenant = p.tenants[0];
    if (!tenant) {
      res.status(500).json({ error: 'Default workspace not initialized.' });
      return;
    }

    runInTenantContext(tenant.id, () => {
      const db = getTenantDatabase(tenant.id);
      const adminUser = db.users.find((u) => u.role === 'Administrator') || db.users[0];
      if (!adminUser) {
        res.status(500).json({ error: 'Default administrator account missing.' });
        return;
      }

      // Remove old placeholder email mapping if changing email
      delete p.emailIndex[adminUser.email.trim().toLowerCase()];

      adminUser.name = cleanName;
      adminUser.email = cleanEmail;
      adminUser.tenantId = tenant.id;
      adminUser.active = true;
      adminUser.lastLoginAt = new Date().toISOString();

      tenant.name = cleanOrg;
      tenant.billingEmail = cleanEmail;
      tenant.updatedAt = new Date().toISOString();
      db.settings.orgName = cleanOrg;

      const cred = setUserCredential(tenant.id, adminUser, hashPassword(password), false);
      cred.lastLoginAt = adminUser.lastLoginAt;
      p.bootstrapClaimed = true;
      persistPlatformState();

      const { token } = signSessionToken({
        tenantId: tenant.id,
        userId: adminUser.id,
        role: adminUser.role,
        name: adminUser.name,
        email: adminUser.email,
        tokenVersion: cred.tokenVersion,
      });

      appendAudit(
        db,
        adminUser,
        'ADMIN_WORKSPACE_CLAIMED',
        'Tenant',
        tenant.id,
        tenant.name,
        'Unclaimed initial instance',
        `Claimed by ${adminUser.email}`,
        'One-time first-run administrator password setup completed'
      );
      persistDatabase();

      res.status(201).json({
        token,
        user: sanitizeUserForClient(adminUser, tenant.id),
        tenant,
      });
    });
  });

  app.post('/api/auth/signup-tenant', (req, res) => {
    if (process.env.PATCHPILOT_ALLOW_SIGNUP === 'false') {
      res.status(403).json({ error: 'Self-service workspace signup is disabled on this server.' });
      return;
    }
    const ipKey = `signup:${req.ip || 'local'}`;
    if (!checkAuthRateLimit(ipKey, 6, 60 * 60_000)) {
      res.status(429).json({ error: 'Too many signup attempts. Please try again later.' });
      return;
    }
    const { orgName, name, email, password, planTier } = (req.body || {}) as {
      orgName?: string;
      name?: string;
      email?: string;
      password?: string;
      planTier?: TenantRecord['planTier'];
    };
    const cleanEmail = (email || '').trim().toLowerCase();
    if (!orgName?.trim() || !name?.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      res.status(400).json({ error: 'Workspace name, full name, and valid email are required.' });
      return;
    }
    if (!password || password.length < 8) {
      res.status(400).json({ error: 'Password must be at least 8 characters.' });
      return;
    }
    try {
      const { tenant, adminUser } = registerNewTenant({
        name: orgName.trim(),
        adminName: name.trim(),
        adminEmail: cleanEmail,
        adminPasswordHash: hashPassword(password),
        planTier: planTier && PLAN_CATALOG[planTier] ? planTier : 'Starter',
      });
      const { token } = signSessionToken({
        tenantId: tenant.id,
        userId: adminUser.id,
        role: adminUser.role,
        name: adminUser.name,
        email: adminUser.email,
        tokenVersion: 1,
      });
      runInTenantContext(tenant.id, () => {
        const db = getTenantDatabase(tenant.id);
        appendAudit(
          db,
          adminUser,
          'TENANT_CREATED',
          'Tenant',
          tenant.id,
          tenant.name,
          'None',
          `${tenant.planTier} (${tenant.subscriptionStatus})`,
          'Self-service organization workspace provisioned'
        );
        persistDatabase();
      });
      res.status(201).json({
        token,
        user: sanitizeUserForClient(adminUser, tenant.id),
        tenant,
      });
    } catch (err) {
      res.status(409).json({
        error: err instanceof Error ? err.message : 'Unable to create workspace.',
      });
    }
  });

  app.post('/api/auth/login', (req, res) => {
    const { email, password } = (req.body || {}) as { email?: string; password?: string };
    const cleanEmail = (email || '').trim().toLowerCase();
    const rateKey = `login:${req.ip || 'local'}:${cleanEmail}`;
    if (!checkAuthRateLimit(rateKey, 10, 15 * 60_000)) {
      res.status(429).json({ error: 'Too many failed login attempts. Try again in 15 minutes.' });
      return;
    }
    if (!cleanEmail || !password) {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }

    const p = getPlatformState();
    const mapping = p.emailIndex[cleanEmail];
    const envAdminPasscode = process.env.PATCHPILOT_ADMIN_PASSCODE?.trim() || '';

    // Allow env admin passcode override strictly for the first tenant's admin account
    if (!mapping) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    const tenant = getTenantById(mapping.tenantId);
    if (!tenant || tenant.subscriptionStatus === 'Suspended') {
      res.status(403).json({ error: 'Workspace unavailable or suspended.' });
      return;
    }

    runInTenantContext(mapping.tenantId, () => {
      const db = getTenantDatabase(mapping.tenantId);
      const user = db.users.find((u) => u.id === mapping.userId && u.active);
      if (!user) {
        res.status(401).json({ error: 'Account inactive or invalid credentials.' });
        return;
      }
      const cred = getUserCredential(mapping.tenantId, user.id);

      let authenticated = false;
      if (cred?.passwordHash && verifyPassword(password, cred.passwordHash)) {
        authenticated = true;
      } else if (
        envAdminPasscode &&
        user.role === 'Administrator' &&
        mapping.tenantId === p.tenants[0]?.id &&
        (() => {
          const a = Buffer.from(password);
          const b = Buffer.from(envAdminPasscode);
          return a.length === b.length && crypto.timingSafeEqual(a, b);
        })()
      ) {
        authenticated = true;
      }

      if (!authenticated) {
        res.status(401).json({ error: 'Invalid email or password.' });
        return;
      }

      clearAuthRateLimit(rateKey);
      const now = new Date().toISOString();
      user.lastLoginAt = now;
      if (cred) {
        cred.lastLoginAt = now;
        persistPlatformState();
      }

      const tokenVersion = cred?.tokenVersion || 1;
      const { token } = signSessionToken({
        tenantId: tenant.id,
        userId: user.id,
        role: user.role,
        name: user.name,
        email: user.email,
        tokenVersion,
      });

      appendAudit(
        db,
        user,
        'USER_SIGNED_IN',
        'User',
        user.id,
        `${user.name} (${user.role})`,
        'Signed out',
        `Authenticated session (${tenant.slug})`,
        'User signed in with verified credentials'
      );
      persistDatabase();

      res.json({
        token,
        user: sanitizeUserForClient(user, tenant.id),
        tenant,
      });
    });
  });

  app.post('/api/auth/logout', requireAuth, (req: AuthedRequest, res) => {
    if (req.sessionJti && req.sessionExp) {
      revokeSessionJti(req.sessionJti, req.sessionExp);
    }
    const db = getDatabase();
    if (req.user) {
      appendAudit(
        db,
        req.user,
        'USER_SIGNED_OUT',
        'User',
        req.user.id,
        req.user.name,
        'Active session',
        'Revoked',
        'User signed out and session token revoked'
      );
      persistDatabase();
    }
    res.json({ ok: true });
  });

  app.post('/api/auth/change-password', requireAuth, (req: AuthedRequest, res) => {
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const { currentPassword, newPassword } = (req.body || {}) as {
      currentPassword?: string;
      newPassword?: string;
    };
    if (!newPassword || newPassword.length < 8) {
      res.status(400).json({ error: 'New password must be at least 8 characters.' });
      return;
    }
    const cred = getUserCredential(tenantId, actor.id);
    if (cred?.passwordHash && (!currentPassword || !verifyPassword(currentPassword, cred.passwordHash))) {
      res.status(401).json({ error: 'Current password is incorrect.' });
      return;
    }
    const updatedCred = setUserCredential(tenantId, actor, hashPassword(newPassword), true);
    const { token } = signSessionToken({
      tenantId,
      userId: actor.id,
      role: actor.role,
      name: actor.name,
      email: actor.email,
      tokenVersion: updatedCred.tokenVersion,
    });
    const db = getDatabase();
    appendAudit(
      db,
      actor,
      'USER_PASSWORD_CHANGED',
      'User',
      actor.id,
      actor.email,
      'Previous credential',
      'Updated scrypt hash (prior sessions revoked)',
      'User changed account password'
    );
    persistDatabase();
    res.json({ ok: true, token });
  });

  app.post('/api/auth/request-reset', (req, res) => {
    const { email } = (req.body || {}) as { email?: string };
    const cleanEmail = (email || '').trim().toLowerCase();
    const rateKey = `reset:${req.ip || 'local'}:${cleanEmail}`;
    if (!checkAuthRateLimit(rateKey, 5, 15 * 60_000)) {
      res.status(429).json({ error: 'Too many reset requests. Please try again later.' });
      return;
    }
    // Always return generic OK to avoid email enumeration.
    const p = getPlatformState();
    const mapping = p.emailIndex[cleanEmail];
    if (mapping && getUserCredential(mapping.tenantId, mapping.userId)) {
      try {
        issuePasswordResetToken(mapping.tenantId, mapping.userId);
      } catch {
        // Ignore persistence errors here to prevent account enumeration.
      }
    }
    res.json({
      ok: true,
      message: process.env.SMTP_HOST
        ? 'If the account exists, a password reset link has been sent.'
        : 'If the account exists, a password reset token has been issued. Contact your workspace administrator or configure SMTP to deliver reset emails.',
    });
  });

  app.post('/api/auth/reset-password', (req, res) => {
    const { email, resetToken, newPassword } = (req.body || {}) as {
      email?: string;
      resetToken?: string;
      newPassword?: string;
    };
    const cleanEmail = (email || '').trim().toLowerCase();
    const rateKey = `reset-confirm:${req.ip || 'local'}:${cleanEmail}`;
    if (!checkAuthRateLimit(rateKey, 10, 15 * 60_000)) {
      res.status(429).json({ error: 'Too many reset attempts. Please try again later.' });
      return;
    }
    if (!cleanEmail || !resetToken?.trim() || !newPassword || newPassword.length < 8) {
      res.status(400).json({ error: 'Email, reset token, and 8+ character password are required.' });
      return;
    }
    const p = getPlatformState();
    const mapping = p.emailIndex[cleanEmail];
    if (!mapping) {
      res.status(400).json({ error: 'Invalid or expired password reset token.' });
      return;
    }
    const cred = getUserCredential(mapping.tenantId, mapping.userId);
    if (
      !cred ||
      !cred.resetTokenHash ||
      !cred.resetTokenExpiresAt ||
      new Date(cred.resetTokenExpiresAt).getTime() < Date.now()
    ) {
      res.status(400).json({ error: 'Invalid or expired password reset token.' });
      return;
    }
    const providedHash = Buffer.from(hashOpaqueToken(resetToken.trim()), 'hex');
    const storedHash = Buffer.from(cred.resetTokenHash, 'hex');
    if (providedHash.length !== storedHash.length || !crypto.timingSafeEqual(providedHash, storedHash)) {
      res.status(400).json({ error: 'Invalid or expired password reset token.' });
      return;
    }
    runInTenantContext(mapping.tenantId, () => {
      const db = getTenantDatabase(mapping.tenantId);
      const user = db.users.find((u) => u.id === mapping.userId);
      if (!user) {
        res.status(404).json({ error: 'Account not found.' });
        return;
      }
      setUserCredential(mapping.tenantId, user, hashPassword(newPassword), true);
      appendAudit(
        db,
        user,
        'USER_PASSWORD_RESET',
        'User',
        user.id,
        user.email,
        'Reset token consumed',
        'New scrypt password saved',
        'Password reset completed via one-time token'
      );
      persistDatabase();
      res.json({ ok: true });
    });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
    const tenant = getCurrentTenant();
    res.json({
      user: sanitizeUserForClient(req.user!, tenant.id),
      tenant,
      usage: computeTenantUsage(tenant.id),
    });
  });

  // =========================================================================
  // Dashboard, Tenant Workspace Snapshot & Server-Side Pagination
  // =========================================================================
  app.get('/api/workspace', requireAuth, (req: AuthedRequest, res) => {
    const tenantId = req.tenantId!;
    const tenant = getCurrentTenant();
    const db = getDatabase();
    const summary = computeDashboardSummary(db);
    const softwareCountsByAsset = buildSoftwareCountsByAsset(db.installedSoftware);
    const includeFullSoftware = req.query.lite !== 'true';
    const auditLimit = Math.min(500, Math.max(50, Number(req.query.auditLimit) || 200));

    res.json({
      summary,
      tenant,
      usage: computeTenantUsage(tenantId),
      storageHealth: getStorageHealth(tenantId),
      users: db.users.map((u) => sanitizeUserForClient(u, tenantId)),
      assets: db.assets,
      installedSoftware: includeFullSoftware ? db.installedSoftware : [],
      softwareCountsByAsset,
      totalSoftwareCount: db.installedSoftware.length,
      updates: db.updates,
      stagedPatches: db.stagedPatches ?? [],
      requiredPatchManifest: getRequiredPatchManifest(db),
      resolvedPatchRepoPath: (() => {
        try {
          return resolvePatchRepoDir(db.settings.localPatchRepoPath);
        } catch {
          return db.settings.localPatchRepoPath;
        }
      })(),
      patchRepoHealth: getPatchRepoHealth(db.settings.localPatchRepoPath),
      assetUpdates: db.assetUpdates,
      rings: db.rings,
      ringMembers: db.ringMembers,
      maintenanceWindows: db.maintenanceWindows,
      deployments: db.deployments,
      deploymentTargets: db.deploymentTargets,
      approvals: db.approvals,
      exclusions: db.exclusions,
      connectors: db.connectors,
      jobs: db.jobs,
      jobEvents: db.jobEvents,
      configurationBackups: db.configurationBackups,
      auditLog: db.auditLog.slice(0, auditLimit),
      totalAuditCount: db.auditLog.length,
      credentialRefs: db.credentialRefs.map((cr) => ({
        ...cr,
        secretPresent: hasVaultSecret(cr.vaultKeyId, tenantId),
      })),
      savedFilters: db.savedFilters,
      settings: db.settings,
      smtpConfigured: isSmtpConfigured(),
      alerts: computeAlerts(db),
      autoGroupRules: db.autoGroupRules ?? [],
      lastAutoGroupUndo: db.lastAutoGroupUndo ?? null,
      discoveryProfiles: db.discoveryProfiles ?? [],
      domainScanJobSummaries: (db.domainScanJobs ?? []).slice(0, 20).map(({ result: _r, ...meta }) => meta),
      uninstallJobs: db.uninstallJobs ?? [],
      currentUser: sanitizeUserForClient(req.user!, tenantId),
    });
  });

  app.get('/api/assets', requireAuth, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const counts = buildSoftwareCountsByAsset(db.installedSoftware);
    const result = buildPaginatedAssetsResult(db.assets, counts, {
      page: Number(req.query.page),
      pageSize: Number(req.query.pageSize),
      search: String(req.query.search || ''),
      groupTag: String(req.query.groupTag || 'ALL'),
      site: String(req.query.site || 'ALL'),
      department: String(req.query.department || 'ALL'),
      assetType: String(req.query.assetType || 'ALL'),
      environment: String(req.query.environment || 'ALL'),
      criticality: String(req.query.criticality || 'ALL'),
      health: String(req.query.health || 'ALL'),
      sortBy: String(req.query.sortBy || 'hostname'),
      sortDir: String(req.query.sortDir || 'asc'),
    });
    res.json({ ...result, softwareCountsByAsset: counts });
  });

  app.get('/api/assets/:id/software', requireAuth, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const asset = db.assets.find((a) => a.id === req.params.id);
    if (!asset) {
      res.status(404).json({ error: 'Asset not found.' });
      return;
    }
    const q = String(req.query.search || '').trim().toLowerCase();
    const category = String(req.query.category || 'ALL');
    const filtered = db.installedSoftware.filter((sw) => {
      if (sw.assetId !== asset.id) return false;
      if (category !== 'ALL' && (sw.sourceCategory || 'On-Device') !== category) return false;
      if (
        q &&
        !sw.name.toLowerCase().includes(q) &&
        !sw.version.toLowerCase().includes(q) &&
        !sw.vendor.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
    const pageSize = Math.min(500, Math.max(1, Number(req.query.pageSize) || 50));
    const total = filtered.length;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const page = Math.min(totalPages, Math.max(1, Number(req.query.page) || 1));
    res.json({
      items: filtered.slice((page - 1) * pageSize, page * pageSize),
      pagination: { page, pageSize, total, totalPages },
    });
  });

  app.get('/api/audit', requireAuth, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const q = String(req.query.search || '').trim().toLowerCase();
    const action = String(req.query.action || 'ALL');
    const dateFrom = String(req.query.dateFrom || '').trim();
    const dateTo = String(req.query.dateTo || '').trim();
    const fromTs = dateFrom ? new Date(dateFrom).getTime() : null;
    const toTs = dateTo ? new Date(`${dateTo}T23:59:59.999Z`).getTime() : null;

    const filtered = db.auditLog.filter((e) => {
      if (action !== 'ALL' && e.action !== action) return false;
      const ts = new Date(e.timestamp).getTime();
      if (fromTs && Number.isFinite(fromTs) && ts < fromTs) return false;
      if (toTs && Number.isFinite(toTs) && ts > toTs) return false;
      if (
        q &&
        !e.actorName.toLowerCase().includes(q) &&
        !e.targetLabel.toLowerCase().includes(q) &&
        !e.action.toLowerCase().includes(q) &&
        !e.reason.toLowerCase().includes(q) &&
        !e.correlationId.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
    const pageSize = Math.min(200, Math.max(1, Number(req.query.pageSize) || 25));
    const total = filtered.length;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const page = Math.min(totalPages, Math.max(1, Number(req.query.page) || 1));
    res.json({
      items: filtered.slice((page - 1) * pageSize, page * pageSize),
      pagination: { page, pageSize, total, totalPages },
    });
  });

  app.get('/api/audit/export-csv', requireAuth, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const q = String(req.query.search || '').trim().toLowerCase();
    const action = String(req.query.action || 'ALL');
    const dateFrom = String(req.query.dateFrom || '').trim();
    const dateTo = String(req.query.dateTo || '').trim();
    const fromTs = dateFrom ? new Date(dateFrom).getTime() : null;
    const toTs = dateTo ? new Date(`${dateTo}T23:59:59.999Z`).getTime() : null;

    const filtered = db.auditLog.filter((e) => {
      if (action !== 'ALL' && e.action !== action) return false;
      const ts = new Date(e.timestamp).getTime();
      if (fromTs && Number.isFinite(fromTs) && ts < fromTs) return false;
      if (toTs && Number.isFinite(toTs) && ts > toTs) return false;
      if (
        q &&
        !e.actorName.toLowerCase().includes(q) &&
        !e.targetLabel.toLowerCase().includes(q) &&
        !e.action.toLowerCase().includes(q) &&
        !e.reason.toLowerCase().includes(q) &&
        !e.correlationId.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });

    const header = [
      'Timestamp',
      'Actor',
      'Role',
      'Action',
      'TargetType',
      'TargetLabel',
      'PreviousValue',
      'NewValue',
      'Reason',
      'CorrelationId',
    ].join(',');
    const lines = filtered.map((e) =>
      [
        e.timestamp,
        e.actorName,
        e.actorRole,
        e.action,
        e.targetType,
        e.targetLabel,
        e.previousValue,
        e.newValue,
        e.reason,
        e.correlationId,
      ]
        .map(sanitizeForExport)
        .join(',')
    );
    const csv = [header, ...lines].join('\r\n');
    const filename = `patchpilot-audit-log-${new Date().toISOString().slice(0, 10)}.csv`;

    appendAudit(
      db,
      actor,
      'AUDIT_LOG_EXPORTED',
      'AuditLog',
      'audit',
      filename,
      `${filtered.length} matching event(s)`,
      'Sanitized CSV exported',
      `Exported filtered audit log (${action}${dateFrom ? `, from ${dateFrom}` : ''}${dateTo ? `, to ${dateTo}` : ''})`
    );
    persistDatabase();

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.send(csv);
  });

  app.post(
    '/api/audit/archive',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const rawDays = Number((req.body as { retentionDays?: number })?.retentionDays);
      const retentionDays =
        Number.isFinite(rawDays) && rawDays >= 1 && rawDays <= 3650
          ? Math.floor(rawDays)
          : db.settings.auditRetentionDays || 365;
      const cutoff = Date.now() - retentionDays * 86400_000;
      const before = db.auditLog.length;
      const kept = db.auditLog.filter((e) => new Date(e.timestamp).getTime() >= cutoff);
      const archivedCount = before - kept.length;
      db.auditLog = kept;
      db.settings.auditRetentionDays = retentionDays;
      appendAudit(
        db,
        actor,
        'AUDIT_LOG_ARCHIVED',
        'AuditLog',
        'retention',
        `Retention ${retentionDays}d`,
        `${before} events`,
        `${kept.length} retained (${archivedCount} pruned)`,
        'Administrator ran audit retention policy cleanup'
      );
      persistDatabase();
      res.json({ ok: true, retentionDays, archivedCount, retainedCount: kept.length });
    }
  );

  app.get('/api/dashboard', requireAuth, (_req, res) => {
    const db = getDatabase();
    res.json(computeDashboardSummary(db));
  });

  // =========================================================================
  // Tenant SaaS Controls (Billing/Quotas, SSO/OIDC Discovery, Storage Health)
  // =========================================================================
  app.get('/api/tenant/overview', requireAuth, (req: AuthedRequest, res) => {
    const tenantId = req.tenantId!;
    res.json({
      tenant: getCurrentTenant(),
      usage: computeTenantUsage(tenantId),
      plans: PLAN_CATALOG,
      storageHealth: getStorageHealth(tenantId),
    });
  });

  app.get('/api/tenant/billing', requireAuth, (req: AuthedRequest, res) => {
    const tenantId = req.tenantId!;
    res.json({
      tenant: getCurrentTenant(),
      usage: computeTenantUsage(tenantId),
      plans: PLAN_CATALOG,
    });
  });

  app.put(
    '/api/tenant/billing',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const actor = req.user!;
      const tenant = getCurrentTenant();
      const { planTier, billingEmail, orgName } = (req.body || {}) as {
        planTier?: TenantRecord['planTier'];
        billingEmail?: string;
        orgName?: string;
      };
      if (planTier !== undefined && !PLAN_CATALOG[planTier]) {
        res.status(400).json({ error: 'Invalid subscription plan tier.' });
        return;
      }
      if (typeof billingEmail === 'string' && billingEmail.trim() && !EMAIL_PATTERN.test(billingEmail.trim())) {
        res.status(400).json({ error: 'Provide a valid billing email address.' });
        return;
      }
      if (typeof orgName === 'string' && !orgName.trim()) {
        res.status(400).json({ error: 'Organization name cannot be blank.' });
        return;
      }
      const prev = `${tenant.name} | ${tenant.planTier} (${tenant.assetQuota} assets, ${tenant.seatQuota} seats)`;
      if (planTier && PLAN_CATALOG[planTier]) {
        const nextPlan = PLAN_CATALOG[planTier];
        tenant.planTier = planTier;
        tenant.assetQuota = nextPlan.assetQuota;
        tenant.seatQuota = nextPlan.seatQuota;
        if (planTier !== 'Starter' && tenant.subscriptionStatus === 'Trial') {
          tenant.subscriptionStatus = process.env.STRIPE_SECRET_KEY?.trim() ? 'Active' : 'Trial';
        }
      }
      if (typeof billingEmail === 'string' && billingEmail.trim()) {
        tenant.billingEmail = billingEmail.trim().toLowerCase();
      }
      if (typeof orgName === 'string' && orgName.trim()) {
        tenant.name = orgName.trim().slice(0, 120);
        const db = getDatabase();
        db.settings.orgName = tenant.name;
      }
      tenant.updatedAt = new Date().toISOString();
      persistPlatformState();

      const db = getDatabase();
      appendAudit(
        db,
        actor,
        'TENANT_BILLING_UPDATED',
        'Tenant',
        tenant.id,
        tenant.name,
        prev,
        `${tenant.name} | ${tenant.planTier} (${tenant.assetQuota} assets, ${tenant.seatQuota} seats)`,
        'Administrator updated workspace plan or billing details'
      );
      persistDatabase();

      res.json({
        tenant,
        usage: computeTenantUsage(tenant.id),
      });
    }
  );

  app.get('/api/tenant/sso', requireAuth, (_req: AuthedRequest, res) => {
    const tenant = getCurrentTenant();
    res.json({
      ssoConfig: {
        ...tenant.ssoConfig,
        hasClientSecret: hasVaultSecret(`sso:${tenant.id}`, tenant.id),
      },
    });
  });

  app.put(
    '/api/tenant/sso',
    requireAuth,
    requireRole(['Administrator']),
    async (req: AuthedRequest, res) => {
      const actor = req.user!;
      const tenant = getCurrentTenant();
      const body = (req.body || {}) as {
        enabled?: boolean;
        provider?: TenantRecord['ssoConfig']['provider'];
        issuerUrl?: string;
        clientId?: string;
        clientSecret?: string;
        domainHint?: string;
        enforceSso?: boolean;
        defaultRole?: UserRole;
      };
      if (typeof body.enabled === 'boolean') tenant.ssoConfig.enabled = body.enabled;
      if (typeof body.provider !== 'undefined') {
        if (!VALID_SSO_PROVIDERS.includes(body.provider)) {
          res.status(400).json({ error: 'Invalid SSO provider value.' });
          return;
        }
        tenant.ssoConfig.provider = body.provider;
      }
      if (typeof body.issuerUrl === 'string') {
        const trimmedIssuer = body.issuerUrl.trim();
        if (trimmedIssuer) {
          try {
            await validateSafeHttpsUrl(trimmedIssuer, 'OIDC Issuer URL');
          } catch (err) {
            res.status(400).json({
              error: err instanceof Error ? err.message : 'Invalid OIDC Issuer URL.',
            });
            return;
          }
        }
        tenant.ssoConfig.issuerUrl = trimmedIssuer;
      }
      if (typeof body.clientId === 'string') tenant.ssoConfig.clientId = body.clientId.trim();
      if (typeof body.domainHint === 'string') {
        tenant.ssoConfig.domainHint = body.domainHint.trim().toLowerCase();
      }
      if (typeof body.enforceSso === 'boolean') tenant.ssoConfig.enforceSso = body.enforceSso;
      if (typeof body.defaultRole !== 'undefined') {
        if (!VALID_USER_ROLES.includes(body.defaultRole)) {
          res.status(400).json({ error: 'Invalid default SSO role.' });
          return;
        }
        tenant.ssoConfig.defaultRole = body.defaultRole;
      }
      if (typeof body.clientSecret === 'string' && body.clientSecret.trim()) {
        storeVaultSecret(`sso:${tenant.id}`, body.clientSecret.trim(), tenant.id);
        tenant.ssoConfig.hasClientSecret = true;
      }
      tenant.updatedAt = new Date().toISOString();
      persistPlatformState();

      const db = getDatabase();
      appendAudit(
        db,
        actor,
        'TENANT_SSO_UPDATED',
        'TenantSSO',
        tenant.id,
        tenant.name,
        'Prior SSO configuration',
        `enabled=${tenant.ssoConfig.enabled}, provider=${tenant.ssoConfig.provider}, issuer=${tenant.ssoConfig.issuerUrl || 'none'}`,
        'Administrator updated workspace SSO/OIDC configuration'
      );
      persistDatabase();

      res.json({
        ssoConfig: {
          ...tenant.ssoConfig,
          hasClientSecret: hasVaultSecret(`sso:${tenant.id}`, tenant.id),
        },
      });
    }
  );

  app.post(
    '/api/tenant/sso/test',
    requireAuth,
    requireRole(['Administrator']),
    async (req: AuthedRequest, res) => {
      const tenant = getCurrentTenant();
      const issuerUrl = String((req.body as { issuerUrl?: string })?.issuerUrl || tenant.ssoConfig.issuerUrl || '').trim();
      if (!issuerUrl) {
        res.status(400).json({ error: 'Provide an HTTPS OIDC Issuer URL to verify.' });
        return;
      }
      try {
        const result = await testOidcDiscovery(issuerUrl);
        tenant.ssoConfig.lastTestedAt = new Date().toISOString();
        tenant.ssoConfig.lastTestStatus = `Verified (${result.issuer})`;
        persistPlatformState();
        res.json(result);
      } catch (err) {
        tenant.ssoConfig.lastTestedAt = new Date().toISOString();
        tenant.ssoConfig.lastTestStatus = `Failed: ${err instanceof Error ? err.message : 'Discovery failed'}`;
        persistPlatformState();
        res.status(400).json({
          error: err instanceof Error ? err.message : 'OIDC discovery test failed.',
        });
      }
    }
  );

  app.get('/api/storage/health', requireAuth, (req: AuthedRequest, res) => {
    res.json(getStorageHealth(req.tenantId!));
  });

  // =========================================================================
  // Assets & Discovery
  // =========================================================================
  app.post(
    '/api/assets/discover-local',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { asset, softwareCount, created } = await discoverLiveLocalHost(db);
      const matchedPairs = assessAllAssetsAgainstUpdates(db);

      appendAudit(
        db,
        actor,
        'LOCAL_HOST_DISCOVERED',
        'Asset',
        asset.id,
        asset.hostname,
        created ? 'Not inventoried' : 'Prior host snapshot',
        `${asset.osOrFirmwareVersion} (${softwareCount} packages inventoried)`,
        'Live local host OS, network, and dpkg package discovery'
      );
      recordDailyTrendSnapshot(db);
      persistDatabase();

      res.status(created ? 201 : 200).json({
        asset,
        softwareCount,
        created,
        matchedPairs,
      });
    }
  );

  app.post(
    '/api/assets/discover',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assetIds } = (req.body || {}) as {
        assetIds?: string[];
      };

      const requestedSelection = Array.isArray(assetIds) && assetIds.length > 0;
      const targets = requestedSelection
        ? db.assets.filter((a) => assetIds.includes(a.id))
        : db.assets;

      if (requestedSelection && targets.length === 0) {
        res.status(404).json({ error: 'No matching assets found to scan.' });
        return;
      }

      let discoveredCount = 0;
      let unreachableCount = 0;
      let queuedConnectorCount = 0;

      const localTargets = targets.filter((a) => isLocalHostAsset(a));
      const remoteTargets = targets.filter((a) => !isLocalHostAsset(a));

      for (const asset of localTargets) {
        await discoverLiveLocalHost(db, asset);
        discoveredCount++;
      }

      const PROBE_CONCURRENCY = 8;
      for (let i = 0; i < remoteTargets.length; i += PROBE_CONCURRENCY) {
        const batch = remoteTargets.slice(i, i + PROBE_CONCURRENCY);
        const batchResults = await Promise.all(
          batch.map(async (asset) => {
            const adapter = resolveAdapterForAsset(asset);
            const result = await adapter.discover(asset);
            return { asset, result };
          })
        );

        for (const { asset, result } of batchResults) {
          if (result.reachable) {
            asset.lastDiscoveryAt = result.timestamp;
            asset.lastScanAt = result.timestamp;
            asset.lastCheckInAt = result.timestamp;
            asset.connectorHealth = 'Healthy';
            asset.discoveryError = null;
            discoveredCount++;
            continue;
          }

          const onlineConn =
            asset.connectorId &&
            asset.connectorId !== 'local-host' &&
            asset.connectorId !== 'direct-probe'
              ? db.connectors.find((c) => c.id === asset.connectorId && c.status === 'Online')
              : undefined;

          if (onlineConn) {
            const existingQueued = db.jobs.find(
              (j) =>
                j.jobType === 'Discovery' &&
                j.connectorId === onlineConn.id &&
                (j.state === 'Queued' || j.state === 'Running') &&
                j.targetAssetIds?.includes(asset.id)
            );
            const jobId = existingQueued?.id || `job-${crypto.randomUUID().slice(0, 8)}`;
            if (!existingQueued) {
              db.jobs.unshift({
                id: jobId,
                deploymentId: null,
                connectorId: onlineConn.id,
                jobType: 'Discovery',
                state: 'Queued',
                targetAssetIds: [asset.id],
                idempotencyKey: `idem-disc-${asset.id}-${Date.now()}`,
                attempts: 0,
                maxRetries: 2,
                timeoutSeconds: 300,
                createdAt: result.timestamp,
                updatedAt: result.timestamp,
              });
            }
            asset.discoveryError = `Direct control-plane probe unreachable (${result.error || 'private network'}); queued Discovery job ${jobId} for Online connector ${onlineConn.name}.`;
            queuedConnectorCount++;
          } else {
            asset.lastDiscoveryAt = result.timestamp;
            asset.lastScanAt = result.timestamp;
            asset.connectorHealth = 'Unreachable';
            asset.discoveryError =
              result.error ?? 'Device unreachable during live network probe';
            unreachableCount++;
          }
        }
      }

      const matchedPairs = assessAllAssetsAgainstUpdates(db);

      appendAudit(
        db,
        actor,
        'DISCOVERY_SCAN_EXECUTED',
        'Discovery',
        'scan-batch',
        `${targets.length} infrastructure asset(s)`,
        'Prior scan state',
        `${discoveredCount} reachable, ${unreachableCount} unreachable${queuedConnectorCount ? `, ${queuedConnectorCount} queued via connector` : ''}`,
        'On-demand live host & network protocol probe scan'
      );
      recordDailyTrendSnapshot(db);
      persistDatabase();

      res.json({
        discoveredCount,
        unreachableCount,
        queuedConnectorCount,
        matchedPairs,
        timestamp: new Date().toISOString(),
      });
    }
  );

  // =========================================================================
  // Manual Read-Only Active Directory & LAN Domain Scan
  // =========================================================================
  app.get(
    '/api/assets/domain-info',
    requireAuth,
    requireRole(['Administrator', 'Operator', 'Auditor', 'Read-only user']),
    async (_req, res) => {
      try {
        const info = await detectLocalDomainContext();
        res.json(info);
      } catch (err) {
        res.status(500).json({
          error: err instanceof Error ? err.message : 'Failed to detect domain context.',
        });
      }
    }
  );

  app.post(
    '/api/assets/domain-scan',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const body = (req.body || {}) as Partial<DomainScanRequest> & {
        bindUsername?: unknown;
        bindPassword?: unknown;
      };
      const ephemeralAdAuth =
        typeof body.bindUsername === 'string' &&
        body.bindUsername.trim() &&
        typeof body.bindPassword === 'string' &&
        body.bindPassword.length > 0
          ? { username: body.bindUsername.trim(), password: body.bindPassword }
          : undefined;
      const abortController = new AbortController();
      const onClose = () => {
        if (!res.writableEnded) {
          abortController.abort();
        }
      };
      res.on('close', onClose);
      try {
        const result = await scanDomainAndNetwork(
          {
            mode: body.mode || 'both',
            domain: typeof body.domain === 'string' ? body.domain : undefined,
            ouFilter: typeof body.ouFilter === 'string' ? body.ouFilter : undefined,
            cidr: typeof body.cidr === 'string' ? body.cidr : undefined,
            maxHosts: body.maxHosts,
            probePorts: body.probePorts,
            ports: Array.isArray(body.ports) ? body.ports : undefined,
            timeoutMs: body.timeoutMs,
            concurrency: body.concurrency,
            delayMs: body.delayMs,
            portProbeMode:
              body.portProbeMode === 'parallel' || body.portProbeMode === 'sequential'
                ? body.portProbeMode
                : undefined,
            includeDisabled: body.includeDisabled,
          },
          db.assets,
          abortController.signal,
          ephemeralAdAuth
        );
        if (res.writableEnded || res.destroyed) return;
        appendAudit(
          db,
          actor,
          'DOMAIN_SCAN_EXECUTED',
          'Discovery',
          'domain-scan',
          result.domainQueried || result.cidrScanned || result.mode,
          'Manual trigger',
          `${result.totalFound} host(s) found (${result.reachableCount} reachable, ${result.newCount} new)${result.aborted ? ' [stopped early]' : ''}`,
          'Manual read-only domain and/or subnet discovery scan'
        );
        persistDatabase();
        res.json(result);
      } catch (err) {
        if (res.writableEnded || res.destroyed) return;
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Domain scan failed.',
        });
      } finally {
        res.off('close', onClose);
      }
    }
  );

  app.post(
    '/api/assets/domain-scan/jobs',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const body = (req.body || {}) as Partial<DomainScanRequest> & {
        bindUsername?: unknown;
        bindPassword?: unknown;
      };
      const ephemeralAdAuth =
        typeof body.bindUsername === 'string' &&
        body.bindUsername.trim() &&
        typeof body.bindPassword === 'string' &&
        body.bindPassword.length > 0
          ? { username: body.bindUsername.trim(), password: body.bindPassword }
          : undefined;
      const mode = body.mode || 'both';
      if (mode !== 'ad' && mode !== 'subnet' && mode !== 'both') {
        res.status(400).json({ error: 'Invalid domain scan mode.' });
        return;
      }
      const cidrTrimmed = typeof body.cidr === 'string' ? body.cidr.trim() : '';
      if (mode === 'subnet' && !cidrTrimmed) {
        res.status(400).json({ error: 'Provide a CIDR range (for example 192.168.1.0/24) for subnet discovery.' });
        return;
      }
      if ((mode === 'subnet' || mode === 'both') && cidrTrimmed) {
        try {
          parseIpv4TargetSpans(cidrTrimmed);
        } catch (err) {
          res.status(400).json({
            error: err instanceof Error ? err.message : 'Invalid CIDR or IPv4 range target.',
          });
          return;
        }
      }
      const reqPayload: DomainScanRequest = {
        mode,
        domain: typeof body.domain === 'string' ? body.domain : undefined,
        ouFilter: typeof body.ouFilter === 'string' ? body.ouFilter : undefined,
        cidr: cidrTrimmed || undefined,
        maxHosts: body.maxHosts,
        probePorts: body.probePorts,
        ports: Array.isArray(body.ports) ? body.ports : undefined,
        timeoutMs: body.timeoutMs,
        concurrency: body.concurrency,
        delayMs: body.delayMs,
        portProbeMode:
          body.portProbeMode === 'parallel' || body.portProbeMode === 'sequential'
            ? body.portProbeMode
            : undefined,
        includeDisabled: body.includeDisabled,
      };
      const jobId = `dscan-${crypto.randomUUID().slice(0, 8)}`;
      const label = reqPayload.domain || reqPayload.cidr || reqPayload.mode.toUpperCase();
      const job = {
        id: jobId,
        status: 'Running' as 'Running' | 'Completed' | 'Cancelled' | 'Failed',
        startedAt: new Date().toISOString(),
        completedAt: null as string | null,
        label,
        request: reqPayload,
        totalFound: 0,
        reachableCount: 0,
        newCount: 0,
        existingCount: 0,
        durationMs: 0,
        warnings: [] as string[],
        error: null as string | null,
        progress: null as { checked: number; total: number; found: number; phase: 'ad' | 'subnet' } | null,
        result: null as Awaited<ReturnType<typeof scanDomainAndNetwork>> | null,
      };
      db.domainScanJobs = [job, ...(db.domainScanJobs ?? [])].slice(0, 20);
      persistDatabase();

      const controller = new AbortController();
      activeDomainScanControllers.set(`${tenantId}:${jobId}`, controller);

      setImmediate(() => {
        runInTenantContext(tenantId, async () => {
          const startedMs = Date.now();
          try {
            const tenantDb = getDatabase();
            const activeJob = (tenantDb.domainScanJobs ?? []).find((j) => j.id === jobId);
            const result = await scanDomainAndNetwork(
              reqPayload,
              tenantDb.assets,
              controller.signal,
              ephemeralAdAuth,
              (progress) => {
                if (activeJob && activeJob.status === 'Running') {
                  activeJob.progress = progress;
                  activeJob.totalFound = progress.found;
                }
              }
            );
            const target = (tenantDb.domainScanJobs ?? []).find((j) => j.id === jobId);
            if (target) {
              target.status = result.aborted ? 'Cancelled' : 'Completed';
              target.completedAt = new Date().toISOString();
              target.totalFound = result.totalFound;
              target.reachableCount = result.reachableCount;
              target.newCount = result.newCount;
              target.existingCount = result.existingCount;
              target.durationMs = result.durationMs;
              target.warnings = result.warnings;
              target.progress = null;
              target.result = result;
            }
            appendAudit(
              tenantDb,
              actor,
              'DOMAIN_SCAN_EXECUTED',
              'Discovery',
              jobId,
              result.domainQueried || result.cidrScanned || result.mode,
              'Background scan job',
              `${result.totalFound} host(s) found (${result.reachableCount} reachable, ${result.newCount} new)${result.aborted ? ' [stopped early]' : ''}`,
              'Manual read-only domain/subnet discovery job'
            );
            persistDatabase();
          } catch (err) {
            const tenantDb = getDatabase();
            const target = (tenantDb.domainScanJobs ?? []).find((j) => j.id === jobId);
            if (target) {
              target.status = controller.signal.aborted ? 'Cancelled' : 'Failed';
              target.completedAt = new Date().toISOString();
              target.durationMs = Date.now() - startedMs;
              target.error = err instanceof Error ? err.message : 'Domain scan failed.';
            }
            persistDatabase();
          } finally {
            activeDomainScanControllers.delete(`${tenantId}:${jobId}`);
          }
        });
      });

      res.status(202).json({ jobId, job: { ...job, result: null } });
    }
  );

  app.get('/api/assets/domain-scan/jobs', requireAuth, (_req: AuthedRequest, res) => {
    const db = getDatabase();
    const items = (db.domainScanJobs ?? []).map(({ result: _r, ...meta }) => meta);
    res.json({ jobs: items });
  });

  app.get('/api/assets/domain-scan/jobs/:jobId', requireAuth, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const job = (db.domainScanJobs ?? []).find((j) => j.id === req.params.jobId);
    if (!job) {
      res.status(404).json({ error: 'Domain scan job not found.' });
      return;
    }
    res.json({ job });
  });

  app.post(
    '/api/assets/domain-scan/jobs/:jobId/cancel',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const key = `${req.tenantId!}:${req.params.jobId}`;
      const ctrl = activeDomainScanControllers.get(key);
      if (ctrl) {
        ctrl.abort();
      }
      const db = getDatabase();
      const job = (db.domainScanJobs ?? []).find((j) => j.id === req.params.jobId);
      if (job && job.status === 'Running') {
        job.status = 'Cancelled';
        job.completedAt = new Date().toISOString();
        persistDatabase();
      }
      res.json({ ok: true });
    }
  );

  app.get('/api/discovery-profiles', requireAuth, (_req, res) => {
    const db = getDatabase();
    res.json({ profiles: db.discoveryProfiles ?? [] });
  });

  app.post(
    '/api/discovery-profiles',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const { name, request } = (req.body || {}) as {
        name?: string;
        request?: DomainScanRequest;
      };
      if (!name?.trim() || !request) {
        res.status(400).json({ error: 'Profile name and scan request settings are required.' });
        return;
      }
      const profile = {
        id: `dp-${crypto.randomUUID().slice(0, 8)}`,
        name: name.trim().slice(0, 80),
        request,
        createdAt: new Date().toISOString(),
        lastRunAt: null,
      };
      db.discoveryProfiles = [profile, ...(db.discoveryProfiles ?? [])].slice(0, 50);
      persistDatabase();
      res.status(201).json({ profile });
    }
  );

  app.delete(
    '/api/discovery-profiles/:id',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const before = (db.discoveryProfiles ?? []).length;
      db.discoveryProfiles = (db.discoveryProfiles ?? []).filter((p) => p.id !== req.params.id);
      if (db.discoveryProfiles.length === before) {
        res.status(404).json({ error: 'Discovery profile not found.' });
        return;
      }
      persistDatabase();
      res.json({ ok: true });
    }
  );

  app.post(
    '/api/assets/domain-import',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { hosts, defaultSite, defaultDepartment } = (req.body || {}) as {
        hosts?: DomainDiscoveredHost[];
        defaultSite?: string;
        defaultDepartment?: string;
      };
      if (!Array.isArray(hosts) || hosts.length === 0) {
        res.status(400).json({ error: 'Select at least one discovered host to import.' });
        return;
      }

      const netNewCount = hosts.filter((h) => {
        const cleanHost = String(h.hostname || '').trim();
        if (!cleanHost) return false;
        const cleanIp = h.ip ? String(h.ip).trim() : null;
        const shortHost = cleanHost.toLowerCase().split('.')[0];
        return !db.assets.some(
          (a) =>
            a.hostname.toLowerCase() === cleanHost.toLowerCase() ||
            a.hostname.toLowerCase().split('.')[0] === shortHost ||
            (cleanIp && a.ipAddresses.includes(cleanIp))
        );
      }).length;
      if (netNewCount > 0) {
        const quota = checkAssetQuota(req.tenantId!, netNewCount);
        if (!quota.allowed) {
          res.status(402).json({ error: quota.message });
          return;
        }
      }

      const now = new Date().toISOString();
      let createdCount = 0;
      let updatedCount = 0;

      for (const h of hosts) {
        const cleanHost = String(h.hostname || '').trim();
        if (!cleanHost) continue;
        const cleanIp = h.ip ? String(h.ip).trim() : null;
        const shortHost = cleanHost.toLowerCase().split('.')[0];

        const existing = db.assets.find(
          (a) =>
            a.hostname.toLowerCase() === cleanHost.toLowerCase() ||
            a.hostname.toLowerCase().split('.')[0] === shortHost ||
            (cleanIp && a.ipAddresses.includes(cleanIp))
        );

        const sourceTag = h.source.toLowerCase().includes('ad') ? 'domain-scan' : 'lan-scan';
        const openPorts = Array.isArray(h.openPorts) ? h.openPorts : [];
        const isInfraAsset = [
          'Network Switch',
          'Firewall',
          'Router',
          'Wireless AP',
          'Storage Array',
          'Hypervisor',
          'UPS',
          'Backup Appliance',
        ].includes(h.suggestedAssetType || '');
        const connMethod: Asset['connectionMethod'] =
          openPorts.includes(5985) || openPorts.includes(5986)
            ? 'AD / WinRM'
            : openPorts.includes(22)
              ? 'SSH'
              : openPorts.includes(161)
                ? 'SNMPv3'
                : openPorts.includes(443) && isInfraAsset
                  ? 'Vendor REST API'
                  : h.source.includes('AD')
                    ? 'WMI / CIM'
                    : 'Manual / CSV';
        const inferredEnv: Asset['environment'] =
          h.suggestedAssetType === 'Windows Desktop' ? 'Corporate' : 'Production';

        if (existing) {
          if (cleanIp && !existing.ipAddresses.includes(cleanIp)) {
            existing.ipAddresses = [...existing.ipAddresses, cleanIp];
          }
          if (!existing.groupTag && h.ouGroup) existing.groupTag = h.ouGroup;
          if ((!existing.osOrFirmwareVersion || existing.osOrFirmwareVersion === 'Unknown' || existing.osOrFirmwareVersion === 'Unscanned') && h.osHint) {
            existing.osOrFirmwareVersion = h.osVersion ? `${h.osHint} (${h.osVersion})` : h.osHint;
          }
          existing.tags = Array.from(new Set([...(existing.tags || []), sourceTag, 'read-only'])).slice(0, 20);
          existing.lastDiscoveryAt = now;
          if (h.reachable) {
            existing.connectorHealth = 'Healthy';
            existing.lastCheckInAt = now;
            existing.discoveryError = null;
          }
          updatedCount++;
          continue;
        }

        const newAsset: Asset = {
          id: `ast-${crypto.randomUUID().slice(0, 8)}`,
          hostname: cleanHost,
          ipAddresses: cleanIp ? [cleanIp] : [],
          macAddress: '00:00:00:00:00:00',
          serialNumber: `DISC-${crypto.randomUUID().slice(0, 6).toUpperCase()}`,
          assetType: h.suggestedAssetType || 'Windows Desktop',
          manufacturer: h.osHint.toLowerCase().includes('windows') ? 'Microsoft / PC' : 'Discovered Host',
          model: h.source,
          osOrFirmwareVersion: h.osVersion ? `${h.osHint} (${h.osVersion})` : h.osHint || 'Unscanned',
          site: defaultSite?.trim() || h.domain || 'Primary Site',
          department: defaultDepartment?.trim() || 'IT Operations',
          owner: actor.name,
          environment: inferredEnv,
          criticality:
            h.suggestedAssetType === 'Windows Server' ||
            h.suggestedAssetType === 'Linux Server' ||
            isInfraAsset
              ? 'High'
              : 'Medium',
          ringId: db.rings[0]?.id || 'ring-test',
          maintenanceGroup: 'MG-DEFAULT',
          groupTag: h.ouGroup || 'Domain Discovered',
          tags: [sourceTag, 'read-only'],
          lastDiscoveryAt: now,
          lastCheckInAt: h.reachable ? now : null,
          lastScanAt: null,
          lastSuccessfulUpdateAt: null,
          connectionMethod: connMethod,
          connectorId:
            db.connectors[0]?.id ||
            (['localhost', '127.0.0.1', '::1'].includes((h.ip || h.hostname).toLowerCase())
              ? 'local-host'
              : 'direct-probe'),
          connectorHealth: h.reachable ? 'Healthy' : 'Stale',
          discoveryError: h.reachable
            ? 'Discovered via Domain Scan — pending full hardware/software read-only scan'
            : 'Discovered in AD directory — host currently offline or ports filtered',
          supportStatus: 'Supported',
          eolDate: null,
          credentialRefId: null,
        };
        db.assets.unshift(newAsset);
        applySavedAutoGroupRules(db.autoGroupRules ?? [], [newAsset], true);
        db.ringMembers.push({
          id: `rm-${crypto.randomUUID().slice(0, 8)}`,
          ringId: newAsset.ringId,
          assetId: newAsset.id,
          assignedBy: 'Manual',
          assignedAt: now,
        });
        createdCount++;
      }

      assessAllAssetsAgainstUpdates(db);
      appendAudit(
        db,
        actor,
        'DOMAIN_HOSTS_IMPORTED',
        'AssetBatch',
        'domain-import',
        `${createdCount + updatedCount} host(s)`,
        'Domain scan preview',
        `${createdCount} created, ${updatedCount} updated`,
        'Imported selected discovered hosts from manual read-only domain scan'
      );
      persistDatabase();

      res.status(201).json({ createdCount, updatedCount });
    }
  );

  app.post(
    '/api/assets',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const body = req.body as Partial<Asset>;
      if (!body.hostname || !body.ipAddresses?.length || !body.assetType) {
        res.status(400).json({ error: 'hostname, ipAddresses, and assetType are required.' });
        return;
      }
      const quota = checkAssetQuota(req.tenantId!, 1);
      if (!quota.allowed) {
        res.status(402).json({ error: quota.message });
        return;
      }

      const isLoopbackTarget =
        body.connectionMethod === 'Local Host Agent' ||
        ['localhost', '127.0.0.1', '::1'].includes(body.hostname.trim().toLowerCase()) ||
        body.ipAddresses.some((ip) =>
          ['localhost', '127.0.0.1', '::1', '0.0.0.0'].includes(ip.trim().toLowerCase())
        );

      const newAsset: Asset = {
        id: `ast-${crypto.randomUUID().slice(0, 8)}`,
        hostname: body.hostname.trim(),
        ipAddresses: body.ipAddresses,
        macAddress: body.macAddress || '00:00:00:00:00:00',
        serialNumber: body.serialNumber || `AST-${Date.now().toString().slice(-6)}`,
        assetType: body.assetType,
        manufacturer: body.manufacturer || 'Generic',
        model: body.model || 'Managed Endpoint',
        osOrFirmwareVersion: body.osOrFirmwareVersion || 'Unknown',
        site: body.site || 'Primary Site',
        department: body.department || 'Infrastructure',
        owner: body.owner || actor.name,
        environment: body.environment || 'Production',
        criticality: body.criticality || 'Medium',
        ringId: body.ringId || 'ring-test',
        maintenanceGroup: body.maintenanceGroup || 'MG-DEFAULT',
        lastDiscoveryAt: new Date().toISOString(),
        lastCheckInAt: null,
        lastScanAt: null,
        lastSuccessfulUpdateAt: null,
        connectionMethod: body.connectionMethod || (isLoopbackTarget ? 'Local Host Agent' : 'SSH'),
        connectorId:
          body.connectorId ||
          (body.connectionMethod === 'Local Host Agent' || (!body.connectionMethod && isLoopbackTarget)
            ? 'local-host'
            : db.connectors[0]?.id || 'direct-probe'),
        connectorHealth: 'Stale',
        discoveryError: 'Pending initial live connectivity probe',
        supportStatus: body.supportStatus || 'Supported',
        eolDate: body.eolDate ?? null,
        credentialRefId: null,
      };

      db.assets.unshift(newAsset);
      applySavedAutoGroupRules(db.autoGroupRules ?? [], [newAsset], true);
      db.ringMembers.push({
        id: `rm-${crypto.randomUUID().slice(0, 8)}`,
        ringId: newAsset.ringId,
        assetId: newAsset.id,
        assignedBy: 'Manual',
        assignedAt: new Date().toISOString(),
      });
      assessAllAssetsAgainstUpdates(db);

      appendAudit(
        db,
        actor,
        'ASSET_CREATED',
        'Asset',
        newAsset.id,
        newAsset.hostname,
        'None',
        `${newAsset.assetType} (${newAsset.site})`,
        'Manual asset registration'
      );
      persistDatabase();

      res.status(201).json({ asset: newAsset });
    }
  );

  app.post(
    '/api/assets/import-csv',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { rows } = req.body as {
        rows: Array<{
          hostname: string;
          ip: string;
          assetType: Asset['assetType'];
          site?: string;
          department?: string;
          osOrFirmwareVersion?: string;
          manufacturer?: string;
          model?: string;
        }>;
      };
      if (!Array.isArray(rows) || rows.length === 0) {
        res.status(400).json({ error: 'Provide at least one asset row to import.' });
        return;
      }
      const validRows = rows.filter(
        (r) =>
          r &&
          typeof r.hostname === 'string' &&
          r.hostname.trim().length > 0 &&
          typeof r.ip === 'string' &&
          r.ip.trim().length > 0
      );
      if (validRows.length === 0) {
        res.status(400).json({ error: 'No valid asset rows found (both hostname and ip are required).' });
        return;
      }
      const quota = checkAssetQuota(req.tenantId!, validRows.length);
      if (!quota.allowed) {
        res.status(402).json({ error: quota.message });
        return;
      }

      const imported: Asset[] = [];
      for (const r of validRows) {
        const cleanHostname = r.hostname.trim();
        const cleanIp = r.ip.trim();
        const safeAssetType: AssetType =
          r.assetType && VALID_ASSET_TYPES.includes(r.assetType) ? r.assetType : 'Linux Server';
        const asset: Asset = {
          id: `ast-${crypto.randomUUID().slice(0, 8)}`,
          hostname: cleanHostname,
          ipAddresses: [cleanIp],
          macAddress: '00:00:00:00:00:00',
          serialNumber: `CSV-${crypto.randomUUID().slice(0, 6).toUpperCase()}`,
          assetType: safeAssetType,
          manufacturer: typeof r.manufacturer === 'string' && r.manufacturer.trim() ? r.manufacturer.trim() : 'Unknown',
          model: typeof r.model === 'string' && r.model.trim() ? r.model.trim() : 'CSV Imported Device',
          osOrFirmwareVersion: typeof r.osOrFirmwareVersion === 'string' && r.osOrFirmwareVersion.trim() ? r.osOrFirmwareVersion.trim() : 'Unscanned',
          site: typeof r.site === 'string' && r.site.trim() ? r.site.trim() : 'Primary Site',
          department: typeof r.department === 'string' && r.department.trim() ? r.department.trim() : 'IT Operations',
          owner: actor.name,
          environment: 'Production',
          criticality: 'Medium',
          ringId: 'ring-test',
          maintenanceGroup: 'MG-DEFAULT',
          lastDiscoveryAt: new Date().toISOString(),
          lastCheckInAt: null,
          lastScanAt: null,
          lastSuccessfulUpdateAt: null,
          connectionMethod:
            safeAssetType === 'Windows Desktop' || safeAssetType === 'Windows Server'
              ? 'AD / WinRM'
              : safeAssetType === 'Network Switch' ||
                  safeAssetType === 'Router' ||
                  safeAssetType === 'Wireless AP' ||
                  safeAssetType === 'UPS'
                ? 'SNMPv3'
                : safeAssetType === 'Firewall' ||
                    safeAssetType === 'Storage Array' ||
                    safeAssetType === 'Backup Appliance' ||
                    safeAssetType === 'Hypervisor'
                  ? 'Vendor REST API'
                  : 'SSH',
          connectorId:
            db.connectors[0]?.id ||
            (['localhost', '127.0.0.1', '::1'].includes(cleanIp.toLowerCase())
              ? 'local-host'
              : 'direct-probe'),
          connectorHealth: 'Stale',
          discoveryError: 'Imported via CSV — pending connectivity probe',
          supportStatus: 'Supported',
          eolDate: null,
          credentialRefId: null,
        };
        applySavedAutoGroupRules(db.autoGroupRules ?? [], [asset], true);
        db.assets.unshift(asset);
        upsertRingMember(db, asset.id, asset.ringId);
        imported.push(asset);
      }
      assessAllAssetsAgainstUpdates(db);

      appendAudit(
        db,
        actor,
        'ASSET_CSV_IMPORTED',
        'AssetBatch',
        'csv-import',
        `${imported.length} CSV assets`,
        '0',
        `${imported.length} assets imported (Unscanned)`,
        'CSV asset inventory import'
      );
      persistDatabase();

      res.status(201).json({ importedCount: imported.length, assets: imported });
    }
  );

  app.patch(
    '/api/assets/:id',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const asset = db.assets.find((a) => a.id === req.params.id);
      if (!asset) {
        res.status(404).json({ error: 'Asset not found.' });
        return;
      }
      const patch = (req.body || {}) as Partial<
        Pick<
          Asset,
          | 'groupTag'
          | 'tags'
          | 'internetFacing'
          | 'site'
          | 'department'
          | 'owner'
          | 'environment'
          | 'criticality'
          | 'ringId'
          | 'maintenanceGroup'
          | 'assetType'
        >
      >;
      if (patch.environment !== undefined && !VALID_ENVIRONMENTS.includes(patch.environment)) {
        res.status(400).json({ error: 'Invalid environment value.' });
        return;
      }
      if (patch.criticality !== undefined && !VALID_CRITICALITIES.includes(patch.criticality)) {
        res.status(400).json({ error: 'Invalid criticality value.' });
        return;
      }
      if (patch.assetType !== undefined && !VALID_ASSET_TYPES.includes(patch.assetType)) {
        res.status(400).json({ error: 'Invalid assetType value.' });
        return;
      }
      if (patch.ringId !== undefined && !db.rings.some((r) => r.id === patch.ringId)) {
        res.status(400).json({ error: 'Invalid deployment ringId.' });
        return;
      }
      const prev = `${asset.groupTag || 'Ungrouped'} | ${asset.site} | ${asset.department} | ${asset.criticality}${asset.internetFacing ? ' | DMZ' : ''}`;
      if (typeof patch.groupTag === 'string') asset.groupTag = patch.groupTag.trim() || undefined;
      if (Array.isArray(patch.tags)) {
        asset.tags = Array.from(
          new Set(
            patch.tags
              .map((t) => String(t).trim())
              .filter(Boolean)
              .slice(0, 20)
          )
        );
      }
      if (typeof patch.internetFacing === 'boolean') {
        asset.internetFacing = patch.internetFacing;
      }
      if (typeof patch.site === 'string' && patch.site.trim()) asset.site = patch.site.trim();
      if (typeof patch.department === 'string' && patch.department.trim()) {
        asset.department = patch.department.trim();
      }
      if (typeof patch.owner === 'string' && patch.owner.trim()) asset.owner = patch.owner.trim();
      if (patch.environment) asset.environment = patch.environment;
      if (patch.criticality) asset.criticality = patch.criticality;
      if (typeof patch.maintenanceGroup === 'string' && patch.maintenanceGroup.trim()) {
        asset.maintenanceGroup = patch.maintenanceGroup.trim();
      }
      if (patch.assetType) asset.assetType = patch.assetType;
      if (patch.ringId) {
        asset.ringId = patch.ringId;
        upsertRingMember(db, asset.id, patch.ringId);
      }

      appendAudit(
        db,
        actor,
        'ASSET_METADATA_UPDATED',
        'Asset',
        asset.id,
        asset.hostname,
        prev,
        `${asset.groupTag || 'Ungrouped'} | ${asset.site} | ${asset.department} | ${asset.criticality}${asset.internetFacing ? ' | DMZ' : ''}`,
        'Asset inventory grouping/metadata updated (no device changes)'
      );
      persistDatabase();
      res.json({ asset });
    }
  );

  app.post(
    '/api/assets/bulk-update',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assetIds, groupTag, site, department, environment, criticality, ringId, addTag } = (
        req.body || {}
      ) as {
        assetIds?: string[];
        groupTag?: string;
        site?: string;
        department?: string;
        environment?: Asset['environment'];
        criticality?: Asset['criticality'];
        ringId?: string;
        addTag?: string;
      };
      if (!Array.isArray(assetIds) || assetIds.length === 0) {
        res.status(400).json({ error: 'Select at least one asset to update.' });
        return;
      }

      let updatedCount = 0;
      const missingAssetIds: string[] = [];
      const seenIds = new Set<string>();
      const cleanTag = typeof addTag === 'string' ? addTag.trim() : '';
      const byId = new Map(db.assets.map((a) => [a.id, a]));
      for (const rawId of assetIds) {
        const id = typeof rawId === 'string' ? rawId.trim() : '';
        if (!id || seenIds.has(id)) continue;
        seenIds.add(id);
        const asset = byId.get(id);
        if (!asset) {
          missingAssetIds.push(id);
          continue;
        }
        if (typeof groupTag === 'string') {
          asset.groupTag = groupTag.trim() || undefined;
        }
        if (typeof site === 'string' && site.trim()) asset.site = site.trim();
        if (typeof department === 'string' && department.trim()) asset.department = department.trim();
        if (environment) asset.environment = environment;
        if (criticality) asset.criticality = criticality;
        if (ringId && db.rings.some((r) => r.id === ringId)) {
          asset.ringId = ringId;
          upsertRingMember(db, asset.id, ringId);
        }
        if (cleanTag) {
          asset.tags = Array.from(new Set([...(asset.tags || []), cleanTag])).slice(0, 20);
        }
        updatedCount++;
      }

      if (updatedCount === 0 && missingAssetIds.length > 0) {
        res.status(400).json({
          error: 'No matching assets found to update.',
          updatedCount: 0,
          skippedCount: missingAssetIds.length,
          missingAssetIds: missingAssetIds.slice(0, 25),
        });
        return;
      }

      appendAudit(
        db,
        actor,
        'ASSET_BULK_UPDATED',
        'AssetBatch',
        'bulk-update',
        `${updatedCount} asset(s)`,
        'Prior metadata',
        `group=${groupTag ?? '-'}, site=${site ?? '-'}, dept=${department ?? '-'}, tag=${cleanTag || '-'}${missingAssetIds.length > 0 ? `, skipped=${missingAssetIds.length}` : ''}`,
        'Bulk asset grouping and metadata organization'
      );
      persistDatabase();
      res.json({
        updatedCount,
        skippedCount: missingAssetIds.length,
        missingAssetIds: missingAssetIds.slice(0, 25),
      });
    }
  );

  app.post(
    '/api/assets/bulk-delete',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assetIds } = (req.body || {}) as { assetIds?: string[] };
      if (!Array.isArray(assetIds) || assetIds.length === 0) {
        res.status(400).json({ error: 'Select at least one asset to remove.' });
        return;
      }
      const existingIds = new Set(db.assets.map((a) => a.id));
      const idSet = new Set<string>();
      const missingAssetIds: string[] = [];
      for (const rawId of assetIds) {
        const id = typeof rawId === 'string' ? rawId.trim() : '';
        if (!id) continue;
        if (!existingIds.has(id)) {
          missingAssetIds.push(id);
          continue;
        }
        idSet.add(id);
      }
      const before = db.assets.length;
      db.assets = db.assets.filter((a) => !idSet.has(a.id));
      const deletedCount = before - db.assets.length;
      db.installedSoftware = db.installedSoftware.filter((s) => !idSet.has(s.assetId));
      db.assetUpdates = db.assetUpdates.filter((au) => !idSet.has(au.assetId));
      db.ringMembers = db.ringMembers.filter((rm) => !idSet.has(rm.assetId));
      for (const exc of db.exclusions) {
        if (exc.active && idSet.has(exc.assetId)) {
          exc.active = false;
        }
      }

      appendAudit(
        db,
        actor,
        'ASSET_BULK_REMOVED',
        'AssetBatch',
        'bulk-delete',
        `${deletedCount} asset(s)`,
        `${before} total assets`,
        `${db.assets.length} total assets${missingAssetIds.length > 0 ? ` (${missingAssetIds.length} missing ID skipped)` : ''}`,
        'Removed selected assets from inventory catalog'
      );
      persistDatabase();
      res.json({
        deletedCount,
        skippedCount: missingAssetIds.length,
        missingAssetIds: missingAssetIds.slice(0, 25),
      });
    }
  );

  app.post(
    '/api/assets/auto-group',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assignments, strategyLabel } = (req.body || {}) as {
        assignments?: Array<{ assetId: string; groupTag: string; addTag?: string }>;
        strategyLabel?: string;
      };
      if (!Array.isArray(assignments) || assignments.length === 0) {
        res.status(400).json({ error: 'Provide at least one asset group assignment to apply.' });
        return;
      }

      const batch = applyAutoGroupAssignments(db.assets, assignments);

      if (batch.updatedCount === 0) {
        res.status(400).json({
          error: 'No valid auto-group assignments could be applied. Check asset IDs and group names.',
          updatedCount: 0,
          groupCount: 0,
          skippedCount: batch.skippedCount,
          conflictCount: batch.conflictCount,
          skipped: batch.skipped.slice(0, 50),
          conflicts: batch.conflicts.slice(0, 50),
          undoAvailable: Boolean(db.lastAutoGroupUndo),
        });
        return;
      }

      if (batch.undoEntries.length > 0) {
        db.lastAutoGroupUndo = {
          id: `undo-${crypto.randomUUID().slice(0, 8)}`,
          createdAt: new Date().toISOString(),
          strategyLabel: strategyLabel || 'Auto-Group Rules',
          entries: batch.undoEntries,
        };
      }

      const detailSuffix =
        batch.transitionSamples.length > 0
          ? ` | ${batch.transitionSamples.join(', ')}${batch.updatedCount > batch.transitionSamples.length ? `, +${batch.updatedCount - batch.transitionSamples.length} more` : ''}`
          : '';
      const issueSuffix =
        batch.skippedCount > 0 || batch.conflictCount > 0
          ? ` (${batch.skippedCount} skipped, ${batch.conflictCount} conflict(s))`
          : '';

      appendAudit(
        db,
        actor,
        'ASSET_AUTO_GROUPED',
        'AssetBatch',
        db.lastAutoGroupUndo?.id || 'auto-group',
        strategyLabel || 'Auto-Group Rules',
        `${batch.undoEntries.length} asset(s) prior group state (undo available)`,
        `${batch.updatedCount} assigned across ${batch.groupCount} group(s)${issueSuffix}${detailSuffix}`,
        'Applied auto-grouping rules in inventory catalog (reversible via Undo)'
      );
      persistDatabase();
      res.json({
        updatedCount: batch.updatedCount,
        groupCount: batch.groupCount,
        skippedCount: batch.skippedCount,
        conflictCount: batch.conflictCount,
        skipped: batch.skipped.slice(0, 50),
        conflicts: batch.conflicts.slice(0, 50),
        undoAvailable: Boolean(db.lastAutoGroupUndo),
      });
    }
  );

  app.post(
    '/api/assets/auto-group/undo',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const undo = db.lastAutoGroupUndo;
      if (!undo || undo.entries.length === 0) {
        res.status(400).json({ error: 'No recent auto-group batch is available to undo.' });
        return;
      }
      const byId = new Map(db.assets.map((a) => [a.id, a]));
      let restored = 0;
      for (const entry of undo.entries) {
        const asset = byId.get(entry.assetId);
        if (!asset) continue;
        asset.groupTag = entry.previousGroupTag || undefined;
        restored++;
      }
      db.lastAutoGroupUndo = null;
      appendAudit(
        db,
        actor,
        'ASSET_AUTO_GROUP_UNDONE',
        'AssetBatch',
        undo.id,
        undo.strategyLabel,
        `${undo.entries.length} auto-grouped asset(s)`,
        `Restored ${restored} asset(s) to prior groups`,
        'Operator rolled back last auto-group batch'
      );
      persistDatabase();
      res.json({ restoredCount: restored });
    }
  );

  app.post(
    '/api/assets/groups/rename',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { fromGroup, toGroup } = (req.body || {}) as { fromGroup?: string; toGroup?: string };
      const from = (fromGroup || '').trim();
      const to = (toGroup || '').trim();
      if (!from || !to) {
        res.status(400).json({ error: 'Both source and target group names are required.' });
        return;
      }
      let moved = 0;
      for (const asset of db.assets) {
        if ((asset.groupTag || '').trim() === from) {
          asset.groupTag = to;
          moved++;
        }
      }
      if (moved === 0) {
        res.status(404).json({ error: `No assets found in group "${from}".` });
        return;
      }
      appendAudit(
        db,
        actor,
        'ASSET_GROUP_RENAMED',
        'AssetGroup',
        from,
        `${from} → ${to}`,
        from,
        `${to} (${moved} asset(s))`,
        'Administrator/Operator renamed or merged asset group'
      );
      persistDatabase();
      res.json({ movedCount: moved, fromGroup: from, toGroup: to });
    }
  );

  app.delete(
    '/api/assets/groups/:name',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      let name = '';
      try {
        name = decodeURIComponent(String(req.params.name || '')).trim();
      } catch {
        res.status(400).json({ error: 'Invalid URL encoding in group name.' });
        return;
      }
      if (!name) {
        res.status(400).json({ error: 'Group name is required.' });
        return;
      }
      let cleared = 0;
      for (const asset of db.assets) {
        if ((asset.groupTag || '').trim() === name) {
          asset.groupTag = undefined;
          cleared++;
        }
      }
      appendAudit(
        db,
        actor,
        'ASSET_GROUP_DELETED',
        'AssetGroup',
        name,
        name,
        `${cleared} asset(s) in "${name}"`,
        'Ungrouped',
        'Cleared group tag from matching assets (no devices deleted)'
      );
      persistDatabase();
      res.json({ clearedCount: cleared });
    }
  );

  app.get('/api/auto-group-rules', requireAuth, (_req, res) => {
    const db = getDatabase();
    res.json({ rules: db.autoGroupRules ?? [] });
  });

  app.post(
    '/api/auto-group-rules',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { name, field, op, pattern, targetGroup, addTag, runNow } = (req.body || {}) as {
        name?: string;
        field?: 'hostname' | 'ip' | 'os' | 'vendor' | 'domain' | 'assetType' | 'site';
        op?: 'startsWith' | 'endsWith' | 'contains' | 'equals' | 'cidrPrefix';
        pattern?: string;
        targetGroup?: string;
        addTag?: string;
        runNow?: boolean;
      };
      if (!name?.trim() || !field || !op || !pattern?.trim() || !targetGroup?.trim()) {
        res.status(400).json({ error: 'name, field, op, pattern, and targetGroup are required.' });
        return;
      }
      const rule = {
        id: `agr-${crypto.randomUUID().slice(0, 8)}`,
        name: name.trim().slice(0, 80),
        field,
        op,
        pattern: pattern.trim().slice(0, 120),
        targetGroup: targetGroup.trim().slice(0, 120),
        addTag: addTag?.trim() || undefined,
        enabled: true,
        createdAt: new Date().toISOString(),
      };
      db.autoGroupRules = [rule, ...(db.autoGroupRules ?? [])].slice(0, 100);
      const changes = runNow ? applySavedAutoGroupRules([rule], db.assets, true) : [];
      appendAudit(
        db,
        actor,
        'AUTO_GROUP_RULE_CREATED',
        'AutoGroupRule',
        rule.id,
        rule.name,
        'None',
        `${rule.field} ${rule.op} "${rule.pattern}" → ${rule.targetGroup}${changes.length ? ` (${changes.length} matched)` : ''}`,
        'Saved persistent auto-group rule for newly scanned/imported assets'
      );
      persistDatabase();
      res.status(201).json({ rule, matchedCount: changes.length });
    }
  );

  app.delete(
    '/api/auto-group-rules/:id',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const before = (db.autoGroupRules ?? []).length;
      db.autoGroupRules = (db.autoGroupRules ?? []).filter((r) => r.id !== req.params.id);
      if (db.autoGroupRules.length === before) {
        res.status(404).json({ error: 'Auto-group rule not found.' });
        return;
      }
      persistDatabase();
      res.json({ ok: true });
    }
  );

  // =========================================================================
  // Updates Catalog, Live Feeds & Metadata Import
  // =========================================================================
  app.post(
    '/api/updates/sync-feeds',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const result = await syncLiveVulnerabilityFeeds(db);
      db.settings.lastFeedSyncAt = new Date().toISOString();

      appendAudit(
        db,
        actor,
        'LIVE_FEEDS_SYNCED',
        'UpdateCatalog',
        'cisa-msrc-epss',
        'CISA KEV, Microsoft MSRC, NVD & FIRST EPSS Live Feeds',
        'Prior catalog',
        `+${result.importedCount} updates imported (${result.matchedPairs} asset assessments, ${result.ransomwareLinkedCount} ransomware-linked, ${result.epssEnrichedCount} EPSS-scored, ${result.nvdEnrichedCount} NVD CVSS-scored)`,
        result.errors.length > 0
          ? `Synced with warnings: ${result.errors.join('; ')}`
          : 'Live HTTPS sync completed cleanly'
      );
      recordDailyTrendSnapshot(db);
      persistDatabase();
      if (result.importedCount > 0 || result.matchedPairs > 0) {
        triggerAlertWebhookAsync(req.tenantId!, 'KEV / Vulnerability Feed Match', 'Vulnerability', actor);
      }
      res.json(result);
    }
  );

  app.get('/api/risk/prioritization', requireAuth, (_req: AuthedRequest, res) => {
    const db = getDatabase();
    const ranked = rankVulnerabilitiesByRisk({
      assets: db.assets,
      updates: db.updates,
      assetUpdates: db.assetUpdates,
      stagedPatches: db.stagedPatches ?? [],
      staleHours: db.settings.staleAssetHours || 72,
      riskSlaDays: db.settings.riskSlaDays,
    });
    res.json(ranked);
  });

  app.post(
    '/api/updates/import',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const body = req.body as Partial<UpdateItem>;
      if (!body.externalId || !body.title || !body.updateType) {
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
    }
  );

  // =========================================================================
  // Central Local Patch Storage & Staging Repository
  // =========================================================================
  app.get('/api/patch-repo/status', requireAuth, (_req: AuthedRequest, res) => {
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

  app.get('/api/patch-repo/checksums', requireAuth, (req: AuthedRequest, res) => {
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

  app.put(
    '/api/patch-repo/config',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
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
    }
  );

  app.post(
    '/api/patch-repo/scan',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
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
    }
  );

  app.post(
    '/api/patch-repo/collect',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    async (req: AuthedRequest, res) => {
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
    }
  );

  app.post(
    '/api/patch-repo/stage-file',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    (req: AuthedRequest, res) => {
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
    }
  );

  app.post(
    '/api/patch-repo/collect-url',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    async (req: AuthedRequest, res) => {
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
    }
  );

  app.delete(
    '/api/patch-repo/:id',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    (req: AuthedRequest, res) => {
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
    }
  );

  app.get('/api/patch-repo/files/:filename', (req: Request, res: Response) => {
    // Allow either active On-Premises Connector or active console session, scoped strictly to the token's tenant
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

  // =========================================================================
  // Compliance Matrix & Exclusions
  // =========================================================================
  app.post(
    '/api/exclusions',
    requireAuth,
    requireRole(['Administrator', 'Operator', 'Approver']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assetId, updateId, reason, owner, expiresAt } = req.body as {
        assetId?: string;
        updateId?: string;
        reason?: string;
        owner?: string;
        expiresAt?: string;
      };
      if (!assetId || !updateId || !reason || !owner || !expiresAt) {
        res.status(400).json({
          error: 'assetId, updateId, reason, owner, and expiresAt are all required for exclusions.',
        });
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

  app.post(
    '/api/exclusions/:id/revoke',
    requireAuth,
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

  // =========================================================================
  // Rings & Promotion Gate Evaluation
  // =========================================================================
  app.get('/api/rings/promotion-check', requireAuth, (req, res) => {
    const db = getDatabase();
    const { updateId, fromRingId, toRingId } = req.query as {
      updateId?: string;
      fromRingId?: string;
      toRingId?: string;
    };
    if (!updateId || !fromRingId || !toRingId) {
      res.status(400).json({ error: 'updateId, fromRingId, and toRingId are required.' });
      return;
    }
    const report = evaluatePromotionGate(db, updateId, fromRingId, toRingId);
    res.json(report);
  });

  app.post(
    '/api/rings/assign',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assetIds, ringId } = req.body as { assetIds: string[]; ringId: string };
      const ring = db.rings.find((r) => r.id === ringId);
      if (!ring || !Array.isArray(assetIds) || assetIds.length === 0) {
        res.status(400).json({ error: 'Valid ringId and assetIds required.' });
        return;
      }
      for (const aid of assetIds) {
        const asset = db.assets.find((a) => a.id === aid);
        if (asset) {
          const prevRing = db.rings.find((r) => r.id === asset.ringId)?.name ?? asset.ringId;
          asset.ringId = ringId;
          upsertRingMember(db, aid, ringId);
          appendAudit(
            db,
            actor,
            'RING_ASSIGNMENT_UPDATED',
            'Asset',
            asset.id,
            asset.hostname,
            prevRing,
            ring.name,
            'Bulk ring reassignment'
          );
        }
      }
      persistDatabase();
      res.json({ updated: assetIds.length, ringName: ring.name });
    }
  );

  // =========================================================================
  // Configuration Backups (Network & Storage Pre-Change Gate)
  // =========================================================================
  app.post(
    '/api/backups/capture',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assetIds } = req.body as { assetIds: string[] };
      if (!Array.isArray(assetIds) || assetIds.length === 0) {
        res.status(400).json({ error: 'assetIds required.' });
        return;
      }
      const created = [];
      const errors: string[] = [];

      for (const aid of assetIds) {
        const asset = db.assets.find((a) => a.id === aid);
        if (!asset) continue;
        const adapter = resolveAdapterForAsset(asset);
        if (!adapter.captureBackup) {
          errors.push(`${asset.hostname}: adapter does not support config backup`);
          continue;
        }
        const bRes = await adapter.captureBackup(asset, actor.name);
        if (bRes.success && bRes.backup) {
          const rec = { id: `bak-${crypto.randomUUID().slice(0, 8)}`, ...bRes.backup };
          db.configurationBackups.unshift(rec);
          created.push(rec);
          appendAudit(
            db,
            actor,
            'CONFIG_BACKUP_CAPTURED',
            'Asset',
            asset.id,
            asset.hostname,
            'Missing / Aged',
            `Verified (${rec.id})`,
            'Pre-change configuration backup captured and SHA-256 verified'
          );
        } else {
          errors.push(bRes.error ?? `${asset.hostname}: backup failed`);
        }
      }
      persistDatabase();
      res.status(201).json({ created, errors });
    }
  );

  // =========================================================================
  // Maintenance Windows
  // =========================================================================
  app.post(
    '/api/maintenance-windows',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const body = req.body as Partial<(typeof db.maintenanceWindows)[number]>;
      if (!body.name || !body.assetGroup || !body.startTime || !body.endTime) {
        res.status(400).json({ error: 'name, assetGroup, startTime, and endTime are required.' });
        return;
      }
      const win = {
        id: `mw-${crypto.randomUUID().slice(0, 8)}`,
        name: body.name,
        assetGroup: body.assetGroup,
        recurrence: body.recurrence || 'Weekly',
        dayOfWeek: body.dayOfWeek || 'Sunday',
        startTime: body.startTime,
        endTime: body.endTime,
        nextRunAt: body.nextRunAt || new Date(Date.now() + 86400_000).toISOString(),
        timezone: body.timezone || 'America/New_York',
        blackoutDates: body.blackoutDates || [],
        maxConcurrentJobs: Number(body.maxConcurrentJobs ?? 5),
        preHealthChecks: body.preHealthChecks || ['Connector reachable', 'Disk space check'],
        postHealthChecks: body.postHealthChecks || ['Verification scan'],
        failureThresholdPercent: Number(body.failureThresholdPercent ?? 20),
        rebootCoordination: body.rebootCoordination || 'Staggered',
        sequencingStrategy: body.sequencingStrategy || 'Rolling',
        active: true,
      };
      db.maintenanceWindows.unshift(win);
      appendAudit(
        db,
        actor,
        'MAINTENANCE_WINDOW_CREATED',
        'MaintenanceWindow',
        win.id,
        win.name,
        'None',
        `${win.dayOfWeek} ${win.startTime}-${win.endTime} ${win.timezone}`,
        'Maintenance schedule configured'
      );
      persistDatabase();
      res.status(201).json({ maintenanceWindow: win });
    }
  );

  app.patch(
    '/api/maintenance-windows/:id',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const win = db.maintenanceWindows.find((m) => m.id === req.params.id);
      if (!win) {
        res.status(404).json({ error: 'Maintenance window not found.' });
        return;
      }
      const { active, blackoutDates, maxConcurrentJobs, sequencingStrategy } = req.body as {
        active?: boolean;
        blackoutDates?: string[];
        maxConcurrentJobs?: number;
        sequencingStrategy?: (typeof db.maintenanceWindows)[number]['sequencingStrategy'];
      };
      const prev = `active=${win.active}, blackouts=${win.blackoutDates.join(',') || 'none'}, maxConc=${win.maxConcurrentJobs}, seq=${win.sequencingStrategy}`;
      if (typeof active === 'boolean') win.active = active;
      if (Array.isArray(blackoutDates)) {
        win.blackoutDates = blackoutDates
          .map((d) => String(d).trim())
          .filter((d) => /^\d{4}-\d{2}-\d{2}$/.test(d));
      }
      if (typeof maxConcurrentJobs === 'number' && Number.isFinite(maxConcurrentJobs)) {
        win.maxConcurrentJobs = Math.max(1, Math.min(50, Math.round(maxConcurrentJobs)));
      }
      if (
        sequencingStrategy &&
        ['Parallel', 'Rolling', 'Redundant-Pair', 'Controller-Failover'].includes(
          sequencingStrategy
        )
      ) {
        win.sequencingStrategy = sequencingStrategy;
      }
      const nextState = `active=${win.active}, blackouts=${win.blackoutDates.join(',') || 'none'}, maxConc=${win.maxConcurrentJobs}, seq=${win.sequencingStrategy}`;
      appendAudit(
        db,
        actor,
        'MAINTENANCE_WINDOW_UPDATED',
        'MaintenanceWindow',
        win.id,
        win.name,
        prev,
        nextState,
        'Operator updated maintenance window controls'
      );
      persistDatabase();
      res.json({ maintenanceWindow: win });
    }
  );

  // =========================================================================
  // Deployments & Approvals (with Dual Approver & Self-Approval Block)
  // =========================================================================
  app.post(
    '/api/deployments',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const {
        name,
        updateId,
        ringId,
        targetAssetIds,
        maintenanceWindowId,
        outsideWindowOverride,
        overrideReason,
        rollbackPlan,
      } = req.body as {
        name?: string;
        updateId: string;
        ringId: string;
        targetAssetIds?: string[];
        maintenanceWindowId?: string | null;
        outsideWindowOverride?: boolean;
        overrideReason?: string;
        rollbackPlan?: string;
      };

      const update = db.updates.find((u) => u.id === updateId);
      const ring = db.rings.find((r) => r.id === ringId);
      if (!update || !ring) {
        res.status(400).json({ error: 'Valid updateId and ringId are required.' });
        return;
      }

      if (outsideWindowOverride) {
        if (actor.role !== 'Administrator') {
          res.status(403).json({
            error: 'Outside-window override requires Administrator permission.',
          });
          return;
        }
      }
      const effectiveOverrideReason = outsideWindowOverride
        ? overrideReason?.trim() || 'Administrator full-authority outside-window override'
        : null;

      const candidateAssets =
        targetAssetIds && targetAssetIds.length > 0
          ? db.assets.filter((a) => targetAssetIds.includes(a.id))
          : db.assets.filter((a) => {
              if (a.ringId !== ringId) return false;
              const au = db.assetUpdates.find((x) => x.assetId === a.id && x.updateId === updateId);
              return Boolean(
                au &&
                  au.status !== 'Not applicable' &&
                  au.status !== 'Excluded' &&
                  au.status !== 'Not assessed'
              );
            });

      if (candidateAssets.length === 0) {
        res.status(400).json({ error: 'No applicable non-excluded target assets in selected ring.' });
        return;
      }

      // Check prerequisites & backups before allowing firmware deployment creation
      const isFirmware = update.updateType === 'Firmware';
      if (isFirmware && db.settings.requireBackupBeforeFirmware) {
        const missingBackups = candidateAssets.filter(
          (a) =>
            ['Network Switch', 'Firewall', 'Router', 'Storage Array'].includes(a.assetType) &&
            !hasRecentVerifiedBackup(db, a.id)
        );
        if (missingBackups.length > 0) {
          res.status(400).json({
            error: `Pre-change configuration backup required before scheduling firmware for: ${missingBackups
              .map((a) => a.hostname)
              .join(', ')}. Capture backups first.`,
          });
          return;
        }
      }

      // Check intermediate firmware prerequisites
      if (update.prerequisites.length > 0) {
        for (const asset of candidateAssets) {
          for (const preExtId of update.prerequisites) {
            const preUpd = db.updates.find((u) => u.externalId === preExtId);
            const preAu = preUpd
              ? db.assetUpdates.find((x) => x.assetId === asset.id && x.updateId === preUpd.id)
              : null;
            if (preAu && preAu.status !== 'Compliant') {
              res.status(400).json({
                error: `Prerequisite blocked: ${asset.hostname} must install ${preExtId} before ${update.externalId}.`,
              });
              return;
            }
          }
        }
      }

      // Check central repository requirement before scheduling deployment
      if (db.settings.requireCentralRepoOnly && !findVerifiedStagedPatchForUpdate(db, update.id)) {
        res.status(400).json({
          error: `Central repository enforcement is enabled, but no SHA-256 verified artifact for ${update.externalId} was found in "${db.settings.localPatchRepoPath}". Stage or collect the package before scheduling.`,
        });
        return;
      }

      // Enforce prior-ring promotion health before allowing later-ring scheduling
      const priorRings = db.rings
        .filter((r) => r.order < ring.order)
        .sort((a, b) => a.order - b.order);
      const priorRingFailures: Array<{ ringName: string; hostname: string; status: string }> = [];
      const seenPriorAssetIds = new Set<string>();
      for (const priorRing of priorRings) {
        const priorGate = evaluatePromotionGate(db, updateId, priorRing.id, ringId);
        for (const f of priorGate.previousRingFailures) {
          if (!seenPriorAssetIds.has(f.assetId)) {
            seenPriorAssetIds.add(f.assetId);
            priorRingFailures.push({
              ringName: priorRing.name,
              hostname: f.hostname,
              status: f.status,
            });
          }
        }
      }
      if (priorRingFailures.length > 0 && !(outsideWindowOverride && actor.role === 'Administrator')) {
        res.status(400).json({
          error: `Promotion gate blocked: prior ring(s) have failed or rolled-back targets for ${update.externalId}: ${priorRingFailures
            .map((f) => `${f.hostname} in ${f.ringName} (${f.status})`)
            .join(', ')}. Remediate prior ring or use an Administrator override.`,
        });
        return;
      }

      const mw = maintenanceWindowId
        ? db.maintenanceWindows.find((m) => m.id === maintenanceWindowId)
        : null;
      if (maintenanceWindowId && !outsideWindowOverride && !mw) {
        res.status(404).json({ error: 'Selected maintenance window not found.' });
        return;
      }
      const winCheck = validateMaintenanceWindowEligibility(
        mw,
        Boolean(outsideWindowOverride),
        undefined,
        { checkTimeWindow: false }
      );
      if (!winCheck.valid) {
        res.status(400).json({ error: winCheck.reason });
        return;
      }

      const { riskLevel, requiredApprovals } = determineApprovalRequirement(
        db,
        updateId,
        candidateAssets
      );
      const eligibleApproverCount = countActiveEligibleApprovers(db);
      const dualControlNote =
        eligibleApproverCount >= 2
          ? `Requires ${requiredApprovals} independent approval(s)`
          : `Requires ${requiredApprovals} approval(s) (single active approver configured)`;
      const priorOverrideNote =
        priorRingFailures.length > 0
          ? ` · Prior-ring gate overridden by Admin (${priorRingFailures.length} prior issue(s))`
          : '';
      const slotNote = winCheck.slotNotice ? ` · ${winCheck.slotNotice}` : '';

      const depId = `dep-${crypto.randomUUID().slice(0, 8)}`;

      const allLocal = candidateAssets.every((a) => isLocalHostAsset(a));
      const hasOnlineConn = candidateAssets.some((a) =>
        db.connectors.some((c) => c.id === a.connectorId && c.status === 'Online')
      );
      const adapterMode: 'Local Host Agent' | 'On-Premises Connector' | 'Direct Network Probe' = allLocal
        ? 'Local Host Agent'
        : hasOnlineConn
          ? 'On-Premises Connector'
          : 'Direct Network Probe';

      const depName = name?.trim() || `${update.externalId} → ${ring.name} Ring`;
      const deployment = {
        id: depId,
        name: depName,
        updateId,
        ringId,
        maintenanceWindowId: mw?.id ?? null,
        status: 'Queued' as const,
        requestedByUserId: actor.id,
        requestedByName: actor.name,
        outsideWindowOverride: Boolean(outsideWindowOverride),
        overrideReason: effectiveOverrideReason,
        requirePreBackup: isFirmware,
        adapterMode,
        createdAt: new Date().toISOString(),
        startedAt: null,
        completedAt: null,
        failureCount: 0,
        successCount: 0,
        pausedReason: `Awaiting ${requiredApprovals} approval(s) (${riskLevel})`,
        rollbackPlan:
          rollbackPlan?.trim() ||
          (isFirmware
            ? 'Revert bootvar to prior firmware image and restore verified running-config backup.'
            : 'Revert package version via OS package manager or restore VM snapshot.'),
        validationSummary: `${candidateAssets.length} target(s) in ${ring.name} ring via ${adapterMode}.${priorOverrideNote}${slotNote}`,
      };

      db.deployments.unshift(deployment);

      for (const asset of candidateAssets) {
        const latestBak = db.configurationBackups.find(
          (b) => b.assetId === asset.id && b.status === 'Verified'
        );
        const target: DeploymentTarget = {
          id: `dt-${crypto.randomUUID().slice(0, 8)}`,
          deploymentId: depId,
          assetId: asset.id,
          status: 'Queued',
          progressPercent: 0,
          preBackupId: latestBak?.id ?? null,
          attempts: 0,
          lastError: null,
          verifiedByScanAt: null,
        };
        db.deploymentTargets.push(target);

        const au = db.assetUpdates.find((x) => x.assetId === asset.id && x.updateId === updateId);
        if (au && au.status === 'Pending') {
          au.status = 'Scheduled';
          au.updatedAt = new Date().toISOString();
        }
      }

      const approval: ApprovalRequest = {
        id: `apr-${crypto.randomUUID().slice(0, 8)}`,
        deploymentId: depId,
        updateId,
        targetCount: candidateAssets.length,
        riskLevel,
        requiredApprovals,
        status: 'Pending',
        requestedByUserId: actor.id,
        requestedByName: actor.name,
        requestedAt: new Date().toISOString(),
        proposedTargetsSummary: candidateAssets.map((a) => a.hostname).join(', '),
        maintenanceWindowSummary: outsideWindowOverride
          ? `OUTSIDE-WINDOW OVERRIDE (${effectiveOverrideReason})`
          : mw
            ? `${mw.name} (${mw.dayOfWeek} ${mw.startTime}-${mw.endTime} ${mw.timezone})`
            : 'Immediate upon approval',
        rollbackPlan: deployment.rollbackPlan,
        validationResults: `Risk: ${riskLevel} · ${dualControlNote} · Unreachable targets in batch: ${
          candidateAssets.filter((a) => a.connectorHealth !== 'Healthy').length
        }${priorOverrideNote}${slotNote}`,
        decisions: [],
      };
      db.approvals.unshift(approval);

      appendAudit(
        db,
        actor,
        outsideWindowOverride ? 'DEPLOYMENT_CREATED_OVERRIDE' : 'DEPLOYMENT_CREATED',
        'Deployment',
        depId,
        depName,
        'None',
        `Queued (${riskLevel}, ${requiredApprovals} approvals required)`,
        outsideWindowOverride ? effectiveOverrideReason! : `Scheduled for ${ring.name} ring`
      );
      persistDatabase();

      res.status(201).json({ deployment, approval });
    }
  );

  app.post(
    '/api/approvals/:id/decide',
    requireAuth,
    requireRole(['Administrator', 'Approver']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { decision, comment } = req.body as {
        decision: 'Approved' | 'Rejected';
        comment?: string;
      };
      const approval = db.approvals.find((a) => a.id === req.params.id);
      if (!approval) {
        res.status(404).json({ error: 'Approval request not found.' });
        return;
      }
      const outcome = applyApprovalDecision(db, approval, actor, decision, comment);
      if (!outcome.ok) {
        res.status(outcome.statusCode).json({ error: outcome.error });
        return;
      }
      persistDatabase();

      res.json({ approval: outcome.approval, deployment: outcome.deployment });
    }
  );

  app.post(
    '/api/deployments/:id/execute',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      try {
        const result = await runDeploymentExecution(db, req.params.id, actor);
        if (
          result.deployment.status === 'Failed' ||
          result.deployment.status === 'Paused' ||
          result.deployment.status === 'Partially Completed'
        ) {
          triggerAlertWebhookAsync(
            req.tenantId!,
            `Deployment ${result.deployment.status}: ${result.deployment.name}`,
            'Deployment',
            actor
          );
        }
        res.json(result);
      } catch (err) {
        res.status(400).json({ error: err instanceof Error ? err.message : 'Execution failed' });
      }
    }
  );

  app.post(
    '/api/deployments/:id/cancel',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const deployment = db.deployments.find((d) => d.id === req.params.id);
      if (!deployment) {
        res.status(404).json({ error: 'Deployment not found.' });
        return;
      }
      const prevStatus = deployment.status;
      const nowCancel = new Date().toISOString();
      deployment.status = 'Cancelled';
      deployment.completedAt = nowCancel;
      deployment.pausedReason = `Cancelled by ${actor.name} without marking pending targets successful.`;

      // Non-negotiable: Cancel pending targets & queued jobs without falsely marking them successful!
      for (const j of db.jobs) {
        if (j.deploymentId === deployment.id && (j.state === 'Queued' || j.state === 'Running')) {
          j.state = 'Cancelled';
          j.updatedAt = nowCancel;
        }
      }
      for (const t of db.deploymentTargets.filter((x) => x.deploymentId === deployment.id)) {
        if (t.status === 'Queued' || t.status === 'Paused' || t.status === 'Installing') {
          t.status = 'Cancelled';
          t.lastError = 'Cancelled before verified completion';
          const au = db.assetUpdates.find(
            (x) => x.assetId === t.assetId && x.updateId === deployment.updateId
          );
          if (au && au.status === 'Scheduled') {
            au.status = 'Pending';
            au.updatedAt = nowCancel;
          }
        }
      }

      appendAudit(
        db,
        actor,
        'DEPLOYMENT_CANCELLED',
        'Deployment',
        deployment.id,
        deployment.name,
        prevStatus,
        'Cancelled',
        'Pending jobs cancelled without marking targets compliant'
      );
      persistDatabase();
      res.json({ deployment });
    }
  );

  app.post(
    '/api/deployments/:id/reboot-verify',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      try {
        const result = await verifyRebootedDeployment(db, req.params.id, actor);
        res.json(result);
      } catch (err) {
        res.status(400).json({ error: err instanceof Error ? err.message : 'Reboot verification failed' });
      }
    }
  );

  app.post(
    '/api/deployments/:id/rollback',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { reason } = (req.body || {}) as { reason?: string };
      try {
        const result = rollbackDeployment(db, req.params.id, actor, reason);
        res.json(result);
      } catch (err) {
        res.status(400).json({ error: err instanceof Error ? err.message : 'Rollback failed' });
      }
    }
  );

  // =========================================================================
  // Software Uninstallation Module
  // =========================================================================
  app.get('/api/uninstalls', requireAuth, (_req: AuthedRequest, res) => {
    const db = getDatabase();
    res.json({ uninstallJobs: db.uninstallJobs ?? [] });
  });

  app.post(
    '/api/uninstalls',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const body = (req.body || {}) as {
        packageName?: string;
        targetAssetIds?: string[];
        sourceCategory?: 'Registry' | 'Package Manager' | 'On-Device' | 'Runtime';
        maintenanceWindowId?: string | null;
        outsideWindowOverride?: boolean;
        overrideReason?: string;
        reason?: string;
        executeNow?: boolean;
      };
      try {
        let job = createUninstallJob(
          db,
          {
            packageName: body.packageName || '',
            targetAssetIds: Array.isArray(body.targetAssetIds) ? body.targetAssetIds : [],
            sourceCategory: body.sourceCategory,
            maintenanceWindowId: body.maintenanceWindowId,
            outsideWindowOverride: body.outsideWindowOverride,
            overrideReason: body.overrideReason,
            reason: body.reason,
          },
          actor
        );
        if (body.executeNow && job.status === 'Queued') {
          job = await executeUninstallJob(db, job.id, actor);
        }
        persistDatabase();
        res.status(201).json({ uninstallJob: job });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Failed to create uninstall job.',
        });
      }
    }
  );

  app.post(
    '/api/uninstalls/:id/approve',
    requireAuth,
    requireRole(['Administrator']),
    requireWritableMode,
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { executeIfReady = true } = (req.body || {}) as { executeIfReady?: boolean };
      try {
        let job = approveUninstallJob(db, req.params.id, actor);
        if (executeIfReady && job.status === 'Queued') {
          job = await executeUninstallJob(db, job.id, actor);
        }
        persistDatabase();
        res.json({ uninstallJob: job });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Failed to approve uninstall job.',
        });
      }
    }
  );

  app.post(
    '/api/uninstalls/:id/execute',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      try {
        const job = await executeUninstallJob(db, req.params.id, actor);
        persistDatabase();
        res.json({ uninstallJob: job });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Failed to execute uninstall job.',
        });
      }
    }
  );

  app.post(
    '/api/uninstalls/:id/cancel',
    requireAuth,
    requireRole(['Administrator', 'Operator']),
    requireWritableMode,
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      try {
        const job = cancelUninstallJob(db, req.params.id, actor);
        persistDatabase();
        res.json({ uninstallJob: job });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Failed to cancel uninstall job.',
        });
      }
    }
  );

  app.post(
    '/api/alerts/:id/acknowledge',
    requireAuth,
    requireRole(['Administrator', 'Operator', 'Approver', 'Auditor']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const alertId = req.params.id;
      db.acknowledgedAlerts = db.acknowledgedAlerts ?? {};
      const now = new Date().toISOString();
      db.acknowledgedAlerts[alertId] = { by: `${actor.name} (${actor.role})`, at: now };
      appendAudit(
        db,
        actor,
        'ALERT_ACKNOWLEDGED',
        'Alert',
        alertId,
        alertId,
        'Unacknowledged',
        'Acknowledged',
        'Operational alert acknowledged in PatchPilot console'
      );
      persistDatabase();
      res.json({ ok: true, alerts: computeAlerts(db) });
    }
  );

  // =========================================================================
  // Reports & CSV Exports (logged to Audit Log!)
  // =========================================================================
  app.post(
    '/api/reports/export-csv',
    requireAuth,
    requireRole(['Administrator', 'Operator', 'Approver', 'Auditor', 'Read-only user']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { reportType, filters } = req.body as {
        reportType: string;
        filters?: Record<string, string>;
      };

      let headers: string[] = [];
      let rows: Array<Array<string | number>> = [];

      const filterSite = filters?.site && filters.site !== 'ALL' ? filters.site : null;
      const filterDept = filters?.department && filters.department !== 'ALL' ? filters.department : null;
      const filterType = filters?.assetType && filters.assetType !== 'ALL' ? filters.assetType : null;
      const filterSeverity = filters?.severity && filters.severity !== 'ALL' ? filters.severity : null;
      const filterUpdateType = filters?.updateType && filters.updateType !== 'ALL' ? filters.updateType : null;
      const filterRing = filters?.ringId && filters.ringId !== 'ALL' ? filters.ringId : null;
      const filterStatus = filters?.status && filters.status !== 'ALL' ? filters.status : null;
      const filterFrom = filters?.dateFrom ? new Date(filters.dateFrom).getTime() : null;
      const filterTo = filters?.dateTo ? new Date(`${filters.dateTo}T23:59:59Z`).getTime() : null;

      const matchesDateRange = (iso: string | null | undefined) => {
        if (!iso) return true;
        const ts = new Date(iso).getTime();
        if (filterFrom && ts < filterFrom) return false;
        if (filterTo && ts > filterTo) return false;
        return true;
      };

      const matchesAssetFilter = (a: Asset) => {
        if (filterSite && a.site !== filterSite) return false;
        if (filterDept && a.department !== filterDept) return false;
        if (filterType && a.assetType !== filterType) return false;
        if (filterRing && a.ringId !== filterRing) return false;
        return true;
      };

      if (reportType === 'missing-updates') {
        headers = ['Hostname', 'Site', 'Department', 'Asset Type', 'Ring', 'Update ID', 'Type', 'Severity', 'KEV', 'Status', 'Evidence'];
        for (const au of db.assetUpdates) {
          if (au.status === 'Compliant' || au.status === 'Not applicable') continue;
          const a = db.assets.find((x) => x.id === au.assetId);
          const u = db.updates.find((x) => x.id === au.updateId);
          if (!a || !u || !matchesAssetFilter(a)) continue;
          if (filterSeverity && u.severity !== filterSeverity) continue;
          if (filterUpdateType && u.updateType !== filterUpdateType) continue;
          if (filterStatus && au.status !== filterStatus) continue;
          if (!matchesDateRange(au.updatedAt)) continue;
          const ringName = db.rings.find((r) => r.id === a.ringId)?.name ?? a.ringId;
          rows.push([
            a.hostname,
            a.site,
            a.department,
            a.assetType,
            ringName,
            u.externalId,
            u.updateType,
            u.severity,
            u.knownExploited ? 'Yes' : 'No',
            au.status,
            au.evidence,
          ]);
        }
      } else if (reportType === 'failed-unreachable') {
        headers = ['Hostname', 'IP Address', 'Site', 'Asset Type', 'Health', 'Last Check-in', 'Discovery Error'];
        for (const a of db.assets) {
          if (!matchesAssetFilter(a)) continue;
          if (a.connectorHealth === 'Healthy') continue;
          rows.push([
            a.hostname,
            a.ipAddresses[0] || '',
            a.site,
            a.assetType,
            a.connectorHealth,
            a.lastCheckInAt || 'Never',
            a.discoveryError || 'Unhealthy connector',
          ]);
        }
      } else if (reportType === 'exclusions') {
        headers = ['Exclusion ID', 'Hostname', 'Update', 'Reason', 'Owner', 'Approved By', 'Expires At', 'Active'];
        for (const e of db.exclusions) {
          const a = db.assets.find((x) => x.id === e.assetId);
          const u = db.updates.find((x) => x.id === e.updateId);
          if (a && !matchesAssetFilter(a)) continue;
          rows.push([
            e.id,
            a?.hostname || e.assetId,
            u?.externalId || e.updateId,
            e.reason,
            e.owner,
            e.approvedBy,
            e.expiresAt.slice(0, 10),
            e.active ? 'Active' : 'Revoked',
          ]);
        }
      } else if (reportType === 'approvals') {
        headers = ['Approval ID', 'Deployment', 'Risk Level', 'Status', 'Requester', 'Decisions', 'Maintenance Window'];
        for (const ap of db.approvals) {
          const dep = db.deployments.find((d) => d.id === ap.deploymentId);
          rows.push([
            ap.id,
            dep?.name || ap.deploymentId,
            ap.riskLevel,
            ap.status,
            ap.requestedByName,
            ap.decisions.map((d) => `${d.approverName}:${d.decision}`).join(' | '),
            ap.maintenanceWindowSummary,
          ]);
        }
      } else if (reportType === 'eol-inventory') {
        headers = ['Hostname', 'Asset Type', 'Model', 'OS / Firmware', 'Site', 'Support Status', 'EOL Date'];
        for (const a of db.assets) {
          if (!matchesAssetFilter(a)) continue;
          if (a.supportStatus === 'Supported') continue;
          rows.push([
            a.hostname,
            a.assetType,
            a.model,
            a.osOrFirmwareVersion,
            a.site,
            a.supportStatus,
            a.eolDate || 'Unknown',
          ]);
        }
      } else if (reportType === 'deployments') {
        headers = ['Deployment ID', 'Name', 'Status', 'Mode', 'Verified Targets', 'Failed Targets', 'Requester', 'Summary'];
        for (const d of db.deployments) {
          rows.push([
            d.id,
            d.name,
            d.status,
            d.adapterMode,
            d.successCount,
            d.failureCount,
            d.requestedByName,
            d.pausedReason || d.validationSummary,
          ]);
        }
      } else {
        // compliance-summary default
        const summary = computeDashboardSummary(db);
        headers = ['Metric', 'Value', 'Context'];
        rows = [
          ['Organization', db.settings.orgName, 'PatchPilot Enterprise'],
          ['Total Assets', summary.totalAssets, `${summary.reachableAssets} reachable, ${summary.unreachableAssets} unreachable, ${summary.staleAssets} stale`],
          ['Overall Compliance %', `${summary.overallCompliancePercent}%`, `${summary.compliantPairs}/${summary.applicableNonExcludedPairs} verified pairs (excludes ${summary.excludedPairs} exclusions)`],
          ['Missing Critical Pairs', summary.missingCriticalCount, `${summary.missingKevCount} known-exploited`],
          ['EOL / Support Ending Soon', summary.eolAssets, 'Assets requiring lifecycle replacement'],
        ];
      }

      const csvLines = [
        headers.map(sanitizeForExport).join(','),
        ...rows.map((r) => r.map(sanitizeForExport).join(',')),
      ];
      const csvContent = csvLines.join('\n');

      appendAudit(
        db,
        actor,
        'REPORT_EXPORTED_CSV',
        'Report',
        reportType,
        `CSV Export: ${reportType}`,
        'N/A',
        `${rows.length} rows exported`,
        `Filters: ${JSON.stringify(filters || {})}`
      );
      persistDatabase();

      res.json({
        filename: `patchpilot-${reportType}-${new Date().toISOString().slice(0, 10)}.csv`,
        csv: csvContent,
        rowCount: rows.length,
      });
    }
  );

  // =========================================================================
  // On-Premises Connector Protocol Endpoints
  // =========================================================================
  app.post(
    '/api/connectors',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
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
      res.status(201).json({ connector, token, expiresAt });
    }
  );

  app.post(
    '/api/connectors/:id/rotate-token',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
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
      res.json({ connectorId: conn.id, token, expiresAt });
    }
  );

  app.patch(
    '/api/connectors/:id',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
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
      if (site?.trim()) conn.site = site.trim().slice(0, 80);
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
    }
  );

  app.post(
    '/api/connectors/:id/revoke',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const conn = db.connectors.find((c) => c.id === req.params.id);
      if (!conn) {
        res.status(404).json({ error: 'Connector not found.' });
        return;
      }
      removeConnectorFromPlatform(conn.id, req.tenantId!);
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
    }
  );

  app.delete(
    '/api/connectors/:id',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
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
    }
  );

  app.get('/api/connector/agent.mjs', (_req, res) => {
    res.setHeader('Content-Type', 'text/javascript; charset=utf-8');
    res.setHeader('Content-Disposition', 'inline; filename="patchpilot-agent.mjs"');
    res.send(buildStandaloneReadOnlyAgentScript());
  });

  app.post('/api/connector/heartbeat', requireConnectorAuth, (req, res) => {
    const db = getDatabase();
    const claims = (req as Request & { connectorClaims: { connectorId: string } }).connectorClaims;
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
      const targetHostname = hostTelemetry.hostname.trim().toLowerCase();
      const existingHost = db.assets.find(
        (a) => a.connectorId === conn.id && a.hostname.toLowerCase() === targetHostname
      );
      if (!existingHost) {
        const quota = checkAssetQuota(getCurrentTenantId(), 1);
        if (!quota.allowed) {
          res.status(402).json({ error: quota.message });
          return;
        }
      }
      upsertConnectorHostAsset(db, conn.id, conn.site, hostTelemetry);
      assessAllAssetsAgainstUpdates(db);
    }
    conn.status = 'Online';
    conn.lastHeartbeatAt = new Date().toISOString();
    conn.managedAssetCount = db.assets.filter((a) => a.connectorId === conn.id).length;
    persistDatabase();
    res.json({ ok: true, serverTime: conn.lastHeartbeatAt, managedAssetCount: conn.managedAssetCount });
  });

  app.get('/api/connector/jobs', requireConnectorAuth, (req, res) => {
    const db = getDatabase();
    const claims = (req as Request & { connectorClaims: { connectorId: string } }).connectorClaims;
    const jobs = db.jobs.filter((j) => j.connectorId === claims.connectorId && j.state === 'Queued');
    res.json({ jobs });
  });

  app.post('/api/connector/jobs/:jobId/result', requireConnectorAuth, (req, res) => {
    const db = getDatabase();
    const claims = (req as Request & { connectorClaims: { connectorId: string; tenantId: string } }).connectorClaims;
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
    if (typeof signature !== 'string' || !/^[a-f0-9]{64}$/i.test(signature) || !completedAt || !summary) {
      res.status(401).json({ error: 'Invalid or missing connector payload HMAC signature.' });
      return;
    }

    const connectorToken = String(req.headers['x-connector-token'] || '');
    const canonical = JSON.stringify({
      jobId: job.id,
      connectorId: claims.connectorId,
      status,
      completedAt,
      summary,
    });
    const expectedSig = crypto
      .createHmac('sha256', connectorToken)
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
        triggerAlertWebhookAsync(claims.tenantId, 'Deployment Execution Alert', 'Deployment', {
          id: claims.connectorId,
          name: connName,
          role: 'Operator',
        });
      }
    }
    res.json({ ok: true });
  });

  // =========================================================================
  // Settings, Credentials, RBAC Users & Saved Filters
  // =========================================================================
  app.put(
    '/api/settings',
    requireAuth,
    requireRole(['Administrator']),
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const patch = (req.body || {}) as Partial<typeof db.settings>;
      if (typeof patch.localPatchRepoPath === 'string') {
        try {
          validateAndConfigurePatchRepoPath(db, patch.localPatchRepoPath);
        } catch (err) {
          res.status(400).json({
            error: err instanceof Error ? err.message : 'Invalid local patch storage path.',
          });
          return;
        }
      }
      if (typeof patch.alertWebhookUrl === 'string' && patch.alertWebhookUrl.trim()) {
        try {
          patch.alertWebhookUrl = await validateAlertWebhookUrl(patch.alertWebhookUrl);
        } catch (err) {
          res.status(400).json({
            error:
              err instanceof Error
                ? err.message
                : 'Alert webhook URL must be a valid public HTTPS endpoint.',
          });
          return;
        }
      }
      if (patch.alertWebhookEnabled && !(patch.alertWebhookUrl ?? db.settings.alertWebhookUrl)?.trim()) {
        res.status(400).json({
          error: 'Enter a valid HTTPS webhook URL before enabling webhook alerting.',
        });
        return;
      }
      const prevSettings = { ...db.settings };
      if (typeof patch.orgName === 'string' && !patch.orgName.trim()) {
        res.status(400).json({ error: 'Organization name cannot be blank.' });
        return;
      }
      // Do not allow client payloads to spoof last dispatch or last feed sync telemetry
      const {
        alertLastDispatchAt: _a,
        alertLastDispatchStatus: _b,
        lastFeedSyncAt: _c,
        ...safePatch
      } = patch;
      if (typeof safePatch.orgName === 'string') {
        safePatch.orgName = safePatch.orgName.trim().slice(0, 120);
      }
      if (typeof safePatch.localPatchRepoPath === 'string') {
        safePatch.localPatchRepoPath = safePatch.localPatchRepoPath.trim();
      }
      if (safePatch.autoSyncFeedsHours !== undefined) {
        const hrs = Number(safePatch.autoSyncFeedsHours);
        safePatch.autoSyncFeedsHours =
          Number.isFinite(hrs) && hrs > 0 ? Math.min(168, Math.round(hrs)) : 0;
      }
      if (safePatch.riskSlaDays !== undefined) {
        safePatch.riskSlaDays = resolveRiskSlaTargets({
          ...db.settings.riskSlaDays,
          ...safePatch.riskSlaDays,
        });
      }
      db.settings = { ...db.settings, ...safePatch };
      if (db.settings.requireCentralRepoOnly) {
        db.settings.preferLocalPatchRepo = true;
      }
      if (db.settings.orgName !== prevSettings.orgName && db.settings.orgName.trim()) {
        const tenant = getCurrentTenant();
        if (tenant.name !== db.settings.orgName) {
          tenant.name = db.settings.orgName;
          tenant.updatedAt = new Date().toISOString();
          persistPlatformState();
        }
      }
      const diff = diffGovernanceSettings(prevSettings, db.settings);
      appendAudit(
        db,
        actor,
        'GOVERNANCE_SETTINGS_UPDATED',
        'Settings',
        'global',
        'Governance Policy',
        diff.previousSummary,
        diff.newSummary,
        `Administrator updated ${diff.changedCount} governance setting(s)`
      );
      persistDatabase();
      res.json({ settings: db.settings });
    }
  );

  app.post(
    '/api/alerts/test-webhook',
    requireAuth,
    requireRole(['Administrator']),
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { webhookUrl } = (req.body || {}) as { webhookUrl?: string };
      const targetUrl = (webhookUrl ?? db.settings.alertWebhookUrl ?? '').trim();
      if (!targetUrl) {
        res.status(400).json({ error: 'Provide an HTTPS webhook URL to test.' });
        return;
      }
      const result = await dispatchAlertWebhook(db, 'Test Connectivity Check', computeAlerts(db), {
        isTest: true,
        overrideUrl: targetUrl,
      });
      appendAudit(
        db,
        actor,
        result.ok ? 'ALERT_WEBHOOK_TEST_OK' : 'ALERT_WEBHOOK_TEST_FAILED',
        'Alerting',
        'webhook',
        'Test Webhook',
        targetUrl,
        result.ok ? `Delivered (HTTP ${result.statusCode})` : result.error || 'Failed',
        'Administrator triggered manual alerting webhook connectivity test'
      );
      persistDatabase();
      if (!result.ok) {
        res.status(400).json({ error: result.error || 'Webhook delivery failed.', result });
        return;
      }
      res.json({ ok: true, result, settings: db.settings });
    }
  );

  app.get(
    '/api/admin/export-all-excel',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      pruneExportReceipts();
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const { buffer, filename, sheetCount } = buildFullDatabaseExcelBuffer(
        db,
        `${actor.name} (${actor.email})`
      );
      const receiptToken = crypto.randomBytes(24).toString('base64url');
      exportReceipts.set(receiptToken, {
        tenantId,
        userId: actor.id,
        filename,
        expiresAt: Date.now() + 10 * 60_000,
      });
      appendAudit(
        db,
        actor,
        'DATABASE_FULL_EXCEL_EXPORTED',
        'Database',
        'global',
        filename,
        `${db.assets.length} assets, ${db.installedSoftware.length} software`,
        `${sheetCount} worksheets (${buffer.byteLength} bytes)`,
        'Administrator exported full database Excel backup (single-use reset receipt issued)'
      );
      persistDatabase();
      res.setHeader(
        'Content-Type',
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
      );
      res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
      res.setHeader('X-Export-Filename', filename);
      res.setHeader('X-Export-Sheets', String(sheetCount));
      res.setHeader('X-Export-Receipt', receiptToken);
      res.send(buffer);
    }
  );

  app.post(
    '/api/admin/clear-all',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      pruneExportReceipts();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const body = (req.body || {}) as { confirmText?: string; exportReceipt?: string };
      if (body.confirmText !== 'CLEAR ALL') {
        res.status(400).json({ error: 'Confirmation phrase must equal "CLEAR ALL".' });
        return;
      }
      const receiptToken = typeof body.exportReceipt === 'string' ? body.exportReceipt.trim() : '';
      const receipt = receiptToken ? exportReceipts.get(receiptToken) : undefined;
      if (
        !receipt ||
        receipt.tenantId !== tenantId ||
        receipt.userId !== actor.id ||
        receipt.expiresAt < Date.now()
      ) {
        res.status(400).json({
          error:
            'A valid, single-use server export receipt is required. Run a full Excel export first.',
        });
        return;
      }
      // Consume receipt atomically before wiping
      exportReceipts.delete(receiptToken);

      // Abort any in-flight discovery jobs for this tenant so they cannot mutate the freshly reset DB
      for (const [scanKey, ctrl] of activeDomainScanControllers.entries()) {
        if (scanKey.startsWith(`${tenantId}:`)) {
          ctrl.abort();
          activeDomainScanControllers.delete(scanKey);
        }
      }

      // Remove tracked staged patch files safely so cleared workspaces leave no orphaned installers
      const existingDb = getDatabase();
      let cleanedPatchFiles = 0;
      try {
        const repoDir = resolvePatchRepoDir(existingDb.settings.localPatchRepoPath);
        for (const patchFile of existingDb.stagedPatches ?? []) {
          try {
            const safePath = resolveSafeRepoFile(repoDir, patchFile.filename);
            if (fs.existsSync(safePath)) {
              fs.unlinkSync(safePath);
              cleanedPatchFiles++;
            }
          } catch {
            // Skip symlinks or files outside the confined patch repository
          }
        }
      } catch {
        // Ignore invalid legacy repo path while still completing database reset
      }

      const fresh = resetDatabase(actor);
      appendAudit(
        fresh,
        actor,
        'STAGED_PATCHES_CLEANED_ON_RESET',
        'PatchRepository',
        'local-repo',
        'Local Patch Storage',
        `${(existingDb.stagedPatches ?? []).length} tracked file(s)`,
        `${cleanedPatchFiles} file(s) deleted from disk`,
        `Export receipt consumed for ${receipt.filename}`
      );
      persistDatabase();

      res.json({
        ok: true,
        clearedAt: new Date().toISOString(),
        preservedAdminId: actor.id,
        cleanedPatchFiles,
      });
    }
  );

  app.post(
    '/api/users',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const { name, email, role, department, password } = (req.body || {}) as Partial<UserAccount> & {
        password?: string;
      };
      if (!name?.trim() || !email?.trim() || !role) {
        res.status(400).json({ error: 'name, email, and role are required.' });
        return;
      }
      if (!VALID_USER_ROLES.includes(role)) {
        res.status(400).json({ error: 'Invalid user role.' });
        return;
      }
      if (!EMAIL_PATTERN.test(email.trim())) {
        res.status(400).json({ error: 'Provide a valid email address.' });
        return;
      }
      if (!password || password.length < 8) {
        res.status(400).json({ error: 'Initial password must be at least 8 characters.' });
        return;
      }
      const quota = checkSeatQuota(tenantId, 1);
      if (!quota.allowed) {
        res.status(402).json({ error: quota.message });
        return;
      }
      const cleanEmail = email.trim().toLowerCase();
      const p = getPlatformState();
      if (db.users.some((u) => u.email.toLowerCase() === cleanEmail) || p.emailIndex[cleanEmail]) {
        res.status(409).json({ error: 'An account with this email already exists.' });
        return;
      }
      const user: UserAccount = {
        id: `usr-${crypto.randomUUID().slice(0, 8)}`,
        tenantId,
        name: name.trim(),
        email: cleanEmail,
        role,
        department: department?.trim() || 'Operations',
        active: true,
        passwordSet: true,
        lastLoginAt: null,
      };
      db.users.push(user);
      setUserCredential(tenantId, user, hashPassword(password), false);
      appendAudit(
        db,
        actor,
        'USER_CREATED',
        'User',
        user.id,
        `${user.name} (${user.role})`,
        'None',
        `${user.email} (${user.role})`,
        'Administrator provisioned authorized console account with password'
      );
      persistDatabase();
      res.status(201).json({ user: sanitizeUserForClient(user, tenantId) });
    }
  );

  app.patch(
    '/api/users/:id',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const target = db.users.find((u) => u.id === req.params.id);
      if (!target) {
        res.status(404).json({ error: 'User not found.' });
        return;
      }
      const { active, role, name, department } = (req.body || {}) as {
        active?: boolean;
        role?: UserRole;
        name?: string;
        department?: string;
      };
      if (typeof role !== 'undefined' && !VALID_USER_ROLES.includes(role)) {
        res.status(400).json({ error: 'Invalid user role.' });
        return;
      }
      if (
        (active === false || (role && role !== 'Administrator')) &&
        target.role === 'Administrator'
      ) {
        const activeAdmins = db.users.filter((u) => u.active && u.role === 'Administrator').length;
        if (activeAdmins <= 1) {
          res
            .status(400)
            .json({ error: 'Cannot deactivate or demote the last active Administrator account.' });
          return;
        }
      }
      if (active === true && !target.active) {
        const quota = checkSeatQuota(tenantId, 1);
        if (!quota.allowed) {
          res.status(402).json({ error: quota.message });
          return;
        }
      }
      const prev = `${target.name} (${target.department}) · ${target.role}, active=${target.active}`;
      if (typeof name === 'string' && name.trim()) target.name = name.trim().slice(0, 80);
      if (typeof department === 'string' && department.trim()) {
        target.department = department.trim().slice(0, 80);
      }
      const securityChanged =
        (typeof active === 'boolean' && active !== target.active) ||
        Boolean(role && role !== target.role);
      if (typeof active === 'boolean') target.active = active;
      if (role) target.role = role;
      if (securityChanged) {
        bumpUserTokenVersion(tenantId, target.id);
      }
      appendAudit(
        db,
        actor,
        'USER_UPDATED',
        'User',
        target.id,
        target.name,
        prev,
        `${target.name} (${target.department}) · ${target.role}, active=${target.active}`,
        securityChanged
          ? 'Administrator updated user role/status (active sessions revoked)'
          : 'Administrator updated user profile'
      );
      persistDatabase();
      res.json({ user: sanitizeUserForClient(target, tenantId) });
    }
  );

  app.delete(
    '/api/users/:id',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      if (req.params.id === actor.id) {
        res.status(400).json({ error: 'Cannot delete your own active Administrator account.' });
        return;
      }
      const idx = db.users.findIndex((u) => u.id === req.params.id);
      if (idx === -1) {
        res.status(404).json({ error: 'User not found.' });
        return;
      }
      const target = db.users[idx];
      if (target.role === 'Administrator' && target.active) {
        const activeAdmins = db.users.filter((u) => u.active && u.role === 'Administrator').length;
        if (activeAdmins <= 1) {
          res.status(400).json({ error: 'Cannot delete the last active Administrator account.' });
          return;
        }
      }
      db.users.splice(idx, 1);
      bumpUserTokenVersion(tenantId, target.id);
      const p = getPlatformState();
      delete p.emailIndex[target.email.trim().toLowerCase()];
      delete p.userCredentials[`${tenantId}:${target.id}`];
      persistPlatformState();
      appendAudit(
        db,
        actor,
        'USER_DELETED',
        'User',
        target.id,
        target.email,
        `${target.name} (${target.role})`,
        'Deleted',
        'Administrator permanently deleted console account'
      );
      persistDatabase();
      res.json({ ok: true });
    }
  );

  app.post(
    '/api/credentials',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const { name, protocol, scope, secretMaterial } = req.body as {
        name: string;
        protocol: (typeof db.credentialRefs)[number]['protocol'];
        scope: string;
        secretMaterial: string;
      };
      if (!name || !protocol || !secretMaterial) {
        res.status(400).json({ error: 'name, protocol, and secretMaterial are required.' });
        return;
      }
      const vaultKeyId = `vault-${crypto.randomUUID().slice(0, 8)}`;
      const { keyVersion } = storeVaultSecret(vaultKeyId, secretMaterial, tenantId);
      const ref = {
        id: `cred-${crypto.randomUUID().slice(0, 8)}`,
        name: name.trim(),
        protocol,
        scope: scope?.trim() || 'Assigned Site Assets',
        rotatedAt: new Date().toISOString(),
        vaultKeyId,
        secretPresent: true,
        keyVersion,
      };
      db.credentialRefs.unshift(ref);
      appendAudit(
        db,
        actor,
        'CREDENTIAL_REF_CREATED',
        'CredentialRef',
        ref.id,
        ref.name,
        'None',
        `${ref.protocol} (${ref.vaultKeyId} v${keyVersion})`,
        'Encrypted credential reference persisted in server-side vault'
      );
      persistDatabase();
      res.status(201).json({ credentialRef: ref });
    }
  );

  app.post(
    '/api/credentials/:id/rotate',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const ref = db.credentialRefs.find((c) => c.id === req.params.id);
      if (!ref) {
        res.status(404).json({ error: 'Credential reference not found.' });
        return;
      }
      const { secretMaterial } = (req.body || {}) as { secretMaterial?: string };
      if (!secretMaterial || !secretMaterial.trim()) {
        res.status(400).json({ error: 'New secretMaterial is required.' });
        return;
      }
      const { keyVersion } = storeVaultSecret(ref.vaultKeyId, secretMaterial.trim(), tenantId);
      ref.rotatedAt = new Date().toISOString();
      ref.secretPresent = true;
      ref.keyVersion = keyVersion;
      appendAudit(
        db,
        actor,
        'CREDENTIAL_REF_ROTATED',
        'CredentialRef',
        ref.id,
        ref.name,
        'Previous secret version',
        `Vault v${keyVersion}`,
        'Administrator rotated encrypted credential secret'
      );
      persistDatabase();
      res.json({ credentialRef: ref });
    }
  );

  app.delete(
    '/api/credentials/:id',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const idx = db.credentialRefs.findIndex((c) => c.id === req.params.id);
      if (idx === -1) {
        res.status(404).json({ error: 'Credential reference not found.' });
        return;
      }
      const [removed] = db.credentialRefs.splice(idx, 1);
      deleteVaultSecret(removed.vaultKeyId, tenantId);
      for (const a of db.assets) {
        if (a.credentialRefId === removed.id) a.credentialRefId = null;
      }
      appendAudit(
        db,
        actor,
        'CREDENTIAL_REF_DELETED',
        'CredentialRef',
        removed.id,
        removed.name,
        removed.vaultKeyId,
        'Deleted from vault',
        'Administrator removed vaulted credential profile'
      );
      persistDatabase();
      res.json({ ok: true });
    }
  );

  app.patch(
    '/api/credentials/:id',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const ref = db.credentialRefs.find((c) => c.id === req.params.id);
      if (!ref) {
        res.status(404).json({ error: 'Credential reference not found.' });
        return;
      }
      const { name, protocol, scope } = (req.body || {}) as {
        name?: string;
        protocol?: (typeof db.credentialRefs)[number]['protocol'];
        scope?: string;
      };
      const prev = `${ref.name} · ${ref.protocol} · ${ref.scope}`;
      if (name?.trim()) ref.name = name.trim().slice(0, 80);
      if (protocol) ref.protocol = protocol;
      if (typeof scope === 'string' && scope.trim()) ref.scope = scope.trim().slice(0, 120);
      appendAudit(
        db,
        actor,
        'CREDENTIAL_REF_UPDATED',
        'CredentialRef',
        ref.id,
        ref.name,
        prev,
        `${ref.name} · ${ref.protocol} · ${ref.scope}`,
        'Administrator updated credential profile metadata'
      );
      persistDatabase();
      res.json({ credentialRef: ref });
    }
  );

  app.post(
    '/api/credentials/:id/test',
    requireAuth,
    requireRole(['Administrator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const ref = db.credentialRefs.find((c) => c.id === req.params.id);
      if (!ref) {
        res.status(404).json({ error: 'Credential reference not found.' });
        return;
      }
      const secret = getVaultSecret(ref.vaultKeyId, tenantId);
      const ok = Boolean(secret && secret.length > 0);
      appendAudit(
        db,
        actor,
        ok ? 'CREDENTIAL_REF_TEST_OK' : 'CREDENTIAL_REF_TEST_FAILED',
        'CredentialRef',
        ref.id,
        ref.name,
        ref.vaultKeyId,
        ok ? 'AES-256-GCM decrypt verified (secret withheld)' : 'Vault entry missing or unreadable',
        'Administrator verified vaulted credential integrity'
      );
      persistDatabase();
      if (!ok) {
        res.status(400).json({ error: 'Vaulted secret is missing or cannot be decrypted.' });
        return;
      }
      res.json({
        ok: true,
        keyVersion: ref.keyVersion ?? 1,
        byteLength: Buffer.byteLength(secret!, 'utf8'),
        verifiedAt: new Date().toISOString(),
      });
    }
  );

  app.post('/api/saved-filters', requireAuth, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const { view, name, criteria } = req.body as {
      view: string;
      name: string;
      criteria: Record<string, string>;
    };
    if (!view || !name) {
      res.status(400).json({ error: 'view and name are required.' });
      return;
    }
    const sf = {
      id: `sf-${crypto.randomUUID().slice(0, 8)}`,
      view,
      name: name.trim(),
      criteria: criteria || {},
    };
    db.savedFilters.unshift(sf);
    persistDatabase();
    res.status(201).json({ savedFilter: sf });
  });

  app.patch('/api/saved-filters/:id', requireAuth, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const sf = db.savedFilters.find((f) => f.id === req.params.id);
    if (!sf) {
      res.status(404).json({ error: 'Saved filter not found.' });
      return;
    }
    const { name, criteria } = (req.body || {}) as {
      name?: string;
      criteria?: Record<string, string>;
    };
    if (name?.trim()) sf.name = name.trim().slice(0, 80);
    if (criteria && typeof criteria === 'object') sf.criteria = criteria;
    persistDatabase();
    res.json({ savedFilter: sf });
  });

  app.delete('/api/saved-filters/:id', requireAuth, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const before = db.savedFilters.length;
    db.savedFilters = db.savedFilters.filter((f) => f.id !== req.params.id);
    if (db.savedFilters.length === before) {
      res.status(404).json({ error: 'Saved filter not found.' });
      return;
    }
    persistDatabase();
    res.json({ ok: true });
  });

  // =========================================================================
  // Vite Dev Middleware or Static Production Build
  // =========================================================================
  const isProductionBundle =
    process.env.NODE_ENV === 'production' ||
    (import.meta.url.includes('dist-server') &&
      fs.existsSync(path.resolve(process.cwd(), 'dist', 'index.html')));

  // Return structured JSON 404 for unknown API endpoints instead of falling through to SPA HTML
  app.all('/api/*', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  if (!isProductionBundle) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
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
    const message =
      err instanceof Error && err.message ? err.message : 'Internal server error.';
    res.status(500).json({ error: message });
  });

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`PatchPilot control plane listening on http://0.0.0.0:${PORT}`);
  });

  // Periodic background vulnerability feed sync (runs per tenant only when manualScanOnly is off & autoSyncFeedsHours > 0)
  const syncingTenants = new Set<string>();
  const runScheduledFeedSyncCheck = async () => {
    const tenants = getPlatformState().tenants;
    for (const tenant of tenants) {
      if (syncingTenants.has(tenant.id)) continue;
      await runInTenantContext(tenant.id, async () => {
        const db = getDatabase();
        const intervalHours = db.settings.autoSyncFeedsHours || 0;
        if (db.settings.manualScanOnly || intervalHours <= 0) return;

        const lastMs = db.settings.lastFeedSyncAt ? Date.parse(db.settings.lastFeedSyncAt) : NaN;
        const due = !Number.isFinite(lastMs) || Date.now() - lastMs >= intervalHours * 3_600_000;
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
    }
  };

  setInterval(() => {
    void runScheduledFeedSyncCheck();
  }, 15 * 60_000).unref();
}

createServer().catch((err) => {
  console.error('Failed to start PatchPilot server:', err);
  process.exit(1);
});
