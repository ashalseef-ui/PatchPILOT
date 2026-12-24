import crypto from 'node:crypto';
import { Router } from 'express';
import { appendAudit, getDatabase, persistDatabase } from '../engine/context.ts';
import {
  type AuthedRequest,
  checkAuthRateLimit,
  clearAuthRateLimit,
  isAuthBypassed,
  requireAuth,
} from '../security/middleware.ts';
import {
  computeTenantUsage,
  getCurrentTenant,
  getPlatformState,
  getTenantById,
  getTenantDatabase,
  getUserCredential,
  issuePasswordResetToken,
  persistPlatformState,
  registerNewTenant,
  revokeSessionJti,
  runInTenantContext,
  sanitizeUserForClient,
  setUserCredential,
} from '../storage.ts';
import {
  hashOpaqueToken,
  hashPassword,
  signSessionToken,
  verifyPassword,
} from '../security/vault.ts';

export function createAuthRouter(): Router {
  const router = Router();

  router.get('/status', (_req, res) => {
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

  router.post('/bootstrap', (req, res) => {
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

  router.post('/signup-tenant', (req, res) => {
    if (process.env.PATCHPILOT_ALLOW_SIGNUP === 'false') {
      res.status(403).json({ error: 'Self-service workspace signup is disabled on this server.' });
      return;
    }
    const ipKey = `signup:${req.ip || 'local'}`;
    if (!checkAuthRateLimit(ipKey, 6, 60 * 60_000)) {
      res.status(429).json({ error: 'Too many signup attempts. Please try again later.' });
      return;
    }
    const { orgName, name, email, password } = (req.body || {}) as {
      orgName?: string;
      name?: string;
      email?: string;
      password?: string;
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
          `${tenant.subscriptionStatus}`,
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

  const auditDeniedLogin = (tenantId: string | undefined, emailLabel: string, reason: string) => {
    const pState = getPlatformState();
    const targetTenantId = tenantId || pState.tenants[0]?.id;
    if (!targetTenantId) return;
    try {
      runInTenantContext(targetTenantId, () => {
        const targetDb = getTenantDatabase(targetTenantId);
        appendAudit(
          targetDb,
          { id: 'auth-gate', name: emailLabel || 'Anonymous', role: 'Read-only user' },
          'LOGIN_DENIED',
          'Auth',
          emailLabel || 'unknown',
          emailLabel || 'Unknown account',
          'Unauthenticated',
          'Access denied',
          reason
        );
        persistDatabase();
      });
    } catch {
      // Never break auth response on audit write failure
    }
  };

  router.post('/login', (req, res) => {
    const { email, password } = (req.body || {}) as { email?: string; password?: string };
    const cleanEmail = (email || '').trim().toLowerCase();
    const rateKey = `login:${req.ip || 'local'}:${cleanEmail}`;
    const p = getPlatformState();
    const mapping = cleanEmail ? p.emailIndex[cleanEmail] : undefined;
    if (!checkAuthRateLimit(rateKey, 10, 15 * 60_000)) {
      auditDeniedLogin(mapping?.tenantId, cleanEmail, 'Too many failed login attempts (rate limited)');
      res.status(429).json({ error: 'Too many failed login attempts. Try again in 15 minutes.' });
      return;
    }
    if (!cleanEmail || !password) {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }

    const envAdminPasscode = process.env.PATCHPILOT_ADMIN_PASSCODE?.trim() || '';

    if (!mapping) {
      auditDeniedLogin(undefined, cleanEmail, 'Unknown account email');
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    const tenant = getTenantById(mapping.tenantId);
    if (!tenant || tenant.subscriptionStatus === 'Suspended') {
      auditDeniedLogin(mapping.tenantId, cleanEmail, 'Workspace unavailable or suspended');
      res.status(403).json({ error: 'Workspace unavailable or suspended.' });
      return;
    }

    runInTenantContext(mapping.tenantId, () => {
      const db = getTenantDatabase(mapping.tenantId);
      const user = db.users.find((u) => u.id === mapping.userId && u.active);
      if (!user) {
        auditDeniedLogin(mapping.tenantId, cleanEmail, 'Account inactive or disabled');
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
        auditDeniedLogin(mapping.tenantId, cleanEmail, 'Invalid password');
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

  router.post('/request-reset', (req, res) => {
    const { email } = (req.body || {}) as { email?: string };
    const cleanEmail = (email || '').trim().toLowerCase();
    const rateKey = `reset:${req.ip || 'local'}:${cleanEmail}`;
    if (!checkAuthRateLimit(rateKey, 5, 15 * 60_000)) {
      res.status(429).json({ error: 'Too many reset requests. Please try again later.' });
      return;
    }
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
      message:
        'If the account exists, a one-time password reset token has been generated. Outbound email delivery is disabled in this build; contact your workspace administrator to complete the reset.',
    });
  });

  router.post('/reset-password', (req, res) => {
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

  // Protected session routes
  router.post('/logout', requireAuth, (req: AuthedRequest, res) => {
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

  router.post('/change-password', requireAuth, (req: AuthedRequest, res) => {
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
    if (cred?.passwordHash) {
      if (!currentPassword || !verifyPassword(currentPassword, cred.passwordHash)) {
        res.status(401).json({ error: 'Current password is incorrect.' });
        return;
      }
    } else if (!isAuthBypassed()) {
      const envAdminPasscode = process.env.PATCHPILOT_ADMIN_PASSCODE?.trim() || '';
      const a = Buffer.from(currentPassword || '');
      const b = Buffer.from(envAdminPasscode);
      const passcodeMatch =
        Boolean(envAdminPasscode) &&
        actor.role === 'Administrator' &&
        a.length === b.length &&
        crypto.timingSafeEqual(a, b);
      if (!passcodeMatch) {
        res.status(401).json({ error: 'Current password or administrator passcode is required.' });
        return;
      }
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

  router.get('/me', requireAuth, (req: AuthedRequest, res) => {
    const tenant = getCurrentTenant();
    res.json({
      user: sanitizeUserForClient(req.user!, tenant.id),
      tenant,
      usage: computeTenantUsage(tenant.id),
    });
  });

  return router;
}
