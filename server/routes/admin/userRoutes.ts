import crypto from 'node:crypto';
import type { RequestHandler, Router } from 'express';
import type { UserAccount, UserRole } from '../../../shared/types/index.ts';
import { appendAudit, getDatabase, persistDatabase } from '../../engine/context.ts';
import { type AuthedRequest, EMAIL_PATTERN, VALID_USER_ROLES } from '../../security/middleware.ts';
import {
  bumpUserTokenVersion,
  getPlatformState,
  persistPlatformState,
  sanitizeUserForClient,
  setUserCredential,
} from '../../storage/index.ts';
import { hashPassword } from '../../security/vault.ts';

export function registerAdminUserRoutes(router: Router, requireAdmin: RequestHandler): void {
  router.post('/users', requireAdmin, (req: AuthedRequest, res) => {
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
  });

  router.patch('/users/:id', requireAdmin, (req: AuthedRequest, res) => {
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
  });

  router.delete('/users/:id', requireAdmin, (req: AuthedRequest, res) => {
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
  });
}
