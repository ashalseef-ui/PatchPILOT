import { Router } from 'express';
import type { SetupWizardProgress, TenantRecord, UserRole } from '../../shared/types/index.ts';
import { appendAudit, getDatabase, persistDatabase } from '../engine/context.ts';
import {
  type AuthedRequest,
  EMAIL_PATTERN,
  VALID_SSO_PROVIDERS,
  VALID_USER_ROLES,
  asyncHandler,
  requireAuth,
  requireRole,
} from '../security/middleware.ts';
import { testOidcDiscovery, validateSafeHttpsUrl } from '../security/sso.ts';
import {
  computeTenantUsage,
  getCurrentTenant,
  getStorageHealth,
  persistPlatformState,
} from '../storage/index.ts';
import { hasVaultSecret, storeVaultSecret } from '../security/vault.ts';

export function createTenantRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  router.get('/storage/health', (req: AuthedRequest, res) => {
    res.json(getStorageHealth(req.tenantId!));
  });

  router.get('/tenant/overview', (req: AuthedRequest, res) => {
    const tenantId = req.tenantId!;
    res.json({
      tenant: getCurrentTenant(),
      usage: computeTenantUsage(tenantId),
      storageHealth: getStorageHealth(tenantId),
    });
  });

  router.get('/tenant/billing', (req: AuthedRequest, res) => {
    const tenantId = req.tenantId!;
    res.json({
      tenant: getCurrentTenant(),
      usage: computeTenantUsage(tenantId),
    });
  });

  router.put('/tenant/billing', requireRole(['Administrator']), (req: AuthedRequest, res) => {
    const actor = req.user!;
    const tenant = getCurrentTenant();
    const { billingEmail, orgName } = (req.body || {}) as {
      billingEmail?: string;
      orgName?: string;
    };
    if (typeof billingEmail === 'string' && billingEmail.trim() && !EMAIL_PATTERN.test(billingEmail.trim())) {
      res.status(400).json({ error: 'Provide a valid billing email address.' });
      return;
    }
    if (typeof orgName === 'string' && !orgName.trim()) {
      res.status(400).json({ error: 'Organization name cannot be blank.' });
      return;
    }
    const prev = tenant.name;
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
      tenant.name,
      'Administrator updated workspace details'
    );
    persistDatabase();

    res.json({
      tenant,
      usage: computeTenantUsage(tenant.id),
    });
  });

  router.get('/tenant/sso', (_req: AuthedRequest, res) => {
    const tenant = getCurrentTenant();
    res.json({
      ssoConfig: {
        ...tenant.ssoConfig,
        hasClientSecret: hasVaultSecret(`sso:${tenant.id}`, tenant.id),
      },
    });
  });

  router.put('/tenant/sso', requireRole(['Administrator']), asyncHandler(async (req: AuthedRequest, res) => {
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
    let nextProvider = tenant.ssoConfig.provider;
    if (typeof body.provider !== 'undefined') {
      if (!VALID_SSO_PROVIDERS.includes(body.provider)) {
        res.status(400).json({ error: 'Invalid SSO provider value.' });
        return;
      }
      nextProvider = body.provider;
    }
    let nextIssuerUrl = tenant.ssoConfig.issuerUrl;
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
      nextIssuerUrl = trimmedIssuer;
    }
    let nextDefaultRole = tenant.ssoConfig.defaultRole;
    if (typeof body.defaultRole !== 'undefined') {
      if (!VALID_USER_ROLES.includes(body.defaultRole)) {
        res.status(400).json({ error: 'Invalid default SSO role.' });
        return;
      }
      nextDefaultRole = body.defaultRole;
    }
    if (typeof body.enabled === 'boolean') tenant.ssoConfig.enabled = body.enabled;
    tenant.ssoConfig.provider = nextProvider;
    tenant.ssoConfig.issuerUrl = nextIssuerUrl;
    if (typeof body.clientId === 'string') tenant.ssoConfig.clientId = body.clientId.trim();
    if (typeof body.domainHint === 'string') {
      tenant.ssoConfig.domainHint = body.domainHint.trim().toLowerCase();
    }
    if (typeof body.enforceSso === 'boolean') tenant.ssoConfig.enforceSso = body.enforceSso;
    tenant.ssoConfig.defaultRole = nextDefaultRole;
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
  }));

  router.post('/tenant/sso/test', requireRole(['Administrator']), asyncHandler(async (req: AuthedRequest, res) => {
    const tenant = getCurrentTenant();
    const issuerUrl = String(
      (req.body as { issuerUrl?: string })?.issuerUrl || tenant.ssoConfig.issuerUrl || ''
    ).trim();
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
  }));

  router.get('/tenant/wizard-progress', (_req: AuthedRequest, res) => {
    const db = getDatabase();
    res.json({ wizardProgress: db.wizardProgress ?? null });
  });

  router.put('/tenant/wizard-progress', requireRole(['Administrator', 'Operator']), (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const body = (req.body || {}) as Partial<SetupWizardProgress>;
    const allowedSteps: ReadonlyArray<SetupWizardProgress['lastStepId']> = ['policy', 'credentials', 'discover'];
    const isAllowedStep = (s: unknown): s is SetupWizardProgress['lastStepId'] =>
      typeof s === 'string' && (allowedSteps as readonly string[]).includes(s);
    const prevStep = db.wizardProgress?.lastStepId;
    const lastStepId: SetupWizardProgress['lastStepId'] = isAllowedStep(body.lastStepId)
      ? body.lastStepId
      : isAllowedStep(prevStep)
        ? prevStep
        : 'policy';
    const skippedStepIds = Array.isArray(body.skippedStepIds)
      ? Array.from(new Set(body.skippedStepIds.filter(isAllowedStep)))
      : (db.wizardProgress?.skippedStepIds || []).filter(isAllowedStep);
    const completedAt =
      body.completedAt === null
        ? null
        : typeof body.completedAt === 'string' && body.completedAt.trim()
          ? body.completedAt
          : db.wizardProgress?.completedAt ?? null;
    const hasUsableCreds = db.credentialRefs.some((c) => c.secretPresent !== false);
    const prevPending = Boolean(db.wizardProgress?.credentialsPending);
    const credentialsPending = hasUsableCreds
      ? false
      : typeof body.credentialsPending === 'boolean'
        ? body.credentialsPending
        : prevPending || skippedStepIds.includes('credentials');
    const savedAt = new Date().toISOString();
    const next: SetupWizardProgress = {
      lastStepId,
      skippedStepIds,
      credentialsPending,
      completedAt,
      savedAt,
    };
    db.wizardProgress = next;
    appendAudit(
      db,
      actor,
      credentialsPending && !prevPending
        ? 'CREDENTIALS_PENDING_FLAGGED'
        : completedAt
          ? 'SETUP_WIZARD_COMPLETED'
          : 'SETUP_WIZARD_PROGRESS_SAVED',
      'SetupWizard',
      'wizard',
      `Step: ${lastStepId}`,
      'Previous step',
      completedAt
        ? 'Completed'
        : `Saved at ${lastStepId}${credentialsPending ? ' (Credentials Pending)' : ''}${skippedStepIds.length ? ` (skipped: ${skippedStepIds.join(', ')})` : ''}`,
      credentialsPending
        ? 'Credentials skipped in Setup Wizard; workspace flagged Credentials Pending until a credential is saved'
        : 'Setup wizard progress persisted per workspace'
    );
    persistDatabase();
    res.json({ wizardProgress: next });
  });

  return router;
}
