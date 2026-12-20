import { Router } from 'express';
import type { TenantRecord, UserRole } from '../../shared/types.ts';
import { appendAudit, getDatabase, persistDatabase } from '../engine/context.ts';
import {
  type AuthedRequest,
  EMAIL_PATTERN,
  VALID_SSO_PROVIDERS,
  VALID_USER_ROLES,
  requireAuth,
  requireRole,
} from '../middleware.ts';
import { testOidcDiscovery, validateSafeHttpsUrl } from '../sso.ts';
import {
  PLAN_CATALOG,
  computeTenantUsage,
  getCurrentTenant,
  getStorageHealth,
  persistPlatformState,
} from '../storage.ts';
import { hasVaultSecret, storeVaultSecret } from '../vault.ts';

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
      plans: PLAN_CATALOG,
      storageHealth: getStorageHealth(tenantId),
    });
  });

  router.get('/tenant/billing', (req: AuthedRequest, res) => {
    const tenantId = req.tenantId!;
    res.json({
      tenant: getCurrentTenant(),
      usage: computeTenantUsage(tenantId),
      plans: PLAN_CATALOG,
    });
  });

  router.put('/tenant/billing', requireRole(['Administrator']), (req: AuthedRequest, res) => {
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

  router.put('/tenant/sso', requireRole(['Administrator']), async (req: AuthedRequest, res) => {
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
  });

  router.post('/tenant/sso/test', requireRole(['Administrator']), async (req: AuthedRequest, res) => {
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
  });

  return router;
}
