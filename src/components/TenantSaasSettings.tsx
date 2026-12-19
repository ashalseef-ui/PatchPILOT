import { Building2, CheckCircle2, Database, KeyRound, ShieldCheck } from 'lucide-react';
import React, { useEffect, useState } from 'react';
import type { SsoConfig, TenantPlanTier, UserRole } from '../../shared/types.ts';
import { api, setMemorySessionToken, type WorkspacePayload } from '../api.ts';
import { formatShortDate } from './StatusBadge.tsx';

function QuotaBar({ label, used, limit }: { label: string; used: number; limit: number }) {
  const pct = limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 0;
  const barColor = pct >= 95 ? 'bg-red-600' : pct >= 80 ? 'bg-amber-500' : 'bg-blue-700';
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between text-xs">
        <span className="text-slate-600">{label}</span>
        <span className="font-mono tabular-nums font-medium text-slate-900">
          {used} / {limit} ({pct}%)
        </span>
      </div>
      <div className="h-2 bg-slate-100 rounded overflow-hidden">
        <div className={`h-full ${barColor} transition-all`} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

export function TenantSaasSettings({
  workspace,
  isAdmin,
  onUpdated,
  onNotify,
}: {
  workspace: WorkspacePayload;
  isAdmin: boolean;
  onUpdated: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}) {
  const { tenant, usage, storageHealth } = workspace;

  const [orgName, setOrgName] = useState(tenant.name);
  const [billingEmail, setBillingEmail] = useState(tenant.billingEmail || '');
  const [planTier, setPlanTier] = useState<TenantPlanTier>(tenant.planTier);
  const [savingBilling, setSavingBilling] = useState(false);

  const [sso, setSso] = useState<SsoConfig>(tenant.ssoConfig);
  const [ssoSecret, setSsoSecret] = useState('');
  const [savingSso, setSavingSso] = useState(false);
  const [testingSso, setTestingSso] = useState(false);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [savingPwd, setSavingPwd] = useState(false);

  useEffect(() => {
    setOrgName(tenant.name);
    setBillingEmail(tenant.billingEmail || '');
    setPlanTier(tenant.planTier);
    setSso(tenant.ssoConfig);
  }, [tenant]);

  const handleSaveBilling = async () => {
    setSavingBilling(true);
    try {
      await api.updateTenantBilling({ orgName, billingEmail, planTier });
      await onUpdated();
      onNotify(`Workspace billing & plan updated (${planTier}).`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to update billing settings', true);
    } finally {
      setSavingBilling(false);
    }
  };

  const handleSaveSso = async () => {
    setSavingSso(true);
    try {
      const res = await api.updateTenantSso({
        ...sso,
        ...(ssoSecret.trim() ? { clientSecret: ssoSecret.trim() } : {}),
      });
      setSso(res.ssoConfig);
      setSsoSecret('');
      await onUpdated();
      onNotify('SSO/OIDC configuration saved.');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to save SSO configuration', true);
    } finally {
      setSavingSso(false);
    }
  };

  const handleTestSso = async () => {
    setTestingSso(true);
    try {
      const res = await api.testTenantSso(sso.issuerUrl);
      await onUpdated();
      onNotify(`OIDC discovery verified for ${res.issuer}.`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'OIDC discovery test failed', true);
    } finally {
      setTestingSso(false);
    }
  };

  const handleChangePassword = async () => {
    setSavingPwd(true);
    try {
      const res = await api.changePassword(currentPassword, newPassword);
      setMemorySessionToken(res.token);
      setCurrentPassword('');
      setNewPassword('');
      onNotify('Password updated. Prior sessions have been revoked.');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Password update failed', true);
    } finally {
      setSavingPwd(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Workspace Plan, Quotas & Billing */}
      <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <Building2 className="w-4 h-4 text-blue-700" />
              <span>Workspace, Plan &amp; Quotas</span>
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Tenant ID: <span className="font-mono text-slate-700">{tenant.id}</span> · Slug:{' '}
              <span className="font-mono text-slate-700">{tenant.slug}</span> · Status:{' '}
              <span className="font-semibold text-slate-800">{usage.subscriptionStatus}</span>
              {usage.trialEndsAt && usage.subscriptionStatus === 'Trial'
                ? ` (trial ends ${formatShortDate(usage.trialEndsAt)})`
                : ''}
            </p>
          </div>
          <div className="text-right text-xs">
            <div className="font-semibold text-slate-900">
              {usage.planTier} Plan · ${usage.monthlyUsd}/mo
            </div>
            <div className="text-[11px] text-slate-500">
              {usage.billingProviderConfigured
                ? 'Stripe live billing connected'
                : 'Manual billing mode (set STRIPE_SECRET_KEY for live checkout)'}
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 bg-slate-50 border border-slate-200 rounded-lg p-3.5">
          <QuotaBar label="Managed Assets" used={usage.usedAssets} limit={usage.assetQuota} />
          <QuotaBar label="Active User Seats" used={usage.usedSeats} limit={usage.seatQuota} />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Workspace Name</label>
            <input
              type="text"
              disabled={!isAdmin}
              value={orgName}
              onChange={(e) => setOrgName(e.target.value)}
              className="w-full rounded border border-slate-300 px-2.5 py-1.5"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Billing Email</label>
            <input
              type="email"
              disabled={!isAdmin}
              value={billingEmail}
              onChange={(e) => setBillingEmail(e.target.value)}
              className="w-full rounded border border-slate-300 px-2.5 py-1.5"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Plan Tier</label>
            <select
              disabled={!isAdmin}
              value={planTier}
              onChange={(e) => setPlanTier(e.target.value as TenantPlanTier)}
              className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5"
            >
              <option value="Starter">Starter (25 assets / 3 seats · $0/mo)</option>
              <option value="Growth">Growth (500 assets / 15 seats · $199/mo)</option>
              <option value="Enterprise">Enterprise (50,000 assets / 250 seats · $699/mo)</option>
            </select>
          </div>
        </div>

        {isAdmin && (
          <button
            type="button"
            disabled={savingBilling}
            onClick={handleSaveBilling}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50"
          >
            {savingBilling ? 'Saving...' : 'Save Workspace & Plan'}
          </button>
        )}
      </section>

      {/* SSO / OIDC Configuration */}
      <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-blue-700" />
              <span>Single Sign-On (SSO / OIDC Foundation)</span>
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Configure your identity provider and verify live HTTPS OIDC discovery. Client secrets
              are stored in the persistent encrypted server vault.
            </p>
          </div>
          {sso.lastTestStatus && (
            <span className="text-[11px] font-mono text-slate-600">{sso.lastTestStatus}</span>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <label className="flex items-center gap-2 p-2.5 rounded border border-slate-200 md:col-span-2">
            <input
              type="checkbox"
              disabled={!isAdmin}
              checked={sso.enabled}
              onChange={(e) => setSso({ ...sso, enabled: e.target.checked })}
            />
            <span className="font-medium text-slate-900">Enable SSO/OIDC configuration for this workspace</span>
          </label>
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Provider</label>
            <select
              disabled={!isAdmin}
              value={sso.provider}
              onChange={(e) =>
                setSso({ ...sso, provider: e.target.value as SsoConfig['provider'] })
              }
              className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5"
            >
              <option value="OIDC">Generic OIDC</option>
              <option value="Azure AD / Entra ID">Azure AD / Entra ID</option>
              <option value="Okta">Okta</option>
              <option value="Google Workspace">Google Workspace</option>
              <option value="SAML (Planned)">SAML (Planned)</option>
            </select>
          </div>
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Default Provisioned Role</label>
            <select
              disabled={!isAdmin}
              value={sso.defaultRole}
              onChange={(e) => setSso({ ...sso, defaultRole: e.target.value as UserRole })}
              className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5"
            >
              <option value="Read-only user">Read-only user</option>
              <option value="Auditor">Auditor</option>
              <option value="Operator">Operator</option>
              <option value="Approver">Approver</option>
            </select>
          </div>
          <div className="md:col-span-2">
            <label className="block text-[11px] text-slate-500 mb-1">HTTPS Issuer URL</label>
            <input
              type="url"
              disabled={!isAdmin}
              value={sso.issuerUrl}
              onChange={(e) => setSso({ ...sso, issuerUrl: e.target.value })}
              placeholder="https://login.microsoftonline.com/<tenant-id>/v2.0"
              className="w-full font-mono rounded border border-slate-300 px-2.5 py-1.5"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">Client ID</label>
            <input
              type="text"
              disabled={!isAdmin}
              value={sso.clientId}
              onChange={(e) => setSso({ ...sso, clientId: e.target.value })}
              className="w-full font-mono rounded border border-slate-300 px-2.5 py-1.5"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">
              Client Secret {sso.hasClientSecret ? '(stored in vault)' : '(not set)'}
            </label>
            <input
              type="password"
              disabled={!isAdmin}
              value={ssoSecret}
              onChange={(e) => setSsoSecret(e.target.value)}
              placeholder={sso.hasClientSecret ? 'Leave blank to keep stored secret' : 'Enter client secret'}
              className="w-full rounded border border-slate-300 px-2.5 py-1.5"
            />
          </div>
        </div>

        {isAdmin && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={savingSso}
              onClick={handleSaveSso}
              className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50"
            >
              {savingSso ? 'Saving...' : 'Save SSO Settings'}
            </button>
            <button
              type="button"
              disabled={testingSso || !sso.issuerUrl.trim()}
              onClick={handleTestSso}
              className="px-4 py-2 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 disabled:opacity-45"
            >
              {testingSso ? 'Testing Discovery...' : 'Verify OIDC Discovery'}
            </button>
          </div>
        )}
      </section>

      {/* Account Security & Storage Health */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-3 text-xs">
          <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-blue-700" />
            <span>Change Your Password</span>
          </h3>
          <p className="text-slate-500">
            Changing your password immediately revokes all other active sessions for your account.
          </p>
          <input
            type="password"
            value={currentPassword}
            onChange={(e) => setCurrentPassword(e.target.value)}
            placeholder="Current password"
            className="w-full rounded border border-slate-300 px-2.5 py-1.5"
          />
          <input
            type="password"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            placeholder="New password (minimum 8 characters)"
            className="w-full rounded border border-slate-300 px-2.5 py-1.5"
          />
          <button
            type="button"
            disabled={savingPwd || newPassword.length < 8}
            onClick={handleChangePassword}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-slate-900 text-white hover:bg-slate-800 disabled:opacity-45"
          >
            {savingPwd ? 'Updating...' : 'Update Password'}
          </button>
        </section>

        <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-2.5 text-xs">
          <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <Database className="w-4 h-4 text-blue-700" />
            <span>Storage &amp; Vault Persistence Health</span>
          </h3>
          <div className="grid grid-cols-2 gap-2">
            <div className="rounded border border-slate-200 bg-slate-50 p-2.5">
              <div className="text-[10px] text-slate-500">Engine</div>
              <div className="font-mono font-medium text-slate-900">{storageHealth.mode}</div>
            </div>
            <div className="rounded border border-slate-200 bg-slate-50 p-2.5">
              <div className="text-[10px] text-slate-500">Tenant Disk Size</div>
              <div className="font-mono font-medium text-slate-900 tabular-nums">
                {(storageHealth.tenantBytes / 1024).toFixed(1)} KB
              </div>
            </div>
            <div className="rounded border border-slate-200 bg-slate-50 p-2.5">
              <div className="text-[10px] text-slate-500">Persisted Vault Secrets</div>
              <div className="font-mono font-medium text-slate-900 tabular-nums">
                {storageHealth.vaultEntries} encrypted
              </div>
            </div>
            <div className="rounded border border-slate-200 bg-slate-50 p-2.5">
              <div className="text-[10px] text-slate-500">Signing Keys</div>
              <div className="font-medium text-emerald-700 flex items-center gap-1">
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>{storageHealth.persistentKeysActive ? 'Persistent' : 'Ephemeral'}</span>
              </div>
            </div>
          </div>
          {storageHealth.lastPersistError ? (
            <div className="rounded border border-red-200 bg-red-50 px-2.5 py-2 text-red-800">
              Last write error: {storageHealth.lastPersistError}
            </div>
          ) : (
            <div className="text-[11px] text-slate-500">
              Last atomic write:{' '}
              <span className="font-mono">
                {storageHealth.lastPersistAt ? formatShortDate(storageHealth.lastPersistAt) : 'Synced'}
              </span>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
