import { Activity, KeyRound, Lock, ShieldCheck, UserPlus } from 'lucide-react';
import React, { useState } from 'react';
import type { AuthStatusResponse, TenantPlanTier, TenantRecord, UserAccount } from '../../shared/types.ts';
import { api } from '../api.ts';

type AuthMode = 'login' | 'bootstrap' | 'signup' | 'reset';

export function AuthGate({
  status,
  onAuthenticated,
}: {
  status: AuthStatusResponse;
  onAuthenticated: (payload: { token: string; user: UserAccount; tenant: TenantRecord }) => void;
}) {
  const [mode, setMode] = useState<AuthMode>(status.needsBootstrap ? 'bootstrap' : 'login');
  const [orgName, setOrgName] = useState('');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [planTier, setPlanTier] = useState<TenantPlanTier>('Starter');
  const [resetToken, setResetToken] = useState('');
  const [resetRequested, setResetRequested] = useState(false);
  const [resetInfo, setResetInfo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      if (mode === 'bootstrap') {
        if (password.length < 8) {
          throw new Error('Password must be at least 8 characters.');
        }
        if (password !== confirmPassword) {
          throw new Error('Passwords do not match.');
        }
        const res = await api.bootstrapAdmin({ orgName, name, email, password });
        onAuthenticated(res);
      } else if (mode === 'signup') {
        if (password.length < 8) {
          throw new Error('Password must be at least 8 characters.');
        }
        if (password !== confirmPassword) {
          throw new Error('Passwords do not match.');
        }
        const res = await api.signupTenant({ orgName, name, email, password, planTier });
        onAuthenticated(res);
      } else if (mode === 'login') {
        const res = await api.login(email, password);
        onAuthenticated(res);
      } else if (mode === 'reset') {
        if (!resetRequested) {
          const res = await api.requestPasswordReset(email);
          setResetRequested(true);
          setResetInfo(res.message);
        } else {
          if (password.length < 8) throw new Error('New password must be at least 8 characters.');
          await api.resetPassword({ email, resetToken, newPassword: password });
          setResetInfo('Password updated. Please sign in with your new password.');
          setMode('login');
          setResetRequested(false);
          setPassword('');
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 flex flex-col justify-center items-center p-4">
      <div className="w-full max-w-md bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-5 border-b border-slate-200 flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-blue-700 text-white flex items-center justify-center shrink-0">
            <Activity className="w-5 h-5" />
          </div>
          <div>
            <h1 className="font-display text-base font-bold text-slate-900">PatchPilot</h1>
            <p className="text-xs text-slate-500">
              {mode === 'bootstrap'
                ? 'First-Run Workspace & Admin Setup'
                : mode === 'signup'
                  ? 'Create Isolated Organization Workspace'
                  : mode === 'reset'
                    ? 'Reset Account Password'
                    : 'Secure Multi-Tenant Sign In'}
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4 text-xs">
          {mode === 'bootstrap' && (
            <div className="rounded border border-blue-200 bg-blue-50 px-3 py-2.5 text-blue-900 flex items-start gap-2">
              <ShieldCheck className="w-4 h-4 shrink-0 mt-0.5 text-blue-700" />
              <span>
                Claim this instance by setting your organization name and Administrator password.
                This one-time setup locks automatically after completion.
              </span>
            </div>
          )}

          {error && (
            <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-red-800">
              {error}
            </div>
          )}
          {resetInfo && (
            <div className="rounded border border-emerald-200 bg-emerald-50 px-3 py-2 text-emerald-900">
              {resetInfo}
            </div>
          )}

          {(mode === 'bootstrap' || mode === 'signup') && (
            <>
              <div>
                <label className="block font-medium text-slate-700 mb-1">Organization Name</label>
                <input
                  required
                  type="text"
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  placeholder="Acme Infrastructure"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 focus:outline-none focus:border-blue-600"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">Your Full Name</label>
                <input
                  required
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Alex Morgan"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 focus:outline-none focus:border-blue-600"
                />
              </div>
            </>
          )}

          <div>
            <label className="block font-medium text-slate-700 mb-1">Work Email</label>
            <input
              required
              type="email"
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="admin@company.com"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 focus:outline-none focus:border-blue-600"
            />
          </div>

          {mode === 'signup' && (
            <div>
              <label className="block font-medium text-slate-700 mb-1">Starting Plan (14-day Trial)</label>
              <select
                value={planTier}
                onChange={(e) => setPlanTier(e.target.value as TenantPlanTier)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2"
              >
                <option value="Starter">Starter — Up to 25 assets, 3 seats ($0)</option>
                <option value="Growth">Growth — Up to 500 assets, 15 seats ($199/mo)</option>
                <option value="Enterprise">Enterprise — 50,000 assets, 250 seats, SSO ($699/mo)</option>
              </select>
            </div>
          )}

          {mode === 'reset' && resetRequested && (
            <div>
              <label className="block font-medium text-slate-700 mb-1">One-Time Reset Token</label>
              <input
                required
                type="text"
                value={resetToken}
                onChange={(e) => setResetToken(e.target.value)}
                className="w-full font-mono rounded-lg border border-slate-300 px-3 py-2 focus:outline-none focus:border-blue-600"
              />
            </div>
          )}

          {(mode !== 'reset' || resetRequested) && (
            <div>
              <label className="block font-medium text-slate-700 mb-1">
                {mode === 'reset' ? 'New Password (min 8 chars)' : 'Password'}
              </label>
              <input
                required
                type="password"
                autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 focus:outline-none focus:border-blue-600"
              />
            </div>
          )}

          {(mode === 'bootstrap' || mode === 'signup') && (
            <div>
              <label className="block font-medium text-slate-700 mb-1">Confirm Password</label>
              <input
                required
                type="password"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="••••••••"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 focus:outline-none focus:border-blue-600"
              />
            </div>
          )}

          <button
            type="submit"
            disabled={busy}
            className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-blue-700 text-white py-2.5 font-medium hover:bg-blue-800 disabled:opacity-50"
          >
            {mode === 'bootstrap' || mode === 'signup' ? (
              <UserPlus className="w-4 h-4" />
            ) : mode === 'reset' ? (
              <KeyRound className="w-4 h-4" />
            ) : (
              <Lock className="w-4 h-4" />
            )}
            <span>
              {busy
                ? 'Please wait...'
                : mode === 'bootstrap'
                  ? 'Claim Admin & Launch Workspace'
                  : mode === 'signup'
                    ? 'Create Workspace'
                    : mode === 'reset'
                      ? resetRequested
                        ? 'Save New Password'
                        : 'Request Reset Token'
                      : 'Sign In'}
            </span>
          </button>

          <div className="pt-2 border-t border-slate-200 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-600">
            {mode === 'login' ? (
              <>
                <button
                  type="button"
                  onClick={() => {
                    setError(null);
                    setResetInfo(null);
                    setResetRequested(false);
                    setMode('reset');
                  }}
                  className="text-blue-700 hover:underline font-medium"
                >
                  Forgot password?
                </button>
                {status.allowSelfSignup && (
                  <button
                    type="button"
                    onClick={() => {
                      setError(null);
                      setResetInfo(null);
                      setMode('signup');
                    }}
                    className="text-blue-700 hover:underline font-medium"
                  >
                    Create new workspace
                  </button>
                )}
              </>
            ) : (
              !status.needsBootstrap && (
                <button
                  type="button"
                  onClick={() => {
                    setError(null);
                    setResetInfo(null);
                    setResetRequested(false);
                    setMode('login');
                  }}
                  className="text-blue-700 hover:underline font-medium"
                >
                  Back to Sign In
                </button>
              )
            )}
          </div>
        </form>
      </div>

      <p className="mt-4 text-[11px] text-slate-500 text-center max-w-md">
        Sessions stay strictly in browser memory with per-user scrypt password verification and
        isolated per-tenant encrypted storage.
      </p>
    </div>
  );
}
