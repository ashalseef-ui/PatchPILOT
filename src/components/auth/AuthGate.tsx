import { Activity, KeyRound, Lock, ShieldCheck, UserPlus } from 'lucide-react';
import React, { useState } from 'react';
import type { AuthStatusResponse, TenantRecord, UserAccount } from '../../../shared/types/index.ts';
import { api } from '../../api.ts';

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
        const res = await api.signupTenant({ orgName, name, email, password });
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
    <div className="min-h-screen flex flex-col justify-center items-center p-3 sm:p-4" data-theme-scope>
      <div className="w-full max-w-md bg-white border border-slate-200 rounded-lg overflow-hidden shadow-lg">
        <div className="px-4 py-3.5 sm:px-5 sm:py-4 border-b border-slate-200 flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg pp-accent-fill flex items-center justify-center shrink-0">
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

        <form onSubmit={handleSubmit} className="p-4 sm:p-5 space-y-3 text-xs">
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
            <div role="alert" className="rounded border border-red-200 bg-red-50 px-3 py-2 text-red-900 space-y-0.5">
              <div className="font-semibold">Access denied</div>
              <div>{error}</div>
              <div className="text-[11px] text-red-800/80">
                This attempt is recorded in the audit log. Check your details and try again.
              </div>
            </div>
          )}
          {resetInfo && (
            <div role="status" className="rounded border border-emerald-200 bg-emerald-50 px-3 py-2 text-emerald-900">
              {resetInfo}
            </div>
          )}

          {(mode === 'bootstrap' || mode === 'signup') && (
            <>
              <div>
                <label htmlFor="auth-org-name" className="block font-medium text-slate-700 mb-1">Organization Name</label>
                <input
                  id="auth-org-name"
                  required
                  type="text"
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  placeholder="Acme Infrastructure"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 focus:outline-none focus:border-blue-600"
                />
              </div>
              <div>
                <label htmlFor="auth-full-name" className="block font-medium text-slate-700 mb-1">Your Full Name</label>
                <input
                  id="auth-full-name"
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
            <label htmlFor="auth-email" className="block font-medium text-slate-700 mb-1">Work Email</label>
            <input
              id="auth-email"
              required
              type="email"
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="admin@company.com"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 focus:outline-none focus:border-blue-600"
            />
          </div>



          {mode === 'reset' && resetRequested && (
            <div>
              <label htmlFor="auth-reset-token" className="block font-medium text-slate-700 mb-1">One-Time Reset Token</label>
              <input
                id="auth-reset-token"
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
              <label htmlFor="auth-password" className="block font-medium text-slate-700 mb-1">
                {mode === 'reset' ? 'New Password (min 8 chars)' : 'Password'}
              </label>
              <input
                id="auth-password"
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
              <label htmlFor="auth-confirm-password" className="block font-medium text-slate-700 mb-1">Confirm Password</label>
              <input
                id="auth-confirm-password"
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
