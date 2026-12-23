import { Eye, EyeOff, KeyRound, ShieldCheck, Terminal, X } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type { CredentialRef } from '../../../shared/types.ts';

type ActionCredentialMode = 'vault' | 'ephemeral' | 'default';

export type ActionCredentialChoice =
  | { mode: 'vault'; credentialRefId: string }
  | {
      mode: 'ephemeral';
      username: string;
      password: string;
      saveToVault?: boolean;
      vaultLabel?: string;
    }
  | { mode: 'default' };

export interface ActionCredentialPromptRequest {
  title: string;
  actionLabel: string;
  targetLabel: string;
  detail?: string;
  summaryLines?: string[];
  preferredCredentialRefId?: string | null;
  confirmLabel?: string;
  tone?: 'primary' | 'danger';
  allowDefaultSession?: boolean;
  defaultSaveToVault?: boolean;
  requireSaveToVault?: boolean;
}

export function ActionCredentialModal({
  request,
  credentialRefs,
  isAdmin = false,
  onResolve,
}: {
  request: ActionCredentialPromptRequest | null;
  credentialRefs: CredentialRef[];
  isAdmin?: boolean;
  onResolve: (choice: ActionCredentialChoice | null) => void;
}) {
  const usableVaultCreds = useMemo(
    () => credentialRefs.filter((c) => c.secretPresent !== false),
    [credentialRefs]
  );

  const defaultVaultId = useMemo(() => {
    if (
      request?.preferredCredentialRefId &&
      usableVaultCreds.some((c) => c.id === request.preferredCredentialRefId)
    ) {
      return request.preferredCredentialRefId;
    }
    return usableVaultCreds[0]?.id || credentialRefs[0]?.id || '';
  }, [request?.preferredCredentialRefId, usableVaultCreds, credentialRefs]);

  const [mode, setMode] = useState<ActionCredentialMode>('default');
  const [selectedCredId, setSelectedCredId] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [saveToVault, setSaveToVault] = useState(false);
  const [vaultLabel, setVaultLabel] = useState('');
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!request) return;
    setUsername('');
    setPassword('');
    setShowPassword(false);
    setSaveToVault(Boolean(isAdmin && (request.requireSaveToVault || request.defaultSaveToVault)));
    setVaultLabel('');
    setError(null);
    if (defaultVaultId && usableVaultCreds.length > 0) {
      setMode('vault');
      setSelectedCredId(defaultVaultId);
    } else if (usableVaultCreds.length === 0 || request.allowDefaultSession === false) {
      setMode('ephemeral');
      setSelectedCredId('');
    } else {
      setMode('default');
      setSelectedCredId('');
    }
  }, [request, defaultVaultId, usableVaultCreds.length, isAdmin]);

  useEffect(() => {
    if (!request) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onResolve(null);
      }
    };
    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [request, onResolve]);

  if (!request) return null;

  const isDanger = request.tone === 'danger';
  const allowDefault = request.allowDefaultSession !== false;

  const handleConfirm = () => {
    setError(null);
    if (mode === 'vault') {
      if (!selectedCredId) {
        setError('Select a vaulted credential profile to continue.');
        return;
      }
      onResolve({ mode: 'vault', credentialRefId: selectedCredId });
      return;
    }
    if (mode === 'ephemeral') {
      const trimmedUser = username.trim();
      if (!trimmedUser || !password) {
        setError('Enter both a username and password, or switch to a vaulted/session option.');
        return;
      }
      const shouldSave = Boolean(isAdmin && (request.requireSaveToVault || saveToVault));
      onResolve({
        mode: 'ephemeral',
        username: trimmedUser,
        password,
        ...(shouldSave
          ? { saveToVault: true, vaultLabel: vaultLabel.trim() || undefined }
          : {}),
      });
      return;
    }
    onResolve({ mode: 'default' });
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="action-cred-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onResolve(null);
      }}
      className="fixed inset-0 z-[60] flex items-center justify-center bg-slate-900/45 backdrop-blur-[2px] p-2 sm:p-4"
    >
      <div className="w-full max-w-md max-h-[94vh] max-h-[94dvh] rounded-xl border border-slate-200 bg-white shadow-2xl overflow-hidden flex flex-col text-xs">
        <div className="px-4 py-3 border-b border-slate-200 flex items-start justify-between gap-3 shrink-0">
          <div className="min-w-0">
            <div className="text-[11px] font-medium text-slate-500">{request.actionLabel}</div>
            <h2
              id="action-cred-modal-title"
              className="font-display text-base font-bold text-slate-900 tracking-tight mt-0.5 truncate"
            >
              {request.title}
            </h2>
            <p className="text-[11px] text-slate-500 mt-0.5 truncate">
              Target: <span className="font-mono text-slate-700">{request.targetLabel}</span>
            </p>
          </div>
          <button
            type="button"
            onClick={() => onResolve(null)}
            aria-label="Cancel execution"
            className="p-1.5 rounded-md text-slate-400 hover:text-slate-700 hover:bg-slate-100 shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleConfirm();
          }}
          className="p-3.5 sm:p-4 space-y-3 overflow-y-auto flex-1 min-h-0"
        >
          {request.summaryLines && request.summaryLines.length > 0 && (
            <div className={`rounded-lg border px-3 py-2.5 space-y-1 text-[11px] ${
              isDanger
                ? 'border-red-200 bg-red-50/70 text-red-950'
                : 'border-blue-200 bg-blue-50/60 text-blue-950'
            }`}>
              <div className="font-semibold">Before you continue</div>
              <ul className="space-y-0.5 list-disc list-inside opacity-90">
                {request.summaryLines.map((line) => (
                  <li key={line}>{line}</li>
                ))}
              </ul>
            </div>
          )}

          <p className="text-[11px] text-slate-600 leading-relaxed">
            {request.detail ||
              'Authorize this change before execution. One-time credentials stay in memory for this action only and are never saved or logged.'}
          </p>

          {error && (
            <div className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-red-900 text-[11px]">
              {error}
            </div>
          )}

          <div className="space-y-2">
            {usableVaultCreds.length > 0 && (
              <label
                className={`block rounded-lg border p-3 cursor-pointer transition-colors ${
                  mode === 'vault'
                    ? 'border-blue-600 bg-blue-50/40'
                    : 'border-slate-200 bg-white hover:bg-slate-50'
                }`}
              >
                <div className="flex items-start gap-2.5">
                  <input
                    type="radio"
                    name="action-cred-mode"
                    checked={mode === 'vault'}
                    onChange={() => {
                      setMode('vault');
                      setError(null);
                    }}
                    className="mt-0.5"
                  />
                  <div className="flex-1 min-w-0 space-y-2">
                    <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                      <ShieldCheck className="w-3.5 h-3.5 text-blue-700 shrink-0" />
                      <span>Use vaulted credential</span>
                    </div>
                    {mode === 'vault' && (
                      <select
                        aria-label="Select vaulted credential"
                        value={selectedCredId}
                        onChange={(e) => setSelectedCredId(e.target.value)}
                        className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                      >
                        {usableVaultCreds.map((c) => (
                          <option key={c.id} value={c.id}>
                            {c.name} — {c.protocol}
                            {c.username ? ` (${c.username})` : ''}
                            {c.id === request.preferredCredentialRefId ? ' · Bound' : ''}
                          </option>
                        ))}
                      </select>
                    )}
                  </div>
                </div>
              </label>
            )}

            <label
              className={`block rounded-lg border p-3 cursor-pointer transition-colors ${
                mode === 'ephemeral'
                  ? 'border-blue-600 bg-blue-50/40'
                  : 'border-slate-200 bg-white hover:bg-slate-50'
              }`}
            >
              <div className="flex items-start gap-2.5">
                <input
                  type="radio"
                  name="action-cred-mode"
                  checked={mode === 'ephemeral'}
                  onChange={() => {
                    setMode('ephemeral');
                    setError(null);
                  }}
                  className="mt-0.5"
                />
                <div className="flex-1 min-w-0 space-y-2">
                  <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                    <KeyRound className="w-3.5 h-3.5 text-slate-600 shrink-0" />
                    <span>
                      {request.requireSaveToVault && isAdmin
                        ? 'Add credentials to save & continue'
                        : 'Enter one-time login (memory only)'}
                    </span>
                  </div>
                  {mode === 'ephemeral' && (
                    <div className="space-y-2 pt-0.5">
                      <input
                        type="text"
                        autoFocus
                        autoComplete="off"
                        spellCheck={false}
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                        placeholder="DOMAIN\admin or user@domain.local"
                        aria-label="Execution username"
                        className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono"
                      />
                      <div className="relative">
                        <input
                          type={showPassword ? 'text' : 'password'}
                          autoComplete="new-password"
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          placeholder="Password"
                          aria-label="Execution password"
                          className="w-full rounded-md border border-slate-300 bg-white pl-2.5 pr-8 py-1.5 text-xs font-mono"
                        />
                        <button
                          type="button"
                          onClick={() => setShowPassword((prev) => !prev)}
                          aria-label={showPassword ? 'Hide password' : 'Show password'}
                          className="absolute right-2 top-1.5 text-slate-400 hover:text-slate-700"
                        >
                          {showPassword ? (
                            <EyeOff className="w-3.5 h-3.5" />
                          ) : (
                            <Eye className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </div>
                      {isAdmin && (
                        <div className="pt-1 space-y-1.5">
                          <label className="flex items-center gap-2 text-[11px] text-slate-700 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={Boolean(request.requireSaveToVault || saveToVault)}
                              disabled={Boolean(request.requireSaveToVault)}
                              onChange={(e) => setSaveToVault(e.target.checked)}
                              className="rounded border-slate-300"
                            />
                            <span>
                              {request.requireSaveToVault
                                ? 'Save to encrypted Credential Vault (required to proceed)'
                                : 'Save to Credential Vault & bind to target'}
                            </span>
                          </label>
                          {(request.requireSaveToVault || saveToVault) && (
                            <input
                              type="text"
                              value={vaultLabel}
                              onChange={(e) => setVaultLabel(e.target.value)}
                              placeholder="Vault label (optional, e.g. Remote Admin)"
                              aria-label="Vault credential label"
                              className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                            />
                          )}
                        </div>
                      )}
                      {!isAdmin && request.requireSaveToVault && (
                        <p className="text-[11px] text-amber-800 bg-amber-50 border border-amber-200 rounded-md px-2.5 py-1.5">
                          Saving the first credential to the vault requires an Administrator account. Ask an Admin to add credentials in Settings → Credentials.
                        </p>
                      )}
                    </div>
                  )}
                </div>
              </div>
            </label>

            {allowDefault && (
              <label
                className={`block rounded-lg border p-3 cursor-pointer transition-colors ${
                  mode === 'default'
                    ? 'border-blue-600 bg-blue-50/40'
                    : 'border-slate-200 bg-white hover:bg-slate-50'
                }`}
              >
                <div className="flex items-start gap-2.5">
                  <input
                    type="radio"
                    name="action-cred-mode"
                    checked={mode === 'default'}
                    onChange={() => {
                      setMode('default');
                      setError(null);
                    }}
                    className="mt-0.5"
                  />
                  <div className="min-w-0">
                    <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                      <Terminal className="w-3.5 h-3.5 text-slate-600 shrink-0" />
                      <span>Use current Windows / connector session</span>
                    </div>
                    <p className="text-[11px] text-slate-500 mt-0.5">
                      Runs with the endpoint&apos;s paired connector or current host login.
                    </p>
                  </div>
                </div>
              </label>
            )}
          </div>

          <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-100">
            <button
              type="button"
              onClick={() => onResolve(null)}
              className="px-3.5 py-2 rounded-lg border border-slate-300 bg-white text-slate-700 font-medium hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              className={`px-4 py-2 rounded-lg text-white font-medium whitespace-nowrap ${
                isDanger ? 'bg-red-700 hover:bg-red-800' : 'bg-blue-700 hover:bg-blue-800'
              }`}
            >
              {request.confirmLabel || 'Authorize & Execute'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
