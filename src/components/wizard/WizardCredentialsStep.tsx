import { AlertCircle, CheckCircle2, KeyRound, Link2, PlugZap } from 'lucide-react';
import { useMemo, useState } from 'react';
import { doesAssetMatchCredential, getProtocolDefinition } from '../../../shared/credentials.ts';
import type { CredentialProtocol } from '../../../shared/types.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import type { NavView } from '../dashboard/DashboardView.tsx';
import { WIZARD_PROTOCOLS } from './wizardStepsMeta.ts';

export function WizardCredentialsStep({
  workspace,
  isAdmin,
  canOperate,
  onClose,
  onRefreshWorkspace,
  onNavigate,
  onNotify,
  onInlineError,
}: {
  workspace: WorkspacePayload;
  isAdmin: boolean;
  canOperate: boolean;
  onClose: () => void;
  onRefreshWorkspace: () => Promise<void>;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
  onNotify: (message: string, isError?: boolean) => void;
  onInlineError: (err: string | null) => void;
}) {
  const [credName, setCredName] = useState('');
  const [credProtocol, setCredProtocol] = useState<CredentialProtocol>('Domain User / Password');
  const [credUsername, setCredUsername] = useState('');
  const [credDomain, setCredDomain] = useState('');
  const [credPassword, setCredPassword] = useState('');
  const [credScope, setCredScope] = useState('All Managed Endpoints');
  const [autoBindMatching, setAutoBindMatching] = useState(true);
  const [savingCred, setSavingCred] = useState(false);
  const [credSavedMsg, setCredSavedMsg] = useState<string | null>(null);
  const [testCredId, setTestCredId] = useState<string>(() => workspace.credentialRefs[0]?.id || '');
  const [testHost, setTestHost] = useState('');
  const [testPort, setTestPort] = useState('');
  const [testingCred, setTestingCred] = useState(false);
  const [bindingTestedAsset, setBindingTestedAsset] = useState(false);
  const [credTestResult, setCredTestResult] = useState<{
    ok: boolean;
    headline: string;
    target?: string;
    port?: number;
    transport?: 'TCP' | 'UDP';
    latencyMs?: number;
    detail?: string;
  } | null>(null);

  const protocolDef = useMemo(() => getProtocolDefinition(credProtocol), [credProtocol]);

  const effectiveTestCredId = useMemo(() => {
    if (testCredId && workspace.credentialRefs.some((c) => c.id === testCredId)) return testCredId;
    return workspace.credentialRefs[0]?.id || '';
  }, [testCredId, workspace.credentialRefs]);

  const selectedTestCred = useMemo(
    () => workspace.credentialRefs.find((c) => c.id === effectiveTestCredId) || null,
    [workspace.credentialRefs, effectiveTestCredId]
  );

  const selectedTestPortPlaceholder = useMemo(() => {
    if (!selectedTestCred) return 'Auto';
    const def = getProtocolDefinition(selectedTestCred.protocol);
    const defaultPort =
      selectedTestCred.port ??
      (selectedTestCred.useTls && def.tlsPort ? def.tlsPort : def.defaultPort);
    return defaultPort ? String(defaultPort) : 'Auto';
  }, [selectedTestCred]);

  const boundCountByCredId = useMemo(() => {
    const map = new Map<string, number>();
    for (const a of workspace.assets) {
      if (a.credentialRefId) map.set(a.credentialRefId, (map.get(a.credentialRefId) ?? 0) + 1);
    }
    return map;
  }, [workspace.assets]);

  const matchingUnassignedAssets = useMemo(
    () =>
      workspace.assets.filter(
        (a) =>
          !a.credentialRefId &&
          doesAssetMatchCredential(a, { protocol: credProtocol, scope: credScope })
      ),
    [workspace.assets, credProtocol, credScope]
  );

  const matchedTestAsset = useMemo(() => {
    const raw = (credTestResult?.target || '').trim().toLowerCase();
    if (!raw) return null;
    const shortRaw = raw.split('.')[0];
    return (
      workspace.assets.find((a) => {
        const host = a.hostname.toLowerCase();
        return (
          host === raw ||
          host.split('.')[0] === shortRaw ||
          a.ipAddresses.some((ip) => ip.toLowerCase() === raw)
        );
      }) || null
    );
  }, [credTestResult?.target, workspace.assets]);

  const handleCreateCredential = async () => {
    onInlineError(null);
    setCredSavedMsg(null);
    if (!credName.trim()) {
      onInlineError('Enter a clear label for this credential (e.g., Corp Domain Scan).');
      return;
    }
    if (!credUsername.trim()) {
      onInlineError('Enter a username for this credential.');
      return;
    }
    if (!credPassword) {
      onInlineError('Enter a password or passphrase to vault.');
      return;
    }
    setSavingCred(true);
    try {
      const isSnmp = credProtocol === 'SNMPv3';
      const bindAssetIds =
        autoBindMatching && matchingUnassignedAssets.length > 0
          ? matchingUnassignedAssets.map((a) => a.id)
          : undefined;
      const created = await api.createCredentialRef({
        name: credName.trim(),
        protocol: credProtocol,
        username: credUsername.trim(),
        domain: protocolDef.supportsDomain ? credDomain.trim() || undefined : undefined,
        scope: credScope.trim() || 'All Managed Endpoints',
        rotationIntervalDays: 90,
        secrets: isSnmp
          ? { authPassphrase: credPassword, privPassphrase: credPassword }
          : { password: credPassword },
        ...(bindAssetIds ? { bindAssetIds } : {}),
        ...(isSnmp
          ? { snmpConfig: { securityLevel: 'authPriv', authProtocol: 'SHA-256', privProtocol: 'AES-128' } }
          : {}),
      });
      const boundCount = bindAssetIds?.length ?? 0;
      setCredName('');
      setCredUsername('');
      setCredDomain('');
      setCredPassword('');
      setTestCredId(created.credentialRef.id);
      setCredTestResult(null);
      await onRefreshWorkspace();
      setCredSavedMsg(
        boundCount > 0
          ? `Credential encrypted, stored in the vault, and bound to ${boundCount} matching endpoint${boundCount === 1 ? '' : 's'}.`
          : 'Credential encrypted and stored in the vault. You can test it below or assign it to endpoints in Inventory.'
      );
      onNotify(
        boundCount > 0
          ? `Vaulted credential added and bound to ${boundCount} endpoint${boundCount === 1 ? '' : 's'}.`
          : 'Vaulted credential added for remote scanning.'
      );
    } catch (err) {
      onInlineError(err instanceof Error ? err.message : 'Failed to store credential.');
    } finally {
      setSavingCred(false);
    }
  };

  const handleTestCredential = async () => {
    onInlineError(null);
    setCredTestResult(null);
    if (!effectiveTestCredId) {
      onInlineError('Save or select a vaulted credential before testing a target host.');
      return;
    }
    const trimmedHost = testHost.trim();
    if (!trimmedHost) {
      onInlineError('Enter a target IP address or PC name to test connectivity.');
      return;
    }
    let parsedPort: number | undefined;
    const trimmedPort = testPort.trim();
    if (trimmedPort) {
      const n = Number(trimmedPort);
      if (!Number.isInteger(n) || n < 1 || n > 65535) {
        onInlineError('Port must be a whole number between 1 and 65535.');
        return;
      }
      parsedPort = n;
    }
    setTestingCred(true);
    try {
      const res = await api.testCredentialRef(effectiveTestCredId, {
        targetHost: trimmedHost,
        ...(parsedPort !== undefined ? { port: parsedPort } : {}),
      });
      const probe = res.transportProbe;
      if (probe?.tested) {
        const reachable = Boolean(probe.reachable);
        setCredTestResult({
          ok: res.ok && reachable,
          headline: reachable
            ? `Vault verified and ${probe.target} is reachable`
            : `Vault verified, but ${probe.target} did not respond`,
          target: probe.target,
          port: probe.port,
          transport: probe.transport,
          latencyMs: probe.latencyMs,
          detail: probe.detail,
        });
        onNotify(
          reachable
            ? `Target ${probe.target}:${probe.port} reachable (${probe.latencyMs ?? 0}ms).`
            : `Target ${probe.target}:${probe.port} unreachable.`,
          !reachable
        );
      } else {
        setCredTestResult({
          ok: res.ok,
          headline: res.ok
            ? `Vault secret verified (${res.byteLength} bytes, key v${res.keyVersion})`
            : 'Credential verification failed',
        });
      }
      await onRefreshWorkspace();
    } catch (err) {
      setCredTestResult({
        ok: false,
        headline: 'Credential test failed',
        detail: err instanceof Error ? err.message : 'Credential test failed.',
      });
    } finally {
      setTestingCred(false);
    }
  };

  const handleBindTestedAsset = async () => {
    if (!matchedTestAsset || !effectiveTestCredId) return;
    onInlineError(null);
    setBindingTestedAsset(true);
    try {
      await api.assignCredentialAssets(effectiveTestCredId, {
        assetIds: [matchedTestAsset.id],
        mode: 'add',
      });
      await onRefreshWorkspace();
      onNotify(`Bound credential to ${matchedTestAsset.hostname}.`);
    } catch (err) {
      onInlineError(err instanceof Error ? err.message : 'Could not bind credential to host.');
    } finally {
      setBindingTestedAsset(false);
    }
  };

  return (
    <div className="space-y-2.5">
      {/* Compact status header + vault shortcut */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs text-slate-700">
          <KeyRound className="w-3.5 h-3.5 text-blue-700 shrink-0" />
          <span className="font-semibold tabular-nums">
            {workspace.credentialRefs.length} saved
          </span>
          <span className="text-[11px] text-slate-500">· Encrypted at rest</span>
        </div>
        <button
          type="button"
          onClick={() => {
            onClose();
            onNavigate('credentials');
          }}
          className="text-[11px] font-medium text-blue-700 hover:underline whitespace-nowrap"
        >
          Open full Credential Vault →
        </button>
      </div>

      {credSavedMsg && (
        <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-[11px] text-emerald-900 flex items-center gap-2">
          <CheckCircle2 className="w-3.5 h-3.5 shrink-0 text-emerald-700" />
          <span>{credSavedMsg}</span>
        </div>
      )}

      {/* Compact saved credentials list */}
      {workspace.credentialRefs.length > 0 && (
        <div className="rounded-lg border border-slate-200 divide-y divide-slate-100 max-h-24 overflow-y-auto bg-white">
          {workspace.credentialRefs.map((c) => (
            <div
              key={c.id}
              className="px-3 py-1.5 flex flex-wrap sm:flex-nowrap items-center justify-between gap-x-3 gap-y-0.5 text-[11px]"
            >
              <div className="min-w-0 truncate">
                <span className="font-medium text-slate-900">{c.name}</span>
                <span className="text-slate-400 mx-1.5">·</span>
                <span className="text-slate-500">{c.protocol}</span>
              </div>
              <div className="flex items-center gap-2.5 shrink-0 text-slate-500">
                <span className="tabular-nums">{boundCountByCredId.get(c.id) ?? 0} bound</span>
                <span className="font-mono truncate max-w-[140px]">{c.username || c.scope}</span>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Systematic Add Credential form */}
      {isAdmin ? (
        <div className="rounded-lg border border-slate-200 bg-slate-50/60 p-3 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold text-slate-800">
              Add scanning credential
            </span>
            <span className="text-[10px] text-slate-500">AES-256-GCM encrypted</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
            <div>
              <label className="block text-[10px] font-medium text-slate-600 mb-0.5">Label</label>
              <input
                type="text"
                value={credName}
                onChange={(e) => setCredName(e.target.value)}
                placeholder="e.g. Corp Windows Scan"
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
              />
            </div>
            <div>
              <label className="block text-[10px] font-medium text-slate-600 mb-0.5">
                Protocol
              </label>
              <select
                value={credProtocol}
                onChange={(e) => setCredProtocol(e.target.value as CredentialProtocol)}
                className="w-full rounded border border-slate-300 bg-white px-2 py-1.5 text-xs"
              >
                {WIZARD_PROTOCOLS.map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[10px] font-medium text-slate-600 mb-0.5">
                {protocolDef.usernameLabel || 'Username'}
              </label>
              <input
                type="text"
                value={credUsername}
                onChange={(e) => setCredUsername(e.target.value)}
                placeholder={protocolDef.usernamePlaceholder || 'svc-patch'}
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono"
              />
            </div>
            <div>
              <label className="block text-[10px] font-medium text-slate-600 mb-0.5">
                Password / Passphrase
              </label>
              <input
                type="password"
                value={credPassword}
                onChange={(e) => setCredPassword(e.target.value)}
                placeholder="Vaulted secret"
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
              />
            </div>
            {protocolDef.supportsDomain && (
              <div>
                <label className="block text-[10px] font-medium text-slate-600 mb-0.5">
                  Domain (optional)
                </label>
                <input
                  type="text"
                  value={credDomain}
                  onChange={(e) => setCredDomain(e.target.value)}
                  placeholder="corp.example.com"
                  className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono"
                />
              </div>
            )}
            <div className={protocolDef.supportsDomain ? '' : 'sm:col-span-2 lg:col-span-2'}>
              <label className="block text-[10px] font-medium text-slate-600 mb-0.5">Scope</label>
              <input
                type="text"
                value={credScope}
                onChange={(e) => setCredScope(e.target.value)}
                placeholder="All Managed Endpoints"
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-slate-200/70">
            {workspace.assets.length > 0 ? (
              <label className="flex items-center gap-1.5 text-[11px] text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={autoBindMatching}
                  onChange={(e) => setAutoBindMatching(e.target.checked)}
                  className="rounded border-slate-300"
                />
                <span>
                  Auto-bind to{' '}
                  <span className="font-medium tabular-nums">{matchingUnassignedAssets.length}</span>{' '}
                  matching endpoint{matchingUnassignedAssets.length === 1 ? '' : 's'}
                </span>
              </label>
            ) : (
              <span className="text-[11px] text-slate-500">
                Assigned automatically to newly discovered devices.
              </span>
            )}
            <button
              type="button"
              disabled={savingCred}
              onClick={handleCreateCredential}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-slate-900 text-white text-xs font-medium hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap ml-auto"
            >
              <KeyRound className="w-3.5 h-3.5" />
              <span>{savingCred ? 'Vaulting…' : 'Save to Vault'}</span>
            </button>
          </div>
        </div>
      ) : (
        <p className="text-[11px] text-slate-600 bg-slate-50 border border-slate-200 rounded-lg px-3 py-2">
          Administrator access is required to add credentials. You can test saved credentials below or skip this step.
        </p>
      )}

      {/* Compact target test panel */}
      {canOperate && workspace.credentialRefs.length > 0 && (
        <div className="rounded-lg border border-slate-200 bg-white p-3 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <div className="text-[11px] font-semibold text-slate-800 flex items-center gap-1.5">
              <PlugZap className="w-3.5 h-3.5 text-blue-700" />
              <span>Test against IP / PC name</span>
            </div>
            {selectedTestCred && (
              <span className="text-[10px] text-slate-500 truncate">{selectedTestCred.protocol}</span>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-center">
            <select
              id="wizard-test-cred"
              aria-label="Credential to test"
              value={effectiveTestCredId}
              onChange={(e) => {
                setTestCredId(e.target.value);
                setCredTestResult(null);
              }}
              className="sm:col-span-4 rounded border border-slate-300 bg-white px-2 py-1.5 text-xs"
            >
              {workspace.credentialRefs.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.protocol})
                </option>
              ))}
            </select>
            <input
              id="wizard-test-host"
              aria-label="Target IP address or PC name"
              type="text"
              value={testHost}
              onChange={(e) => setTestHost(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !testingCred) {
                  e.preventDefault();
                  void handleTestCredential();
                }
              }}
              placeholder="192.168.1.20 or WS-FIN-01"
              className="sm:col-span-4 rounded border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
            />
            <input
              id="wizard-test-port"
              aria-label="Optional port"
              type="text"
              inputMode="numeric"
              value={testPort}
              onChange={(e) => setTestPort(e.target.value.replace(/[^\d]/g, ''))}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !testingCred) {
                  e.preventDefault();
                  void handleTestCredential();
                }
              }}
              placeholder={`Port (${selectedTestPortPlaceholder})`}
              className="sm:col-span-2 rounded border border-slate-300 px-2 py-1.5 text-xs font-mono tabular-nums"
            />
            <button
              type="button"
              disabled={testingCred || !testHost.trim()}
              onClick={() => void handleTestCredential()}
              className="sm:col-span-2 inline-flex items-center justify-center gap-1 px-3 py-1.5 rounded bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
            >
              <PlugZap className="w-3 h-3 shrink-0" />
              <span>{testingCred ? 'Testing…' : 'Test'}</span>
            </button>
          </div>

          {credTestResult && (
            <div
              role="status"
              className={`rounded border px-3 py-2 flex items-start gap-2 text-[11px] ${
                credTestResult.ok
                  ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                  : 'border-red-200 bg-red-50 text-red-900'
              }`}
            >
              {credTestResult.ok ? (
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0 mt-0.5 text-emerald-700" />
              ) : (
                <AlertCircle className="w-3.5 h-3.5 shrink-0 mt-0.5 text-red-700" />
              )}
              <div className="min-w-0 flex-1 space-y-0.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-medium">{credTestResult.headline}</span>
                  {credTestResult.ok && matchedTestAsset && effectiveTestCredId && (
                    matchedTestAsset.credentialRefId === effectiveTestCredId ? (
                      <span className="inline-flex items-center gap-1 font-medium text-emerald-800">
                        <Link2 className="w-3 h-3 shrink-0" />
                        <span>Bound to {matchedTestAsset.hostname}</span>
                      </span>
                    ) : (
                      <button
                        type="button"
                        disabled={bindingTestedAsset}
                        onClick={() => void handleBindTestedAsset()}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-white border border-emerald-300 text-emerald-900 font-medium hover:bg-emerald-100 disabled:opacity-50 whitespace-nowrap"
                      >
                        <Link2 className="w-3 h-3 shrink-0" />
                        <span>
                          {bindingTestedAsset ? 'Binding…' : `Bind to ${matchedTestAsset.hostname}`}
                        </span>
                      </button>
                    )
                  )}
                </div>
                {(credTestResult.transport || credTestResult.latencyMs !== undefined || credTestResult.detail) && (
                  <div className="opacity-90 flex flex-wrap items-center gap-x-2 gap-y-0.5">
                    {credTestResult.transport && credTestResult.port && (
                      <span className="font-mono tabular-nums">
                        {credTestResult.transport}/{credTestResult.port}
                      </span>
                    )}
                    {credTestResult.latencyMs !== undefined && (
                      <span className="font-mono tabular-nums">{credTestResult.latencyMs}ms</span>
                    )}
                    {credTestResult.detail && <span>{credTestResult.detail}</span>}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
