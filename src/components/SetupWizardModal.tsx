import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  FolderTree,
  GitBranch,
  KeyRound,
  Link2,
  PlugZap,
  Radar,
  RefreshCw,
  ScanSearch,
  ShieldCheck,
  ShieldOff,
  X,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { doesAssetMatchCredential, getProtocolDefinition } from '../../shared/credentials.ts';
import type { CredentialProtocol, GovernanceSettings } from '../../shared/types.ts';
import { api, type WorkspacePayload } from '../api.ts';
import { buildAutoGroupPreview, type AutoGroupStrategy } from '../utils/assetManagement.ts';
import type { NavView } from './DashboardView.tsx';

export type WizardStepId = 'policy' | 'credentials' | 'discover' | 'feeds' | 'launch';

export interface SetupStepStatus {
  id: WizardStepId;
  title: string;
  shortLabel: string;
  description: string;
  optional?: boolean;
  complete: boolean;
}

export function getSetupSteps(
  workspace: WorkspacePayload,
  policyConfirmed: boolean
): SetupStepStatus[] {
  const hasPolicy = policyConfirmed || workspace.assets.length > 0 || workspace.updates.length > 0;
  const hasCredentials = workspace.credentialRefs.length > 0;
  const hasAssets = workspace.assets.length > 0;
  const hasUpdates = workspace.updates.length > 0;
  const hasDeployments = workspace.deployments.length > 0;

  return [
    {
      id: 'policy',
      title: 'Organization & Safety Mode',
      shortLabel: 'Safety Mode',
      description: 'Confirm your organization name and choose Read-Only or Managed mode.',
      complete: hasPolicy,
    },
    {
      id: 'credentials',
      title: 'Access Credentials',
      shortLabel: 'Credentials',
      description: 'Store an encrypted credential for remote Windows, Linux, or AD scans.',
      optional: true,
      complete: hasCredentials,
    },
    {
      id: 'discover',
      title: 'Discover & Group Endpoints',
      shortLabel: 'Discovery',
      description: 'Scan this host, sweep a subnet CIDR, or launch Active Directory discovery.',
      complete: hasAssets,
    },
    {
      id: 'feeds',
      title: 'Sync Vulnerability Intelligence',
      shortLabel: 'Threat Feeds',
      description: 'Pull live CISA KEV, MSRC, and EPSS data and match against your inventory.',
      complete: hasUpdates,
    },
    {
      id: 'launch',
      title: 'Ready to Patch',
      shortLabel: 'Launch',
      description: 'Review your readiness summary and jump straight into remediation.',
      complete: hasDeployments || (hasAssets && hasUpdates),
    },
  ];
}

const WIZARD_PROTOCOLS: CredentialProtocol[] = [
  'Domain User / Password',
  'WinRM / Kerberos',
  'SSH Password',
  'SNMPv3',
];

export function SetupWizardModal({
  workspace,
  isAdmin,
  canOperate,
  initialStep = 'policy',
  policyConfirmed,
  onPolicyConfirmed,
  onClose,
  onFinish,
  onRefreshWorkspace,
  onNavigate,
  onNotify,
}: {
  workspace: WorkspacePayload;
  isAdmin: boolean;
  canOperate: boolean;
  initialStep?: WizardStepId;
  policyConfirmed: boolean;
  onPolicyConfirmed: () => void;
  onClose: () => void;
  onFinish: () => void;
  onRefreshWorkspace: () => Promise<void>;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
  onNotify: (message: string, isError?: boolean) => void;
}) {
  const steps = useMemo(
    () => getSetupSteps(workspace, policyConfirmed),
    [workspace, policyConfirmed]
  );
  const completedCount = steps.filter((s) => s.complete).length;

  const [stepId, setStepId] = useState<WizardStepId>(initialStep);
  const stepIndex = Math.max(
    0,
    steps.findIndex((s) => s.id === stepId)
  );
  const currentStep = steps[stepIndex] || steps[0];

  // Step 1: Organization & Safety Policy
  const [orgName, setOrgName] = useState(workspace.settings.orgName || workspace.tenant.name);
  const [readOnlyMode, setReadOnlyMode] = useState(Boolean(workspace.settings.readOnlyMode));
  const [manualScanOnly, setManualScanOnly] = useState(Boolean(workspace.settings.manualScanOnly));
  const [savingPolicy, setSavingPolicy] = useState(false);

  // Step 2: Optional Quick Credential
  const [credName, setCredName] = useState('');
  const [credProtocol, setCredProtocol] = useState<CredentialProtocol>('Domain User / Password');
  const [credUsername, setCredUsername] = useState('');
  const [credDomain, setCredDomain] = useState('');
  const [credPassword, setCredPassword] = useState('');
  const [credScope, setCredScope] = useState('All Managed Endpoints');
  const [autoBindMatching, setAutoBindMatching] = useState(true);
  const [savingCred, setSavingCred] = useState(false);
  const [credSavedMsg, setCredSavedMsg] = useState<string | null>(null);
  const [testCredId, setTestCredId] = useState<string>(
    () => workspace.credentialRefs[0]?.id || ''
  );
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

  // Step 3: Endpoint Discovery & Quick Grouping
  const [cidrOverride, setCidrOverride] = useState(workspace.settings.autoDiscoveryCidrs || '');
  const [scanningLocal, setScanningLocal] = useState(false);
  const [sweepingCidr, setSweepingCidr] = useState(false);
  const [groupingBusy, setGroupingBusy] = useState(false);
  const [groupStrategy, setGroupStrategy] = useState<AutoGroupStrategy>('osFamily');
  const [discoverFeedback, setDiscoverFeedback] = useState<{ ok: boolean; msg: string } | null>(
    null
  );

  // Step 4: Live Feed Sync
  const [syncingFeeds, setSyncingFeeds] = useState(false);
  const [feedFeedback, setFeedFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  const [inlineError, setInlineError] = useState<string | null>(null);

  const protocolDef = useMemo(() => getProtocolDefinition(credProtocol), [credProtocol]);

  const effectiveTestCredId = useMemo(() => {
    if (testCredId && workspace.credentialRefs.some((c) => c.id === testCredId)) {
      return testCredId;
    }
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
      if (!a.credentialRefId) continue;
      map.set(a.credentialRefId, (map.get(a.credentialRefId) ?? 0) + 1);
    }
    return map;
  }, [workspace.assets]);

  const matchingUnassignedAssets = useMemo(
    () =>
      workspace.assets.filter(
        (a) =>
          !a.credentialRefId &&
          doesAssetMatchCredential(a, {
            protocol: credProtocol,
            scope: credScope,
          })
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
        const shortHost = host.split('.')[0];
        if (host === raw || shortHost === shortRaw) return true;
        return a.ipAddresses.some((ip) => ip.toLowerCase() === raw);
      }) || null
    );
  }, [credTestResult?.target, workspace.assets]);

  const ungroupedCount = useMemo(
    () => workspace.assets.filter((a) => !a.groupTag?.trim()).length,
    [workspace.assets]
  );

  const matchedPairsCount = workspace.summary.applicableNonExcludedPairs;
  const kevGapCount = workspace.summary.missingKevCount;

  const goToIndex = (nextIdx: number) => {
    setInlineError(null);
    const bounded = Math.max(0, Math.min(steps.length - 1, nextIdx));
    setStepId(steps[bounded].id);
  };

  const handleSavePolicyAndNext = async () => {
    setInlineError(null);
    if (!isAdmin) {
      onPolicyConfirmed();
      goToIndex(stepIndex + 1);
      return;
    }
    const trimmedOrg = orgName.trim();
    if (!trimmedOrg) {
      setInlineError('Enter an organization name to continue.');
      return;
    }
    setSavingPolicy(true);
    try {
      const patch: Partial<GovernanceSettings> = {
        orgName: trimmedOrg,
        readOnlyMode,
        manualScanOnly,
      };
      await api.updateSettings(patch);
      await onRefreshWorkspace();
      onPolicyConfirmed();
      onNotify(
        `Saved policy for ${trimmedOrg} (${readOnlyMode ? 'Read-Only Inventory' : 'Managed Mode'}).`
      );
      goToIndex(stepIndex + 1);
    } catch (err) {
      setInlineError(err instanceof Error ? err.message : 'Could not save settings.');
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleCreateCredential = async () => {
    setInlineError(null);
    setCredSavedMsg(null);
    if (!credName.trim()) {
      setInlineError('Enter a clear label for this credential (e.g., Corp Domain Scan).');
      return;
    }
    if (!credUsername.trim()) {
      setInlineError('Enter a username for this credential.');
      return;
    }
    if (!credPassword) {
      setInlineError('Enter a password or passphrase to vault.');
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
          ? {
              snmpConfig: {
                securityLevel: 'authPriv',
                authProtocol: 'SHA-256',
                privProtocol: 'AES-128',
              },
            }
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
      setInlineError(err instanceof Error ? err.message : 'Failed to store credential.');
    } finally {
      setSavingCred(false);
    }
  };

  const handleBindTestedAsset = async () => {
    if (!matchedTestAsset || !effectiveTestCredId) return;
    setInlineError(null);
    setBindingTestedAsset(true);
    try {
      await api.assignCredentialAssets(effectiveTestCredId, {
        assetIds: [matchedTestAsset.id],
        mode: 'add',
      });
      await onRefreshWorkspace();
      onNotify(`Bound credential to ${matchedTestAsset.hostname}.`);
    } catch (err) {
      setInlineError(err instanceof Error ? err.message : 'Could not bind credential to host.');
    } finally {
      setBindingTestedAsset(false);
    }
  };

  const handleTestCredential = async () => {
    setInlineError(null);
    setCredTestResult(null);
    if (!effectiveTestCredId) {
      setInlineError('Save or select a vaulted credential before testing a target host.');
      return;
    }
    const trimmedHost = testHost.trim();
    if (!trimmedHost) {
      setInlineError('Enter a target IP address or PC name to test connectivity.');
      return;
    }
    let parsedPort: number | undefined;
    const trimmedPort = testPort.trim();
    if (trimmedPort) {
      const n = Number(trimmedPort);
      if (!Number.isInteger(n) || n < 1 || n > 65535) {
        setInlineError('Port must be a whole number between 1 and 65535.');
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
      const msg = err instanceof Error ? err.message : 'Credential test failed.';
      setCredTestResult({
        ok: false,
        headline: 'Credential test failed',
        detail: msg,
      });
    } finally {
      setTestingCred(false);
    }
  };

  const handleScanLocal = async () => {
    setInlineError(null);
    setDiscoverFeedback(null);
    setScanningLocal(true);
    try {
      const res = await api.discoverLocalHost();
      await onRefreshWorkspace();
      const msg = `Scanned ${res.asset.hostname} (${res.softwareCount} software item${res.softwareCount === 1 ? '' : 's'}, ${res.matchedPairs} advisory match${res.matchedPairs === 1 ? '' : 'es'}).`;
      setDiscoverFeedback({ ok: true, msg });
      onNotify(msg);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Local host scan failed.';
      setDiscoverFeedback({ ok: false, msg });
    } finally {
      setScanningLocal(false);
    }
  };

  const handleSubnetSweep = async () => {
    setInlineError(null);
    setDiscoverFeedback(null);
    setSweepingCidr(true);
    try {
      const res = await api.runAutoDiscovery({
        cidrOverride: cidrOverride.trim() || undefined,
        autoEnroll: true,
      });
      await onRefreshWorkspace();
      setDiscoverFeedback({ ok: true, msg: res.result.summary });
      onNotify(res.result.summary);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Subnet discovery sweep failed.';
      setDiscoverFeedback({ ok: false, msg });
    } finally {
      setSweepingCidr(false);
    }
  };

  const handleQuickAutoGroup = async () => {
    setInlineError(null);
    setGroupingBusy(true);
    try {
      const buckets = buildAutoGroupPreview({
        assets: workspace.assets,
        strategy: groupStrategy,
        onlyUngrouped: false,
      });
      const assignments: Array<{ assetId: string; groupTag: string }> = [];
      for (const b of buckets) {
        for (const a of b.assets) {
          assignments.push({ assetId: a.id, groupTag: b.groupName });
        }
      }
      if (assignments.length === 0) {
        setDiscoverFeedback({ ok: true, msg: 'No endpoints available to group yet.' });
        return;
      }
      const strategyLabel =
        groupStrategy === 'osFamily'
          ? 'OS Family'
          : groupStrategy === 'environmentCriticality'
            ? 'Prod vs Test Tiers'
            : 'Department';
      const res = await api.autoGroupAssets({ assignments, strategyLabel });
      await onRefreshWorkspace();
      const msg = `Grouped ${res.updatedCount} endpoint${res.updatedCount === 1 ? '' : 's'} into ${res.groupCount} group${res.groupCount === 1 ? '' : 's'} by ${strategyLabel}.`;
      setDiscoverFeedback({ ok: true, msg });
      onNotify(msg);
    } catch (err) {
      setInlineError(err instanceof Error ? err.message : 'Auto-grouping failed.');
    } finally {
      setGroupingBusy(false);
    }
  };

  const handleSyncFeeds = async () => {
    setInlineError(null);
    setFeedFeedback(null);
    setSyncingFeeds(true);
    try {
      const res = await api.syncLiveFeeds();
      await onRefreshWorkspace();
      const msg = `Synced CISA KEV (${res.kevFetched}), MSRC (${res.msrcFetched}), and EPSS (${res.epssEnrichedCount} scored) — ${res.importedCount} new advisories, ${res.matchedPairs} fleet matches.`;
      setFeedFeedback({ ok: true, msg });
      onNotify(msg);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Feed sync failed.';
      setFeedFeedback({ ok: false, msg });
    } finally {
      setSyncingFeeds(false);
    }
  };

  const progressPct = Math.round((completedCount / steps.length) * 100);

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="setup-wizard-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 backdrop-blur-[2px] p-3 sm:p-6"
    >
      <div className="w-full max-w-4xl rounded-xl border border-slate-200 bg-white shadow-2xl overflow-hidden flex flex-col md:flex-row max-h-[92vh]">
        {/* Left Stepper Rail */}
        <aside className="w-full md:w-64 bg-slate-50 border-b md:border-b-0 md:border-r border-slate-200 p-5 flex flex-col justify-between shrink-0">
          <div className="space-y-5">
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <h2
                  id="setup-wizard-title"
                  className="font-display text-sm font-bold text-slate-900 tracking-tight"
                >
                  Startup Setup
                </h2>
                <span className="font-mono text-[11px] font-semibold text-slate-600 tabular-nums">
                  {completedCount}/{steps.length}
                </span>
              </div>
              <div className="h-1.5 w-full rounded-full bg-slate-200 overflow-hidden">
                <div
                  className="h-full bg-blue-700 transition-transform duration-200 origin-left"
                  style={{ transform: `scaleX(${Math.max(0.06, progressPct / 100)})` }}
                />
              </div>
              <p className="text-[11px] text-slate-500">
                Live progress reflects your workspace state.
              </p>
            </div>

            <nav aria-label="Setup steps" className="grid grid-cols-5 md:grid-cols-1 gap-1">
              {steps.map((s, idx) => {
                const isActive = s.id === currentStep.id;
                return (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => {
                      setInlineError(null);
                      setStepId(s.id);
                    }}
                    className={`flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-left transition-colors ${
                      isActive
                        ? 'bg-white border border-slate-200 text-slate-900 shadow-xs'
                        : 'border border-transparent text-slate-600 hover:bg-slate-100/80 hover:text-slate-900'
                    }`}
                  >
                    <span
                      className={`w-5 h-5 rounded-full flex items-center justify-center text-[11px] font-mono font-semibold shrink-0 tabular-nums ${
                        s.complete
                          ? 'bg-emerald-600 text-white'
                          : isActive
                            ? 'bg-blue-700 text-white'
                            : 'bg-slate-200 text-slate-600'
                      }`}
                    >
                      {s.complete ? <Check className="w-3 h-3" /> : idx + 1}
                    </span>
                    <span className="hidden md:block min-w-0">
                      <span className="block text-xs font-medium truncate">{s.shortLabel}</span>
                      {s.optional && !s.complete && (
                        <span className="block text-[10px] text-slate-400">Optional</span>
                      )}
                    </span>
                  </button>
                );
              })}
            </nav>
          </div>

          <p className="hidden md:block text-[11px] text-slate-500 leading-relaxed pt-4 border-t border-slate-200 mt-4">
            Reopen this setup wizard anytime from the header or Overview checklist.
          </p>
        </aside>

        {/* Right Content Pane */}
        <div className="flex-1 flex flex-col min-w-0 bg-white">
          <div className="px-6 py-4 border-b border-slate-200 flex items-start justify-between gap-4 shrink-0">
            <div className="min-w-0">
              <div className="text-[11px] text-slate-500 tabular-nums">
                Step {stepIndex + 1} of {steps.length}
                {currentStep.optional ? ' · Optional' : ''}
              </div>
              <h3 className="font-display text-lg font-bold text-slate-900 tracking-tight">
                {currentStep.title}
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">{currentStep.description}</p>
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close setup wizard"
              className="p-1.5 rounded-md text-slate-400 hover:text-slate-700 hover:bg-slate-100 shrink-0"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="flex-1 overflow-y-auto p-6 space-y-5 text-xs">
            {inlineError && (
              <div className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-red-900">
                {inlineError}
              </div>
            )}

            {/* STEP 1: Organization & Safety Mode */}
            {currentStep.id === 'policy' && (
              <div className="space-y-5">
                <div>
                  <label
                    htmlFor="wizard-org-name"
                    className="block text-xs font-medium text-slate-700 mb-1.5"
                  >
                    Organization Name
                  </label>
                  <input
                    id="wizard-org-name"
                    type="text"
                    disabled={!isAdmin}
                    value={orgName}
                    onChange={(e) => setOrgName(e.target.value)}
                    placeholder="e.g. Acme Infrastructure"
                    className="w-full max-w-md rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-600/30 focus-visible:border-blue-600 disabled:bg-slate-50 disabled:text-slate-500"
                  />
                </div>

                <div className="space-y-2">
                  <div className="text-xs font-medium text-slate-700">Operating Mode</div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <button
                      type="button"
                      disabled={!isAdmin}
                      onClick={() => setReadOnlyMode(true)}
                      className={`p-4 rounded-lg border text-left transition-colors disabled:opacity-60 ${
                        readOnlyMode
                          ? 'border-blue-600 bg-blue-50/50'
                          : 'border-slate-200 bg-white hover:bg-slate-50'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-slate-900 flex items-center gap-1.5">
                          <ShieldCheck className="w-4 h-4 text-blue-700" />
                          <span>Read-Only Inventory</span>
                        </span>
                        <span className="text-[11px] font-medium text-blue-700">Recommended</span>
                      </div>
                      <p className="text-[11px] text-slate-600 mt-1.5 leading-relaxed">
                        Discovers devices, catalogs installed software, and matches vulnerabilities
                        while blocking patch writes and deployments until you are ready.
                      </p>
                    </button>

                    <button
                      type="button"
                      disabled={!isAdmin}
                      onClick={() => setReadOnlyMode(false)}
                      className={`p-4 rounded-lg border text-left transition-colors disabled:opacity-60 ${
                        !readOnlyMode
                          ? 'border-blue-600 bg-blue-50/50'
                          : 'border-slate-200 bg-white hover:bg-slate-50'
                      }`}
                    >
                      <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                        <ShieldOff className="w-4 h-4 text-amber-600" />
                        <span>Managed Mode</span>
                      </div>
                      <p className="text-[11px] text-slate-600 mt-1.5 leading-relaxed">
                        Unlocks active patch staging, deployment waves, pre-update configuration
                        backups, and automated rollback controls.
                      </p>
                    </button>
                  </div>
                </div>

                <label className="flex items-start gap-2.5 pt-2 border-t border-slate-100 cursor-pointer">
                  <input
                    type="checkbox"
                    disabled={!isAdmin}
                    checked={manualScanOnly}
                    onChange={(e) => setManualScanOnly(e.target.checked)}
                    className="mt-0.5 rounded border-slate-300"
                  />
                  <span>
                    <span className="block font-medium text-slate-900">Manual scan only</span>
                    <span className="block text-[11px] text-slate-500 mt-0.5">
                      Run discovery and feed syncs only when you click them. You can enable
                      scheduled sweeps anytime in Settings.
                    </span>
                  </span>
                </label>

                {!isAdmin && (
                  <p className="text-[11px] text-amber-800 bg-amber-50 border border-amber-200 rounded-lg px-3 py-2">
                    Only Administrators can change organization and safety policies. Click Continue
                    to move to discovery.
                  </p>
                )}
              </div>
            )}

            {/* STEP 2: Access Credentials */}
            {currentStep.id === 'credentials' && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-100">
                  <div className="flex items-center gap-2 text-slate-700">
                    <KeyRound className="w-4 h-4 text-blue-700 shrink-0" />
                    <span className="font-medium tabular-nums">
                      {workspace.credentialRefs.length} credential
                      {workspace.credentialRefs.length === 1 ? '' : 's'} currently in vault
                    </span>
                  </div>
                  <span className="text-[11px] text-slate-500">
                    Secrets are encrypted at rest and never logged
                  </span>
                </div>

                {credSavedMsg && (
                  <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-emerald-900 flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-700" />
                    <span>{credSavedMsg}</span>
                  </div>
                )}

                {workspace.credentialRefs.length > 0 && (
                  <div className="divide-y divide-slate-100 border-y border-slate-200">
                    {workspace.credentialRefs.slice(0, 3).map((c) => {
                      const count = boundCountByCredId.get(c.id) ?? 0;
                      return (
                        <div key={c.id} className="py-2 flex items-center justify-between gap-3">
                          <div className="min-w-0">
                            <span className="font-medium text-slate-900">{c.name}</span>
                            <span className="text-slate-400 mx-1.5">·</span>
                            <span className="text-slate-500">{c.protocol}</span>
                          </div>
                          <div className="flex items-center gap-3 shrink-0">
                            <span className="text-[11px] text-slate-500 tabular-nums">
                              {count} bound
                            </span>
                            <span className="font-mono text-[11px] text-slate-500 truncate max-w-[140px]">
                              {c.username || c.scope}
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}

                {isAdmin ? (
                  <div className="space-y-3 pt-1">
                    <div className="text-xs font-medium text-slate-800">
                      Quick-add a scanning credential (or skip for local / basic CIDR scans)
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label className="block text-[11px] text-slate-600 mb-1">Label</label>
                        <input
                          type="text"
                          value={credName}
                          onChange={(e) => setCredName(e.target.value)}
                          placeholder="e.g. Corp Windows Scan"
                          className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] text-slate-600 mb-1">Protocol</label>
                        <select
                          value={credProtocol}
                          onChange={(e) => setCredProtocol(e.target.value as CredentialProtocol)}
                          className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                        >
                          {WIZARD_PROTOCOLS.map((p) => (
                            <option key={p} value={p}>
                              {p}
                            </option>
                          ))}
                        </select>
                      </div>
                      <div>
                        <label className="block text-[11px] text-slate-600 mb-1">
                          {protocolDef.usernameLabel || 'Username'}
                        </label>
                        <input
                          type="text"
                          value={credUsername}
                          onChange={(e) => setCredUsername(e.target.value)}
                          placeholder={protocolDef.usernamePlaceholder || 'svc-patch'}
                          className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] text-slate-600 mb-1">
                          Password / Passphrase
                        </label>
                        <input
                          type="password"
                          value={credPassword}
                          onChange={(e) => setCredPassword(e.target.value)}
                          placeholder="Vaulted secret value"
                          className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
                        />
                      </div>
                      {protocolDef.supportsDomain && (
                        <div>
                          <label className="block text-[11px] text-slate-600 mb-1">
                            Domain / Realm (optional)
                          </label>
                          <input
                            type="text"
                            value={credDomain}
                            onChange={(e) => setCredDomain(e.target.value)}
                            placeholder="corp.example.com"
                            className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                          />
                        </div>
                      )}
                      <div>
                        <label className="block text-[11px] text-slate-600 mb-1">Scope</label>
                        <input
                          type="text"
                          value={credScope}
                          onChange={(e) => setCredScope(e.target.value)}
                          placeholder="All Managed Endpoints"
                          className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
                        />
                      </div>
                    </div>
                    {workspace.assets.length > 0 && (
                      <label className="flex items-center gap-2 text-[11px] text-slate-700 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={autoBindMatching}
                          onChange={(e) => setAutoBindMatching(e.target.checked)}
                          className="rounded border-slate-300"
                        />
                        <span>
                          Auto-bind to{' '}
                          <span className="font-medium tabular-nums">
                            {matchingUnassignedAssets.length}
                          </span>{' '}
                          unassigned matching endpoint
                          {matchingUnassignedAssets.length === 1 ? '' : 's'}
                        </span>
                      </label>
                    )}
                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                      <button
                        type="button"
                        disabled={savingCred}
                        onClick={handleCreateCredential}
                        className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-slate-900 text-white text-xs font-medium hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
                      >
                        <KeyRound className="w-3.5 h-3.5" />
                        <span>{savingCred ? 'Vaulting…' : 'Save to Vault'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          onClose();
                          onNavigate('credentials');
                        }}
                        className="text-xs font-medium text-blue-700 hover:underline whitespace-nowrap"
                      >
                        Open full Credential Vault (SSH keys, API tokens)
                      </button>
                    </div>
                  </div>
                ) : (
                  <p className="text-[11px] text-slate-600 bg-slate-50 border border-slate-200 rounded-lg px-3.5 py-3">
                    Administrator permissions are required to add vaulted credentials. You can test
                    existing credentials below or skip this step.
                  </p>
                )}

                {canOperate && (
                  <div className="pt-4 border-t border-slate-200 space-y-3">
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <div>
                        <div className="text-xs font-semibold text-slate-900 flex items-center gap-1.5">
                          <PlugZap className="w-3.5 h-3.5 text-blue-700" />
                          <span>Test Credential Against Target</span>
                        </div>
                        <p className="text-[11px] text-slate-500 mt-0.5">
                          Verifies the vaulted secret and probes TCP/UDP reachability on an IP
                          address or PC name before sweeping your network.
                        </p>
                      </div>
                      {selectedTestCred && (
                        <span className="text-[11px] text-slate-500">
                          Protocol: {selectedTestCred.protocol}
                        </span>
                      )}
                    </div>

                    {workspace.credentialRefs.length === 0 ? (
                      <div className="rounded-lg border border-dashed border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-[11px] text-slate-500">
                        Save a credential above to enable target IP / PC name testing.
                      </div>
                    ) : (
                      <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5 items-end">
                        <div className="sm:col-span-4">
                          <label
                            htmlFor="wizard-test-cred"
                            className="block text-[11px] text-slate-600 mb-1"
                          >
                            Credential
                          </label>
                          <select
                            id="wizard-test-cred"
                            value={effectiveTestCredId}
                            onChange={(e) => {
                              setTestCredId(e.target.value);
                              setCredTestResult(null);
                            }}
                            className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                          >
                            {workspace.credentialRefs.map((c) => (
                              <option key={c.id} value={c.id}>
                                {c.name} ({c.protocol})
                              </option>
                            ))}
                          </select>
                        </div>
                        <div className="sm:col-span-4">
                          <label
                            htmlFor="wizard-test-host"
                            className="block text-[11px] text-slate-600 mb-1"
                          >
                            Target IP / PC Name
                          </label>
                          <input
                            id="wizard-test-host"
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
                            className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                          />
                        </div>
                        <div className="sm:col-span-2">
                          <label
                            htmlFor="wizard-test-port"
                            className="block text-[11px] text-slate-600 mb-1"
                          >
                            Port (opt.)
                          </label>
                          <input
                            id="wizard-test-port"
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
                            placeholder={selectedTestPortPlaceholder}
                            className="w-full rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono tabular-nums"
                          />
                        </div>
                        <div className="sm:col-span-2">
                          <button
                            type="button"
                            disabled={testingCred || !testHost.trim()}
                            onClick={() => void handleTestCredential()}
                            className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
                          >
                            <PlugZap className="w-3.5 h-3.5 shrink-0" />
                            <span>{testingCred ? 'Testing…' : 'Test'}</span>
                          </button>
                        </div>
                      </div>
                    )}

                    {credTestResult && (
                      <div
                        role="status"
                        className={`rounded-lg border px-3.5 py-2.5 flex items-start gap-2.5 ${
                          credTestResult.ok
                            ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                            : 'border-red-200 bg-red-50 text-red-900'
                        }`}
                      >
                        {credTestResult.ok ? (
                          <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-700" />
                        ) : (
                          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-red-700" />
                        )}
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="font-medium">{credTestResult.headline}</div>
                            {credTestResult.ok && matchedTestAsset && effectiveTestCredId && (
                              matchedTestAsset.credentialRefId === effectiveTestCredId ? (
                                <span className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-800">
                                  <Link2 className="w-3 h-3 shrink-0" />
                                  <span>Bound to {matchedTestAsset.hostname}</span>
                                </span>
                              ) : (
                                <button
                                  type="button"
                                  disabled={bindingTestedAsset}
                                  onClick={() => void handleBindTestedAsset()}
                                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-white border border-emerald-300 text-emerald-900 text-[11px] font-medium hover:bg-emerald-100 disabled:opacity-50 whitespace-nowrap"
                                >
                                  <Link2 className="w-3 h-3 shrink-0" />
                                  <span>
                                    {bindingTestedAsset
                                      ? 'Binding…'
                                      : `Bind to ${matchedTestAsset.hostname}`}
                                  </span>
                                </button>
                              )
                            )}
                          </div>
                          {(credTestResult.transport ||
                            credTestResult.latencyMs !== undefined ||
                            credTestResult.detail) && (
                            <div className="text-[11px] opacity-90 flex flex-wrap items-center gap-x-2 gap-y-0.5">
                              {credTestResult.transport && credTestResult.port && (
                                <span className="font-mono tabular-nums">
                                  {credTestResult.transport}/{credTestResult.port}
                                </span>
                              )}
                              {credTestResult.latencyMs !== undefined && (
                                <span className="font-mono tabular-nums">
                                  {credTestResult.latencyMs}ms
                                </span>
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
            )}

            {/* STEP 3: Discover & Group Endpoints */}
            {currentStep.id === 'discover' && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-baseline justify-between gap-2 pb-3 border-b border-slate-100">
                  <div className="text-xs text-slate-700 tabular-nums">
                    <span className="text-lg font-bold text-slate-900 mr-1.5">
                      {workspace.assets.length}
                    </span>
                    endpoint{workspace.assets.length === 1 ? '' : 's'} discovered
                    <span className="text-slate-300 mx-2">·</span>
                    <span className="font-semibold text-slate-900">
                      {workspace.totalSoftwareCount}
                    </span>{' '}
                    software items cataloged
                    {ungroupedCount > 0 && (
                      <>
                        <span className="text-slate-300 mx-2">·</span>
                        <span className="text-amber-700 font-medium">
                          {ungroupedCount} ungrouped
                        </span>
                      </>
                    )}
                  </div>
                </div>

                {discoverFeedback && (
                  <div
                    className={`rounded-lg border px-3.5 py-2.5 text-xs ${
                      discoverFeedback.ok
                        ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                        : 'border-red-200 bg-red-50 text-red-900'
                    }`}
                  >
                    {discoverFeedback.msg}
                  </div>
                )}

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div className="p-4 rounded-lg border border-slate-200 bg-white flex flex-col justify-between gap-3">
                    <div>
                      <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                        <ScanSearch className="w-4 h-4 text-blue-700" />
                        <span>Local Host</span>
                      </div>
                      <p className="text-[11px] text-slate-500 mt-1 leading-relaxed">
                        Fastest way to start. Inventories this machine’s OS, hardware, and software.
                      </p>
                    </div>
                    <button
                      type="button"
                      disabled={!canOperate || scanningLocal}
                      onClick={handleScanLocal}
                      className="w-full px-3 py-2 rounded-lg bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
                    >
                      {scanningLocal ? 'Scanning…' : 'Scan Local Host'}
                    </button>
                  </div>

                  <div className="p-4 rounded-lg border border-slate-200 bg-white flex flex-col justify-between gap-3">
                    <div className="space-y-2">
                      <div>
                        <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                          <Radar className="w-4 h-4 text-blue-700" />
                          <span>Subnet (CIDR) Sweep</span>
                        </div>
                        <p className="text-[11px] text-slate-500 mt-1 leading-relaxed">
                          Leave blank to sweep local subnets automatically.
                        </p>
                      </div>
                      <input
                        type="text"
                        disabled={!canOperate || sweepingCidr}
                        value={cidrOverride}
                        onChange={(e) => setCidrOverride(e.target.value)}
                        placeholder="e.g. 192.168.1.0/24"
                        className="w-full rounded border border-slate-300 px-2 py-1 text-[11px] font-mono"
                      />
                    </div>
                    <button
                      type="button"
                      disabled={!canOperate || sweepingCidr}
                      onClick={handleSubnetSweep}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-medium hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
                    >
                      {sweepingCidr ? 'Sweeping…' : 'Run Subnet Sweep'}
                    </button>
                  </div>

                  <div className="p-4 rounded-lg border border-slate-200 bg-white flex flex-col justify-between gap-3">
                    <div>
                      <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                        <FolderTree className="w-4 h-4 text-blue-700" />
                        <span>Active Directory</span>
                      </div>
                      <p className="text-[11px] text-slate-500 mt-1 leading-relaxed">
                        Query domain computers and OUs using your vaulted or inline domain login.
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        onClose();
                        onNavigate('domain-scan');
                      }}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-medium hover:bg-slate-50 whitespace-nowrap"
                    >
                      Open AD Scanner
                    </button>
                  </div>
                </div>

                {workspace.assets.length > 0 && canOperate && (
                  <div className="pt-3 border-t border-slate-100 flex flex-wrap items-center justify-between gap-3">
                    <div className="space-y-0.5">
                      <div className="font-medium text-slate-900">Quick-group discovered fleet</div>
                      <div className="text-[11px] text-slate-500">
                        Organize devices cleanly before prioritizing patches.
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <select
                        aria-label="Grouping strategy"
                        value={groupStrategy}
                        onChange={(e) => setGroupStrategy(e.target.value as AutoGroupStrategy)}
                        className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                      >
                        <option value="osFamily">By OS Family</option>
                        <option value="environmentCriticality">By Prod vs Test</option>
                        <option value="department">By Department</option>
                      </select>
                      <button
                        type="button"
                        disabled={groupingBusy}
                        onClick={handleQuickAutoGroup}
                        className="px-3.5 py-1.5 rounded-lg bg-slate-900 text-white text-xs font-medium hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
                      >
                        {groupingBusy ? 'Grouping…' : 'Auto-Group'}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* STEP 4: Sync Vulnerability Feeds */}
            {currentStep.id === 'feeds' && (
              <div className="space-y-5">
                <div className="grid grid-cols-3 divide-x divide-slate-200 border-y border-slate-200 py-4">
                  <div className="pr-4">
                    <div className="text-[11px] text-slate-500">Advisories loaded</div>
                    <div className="font-mono text-2xl font-bold text-slate-900 tabular-nums mt-0.5">
                      {workspace.updates.length}
                    </div>
                  </div>
                  <div className="px-4">
                    <div className="text-[11px] text-slate-500">Fleet matches</div>
                    <div className="font-mono text-2xl font-bold text-slate-900 tabular-nums mt-0.5">
                      {matchedPairsCount}
                    </div>
                  </div>
                  <div className="pl-4">
                    <div className="text-[11px] text-slate-500">KEV missing</div>
                    <div
                      className={`font-mono text-2xl font-bold tabular-nums mt-0.5 ${
                        kevGapCount > 0 ? 'text-red-700' : 'text-emerald-700'
                      }`}
                    >
                      {kevGapCount}
                    </div>
                  </div>
                </div>

                {feedFeedback && (
                  <div
                    className={`rounded-lg border px-3.5 py-2.5 text-xs ${
                      feedFeedback.ok
                        ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                        : 'border-red-200 bg-red-50 text-red-900'
                    }`}
                  >
                    {feedFeedback.msg}
                  </div>
                )}

                <div className="space-y-2">
                  <p className="text-xs text-slate-600 leading-relaxed max-w-xl">
                    Pulls live advisories from <strong>CISA KEV</strong> (actively exploited),{' '}
                    <strong>Microsoft MSRC</strong>, and <strong>EPSS</strong> exploit probability
                    scoring, then automatically matches them against your cataloged software.
                  </p>
                  {canOperate ? (
                    <div className="flex flex-wrap items-center gap-3 pt-1">
                      <button
                        type="button"
                        disabled={syncingFeeds}
                        onClick={handleSyncFeeds}
                        className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
                      >
                        <RefreshCw
                          className={`w-3.5 h-3.5 ${syncingFeeds ? 'animate-spin' : ''}`}
                        />
                        <span>
                          {syncingFeeds
                            ? 'Syncing live feeds…'
                            : workspace.updates.length > 0
                              ? 'Re-Sync Vulnerability Feeds'
                              : 'Sync Vulnerability Feeds'}
                        </span>
                      </button>
                      {workspace.settings.lastFeedSyncAt && (
                        <span className="text-[11px] text-slate-500 font-mono tabular-nums">
                          Last synced {new Date(workspace.settings.lastFeedSyncAt).toLocaleString()}
                        </span>
                      )}
                    </div>
                  ) : (
                    <p className="text-[11px] text-slate-500">
                      Operator or Administrator access is required to run feed syncs.
                    </p>
                  )}
                </div>
              </div>
            )}

            {/* STEP 5: Launch Summary */}
            {currentStep.id === 'launch' && (
              <div className="space-y-5">
                <div className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 border-y border-slate-200 py-4">
                  <div className="pb-3 sm:pb-0 sm:pr-4">
                    <div className="text-[11px] text-slate-500">Endpoints</div>
                    <div className="font-mono text-2xl font-bold text-slate-900 tabular-nums mt-0.5">
                      {workspace.assets.length}
                    </div>
                  </div>
                  <div className="pb-3 sm:pb-0 sm:px-4">
                    <div className="text-[11px] text-slate-500">Software items</div>
                    <div className="font-mono text-2xl font-bold text-slate-900 tabular-nums mt-0.5">
                      {workspace.totalSoftwareCount}
                    </div>
                  </div>
                  <div className="pt-3 sm:pt-0 sm:px-4">
                    <div className="text-[11px] text-slate-500">Patch gaps</div>
                    <div className="font-mono text-2xl font-bold text-slate-900 tabular-nums mt-0.5">
                      {matchedPairsCount}
                    </div>
                  </div>
                  <div className="pt-3 sm:pt-0 sm:pl-4">
                    <div className="text-[11px] text-slate-500">Operating mode</div>
                    <div className="text-sm font-semibold text-slate-900 mt-2">
                      {workspace.settings.readOnlyMode ? 'Read-Only' : 'Managed'}
                    </div>
                  </div>
                </div>

                <div className="space-y-2.5">
                  <div className="text-xs font-medium text-slate-700">Recommended next actions</div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <button
                      type="button"
                      onClick={() => {
                        onFinish();
                        onNavigate('updates');
                      }}
                      className="p-4 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 text-left transition-colors group"
                    >
                      <div className="flex items-center justify-between font-semibold text-slate-900">
                        <span>Review Priority Vulnerabilities</span>
                        <ArrowRight className="w-4 h-4 text-slate-400 group-hover:text-blue-700 transition-colors" />
                      </div>
                      <p className="text-[11px] text-slate-500 mt-1">
                        Inspect CISA KEV, ransomware-linked, and high-EPSS patches matched to your
                        endpoints.
                      </p>
                    </button>

                    <button
                      type="button"
                      onClick={() => {
                        onFinish();
                        onNavigate('deployments');
                      }}
                      className="p-4 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 text-left transition-colors group"
                    >
                      <div className="flex items-center justify-between font-semibold text-slate-900">
                        <span className="flex items-center gap-1.5">
                          <GitBranch className="w-4 h-4 text-blue-700" />
                          <span>Open Deployment Rings</span>
                        </span>
                        <ArrowRight className="w-4 h-4 text-slate-400 group-hover:text-blue-700 transition-colors" />
                      </div>
                      <p className="text-[11px] text-slate-500 mt-1">
                        {workspace.settings.readOnlyMode
                          ? 'Review your Test, Pilot, Broad, and All rings (enable Managed Mode to roll out).'
                          : 'Schedule a phased rollout starting with your Test or Pilot ring.'}
                      </p>
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* Sticky Footer Controls */}
          <div className="px-6 py-3.5 border-t border-slate-200 bg-white flex items-center justify-between gap-3 shrink-0">
            <div>
              {stepIndex > 0 ? (
                <button
                  type="button"
                  onClick={() => goToIndex(stepIndex - 1)}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50 whitespace-nowrap"
                >
                  <ArrowLeft className="w-3.5 h-3.5" />
                  <span>Back</span>
                </button>
              ) : (
                <button
                  type="button"
                  onClick={onClose}
                  className="px-3 py-2 text-xs font-medium text-slate-500 hover:text-slate-800 whitespace-nowrap"
                >
                  Skip wizard for now
                </button>
              )}
            </div>

            <div className="flex items-center gap-2">
              {currentStep.id === 'policy' && (
                <button
                  type="button"
                  disabled={savingPolicy}
                  onClick={handleSavePolicyAndNext}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
                >
                  <span>
                    {savingPolicy
                      ? 'Saving…'
                      : isAdmin
                        ? 'Save & Continue'
                        : 'Continue'}
                  </span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}

              {currentStep.id !== 'policy' && currentStep.id !== 'launch' && (
                <>
                  {!currentStep.complete && (
                    <button
                      type="button"
                      onClick={() => goToIndex(stepIndex + 1)}
                      className="px-3 py-2 text-xs font-medium text-slate-600 hover:text-slate-900 whitespace-nowrap"
                    >
                      Skip for now
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => goToIndex(stepIndex + 1)}
                    className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 whitespace-nowrap"
                  >
                    <span>Continue</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </>
              )}

              {currentStep.id === 'launch' && (
                <button
                  type="button"
                  onClick={onFinish}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 whitespace-nowrap"
                >
                  <Check className="w-3.5 h-3.5" />
                  <span>Finish Setup</span>
                </button>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
