import {
  ArrowLeft,
  ArrowRight,
  Check,
  GitBranch,
  Loader2,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { GovernanceSettings } from '../../shared/types.ts';
import { api, type WorkspacePayload } from '../api.ts';
import type { NavView } from './DashboardView.tsx';
import { WizardCredentialsStep } from './wizard/WizardCredentialsStep.tsx';
import { WizardDiscoverStep } from './wizard/WizardDiscoverStep.tsx';
import {
  getSetupSteps,
  type SetupStepStatus,
  type WizardStepId,
} from './wizard/WizardStepsMeta.ts';

export { getSetupSteps, type SetupStepStatus, type WizardStepId };

export function SetupWizardModal({
  workspace,
  isAdmin,
  canOperate,
  initialStep = 'credentials',
  policyConfirmed,
  runOnStartup = true,
  onToggleRunOnStartup,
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
  runOnStartup?: boolean;
  onToggleRunOnStartup?: (enabled: boolean) => void;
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
  const stepIndex = Math.max(0, steps.findIndex((s) => s.id === stepId));
  const currentStep = steps[stepIndex] || steps[0];

  const [orgName, setOrgName] = useState(workspace.settings.orgName || workspace.tenant.name);
  const [readOnlyMode, setReadOnlyMode] = useState(Boolean(workspace.settings.readOnlyMode));
  const [manualScanOnly, setManualScanOnly] = useState(Boolean(workspace.settings.manualScanOnly));
  const [savingPolicy, setSavingPolicy] = useState(false);

  const [syncingFeeds, setSyncingFeeds] = useState(false);
  const [feedFeedback, setFeedFeedback] = useState<{ ok: boolean; msg: string } | null>(null);
  const [inlineError, setInlineError] = useState<string | null>(null);
  const [discoverScanState, setDiscoverScanState] = useState<{
    isScanning: boolean;
    hasCompletedScan: boolean;
  }>({
    isScanning: false,
    hasCompletedScan: workspace.assets.length > 0,
  });

  const handleScanStateChange = useCallback(
    (next: { isScanning: boolean; hasCompletedScan: boolean }) => {
      setDiscoverScanState((prev) =>
        prev.isScanning === next.isScanning && prev.hasCompletedScan === next.hasCompletedScan
          ? prev
          : next
      );
    },
    []
  );

  const isDiscoverStep = currentStep.id === 'discover';
  const isDiscoverScanning = isDiscoverStep && discoverScanState.isScanning;
  const navLocked = isDiscoverScanning || syncingFeeds;
  const continueDisabled =
    (isDiscoverStep && (discoverScanState.isScanning || !discoverScanState.hasCompletedScan)) ||
    (currentStep.id === 'feeds' && syncingFeeds);

  const matchedPairsCount = workspace.summary.applicableNonExcludedPairs;
  const kevGapCount = workspace.summary.missingKevCount;
  const progressPct = Math.round((completedCount / steps.length) * 100);

  const contentScrollRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    contentScrollRef.current?.scrollTo({ top: 0 });
  }, [stepId]);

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
      setFeedFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : 'Feed sync failed.',
      });
    } finally {
      setSyncingFeeds(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="setup-wizard-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && !navLocked) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 backdrop-blur-[2px] p-3 sm:p-6 overflow-y-auto"
    >
      <div className="w-full max-w-4xl rounded-xl border border-slate-200 bg-white shadow-2xl overflow-y-auto md:overflow-hidden flex flex-col md:flex-row max-h-[92vh] my-auto">
        {/* Left Stepper Rail */}
        <aside className="w-full md:w-64 bg-slate-50 border-b md:border-b-0 md:border-r border-slate-200 p-4 md:p-5 flex flex-col justify-between shrink-0 md:overflow-y-auto">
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
                    disabled={navLocked}
                    onClick={() => {
                      if (navLocked) return;
                      setInlineError(null);
                      setStepId(s.id);
                    }}
                    className={`flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-left transition-colors disabled:opacity-60 disabled:cursor-not-allowed ${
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

          <div className="pt-3 md:pt-4 border-t border-slate-200 mt-3 md:mt-4 space-y-2">
            {onToggleRunOnStartup && (
              <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={runOnStartup}
                  onChange={(e) => onToggleRunOnStartup(e.target.checked)}
                  className="rounded border-slate-300 text-blue-700 focus:ring-blue-600"
                />
                <span>Run wizard on startup</span>
              </label>
            )}
            <p className="hidden md:block text-[11px] text-slate-500 leading-relaxed">
              Reopen anytime from Setup in the top bar or Overview checklist.
            </p>
          </div>
        </aside>

        {/* Right Content Pane */}
        <div className="flex-1 flex flex-col min-w-0 md:min-h-0 bg-white">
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
              disabled={navLocked}
              onClick={onClose}
              aria-label="Close setup wizard"
              className="p-1.5 rounded-md text-slate-400 hover:text-slate-700 hover:bg-slate-100 shrink-0 disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div
            ref={contentScrollRef}
            className="md:flex-1 md:min-h-0 md:overflow-y-auto overscroll-contain p-5 sm:p-6 space-y-5 text-xs"
          >
            {inlineError && (
              <div className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-red-900">
                {inlineError}
              </div>
            )}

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

            {currentStep.id === 'credentials' && (
              <WizardCredentialsStep
                workspace={workspace}
                isAdmin={isAdmin}
                canOperate={canOperate}
                onClose={onClose}
                onRefreshWorkspace={onRefreshWorkspace}
                onNavigate={onNavigate}
                onNotify={onNotify}
                onInlineError={setInlineError}
              />
            )}

            {currentStep.id === 'discover' && (
              <WizardDiscoverStep
                workspace={workspace}
                canOperate={canOperate}
                onClose={onClose}
                onRefreshWorkspace={onRefreshWorkspace}
                onNavigate={onNavigate}
                onNotify={onNotify}
                onInlineError={setInlineError}
                onScanStateChange={handleScanStateChange}
              />
            )}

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
                        <RefreshCw className={`w-3.5 h-3.5 ${syncingFeeds ? 'animate-spin' : ''}`} />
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
                        Inspect CISA KEV, ransomware-linked, and high-EPSS patches matched to your endpoints.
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

          <div className="px-6 py-3.5 border-t border-slate-200 bg-white flex items-center justify-between gap-3 shrink-0">
            <div>
              {stepIndex > 0 ? (
                <button
                  type="button"
                  disabled={navLocked}
                  onClick={() => goToIndex(stepIndex - 1)}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50 disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap"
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
              {isDiscoverScanning && (
                <span className="hidden sm:inline text-[11px] text-blue-700 font-medium">
                  Scanning in progress…
                </span>
              )}
              {isDiscoverStep && !discoverScanState.isScanning && !discoverScanState.hasCompletedScan && (
                <span className="hidden sm:inline text-[11px] text-slate-500">
                  Run a scan or add a device to continue
                </span>
              )}

              {currentStep.id === 'policy' && (
                <button
                  type="button"
                  disabled={savingPolicy}
                  onClick={handleSavePolicyAndNext}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
                >
                  <span>
                    {savingPolicy ? 'Saving…' : isAdmin ? 'Save & Continue' : 'Continue'}
                  </span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}

              {currentStep.id !== 'policy' && currentStep.id !== 'launch' && (
                <>
                  {!currentStep.complete && (
                    <button
                      type="button"
                      disabled={navLocked}
                      onClick={() => goToIndex(stepIndex + 1)}
                      className="px-3 py-2 text-xs font-medium text-slate-600 hover:text-slate-900 disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap"
                    >
                      Skip for now
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={continueDisabled}
                    onClick={() => goToIndex(stepIndex + 1)}
                    className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap"
                  >
                    {isDiscoverScanning || (currentStep.id === 'feeds' && syncingFeeds) ? (
                      <>
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        <span>{isDiscoverScanning ? 'Scanning…' : 'Syncing…'}</span>
                      </>
                    ) : (
                      <>
                        <span>Continue</span>
                        <ArrowRight className="w-3.5 h-3.5" />
                      </>
                    )}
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
