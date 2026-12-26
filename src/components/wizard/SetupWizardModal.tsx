import {
  ArrowLeft,
  ArrowRight,
  Check,
  HardDriveUpload,
  Loader2,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { APP_VERSION, LAST_CODE_UPDATED } from '../../../shared/buildInfo.ts';
import type { GovernanceSettings } from '../../../shared/types/index.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';
import type { NavView } from '../../types/nav.ts';
import { RestoreBackupModal } from '../settings/RestoreBackupModal.tsx';
import { BrandMark } from '../ui/BrandLogo.tsx';
import { WizardCredentialsStep } from './WizardCredentialsStep.tsx';
import { WizardDiscoverStep } from './WizardDiscoverStep.tsx';
import {
  getSetupSteps,
  type SetupStepStatus,
  type WizardStepId,
} from './wizardStepsMeta.ts';

export { getSetupSteps, type SetupStepStatus, type WizardStepId };

export function SetupWizardModal({
  workspace,
  isAdmin,
  canOperate,
  initialStep = 'policy',
  policyConfirmed,
  runOnStartup = true,
  onToggleRunOnStartup,
  onPolicyConfirmed,
  onClose,
  onFinish,
  onRefreshWorkspace,
  onNavigate,
  onNotify,
  onPromptAddCredentials,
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
  onPromptAddCredentials?: (actionTitle?: string, targetLabel?: string) => Promise<boolean>;
}) {
  const steps = useMemo(
    () => getSetupSteps(workspace, policyConfirmed),
    [workspace, policyConfirmed]
  );
  const completedCount = steps.filter((s) => s.complete).length;

  const [stepId, setStepId] = useState<WizardStepId>(initialStep);
  const [skippedStepIds, setSkippedStepIds] = useState<string[]>(
    () => workspace.wizardProgress?.skippedStepIds || []
  );
  const stepIndex = Math.max(0, steps.findIndex((s) => s.id === stepId));
  const currentStep = steps[stepIndex] || steps[0];

  const hasUsableCredentials = workspace.credentialRefs.some((c) => c.secretPresent !== false);

  const persistProgress = useCallback(
    async (
      nextStepId: WizardStepId,
      nextSkipped: string[],
      completedAt: string | null = null,
      credentialsPending?: boolean
    ) => {
      try {
        await api.saveWizardProgress({
          lastStepId: nextStepId,
          skippedStepIds: nextSkipped,
          ...(typeof credentialsPending === 'boolean' ? { credentialsPending } : {}),
          completedAt,
        });
      } catch {
        // Non-blocking: local UX continues even if audit save hiccups
      }
    },
    []
  );

  const [orgName, setOrgName] = useState(workspace.settings.orgName || workspace.tenant.name);
  const [manualScanOnly, setManualScanOnly] = useState(Boolean(workspace.settings.manualScanOnly));
  const [savingPolicy, setSavingPolicy] = useState(false);

  const [inlineError, setInlineError] = useState<string | null>(null);
  const [restoreOpen, setRestoreOpen] = useState(false);
  const [discoverScanning, setDiscoverScanning] = useState(false);

  const handleScanStateChange = useCallback((next: { isScanning: boolean }) => {
    setDiscoverScanning((prev) => (prev === next.isScanning ? prev : next.isScanning));
  }, []);

  const isDiscoverStep = currentStep.id === 'discover';
  const isDiscoverScanning = isDiscoverStep && discoverScanning;
  const navLocked = isDiscoverScanning;
  useDialogA11y(true, onClose, { disabled: navLocked });

  const progressPct = Math.round((completedCount / steps.length) * 100);

  const contentScrollRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    contentScrollRef.current?.scrollTo({ top: 0 });
  }, [stepId]);

  const goToIndex = (nextIdx: number, markSkippedId?: WizardStepId) => {
    setInlineError(null);
    const bounded = Math.max(0, Math.min(steps.length - 1, nextIdx));
    const nextStep = steps[bounded].id;
    const nextSkipped = markSkippedId
      ? Array.from(new Set([...skippedStepIds, markSkippedId]))
      : skippedStepIds;
    if (markSkippedId) setSkippedStepIds(nextSkipped);
    const skippingCreds = markSkippedId === 'credentials' && !hasUsableCredentials;
    if (skippingCreds) {
      onNotify('Credentials Pending — continuing to Discover & Group. Scans stay blocked until a credential is saved.');
    }
    setStepId(nextStep);
    void persistProgress(
      nextStep,
      nextSkipped,
      null,
      skippingCreds ? true : hasUsableCredentials ? false : undefined
    );
  };

  const handleSaveAndExit = async () => {
    await persistProgress(currentStep.id, skippedStepIds);
    onNotify(`Setup progress saved at step ${stepIndex + 1} (${currentStep.shortLabel}).`);
    onClose();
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
        manualScanOnly,
      };
      await api.updateSettings(patch);
      await onRefreshWorkspace();
      onPolicyConfirmed();
      onNotify(`Saved setup defaults for ${trimmedOrg}.`);
      goToIndex(stepIndex + 1);
    } catch (err) {
      setInlineError(err instanceof Error ? err.message : 'Could not save settings.');
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleFinishSetup = () => {
    if (navLocked) return;
    void persistProgress('discover', skippedStepIds, new Date().toISOString());
    onFinish();
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="setup-wizard-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && !navLocked) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 backdrop-blur-[2px] p-2 sm:p-4 lg:p-5"
    >
      <div className="w-full max-w-3xl lg:max-w-4xl xl:max-w-5xl max-h-[95vh] max-h-[95dvh] sm:max-h-[90dvh] rounded-lg sm:rounded-xl border border-slate-200 bg-white shadow-2xl overflow-hidden flex flex-col md:flex-row">
        {/* Stepper Rail (top compact strip on mobile/tablet, left rail on md+) */}
        <aside className="w-full md:w-56 lg:w-60 bg-slate-50 border-b md:border-b-0 md:border-r border-slate-200 px-3 py-2.5 sm:px-3.5 sm:py-3 md:p-3.5 flex flex-col justify-between gap-2.5 shrink-0">
          <div className="space-y-2.5">
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2.5 min-w-0">
                  <BrandMark size="md" />
                  <div className="min-w-0">
                    <h2
                      id="setup-wizard-title"
                      className="font-display text-sm font-bold text-slate-900 tracking-tight truncate"
                    >
                      Startup Setup
                    </h2>
                    <div
                      className="hidden sm:flex flex-wrap items-baseline gap-x-1.5 font-mono text-[10px] text-slate-500"
                      title={`Last code updated: ${LAST_CODE_UPDATED}`}
                    >
                      <span className="font-semibold text-slate-600">{APP_VERSION}</span>
                      <span className="text-slate-300" aria-hidden="true">·</span>
                      <span>Updated {LAST_CODE_UPDATED}</span>
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    disabled={navLocked}
                    onClick={onClose}
                    aria-label="Close setup wizard"
                    className="md:hidden p-1 rounded text-slate-400 hover:text-slate-700 hover:bg-slate-200/70 disabled:opacity-40"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>
              </div>
              <div className="h-1 w-full rounded-full bg-slate-200 overflow-hidden">
                <div
                  className="h-full bg-blue-700 transition-transform duration-200 origin-left"
                  style={{ transform: `scaleX(${Math.max(0.06, progressPct / 100)})` }}
                />
              </div>
            </div>

            <nav
              aria-label="Setup steps"
              className="grid grid-cols-3 md:grid-cols-1 gap-1"
            >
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
                    className={`flex items-center gap-2 px-2 py-1.5 rounded-md text-left transition-colors disabled:opacity-60 disabled:cursor-not-allowed ${
                      isActive
                        ? 'bg-white border border-slate-200 text-slate-900 shadow-2xs'
                        : 'border border-transparent text-slate-600 hover:bg-slate-100/80 hover:text-slate-900'
                    }`}
                  >
                    <span
                      className={`w-5 h-5 rounded-full flex items-center justify-center text-[10px] font-mono font-semibold shrink-0 tabular-nums ${
                        s.complete
                          ? 'bg-emerald-600 text-white'
                          : isActive
                            ? 'bg-blue-700 text-white'
                            : 'bg-slate-200 text-slate-600'
                      }`}
                    >
                      {s.complete ? <Check className="w-3 h-3" /> : idx + 1}
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="block text-[11px] sm:text-xs font-medium truncate">
                        {s.shortLabel}
                      </span>
                      {s.optional && !s.complete && (
                        <span className="hidden md:block text-[10px] text-slate-400 leading-tight">
                          Optional
                        </span>
                      )}
                    </span>
                  </button>
                );
              })}
            </nav>
          </div>

          <div className="hidden md:block pt-2.5 border-t border-slate-200 space-y-1.5">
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
            <p className="text-[11px] text-slate-500 leading-snug">
              Reopen anytime from Setup in the top bar.
            </p>
            {isAdmin && (
              <button
                type="button"
                disabled={navLocked}
                onClick={() => setRestoreOpen(true)}
                className="inline-flex items-center gap-1.5 text-[11px] font-medium text-blue-700 hover:text-blue-900 hover:underline disabled:opacity-40 pt-1"
              >
                <HardDriveUpload className="w-3.5 h-3.5 shrink-0" />
                <span>Restore from backup</span>
              </button>
            )}
          </div>
        </aside>

        {/* Right Content Pane */}
        <div className="flex-1 flex flex-col min-w-0 min-h-0 bg-white">
          <div className="px-3.5 py-2.5 sm:px-5 sm:py-3 border-b border-slate-200 flex items-start justify-between gap-3 shrink-0">
            <div className="min-w-0">
              <div className="text-[11px] text-slate-500 tabular-nums">
                Step {stepIndex + 1} of {steps.length}
                {currentStep.optional ? ' · Optional' : ''}
              </div>
              <h3 className="font-display text-base sm:text-lg font-bold text-slate-900 tracking-tight truncate">
                {currentStep.title}
              </h3>
              <p className="text-[11px] sm:text-xs text-slate-500 mt-0.5 line-clamp-2">
                {currentStep.description}
              </p>
            </div>
            <button
              type="button"
              disabled={navLocked}
              onClick={onClose}
              aria-label="Close setup wizard"
              className="hidden md:inline-flex p-1.5 rounded-md text-slate-400 hover:text-slate-700 hover:bg-slate-100 shrink-0 disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div
            ref={contentScrollRef}
            className="flex-1 min-h-0 overflow-y-auto overscroll-contain p-3 sm:p-4 space-y-3 text-xs"
          >
            {inlineError && (
              <div className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-red-900">
                {inlineError}
              </div>
            )}

            {currentStep.id === 'policy' && (
              <div className="space-y-3 max-w-xl">
                <div className="rounded-lg border border-slate-200 bg-white divide-y divide-slate-100">
                  <div className="p-3 space-y-1.5">
                    <label
                      htmlFor="wizard-org-name"
                      className="block text-xs font-medium text-slate-700"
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
                      className="w-full rounded-md border border-slate-300 px-3 py-1.5 text-xs text-slate-900 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-600/30 focus-visible:border-blue-600 disabled:bg-slate-50 disabled:text-slate-500"
                    />
                  </div>

                  <label className="p-3 flex items-start gap-2.5 cursor-pointer hover:bg-slate-50/50 transition-colors">
                    <input
                      type="checkbox"
                      disabled={!isAdmin}
                      checked={manualScanOnly}
                      onChange={(e) => setManualScanOnly(e.target.checked)}
                      className="mt-0.5 rounded border-slate-300"
                    />
                    <span className="min-w-0">
                      <span className="block font-medium text-slate-900">Manual scan only</span>
                      <span className="block text-[11px] text-slate-500 mt-0.5 leading-snug">
                        Only run network discovery when you click Scan. Disables scheduled
                        background discovery sweeps (can be changed anytime in Settings).
                      </span>
                    </span>
                  </label>
                </div>

                {!isAdmin && (
                  <p className="text-[11px] text-amber-800 bg-amber-50 border border-amber-200 rounded-lg px-3 py-2">
                    Only Administrators can change organization and safety policies. Click Continue
                    to move to the next step.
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
                onPromptAddCredentials={onPromptAddCredentials}
              />
            )}
          </div>

          <div className="px-3.5 py-2.5 sm:px-5 sm:py-3 border-t border-slate-200 bg-slate-50/70 flex flex-wrap items-center justify-between gap-2 shrink-0">
            <div className="flex items-center gap-2.5">
              {stepIndex > 0 && (
                <button
                  type="button"
                  disabled={navLocked}
                  onClick={() => goToIndex(stepIndex - 1)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap"
                >
                  <ArrowLeft className="w-3.5 h-3.5" />
                  <span>Back</span>
                </button>
              )}
              <button
                type="button"
                disabled={navLocked}
                onClick={() => void handleSaveAndExit()}
                className="px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 disabled:opacity-40 whitespace-nowrap"
              >
                Save &amp; exit
              </button>

              {onToggleRunOnStartup && (
                <label className="md:hidden inline-flex items-center gap-1.5 text-[11px] text-slate-600 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={runOnStartup}
                    onChange={(e) => onToggleRunOnStartup(e.target.checked)}
                    className="rounded border-slate-300 text-blue-700"
                  />
                  <span>Show on startup</span>
                </label>
              )}
            </div>

            <div className="flex items-center gap-2 ml-auto">
              {isDiscoverScanning && (
                <span className="hidden sm:inline text-[11px] text-blue-700 font-medium">
                  Scanning in progress…
                </span>
              )}

              {currentStep.id === 'policy' && (
                <>
                  <button
                    type="button"
                    disabled={savingPolicy}
                    onClick={() => goToIndex(stepIndex + 1, 'policy')}
                    className="px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 disabled:opacity-40 whitespace-nowrap"
                  >
                    Skip
                  </button>
                  <button
                    type="button"
                    disabled={savingPolicy}
                    onClick={handleSavePolicyAndNext}
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
                  >
                    <span>
                      {savingPolicy ? 'Saving…' : isAdmin ? 'Save & Continue' : 'Continue'}
                    </span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </>
              )}

              {currentStep.id === 'credentials' && (
                <>
                  <button
                    type="button"
                    disabled={navLocked}
                    onClick={() => goToIndex(stepIndex + 1, 'credentials')}
                    className="px-2.5 py-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap"
                  >
                    Skip
                  </button>
                  <button
                    type="button"
                    disabled={navLocked}
                    onClick={() => goToIndex(stepIndex + 1)}
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap"
                  >
                    <span>Continue</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </>
              )}

              {currentStep.id === 'discover' && (
                <button
                  type="button"
                  disabled={isDiscoverScanning}
                  onClick={handleFinishSetup}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap"
                >
                  {isDiscoverScanning ? (
                    <>
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      <span>Scanning…</span>
                    </>
                  ) : (
                    <>
                      <Check className="w-3.5 h-3.5" />
                      <span>Finish Setup</span>
                    </>
                  )}
                </button>
              )}
            </div>
          </div>
        </div>
      </div>

      {restoreOpen && (
        <RestoreBackupModal
          onClose={() => setRestoreOpen(false)}
          onNotify={onNotify}
          onGoToPatchStorage={() => {
            onClose();
            onNavigate('updates');
          }}
          onRestored={async () => {
            await onRefreshWorkspace();
          }}
        />
      )}
    </div>
  );
}
