import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react';
import type { AuthStatusResponse, TenantRecord, UserAccount } from '../shared/types/index.ts';
import { api, setMemorySessionToken, setOnUnauthorized, type WorkspacePayload } from './api.ts';
import type { ActionCredentialChoice, ActionCredentialPromptRequest } from './components/credentials/ActionCredentialModal.tsx';
import { AuthGate } from './components/auth/AuthGate.tsx';
import type { NavView } from './components/dashboard/DashboardView.tsx';
import { ErrorBoundary } from './components/ui/ErrorBoundary.tsx';
import { LiveActivityStrip } from './components/dashboard/LiveActivityStrip.tsx';
import { ConsoleHeader } from './components/layout/ConsoleHeader.tsx';
import { ConsoleSidebar, PRIMARY_NAV, type PrimaryView } from './components/layout/ConsoleSidebar.tsx';
import { FloatingDock } from './components/layout/FloatingDock.tsx';
import type { DownloadConfirmRequest } from './components/modals/ConfirmDownloadModal.tsx';
import type { LogsAuditTab } from './components/logs-audit/index.ts';
import type { SettingsTab } from './components/settings/SettingsView.tsx';
import { SectionTabs } from './components/ui/SectionTabs.tsx';
import type { WizardStepId } from './components/wizard/wizardStepsMeta.ts';
import { useTheme } from './theme/ThemeContext.tsx';
import {
  getRecommendedViewForPreset,
  type WorkspaceViewMode,
} from './components/dashboard/layouts/layoutMetrics.ts';
import { buildAppHandlers } from './utils/appActions.ts';
import { downloadBlob } from './utils/download.ts';

const DashboardView = lazy(() =>
  import('./components/dashboard/DashboardView.tsx').then((m) => ({ default: m.DashboardView }))
);
const AssetsView = lazy(() =>
  import('./components/assets/AssetsView.tsx').then((m) => ({ default: m.AssetsView }))
);
const SoftwareCatalogTab = lazy(() =>
  import('./components/assets/SoftwareCatalogTab.tsx').then((m) => ({ default: m.SoftwareCatalogTab }))
);
const HardwareLifecycleTab = lazy(() =>
  import('./components/assets/HardwareLifecycleTab.tsx').then((m) => ({ default: m.HardwareLifecycleTab }))
);
const NocWallboardView = lazy(() =>
  import('./components/dashboard/NocWallboardView.tsx').then((m) => ({ default: m.NocWallboardView }))
);
const DomainScanView = lazy(() =>
  import('./components/discovery/DomainScanView.tsx').then((m) => ({ default: m.DomainScanView }))
);
const UpdatesView = lazy(() =>
  import('./components/updates/UpdatesView.tsx').then((m) => ({ default: m.UpdatesView }))
);
const DeploymentsView = lazy(() =>
  import('./components/deployments/DeploymentsView.tsx').then((m) => ({ default: m.DeploymentsView }))
);
const LogsAuditView = lazy(() =>
  import('./components/logs-audit/LogsAuditView.tsx').then((m) => ({ default: m.LogsAuditView }))
);
const SettingsView = lazy(() =>
  import('./components/settings/SettingsView.tsx').then((m) => ({ default: m.SettingsView }))
);
const AssetDetailDrawer = lazy(() =>
  import('./components/drawers/AssetDetailDrawer.tsx').then((m) => ({ default: m.AssetDetailDrawer }))
);
const UpdateDetailDrawer = lazy(() =>
  import('./components/drawers/UpdateDetailDrawer.tsx').then((m) => ({ default: m.UpdateDetailDrawer }))
);
const DeploymentDetailDrawer = lazy(() =>
  import('./components/drawers/DeploymentDetailDrawer.tsx').then((m) => ({ default: m.DeploymentDetailDrawer }))
);
const AlertsDrawer = lazy(() =>
  import('./components/modals/AlertsDrawer.tsx').then((m) => ({ default: m.AlertsDrawer }))
);
const ExcludeAssetModal = lazy(() =>
  import('./components/modals/ExcludeAssetModal.tsx').then((m) => ({ default: m.ExcludeAssetModal }))
);
const GlobalSearchModal = lazy(() =>
  import('./components/modals/GlobalSearchModal.tsx').then((m) => ({ default: m.GlobalSearchModal }))
);
const ActionCredentialModal = lazy(() =>
  import('./components/credentials/ActionCredentialModal.tsx').then((m) => ({ default: m.ActionCredentialModal }))
);
const ConfirmDownloadModal = lazy(() =>
  import('./components/modals/ConfirmDownloadModal.tsx').then((m) => ({ default: m.ConfirmDownloadModal }))
);
const TutorialView = lazy(() =>
  import('./components/guide/TutorialView.tsx').then((m) => ({ default: m.TutorialView }))
);
const SetupWizardModal = lazy(() =>
  import('./components/wizard/SetupWizardModal.tsx').then((m) => ({ default: m.SetupWizardModal }))
);

function ViewLoadingFallback() {
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-2.5 animate-pulse">
      <div className="h-3.5 bg-slate-100 rounded w-1/4" />
      <div className="h-2.5 bg-slate-100 rounded w-2/3" />
      <div className="h-2.5 bg-slate-100 rounded w-1/2" />
    </div>
  );
}

export type { PrimaryView };

export default function App() {
  const { theme } = useTheme();
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [workspace, setWorkspace] = useState<WorkspacePayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [activeView, setActiveView] = useState<PrimaryView>('dashboard');
  const [assetsTab, setAssetsTab] = useState<'inventory' | 'software' | 'lifecycle' | 'domain' | 'cidr'>('inventory');
  const [updatesInitialTab, setUpdatesInitialTab] = useState<'risk' | 'sequence' | 'catalog' | 'installed' | 'repo' | 'compliance' | 'sources'>('risk');
  const [settingsTab, setSettingsTab] = useState<SettingsTab>('general');
  const [logsAuditTab, setLogsAuditTab] = useState<LogsAuditTab>('audit');
  const [tutorialModalOpen, setTutorialModalOpen] = useState(false);
  const [nocWallboardOpen, setNocWallboardOpen] = useState(false);
  const [setupWizardOpen, setSetupWizardOpen] = useState(false);
  const [setupWizardStep, setSetupWizardStep] = useState<WizardStepId>('policy');
  const [wizardRunOnStartup, setWizardRunOnStartup] = useState(true);
  const [policyConfirmed, setPolicyConfirmed] = useState(false);
  const [checklistDismissed, setChecklistDismissed] = useState(false);
  const [wizardAutoCheckedTenantId, setWizardAutoCheckedTenantId] = useState<string | null>(null);
  const [viewFilterHint, setViewFilterHint] = useState<Record<string, string> | undefined>(undefined);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [alertsOpen, setAlertsOpen] = useState(false);
  const [globalSearchOpen, setGlobalSearchOpen] = useState(false);
  const [overviewViewMode, setOverviewViewMode] = useState<WorkspaceViewMode>(() =>
    getRecommendedViewForPreset(theme.presetId)
  );
  const prevPresetIdRef = useRef(theme.presetId);

  useEffect(() => {
    if (prevPresetIdRef.current !== theme.presetId) {
      prevPresetIdRef.current = theme.presetId;
      setOverviewViewMode(getRecommendedViewForPreset(theme.presetId));
    }
  }, [theme.presetId]);

  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);
  const [selectedUpdateId, setSelectedUpdateId] = useState<string | null>(null);
  const [selectedDeploymentId, setSelectedDeploymentId] = useState<string | null>(null);
  const [schedulePreselectedUpdateId, setSchedulePreselectedUpdateId] = useState<string | null>(null);
  const [excludeTarget, setExcludeTarget] = useState<{ assetId: string; updateId: string } | null>(null);

  const [credPrompt, setCredPrompt] = useState<{
    request: ActionCredentialPromptRequest;
    resolve: (choice: ActionCredentialChoice | null) => void;
  } | null>(null);
  const [downloadConfirm, setDownloadConfirm] = useState<{
    request: DownloadConfirmRequest;
    resolve: (outcome: 'confirm' | 'cancel' | 'change-location') => void;
  } | null>(null);
  const [toast, setToast] = useState<{ message: string; isError: boolean } | null>(null);
  const credentialsReadyRef = useRef(false);
  const credReturnTargetRef = useRef<{
    view: PrimaryView;
    assetsTab: 'inventory' | 'software' | 'lifecycle' | 'domain' | 'cidr';
    updatesTab: 'risk' | 'sequence' | 'catalog' | 'installed' | 'repo' | 'compliance' | 'sources';
  } | null>(null);

  useEffect(() => {
    const ready = Boolean(workspace?.credentialRefs.some((c) => c.secretPresent !== false));
    const wasReady = credentialsReadyRef.current;
    credentialsReadyRef.current = ready;
    if (ready && !wasReady && credReturnTargetRef.current) {
      const target = credReturnTargetRef.current;
      credReturnTargetRef.current = null;
      setActiveView(target.view);
      setAssetsTab(target.assetsTab);
      setUpdatesInitialTab(target.updatesTab);
      setToast({
        message: 'Credential saved — Credentials Pending cleared. Returned to your previous screen so you can run your scan.',
        isError: false,
      });
    }
  }, [workspace?.credentialRefs]);

  const promptForActionCredentials = useCallback(
    (request: ActionCredentialPromptRequest): Promise<ActionCredentialChoice | null> =>
      new Promise((resolve) => setCredPrompt({ request, resolve })),
    []
  );

  const resolveCredPrompt = useCallback((choice: ActionCredentialChoice | null) => {
    setCredPrompt((prev) => {
      if (prev) prev.resolve(choice);
      return null;
    });
  }, []);

  const promptForDownloadConfirm = useCallback(
    (request: DownloadConfirmRequest): Promise<'confirm' | 'cancel' | 'change-location'> =>
      new Promise((resolve) => setDownloadConfirm({ request, resolve })),
    []
  );

  const resolveDownloadConfirm = useCallback(
    (outcome: 'confirm' | 'cancel' | 'change-location') => {
      setDownloadConfirm((prev) => {
        if (prev) prev.resolve(outcome);
        return null;
      });
    },
    []
  );

  const notify = useCallback((message: string, isError = false) => {
    setToast({ message, isError });
    setTimeout(() => setToast((prev) => (prev?.message === message ? null : prev)), 5000);
  }, []);

  const refreshWorkspace = useCallback(async () => {
    setWorkspace(await api.getWorkspace());
  }, []);

  const SESSION_DRAFT_KEY = 'patchpilot_session_draft';

  const handleSignOut = useCallback(async () => {
    try { await api.logout(); } catch { /* clear local session regardless */ }
    try { sessionStorage.removeItem(SESSION_DRAFT_KEY); } catch { /* ignore */ }
    setMemorySessionToken(null);
    setWorkspace(null);
    setSetupWizardOpen(false);
    setWizardAutoCheckedTenantId(null);
    setSelectedAssetId(null);
    setSelectedUpdateId(null);
    setSelectedDeploymentId(null);
    resolveCredPrompt(null);
    resolveDownloadConfirm('cancel');
    try { setAuthStatus(await api.getAuthStatus()); } catch { /* keep existing */ }
  }, [resolveCredPrompt, resolveDownloadConfirm]);

  const draftStateRef = useRef({
    activeView,
    assetsTab,
    updatesInitialTab,
    settingsTab,
    selectedAssetId,
    selectedUpdateId,
    selectedDeploymentId,
    setupWizardOpen,
    setupWizardStep,
  });
  useEffect(() => {
    draftStateRef.current = {
      activeView,
      assetsTab,
      updatesInitialTab,
      settingsTab,
      selectedAssetId,
      selectedUpdateId,
      selectedDeploymentId,
      setupWizardOpen,
      setupWizardStep,
    };
  }, [activeView, assetsTab, updatesInitialTab, settingsTab, selectedAssetId, selectedUpdateId, selectedDeploymentId, setupWizardOpen, setupWizardStep]);

  const handleAuthenticated = useCallback(
    async (payload: { token: string; user: UserAccount; tenant: TenantRecord }) => {
      setMemorySessionToken(payload.token);
      setLoading(true);
      setError(null);
      try {
        const ws = await api.getWorkspace();
        setWorkspace(ws);
        let restored = false;
        try {
          const raw = sessionStorage.getItem(SESSION_DRAFT_KEY);
          if (raw) {
            const parsed = JSON.parse(raw) as Partial<typeof draftStateRef.current>;
            if (parsed.activeView) setActiveView(parsed.activeView);
            if (parsed.assetsTab) setAssetsTab(parsed.assetsTab);
            if (parsed.updatesInitialTab) setUpdatesInitialTab(parsed.updatesInitialTab);
            if (parsed.settingsTab) setSettingsTab(parsed.settingsTab);
            if (parsed.selectedAssetId) setSelectedAssetId(parsed.selectedAssetId);
            if (parsed.selectedUpdateId) setSelectedUpdateId(parsed.selectedUpdateId);
            if (parsed.selectedDeploymentId) setSelectedDeploymentId(parsed.selectedDeploymentId);
            if (parsed.setupWizardStep) setSetupWizardStep(parsed.setupWizardStep);
            if (typeof parsed.setupWizardOpen === 'boolean') setSetupWizardOpen(parsed.setupWizardOpen);
            sessionStorage.removeItem(SESSION_DRAFT_KEY);
            restored = true;
          }
        } catch {
          // ignore malformed draft
        }
        if (!restored) setActiveView('dashboard');
        notify(
          restored
            ? `Signed back in — restored your previous screen and selections.`
            : `Signed in to ${payload.tenant.name} as ${payload.user.name} (${payload.user.role}).`
        );
      } catch (err) {
        setMemorySessionToken(null);
        setError(err instanceof Error ? err.message : 'Unable to load workspace.');
      } finally {
        setLoading(false);
      }
    },
    [notify]
  );

  useEffect(() => {
    setOnUnauthorized(() => {
      try {
        sessionStorage.setItem(SESSION_DRAFT_KEY, JSON.stringify(draftStateRef.current));
      } catch {
        // ignore storage quota / privacy mode
      }
      setWorkspace(null);
      setSelectedAssetId(null);
      setSelectedUpdateId(null);
      setSelectedDeploymentId(null);
      api.getAuthStatus().then(setAuthStatus).catch(() => {});
      notify('Session expired. Sign in again to return to this screen with your selections kept.', true);
    });
    return () => setOnUnauthorized(null);
  }, [notify]);

  useEffect(() => {
    let mounted = true;
    (async () => {
      try {
        const status = await api.getAuthStatus();
        if (!mounted) return;
        setAuthStatus(status);
        if (status.authDisabled) {
          const ws = await api.getWorkspace();
          if (!mounted) return;
          setWorkspace(ws);
          setActiveView('dashboard');
        }
      } catch (err) {
        if (mounted) setError(err instanceof Error ? err.message : 'Failed to initialize SeefPatchPulse');
      } finally {
        if (mounted) setLoading(false);
      }
    })();
    return () => { mounted = false; };
  }, []);

  useEffect(() => {
    if (!workspace || wizardAutoCheckedTenantId === workspace.tenant.id) return;
    const tid = workspace.tenant.id;
    setWizardAutoCheckedTenantId(tid);
    let startupEnabled = true;
    let confirmed = false;
    try {
      startupEnabled = localStorage.getItem(`patchpilot_setup_startup_${tid}`) !== '0';
      confirmed = localStorage.getItem(`patchpilot_setup_policy_${tid}`) === '1';
      setWizardRunOnStartup(startupEnabled);
      setPolicyConfirmed(confirmed);
      setChecklistDismissed(localStorage.getItem(`patchpilot_setup_checklist_hidden_${tid}`) === '1');
    } catch {
      startupEnabled = true;
    }
    if (startupEnabled && !workspace.wizardProgress?.completedAt) {
      const savedStep = workspace.wizardProgress?.lastStepId as string | undefined;
      const validSteps: WizardStepId[] = ['policy', 'credentials', 'discover'];
      setSetupWizardStep(
        savedStep && validSteps.includes(savedStep as WizardStepId)
          ? (savedStep as WizardStepId)
          : savedStep === 'launch'
            ? 'discover'
            : 'policy'
      );
      setSetupWizardOpen(true);
    }
  }, [workspace, wizardAutoCheckedTenantId]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setGlobalSearchOpen((v) => !v);
        return;
      }
      if (e.key !== 'Escape') return;
      if (downloadConfirm) resolveDownloadConfirm('cancel');
      else if (globalSearchOpen) setGlobalSearchOpen(false);
      else if (setupWizardOpen) setSetupWizardOpen(false);
      else if (tutorialModalOpen) setTutorialModalOpen(false);
      else if (excludeTarget) setExcludeTarget(null);
      else if (alertsOpen) setAlertsOpen(false);
      else if (selectedDeploymentId) setSelectedDeploymentId(null);
      else if (selectedUpdateId) setSelectedUpdateId(null);
      else if (selectedAssetId) setSelectedAssetId(null);
      else if (mobileNavOpen) setMobileNavOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [downloadConfirm, resolveDownloadConfirm, globalSearchOpen, setupWizardOpen, tutorialModalOpen, excludeTarget, alertsOpen, selectedDeploymentId, selectedUpdateId, selectedAssetId, mobileNavOpen]);

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center p-4" data-theme-scope>
        <div className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-4 sm:p-5 w-full max-w-md space-y-2.5">
          <div className="text-sm font-semibold text-[var(--pp-text)]">Loading SeefPatchPulse Console</div>
          <div className="h-2.5 bg-[var(--pp-surface-subtle)] rounded w-3/4" />
          <div className="h-2.5 bg-[var(--pp-surface-subtle)] rounded w-1/2" />
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="min-h-screen flex items-center justify-center p-4" data-theme-scope>
        <div className="rounded-lg border border-red-300 bg-[var(--pp-surface)] p-4 sm:p-5 max-w-md space-y-2 text-sm">
          <div className="font-semibold text-red-500">Unable to load SeefPatchPulse</div>
          <p className="text-[var(--pp-text-muted)]">{error}</p>
        </div>
      </div>
    );
  }

  if (!workspace) {
    return (
      <AuthGate
        status={authStatus || { needsBootstrap: false, envAdminPasscodeSet: false, allowSelfSignup: true, tenantCount: 1 }}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  const role = workspace.currentUser.role;
  const isAdmin = role === 'Administrator';
  const canOperate = role === 'Administrator' || role === 'Operator';
  const canApprove = role === 'Administrator' || role === 'Approver';
  const canManageExclusions = role === 'Administrator' || role === 'Operator' || role === 'Approver';

  const selectedAsset = selectedAssetId ? workspace.assets.find((a) => a.id === selectedAssetId) ?? null : null;
  const selectedUpdate = selectedUpdateId ? workspace.updates.find((u) => u.id === selectedUpdateId) ?? null : null;
  const selectedDeployment = selectedDeploymentId ? workspace.deployments.find((d) => d.id === selectedDeploymentId) ?? null : null;

  const navigateTo = (view: NavView, filterHint?: Record<string, string>) => {
    setViewFilterHint(filterHint);
    if (view === 'domain-scan') {
      setActiveView('assets');
      setAssetsTab(filterHint?.tab === 'cidr' ? 'cidr' : 'domain');
    } else if (view === 'update-sources') {
      setActiveView('updates');
      setUpdatesInitialTab('sources');
    } else if (view === 'compliance') {
      setActiveView('updates');
      setUpdatesInitialTab('compliance');
    } else if (view === 'logs-audit' || view === 'audit' || view === 'reports') {
      setActiveView('logs-audit');
      const requestedTab = filterHint?.tab as LogsAuditTab | undefined;
      if (view === 'reports') setLogsAuditTab('reports');
      else if (requestedTab && ['audit', 'activity', 'remote-pc', 'reports'].includes(requestedTab)) {
        setLogsAuditTab(requestedTab);
      } else {
        setLogsAuditTab('audit');
      }
    } else if (view === 'connectors' || view === 'credentials') {
      setActiveView('settings');
      setSettingsTab(view);
    } else if (view === 'tutorial') {
      setTutorialModalOpen(true);
    } else {
      if (view === 'assets') setAssetsTab('inventory');
      if (view === 'updates') setUpdatesInitialTab('risk');
      if (view === 'settings') setSettingsTab('general');
      if (view === 'dashboard') { /* keep default */ }
      setActiveView(view as PrimaryView);
    }
    setMobileNavOpen(false);
  };

  const h = buildAppHandlers({
    workspace,
    selectedAssetId,
    setSelectedAssetId,
    setSelectedUpdateId,
    setSelectedDeploymentId,
    setSchedulePreselectedUpdateId,
    setExcludeTarget,
    setPolicyConfirmed,
    setChecklistDismissed,
    navigateToUpdatesView: () => setActiveView('updates'),
    refreshWorkspace,
    notify,
    promptForActionCredentials,
    credentialsReadyRef,
  });

  const hasUsableCredentials = workspace.credentialRefs.some((c) => c.secretPresent !== false);

  const handleCollectRequiredPatchesWithConfirm = async (
    updateIds?: string[],
    categoryLabel?: string
  ) => {
    const title =
      categoryLabel?.trim() ||
      (updateIds?.length
        ? `${updateIds.length} Selected Patch${updateIds.length === 1 ? '' : 'es'}`
        : 'Required Windows Patches');
    if (!(await h.ensureCredentialsConfigured('Download Required Patches', title))) return;
    const decision = await promptForDownloadConfirm({
      title,
      categoryLabel,
      updateIds,
    });
    if (decision !== 'confirm') return;
    await h.runAndRefresh(async () => {
      window.setTimeout(() => {
        void import('./utils/activityStore.ts').then((m) => m.refreshActivitySnapshot());
      }, 120);
      const res = await api.collectRequiredPatches(updateIds, categoryLabel);
      void import('./utils/activityStore.ts').then((m) => m.refreshActivitySnapshot());
      const qCount = res.quarantinedIds?.length ?? 0;
      const failCount = res.downloadFailedIds?.length ?? 0;
      return {
        msg: `Windows patches: ${res.alreadyStagedCount} already in storage, ${res.downloadedCount} downloaded${res.createdFoldersCount > 0 ? `, ${res.createdFoldersCount} update folder(s) ready` : ''}${res.skippedLinuxCount ? `, ${res.skippedLinuxCount} Linux skipped` : ''}${qCount ? `, ${qCount} quarantined (hash mismatch)` : ''}${failCount ? `, ${failCount} failed after retry limit` : ''}, ${res.awaitingManualIds.length} awaiting file.`,
        err: failCount > 0 || qCount > 0,
      };
    }, 'Patch collection failed');
  };

  const handleCollectPatchFromUrlWithConfirm = async (payload: {
    url: string;
    updateId?: string | null;
    filename?: string;
    expectedSha256?: string;
  }): Promise<boolean> => {
    if (!(await h.ensureCredentialsConfigured('Download Patch from URL', payload.filename || payload.url))) return false;
    const matched = payload.updateId
      ? workspace.updates.find((u) => u.id === payload.updateId)
      : undefined;
    const decision = await promptForDownloadConfirm({
      title: payload.filename?.trim() || matched?.externalId || payload.url,
      url: payload.url,
      updateId: payload.updateId,
      filename: payload.filename,
    });
    if (decision === 'change-location') return true;
    if (decision !== 'confirm') return false;
    window.setTimeout(() => {
      void import('./utils/activityStore.ts').then((m) => m.refreshActivitySnapshot());
    }, 120);
    const res = await api.collectPatchFromUrl(payload);
    void import('./utils/activityStore.ts').then((m) => m.refreshActivitySnapshot());
    await refreshWorkspace();
    notify(`Downloaded & verified ${res.staged.filename} (SHA-256 ${res.staged.sha256.slice(0, 12)}…).`);
    return true;
  };

  const activeNavTitle = PRIMARY_NAV.find((n) => n.id === activeView)?.label || 'Overview';
  const unackedAlertsCount = workspace.alerts.filter((a) => !a.acknowledged).length;

  const openAppearanceSettings = () => {
    setActiveView('settings');
    setSettingsTab('appearance');
    setMobileNavOpen(false);
  };

  const showCredentialsPending =
    (Boolean(workspace.wizardProgress?.credentialsPending) || !hasUsableCredentials) &&
    !(activeView === 'settings' && settingsTab === 'credentials');

  const openCredentialsFromReminder = () => {
    credReturnTargetRef.current = {
      view: activeView,
      assetsTab,
      updatesTab: updatesInitialTab,
    };
    navigateTo('credentials');
  };

  return (
    <div className="min-h-screen flex flex-col text-[var(--pp-text)]" data-theme-scope>
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[80] focus:rounded-md pp-accent-fill focus:px-3 focus:py-2 focus:text-xs focus:font-semibold focus:shadow-lg"
      >
        Skip to main content
      </a>

      <ConsoleHeader
        title={activeNavTitle}
        activeView={activeView}
        layout={theme.layout}
        failedDeploymentsCount={workspace.summary.failedDeployments.length}
        workspace={workspace}
        policyConfirmed={policyConfirmed}
        unackedAlertsCount={unackedAlertsCount}
        authDisabled={Boolean(authStatus?.authDisabled)}
        credentialsPending={showCredentialsPending}
        mobileNavOpen={mobileNavOpen}
        onNavigate={navigateTo}
        onOpenMobileNav={() => setMobileNavOpen(true)}
        onOpenGlobalSearch={() => setGlobalSearchOpen(true)}
        onOpenSetupWizard={(step) => { setSetupWizardStep(step); setSetupWizardOpen(true); }}
        onOpenTutorial={() => setTutorialModalOpen(true)}
        onOpenAlerts={() => setAlertsOpen(true)}
        onOpenAppearance={openAppearanceSettings}
        onOpenCredentials={openCredentialsFromReminder}
        onSignOut={handleSignOut}
      />

      <div className="flex-1 min-h-0 flex">
        <ConsoleSidebar
          activeView={activeView}
          layout={theme.layout}
          failedDeploymentsCount={workspace.summary.failedDeployments.length}
          tenantName={workspace.tenant.name}
          credentialsPending={showCredentialsPending}
          mobileNavOpen={mobileNavOpen}
          onCloseMobileNav={() => setMobileNavOpen(false)}
          onNavigate={navigateTo}
          onOpenCredentials={openCredentialsFromReminder}
        />

        <div className="flex-1 min-w-0 flex flex-col">
          <LiveActivityStrip
            enabled={Boolean(workspace)}
            onOpenLogs={() => navigateTo('logs-audit', { tab: 'activity' })}
          />

        {toast && (
          <div className="fixed top-[4.5rem] right-4 z-[70] w-full max-w-lg px-4 pointer-events-none no-print">
            <div
              role={toast.isError ? 'alert' : 'status'}
              aria-live={toast.isError ? 'assertive' : 'polite'}
              className={`pointer-events-auto rounded-lg border px-4 py-3 text-xs shadow-lg flex items-start justify-between gap-3 ${toast.isError ? 'border-red-300 bg-red-50 text-red-950' : 'border-emerald-300 bg-emerald-50 text-emerald-950'}`}
            >
              <span className="leading-relaxed break-words">{toast.message}</span>
              <button type="button" onClick={() => setToast(null)} className="font-semibold shrink-0 hover:underline">Dismiss</button>
            </div>
          </div>
        )}

        <main
          id="main-content"
          tabIndex={-1}
          className={`flex-1 max-w-[1600px] mx-auto w-full focus:outline-none pp-main-pad ${
            theme.layout === 'floating-dock' ? 'pb-24' : ''
          }`}
        >
          <ErrorBoundary scope={`${activeView.replace('-', ' ')} view`} resetKey={activeView}>
            <Suspense fallback={<ViewLoadingFallback />}>
              {activeView === 'dashboard' && (
                <DashboardView
                  workspace={workspace}
                  canOperate={canOperate}
                  onNavigate={navigateTo}
                  onRefreshWorkspace={refreshWorkspace}
                  onRunAutoDiscovery={async () => {
                    if (!(await h.ensureCredentialsConfigured('Find Devices (Auto-Discovery)', 'Network Subnets'))) return;
                    await h.runAndRefresh(async () => {
                      window.setTimeout(() => {
                        void import('./utils/activityStore.ts').then((m) => m.refreshActivitySnapshot());
                      }, 120);
                      const out = await api.runAutoDiscovery();
                      void import('./utils/activityStore.ts').then((m) => m.refreshActivitySnapshot());
                      return { msg: out.result.summary };
                    }, 'Network discovery failed');
                  }}
                  onRetryFailedDeployment={(d) => void h.handleExecuteDeployment(d.id)}
                  onSyncFeeds={h.handleSyncFeeds}
                  onSelectAsset={(a) => setSelectedAssetId(a.id)}
                  onSelectUpdate={(u) => setSelectedUpdateId(u.id)}
                  onSelectDeployment={(d) => setSelectedDeploymentId(d.id)}
                  policyConfirmed={policyConfirmed}
                  checklistDismissed={checklistDismissed}
                  onOpenSetupWizard={(step) => { setSetupWizardStep(step || 'policy'); setSetupWizardOpen(true); }}
                  onDismissChecklist={() => {
                    setChecklistDismissed(true);
                    try { localStorage.setItem(`patchpilot_setup_checklist_hidden_${workspace.tenant.id}`, '1'); } catch { /* ignore */ }
                  }}
                  viewMode={overviewViewMode}
                  onChangeViewMode={setOverviewViewMode}
                  onScanSelected={(ids) => void h.handleDiscover(ids)}
                  onOpenNocWallboard={() => setNocWallboardOpen(true)}
                />
              )}

              {activeView === 'assets' && (
                <div className="space-y-3">
                  <SectionTabs
                    ariaLabel="Assets sections"
                    active={assetsTab}
                    onChange={setAssetsTab}
                    tabs={[
                      { id: 'inventory', label: 'Inventory', count: workspace.assets.length },
                      { id: 'domain', label: 'Domain Scan' },
                      { id: 'cidr', label: 'CIDR Scan' },
                      { id: 'software', label: 'Software Catalog', count: workspace.installedSoftware.length },
                      { id: 'lifecycle', label: 'Hardware & Warranty', count: workspace.assets.length },
                    ]}
                  />
                  {assetsTab === 'software' ? (
                    <SoftwareCatalogTab workspace={workspace} onSelectAsset={(a) => setSelectedAssetId(a.id)} />
                  ) : assetsTab === 'lifecycle' ? (
                    <HardwareLifecycleTab workspace={workspace} onSelectAsset={(a) => setSelectedAssetId(a.id)} />
                  ) : assetsTab === 'inventory' ? (
                    <AssetsView
                      workspace={workspace}
                      canOperate={canOperate}
                      initialFilters={viewFilterHint}
                      onClearInitialFilters={() => setViewFilterHint(undefined)}
                      onSelectAsset={(a) => setSelectedAssetId(a.id)}
                      onDiscoverLocal={async () => { await h.handleDiscoverLocal('Scan complete'); }}
                      onDiscover={h.handleDiscover}
                      onCreateAsset={(payload) => h.runAndRefresh(async () => { await api.createAsset(payload); return { msg: 'Asset registered as Stale/Unscanned until manually scanned.' }; }, 'Create failed')}
                      onImportCsv={(rows) => h.runAndRefresh(async () => ({ msg: `Imported ${(await api.importAssetsCsv(rows)).importedCount} asset(s) via CSV.` }), 'CSV import failed')}
                      onBulkUpdateAssets={(payload) =>
                        h.runAndRefresh(async () => {
                          const res = await api.bulkUpdateAssets(payload);
                          const skipped = res.skippedCount ?? 0;
                          return { msg: skipped > 0 ? `Updated metadata for ${res.updatedCount} asset(s); skipped ${skipped} missing asset ID(s).` : `Updated metadata for ${res.updatedCount} selected asset(s).`, err: skipped > 0 };
                        }, 'Bulk update failed')
                      }
                      onBulkDeleteAssets={(assetIds) =>
                        h.runAndRefresh(async () => {
                          const res = await api.bulkDeleteAssets(assetIds);
                          if (selectedAssetId && assetIds.includes(selectedAssetId)) setSelectedAssetId(null);
                          const skipped = res.skippedCount ?? 0;
                          return { msg: skipped > 0 ? `Removed ${res.deletedCount} asset(s); skipped ${skipped} missing asset ID(s).` : `Removed ${res.deletedCount} asset(s) from inventory.`, err: skipped > 0 };
                        }, 'Bulk delete failed')
                      }
                      onAutoGroupAssets={(payload) =>
                        h.runAndRefresh(async () => {
                          const res = await api.autoGroupAssets(payload);
                          const issues = [res.skippedCount > 0 ? `${res.skippedCount} skipped` : '', res.conflictCount > 0 ? `${res.conflictCount} conflict(s)` : ''].filter(Boolean);
                          return { msg: issues.length > 0 ? `Auto-grouped ${res.updatedCount} asset(s) into ${res.groupCount} group(s) via ${payload.strategyLabel} (${issues.join(', ')}).` : `Auto-grouped ${res.updatedCount} asset(s) into ${res.groupCount} group(s) via ${payload.strategyLabel}.`, err: issues.length > 0 };
                        }, 'Auto-grouping failed', true)
                      }
                      onSaveFilter={async (view, name, criteria) => {
                        await api.saveFilter(view, name, criteria);
                        await refreshWorkspace();
                        notify(`Saved filter "${name}".`);
                      }}
                      onRefreshWorkspace={refreshWorkspace}
                      onNotify={notify}
                    />
                  ) : (
                    <DomainScanView
                      key={assetsTab}
                      kind={assetsTab === 'cidr' ? 'subnet' : 'ad'}
                      canOperate={canOperate}
                      initialProfiles={workspace.discoveryProfiles || []}
                      credentialRefs={workspace.credentialRefs || []}
                      settings={workspace.settings}
                      onImported={refreshWorkspace}
                      onRefreshWorkspace={refreshWorkspace}
                      onNotify={notify}
                      onOpenAssets={() => setAssetsTab('inventory')}
                      onSwitchToCidr={() => setAssetsTab('cidr')}
                      onPromptAddCredentials={(title, target) => h.ensureCredentialsConfigured(title, target)}
                    />
                  )}
                </div>
              )}

              {activeView === 'updates' && (
                <UpdatesView
                  workspace={workspace}
                  canOperate={canOperate}
                  isAdmin={isAdmin}
                  initialTab={updatesInitialTab}
                  canManageExclusions={canManageExclusions}
                  canRevokeExclusions={canApprove}
                  onSelectAsset={(a) => setSelectedAssetId(a.id)}
                  onOpenExclude={(assetId, updateId) => setExcludeTarget({ assetId, updateId })}
                  onRevokeExclusion={(excId) => h.runAndRefresh(async () => { await api.revokeExclusion(excId); return { msg: 'Exclusion revoked and returned to Pending.' }; }, 'Revoke failed')}
                  onApproveExclusion={(excId) => h.runAndRefresh(async () => { await api.approveExclusion(excId); return { msg: 'Exclusion approved and now active.' }; }, 'Approve failed')}
                  onRejectExclusion={(excId) => h.runAndRefresh(async () => { await api.rejectExclusion(excId); return { msg: 'Exclusion rejected.' }; }, 'Reject failed')}
                  onSelectUpdate={(u) => setSelectedUpdateId(u.id)}
                  onScheduleDeployment={(updateId) => { setSchedulePreselectedUpdateId(updateId); setActiveView('deployments'); }}
                  onSyncFeeds={h.handleSyncFeeds}
                  onImportUpdate={(payload) => h.runAndRefresh(async () => { await api.importUpdateMetadata(payload); return { msg: 'Imported advisory into live update catalog.' }; }, 'Import failed')}
                  onSavePatchRepoConfig={async (payload) => {
                    const res = await api.updatePatchRepoConfig(payload);
                    await refreshWorkspace();
                    notify(`${res.settings.patchRepoMode === 'shared' ? 'Shared folder' : 'Central repository'} saved & verified at ${res.resolvedPatchRepoPath} (${res.scannedCount} file(s), ${res.matchedCount} linked).`);
                  }}
                  onScanPatchRepo={async () => {
                    if (!(await h.ensureCredentialsConfigured('Scan Patch Repository', 'Local Patch Storage'))) return;
                    await h.runAndRefresh(async () => {
                      const res = await api.scanPatchRepo();
                      return { msg: `Scanned ${res.repoPath}: ${res.scannedCount} staged file(s), ${res.matchedCount} matched to updates.` };
                    }, 'Repository scan failed');
                  }}
                  onCollectRequiredPatches={handleCollectRequiredPatchesWithConfirm}
                  onStagePatchFile={async (payload) => {
                    if (!(await h.ensureCredentialsConfigured('Stage Patch File', payload.filename))) return;
                    const res = await api.stagePatchFile(payload);
                    await refreshWorkspace();
                    notify(`Staged ${res.staged.filename} (SHA-256 ${res.staged.sha256.slice(0, 12)}…).`);
                  }}
                  onCollectPatchFromUrl={handleCollectPatchFromUrlWithConfirm}
                  onDeleteStagedPatch={(id) => h.runAndRefresh(async () => { await api.deleteStagedPatch(id); return { msg: 'Removed staged patch file from local repository.' }; }, 'Delete failed')}
                  onUninstallPatches={(patches, reason) => h.handleUninstallPatches(patches, reason)}
                  onRollbackDeployment={(id) => h.handleRollbackDeployment(id)}
                  onNotify={notify}
                />
              )}

              {activeView === 'deployments' && (
                <div className="space-y-3">
                  <DeploymentsView
                    workspace={workspace}
                    canOperate={canOperate}
                    preselectedUpdateId={schedulePreselectedUpdateId}
                    onSelectDeployment={(d) => setSelectedDeploymentId(d.id)}
                    onRetryFailedDeployment={(d) => void h.handleExecuteDeployment(d.id)}
                    onCollectRequiredPatches={handleCollectRequiredPatchesWithConfirm}
                    onRefresh={refreshWorkspace}
                    onNotify={notify}
                    onCreateDeployment={(payload) =>
                      h.runAndRefresh(async () => {
                        const res = await api.createDeployment(payload);
                        setSchedulePreselectedUpdateId(null);
                        return { msg: `Deployment "${res.deployment.name}" queued and ready to execute.` };
                      }, 'Schedule failed')
                    }
                  />
                </div>
              )}

              {activeView === 'logs-audit' && (
                <LogsAuditView
                  workspace={workspace}
                  isAdmin={isAdmin}
                  initialTab={logsAuditTab}
                  onRefreshWorkspace={refreshWorkspace}
                  onNotify={notify}
                  onExportCsv={(reportType, filters) =>
                    h.runAndRefresh(async () => {
                      const res = await api.exportReportCsv(reportType, filters);
                      downloadBlob(new Blob([res.csv], { type: 'text/csv;charset=utf-8;' }), res.filename);
                      return { msg: `Exported ${res.rowCount} row(s) to ${res.filename} (audit logged).` };
                    }, 'Export failed')
                  }
                />
              )}

              {activeView === 'settings' && (
                <SettingsView
                  workspace={workspace}
                  isAdmin={isAdmin}
                  canOperate={canOperate}
                  initialTab={settingsTab}
                  onNotify={notify}
                  onRefreshWorkspace={refreshWorkspace}
                  onGoToPatchStorage={() => setActiveView('updates')}
                  onRegisterConnector={async (payload) => {
                    const res = await api.registerConnector(payload);
                    await refreshWorkspace();
                    notify(`Registered connector ${res.connector.name} with short-lived token.`);
                    return res;
                  }}
                  onRotateToken={async (connId) => {
                    const res = await api.rotateConnectorToken(connId);
                    await refreshWorkspace();
                    notify(`Rotated short-lived token for ${connId} (previous token revoked).`);
                    return res;
                  }}
                  onDeleteConnector={(connId) => h.runAndRefresh(async () => { await api.deleteConnector(connId); return { msg: `Removed connector ${connId} and revoked its token.` }; }, 'Failed to remove connector')}
                  onCaptureBackups={async (assetIds) => {
                    if (!(await h.ensureCredentialsConfigured('Capture Configuration Backup', `${assetIds.length} device(s)`))) return;
                    await h.runAndRefresh(async () => {
                      const res = await api.captureBackups(assetIds);
                      return {
                        msg: res.errors.length > 0 ? `Captured ${res.created.length} backup(s); ${res.errors.length} unreachable/failed (${res.errors[0]}).` : `Captured ${res.created.length} verified configuration backup(s).`,
                        err: res.created.length === 0 && res.errors.length > 0,
                      };
                    }, 'Backup failed');
                  }}
                  onUpdateSettings={(patch) => h.runAndRefresh(async () => { await api.updateSettings(patch); return { msg: 'Governance policy updated.' }; }, 'Update failed')}
                  onClearAll={h.handleClearAll}
                />
              )}
            </Suspense>
          </ErrorBoundary>
        </main>
        </div>
      </div>

      {selectedAsset && (
        <Suspense fallback={null}>
          <AssetDetailDrawer
            asset={selectedAsset}
            workspace={workspace}
            canOperate={canOperate}
            onClose={() => setSelectedAssetId(null)}
            onDiscoverOne={h.handleDiscoverOne}
            onCaptureBackup={async (assetId) => {
              if (!(await h.ensureCredentialsConfigured('Capture Configuration Backup', assetId))) return;
              await h.runAndRefresh(async () => {
                const res = await api.captureBackups([assetId]);
                return { msg: res.created.length > 0 ? 'Configuration backup captured and SHA-256 verified.' : res.errors[0] || 'Backup failed', err: res.created.length === 0 };
              }, 'Backup capture failed');
            }}
            onUpdateAsset={(assetId, patch) => h.runAndRefresh(async () => { await api.updateAssetMetadata(assetId, patch); return { msg: 'Asset grouping & metadata updated.' }; }, 'Asset update failed')}
            onOpenExclude={(assetId, updateId) => setExcludeTarget({ assetId, updateId })}
            onSelectUpdate={(u) => { setSelectedAssetId(null); setSelectedUpdateId(u.id); }}
            onPreCheckExistingFiles={async () => {
              if (!(await h.ensureCredentialsConfigured('Check Existing Patch Files', 'Local Patch Storage'))) return workspace.stagedPatches ?? [];
              const res = await api.scanPatchRepo();
              await refreshWorkspace();
              return res.stagedPatches;
            }}
            onCollectRequiredPatches={handleCollectRequiredPatchesWithConfirm}
            onScheduleDeployment={(updateId) => { setSelectedAssetId(null); setSchedulePreselectedUpdateId(updateId); setActiveView('deployments'); }}
            onRunRestorePoint={(assetId, suspendBitlocker) => h.handleCreateRestorePoint(assetId, suspendBitlocker)}
            onUninstallSoftware={(assetId, items, reason) =>
              h.runUninstallBatch({
                kind: 'software',
                title: items.length === 1 ? `Remove ${items[0].name}` : `Remove ${items.length} packages`,
                items: items.map((sw) => ({ packageName: sw.name, targetAssetIds: [assetId], sourceCategory: sw.sourceCategory })),
                targetAssetIds: [assetId],
                reason,
              })
            }
            onUninstallPatches={(assetId, patches, reason) => h.handleUninstallPatches(patches, reason, [assetId])}
            onRollbackDeployment={(id) => h.handleRollbackDeployment(id)}
            onInstallMsi={async (assetId, payload) => {
              const targetAsset = workspace.assets.find((a) => a.id === assetId);
              const needsFirstCred = !hasUsableCredentials && !credentialsReadyRef.current;
              const choice = await promptForActionCredentials({
                actionLabel: 'Install Software',
                title: `Install ${payload.packageName || payload.filename}`,
                targetLabel: targetAsset?.hostname || assetId,
                detail: needsFirstCred
                  ? 'No credentials are saved yet. Enter a login below to continue — saving it to the vault unlocks future scans and tasks automatically.'
                  : undefined,
                summaryLines: [
                  `Installs ${payload.packageName || payload.filename} silently on ${targetAsset?.hostname || 'selected device'}`,
                  'Verifies installation after running',
                  'Action is recorded in the audit log',
                ],
                preferredCredentialRefId: targetAsset?.credentialRefId || null,
                allowDefaultSession: false,
                defaultSaveToVault: needsFirstCred,
                confirmLabel: 'Authorize & Install',
                tone: 'primary',
              });
              if (!choice) return { ok: false, verified: false, status: 'failed' as const, message: '', commandExecuted: '', logs: [], cancelled: true };
              const credsPayload = await h.resolveActionCredPayload(choice, [assetId]);
              return api.installAssetMsi(assetId, { ...payload, ...credsPayload });
            }}
            onNotify={(msg, err) => notify(msg, err)}
          />
        </Suspense>
      )}

      {selectedUpdate && (
        <Suspense fallback={null}>
          <UpdateDetailDrawer
            update={selectedUpdate}
            workspace={workspace}
            canOperate={canOperate}
            onClose={() => setSelectedUpdateId(null)}
            onScheduleDeployment={(updateId) => { setSelectedUpdateId(null); setSchedulePreselectedUpdateId(updateId); setActiveView('deployments'); }}
          />
        </Suspense>
      )}

      {selectedDeployment && (
        <Suspense fallback={null}>
          <DeploymentDetailDrawer
            deployment={selectedDeployment}
            workspace={workspace}
            canOperate={canOperate}
            onClose={() => setSelectedDeploymentId(null)}
            onExecute={(depId, options) => h.handleExecuteDeployment(depId, options)}
            onRebootVerify={async (depId) => {
              if (!(await h.ensureCredentialsConfigured('Verify Rebooted Deployment', depId))) return;
              await h.runAndRefresh(async () => ({ msg: `Post-reboot verification finished (${(await api.verifyRebootedDeployment(depId)).verifiedCount} target(s) verified).` }), 'Reboot verification failed');
            }}
            onRebootOrchestrate={(depId, options) => h.handleRebootOrchestrate(depId, options)}
            onRollback={(depId, reason, options) => h.handleRollbackDeployment(depId, reason, options)}
            onCancel={(depId) => h.runAndRefresh(async () => { await api.cancelDeployment(depId); return { msg: 'Pending deployment cancelled without marking targets compliant.' }; }, 'Cancel failed')}
            onRefresh={refreshWorkspace}
            onNotify={notify}
          />
        </Suspense>
      )}

      {alertsOpen && (
        <Suspense fallback={null}>
          <AlertsDrawer
            open={alertsOpen}
            alerts={workspace.alerts}
            unackedAlertsCount={unackedAlertsCount}
            onClose={() => setAlertsOpen(false)}
            onNavigate={navigateTo}
            onSelectDeploymentId={setSelectedDeploymentId}
            onSelectUpdateId={setSelectedUpdateId}
            onAcknowledgeAlert={(alertId) => h.runAndRefresh(async () => { await api.acknowledgeAlert(alertId); return { msg: 'Alert acknowledged and recorded in audit log.' }; }, 'Acknowledge failed')}
          />
        </Suspense>
      )}

      {excludeTarget && (
        <Suspense fallback={null}>
          <ExcludeAssetModal
            target={excludeTarget}
            onClose={() => setExcludeTarget(null)}
            onSubmit={(payload) => h.runAndRefresh(async () => { const res = await api.createExclusion(payload); setExcludeTarget(null); return { msg: res.autoApproved ? 'Exclusion auto-approved (sole active admin) and audit logged.' : 'Exclusion submitted for peer approval and audit logged.' }; }, 'Exclusion failed')}
          />
        </Suspense>
      )}

      {tutorialModalOpen && (
        <div role="dialog" aria-modal="true" aria-label="Patch Management Workflow Guide" onClick={(e) => { if (e.target === e.currentTarget) setTutorialModalOpen(false); }} className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 backdrop-blur-sm p-2 sm:p-4">
          <div className="w-full max-w-5xl max-h-[95vh] max-h-[95dvh] sm:max-h-[90dvh] bg-white rounded-lg sm:rounded-xl shadow-2xl border border-slate-200 overflow-hidden flex flex-col">
            <div className="overflow-y-auto flex-1 p-3 sm:p-4">
              <Suspense fallback={<ViewLoadingFallback />}>
                <TutorialView workspace={workspace} onNavigate={(v, hint) => { setTutorialModalOpen(false); navigateTo(v, hint); }} onClose={() => setTutorialModalOpen(false)} />
              </Suspense>
            </div>
          </div>
        </div>
      )}

      {setupWizardOpen && (
        <Suspense fallback={null}>
          <SetupWizardModal
            workspace={workspace}
            isAdmin={isAdmin}
            canOperate={canOperate}
            initialStep={setupWizardStep}
            policyConfirmed={policyConfirmed}
            runOnStartup={wizardRunOnStartup}
            onToggleRunOnStartup={(enabled) => {
              setWizardRunOnStartup(enabled);
              try {
                localStorage.setItem(`patchpilot_setup_startup_${workspace.tenant.id}`, enabled ? '1' : '0');
              } catch { /* ignore */ }
            }}
            onPolicyConfirmed={() => {
              setPolicyConfirmed(true);
              try { localStorage.setItem(`patchpilot_setup_policy_${workspace.tenant.id}`, '1'); } catch { /* ignore */ }
            }}
            onClose={() => {
              setSetupWizardOpen(false);
            }}
            onFinish={() => {
              setSetupWizardOpen(false);
              setPolicyConfirmed(true);
              try {
                localStorage.setItem(`patchpilot_setup_policy_${workspace.tenant.id}`, '1');
              } catch { /* ignore */ }
              navigateTo('assets');
              notify('Startup setup complete. Your workspace is ready for patch operations.');
            }}
            onRefreshWorkspace={refreshWorkspace}
            onNavigate={navigateTo}
            onNotify={notify}
            onPromptAddCredentials={(title, target) => h.ensureCredentialsConfigured(title, target)}
          />
        </Suspense>
      )}

      {credPrompt && (
        <Suspense fallback={null}>
          <ActionCredentialModal
            request={credPrompt.request}
            credentialRefs={workspace.credentialRefs}
            isAdmin={isAdmin}
            onResolve={resolveCredPrompt}
          />
        </Suspense>
      )}

      {downloadConfirm && (
        <Suspense fallback={null}>
          <ConfirmDownloadModal
            request={downloadConfirm.request}
            onResolve={resolveDownloadConfirm}
            onChangeLocation={() => {
              setSelectedAssetId(null);
              setActiveView('updates');
              setUpdatesInitialTab('repo');
              notify('Click "Change Folder" under Patch Storage to choose a different download directory.');
            }}
          />
        </Suspense>
      )}

      {globalSearchOpen && (
        <Suspense fallback={null}>
          <GlobalSearchModal
            open={globalSearchOpen}
            workspace={workspace}
            onClose={() => setGlobalSearchOpen(false)}
            onNavigate={navigateTo}
            onSelectAsset={(a) => setSelectedAssetId(a.id)}
            onSelectUpdate={(u) => setSelectedUpdateId(u.id)}
            onSelectDeployment={(d) => setSelectedDeploymentId(d.id)}
            onSyncFeeds={() => void h.handleSyncFeeds()}
            onSwitchViewMode={setOverviewViewMode}
          />
        </Suspense>
      )}

      {nocWallboardOpen && (
        <Suspense fallback={null}>
          <NocWallboardView
            workspace={workspace}
            onRefreshWorkspace={refreshWorkspace}
            onClose={() => setNocWallboardOpen(false)}
            onSelectAsset={(a) => setSelectedAssetId(a.id)}
            onSelectUpdate={(u) => setSelectedUpdateId(u.id)}
            onSelectDeployment={(d) => setSelectedDeploymentId(d.id)}
          />
        </Suspense>
      )}

      {theme.layout === 'floating-dock' && (
        <FloatingDock
          activeView={activeView}
          failedDeploymentsCount={workspace.summary.failedDeployments.length}
          onNavigate={navigateTo}
          onOpenAppearance={openAppearanceSettings}
        />
      )}
    </div>
  );
}
