import {
  Activity,
  Bell,
  Cable,
  Check,
  CheckSquare,
  ExternalLink,
  FileBarChart2,
  GitBranch,
  HardDrive,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  PackageCheck,
  Settings,
  X,
} from 'lucide-react';
import React, { useCallback, useEffect, useState } from 'react';
import type {
  Asset,
  AuthStatusResponse,
  Deployment,
  TenantRecord,
  UpdateItem,
  UserAccount,
} from '../shared/types.ts';
import type { FleetInstalledPatchGroup, UninstallBatchOutcome } from '../shared/uninstall.ts';
import {
  api,
  setMemorySessionToken,
  setOnUnauthorized,
  type WorkspacePayload,
} from './api.ts';
import { ApprovalsView, MaintenanceView } from './components/ApprovalsMaintenanceViews.tsx';
import { AssetsView } from './components/AssetsView.tsx';
import { AuditLogView } from './components/AuditLogView.tsx';
import { AuthGate } from './components/AuthGate.tsx';
import { ComplianceView } from './components/ComplianceView.tsx';
import { ConnectorsView } from './components/ConnectorsView.tsx';
import { CredentialsView } from './components/CredentialsView.tsx';
import { DashboardView, type NavView } from './components/DashboardView.tsx';
import { DeploymentsView } from './components/DeploymentsView.tsx';
import {
  AssetDetailDrawer,
  DeploymentDetailDrawer,
  UpdateDetailDrawer,
} from './components/DetailDrawers.tsx';
import { DomainScanView } from './components/DomainScanView.tsx';
import { ErrorBoundary } from './components/ErrorBoundary.tsx';
import { ReportsView } from './components/ReportsView.tsx';
import { SettingsView } from './components/SettingsView.tsx';
import { SoftwareCatalogTab } from './components/SoftwareCatalogTab.tsx';
import { formatShortDate, StatusBadge } from './components/StatusBadge.tsx';
import { UninstallSoftwareView } from './components/UninstallSoftwareView.tsx';
import { UpdatesView } from './components/UpdatesView.tsx';
import { SectionTabs } from './components/ui/SectionTabs.tsx';

type PrimaryView =
  | 'dashboard'
  | 'assets'
  | 'updates'
  | 'compliance'
  | 'deployments'
  | 'reports'
  | 'connectors'
  | 'credentials'
  | 'settings';

const PRIMARY_NAV: Array<{
  id: PrimaryView;
  label: string;
  Icon: React.ComponentType<{ className?: string }>;
  group: 'core' | 'system';
}> = [
  { id: 'dashboard', label: 'Overview', Icon: LayoutDashboard, group: 'core' },
  { id: 'assets', label: 'Assets', Icon: HardDrive, group: 'core' },
  { id: 'updates', label: 'Updates', Icon: PackageCheck, group: 'core' },
  { id: 'compliance', label: 'Compliance', Icon: CheckSquare, group: 'core' },
  { id: 'deployments', label: 'Deployments', Icon: GitBranch, group: 'core' },
  { id: 'reports', label: 'Reports', Icon: FileBarChart2, group: 'system' },
  { id: 'connectors', label: 'Connectors', Icon: Cable, group: 'system' },
  { id: 'credentials', label: 'Credentials', Icon: KeyRound, group: 'system' },
  { id: 'settings', label: 'Settings', Icon: Settings, group: 'system' },
];

export default function App() {
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [workspace, setWorkspace] = useState<WorkspacePayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [activeView, setActiveView] = useState<PrimaryView>('dashboard');
  const [assetsTab, setAssetsTab] = useState<'inventory' | 'software' | 'domain' | 'cidr'>('inventory');
  const [deploymentsTab, setDeploymentsTab] = useState<
    'rollouts' | 'approvals' | 'maintenance' | 'uninstalls'
  >('rollouts');
  const [reportsTab, setReportsTab] = useState<'exports' | 'audit'>('exports');
  const [viewFilterHint, setViewFilterHint] = useState<Record<string, string> | undefined>(
    undefined
  );
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [alertsOpen, setAlertsOpen] = useState(false);

  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);
  const [selectedUpdateId, setSelectedUpdateId] = useState<string | null>(null);
  const [selectedDeploymentId, setSelectedDeploymentId] = useState<string | null>(null);
  const [schedulePreselectedUpdateId, setSchedulePreselectedUpdateId] = useState<string | null>(
    null
  );
  const [preselectedUninstallAssetIds, setPreselectedUninstallAssetIds] = useState<
    string[] | null
  >(null);

  // Exclude Modal state
  const [excludeTarget, setExcludeTarget] = useState<{
    assetId: string;
    updateId: string;
  } | null>(null);
  const [excludeReason, setExcludeReason] = useState('');
  const [excludeOwner, setExcludeOwner] = useState('');
  const [excludeExpires, setExcludeExpires] = useState(
    new Date(Date.now() + 30 * 86400_000).toISOString().slice(0, 10)
  );

  const [toast, setToast] = useState<{ message: string; isError: boolean } | null>(null);

  const notify = useCallback((message: string, isError = false) => {
    setToast({ message, isError });
    setTimeout(() => {
      setToast((prev) => (prev?.message === message ? null : prev));
    }, 5000);
  }, []);

  const refreshWorkspace = useCallback(async () => {
    const data = await api.getWorkspace();
    setWorkspace(data);
  }, []);

  const handleSignOut = useCallback(async () => {
    try {
      await api.logout();
    } catch {
      // Clear local session regardless
    }
    setMemorySessionToken(null);
    setWorkspace(null);
    setSelectedAssetId(null);
    setSelectedUpdateId(null);
    setSelectedDeploymentId(null);
    try {
      const status = await api.getAuthStatus();
      setAuthStatus(status);
    } catch {
      // keep existing status
    }
  }, []);

  const handleAuthenticated = useCallback(
    async (payload: { token: string; user: UserAccount; tenant: TenantRecord }) => {
      setMemorySessionToken(payload.token);
      setLoading(true);
      setError(null);
      try {
        const ws = await api.getWorkspace();
        setWorkspace(ws);
        setActiveView('dashboard');
        notify(`Signed in to ${payload.tenant.name} as ${payload.user.name} (${payload.user.role}).`);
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
      setWorkspace(null);
      setSelectedAssetId(null);
      setSelectedUpdateId(null);
      setSelectedDeploymentId(null);
      api.getAuthStatus().then(setAuthStatus).catch(() => {});
      notify('Session expired or revoked. Please sign in again.', true);
    });
    return () => setOnUnauthorized(null);
  }, [notify]);

  useEffect(() => {
    let mounted = true;
    async function bootstrap() {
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
        if (mounted) {
          setError(err instanceof Error ? err.message : 'Failed to initialize PatchPilot');
        }
      } finally {
        if (mounted) setLoading(false);
      }
    }
    bootstrap();
    return () => {
      mounted = false;
    };
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (excludeTarget) {
        setExcludeTarget(null);
      } else if (alertsOpen) {
        setAlertsOpen(false);
      } else if (selectedDeploymentId) {
        setSelectedDeploymentId(null);
      } else if (selectedUpdateId) {
        setSelectedUpdateId(null);
      } else if (selectedAssetId) {
        setSelectedAssetId(null);
      } else if (mobileNavOpen) {
        setMobileNavOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [
    excludeTarget,
    alertsOpen,
    selectedDeploymentId,
    selectedUpdateId,
    selectedAssetId,
    mobileNavOpen,
  ]);

  if (loading) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center p-6">
        <div className="rounded-lg border border-slate-200 bg-white p-6 w-full max-w-md space-y-3">
          <div className="text-sm font-semibold text-slate-900">Loading PatchPilot Console</div>
          <div className="h-2.5 bg-slate-100 rounded w-3/4" />
          <div className="h-2.5 bg-slate-100 rounded w-1/2" />
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center p-6">
        <div className="rounded-lg border border-red-200 bg-white p-6 max-w-md space-y-2 text-sm">
          <div className="font-semibold text-red-800">Unable to load PatchPilot</div>
          <p className="text-slate-600">{error}</p>
        </div>
      </div>
    );
  }

  if (!workspace) {
    return (
      <AuthGate
        status={
          authStatus || {
            needsBootstrap: false,
            envAdminPasscodeSet: false,
            allowSelfSignup: true,
            tenantCount: 1,
          }
        }
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  const role = workspace.currentUser.role;
  const isAdmin = role === 'Administrator';
  const canOperate = role === 'Administrator' || role === 'Operator';
  const canApprove = role === 'Administrator' || role === 'Approver';
  const canManageExclusions =
    role === 'Administrator' || role === 'Operator' || role === 'Approver';

  const selectedAsset: Asset | null = selectedAssetId
    ? workspace.assets.find((a) => a.id === selectedAssetId) ?? null
    : null;
  const selectedUpdate: UpdateItem | null = selectedUpdateId
    ? workspace.updates.find((u) => u.id === selectedUpdateId) ?? null
    : null;
  const selectedDeployment: Deployment | null = selectedDeploymentId
    ? workspace.deployments.find((d) => d.id === selectedDeploymentId) ?? null
    : null;

  const navigateTo = (view: NavView, filterHint?: Record<string, string>) => {
    setViewFilterHint(filterHint);
    if (view === 'domain-scan') {
      setActiveView('assets');
      setAssetsTab(filterHint?.tab === 'cidr' ? 'cidr' : 'domain');
    } else if (view === 'approvals') {
      setActiveView('deployments');
      setDeploymentsTab('approvals');
    } else if (view === 'maintenance') {
      setActiveView('deployments');
      setDeploymentsTab('maintenance');
    } else if (view === 'audit') {
      setActiveView('reports');
      setReportsTab('audit');
    } else {
      if (view === 'assets') setAssetsTab('inventory');
      if (view === 'deployments') setDeploymentsTab('rollouts');
      if (view === 'reports') setReportsTab('exports');
      setActiveView(view as PrimaryView);
    }
    setMobileNavOpen(false);
  };

  const readOnlyMode = Boolean(workspace.settings.readOnlyMode);
  const visibleNavItems = PRIMARY_NAV;
  const effectiveView: PrimaryView = activeView;

  const handleEnableManagedMode = async () => {
    await api.updateSettings({ readOnlyMode: false });
    await refreshWorkspace();
    notify('Managed Mode enabled — patch and software uninstalls are now active.');
  };

  const describeUninstallJobOutcome = (job: {
    packageName: string;
    status: string;
    targets: Array<{ error: string | null; adapterUsed: string }>;
  }) => {
    const firstErr = job.targets.find((t) => t.error)?.error;
    if (job.status === 'Completed') {
      return {
        message: `Uninstalled "${job.packageName}" and verified removal.`,
        isError: false,
      };
    }
    if (job.status === 'Pending Approval') {
      return {
        message: `Uninstall request for "${job.packageName}" submitted for Administrator approval.`,
        isError: false,
      };
    }
    if (job.status === 'Running') {
      return {
        message: `Queued uninstall of "${job.packageName}" to On-Premises Connector — will execute on next agent check-in.`,
        isError: false,
      };
    }
    if (job.status === 'Failed' || job.status === 'Partially Completed') {
      return {
        message: firstErr
          ? `Uninstall "${job.packageName}" ${job.status.toLowerCase()}: ${firstErr}`
          : `Uninstall job for "${job.packageName}" finished as ${job.status}.`,
        isError: job.status === 'Failed',
      };
    }
    return {
      message: `Uninstall job for "${job.packageName}" is ${job.status}.`,
      isError: false,
    };
  };

  const handleUninstallPatches = async (
    patches: FleetInstalledPatchGroup[],
    reason: string,
    targetAssetIdsOverride?: string[]
  ): Promise<UninstallBatchOutcome> => {
    try {
      let completedCount = 0;
      let runningCount = 0;
      let pendingApprovalCount = 0;
      let failedCount = 0;
      let firstError: string | null = null;
      const failedPackageNames: string[] = [];
      let lastJob: Awaited<ReturnType<typeof api.createUninstallJob>>['uninstallJob'] | null = null;
      for (const patch of patches) {
        const res = await api.createUninstallJob({
          packageName: patch.uninstallPackageName,
          targetAssetIds: targetAssetIdsOverride || patch.assetIds,
          sourceCategory: patch.sourceCategory,
          reason,
          executeNow: true,
        });
        lastJob = res.uninstallJob;
        const jobErr = lastJob.targets.find((t) => t.error)?.error ?? null;
        if (!firstError && jobErr) firstError = jobErr;
        if (lastJob.status === 'Completed') completedCount++;
        else if (lastJob.status === 'Running') runningCount++;
        else if (lastJob.status === 'Pending Approval') pendingApprovalCount++;
        else if (lastJob.status === 'Failed' || lastJob.status === 'Partially Completed') {
          failedCount++;
          failedPackageNames.push(patch.uninstallPackageName);
        }
      }
      await refreshWorkspace();
      if (patches.length === 1 && lastJob) {
        const outcome = describeUninstallJobOutcome(lastJob);
        notify(outcome.message, outcome.isError);
      } else {
        notify(
          `Processed ${patches.length} patch uninstall job(s): ${completedCount} removed, ${runningCount} queued to connector, ${pendingApprovalCount} pending approval, ${failedCount} failed.${firstError ? ` (${firstError})` : ''}`,
          failedCount > 0 && completedCount === 0 && runningCount === 0 && pendingApprovalCount === 0
        );
      }
      return {
        completedCount,
        runningCount,
        pendingApprovalCount,
        failedCount,
        firstError,
        failedPackageNames,
      };
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Patch uninstall failed', true);
      throw err;
    }
  };

  const handleRollbackDeployment = async (deploymentId: string) => {
    try {
      const res = await api.rollbackDeployment(
        deploymentId,
        'Rollback initiated from Installed Patches & Updates'
      );
      await refreshWorkspace();
      notify(`Rollback recorded across ${res.rolledBackCount} target(s) (audit logged).`);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Rollback failed', true);
    }
  };

  const coreNav = visibleNavItems.filter((n) => n.group === 'core');
  const systemNav = visibleNavItems.filter((n) => n.group === 'system');

  const activeNavTitle =
    visibleNavItems.find((n) => n.id === effectiveView)?.label || 'Overview';
  const unackedAlertsCount = workspace.alerts.filter((a) => !a.acknowledged).length;

  const renderNavItem = (item: (typeof PRIMARY_NAV)[number]) => {
    const isActive = effectiveView === item.id;
    const badgeCount =
      item.id === 'deployments'
        ? workspace.summary.pendingApprovalsCount + workspace.summary.failedDeployments.length
        : 0;
    return (
      <button
        key={item.id}
        type="button"
        onClick={() => navigateTo(item.id)}
        className={`w-full flex items-center justify-between px-3 py-2 rounded-md text-sm font-medium transition-colors whitespace-nowrap ${
          isActive
            ? 'bg-slate-100 text-slate-900'
            : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
        }`}
      >
        <span className="flex items-center gap-2.5">
          <item.Icon
            className={`w-4 h-4 shrink-0 ${isActive ? 'text-blue-700' : 'text-slate-400'}`}
          />
          <span>{item.label}</span>
        </span>
        {badgeCount > 0 && (
          <span
            className={`font-mono text-[11px] tabular-nums ${
              workspace.summary.failedDeployments.length > 0
                ? 'text-red-700 font-semibold'
                : 'text-blue-700 font-medium'
            }`}
          >
            {badgeCount}
          </span>
        )}
      </button>
    );
  };

  return (
    <div className="min-h-screen bg-[#f7f8fa] text-slate-900 flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileNavOpen && (
        <div
          onClick={() => setMobileNavOpen(false)}
          className="fixed inset-0 z-40 bg-slate-900/35 lg:hidden"
        />
      )}

      {/* Left Sidebar Navigation */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 w-56 bg-white border-r border-slate-200 flex flex-col transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-14 px-4 flex items-center justify-between shrink-0">
          <button
            type="button"
            onClick={() => navigateTo('dashboard')}
            className="flex items-center gap-2 text-left whitespace-nowrap shrink-0"
          >
            <Activity className="w-4.5 h-4.5 text-blue-700" />
            <span className="font-display text-base font-bold tracking-tight text-slate-900">
              PatchPilot
            </span>
          </button>
          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            aria-label="Close navigation"
            className="lg:hidden p-1.5 rounded text-slate-500 hover:bg-slate-100"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-2 space-y-6">
          <div className="space-y-0.5">{coreNav.map(renderNavItem)}</div>
          <div className="space-y-0.5 pt-4 border-t border-slate-100">
            {systemNav.map(renderNavItem)}
          </div>
        </nav>

        <div className="px-4 py-3 border-t border-slate-100 text-xs text-slate-500 space-y-0.5">
          <div className="font-medium text-slate-800 truncate">{workspace.tenant.name}</div>
          <div className="tabular-nums text-[11px] text-slate-400">
            {workspace.usage.usedAssets}/{workspace.usage.assetQuota} assets ·{' '}
            {workspace.usage.planTier}
          </div>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Minimalist Top Bar */}
        <header className="sticky top-0 z-30 h-14 bg-white/95 backdrop-blur-sm border-b border-slate-200 px-4 lg:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 -ml-2 rounded-md text-slate-600 hover:bg-slate-100"
            >
              <Menu className="w-5 h-5" />
            </button>
            <h1 className="font-display text-sm font-semibold text-slate-900 truncate whitespace-nowrap">
              {activeNavTitle}
            </h1>
            {readOnlyMode && (
              <span className="hidden sm:inline text-xs text-slate-400 whitespace-nowrap shrink-0">
                Read-only
              </span>
            )}
          </div>

          <div className="flex items-center gap-4 shrink-0">
            <button
              type="button"
              onClick={() => setAlertsOpen(true)}
              aria-label="Open operational alerts"
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md text-slate-600 hover:text-slate-900 hover:bg-slate-100 whitespace-nowrap shrink-0 transition-colors"
            >
              <Bell className="w-4 h-4 shrink-0" />
              <span className="hidden sm:inline">Alerts</span>
              {unackedAlertsCount > 0 && (
                <span className="font-mono text-[11px] font-semibold text-red-700 tabular-nums">
                  {unackedAlertsCount}
                </span>
              )}
            </button>

            <div className="hidden md:block text-right leading-tight">
              <div className="text-xs font-medium text-slate-900">{workspace.currentUser.name}</div>
              <div className="text-[11px] text-slate-400">{workspace.currentUser.role}</div>
            </div>

            {!authStatus?.authDisabled && (
              <button
                type="button"
                onClick={handleSignOut}
                aria-label="Sign out"
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md border border-slate-200 bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
              >
                <LogOut className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                <span className="hidden sm:inline">Sign out</span>
              </button>
            )}
          </div>
        </header>

        {/* Toast Notification (always floats above drawers and modals) */}
        {toast && (
          <div className="fixed top-4 right-4 z-[70] w-full max-w-lg px-4 pointer-events-none no-print">
            <div
              role="status"
              className={`pointer-events-auto rounded-lg border px-4 py-3 text-xs shadow-lg flex items-start justify-between gap-3 ${
                toast.isError
                  ? 'border-red-300 bg-red-50 text-red-950'
                  : 'border-emerald-300 bg-emerald-50 text-emerald-950'
              }`}
            >
              <span className="leading-relaxed break-words">{toast.message}</span>
              <button
                type="button"
                onClick={() => setToast(null)}
                className="font-semibold shrink-0 hover:underline"
              >
                Dismiss
              </button>
            </div>
          </div>
        )}

        {/* Active View Viewport */}
        <main className="flex-1 p-4 lg:p-6 max-w-[1440px] w-full mx-auto">
          <ErrorBoundary scope={`${effectiveView.replace('-', ' ')} view`} resetKey={effectiveView}>
          {effectiveView === 'dashboard' && (
            <DashboardView
              workspace={workspace}
              canOperate={canOperate}
              onNavigate={navigateTo}
              onRefreshWorkspace={refreshWorkspace}
              onDiscoverLocal={async () => {
                try {
                  const res = await api.discoverLocalHost();
                  await refreshWorkspace();
                  notify(
                    `Discovered local host ${res.asset.hostname} (${res.softwareCount} live packages, ${res.matchedPairs} advisory match(es)).`
                  );
                } catch (err) {
                  notify(err instanceof Error ? err.message : 'Local host discovery failed', true);
                }
              }}
              onRunAutoDiscovery={async () => {
                try {
                  const res = await api.runAutoDiscovery();
                  await refreshWorkspace();
                  notify(res.result.summary);
                } catch (err) {
                  notify(err instanceof Error ? err.message : 'Network discovery failed', true);
                }
              }}
              onSyncFeeds={async () => {
                try {
                  const res = await api.syncLiveFeeds();
                  await refreshWorkspace();
                  notify(
                    `Synced CISA KEV (${res.kevFetched}), MSRC (${res.msrcFetched}) & EPSS (${res.epssEnrichedCount} scored): +${res.importedCount} updates, ${res.ransomwareLinkedCount} ransomware-linked, ${res.matchedPairs} pairs matched.`
                  );
                } catch (err) {
                  notify(err instanceof Error ? err.message : 'Feed sync failed', true);
                }
              }}
              onSelectAsset={(a) => setSelectedAssetId(a.id)}
              onSelectUpdate={(u) => setSelectedUpdateId(u.id)}
              onSelectDeployment={(d) => setSelectedDeploymentId(d.id)}
            />
          )}

          {effectiveView === 'assets' && (
            <div className="space-y-5">
              <SectionTabs
                ariaLabel="Assets sections"
                active={assetsTab}
                onChange={setAssetsTab}
                tabs={[
                  { id: 'inventory', label: 'Inventory', count: workspace.assets.length },
                  { id: 'software', label: 'Software Catalog', count: workspace.installedSoftware.length },
                  { id: 'domain', label: 'Domain Scan' },
                  { id: 'cidr', label: 'CIDR Scan' },
                ]}
              />
              {assetsTab === 'software' ? (
                <SoftwareCatalogTab
                  workspace={workspace}
                  onSelectAsset={(a) => setSelectedAssetId(a.id)}
                />
              ) : assetsTab === 'inventory' ? (
                <AssetsView
                  workspace={workspace}
                  canOperate={canOperate}
                  initialFilters={viewFilterHint}
                  onSelectAsset={(a) => setSelectedAssetId(a.id)}
                  onDiscoverLocal={async () => {
                    try {
                      const res = await api.discoverLocalHost();
                      await refreshWorkspace();
                      notify(
                        `Read-only scan complete: ${res.asset.hostname} (${res.softwareCount} software & runtime items collected, ${res.matchedPairs} advisory match(es)).`
                      );
                    } catch (err) {
                      notify(err instanceof Error ? err.message : 'Local host scan failed', true);
                    }
                  }}
                  onDiscover={async (ids) => {
                    try {
                      const res = await api.discoverAssets(ids);
                      await refreshWorkspace();
                      const credPart =
                        res.credentialedCount && res.credentialedCount > 0
                          ? ` · ${res.credentialedCount} credentialed`
                          : '';
                      const authFailPart =
                        res.authFailedCount && res.authFailedCount > 0
                          ? `, ${res.authFailedCount} auth failure(s)`
                          : '';
                      const queuedPart =
                        res.queuedConnectorCount && res.queuedConnectorCount > 0
                          ? `, ${res.queuedConnectorCount} queued via Online connector`
                          : '';
                      const isOnlyUnreachable =
                        res.discoveredCount === 0 &&
                        res.unreachableCount > 0 &&
                        !(res.queuedConnectorCount && res.queuedConnectorCount > 0);
                      notify(
                        `Manual read-only scan complete: ${res.discoveredCount} reachable, ${res.unreachableCount} unreachable${credPart}${authFailPart}${queuedPart}.`,
                        isOnlyUnreachable || Boolean(res.authFailedCount && res.authFailedCount > 0)
                      );
                      return true;
                    } catch (err) {
                      notify(err instanceof Error ? err.message : 'Scan failed', true);
                      return false;
                    }
                  }}
                  onCreateAsset={async (payload) => {
                    try {
                      await api.createAsset(payload);
                      await refreshWorkspace();
                      notify('Asset registered as Stale/Unscanned until manually scanned.');
                    } catch (err) {
                      notify(err instanceof Error ? err.message : 'Create failed', true);
                    }
                  }}
                  onImportCsv={async (rows) => {
                    try {
                      const res = await api.importAssetsCsv(rows);
                      await refreshWorkspace();
                      notify(`Imported ${res.importedCount} asset(s) via CSV.`);
                    } catch (err) {
                      notify(err instanceof Error ? err.message : 'CSV import failed', true);
                    }
                  }}
                  onBulkUpdateAssets={async (payload) => {
                    try {
                      const res = await api.bulkUpdateAssets(payload);
                      await refreshWorkspace();
                      const skipped = res.skippedCount ?? 0;
                      notify(
                        skipped > 0
                          ? `Updated metadata for ${res.updatedCount} asset(s); skipped ${skipped} missing asset ID(s).`
                          : `Updated metadata for ${res.updatedCount} selected asset(s).`,
                        skipped > 0
                      );
                    } catch (err) {
                      notify(err instanceof Error ? err.message : 'Bulk update failed', true);
                    }
                  }}
                  onBulkDeleteAssets={async (assetIds) => {
                    try {
                      const res = await api.bulkDeleteAssets(assetIds);
                      await refreshWorkspace();
                      if (selectedAssetId && assetIds.includes(selectedAssetId)) {
                        setSelectedAssetId(null);
                      }
                      const skipped = res.skippedCount ?? 0;
                      notify(
                        skipped > 0
                          ? `Removed ${res.deletedCount} asset(s); skipped ${skipped} missing asset ID(s).`
                          : `Removed ${res.deletedCount} asset(s) from inventory.`,
                        skipped > 0
                      );
                    } catch (err) {
                      notify(err instanceof Error ? err.message : 'Bulk delete failed', true);
                    }
                  }}
                  onAutoGroupAssets={async (payload) => {
                    try {
                      const res = await api.autoGroupAssets(payload);
                      await refreshWorkspace();
                      const issues: string[] = [];
                      if (res.skippedCount > 0) issues.push(`${res.skippedCount} skipped`);
                      if (res.conflictCount > 0) issues.push(`${res.conflictCount} conflict(s)`);
                      notify(
                        issues.length > 0
                          ? `Auto-grouped ${res.updatedCount} asset(s) into ${res.groupCount} group(s) via ${payload.strategyLabel} (${issues.join(', ')}).`
                          : `Auto-grouped ${res.updatedCount} asset(s) into ${res.groupCount} group(s) via ${payload.strategyLabel}.`,
                        issues.length > 0
                      );
                    } catch (err) {
                      notify(err instanceof Error ? err.message : 'Auto-grouping failed', true);
                      throw err;
                    }
                  }}
                  onSaveFilter={async (view, name, criteria) => {
                    await api.saveFilter(view, name, criteria);
                    await refreshWorkspace();
                    notify(`Saved filter "${name}".`);
                  }}
                  onUninstallSelected={(assetIds) => {
                    setPreselectedUninstallAssetIds(assetIds);
                    setDeploymentsTab('uninstalls');
                    setActiveView('deployments');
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
                />
              )}
            </div>
          )}

          {effectiveView === 'updates' && (
            <UpdatesView
              workspace={workspace}
              canOperate={canOperate}
              isAdmin={isAdmin}
              onSelectUpdate={(u) => setSelectedUpdateId(u.id)}
              onScheduleDeployment={(updateId) => {
                setSchedulePreselectedUpdateId(updateId);
                setActiveView('deployments');
              }}
              onSyncFeeds={async () => {
                try {
                  const res = await api.syncLiveFeeds();
                  await refreshWorkspace();
                  notify(
                    `Synced CISA KEV (${res.kevFetched}), MSRC (${res.msrcFetched}) & EPSS (${res.epssEnrichedCount} scored): +${res.importedCount} updates, ${res.ransomwareLinkedCount} ransomware-linked, ${res.matchedPairs} pairs matched.`
                  );
                } catch (err) {
                  notify(err instanceof Error ? err.message : 'Feed sync failed', true);
                }
              }}
              onImportUpdate={async (payload) => {
                try {
                  await api.importUpdateMetadata(payload);
                  await refreshWorkspace();
                  notify('Imported advisory into live update catalog.');
                } catch (err) {
                  notify(err instanceof Error ? err.message : 'Import failed', true);
                }
              }}
              onSavePatchRepoConfig={async (payload) => {
                const res = await api.updatePatchRepoConfig(payload);
                await refreshWorkspace();
                notify(
                  `Central repository saved & verified at ${res.resolvedPatchRepoPath} (${res.scannedCount} file(s), ${res.matchedCount} linked).`
                );
              }}
              onScanPatchRepo={async () => {
                try {
                  const res = await api.scanPatchRepo();
                  await refreshWorkspace();
                  notify(
                    `Scanned ${res.repoPath}: ${res.scannedCount} staged file(s), ${res.matchedCount} matched to updates.`
                  );
                } catch (err) {
                  notify(err instanceof Error ? err.message : 'Repository scan failed', true);
                }
              }}
              onCollectRequiredPatches={async (updateIds) => {
                try {
                  const res = await api.collectRequiredPatches(updateIds);
                  await refreshWorkspace();
                  notify(
                    `Required patches: ${res.alreadyStagedCount} already staged, ${res.downloadedCount} downloaded, ${res.awaitingManualIds.length} awaiting manual/URL staging.`
                  );
                } catch (err) {
                  notify(err instanceof Error ? err.message : 'Patch collection failed', true);
                }
              }}
              onStagePatchFile={async (payload) => {
                const res = await api.stagePatchFile(payload);
                await refreshWorkspace();
                notify(
                  `Staged ${res.staged.filename} (SHA-256 ${res.staged.sha256.slice(0, 12)}…).`
                );
              }}
              onCollectPatchFromUrl={async (payload) => {
                const res = await api.collectPatchFromUrl(payload);
                await refreshWorkspace();
                notify(
                  `Downloaded & verified ${res.staged.filename} (SHA-256 ${res.staged.sha256.slice(0, 12)}…).`
                );
              }}
              onDeleteStagedPatch={async (id) => {
                try {
                  await api.deleteStagedPatch(id);
                  await refreshWorkspace();
                  notify('Removed staged patch file from local repository.');
                } catch (err) {
                  notify(err instanceof Error ? err.message : 'Delete failed', true);
                }
              }}
              onOpenSettings={isAdmin ? () => navigateTo('settings') : undefined}
              onEnableManagedMode={isAdmin ? handleEnableManagedMode : undefined}
              onUninstallPatches={(patches, reason) => handleUninstallPatches(patches, reason)}
              onRollbackDeployment={handleRollbackDeployment}
            />
          )}

          {effectiveView === 'compliance' && (
            <ComplianceView
              workspace={workspace}
              canManageExclusions={canManageExclusions}
              canRevokeExclusions={canApprove}
              initialFilters={viewFilterHint}
              onSelectAsset={(a) => setSelectedAssetId(a.id)}
              onSelectUpdate={(u) => setSelectedUpdateId(u.id)}
              onOpenExclude={(assetId, updateId) => setExcludeTarget({ assetId, updateId })}
              onRevokeExclusion={async (excId) => {
                try {
                  await api.revokeExclusion(excId);
                  await refreshWorkspace();
                  notify('Exclusion revoked and returned to Pending.');
                } catch (err) {
                  notify(err instanceof Error ? err.message : 'Revoke failed', true);
                }
              }}
            />
          )}

          {effectiveView === 'deployments' && (
            <div className="space-y-5">
              <SectionTabs
                ariaLabel="Deployments sections"
                active={deploymentsTab}
                onChange={setDeploymentsTab}
                tabs={[
                  { id: 'rollouts', label: 'Rollouts', count: workspace.deployments.length },
                  {
                    id: 'approvals',
                    label: 'Approvals',
                    count: workspace.summary.pendingApprovalsCount,
                  },
                  {
                    id: 'maintenance',
                    label: 'Maintenance',
                    count: workspace.maintenanceWindows.length,
                  },
                  {
                    id: 'uninstalls',
                    label: 'Uninstall Software',
                    count: (workspace.uninstallJobs ?? []).length,
                  },
                ]}
              />
              {readOnlyMode && deploymentsTab !== 'uninstalls' && (
                <div className="rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-950 flex flex-wrap items-center justify-between gap-3">
                  <span>
                    <strong>Read-Only Inventory Mode is active.</strong> Rollouts, approvals, and
                    maintenance modifications are locked until Managed Mode is enabled.
                  </span>
                  {isAdmin && (
                    <button
                      type="button"
                      onClick={() => navigateTo('settings')}
                      className="px-3 py-1.5 rounded-md bg-amber-700 text-white font-medium hover:bg-amber-800 whitespace-nowrap"
                    >
                      Open Settings to Enable
                    </button>
                  )}
                </div>
              )}
              {deploymentsTab === 'rollouts' && (
                <DeploymentsView
                  workspace={workspace}
                  canOperate={canOperate && !readOnlyMode}
                  isAdmin={isAdmin && !readOnlyMode}
                  preselectedUpdateId={schedulePreselectedUpdateId}
                  onSelectDeployment={(d) => setSelectedDeploymentId(d.id)}
                  onRefresh={refreshWorkspace}
                  onNotify={notify}
                  onCreateDeployment={async (payload) => {
                    try {
                      const res = await api.createDeployment(payload);
                      setSchedulePreselectedUpdateId(null);
                      await refreshWorkspace();
                      notify(
                        `Deployment "${res.deployment.name}" queued — awaiting ${res.approval.requiredApprovals} approval(s).`
                      );
                    } catch (err) {
                      notify(err instanceof Error ? err.message : 'Schedule failed', true);
                    }
                  }}
                />
              )}
              {deploymentsTab === 'approvals' && (
                <ApprovalsView
                  workspace={workspace}
                  isAdmin={isAdmin && !readOnlyMode}
                  canApprove={canApprove && !readOnlyMode}
                  onSelectDeployment={(d) => setSelectedDeploymentId(d.id)}
                  onDecide={async (id, decision, comment) => {
                    try {
                      const res = await api.decideApproval(id, decision, comment);
                      await refreshWorkspace();
                      notify(
                        `Approval ${res.approval.status} (${res.approval.decisions.length}/${res.approval.requiredApprovals}).`
                      );
                    } catch (err) {
                      notify(err instanceof Error ? err.message : 'Decision rejected', true);
                    }
                  }}
                />
              )}
              {deploymentsTab === 'maintenance' && (
                <MaintenanceView
                  workspace={workspace}
                  canOperate={canOperate && !readOnlyMode}
                  onCreateWindow={async (payload) => {
                    try {
                      await api.createMaintenanceWindow(payload);
                      await refreshWorkspace();
                      notify('Maintenance window created.');
                    } catch (err) {
                      notify(err instanceof Error ? err.message : 'Create window failed', true);
                    }
                  }}
                  onUpdateWindow={async (id, patch) => {
                    try {
                      await api.updateMaintenanceWindow(id, patch);
                      await refreshWorkspace();
                      notify('Maintenance window updated.');
                    } catch (err) {
                      notify(err instanceof Error ? err.message : 'Update window failed', true);
                    }
                  }}
                />
              )}
              {deploymentsTab === 'uninstalls' && (
                <UninstallSoftwareView
                  workspace={workspace}
                  canOperate={canOperate}
                  isAdmin={isAdmin}
                  readOnlyMode={readOnlyMode}
                  preselectedAssetIds={preselectedUninstallAssetIds}
                  onClearPreselectedAssets={() => setPreselectedUninstallAssetIds(null)}
                  onOpenSettings={() => navigateTo('settings')}
                  onEnableManagedMode={isAdmin ? handleEnableManagedMode : undefined}
                  onSelectUpdate={(u) => setSelectedUpdateId(u.id)}
                  onRollbackDeployment={handleRollbackDeployment}
                  onCreateUninstall={async (payload) => {
                    try {
                      const res = await api.createUninstallJob(payload);
                      await refreshWorkspace();
                      const outcome = describeUninstallJobOutcome(res.uninstallJob);
                      notify(outcome.message, outcome.isError);
                    } catch (err) {
                      notify(err instanceof Error ? err.message : 'Uninstall request failed', true);
                      throw err;
                    }
                  }}
                  onApproveUninstall={async (id) => {
                    try {
                      const res = await api.approveUninstallJob(id);
                      await refreshWorkspace();
                      const outcome = describeUninstallJobOutcome(res.uninstallJob);
                      notify(outcome.message, outcome.isError);
                    } catch (err) {
                      notify(err instanceof Error ? err.message : 'Approval failed', true);
                    }
                  }}
                  onExecuteUninstall={async (id) => {
                    try {
                      const res = await api.executeUninstallJob(id);
                      await refreshWorkspace();
                      const outcome = describeUninstallJobOutcome(res.uninstallJob);
                      notify(outcome.message, outcome.isError);
                    } catch (err) {
                      notify(err instanceof Error ? err.message : 'Execution failed', true);
                    }
                  }}
                  onCancelUninstall={async (id) => {
                    try {
                      await api.cancelUninstallJob(id);
                      await refreshWorkspace();
                      notify('Uninstall job cancelled.');
                    } catch (err) {
                      notify(err instanceof Error ? err.message : 'Cancel failed', true);
                    }
                  }}
                />
              )}
            </div>
          )}

          {effectiveView === 'reports' && (
            <div className="space-y-5">
              <SectionTabs
                ariaLabel="Reports sections"
                active={reportsTab}
                onChange={setReportsTab}
                tabs={[
                  { id: 'exports', label: 'Exports' },
                  { id: 'audit', label: 'Audit Log', count: workspace.totalAuditCount },
                ]}
              />
              {reportsTab === 'exports' ? (
                <ReportsView
                  workspace={workspace}
                  onExportCsv={async (reportType, filters) => {
                    try {
                      const res = await api.exportReportCsv(reportType, filters);
                      const blob = new Blob([res.csv], { type: 'text/csv;charset=utf-8;' });
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement('a');
                      a.href = url;
                      a.download = res.filename;
                      a.click();
                      URL.revokeObjectURL(url);
                      await refreshWorkspace();
                      notify(`Exported ${res.rowCount} row(s) to ${res.filename} (audit logged).`);
                    } catch (err) {
                      notify(err instanceof Error ? err.message : 'Export failed', true);
                    }
                  }}
                />
              ) : (
                <AuditLogView
                  workspace={workspace}
                  isAdmin={isAdmin}
                  onRefreshWorkspace={refreshWorkspace}
                  onNotify={notify}
                />
              )}
            </div>
          )}

          {effectiveView === 'connectors' && (
            <ConnectorsView
              workspace={workspace}
              isAdmin={isAdmin}
              canOperate={canOperate}
              onRefreshWorkspace={refreshWorkspace}
              onNotify={notify}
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
              onDeleteConnector={async (connId) => {
                try {
                  await api.deleteConnector(connId);
                  await refreshWorkspace();
                  notify(`Removed connector ${connId} and revoked its token.`);
                } catch (err) {
                  notify(err instanceof Error ? err.message : 'Failed to remove connector', true);
                }
              }}
              onCaptureBackups={async (assetIds) => {
                try {
                  const res = await api.captureBackups(assetIds);
                  await refreshWorkspace();
                  notify(
                    res.errors.length > 0
                      ? `Captured ${res.created.length} backup(s); ${res.errors.length} unreachable/failed (${res.errors[0]}).`
                      : `Captured ${res.created.length} verified configuration backup(s).`,
                    res.created.length === 0 && res.errors.length > 0
                  );
                } catch (err) {
                  notify(err instanceof Error ? err.message : 'Backup failed', true);
                }
              }}
            />
          )}

          {effectiveView === 'credentials' && (
            <CredentialsView
              workspace={workspace}
              isAdmin={isAdmin}
              canOperate={canOperate}
              onRefreshWorkspace={refreshWorkspace}
              onNotify={notify}
            />
          )}

          {effectiveView === 'settings' && (
            <SettingsView
              workspace={workspace}
              isAdmin={isAdmin}
              onRefreshWorkspace={refreshWorkspace}
              onNotify={notify}
              onUpdateSettings={async (patch) => {
                try {
                  await api.updateSettings(patch);
                  await refreshWorkspace();
                  notify('Governance policy updated.');
                } catch (err) {
                  notify(err instanceof Error ? err.message : 'Update failed', true);
                }
              }}
              onOpenCredentials={() => navigateTo('credentials')}
              onCreateUser={async (payload) => {
                try {
                  const res = await api.createUser(payload);
                  await refreshWorkspace();
                  notify(`Provisioned console account for ${res.user.name} (${res.user.role}).`);
                } catch (err) {
                  notify(err instanceof Error ? err.message : 'Account provisioning failed', true);
                }
              }}
              onToggleUserActive={async (id, active) => {
                try {
                  const res = await api.toggleUserActive(id, active);
                  await refreshWorkspace();
                  notify(
                    `Account ${res.user.name} is now ${res.user.active ? 'active' : 'inactive'}.`
                  );
                } catch (err) {
                  notify(err instanceof Error ? err.message : 'Account update failed', true);
                }
              }}
              onClearAll={async () => {
                const { blob, filename, sheets, exportReceipt } = await api.exportAllDataExcel();
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = filename;
                document.body.appendChild(a);
                a.click();
                a.remove();
                setTimeout(() => URL.revokeObjectURL(url), 1000);

                const res = await api.clearAllDatabase('CLEAR ALL', exportReceipt);
                setSelectedAssetId(null);
                setSelectedUpdateId(null);
                setSelectedDeploymentId(null);
                await refreshWorkspace();
                notify(
                  `Exported ${filename} (${sheets} sheets), cleared database, and removed ${res.cleanedPatchFiles} staged patch file(s).`
                );
              }}
            />
          )}
          </ErrorBoundary>
        </main>
      </div>

      {/* Detail Drawers */}
      <AssetDetailDrawer
        asset={selectedAsset}
        workspace={workspace}
        canOperate={canOperate}
        onClose={() => setSelectedAssetId(null)}
        onDiscoverOne={async (assetId) => {
          try {
            const res = await api.discoverAssets([assetId]);
            await refreshWorkspace();
            if (res.queuedConnectorCount && res.queuedConnectorCount > 0) {
              notify(
                'Direct probe unreachable; queued Discovery job for the asset’s Online connector.'
              );
            } else if (res.authFailedCount && res.authFailedCount > 0) {
              notify('Credentialed scan failed authentication — inspect error details or rotate secret.', true);
            } else {
              notify(
                res.discoveredCount > 0
                  ? res.credentialedCount
                    ? 'Credentialed read-only scan succeeded.'
                    : 'Manual read-only scan succeeded.'
                  : 'Manual scan confirmed asset unreachable.',
                res.unreachableCount > 0
              );
            }
          } catch (err) {
            notify(err instanceof Error ? err.message : 'Manual scan failed', true);
          }
        }}
        onCaptureBackup={async (assetId) => {
          try {
            const res = await api.captureBackups([assetId]);
            await refreshWorkspace();
            notify(
              res.created.length > 0
                ? 'Configuration backup captured and SHA-256 verified.'
                : res.errors[0] || 'Backup failed',
              res.created.length === 0
            );
          } catch (err) {
            notify(err instanceof Error ? err.message : 'Backup capture failed', true);
          }
        }}
        onUpdateAsset={async (assetId, patch) => {
          try {
            await api.updateAssetMetadata(assetId, patch);
            await refreshWorkspace();
            notify('Asset grouping & metadata updated.');
          } catch (err) {
            notify(err instanceof Error ? err.message : 'Asset update failed', true);
          }
        }}
        onOpenExclude={(assetId, updateId) => setExcludeTarget({ assetId, updateId })}
        onSelectUpdate={(u) => {
          setSelectedAssetId(null);
          setSelectedUpdateId(u.id);
        }}
        onOpenSettings={isAdmin ? () => navigateTo('settings') : undefined}
        onEnableManagedMode={isAdmin ? handleEnableManagedMode : undefined}
        onUninstallSoftware={async (assetId, items, reason) => {
          try {
            let completedCount = 0;
            let runningCount = 0;
            let pendingApprovalCount = 0;
            let failedCount = 0;
            let firstError: string | null = null;
            const failedPackageNames: string[] = [];
            let lastJob: Awaited<ReturnType<typeof api.createUninstallJob>>['uninstallJob'] | null = null;
            for (const sw of items) {
              const res = await api.createUninstallJob({
                packageName: sw.name,
                targetAssetIds: [assetId],
                sourceCategory: sw.sourceCategory,
                reason,
                executeNow: true,
              });
              lastJob = res.uninstallJob;
              const jobErr = lastJob.targets.find((t) => t.error)?.error ?? null;
              if (!firstError && jobErr) firstError = jobErr;
              if (lastJob.status === 'Completed') completedCount++;
              else if (lastJob.status === 'Running') runningCount++;
              else if (lastJob.status === 'Pending Approval') pendingApprovalCount++;
              else if (lastJob.status === 'Failed' || lastJob.status === 'Partially Completed') {
                failedCount++;
                failedPackageNames.push(sw.name);
              }
            }
            await refreshWorkspace();
            if (items.length === 1 && lastJob) {
              const outcome = describeUninstallJobOutcome(lastJob);
              notify(outcome.message, outcome.isError);
            } else {
              notify(
                `Processed ${items.length} uninstall job(s): ${completedCount} removed, ${runningCount} queued to connector, ${pendingApprovalCount} pending approval, ${failedCount} failed.${firstError ? ` (${firstError})` : ''}`,
                failedCount > 0 && completedCount === 0 && runningCount === 0 && pendingApprovalCount === 0
              );
            }
            return {
              completedCount,
              runningCount,
              pendingApprovalCount,
              failedCount,
              firstError,
              failedPackageNames,
            };
          } catch (err) {
            notify(err instanceof Error ? err.message : 'Uninstall failed', true);
            throw err;
          }
        }}
        onUninstallPatches={(assetId, patches, reason) =>
          handleUninstallPatches(patches, reason, [assetId])
        }
        onRollbackDeployment={handleRollbackDeployment}
      />

      <UpdateDetailDrawer
        update={selectedUpdate}
        workspace={workspace}
        canOperate={canOperate}
        onClose={() => setSelectedUpdateId(null)}
        onScheduleDeployment={(updateId) => {
          setSelectedUpdateId(null);
          setSchedulePreselectedUpdateId(updateId);
          setDeploymentsTab('rollouts');
          setActiveView('deployments');
        }}
      />

      <DeploymentDetailDrawer
        deployment={selectedDeployment}
        workspace={workspace}
        canOperate={canOperate}
        onClose={() => setSelectedDeploymentId(null)}
        onExecute={async (depId) => {
          try {
            const res = await api.executeDeployment(depId);
            await refreshWorkspace();
            notify(
              res.pausedDueToThreshold
                ? `Deployment automatically PAUSED: ${res.deployment.pausedReason}`
                : `Deployment state updated: ${res.deployment.status}`,
              res.pausedDueToThreshold || res.deployment.status === 'Failed'
            );
          } catch (err) {
            notify(err instanceof Error ? err.message : 'Execution blocked', true);
          }
        }}
        onRebootVerify={async (depId) => {
          try {
            const res = await api.verifyRebootedDeployment(depId);
            await refreshWorkspace();
            notify(
              `Post-reboot verification finished (${res.verifiedCount} target(s) verified).`
            );
          } catch (err) {
            notify(err instanceof Error ? err.message : 'Reboot verification failed', true);
          }
        }}
        onRollback={async (depId, reason) => {
          try {
            const res = await api.rollbackDeployment(depId, reason);
            await refreshWorkspace();
            notify(
              `Rollback recorded across ${res.rolledBackCount} target(s) (audit logged).`
            );
          } catch (err) {
            notify(err instanceof Error ? err.message : 'Rollback failed', true);
          }
        }}
        onCancel={async (depId) => {
          try {
            await api.cancelDeployment(depId);
            await refreshWorkspace();
            notify('Pending deployment cancelled without marking targets compliant.');
          } catch (err) {
            notify(err instanceof Error ? err.message : 'Cancel failed', true);
          }
        }}
      />

      {/* Operational Alerts Center Drawer */}
      {alertsOpen && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) setAlertsOpen(false);
          }}
          className="fixed inset-0 z-50 flex justify-end bg-slate-900/35 backdrop-blur-[1px]"
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="alerts-drawer-title"
            className="w-full sm:max-w-lg bg-white h-full border-l border-slate-200 flex flex-col shadow-xl"
          >
            <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-slate-200">
              <div>
                <h2 id="alerts-drawer-title" className="text-base font-semibold text-slate-900 flex items-center gap-2">
                  <Bell className="w-4 h-4 text-blue-700" />
                  <span>Operational Alerts</span>
                </h2>
                <p className="text-xs text-slate-500 mt-0.5 tabular-nums">
                  {unackedAlertsCount} unacknowledged · {workspace.alerts.length} active signal(s)
                </p>
              </div>
              <button
                onClick={() => setAlertsOpen(false)}
                aria-label="Close operational alerts"
                className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-4 space-y-3">
              {workspace.alerts.length === 0 ? (
                <div className="rounded-lg border border-slate-200 p-6 text-center text-xs text-slate-500">
                  No active operational alerts under current notification rules.
                </div>
              ) : (
                [...workspace.alerts]
                  .sort((a, b) => Number(a.acknowledged) - Number(b.acknowledged))
                  .map((alr) => (
                    <div
                      key={alr.id}
                      className={`rounded-lg border p-3.5 text-xs space-y-2 ${
                        alr.acknowledged
                          ? 'border-slate-200 bg-slate-50/60 opacity-80'
                          : 'border-slate-200 bg-white'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex items-center gap-2 flex-wrap">
                          <StatusBadge label={alr.severity} compact />
                          <span className="font-medium text-slate-500">{alr.category}</span>
                        </div>
                        <span className="font-mono text-[11px] text-slate-400 tabular-nums shrink-0">
                          {formatShortDate(alr.timestamp)}
                        </span>
                      </div>
                      <div className="font-semibold text-slate-900">{alr.title}</div>
                      <p className="text-slate-600 leading-relaxed">{alr.detail}</p>
                      <div className="flex items-center justify-between gap-2 pt-1 flex-wrap">
                        <button
                          onClick={() => {
                            setAlertsOpen(false);
                            navigateTo(alr.targetView as NavView);
                            if (alr.targetView === 'deployments' && alr.targetId) {
                              setSelectedDeploymentId(alr.targetId);
                            } else if (alr.targetView === 'compliance' && alr.targetId?.startsWith('upd-')) {
                              setSelectedUpdateId(alr.targetId);
                            }
                          }}
                          className="inline-flex items-center gap-1 text-blue-700 font-medium hover:underline"
                        >
                          <span>Inspect in {alr.targetView}</span>
                          <ExternalLink className="w-3 h-3" />
                        </button>
                        {alr.acknowledged ? (
                          <span className="text-[11px] text-emerald-700 flex items-center gap-1">
                            <Check className="w-3.5 h-3.5" />
                            <span>Acknowledged by {alr.acknowledgedBy}</span>
                          </span>
                        ) : (
                          <button
                            onClick={async () => {
                              try {
                                await api.acknowledgeAlert(alr.id);
                                await refreshWorkspace();
                                notify('Alert acknowledged and recorded in audit log.');
                              } catch (err) {
                                notify(
                                  err instanceof Error ? err.message : 'Acknowledge failed',
                                  true
                                );
                              }
                            }}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 font-medium hover:bg-slate-50"
                          >
                            <Check className="w-3 h-3" />
                            <span>Acknowledge</span>
                          </button>
                        )}
                      </div>
                    </div>
                  ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Exclusion Modal */}
      {excludeTarget && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) setExcludeTarget(null);
          }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="exclusion-modal-title"
            className="w-full max-w-md rounded-lg bg-white border border-slate-200 p-5 space-y-3 shadow-xl text-xs"
          >
            <h3 id="exclusion-modal-title" className="text-base font-semibold text-slate-900">Create Compliant Exclusion</h3>
            <p className="text-slate-600">
              Exclusions are transparently excluded from compliance rates and require an owner,
              business justification, and expiration date.
            </p>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Risk Owner *</label>
              <input
                value={excludeOwner}
                onChange={(e) => setExcludeOwner(e.target.value)}
                placeholder="e.g. App Platform Lead"
                className="w-full rounded-lg border border-slate-300 px-3 py-2"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">
                Justification &amp; Compensating Controls *
              </label>
              <textarea
                rows={3}
                value={excludeReason}
                onChange={(e) => setExcludeReason(e.target.value)}
                placeholder="Document technical blocker and compensating control..."
                className="w-full rounded-lg border border-slate-300 p-3"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Expiration Date *</label>
              <input
                type="date"
                value={excludeExpires}
                onChange={(e) => setExcludeExpires(e.target.value)}
                className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setExcludeTarget(null)}
                className="px-3.5 py-2 rounded-lg border border-slate-300 text-slate-700"
              >
                Cancel
              </button>
              <button
                disabled={!excludeOwner.trim() || !excludeReason.trim() || !excludeExpires}
                onClick={async () => {
                  if (!excludeOwner.trim() || !excludeReason.trim() || !excludeExpires) return;
                  try {
                    await api.createExclusion({
                      assetId: excludeTarget.assetId,
                      updateId: excludeTarget.updateId,
                      owner: excludeOwner.trim(),
                      reason: excludeReason.trim(),
                      expiresAt: new Date(excludeExpires).toISOString(),
                    });
                    setExcludeTarget(null);
                    setExcludeOwner('');
                    setExcludeReason('');
                    await refreshWorkspace();
                    notify('Exclusion recorded and audit logged.');
                  } catch (err) {
                    notify(err instanceof Error ? err.message : 'Exclusion failed', true);
                  }
                }}
                className="px-4 py-2 font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45"
              >
                Approve &amp; Exclude
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
