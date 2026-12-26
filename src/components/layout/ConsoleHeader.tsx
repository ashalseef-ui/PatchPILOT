import { Bell, BookOpen, KeyRound, LogOut, Menu, Search, SlidersHorizontal } from 'lucide-react';
import type { WorkspacePayload } from '../../api.ts';
import type { LayoutMode } from '../../theme/themeConfig.ts';
import type { NavView } from '../dashboard/DashboardView.tsx';
import { BrandLogo } from '../ui/BrandLogo.tsx';
import { getSetupSteps, type WizardStepId } from '../wizard/wizardStepsMeta.ts';
import { PRIMARY_NAV, type PrimaryView } from './ConsoleSidebar.tsx';
import { ThemeQuickSwitcher } from './ThemeQuickSwitcher.tsx';

export function ConsoleHeader({
  title,
  activeView,
  layout = 'sidebar',
  failedDeploymentsCount = 0,
  workspace,
  policyConfirmed,
  unackedAlertsCount,
  authDisabled,
  credentialsPending = false,
  mobileNavOpen = false,
  onNavigate,
  onOpenMobileNav,
  onOpenGlobalSearch,
  onOpenSetupWizard,
  onOpenTutorial,
  onOpenAlerts,
  onOpenAppearance,
  onOpenCredentials,
  onSignOut,
}: {
  title: string;
  activeView: PrimaryView;
  layout?: LayoutMode;
  failedDeploymentsCount?: number;
  workspace: WorkspacePayload;
  policyConfirmed: boolean;
  unackedAlertsCount: number;
  authDisabled: boolean;
  credentialsPending?: boolean;
  mobileNavOpen?: boolean;
  onNavigate: (view: NavView) => void;
  onOpenMobileNav: () => void;
  onOpenGlobalSearch: () => void;
  onOpenSetupWizard: (step: WizardStepId) => void;
  onOpenTutorial: () => void;
  onOpenAlerts: () => void;
  onOpenAppearance: () => void;
  onOpenCredentials?: () => void;
  onSignOut: () => void;
}) {
  const steps = getSetupSteps(workspace, policyConfirmed);
  const done = steps.filter((s) => s.complete).length;
  const incomplete = steps.some((s) => !s.optional && !s.complete);
  const isTopRibbon = layout === 'top-ribbon';
  const sidebarHiddenOnDesktop = isTopRibbon || layout === 'floating-dock';

  return (
    <header className="sticky top-0 z-30 h-16 border-b pp-header px-3 lg:px-5 flex items-center justify-between gap-3 shrink-0">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileNav}
          aria-label="Open navigation menu"
          aria-expanded={mobileNavOpen}
          className="lg:hidden p-2 -ml-2 rounded-md text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)]"
        >
          <Menu className="w-5 h-5" />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('dashboard')}
          aria-label="SeefPatchPulse home"
          className="inline-flex items-center whitespace-nowrap shrink-0 pr-3 sm:border-r sm:border-[var(--pp-border)]"
        >
          <BrandLogo size="md" showSubtitle />
        </button>

        {isTopRibbon ? (
          <nav aria-label="Primary top navigation" className="hidden lg:flex items-center gap-1 min-w-0">
            {PRIMARY_NAV.map((item) => {
              const isActive = activeView === item.id;
              const badgeCount = item.id === 'deployments' ? failedDeploymentsCount : 0;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onNavigate(item.id)}
                  aria-current={isActive ? 'page' : undefined}
                  className={`relative inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                    isActive
                      ? 'text-[var(--pp-text)] bg-[var(--nw-accent-soft)]'
                      : 'text-[var(--pp-text-muted)] hover:text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)]'
                  }`}
                >
                  <item.Icon className="w-3.5 h-3.5 shrink-0" />
                  <span>{item.label}</span>
                  {badgeCount > 0 && (
                    <span className="font-mono text-[10px] font-semibold text-red-500 tabular-nums">
                      {badgeCount}
                    </span>
                  )}
                  {isActive && (
                    <span
                      aria-hidden="true"
                      className="absolute inset-x-2 -bottom-[17px] h-0.5 rounded-full"
                      style={{ backgroundColor: 'var(--nw-accent)' }}
                    />
                  )}
                </button>
              );
            })}
          </nav>
        ) : (
          <h1 className="hidden sm:block font-display text-sm font-semibold text-[var(--pp-text-secondary)] truncate whitespace-nowrap">
            {title}
          </h1>
        )}

        {isTopRibbon && (
          <h1 className="hidden sm:block lg:hidden font-display text-sm font-semibold text-[var(--pp-text-secondary)] truncate whitespace-nowrap">
            {title}
          </h1>
        )}
      </div>

      <div className="flex items-center gap-1 sm:gap-1.5 shrink-0">
        <button
          type="button"
          onClick={onOpenGlobalSearch}
          aria-label="Open global search (Ctrl+K)"
          title="Quick search (Ctrl+K)"
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs rounded-md border border-[var(--pp-border)] bg-[var(--pp-surface-muted)] text-[var(--pp-text-muted)] hover:text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)] whitespace-nowrap shrink-0 transition-colors"
        >
          <Search className="w-3.5 h-3.5 shrink-0" />
          <span className="hidden md:inline">Search…</span>
          <kbd className="hidden xl:inline rounded border border-[var(--pp-border)] bg-[var(--pp-surface)] px-1 py-0 text-[10px] font-mono text-[var(--pp-text-muted)]">
            Ctrl K
          </kbd>
        </button>

        <ThemeQuickSwitcher onOpenAppearance={onOpenAppearance} />

        {credentialsPending && onOpenCredentials && (
          <button
            type="button"
            onClick={onOpenCredentials}
            aria-label="Credentials pending — add credential"
            title="Credentials pending: scans stay blocked until a credential is saved. Click to add."
            className={`${
              sidebarHiddenOnDesktop ? 'inline-flex' : 'inline-flex lg:hidden'
            } items-center gap-1 px-2 py-1.5 text-[11px] font-medium rounded-md text-amber-600 dark:text-amber-300 hover:bg-[var(--pp-surface-hover)] whitespace-nowrap shrink-0 transition-colors`}
          >
            <KeyRound className="w-3.5 h-3.5 shrink-0" />
            <span className="hidden md:inline">Creds pending</span>
          </button>
        )}

        <button
          type="button"
          onClick={() => {
            const next = steps.find((s) => !s.complete)?.id || 'policy';
            onOpenSetupWizard(next);
          }}
          aria-label="Open startup setup wizard"
          className="inline-flex items-center gap-1.5 px-2 py-1.5 text-xs font-medium rounded-md text-[var(--pp-text-muted)] hover:text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)] whitespace-nowrap shrink-0 transition-colors"
        >
          <SlidersHorizontal className="w-3.5 h-3.5 shrink-0" style={{ color: 'var(--nw-accent-text)' }} />
          <span className="hidden sm:inline">Setup</span>
          {incomplete && (
            <span className="font-mono text-[11px] font-semibold tabular-nums" style={{ color: 'var(--nw-accent-text)' }}>
              {done}/{steps.length}
            </span>
          )}
        </button>

        <button
          type="button"
          onClick={onOpenTutorial}
          aria-label="Open workflow guide"
          title="Workflow Guide"
          className="inline-flex items-center gap-1.5 px-2 py-1.5 text-xs font-medium rounded-md text-[var(--pp-text-muted)] hover:text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)] whitespace-nowrap shrink-0 transition-colors"
        >
          <BookOpen className="w-3.5 h-3.5 shrink-0" />
          <span className="hidden xl:inline">Guide</span>
        </button>

        <button
          type="button"
          onClick={onOpenAlerts}
          aria-label="Open operational alerts"
          className="inline-flex items-center gap-1.5 px-2 py-1.5 text-xs font-medium rounded-md text-[var(--pp-text-muted)] hover:text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)] whitespace-nowrap shrink-0 transition-colors"
        >
          <Bell className="w-3.5 h-3.5 shrink-0" />
          <span className="hidden xl:inline">Alerts</span>
          {unackedAlertsCount > 0 && (
            <span className="font-mono text-[11px] font-semibold text-red-500 tabular-nums">
              {unackedAlertsCount}
            </span>
          )}
        </button>

        <div className="hidden md:block text-right leading-tight pl-1">
          <div className="text-xs font-medium text-[var(--pp-text)]">{workspace.currentUser.name}</div>
          <div className="text-[11px] text-[var(--pp-text-muted)]">{workspace.currentUser.role}</div>
        </div>

        {!authDisabled && (
          <button
            type="button"
            onClick={onSignOut}
            aria-label="Sign out"
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)] hover:text-[var(--pp-text)] whitespace-nowrap shrink-0"
          >
            <LogOut className="w-3.5 h-3.5 shrink-0" />
            <span className="hidden sm:inline">Sign out</span>
          </button>
        )}
      </div>
    </header>
  );
}
