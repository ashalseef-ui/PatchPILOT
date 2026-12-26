import {
  GitBranch,
  HardDrive,
  KeyRound,
  LayoutDashboard,
  PackageCheck,
  ScrollText,
  Settings,
  X,
} from 'lucide-react';
import type React from 'react';
import { APP_VERSION } from '../../../shared/buildInfo.ts';
import type { LayoutMode } from '../../theme/themeConfig.ts';
import type { NavView } from '../dashboard/DashboardView.tsx';
import { BrandLogo } from '../ui/BrandLogo.tsx';

export type PrimaryView =
  | 'dashboard'
  | 'assets'
  | 'updates'
  | 'deployments'
  | 'logs-audit'
  | 'settings';

export const PRIMARY_NAV: Array<{
  id: PrimaryView;
  label: string;
  Icon: React.ComponentType<{ className?: string }>;
  group: 'core' | 'system';
}> = [
  { id: 'dashboard', label: 'Overview', Icon: LayoutDashboard, group: 'core' },
  { id: 'assets', label: 'Endpoints', Icon: HardDrive, group: 'core' },
  { id: 'updates', label: 'Patches', Icon: PackageCheck, group: 'core' },
  { id: 'deployments', label: 'Deployments', Icon: GitBranch, group: 'core' },
  { id: 'logs-audit', label: 'Logs & Audit', Icon: ScrollText, group: 'system' },
  { id: 'settings', label: 'Settings', Icon: Settings, group: 'system' },
];

export function ConsoleSidebar({
  activeView,
  layout = 'sidebar',
  failedDeploymentsCount,
  tenantName,
  credentialsPending = false,
  mobileNavOpen,
  onCloseMobileNav,
  onNavigate,
  onOpenCredentials,
}: {
  activeView: PrimaryView;
  layout?: LayoutMode;
  failedDeploymentsCount: number;
  tenantName: string;
  credentialsPending?: boolean;
  mobileNavOpen: boolean;
  onCloseMobileNav: () => void;
  onNavigate: (view: NavView) => void;
  onOpenCredentials?: () => void;
}) {
  const coreNav = PRIMARY_NAV.filter((n) => n.group === 'core');
  const systemNav = PRIMARY_NAV.filter((n) => n.group === 'system');
  const isRail = layout === 'rail-dock';
  const hideOnDesktop = layout === 'top-ribbon' || layout === 'floating-dock';

  const renderNavItem = (item: (typeof PRIMARY_NAV)[number], compactRail: boolean) => {
    const isActive = activeView === item.id;
    const badgeCount = item.id === 'deployments' ? failedDeploymentsCount : 0;
    return (
      <button
        key={item.id}
        type="button"
        onClick={() => onNavigate(item.id)}
        aria-current={isActive ? 'page' : undefined}
        aria-label={item.label}
        title={compactRail ? item.label : undefined}
        style={{
          paddingTop: compactRail ? '0.55rem' : 'var(--pp-nav-py)',
          paddingBottom: compactRail ? '0.55rem' : 'var(--pp-nav-py)',
          ...(isActive
            ? {
                backgroundColor: 'var(--nw-accent-soft)',
                color: 'var(--pp-text)',
                borderColor: 'var(--nw-accent-border)',
              }
            : undefined),
        }}
        className={`relative w-full flex items-center rounded-md border border-transparent text-sm font-medium transition-colors whitespace-nowrap ${
          compactRail ? 'justify-center px-2' : 'justify-between px-3'
        } ${
          isActive
            ? ''
            : 'text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)] hover:text-[var(--pp-text)]'
        }`}
      >
        <span className={`flex items-center ${compactRail ? '' : 'gap-2.5'}`}>
          <span
            aria-hidden="true"
            className="inline-flex shrink-0"
            style={{ color: isActive ? 'var(--nw-accent-text)' : 'var(--pp-text-muted)' }}
          >
            <item.Icon className="w-4 h-4 shrink-0" />
          </span>
          {!compactRail && <span>{item.label}</span>}
        </span>
        {!compactRail && badgeCount > 0 && (
          <span className="font-mono text-[11px] tabular-nums text-red-500 font-semibold">
            {badgeCount}
          </span>
        )}
        {compactRail && badgeCount > 0 && (
          <span
            aria-label={`${badgeCount} failed`}
            className="absolute top-1 right-1 h-2 w-2 rounded-full bg-red-500"
          />
        )}
      </button>
    );
  };

  // On desktop top-ribbon / floating-dock layouts, sidebar only renders when mobile drawer is opened.
  const asideVisibility = hideOnDesktop
    ? 'lg:hidden'
    : 'lg:sticky lg:top-16 lg:h-[calc(100vh-4rem)] lg:inset-y-auto lg:z-20 lg:translate-x-0';

  const desktopWidthClass = isRail ? 'lg:w-16' : 'lg:w-56';

  return (
    <>
      {mobileNavOpen && (
        <div
          aria-hidden="true"
          onClick={onCloseMobileNav}
          className="fixed inset-0 z-40 lg:hidden"
          style={{ backgroundColor: 'var(--pp-backdrop)' }}
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-50 w-56 ${desktopWidthClass} border-r border-[var(--pp-border)] bg-[var(--pp-surface)] flex flex-col transition-transform duration-200 shrink-0 ${asideVisibility} ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
        style={{
          backdropFilter: 'blur(var(--pp-glass-blur))',
          WebkitBackdropFilter: 'blur(var(--pp-glass-blur))',
        }}
      >
        <div className="lg:hidden h-16 px-4 border-b border-[var(--pp-border-subtle)] flex items-center justify-between shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('dashboard')}
            aria-label="SeefPatchPulse home"
            className="flex items-center text-left whitespace-nowrap shrink-0"
          >
            <BrandLogo size="sm" />
          </button>
          <button
            type="button"
            onClick={onCloseMobileNav}
            aria-label="Close navigation"
            className="p-1.5 rounded text-[var(--pp-text-muted)] hover:bg-[var(--pp-surface-hover)]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav
          aria-label="Main navigation"
          className={`flex-1 overflow-y-auto py-3 space-y-3 ${isRail ? 'px-3 lg:px-2' : 'px-3'}`}
        >
          <div className="space-y-0.5">
            {coreNav.map((item) => (
              <div key={item.id}>
                <div className={isRail ? 'hidden lg:block' : 'hidden'}>
                  {renderNavItem(item, true)}
                </div>
                <div className={isRail ? 'lg:hidden' : 'block'}>
                  {renderNavItem(item, false)}
                </div>
              </div>
            ))}
          </div>
          <div className="space-y-0.5 pt-3 border-t border-[var(--pp-border-subtle)]">
            {systemNav.map((item) => (
              <div key={item.id}>
                <div className={isRail ? 'hidden lg:block' : 'hidden'}>
                  {renderNavItem(item, true)}
                </div>
                <div className={isRail ? 'lg:hidden' : 'block'}>
                  {renderNavItem(item, false)}
                </div>
              </div>
            ))}
          </div>
        </nav>

        {credentialsPending && onOpenCredentials && (
          <div className={`px-3 pb-2 ${isRail ? 'lg:px-2' : ''}`}>
            <button
              type="button"
              onClick={onOpenCredentials}
              aria-label="Credentials pending — add credential"
              title="Credentials pending: scans stay blocked until a credential is saved. Click to add."
              className={`w-full flex items-center rounded-md border border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300 hover:bg-amber-500/15 text-[11px] font-medium transition-colors ${
                isRail ? 'justify-center p-2 lg:px-0' : 'justify-between gap-2 px-2.5 py-1.5'
              }`}
            >
              <span className="flex items-center gap-1.5 min-w-0">
                <KeyRound className="w-3.5 h-3.5 shrink-0" />
                <span className={`truncate ${isRail ? 'lg:hidden' : ''}`}>Creds pending</span>
              </span>
              <span className={`text-[10px] font-semibold shrink-0 ${isRail ? 'lg:hidden' : ''}`}>
                Add
              </span>
            </button>
          </div>
        )}

        <div
          className={`px-3.5 py-2.5 border-t border-[var(--pp-border-subtle)] text-xs text-[var(--pp-text-muted)] ${
            isRail ? 'lg:hidden' : ''
          }`}
        >
          <div className="font-medium text-[var(--pp-text)] truncate">{tenantName}</div>
          <div className="font-mono text-[10px] text-[var(--pp-text-muted)] mt-0.5">
            SeefPatchPulse {APP_VERSION}
          </div>
        </div>
      </aside>
    </>
  );
}
