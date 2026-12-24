import {
  Activity,
  GitBranch,
  HardDrive,
  LayoutDashboard,
  PackageCheck,
  Settings,
  X,
} from 'lucide-react';
import type React from 'react';
import { APP_VERSION } from '../../../shared/buildInfo.ts';
import type { LayoutMode } from '../../theme/themeConfig.ts';
import type { NavView } from '../dashboard/DashboardView.tsx';

export type PrimaryView =
  | 'dashboard'
  | 'assets'
  | 'updates'
  | 'deployments'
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
  { id: 'settings', label: 'Settings', Icon: Settings, group: 'system' },
];

export function ConsoleSidebar({
  activeView,
  layout = 'sidebar',
  failedDeploymentsCount,
  tenantName,
  mobileNavOpen,
  onCloseMobileNav,
  onNavigate,
}: {
  activeView: PrimaryView;
  layout?: LayoutMode;
  failedDeploymentsCount: number;
  tenantName: string;
  mobileNavOpen: boolean;
  onCloseMobileNav: () => void;
  onNavigate: (view: NavView) => void;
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
    : 'lg:static lg:translate-x-0';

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
        <div
          className={`h-14 flex items-center shrink-0 ${
            isRail ? 'px-3 lg:px-0 lg:justify-center justify-between' : 'px-4 justify-between'
          }`}
        >
          <button
            type="button"
            onClick={() => onNavigate('dashboard')}
            aria-label="PatchPilot home"
            title={isRail ? 'PatchPilot' : undefined}
            className="flex items-center gap-2 text-left whitespace-nowrap shrink-0"
          >
            <Activity className="w-4.5 h-4.5 shrink-0" style={{ color: 'var(--nw-accent-text)' }} />
            <span
              className={`font-display text-base font-bold tracking-tight text-[var(--pp-text)] ${
                isRail ? 'lg:hidden' : ''
              }`}
            >
              PatchPilot
            </span>
          </button>
          <button
            type="button"
            onClick={onCloseMobileNav}
            aria-label="Close navigation"
            className="lg:hidden p-1.5 rounded text-[var(--pp-text-muted)] hover:bg-[var(--pp-surface-hover)]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav
          aria-label="Main navigation"
          className={`flex-1 overflow-y-auto py-2 space-y-3 ${isRail ? 'px-3 lg:px-2' : 'px-3'}`}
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

        <div
          className={`px-3.5 py-2.5 border-t border-[var(--pp-border-subtle)] text-xs text-[var(--pp-text-muted)] ${
            isRail ? 'lg:hidden' : ''
          }`}
        >
          <div className="font-medium text-[var(--pp-text)] truncate">{tenantName}</div>
          <div className="font-mono text-[10px] text-[var(--pp-text-muted)] mt-0.5">
            PatchPilot {APP_VERSION}
          </div>
        </div>
      </aside>
    </>
  );
}
