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
  failedDeploymentsCount,
  tenantName,
  mobileNavOpen,
  onCloseMobileNav,
  onNavigate,
}: {
  activeView: PrimaryView;
  failedDeploymentsCount: number;
  tenantName: string;
  mobileNavOpen: boolean;
  onCloseMobileNav: () => void;
  onNavigate: (view: NavView) => void;
}) {
  const coreNav = PRIMARY_NAV.filter((n) => n.group === 'core');
  const systemNav = PRIMARY_NAV.filter((n) => n.group === 'system');

  const renderNavItem = (item: (typeof PRIMARY_NAV)[number]) => {
    const isActive = activeView === item.id;
    const badgeCount = item.id === 'deployments' ? failedDeploymentsCount : 0;
    return (
      <button
        key={item.id}
        type="button"
        onClick={() => onNavigate(item.id)}
        aria-current={isActive ? 'page' : undefined}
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
              failedDeploymentsCount > 0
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
    <>
      {mobileNavOpen && (
        <div
          aria-hidden="true"
          onClick={onCloseMobileNav}
          className="fixed inset-0 z-40 bg-slate-900/35 lg:hidden"
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-50 w-56 bg-white border-r border-slate-200 flex flex-col transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-14 px-4 flex items-center justify-between shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('dashboard')}
            className="flex items-center gap-2 text-left whitespace-nowrap shrink-0"
          >
            <Activity className="w-4.5 h-4.5 text-blue-700" />
            <span className="font-display text-base font-bold tracking-tight text-slate-900">
              PatchPilot
            </span>
          </button>
          <button
            type="button"
            onClick={onCloseMobileNav}
            aria-label="Close navigation"
            className="lg:hidden p-1.5 rounded text-slate-500 hover:bg-slate-100"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav aria-label="Main navigation" className="flex-1 overflow-y-auto px-3 py-2 space-y-3">
          <div className="space-y-0.5">{coreNav.map(renderNavItem)}</div>
          <div className="space-y-0.5 pt-3 border-t border-slate-100">
            {systemNav.map(renderNavItem)}
          </div>
        </nav>

        <div className="px-3.5 py-2.5 border-t border-slate-100 text-xs text-slate-500">
          <div className="font-medium text-slate-800 truncate">{tenantName}</div>
          <div className="font-mono text-[10px] text-slate-500 mt-0.5">PatchPilot {APP_VERSION}</div>
        </div>
      </aside>
    </>
  );
}
