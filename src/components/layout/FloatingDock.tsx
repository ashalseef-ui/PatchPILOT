import { Palette } from 'lucide-react';
import type { NavView } from '../dashboard/DashboardView.tsx';
import { PRIMARY_NAV, type PrimaryView } from './ConsoleSidebar.tsx';

export function FloatingDock({
  activeView,
  failedDeploymentsCount,
  onNavigate,
  onOpenAppearance,
}: {
  activeView: PrimaryView;
  failedDeploymentsCount: number;
  onNavigate: (view: NavView) => void;
  onOpenAppearance: () => void;
}) {
  return (
    <nav
      aria-label="Floating navigation dock"
      className="fixed bottom-3 sm:bottom-4 left-1/2 -translate-x-1/2 z-40 max-w-[calc(100vw-20px)] rounded-xl border pp-surface-glass px-1.5 py-1.5 flex items-center gap-1 no-print"
    >
      {PRIMARY_NAV.map((item) => {
        const isActive = activeView === item.id;
        const badgeCount = item.id === 'deployments' ? failedDeploymentsCount : 0;
        return (
          <button
            key={item.id}
            type="button"
            onClick={() => onNavigate(item.id)}
            aria-current={isActive ? 'page' : undefined}
            aria-label={item.label}
            title={item.label}
            className={`relative flex items-center gap-1.5 px-2.5 sm:px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
              isActive
                ? 'pp-accent-fill shadow-sm'
                : 'text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)] hover:text-[var(--pp-text)]'
            }`}
          >
            <item.Icon className="w-4 h-4 shrink-0" />
            <span className="hidden sm:inline">{item.label}</span>
            {badgeCount > 0 && (
              <span
                className={`font-mono text-[10px] tabular-nums font-semibold ${
                  isActive ? 'opacity-90' : 'text-red-500'
                }`}
              >
                {badgeCount}
              </span>
            )}
          </button>
        );
      })}

      <span
        aria-hidden="true"
        className="mx-0.5 h-5 w-px bg-[var(--pp-border)] shrink-0"
      />

      <button
        type="button"
        onClick={onOpenAppearance}
        aria-label="Customize appearance"
        title="Customize appearance"
        className="p-2 rounded-lg text-[var(--pp-text-muted)] hover:bg-[var(--pp-surface-hover)] hover:text-[var(--nw-accent-text)] transition-colors shrink-0"
      >
        <Palette className="w-4 h-4" />
      </button>
    </nav>
  );
}
