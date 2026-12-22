import { Bell, BookOpen, LogOut, Menu, Search, SlidersHorizontal } from 'lucide-react';
import type { WorkspacePayload } from '../../api.ts';
import { getSetupSteps, type WizardStepId } from '../wizard/SetupWizardModal.tsx';

export function ConsoleHeader({
  title,
  readOnlyMode,
  workspace,
  policyConfirmed,
  unackedAlertsCount,
  authDisabled,
  onOpenMobileNav,
  onOpenGlobalSearch,
  onOpenSetupWizard,
  onOpenTutorial,
  onOpenAlerts,
  onSignOut,
}: {
  title: string;
  readOnlyMode: boolean;
  workspace: WorkspacePayload;
  policyConfirmed: boolean;
  unackedAlertsCount: number;
  authDisabled: boolean;
  onOpenMobileNav: () => void;
  onOpenGlobalSearch: () => void;
  onOpenSetupWizard: (step: WizardStepId) => void;
  onOpenTutorial: () => void;
  onOpenAlerts: () => void;
  onSignOut: () => void;
}) {
  const steps = getSetupSteps(workspace, policyConfirmed);
  const done = steps.filter((s) => s.complete).length;
  const incomplete = steps.some((s) => !s.optional && !s.complete);

  return (
    <header className="sticky top-0 z-30 h-12 bg-white/95 backdrop-blur-sm border-b border-slate-200 px-3 lg:px-4 flex items-center justify-between gap-3">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileNav}
          aria-label="Open navigation menu"
          className="lg:hidden p-2 -ml-2 rounded-md text-slate-600 hover:bg-slate-100"
        >
          <Menu className="w-5 h-5" />
        </button>
        <h1 className="font-display text-sm font-semibold text-slate-900 truncate whitespace-nowrap">
          {title}
        </h1>
        {readOnlyMode && (
          <span className="hidden sm:inline text-xs text-slate-400 whitespace-nowrap shrink-0">
            Read-only
          </span>
        )}
      </div>

      <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
        <button
          type="button"
          onClick={onOpenGlobalSearch}
          aria-label="Open global search (Ctrl+K)"
          title="Quick search (Ctrl+K)"
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs rounded-md border border-slate-200 bg-slate-50/70 text-slate-500 hover:text-slate-900 hover:bg-slate-100 whitespace-nowrap shrink-0 transition-colors"
        >
          <Search className="w-3.5 h-3.5 shrink-0" />
          <span className="hidden md:inline">Search…</span>
          <kbd className="hidden lg:inline rounded border border-slate-200 bg-white px-1 py-0 text-[10px] font-mono text-slate-400">
            Ctrl K
          </kbd>
        </button>

        <button
          type="button"
          onClick={() => {
            const next =
              steps.find((s) => s.id === 'credentials' && !s.complete)?.id ||
              steps.find((s) => s.id !== 'policy' && !s.optional && !s.complete)?.id ||
              'credentials';
            onOpenSetupWizard(next);
          }}
          aria-label="Open startup setup wizard"
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md text-slate-600 hover:text-slate-900 hover:bg-slate-100 whitespace-nowrap shrink-0 transition-colors"
        >
          <SlidersHorizontal className="w-3.5 h-3.5 shrink-0 text-blue-700" />
          <span className="hidden sm:inline">Setup</span>
          {incomplete && (
            <span className="font-mono text-[11px] font-semibold text-blue-700 tabular-nums">
              {done}/{steps.length}
            </span>
          )}
        </button>

        <button
          type="button"
          onClick={onOpenTutorial}
          aria-label="Open workflow guide"
          title="Workflow Guide"
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md text-slate-600 hover:text-slate-900 hover:bg-slate-100 whitespace-nowrap shrink-0 transition-colors"
        >
          <BookOpen className="w-3.5 h-3.5 shrink-0 text-slate-500" />
          <span className="hidden sm:inline">Guide</span>
        </button>

        <button
          type="button"
          onClick={onOpenAlerts}
          aria-label="Open operational alerts"
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md text-slate-600 hover:text-slate-900 hover:bg-slate-100 whitespace-nowrap shrink-0 transition-colors"
        >
          <Bell className="w-3.5 h-3.5 shrink-0 text-slate-500" />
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

        {!authDisabled && (
          <button
            type="button"
            onClick={onSignOut}
            aria-label="Sign out"
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md border border-slate-200 bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            <LogOut className="w-3.5 h-3.5 text-slate-500 shrink-0" />
            <span className="hidden sm:inline">Sign out</span>
          </button>
        )}
      </div>
    </header>
  );
}
