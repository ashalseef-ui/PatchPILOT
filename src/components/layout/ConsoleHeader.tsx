import { Bell, BookOpen, LogOut, Menu, SlidersHorizontal } from 'lucide-react';
import type { WorkspacePayload } from '../../api.ts';
import { getSetupSteps, type WizardStepId } from '../SetupWizardModal.tsx';

export function ConsoleHeader({
  title,
  readOnlyMode,
  workspace,
  policyConfirmed,
  unackedAlertsCount,
  authDisabled,
  onOpenMobileNav,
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

      <div className="flex items-center gap-2 sm:gap-3 shrink-0">
        <button
          type="button"
          onClick={() => {
            const next = steps.find((s) => !s.optional && !s.complete)?.id || 'policy';
            onOpenSetupWizard(next);
          }}
          aria-label="Open startup setup wizard"
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md text-slate-600 hover:text-slate-900 hover:bg-slate-100 whitespace-nowrap shrink-0 transition-colors"
        >
          <SlidersHorizontal className="w-4 h-4 shrink-0 text-blue-700" />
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
          aria-label="Open step-by-step tutorial and patch management guide"
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md text-slate-600 hover:text-slate-900 hover:bg-slate-100 whitespace-nowrap shrink-0 transition-colors"
        >
          <BookOpen className="w-4 h-4 shrink-0 text-blue-700" />
          <span className="hidden sm:inline">Workflow Guide</span>
        </button>

        <button
          type="button"
          onClick={onOpenAlerts}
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
