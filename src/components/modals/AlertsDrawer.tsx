import { Bell, Check, ExternalLink, X } from 'lucide-react';
import type { WorkspacePayload } from '../../api.ts';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';
import type { NavView } from '../dashboard/DashboardView.tsx';
import { formatShortDate, StatusBadge } from '../ui/StatusBadge.tsx';

export function AlertsDrawer({
  open,
  alerts,
  unackedAlertsCount,
  onClose,
  onNavigate,
  onSelectDeploymentId,
  onSelectUpdateId,
  onAcknowledgeAlert,
}: {
  open: boolean;
  alerts: WorkspacePayload['alerts'];
  unackedAlertsCount: number;
  onClose: () => void;
  onNavigate: (view: NavView) => void;
  onSelectDeploymentId: (deploymentId: string) => void;
  onSelectUpdateId: (updateId: string) => void;
  onAcknowledgeAlert: (alertId: string) => Promise<void>;
}) {
  useDialogA11y(open, onClose);

  if (!open) return null;

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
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
            <h2
              id="alerts-drawer-title"
              className="text-base font-semibold text-slate-900 flex items-center gap-2"
            >
              <Bell className="w-4 h-4 text-blue-700" />
              <span>Operational Alerts</span>
            </h2>
            <p className="text-xs text-slate-500 mt-0.5 tabular-nums">
              {unackedAlertsCount} unacknowledged · {alerts.length} active signal(s)
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close operational alerts"
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-3">
          {alerts.length === 0 ? (
            <div className="rounded-lg border border-slate-200 p-6 text-center text-xs text-slate-500">
              No active operational alerts under current notification rules.
            </div>
          ) : (
            [...alerts]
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
                      type="button"
                      onClick={() => {
                        onClose();
                        onNavigate(alr.targetView as NavView);
                        if (alr.targetView === 'deployments' && alr.targetId) {
                          onSelectDeploymentId(alr.targetId);
                        } else if (
                          alr.targetView === 'compliance' &&
                          alr.targetId?.startsWith('upd-')
                        ) {
                          onSelectUpdateId(alr.targetId);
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
                        type="button"
                        onClick={() => void onAcknowledgeAlert(alr.id)}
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
  );
}
