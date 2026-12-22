import { Send } from 'lucide-react';
import { useState } from 'react';
import type { GovernanceSettings } from '../../../shared/types.ts';
import { api } from '../../api.ts';
import { formatShortDate } from '../ui/StatusBadge.tsx';

export function AlertingTab({
  settings,
  isAdmin,
  onSettingsChange,
  onSave,
  onNotify,
}: {
  settings: GovernanceSettings;
  isAdmin: boolean;
  onSettingsChange: (next: GovernanceSettings) => void;
  onSave: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}) {
  const [webhookBusy, setWebhookBusy] = useState(false);
  const [webhookFeedback, setWebhookFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  const handleTestWebhook = async () => {
    setWebhookBusy(true);
    setWebhookFeedback(null);
    try {
      const res = await api.testAlertWebhook(settings.alertWebhookUrl || '');
      onSettingsChange(res.settings);
      setWebhookFeedback({ ok: true, msg: `Test delivered (HTTP ${res.result.statusCode}).` });
      onNotify(`Alert webhook test delivered (HTTP ${res.result.statusCode}).`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Webhook test failed.';
      setWebhookFeedback({ ok: false, msg });
      onNotify(msg, true);
    } finally {
      setWebhookBusy(false);
    }
  };

  return (
    <section className="rounded-lg border border-slate-200 bg-white p-3 space-y-2.5 text-xs">
      <div className="flex items-center justify-between border-b border-slate-100 pb-2">
        <div>
          <h2 className="text-xs font-bold text-slate-900 uppercase tracking-wider">Alerting &amp; Notifications</h2>
          <p className="text-[11px] text-slate-500">Configure HTTPS webhooks for security and rollout events.</p>
        </div>
        {settings.alertLastDispatchStatus && (
          <span className="text-[10px] font-mono text-slate-500">
            Last webhook: {settings.alertLastDispatchStatus}
            {settings.alertLastDispatchAt ? ` (${formatShortDate(settings.alertLastDispatchAt)})` : ''}
          </span>
        )}
      </div>

      <div className="space-y-2.5">
        <div>
          <label className="block text-[10px] font-medium text-slate-500 mb-1">
            SIEM / Slack / Teams Webhook URL (HTTPS)
          </label>
          <div className="flex gap-2">
            <input
              type="url"
              disabled={!isAdmin}
              value={settings.alertWebhookUrl || ''}
              placeholder="https://hooks.slack.com/services/..."
              onChange={(e) => {
                setWebhookFeedback(null);
                onSettingsChange({ ...settings, alertWebhookUrl: e.target.value });
              }}
              className="flex-1 min-w-0 font-mono text-xs border border-slate-300 rounded px-2.5 py-1.5 bg-white"
            />
            {isAdmin && (
              <button
                type="button"
                disabled={webhookBusy || !(settings.alertWebhookUrl || '').trim()}
                onClick={handleTestWebhook}
                className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium rounded border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 disabled:opacity-45 shrink-0"
              >
                <Send className="w-3 h-3" />
                <span>{webhookBusy ? 'Sending...' : 'Test Webhook'}</span>
              </button>
            )}
          </div>
          {webhookFeedback && (
            <div className={`mt-1 text-[11px] ${webhookFeedback.ok ? 'text-emerald-700 font-medium' : 'text-red-700 font-medium'}`}>
              {webhookFeedback.msg}
            </div>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
          {(
            [
              ['alertWebhookEnabled', 'Dispatch critical alerts to configured HTTPS webhook'],
              ['alertOnKevMissing', 'Alert on unpatched Known Exploited Vulnerabilities (KEV)'],
              ['alertOnDeploymentFailure', 'Alert on failed or auto-paused deployments'],
              ['alertOnStaleConnector', 'Alert on unreachable assets & degraded connectors'],
            ] as const
          ).map(([key, label]) => (
            <label key={key} className="flex items-center gap-2.5 p-2 rounded border border-slate-200 bg-slate-50/40 hover:bg-white transition-colors cursor-pointer">
              <input
                type="checkbox"
                disabled={!isAdmin}
                checked={settings[key]}
                onChange={(e) => onSettingsChange({ ...settings, [key]: e.target.checked })}
              />
              <span className="text-[11px] text-slate-800 font-medium">{label}</span>
            </label>
          ))}
        </div>
      </div>

      {isAdmin && (
        <div className="pt-2 border-t border-slate-100 flex justify-end">
          <button
            onClick={onSave}
            className="px-3 py-1.5 text-xs font-semibold rounded bg-blue-700 text-white hover:bg-blue-800 shadow-sm"
          >
            Save Alert Settings
          </button>
        </div>
      )}
    </section>
  );
}
