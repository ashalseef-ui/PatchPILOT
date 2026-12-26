import type { AlertNotification, PatchPilotDatabase } from '../../shared/types/index.ts';
import { pinnedHttpsFetch, validateSafeHttpsUrl } from '../security/sso.ts';

interface WebhookDispatchResult {
  ok: boolean;
  statusCode: number;
  sentAt: string;
  alertCount: number;
  error?: string;
}

export function redactWebhookUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return '(empty)';
  try {
    const parsed = new URL(trimmed);
    const hasPath = parsed.pathname && parsed.pathname !== '/';
    const hasQuery = Boolean(parsed.search);
    return `${parsed.origin}${hasPath || hasQuery ? '/•••' : ''}`;
  } catch {
    return '(invalid URL)';
  }
}

export async function validateAlertWebhookUrl(rawUrl: string): Promise<string> {
  const trimmed = rawUrl.trim();
  if (!trimmed) return '';
  const parsed = await validateSafeHttpsUrl(trimmed, 'Alert Webhook URL');
  return parsed.toString();
}

export async function dispatchAlertWebhook(
  db: PatchPilotDatabase,
  eventLabel: string,
  alerts: AlertNotification[],
  opts?: { isTest?: boolean; overrideUrl?: string }
): Promise<WebhookDispatchResult> {
  const now = new Date().toISOString();
  const rawUrl = (opts?.overrideUrl ?? db.settings.alertWebhookUrl ?? '').trim();

  if (!rawUrl) {
    return {
      ok: false,
      statusCode: 0,
      sentAt: now,
      alertCount: alerts.length,
      error: 'No HTTPS webhook URL is configured.',
    };
  }

  let safeUrl: string;
  try {
    safeUrl = await validateAlertWebhookUrl(rawUrl);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Invalid webhook URL.';
    db.settings.alertLastDispatchAt = now;
    db.settings.alertLastDispatchStatus = `Blocked: ${message}`;
    return { ok: false, statusCode: 0, sentAt: now, alertCount: alerts.length, error: message };
  }

  const filteredAlerts = opts?.isTest ? alerts.slice(0, 5) : alerts.slice(0, 25);
  const summaryLines = filteredAlerts.map((a) => `[${a.severity}] ${a.title}`);
  const text = opts?.isTest
    ? `SeefPatchPulse (${db.settings.orgName}) — Test webhook verified (${filteredAlerts.length} active alert(s)).`
    : `SeefPatchPulse (${db.settings.orgName}) — ${eventLabel}: ${filteredAlerts.length} alert(s)\n${summaryLines.slice(0, 5).join('\n')}`;

  const payload = {
    source: 'SeefPatchPulse',
    orgName: db.settings.orgName,
    event: eventLabel,
    isTest: Boolean(opts?.isTest),
    timestamp: now,
    alertCount: alerts.length,
    text,
    alerts: filteredAlerts.map((a) => ({
      id: a.id,
      severity: a.severity,
      category: a.category,
      title: a.title,
      detail: a.detail,
      timestamp: a.timestamp,
    })),
  };

  try {
    const body = JSON.stringify(payload);
    const res = await pinnedHttpsFetch(
      safeUrl,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': String(Buffer.byteLength(body, 'utf8')),
          'User-Agent': 'SeefPatchPulse-Alert-Dispatcher/1.0',
        },
        body,
        timeoutMs: 8000,
        maxBytes: 256 * 1024,
      },
      'Alert Webhook URL'
    );

    db.settings.alertLastDispatchAt = now;
    if (res.status >= 200 && res.status < 300) {
      db.settings.alertLastDispatchStatus = `Delivered (HTTP ${res.status})`;
      return {
        ok: true,
        statusCode: res.status,
        sentAt: now,
        alertCount: filteredAlerts.length,
      };
    }

    const msg = `Webhook endpoint returned HTTP ${res.status}.`;
    db.settings.alertLastDispatchStatus = `Failed: HTTP ${res.status}`;
    return {
      ok: false,
      statusCode: res.status,
      sentAt: now,
      alertCount: filteredAlerts.length,
      error: msg,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Network error delivering webhook.';
    db.settings.alertLastDispatchAt = now;
    db.settings.alertLastDispatchStatus = `Failed: ${message.slice(0, 120)}`;
    return {
      ok: false,
      statusCode: 0,
      sentAt: now,
      alertCount: filteredAlerts.length,
      error: message,
    };
  }
}
