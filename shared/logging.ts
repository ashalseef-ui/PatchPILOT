import type { AuditCategory, AuditOutcome, LogSeverity } from './types/index.ts';

/**
 * Redacts credentials, tokens, passwords, and authorization headers from strings
 * before persisting or rendering logs.
 */
export function redactSensitiveText(raw: string): string {
  if (!raw || typeof raw !== 'string') return '';
  return raw
    .replace(
      /((?:password|passwd|pwd|secret|api[_-]?key|token|site_token|passphrase|private[_-]?key|bind[_-]?password|domain[_-]?password)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s;,\]}]+)/gi,
      '$1[REDACTED]'
    )
    .replace(/(ConvertTo-SecureString\s+(?:-String\s+)?)(?:"[^"]*"|'[^']*'|[^\s;|]+)(\s+-AsPlainText)/gi, '$1[REDACTED]$2')
    .replace(/(-AsPlainText\s+)(?:"[^"]*"|'[^']*'|[^\s;|]+)/gi, '$1[REDACTED]')
    .replace(/(https?:\/\/[^:\s/@]+:)([^@\s/]+)(@)/gi, '$1[REDACTED]$3')
    .replace(/(authorization\s*:\s*(?:bearer|basic)\s+)[^\s;,]+/gi, '$1[REDACTED]')
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, '$1 [REDACTED]');
}

export function inferAuditCategory(action: string, targetType = ''): AuditCategory {
  const act = (action || '').toUpperCase();
  const tgt = (targetType || '').toLowerCase();

  if (act.includes('ACCESS_DENIED') || act.includes('UNAUTHORIZED') || act.includes('FORBIDDEN')) {
    return 'Access Control';
  }
  if (
    act.includes('LOGIN') ||
    act.includes('LOGOUT') ||
    act.includes('PASSWORD') ||
    act.includes('BOOTSTRAP') ||
    act.includes('SIGNUP') ||
    act.includes('SSO') ||
    act.includes('USER_') ||
    tgt === 'user' ||
    tgt === 'session'
  ) {
    return 'Auth';
  }
  if (act.includes('CREDENTIAL') || act.includes('VAULT') || tgt.includes('credential')) {
    return 'Credential';
  }
  if (act.includes('ROLLBACK')) return 'Rollback';
  if (act.includes('REBOOT')) return 'Reboot';
  if (act.includes('UNINSTALL') || tgt.includes('uninstall')) return 'Uninstall';
  if (
    act.includes('DEPLOYMENT') ||
    act.includes('APPROVAL') ||
    act.includes('MSI') ||
    tgt === 'deployment'
  ) {
    return 'Deployment';
  }
  if (act.includes('EXCLUSION') || tgt === 'exclusion') return 'Exclusion';
  if (
    act.includes('SCAN') ||
    act.includes('DISCOVER') ||
    act.includes('FEED') ||
    tgt === 'discovery'
  ) {
    return 'Scan';
  }
  if (act.includes('PATCH_REPO') || act.includes('STAGED') || act.includes('QUARANTIN') || tgt.includes('patchrepo')) {
    return 'Storage';
  }
  if (act.includes('UPDATE') || act.includes('ADVISORY') || tgt.includes('update')) {
    return 'Update';
  }
  if (act.includes('BACKUP') || act.includes('RESTORE') || act.includes('CLEAR') || tgt.includes('backup')) {
    return 'Backup';
  }
  if (act.includes('CONNECTOR') || tgt === 'connector') return 'Connector';
  if (act.includes('EXPORT') || act.includes('REPORT') || act.includes('AUDIT_LOG_') || tgt === 'report' || tgt === 'auditlog') {
    return 'Report';
  }
  if (act.includes('SETTING') || act.includes('WEBHOOK') || act.includes('ALERT') || act.includes('TENANT') || act.includes('WIZARD')) {
    return 'Settings';
  }
  if (act.includes('ASSET') || act.includes('WOL') || act.includes('GROUP') || tgt === 'asset') {
    return 'Asset';
  }
  return 'System';
}

export function inferAuditOutcome(action: string, detail = ''): AuditOutcome {
  const act = (action || '').toUpperCase();
  const text = `${act} ${detail}`.toUpperCase();
  if (act.includes('ACCESS_DENIED') || act.includes('DENIED') || act.includes('FORBIDDEN') || act.includes('UNAUTHORIZED')) {
    return 'denied';
  }
  if (act.includes('FAIL') || act.includes('ERROR') || act.includes('QUARANTIN') || act.includes('TAMPER')) {
    return 'failed';
  }
  if (act.includes('WARN') || act.includes('STALE') || act.includes('PARTIAL') || act.includes('CANCEL') || act.includes('STOP') || act.includes('SKIPPED') || text.includes('WARNING')) {
    return 'warning';
  }
  return 'success';
}

export function inferAuditSeverity(action: string, outcome?: AuditOutcome): LogSeverity {
  const act = (action || '').toUpperCase();
  const resolvedOutcome = outcome || inferAuditOutcome(action);
  if (
    act.includes('TAMPER') ||
    act.includes('CLEAR_ALL') ||
    act.includes('VAULT_MASTER_KEY') ||
    act.includes('EMERGENCY')
  ) {
    return 'critical';
  }
  if (resolvedOutcome === 'failed') return 'error';
  if (
    resolvedOutcome === 'denied' ||
    resolvedOutcome === 'warning' ||
    act.includes('ROLLBACK') ||
    act.includes('DELETE') ||
    act.includes('REVOKE')
  ) {
    return 'warning';
  }
  return 'info';
}
