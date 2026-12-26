import { redactSensitiveText } from '../../shared/logging.ts';

export { redactSensitiveText };

export function redactSecrets(raw: string): string {
  return redactSensitiveText(raw);
}

/**
 * Defense-in-depth sanitizer so accidental passwords, bearer tokens, or secret flags
 * never appear in the live activity strip or persisted activity logs.
 */
export function sanitizeActivityCommand(raw?: string | null): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const scrubbed = redactSensitiveText(raw).replace(/\s+/g, ' ').trim();
  if (!scrubbed) return null;
  return scrubbed.length > 420 ? `${scrubbed.slice(0, 417)}...` : scrubbed;
}

export function redactAuditField(raw: string, maxLen = 2000): string {
  const scrubbed = redactSensitiveText(String(raw ?? ''));
  return scrubbed.length > maxLen ? `${scrubbed.slice(0, maxLen - 3)}...` : scrubbed;
}
