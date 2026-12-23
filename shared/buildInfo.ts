/**
 * Centralized release version & last code-update stamp.
 * MANDATORY: Every AI assistant or contributor MUST update `LAST_CODE_UPDATED_ISO`
 * after any code change in this repository (see AGENTS.md).
 * Displayed in the viewer's local timezone as `DD-Mmm-yy / hh:mm am/pm` (no timezone label).
 */
export const APP_VERSION = 'v1.0.0';
export const LAST_CODE_UPDATED_ISO = '2026-12-23T12:17:28Z';

function formatLocalBuildTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  const parts = new Intl.DateTimeFormat('en-GB', {
    day: '2-digit',
    month: 'short',
    year: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: true,
  }).formatToParts(date);
  const get = (type: Intl.DateTimeFormatPartTypes) =>
    parts.find((p) => p.type === type)?.value || '';
  const day = get('day');
  const month = get('month');
  const year = get('year');
  const hour = get('hour');
  const minute = get('minute');
  const dayPeriod = get('dayPeriod').toLowerCase();
  return `${day}-${month}-${year} / ${hour}:${minute} ${dayPeriod}`;
}

export const LAST_CODE_UPDATED = formatLocalBuildTimestamp(LAST_CODE_UPDATED_ISO);
