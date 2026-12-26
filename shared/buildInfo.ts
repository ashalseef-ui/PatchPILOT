/**
 * Centralized release version & build timestamp.
 * MANDATORY: After completing all code changes in this repository, update
 * `LAST_CODE_UPDATED_ISO` to the current UTC ISO timestamp (see AGENTS.md).
 * Displayed in the viewer's local timezone as e.g. `Dec 26, 2026, 3:58 PM` (no label text).
 */
export const APP_VERSION = 'v1.0.0';
export const LAST_CODE_UPDATED_ISO = '2026-12-26T13:35:15Z';

function formatLocalBuildTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
    hour12: true,
  }).format(date);
}

export const LAST_CODE_UPDATED = formatLocalBuildTimestamp(LAST_CODE_UPDATED_ISO);
