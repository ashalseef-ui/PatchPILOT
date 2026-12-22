import { UPDATE_SOURCE_ENTRIES } from './catalog.ts';
import {
  type CustomUpdateSource,
  UPDATE_SOURCE_CATEGORIES,
  type UpdateSourceCategoryId,
  type UpdateSourceEntry,
  type UpdateSourceProtocol,
  type UpdateSourceUsage,
} from './types.ts';

export function normalizeHostInput(raw: string): string | null {
  const trimmed = String(raw || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!trimmed) return null;
  if (
    /\s/.test(trimmed) ||
    trimmed.includes('/') ||
    trimmed.includes('@') ||
    trimmed.includes('?') ||
    trimmed.includes('#') ||
    trimmed.includes(':')
  ) {
    return null;
  }
  const withoutWildcard = trimmed.startsWith('*.') ? trimmed.slice(2) : trimmed;
  if (
    !withoutWildcard ||
    withoutWildcard.startsWith('.') ||
    withoutWildcard.includes('*') ||
    withoutWildcard.includes('..')
  ) {
    return null;
  }
  if (!/^[a-z0-9.-]+$/.test(withoutWildcard)) return null;
  const labels = withoutWildcard.split('.');
  if (labels.length < 2) return null;
  for (const label of labels) {
    if (!label || label.length > 63 || label.startsWith('-') || label.endsWith('-')) return null;
  }
  return trimmed;
}

/**
 * Matches a concrete hostname against an exact domain or strict `*.domain` wildcard.
 * Enforces leading-dot subdomain boundaries so `evil-microsoft.com` or
 * `catalog.update.microsoft.com.attacker.test` never match.
 */
export function matchesHostPattern(rawHostname: string, rawPattern: string): boolean {
  const host = String(rawHostname || '').trim().toLowerCase().replace(/\.+$/, '');
  const pattern = normalizeHostInput(rawPattern);
  if (!host || !pattern) return false;
  if (/\s|\/|@|\?|#|:\d|\*/.test(host)) return false;

  if (pattern.startsWith('*.')) {
    const suffix = pattern.slice(2);
    return host.length > suffix.length + 1 && host.endsWith(`.${suffix}`);
  }
  return host === pattern;
}

const BUILTIN_BINARY_DOWNLOAD_PATTERNS: string[] = Array.from(
  new Set(
    UPDATE_SOURCE_ENTRIES.filter((entry) => entry.allowBinaryDownload).map(
      (entry) => entry.hostPattern
    )
  )
);

/**
 * Checks whether a hostname belongs to PatchPilot's allowlisted Microsoft/CDN
 * binary download endpoints derived from `UPDATE_SOURCE_ENTRIES`.
 */
export function isAllowedMicrosoftDownloadHost(rawHostname: string): boolean {
  const host = String(rawHostname || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!host) return false;
  return BUILTIN_BINARY_DOWNLOAD_PATTERNS.some((pattern) => matchesHostPattern(host, pattern));
}

export function isAllowedUpdateSourceHost(
  rawHostname: string,
  customSources: CustomUpdateSource[] = [],
  options?: { binaryDownloadOnly?: boolean }
): boolean {
  const host = String(rawHostname || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!host) return false;
  const binaryOnly = Boolean(options?.binaryDownloadOnly);

  const matchesBuiltIn = UPDATE_SOURCE_ENTRIES.some(
    (entry) =>
      (!binaryOnly || entry.allowBinaryDownload) && matchesHostPattern(host, entry.hostPattern)
  );
  if (matchesBuiltIn) return true;

  return customSources.some(
    (entry) =>
      entry.enabled &&
      (!binaryOnly || entry.allowBinaryDownload) &&
      matchesHostPattern(host, entry.hostPattern)
  );
}

function extractHostnameFromUrlOrPattern(rawUrlOrHost: string): string | null {
  const trimmed = String(rawUrlOrHost || '').trim();
  if (!trimmed) return null;
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      return new URL(trimmed).hostname.toLowerCase().replace(/\.+$/, '');
    } catch {
      return null;
    }
  }
  return normalizeHostInput(trimmed);
}

export function findMatchingSourceEntries(
  rawUrlOrHost: string,
  customSources: CustomUpdateSource[] = []
): Array<UpdateSourceEntry | CustomUpdateSource> {
  const host = extractHostnameFromUrlOrPattern(rawUrlOrHost);
  if (!host) return [];
  const normalizedHost = host.startsWith('*.') ? host.slice(2) : host;
  const results: Array<UpdateSourceEntry | CustomUpdateSource> = [];
  for (const entry of UPDATE_SOURCE_ENTRIES) {
    if (
      matchesHostPattern(normalizedHost, entry.hostPattern) ||
      entry.hostPattern.toLowerCase() === host
    ) {
      results.push(entry);
    }
  }
  for (const custom of customSources) {
    if (!custom.enabled) continue;
    if (
      matchesHostPattern(normalizedHost, custom.hostPattern) ||
      custom.hostPattern.toLowerCase() === host
    ) {
      results.push(custom);
    }
  }
  return results;
}

export type ExportableUpdateSource = {
  id: string;
  category: UpdateSourceCategoryId;
  groupLabel: string;
  label: string;
  hostPattern: string;
  url?: string;
  protocol: UpdateSourceProtocol;
  usage: UpdateSourceUsage | 'custom';
  allowBinaryDownload: boolean;
  requiredFor: string;
  description: string;
};

function escapeCsvCell(value: string): string {
  const safe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  if (/[",\n\r]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function formatAllowlistExport(
  entries: ExportableUpdateSource[],
  format: 'txt' | 'csv' | 'json'
): string {
  if (format === 'json') {
    const uniqueHosts = Array.from(new Set(entries.map((e) => e.hostPattern)));
    return JSON.stringify(
      {
        exportedAt: new Date().toISOString(),
        totalEntries: entries.length,
        uniqueHostPatterns: uniqueHosts,
        entries: entries.map((e) => ({
          id: e.id,
          category: e.category,
          group: e.groupLabel,
          label: e.label,
          hostPattern: e.hostPattern,
          url: e.url || null,
          protocol: e.protocol,
          usage: e.usage,
          allowBinaryDownload: e.allowBinaryDownload,
          requiredFor: e.requiredFor,
          description: e.description,
        })),
      },
      null,
      2
    );
  }

  if (format === 'csv') {
    const header = [
      'Category',
      'Group',
      'Label',
      'Host Pattern',
      'Direct URL',
      'Protocol',
      'Type',
      'Binary Download',
      'Required For',
      'Description',
    ].join(',');
    const rows = entries.map((e) =>
      [
        e.category,
        e.groupLabel,
        e.label,
        e.hostPattern,
        e.url || '',
        e.protocol,
        e.usage,
        e.allowBinaryDownload ? 'Yes' : 'No',
        e.requiredFor,
        e.description,
      ]
        .map((cell) => escapeCsvCell(String(cell)))
        .join(',')
    );
    return [header, ...rows].join('\n');
  }

  const seen = new Set<string>();
  const lines: string[] = [
    '# PatchPilot Update Sources & Firewall Allowlist',
    `# Exported: ${new Date().toISOString()}`,
    '',
  ];
  const byCategory = new Map<UpdateSourceCategoryId, ExportableUpdateSource[]>();
  for (const entry of entries) {
    const list = byCategory.get(entry.category) || [];
    list.push(entry);
    byCategory.set(entry.category, list);
  }
  for (const [catId, list] of byCategory.entries()) {
    const meta = UPDATE_SOURCE_CATEGORIES.find((c) => c.id === catId);
    lines.push(`# ── ${meta ? meta.title : catId} ──`);
    for (const item of list) {
      if (seen.has(item.hostPattern)) continue;
      seen.add(item.hostPattern);
      lines.push(item.hostPattern);
    }
    lines.push('');
  }
  return lines.join('\n').trimEnd() + '\n';
}
