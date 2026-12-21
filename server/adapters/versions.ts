import type { Asset, UpdateItem } from '../../shared/types.ts';

export const UNSPECIFIED_TARGET_VERSION = 'Unspecified (verify advisory)';

const NON_VERSION_PLACEHOLDERS = new Set([
  '', 'unknown', 'unspecified', 'n/a', 'na', 'none', 'tbd', 'latest',
  'latest patched release', 'latest release', 'vendor advisory', 'see advisory',
  'unversioned', UNSPECIFIED_TARGET_VERSION.toLowerCase(),
]);

const GENERIC_PRODUCT_TOKENS = new Set([
  'linux', 'windows', 'unix', 'macos', 'darwin', 'firmware', 'software', 'server',
  'os', 'network', 'router', 'switch', 'application', 'endpoint', 'system', 'device',
  'kernel', 'driver', 'bios', 'uefi', 'all', 'multiple', 'various', 'unspecified',
]);

const MSRC_BULLETIN_RE = /^\d{4}-(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)(?:\b|[-_])/i;
const SAFE_DEBIAN_PKG_RE = /^[a-z0-9][a-z0-9+.-]{1,127}$/;

export function isValidDebianPackageName(name: string): boolean {
  return SAFE_DEBIAN_PKG_RE.test(name.trim());
}

export function normalizePackageName(name: string): string {
  return name.trim().toLowerCase().replace(/:[a-z0-9][a-z0-9-]*$/i, '');
}

export function extractComparableVersionToken(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();
  if (
    !trimmed ||
    NON_VERSION_PLACEHOLDERS.has(lower) ||
    lower.includes('latest patched') ||
    lower.includes('verify advisory') ||
    lower.includes('see advisory') ||
    lower.includes('vendor patch') ||
    MSRC_BULLETIN_RE.test(trimmed)
  ) {
    return null;
  }
  if (trimmed.split(/\s+/).length > 2) return null;

  const direct = trimmed.match(/^(?:v|rel[-_ ]?)?(\d+(?::\d+)?(?:[._+-~][0-9a-zA-Z]+)*)$/i);
  if (direct?.[1]) return direct[1];

  const prefixed = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+._-]*)[ /]+(?:v)?(\d+(?::\d+)?(?:[._+-~][0-9a-zA-Z]+)*)$/i);
  if (prefixed && !/\d/.test(prefixed[1]) && prefixed[2]) return prefixed[2];
  return null;
}

export function isComparableVersion(raw: string | null | undefined): boolean {
  return extractComparableVersionToken(raw) !== null;
}

function splitEpoch(token: string): { epoch: number | null; rest: string } {
  const idx = token.indexOf(':');
  if (idx > 0 && /^\d+$/.test(token.slice(0, idx))) {
    return { epoch: Number(token.slice(0, idx)), rest: token.slice(idx + 1) };
  }
  return { epoch: null, rest: token };
}

export function compareComparableVersions(
  installed: string | null | undefined,
  target: string | null | undefined
): -1 | 0 | 1 | null {
  const tokA = extractComparableVersionToken(installed);
  const tokB = extractComparableVersionToken(target);
  if (!tokA || !tokB) return null;

  const a = splitEpoch(tokA);
  const b = splitEpoch(tokB);
  if (a.epoch !== null && b.epoch !== null && a.epoch !== b.epoch) {
    return a.epoch > b.epoch ? 1 : -1;
  }

  const aNums = a.rest.split(/[^0-9]+/).filter(Boolean).map(Number);
  const bNums = b.rest.split(/[^0-9]+/).filter(Boolean).map(Number);
  const len = Math.max(aNums.length, bNums.length);
  if (len === 0) return null;

  for (let i = 0; i < len; i++) {
    const av = aNums[i] ?? 0;
    const bv = bNums[i] ?? 0;
    if (av > bv) return 1;
    if (av < bv) return -1;
  }
  return 0;
}

export function compareLooseVersions(installed: string, target: string): boolean {
  const cmp = compareComparableVersions(installed, target);
  if (cmp !== null) return cmp >= 0;

  const instTrim = (installed || '').trim();
  const targTrim = (target || '').trim();
  if (
    !instTrim || !targTrim ||
    NON_VERSION_PLACEHOLDERS.has(instTrim.toLowerCase()) ||
    NON_VERSION_PLACEHOLDERS.has(targTrim.toLowerCase()) ||
    MSRC_BULLETIN_RE.test(instTrim) || MSRC_BULLETIN_RE.test(targTrim)
  ) {
    return false;
  }
  return !/\d/.test(instTrim) && !/\d/.test(targTrim) ? instTrim === targTrim : false;
}

export function findExactInstalledPackage<T extends { name: string }>(
  packages: T[],
  update: Pick<UpdateItem, 'affectedProducts'>
): T | undefined {
  const productSet = new Set(
    update.affectedProducts.map(normalizePackageName).filter((p) => p.length >= 2 && !GENERIC_PRODUCT_TOKENS.has(p))
  );
  if (productSet.size === 0) return undefined;
  return packages.find((pkg) => {
    const norm = normalizePackageName(pkg.name);
    return norm.length >= 2 && productSet.has(norm);
  });
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function doesAssetMatchAffectedProduct(asset: Asset, product: string): boolean {
  const normalized = product.trim().toLowerCase().replace(/\s+/g, ' ');
  if (normalized.length < 3 || GENERIC_PRODUCT_TOKENS.has(normalized)) return false;

  const manufacturerLower = (asset.manufacturer || '').trim().toLowerCase().replace(/\s+/g, ' ');
  if (manufacturerLower && normalized === manufacturerLower) return false;

  const pattern = new RegExp(`(?:^|[^a-z0-9])${escapeRegex(normalized)}(?:$|[^a-z0-9])`, 'i');
  if (pattern.test(asset.osOrFirmwareVersion || '')) return true;

  const modelStr = (asset.model || '').trim();
  if (modelStr && modelStr.toLowerCase() !== 'unknown' && modelStr.toLowerCase() !== 'managed endpoint') {
    if (pattern.test(`${asset.manufacturer || ''} ${modelStr}`) || pattern.test(modelStr)) return true;
  }
  return false;
}

export function extractVersionAfterProduct(text: string, product: string): string | null {
  const normalized = product.trim().replace(/\s+/g, ' ');
  if (!normalized) return null;
  const re = new RegExp(
    `(?:^|[^a-z0-9])${escapeRegex(normalized)}\\s*(?:version\\s+|ver\\.?\\s+|v)?(\\d+\\.\\d+(?:[._+-~][0-9a-zA-Z]+)*)`,
    'i'
  );
  const match = text.match(re);
  return match?.[1] && isComparableVersion(match[1]) ? match[1] : null;
}

export function extractFixedVersionFromText(text: string): string | null {
  if (!text) return null;
  const re =
    /(?:upgrade|update|patch|fixed\s+in|patched\s+in|remediated\s+in)\s+(?:to\s+)?(?:version\s+|v)?(\d+\.\d+(?:\.\d+)*(?:[._+-~][0-9a-zA-Z]+)?)/i;
  const match = text.match(re);
  return match?.[1] && isComparableVersion(match[1]) ? match[1] : null;
}
