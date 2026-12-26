import type { Asset, UpdateItem } from '../../shared/types/index.ts';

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
  // Reject bare git commit hashes (e.g. 12-40 char hex strings from OSV git ranges)
  if (/^[0-9a-f]{12,}$/i.test(trimmed)) return null;

  const direct = trimmed.match(/^(?:v|rel[-_ ]?)?(\d+(?::\d+)?(?:[._+~-][0-9a-zA-Z]+)*)$/i);
  if (direct?.[1]) return direct[1];

  const prefixed = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+._-]*)[ /]+(?:v)?(\d+(?::\d+)?(?:[._+~-][0-9a-zA-Z]+)*)$/i);
  if (prefixed && !/\d/.test(prefixed[1]) && prefixed[2]) return prefixed[2];
  return null;
}

/**
 * Extracts a comparable version token from dirty real-world BIOS, firmware, or banner strings
 * such as Lenovo "N3CET49W (1.29 )", Dell "1.14.0 (N3CET49W)", or "FortiGate-60F v7.2.4,build1396".
 */
export function extractComparableFirmwareOrBiosVersion(raw: string | null | undefined): string | null {
  const direct = extractComparableVersionToken(raw);
  if (direct) return direct;
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || NON_VERSION_PLACEHOLDERS.has(trimmed.toLowerCase())) return null;

  // Nested AD Windows build: "10.0 (22631)" -> "10.0.22631"
  const adBuild = trimmed.match(/\b10\.0\s*\(\s*(\d{5}(?:\.\d+)?)\s*\)/);
  if (adBuild?.[1]) return `10.0.${adBuild[1]}`;

  // Parenthesized dotted version (Lenovo "N3CET49W (1.29 )", HP, etc.)
  const paren = trimmed.match(/\(\s*(?:(?:os\s+)?build\s+|rev\.?\s*|v)?(\d+\.\d+(?:[._+~-][0-9a-zA-Z]+)*)\s*\)/i);
  if (paren?.[1] && isComparableVersion(paren[1])) return paren[1];

  // Explicit "Version X.Y.Z" or standalone vX.Y.Z inside a banner
  const verMatch =
    trimmed.match(/(?:version|ver\.?)\s+v?(\d+\.\d+(?:[._+~-][0-9a-zA-Z]+)*)/i) ||
    trimmed.match(/\bv(\d+\.\d+(?:[._+~-][0-9a-zA-Z]+)*)/i) ||
    trimmed.match(/\b(\d+\.\d+(?:[._+~-][0-9a-zA-Z]+)+)\b/);
  if (verMatch?.[1] && isComparableVersion(verMatch[1])) return verMatch[1];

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

function extractTrailingReleaseLetter(token: string): string {
  const m = token.match(/\d([a-z])$/i);
  return m ? m[1].toLowerCase() : '';
}

function isNt10FullBuild(nums: number[]): boolean {
  return nums.length >= 3 && nums[0] === 10 && nums[1] === 0 && nums[2] >= 10240 && nums[2] <= 99999;
}

function isShortWindowsBuild(nums: number[]): boolean {
  return nums.length >= 1 && nums.length <= 2 && nums[0] >= 10240 && nums[0] <= 99999;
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

  let aNums = a.rest.split(/[^0-9]+/).filter(Boolean).map(Number);
  let bNums = b.rest.split(/[^0-9]+/).filter(Boolean).map(Number);
  if (aNums.length === 0 || bNums.length === 0) return null;

  // Align 2-part Windows builds (e.g. "22631.4317") with 4-part NT 10.0 builds ("10.0.22631.4602")
  if (isShortWindowsBuild(aNums) && isNt10FullBuild(bNums)) {
    aNums = [10, 0, ...aNums];
  } else if (isNt10FullBuild(aNums) && isShortWindowsBuild(bNums)) {
    bNums = [10, 0, ...bNums];
  }

  const len = Math.max(aNums.length, bNums.length);
  for (let i = 0; i < len; i++) {
    const av = aNums[i] ?? 0;
    const bv = bNums[i] ?? 0;
    if (av > bv) return 1;
    if (av < bv) return -1;
  }

  // Tie-break single-letter vendor maintenance releases like 17.9.4 vs 17.9.4a vs 17.9.4b
  const letterA = extractTrailingReleaseLetter(a.rest);
  const letterB = extractTrailingReleaseLetter(b.rest);
  if (letterA !== letterB) {
    if (!letterA) return -1;
    if (!letterB) return 1;
    return letterA > letterB ? 1 : -1;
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

const WINDOWS_BUILD_TO_RELEASE: Record<number, string> = {
  14393: '1607',
  17763: '1809',
  19044: '21h2',
  19045: '22h2',
  20348: '21h2',
  22000: '21h2',
  22621: '22h2',
  22631: '23h2',
  25398: '23h2',
  26100: '24h2',
};

function parseWindowsProductSpec(value: string): { base: string; release: string | null } | null {
  const match = value.match(/\b(windows server \d{4}|windows (?:10|11))\b/i);
  if (!match?.[1]) return null;
  const base = match[1].toLowerCase().replace(/\s+/g, ' ');
  const relMatch = value.match(/\b(1[5-9]0\d|2[0-9]h[12]|1[5-9]h[12])\b/i);
  let release = relMatch?.[1]?.toLowerCase() ?? null;
  if (!release) {
    const buildMatch = value.match(/\b(?:10\.0(?:\.|\s*\()\s*)?(\d{5})(?:\.\d+)?\b/);
    const buildNum = buildMatch?.[1] ? Number(buildMatch[1]) : 0;
    if (buildNum && WINDOWS_BUILD_TO_RELEASE[buildNum]) {
      release = WINDOWS_BUILD_TO_RELEASE[buildNum];
    }
  }
  return { base, release };
}

const NETWORK_PRODUCT_ALIAS_PATTERNS: Array<{ productRe: RegExp; assetRe: RegExp }> = [
  {
    productRe: /\b(?:cisco\s+)?ios[\s_-]*xe\b/i,
    assetRe: /(?:ios[\s_-]*xe|iosxe|cat9k_iosxe|csr1000v|c8000v)/i,
  },
  {
    productRe: /\b(?:cisco\s+)?ios[\s_-]*xr\b/i,
    assetRe: /(?:ios[\s_-]*xr|iosxr)/i,
  },
  {
    productRe: /\b(?:cisco\s+)?nx[\s_-]*os\b/i,
    assetRe: /(?:nx[\s_-]*os|nxos|nexus)/i,
  },
  {
    productRe: /\bforti(?:os|gate)\b/i,
    assetRe: /\b(?:fortios|fortigate(?:-\S+)?|fortiproxy)\b/i,
  },
  {
    productRe: /\b(?:palo alto(?:\s+networks)?\s+)?pan[\s_-]*os\b/i,
    assetRe: /\b(?:pan[\s_-]*os|panos)\b/i,
  },
  {
    productRe: /\b(?:vmware\s+)?esxi\b/i,
    assetRe: /\b(?:vmware\s+)?esxi\b/i,
  },
  {
    productRe: /\b(?:juniper\s+)?junos(?:\s+os)?\b/i,
    assetRe: /\bjunos\b/i,
  },
];

export function doesAssetMatchAffectedProduct(asset: Asset, product: string): boolean {
  const normalized = product.trim().toLowerCase().replace(/\s+/g, ' ');
  if (normalized.length < 3 || GENERIC_PRODUCT_TOKENS.has(normalized)) return false;

  const manufacturerLower = (asset.manufacturer || '').trim().toLowerCase().replace(/\s+/g, ' ');
  if (manufacturerLower && normalized === manufacturerLower) return false;

  const osStr = asset.osOrFirmwareVersion || '';
  const pattern = new RegExp(`(?:^|[^a-z0-9])${escapeRegex(normalized)}(?:$|[^a-z0-9])`, 'i');
  if (pattern.test(osStr)) return true;

  // Match Windows edition strings like "Microsoft Windows 11 Pro 23H2" against "Windows 11 Version 23H2"
  // and Active Directory strings like "Windows 11 Enterprise (10.0 (22631))"
  const prodWin = parseWindowsProductSpec(normalized);
  const assetWin = parseWindowsProductSpec(osStr);
  if (prodWin && assetWin && prodWin.base === assetWin.base) {
    if (!prodWin.release) return true;
    if (assetWin.release) return prodWin.release === assetWin.release;
  }

  const modelStr = (asset.model || '').trim();
  const hardwareCombined =
    modelStr && modelStr.toLowerCase() !== 'unknown' && modelStr.toLowerCase() !== 'managed endpoint'
      ? `${osStr} ${asset.manufacturer || ''} ${modelStr}`
      : osStr;

  // Match network OS / appliance aliases (e.g. FortiGate-60F -> FortiOS, CAT9K_IOSXE -> Cisco IOS XE)
  for (const rule of NETWORK_PRODUCT_ALIAS_PATTERNS) {
    if (rule.productRe.test(normalized) && rule.assetRe.test(hardwareCombined)) {
      return true;
    }
  }

  if (modelStr && modelStr.toLowerCase() !== 'unknown' && modelStr.toLowerCase() !== 'managed endpoint') {
    if (pattern.test(`${asset.manufacturer || ''} ${modelStr}`) || pattern.test(modelStr)) return true;
  }
  return false;
}

export function extractVersionAfterProduct(text: string, product: string): string | null {
  const normalized = product.trim().replace(/\s+/g, ' ');
  if (!normalized || !text) return null;

  // Handle Active Directory nested build notation before direct regex grabs bare "10.0":
  // e.g. "Windows 11 Enterprise (10.0 (22631))" or "Windows Server 2022 Standard (10.0 (20348))"
  const adNestedBuild = text.match(/\b10\.0\s*\(\s*(\d{5}(?:\.\d+)?)\s*\)/);
  if (adNestedBuild?.[1]) {
    return `10.0.${adNestedBuild[1]}`;
  }

  const directRe = new RegExp(
    `(?:^|[^a-z0-9])${escapeRegex(normalized)}\\s*(?:\\(\\s*(?:os\\s+)?build\\s+|\\(\\s*|version\\s+|ver\\.?\\s+|v)?(\\d+\\.\\d+(?:[._+~-][0-9a-zA-Z]+)*)`,
    'i'
  );
  const directMatch = text.match(directRe);
  if (directMatch?.[1] && isComparableVersion(directMatch[1])) return directMatch[1];

  // Handle Windows strings with edition / feature tag between OS name and parenthesized build:
  // e.g. "Microsoft Windows 11 Pro 23H2 (Build 10.0.22631.4317)" or "Windows Server 2022 Standard (10.0.20348.2227)"
  const prodWin = parseWindowsProductSpec(normalized);
  if (prodWin) {
    const winTailRe = new RegExp(
      `(?:^|[^a-z0-9])${escapeRegex(prodWin.base)}(?:[^\\d(\\n]{0,60}|[^(\\n]{0,60}?\\b\\d{2}h[12]\\b[^(\\n]{0,20})\\(\\s*(?:(?:os\\s+)?build\\s+)?(?:v)?(\\d+\\.\\d+(?:[._+~-][0-9a-zA-Z]+)*)`,
      'i'
    );
    const winMatch = text.match(winTailRe);
    if (winMatch?.[1] && isComparableVersion(winMatch[1])) return winMatch[1];

    const fallbackBuildMatch = text.match(/\(\s*(?:(?:os\s+)?build\s+)?(?:v)?(10\.0\.\d{5}(?:\.\d+)?|\d{5}\.\d+)\s*\)/i);
    if (fallbackBuildMatch?.[1] && isComparableVersion(fallbackBuildMatch[1])) return fallbackBuildMatch[1];
  }

  // Handle real SNMP / SSH appliance banners such as:
  // "Cisco IOS Software ... (CAT9K_IOSXE), Version 17.9.4a, RELEASE SOFTWARE"
  // "FortiGate-60F v7.2.4,build1396,230315 (GA.M)"
  const bannerVerMatch =
    text.match(/(?:,\s*|\b)Version\s+v?(\d+\.\d+(?:[._+~-][0-9a-zA-Z]+)*)/i) ||
    text.match(/\bv(\d+\.\d+(?:\.\d+)*(?:-[0-9a-zA-Z]+)?)/i) ||
    text.match(/\(\s*v?(\d+\.\d+(?:\.\d+)+)\s*\)/);
  if (bannerVerMatch?.[1] && isComparableVersion(bannerVerMatch[1])) {
    return bannerVerMatch[1];
  }

  return null;
}

export function extractFixedVersionFromText(text: string): string | null {
  if (!text) return null;
  const re =
    /(?:upgrade|update|patch|migrate|remediated?\s+in|fixed\s+in|patched\s+in|resolved\s+in|addressed\s+in)\s+(?:to\s+)?(?:[a-zA-Z][a-zA-Z0-9_-]{1,20}\s+){0,3}?(?:to\s+)?(?:version\s+|release\s+|rel\.?\s+|v)?(\d+\.\d+(?:\.\d+)*(?:[._+~-][0-9a-zA-Z]+)?)/i;
  const match = text.match(re);
  return match?.[1] && isComparableVersion(match[1]) ? match[1] : null;
}
