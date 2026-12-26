import { PATCH_FEED_URLS } from '../../shared/update-sources/index.ts';
import type { UpdateItem } from '../../shared/types/index.ts';
import { compareComparableVersions, isComparableVersion } from '../adapters/versions.ts';

export interface NvdCpeMatch {
  vulnerable?: boolean;
  criteria?: string;
  versionEndExcluding?: string;
  versionEndIncluding?: string;
}

export interface NvdConfigNode {
  operator?: string;
  cpeMatch?: NvdCpeMatch[];
  nodes?: NvdConfigNode[];
}

export interface NvdCveNode {
  id?: string;
  metrics?: {
    cvssMetricV31?: Array<{ cvssData?: { baseScore?: number } }>;
    cvssMetricV30?: Array<{ cvssData?: { baseScore?: number } }>;
  };
  configurations?: Array<{
    nodes?: NvdConfigNode[];
  }>;
}

export interface OsvVulnDocument {
  id?: string;
  affected?: Array<{
    package?: { name?: string; ecosystem?: string };
    ranges?: Array<{
      type?: string;
      events?: Array<{ introduced?: string; fixed?: string }>;
    }>;
  }>;
}

export interface EndoflifeCycleEntry {
  cycle?: string | number;
  releaseDate?: string;
  eol?: string | boolean;
  latest?: string;
  lts?: boolean | string;
}

export interface MsrcCvrfDocument {
  DocumentTitle?: { Value?: string };
  ProductTree?: {
    FullProductName?: Array<{ ProductID?: string; Value?: string }>;
    Branch?: MsrcBranchNode[];
  };
  Vulnerability?: Array<{
    CVE?: string;
    Title?: { Value?: string };
    CVSSScoreSets?: Array<{ BaseScore?: number; ProductID?: string[] }>;
    Threats?: Array<{
      Type?: number | string;
      Description?: { Value?: string };
      ProductID?: string[];
    }>;
    Remediations?: Array<{
      Type?: number | string;
      Description?: { Value?: string };
      URL?: string;
      ProductID?: string[];
      FixedBuild?: string;
      RestartRequired?: { Value?: string };
      Supercedence?: string;
    }>;
  }>;
}

interface MsrcBranchNode {
  ProductID?: string;
  Value?: string;
  Name?: string;
  Items?: MsrcBranchNode[];
}

export interface ParsedMsrcKbRemediation {
  kbId: string;
  fixedBuild: string;
  affectedProducts: string[];
  cves: string[];
  severity: UpdateItem['severity'];
  cvssScore: number;
  rebootRequired: boolean;
  supersededBy: string | null;
  title: string;
}

const COMMIT_HASH_RE = /^[0-9a-f]{12,}$/i;
const WINDOWS_BUILD_OR_DOT_RE = /\d+\.\d+/;

function isWindowsContext(affectedProducts?: string[], extraHint?: string): boolean {
  const joined = `${(affectedProducts ?? []).join(' ')} ${extraHint || ''}`.toLowerCase();
  return joined.includes('windows');
}

function isReasonableFixedVersion(candidate: string, windowsCtx = false): boolean {
  const trimmed = candidate.trim();
  if (!trimmed || COMMIT_HASH_RE.test(trimmed)) return false;
  if (!isComparableVersion(trimmed)) return false;
  if (windowsCtx) {
    // Windows OS builds must be dotted NT versions/builds (e.g. 10.0.20348.2966 or 22631.4602),
    // never OS marketing labels like "11", "10.0", "2022", or "2019".
    return /^(?:10\.0\.)?\d{5}(?:\.\d+)?$/.test(trimmed);
  }
  return WINDOWS_BUILD_OR_DOT_RE.test(trimmed) || /^\d{2,}$/.test(trimmed);
}

function pickHighestVersion(versions: string[]): string | null {
  let best: string | null = null;
  for (const v of versions) {
    if (!best) {
      best = v;
      continue;
    }
    const cmp = compareComparableVersions(v, best);
    if (cmp === 1) best = v;
  }
  return best;
}

function normalizeProductTokens(affectedProducts?: string[]): string[] {
  const tokens = new Set<string>();
  for (const raw of affectedProducts ?? []) {
    const norm = raw.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
    if (norm.length < 3) continue;
    tokens.add(norm);
    if (/\bfortigate\b/.test(norm)) tokens.add('fortios');
    if (/\bfortios\b/.test(norm)) tokens.add('fortinet fortios');
    if (/\bios\s*xe\b/.test(norm)) tokens.add('ios xe');
    if (/\bpan\s*os\b/.test(norm)) tokens.add('pan os');
    if (/\bnx\s*os\b/.test(norm)) tokens.add('nx os');
  }
  return Array.from(tokens);
}

function matchesCpeCriteria(criteria: string, productTokens: string[]): boolean {
  if (productTokens.length === 0) return true;
  const cpeNormalized = criteria.toLowerCase().replace(/[_:-]+/g, ' ');
  return productTokens.some((tok) => {
    if (cpeNormalized.includes(tok)) return true;
    const words = tok.split(/\s+/).filter((w) => w.length >= 4);
    return words.length > 0 && words.every((w) => cpeNormalized.includes(w));
  });
}

function walkNvdNodes(nodes: NvdConfigNode[] | undefined, visitor: (match: NvdCpeMatch) => void): void {
  if (!Array.isArray(nodes)) return;
  for (const node of nodes) {
    for (const m of node.cpeMatch ?? []) visitor(m);
    if (node.nodes?.length) walkNvdNodes(node.nodes, visitor);
  }
}

export function extractFixedVersionFromNvdCve(
  cveNode: NvdCveNode | undefined | null,
  affectedProducts?: string[]
): string | null {
  if (!cveNode?.configurations?.length) return null;
  const productTokens = normalizeProductTokens(affectedProducts);
  const winCtx = isWindowsContext(affectedProducts);

  const matchedVersions: string[] = [];
  const allVersions: string[] = [];

  for (const cfg of cveNode.configurations) {
    walkNvdNodes(cfg.nodes, (m) => {
      if (m.vulnerable === false || !m.versionEndExcluding) return;
      const candidate = m.versionEndExcluding.trim();
      if (!isReasonableFixedVersion(candidate, winCtx)) return;
      allVersions.push(candidate);
      if (m.criteria && matchesCpeCriteria(m.criteria, productTokens)) {
        matchedVersions.push(candidate);
      }
    });
  }

  return pickHighestVersion(matchedVersions) ?? pickHighestVersion(allVersions);
}

export function extractFixedVersionFromOsvVuln(
  osvDoc: OsvVulnDocument | undefined | null,
  affectedProducts?: string[]
): string | null {
  if (!osvDoc?.affected?.length) return null;
  const productTokens = normalizeProductTokens(affectedProducts);
  const winCtx = isWindowsContext(affectedProducts);

  const matchedVersions: string[] = [];
  const allVersions: string[] = [];

  for (const aff of osvDoc.affected) {
    const pkgText = `${aff.package?.name || ''} ${aff.package?.ecosystem || ''}`
      .toLowerCase()
      .replace(/[_:/-]+/g, ' ');
    const pkgMatches =
      productTokens.length > 0 &&
      productTokens.some((tok) => {
        if (pkgText.includes(tok)) return true;
        const words = tok.split(/\s+/).filter((w) => w.length >= 4);
        return words.length > 0 && words.every((w) => pkgText.includes(w));
      });

    for (const range of aff.ranges ?? []) {
      if ((range.type || '').toUpperCase() === 'GIT') continue;
      for (const ev of range.events ?? []) {
        const candidate = (ev.fixed || '').trim();
        if (!candidate || !isReasonableFixedVersion(candidate, winCtx)) continue;
        allVersions.push(candidate);
        if (pkgMatches) matchedVersions.push(candidate);
      }
    }
  }

  return pickHighestVersion(matchedVersions) ?? pickHighestVersion(allVersions);
}

// Strictly OS, Server OS, Hypervisor, and Network Firmware slugs — intentionally excludes 3rd-party desktop apps.
const OS_FIRMWARE_EOL_RULES: Array<{ slug: string; pattern: RegExp }> = [
  { slug: 'ubuntu', pattern: /\bubuntu\b/i },
  { slug: 'debian', pattern: /\bdebian\b/i },
  { slug: 'rhel', pattern: /\b(?:red hat enterprise linux|rhel)\b/i },
  { slug: 'rocky-linux', pattern: /\brocky linux\b/i },
  { slug: 'almalinux', pattern: /\balmalinux\b/i },
  { slug: 'centos', pattern: /\bcentos\b/i },
  { slug: 'macos', pattern: /\b(?:macos|mac os x|os x)\b/i },
  { slug: 'fortios', pattern: /\b(?:fortios|fortigate)\b/i },
  { slug: 'pan-os', pattern: /\b(?:pan-os|panos|palo alto)\b/i },
  { slug: 'ios-xe', pattern: /\b(?:ios[\s-]xe|cisco ios xe)\b/i },
  { slug: 'vmware-esxi', pattern: /\b(?:vmware esxi|esxi)\b/i },
  { slug: 'windows-server', pattern: /\bwindows server\b/i },
  { slug: 'windows', pattern: /\bwindows (?:10|11)\b/i },
];

export function inferOsFirmwareEndoflifeSlug(
  affectedProducts: string[],
  title?: string,
  vendor?: string
): { slug: string; cycleHint: string | null } | null {
  const combined = `${affectedProducts.join(' ')} ${title || ''} ${vendor || ''}`;
  for (const rule of OS_FIRMWARE_EOL_RULES) {
    if (!rule.pattern.test(combined)) continue;
    let cycleHint: string | null = null;
    if (rule.slug === 'windows-server') {
      cycleHint = combined.match(/\b(2016|2019|2022|2025)\b/)?.[1] ?? null;
    } else if (rule.slug === 'windows') {
      cycleHint = combined.match(/\b(10|11)\b/)?.[1] ?? null;
    } else {
      cycleHint = combined.match(/\b(\d+\.\d+|\d{2})\b/)?.[1] ?? null;
    }
    return { slug: rule.slug, cycleHint };
  }
  return null;
}

export function extractFixedVersionFromEndoflife(
  releases: EndoflifeCycleEntry[] | undefined | null,
  slug: string,
  cycleHint?: string | null
): string | null {
  if (!Array.isArray(releases) || releases.length === 0) return null;
  const winCtx = slug === 'windows' || slug === 'windows-server';

  const valid = releases.filter((r) => {
    const latest = typeof r.latest === 'string' ? r.latest.trim() : '';
    return latest.length > 0 && isReasonableFixedVersion(latest, winCtx);
  });
  if (valid.length === 0) return null;

  if (cycleHint) {
    const hintLower = cycleHint.trim().toLowerCase();
    const cycleMatch = valid.find((r) => String(r.cycle ?? '').trim().toLowerCase().startsWith(hintLower));
    if (cycleMatch?.latest) return cycleMatch.latest.trim();
  }

  // Prefer currently supported (non-EOL) or most recent release cycle
  const todayIso = new Date().toISOString().slice(0, 10);
  const supported = valid.filter(
    (r) => r.eol === false || (typeof r.eol === 'string' && r.eol >= todayIso)
  );
  const pool = supported.length > 0 ? supported : valid;
  const sorted = pool
    .slice()
    .sort((a, b) => (b.releaseDate || '').localeCompare(a.releaseDate || ''));
  return sorted[0]?.latest?.trim() ?? null;
}

function collectBranchProducts(nodes: MsrcBranchNode[] | undefined, map: Map<string, string>) {
  if (!Array.isArray(nodes)) return;
  for (const node of nodes) {
    if (node.ProductID && node.Value) {
      map.set(node.ProductID.trim(), node.Value.trim());
    }
    if (node.Items) collectBranchProducts(node.Items, map);
  }
}

export function normalizeMsrcProductName(rawProductName: string): string | null {
  let clean = rawProductName.trim().replace(/\s+/g, ' ');
  if (!clean) return null;

  // Strip architecture / installation-edition noise so product names match endpoint OS strings cleanly
  clean = clean
    .replace(/\s+for\s+(?:x64|32-bit|arm64|itanium)-based systems/gi, '')
    .replace(/\s*\((?:server core installation|hotpatch)\)/gi, '')
    .replace(/,\s*(2[0-9]h[12])\s+edition/gi, ' Version $1')
    .replace(/\s+/g, ' ')
    .trim();

  if (!clean || clean.length < 3) return null;
  // Normalize Windows 10/11 / Server product strings; keep only Microsoft OS/Server/Core platform families
  if (/^windows (?:10|11|server)/i.test(clean)) {
    return clean;
  }
  return null;
}

function severityRank(s: UpdateItem['severity']): number {
  if (s === 'Critical') return 4;
  if (s === 'Important') return 3;
  if (s === 'Moderate') return 2;
  return 1;
}

function parseMsrcSeverity(raw: string | undefined): UpdateItem['severity'] {
  const lower = (raw || '').toLowerCase();
  if (lower.includes('critical')) return 'Critical';
  if (lower.includes('important') || lower.includes('high')) return 'Important';
  if (lower.includes('moderate') || lower.includes('medium')) return 'Moderate';
  if (lower.includes('low')) return 'Low';
  return 'Important';
}

export function extractMsrcCvrfDetails(cvrfDoc: MsrcCvrfDocument | null | undefined): {
  cves: string[];
  remediations: ParsedMsrcKbRemediation[];
} {
  if (!cvrfDoc) return { cves: [], remediations: [] };

  const productNameById = new Map<string, string>();
  for (const fp of cvrfDoc.ProductTree?.FullProductName ?? []) {
    if (fp.ProductID && fp.Value) {
      productNameById.set(fp.ProductID.trim(), fp.Value.trim());
    }
  }
  collectBranchProducts(cvrfDoc.ProductTree?.Branch, productNameById);

  const allCves = new Set<string>();
  const groupedByKbAndBuild = new Map<
    string,
    {
      kbId: string;
      fixedBuild: string;
      products: Set<string>;
      cves: Set<string>;
      severity: UpdateItem['severity'];
      cvssScore: number;
      rebootRequired: boolean;
      supersededBy: string | null;
    }
  >();

  for (const vuln of cvrfDoc.Vulnerability ?? []) {
    const cve = (vuln.CVE || '').trim().toUpperCase();
    const validCve = /^CVE-\d{4}-\d{4,}$/.test(cve) ? cve : null;
    if (validCve && allCves.size < 250) allCves.add(validCve);

    let maxCvss = 0;
    for (const cs of vuln.CVSSScoreSets ?? []) {
      if (typeof cs.BaseScore === 'number' && Number.isFinite(cs.BaseScore) && cs.BaseScore > maxCvss) {
        maxCvss = cs.BaseScore;
      }
    }

    let vulnSeverity: UpdateItem['severity'] =
      maxCvss >= 9.0 ? 'Critical' : maxCvss >= 7.0 ? 'Important' : maxCvss >= 4.0 ? 'Moderate' : 'Important';
    for (const t of vuln.Threats ?? []) {
      if (t.Type === 3 || String(t.Type || '').toLowerCase() === 'severity') {
        const parsed = parseMsrcSeverity(t.Description?.Value);
        if (severityRank(parsed) > severityRank(vulnSeverity)) vulnSeverity = parsed;
      }
    }

    for (const rem of vuln.Remediations ?? []) {
      const fixedBuild = (rem.FixedBuild || '').trim();
      if (!fixedBuild || !isReasonableFixedVersion(fixedBuild, true)) continue;

      const rawDesc = (rem.Description?.Value || '').trim();
      const rawUrl = (rem.URL || '').trim();
      const kbDigits =
        rawDesc.match(/\bKB(\d{4,})\b/i)?.[1] ??
        rawDesc.match(/^(\d{6,})$/)?.[1] ??
        rawUrl.match(/\bKB(\d{4,})\b/i)?.[1];
      if (!kbDigits) continue;
      const kbId = `KB${kbDigits}`;

      const normalizedProducts = new Set<string>();
      for (const pid of rem.ProductID ?? []) {
        const rawName = productNameById.get(String(pid).trim());
        if (!rawName) continue;
        const norm = normalizeMsrcProductName(rawName);
        if (norm) normalizedProducts.add(norm);
      }
      if (normalizedProducts.size === 0) continue;

      const groupKey = `${kbId}::${fixedBuild}`;
      let entry = groupedByKbAndBuild.get(groupKey);
      if (!entry) {
        entry = {
          kbId,
          fixedBuild,
          products: new Set<string>(),
          cves: new Set<string>(),
          severity: vulnSeverity,
          cvssScore: maxCvss > 0 ? maxCvss : vulnSeverity === 'Critical' ? 8.8 : 7.5,
          rebootRequired: (rem.RestartRequired?.Value || 'Yes').toLowerCase() !== 'no',
          supersededBy: rem.Supercedence?.trim() ? `KB${rem.Supercedence.trim().replace(/^KB/i, '')}` : null,
        };
        groupedByKbAndBuild.set(groupKey, entry);
      }
      for (const p of normalizedProducts) entry.products.add(p);
      if (validCve) entry.cves.add(validCve);
      if (severityRank(vulnSeverity) > severityRank(entry.severity)) entry.severity = vulnSeverity;
      if (maxCvss > entry.cvssScore) entry.cvssScore = maxCvss;
      if ((rem.RestartRequired?.Value || '').toLowerCase() === 'yes') entry.rebootRequired = true;
    }
  }

  const remediations: ParsedMsrcKbRemediation[] = Array.from(groupedByKbAndBuild.values())
    .map((g) => {
      const affectedProducts = Array.from(g.products).sort();
      const prodLabel = affectedProducts.slice(0, 2).join(' / ');
      const suffix = affectedProducts.length > 2 ? ` (+${affectedProducts.length - 2})` : '';
      return {
        kbId: g.kbId,
        fixedBuild: g.fixedBuild,
        affectedProducts,
        cves: Array.from(g.cves),
        severity: g.severity,
        cvssScore: Math.round(g.cvssScore * 10) / 10,
        rebootRequired: g.rebootRequired,
        supersededBy: g.supersededBy,
        title: `${prodLabel}${suffix} Security Update (${g.kbId})`,
      };
    })
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || b.cves.length - a.cves.length);

  return { cves: Array.from(allCves), remediations };
}

export async function fetchFixedVersionFromOsv(
  cveId: string,
  affectedProducts: string[],
  fetchJson: (url: string, timeoutMs: number, signal?: AbortSignal) => Promise<unknown | null>,
  signal?: AbortSignal
): Promise<string | null> {
  const cleanCve = cveId.trim().toUpperCase();
  if (!/^CVE-\d{4}-\d{4,}$/.test(cleanCve) || signal?.aborted) return null;
  const doc = (await fetchJson(PATCH_FEED_URLS.osvVulnUrl(cleanCve), 3500, signal)) as OsvVulnDocument | null;
  return extractFixedVersionFromOsvVuln(doc, affectedProducts);
}

export async function fetchFixedVersionFromEndoflife(
  slug: string,
  cycleHint: string | null,
  cache: Map<string, EndoflifeCycleEntry[]>,
  fetchJson: (url: string, timeoutMs: number, signal?: AbortSignal) => Promise<unknown | null>,
  signal?: AbortSignal
): Promise<string | null> {
  if (signal?.aborted) return null;
  let releases = cache.get(slug);
  if (!releases) {
    const doc = (await fetchJson(PATCH_FEED_URLS.endoflifeProductUrl(slug), 3500, signal)) as
      | EndoflifeCycleEntry[]
      | null;
    releases = Array.isArray(doc) ? doc : [];
    cache.set(slug, releases);
  }
  return extractFixedVersionFromEndoflife(releases, slug, cycleHint);
}
