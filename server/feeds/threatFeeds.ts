import crypto from 'node:crypto';
import type { Asset, InstalledSoftware, PatchPilotDatabase, UpdateItem } from '../../shared/types/index.ts';
import { PATCH_FEED_URLS } from '../../shared/update-sources/index.ts';
import {
  doesAssetMatchAffectedProduct,
  extractFixedVersionFromText,
  isComparableVersion,
  UNSPECIFIED_TARGET_VERSION,
} from '../adapters/index.ts';
import {
  extractFixedVersionFromNvdCve,
  extractMsrcCvrfDetails,
  fetchFixedVersionFromEndoflife,
  fetchFixedVersionFromOsv,
  inferOsFirmwareEndoflifeSlug,
  type EndoflifeCycleEntry,
  type MsrcCvrfDocument,
  type NvdCveNode,
} from './fixedVersions.ts';

export interface CisaKevEntry {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  dueDate: string;
  knownRansomwareCampaignUse?: string;
  cwes?: string[];
}

const GENERIC_FLEET_VALUES = new Set([
  'unknown', 'unknown os', 'endpoint', 'managed endpoint', 'other', 'n/a', 'none', 'generic', 'linux', 'windows',
]);

export function selectKevsForImport(
  allKevs: CisaKevEntry[],
  assets: Asset[],
  installedSoftware: InstalledSoftware[],
  existingExternalIds: Set<string>,
  recentLimit = 60
): CisaKevEntry[] {
  const sorted = allKevs.filter((k) => Boolean(k.cveID)).sort((a, b) => (b.dateAdded || '').localeCompare(a.dateAdded || ''));
  const selected: CisaKevEntry[] = [];
  const seen = new Set<string>();

  for (const k of sorted.slice(0, Math.max(0, recentLimit))) {
    const id = k.cveID.trim().toUpperCase();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    if (!existingExternalIds.has(id)) selected.push(k);
  }

  const fleetValues: string[] = [];
  for (const a of assets) {
    for (const raw of [a.manufacturer, a.model, a.osOrFirmwareVersion]) {
      const norm = (raw || '').trim().toLowerCase();
      if (norm.length >= 4 && !GENERIC_FLEET_VALUES.has(norm)) fleetValues.push(norm);
    }
  }
  for (const s of installedSoftware) {
    for (const raw of [s.name, s.vendor]) {
      const norm = (raw || '').trim().toLowerCase();
      if (norm.length >= 4 && !GENERIC_FLEET_VALUES.has(norm)) fleetValues.push(norm);
    }
  }

  if (fleetValues.length > 0) {
    for (const k of sorted) {
      const id = k.cveID.trim().toUpperCase();
      if (!id || seen.has(id) || existingExternalIds.has(id)) continue;
      const product = (k.product || '').trim().toLowerCase();
      const vendor = (k.vendorProject || '').trim().toLowerCase();
      const matchesProduct = product.length >= 4 && !GENERIC_FLEET_VALUES.has(product) && fleetValues.some((fv) => fv.includes(product) || product.includes(fv));
      const matchesVendor = vendor.length >= 4 && !GENERIC_FLEET_VALUES.has(vendor) && fleetValues.some((fv) => fv.includes(vendor) || vendor === fv);
      if (matchesProduct || matchesVendor) {
        seen.add(id);
        selected.push(k);
      }
    }
  }
  return selected;
}

function buildFetchSignal(timeoutMs: number, signal?: AbortSignal): AbortSignal {
  const timeoutSig = AbortSignal.timeout(timeoutMs);
  if (!signal) return timeoutSig;
  if (typeof AbortSignal.any === 'function') {
    return AbortSignal.any([signal, timeoutSig]);
  }
  const ctrl = new AbortController();
  const onAbort = () => ctrl.abort();
  if (signal.aborted) {
    ctrl.abort();
    return ctrl.signal;
  }
  signal.addEventListener('abort', onAbort, { once: true });
  timeoutSig.addEventListener('abort', onAbort, { once: true });
  return ctrl.signal;
}

function parseRetryAfterMs(headerVal: string | null, fallbackMs = 900): number {
  if (!headerVal) return fallbackMs;
  const secs = Number(headerVal.trim());
  if (Number.isFinite(secs) && secs >= 0) {
    return Math.min(3000, Math.max(150, Math.round(secs * 1000)));
  }
  const dateMs = Date.parse(headerVal);
  if (Number.isFinite(dateMs)) {
    return Math.min(3000, Math.max(150, dateMs - Date.now()));
  }
  return fallbackMs;
}

function sleepAbortable(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0 || signal?.aborted) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

async function fetchWithBackoff(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  signal?: AbortSignal
): Promise<Response> {
  let res = await fetch(url, { ...init, signal: buildFetchSignal(timeoutMs, signal) });
  if ((res.status === 429 || res.status === 503) && !signal?.aborted) {
    const waitMs = parseRetryAfterMs(res.headers.get('retry-after'));
    await sleepAbortable(waitMs, signal);
    if (!signal?.aborted) {
      res = await fetch(url, { ...init, signal: buildFetchSignal(timeoutMs, signal) });
    }
  }
  return res;
}

async function fetchJsonSafe(url: string, timeoutMs: number, signal?: AbortSignal): Promise<unknown | null> {
  if (signal?.aborted) return null;
  try {
    const res = await fetchWithBackoff(url, { headers: { Accept: 'application/json' } }, timeoutMs, signal);
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

export async function enrichUpdatesWithEpss(
  db: PatchPilotDatabase,
  signal?: AbortSignal
): Promise<{ enrichedCount: number; error: string | null }> {
  const cveSet = new Set<string>();
  for (const upd of db.updates) {
    for (const cve of [...(upd.cves || []), upd.externalId || '']) {
      const norm = cve.trim().toUpperCase();
      if (/^CVE-\d{4}-\d{4,}$/.test(norm)) cveSet.add(norm);
    }
  }
  const cves = Array.from(cveSet);
  if (cves.length === 0 || signal?.aborted) return { enrichedCount: 0, error: null };

  const epssMap = new Map<string, { epss: number; percentile: number }>();
  let lastError: string | null = null;
  for (let i = 0; i < cves.length; i += 80) {
    if (signal?.aborted) break;
    try {
      const res = await fetchWithBackoff(
        PATCH_FEED_URLS.firstEpssUrl(cves.slice(i, i + 80)),
        {},
        8000,
        signal
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as { data?: Array<{ cve: string; epss: string; percentile: string }> };
      for (const row of json.data ?? []) {
        const epss = Number.parseFloat(row.epss);
        const percentile = Number.parseFloat(row.percentile);
        if (row.cve && Number.isFinite(epss)) epssMap.set(row.cve.toUpperCase(), { epss, percentile: Number.isFinite(percentile) ? percentile : 0 });
      }
    } catch (err) {
      if (signal?.aborted) break;
      lastError = `EPSS feed error: ${err instanceof Error ? err.message : 'fetch failed'}`;
    }
  }

  const now = new Date().toISOString();
  let enrichedCount = 0;
  for (const upd of db.updates) {
    let best: { epss: number; percentile: number } | null = null;
    for (const cve of [...(upd.cves || []), upd.externalId || '']) {
      const hit = epssMap.get(cve.trim().toUpperCase());
      if (hit && (!best || hit.epss > best.epss)) best = hit;
    }
    if (best) {
      upd.epssScore = best.epss;
      upd.epssPercentile = best.percentile;
      upd.threatIntelUpdatedAt = now;
      enrichedCount++;
    }
  }
  return { enrichedCount, error: lastError };
}

export async function enrichUpdatesWithNvdCvss(
  db: PatchPilotDatabase,
  cveIds: string[],
  maxLookups?: number,
  signal?: AbortSignal
): Promise<{ enrichedCount: number; fixedVersionsResolved: number }> {
  const nvdApiKey = (process.env.NVD_API_KEY || '').trim();
  const limit = typeof maxLookups === 'number' && maxLookups > 0 ? maxLookups : nvdApiKey ? 35 : 8;
  const uniqueCves = Array.from(new Set(cveIds.map((c) => c.trim().toUpperCase()).filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c)))).slice(0, limit);
  if (uniqueCves.length === 0 || signal?.aborted) return { enrichedCount: 0, fixedVersionsResolved: 0 };

  const headers: Record<string, string> = nvdApiKey ? { Accept: 'application/json', apiKey: nvdApiKey } : { Accept: 'application/json' };
  const nvdByCve = new Map<string, NvdCveNode>();
  const spacingMs = nvdApiKey ? 40 : 150;
  for (let idx = 0; idx < uniqueCves.length; idx++) {
    const cve = uniqueCves[idx];
    if (signal?.aborted) break;
    if (idx > 0) await sleepAbortable(spacingMs, signal);
    if (signal?.aborted) break;
    try {
      const res = await fetchWithBackoff(PATCH_FEED_URLS.nvdCveUrl(cve), { headers }, 3500, signal);
      if (res.status === 429 || res.status === 503) break;
      if (!res.ok) continue;
      const json = (await res.json()) as {
        vulnerabilities?: Array<{ cve?: NvdCveNode }>;
      };
      const node = json.vulnerabilities?.[0]?.cve;
      if (node) nvdByCve.set(cve, node);
    } catch { break; }
  }

  let enrichedCount = 0;
  let fixedVersionsResolved = 0;
  const nowIso = new Date().toISOString();
  for (const upd of db.updates) {
    let bestScore: number | null = null;
    let resolvedFixed: string | null = null;
    for (const c of [...(upd.cves || []), upd.externalId || '']) {
      const node = nvdByCve.get(c.trim().toUpperCase());
      if (!node) continue;
      const s = node.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ?? node.metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore;
      if (typeof s === 'number' && Number.isFinite(s) && s > 0 && (bestScore === null || s > bestScore)) bestScore = Math.min(10, Math.max(0, s));
      if (!resolvedFixed && !isComparableVersion(upd.targetVersion)) {
        resolvedFixed = extractFixedVersionFromNvdCve(node, upd.affectedProducts);
      }
    }
    if (bestScore !== null) {
      upd.cvssScore = bestScore;
      upd.severity = bestScore >= 9.0 ? 'Critical' : bestScore >= 7.0 ? 'Important' : bestScore >= 4.0 ? 'Moderate' : 'Low';
      enrichedCount++;
    }
    if (resolvedFixed && !isComparableVersion(upd.targetVersion)) {
      upd.targetVersion = resolvedFixed;
      upd.threatIntelUpdatedAt = nowIso;
      fixedVersionsResolved++;
    }
  }
  return { enrichedCount, fixedVersionsResolved };
}

function getAdvisoryCves(upd: Pick<UpdateItem, 'cves' | 'externalId'>): string[] {
  const out: string[] = [];
  for (const raw of [upd.externalId || '', ...(upd.cves || [])]) {
    const clean = raw.trim().toUpperCase();
    if (/^CVE-\d{4}-\d{4,}$/.test(clean) && !out.includes(clean)) out.push(clean);
  }
  return out;
}

function isAdvisoryEligibleForFixedResolution(upd: UpdateItem): boolean {
  if (upd.id.startsWith('upd-live-')) return false;
  if (isComparableVersion(upd.targetVersion)) return false;
  if (upd.source === 'CISA KEV Live' || upd.source === 'Microsoft MSRC Live' || upd.knownExploited) return true;
  return upd.updateType !== 'Application Update' && getAdvisoryCves(upd).length > 0;
}

function inferCycleHintFromFleet(upd: UpdateItem, assets: Asset[]): string | null {
  for (const asset of assets) {
    if (!upd.affectedProducts.some((p) => doesAssetMatchAffectedProduct(asset, p))) continue;
    const match = asset.osOrFirmwareVersion.match(/\b(\d+\.\d+|2016|2019|2022|2025)\b/);
    if (match?.[1]) return match[1];
  }
  return null;
}

export async function enrichAdvisoriesWithFixedVersions(
  db: PatchPilotDatabase,
  signal?: AbortSignal,
  maxOsvLookups = 25
): Promise<{ resolvedCount: number }> {
  if (signal?.aborted) return { resolvedCount: 0 };

  const candidates = db.updates.filter(isAdvisoryEligibleForFixedResolution);
  if (candidates.length === 0) return { resolvedCount: 0 };

  // Prioritize advisories affecting existing fleet assets, then newest releases
  const prioritized = candidates.slice().sort((a, b) => {
    const aHit = db.assets.some((ast) => a.affectedProducts.some((p) => doesAssetMatchAffectedProduct(ast, p))) ? 1 : 0;
    const bHit = db.assets.some((ast) => b.affectedProducts.some((p) => doesAssetMatchAffectedProduct(ast, p))) ? 1 : 0;
    if (aHit !== bHit) return bHit - aHit;
    return (b.releaseDate || '').localeCompare(a.releaseDate || '');
  });

  let resolvedCount = 0;
  const nowIso = new Date().toISOString();

  // Phase 1: OSV.dev CVE fixed-version lookups (bounded concurrency = 5)
  const osvQueue = prioritized.filter((u) => getAdvisoryCves(u).length > 0).slice(0, maxOsvLookups);
  let cursor = 0;
  const workerCount = Math.min(5, osvQueue.length);
  await Promise.all(
    Array.from({ length: workerCount }, async () => {
      while (!signal?.aborted) {
        const idx = cursor++;
        if (idx >= osvQueue.length) break;
        const upd = osvQueue[idx];
        for (const cve of getAdvisoryCves(upd).slice(0, 3)) {
          if (signal?.aborted) break;
          const fixed = await fetchFixedVersionFromOsv(cve, upd.affectedProducts, fetchJsonSafe, signal);
          if (fixed && isComparableVersion(fixed)) {
            upd.targetVersion = fixed;
            upd.threatIntelUpdatedAt = nowIso;
            resolvedCount++;
            break;
          }
        }
      }
    })
  );

  // Phase 2: endoflife.date fallback strictly for OS / Server / Hypervisor / Network Firmware advisories
  const eolCache = new Map<string, EndoflifeCycleEntry[]>();
  for (const upd of prioritized) {
    if (signal?.aborted) break;
    if (isComparableVersion(upd.targetVersion)) continue;
    const eolTarget = inferOsFirmwareEndoflifeSlug(upd.affectedProducts, upd.title, upd.vendor);
    if (!eolTarget) continue;
    const cycleHint = eolTarget.cycleHint ?? inferCycleHintFromFleet(upd, db.assets);
    const fixed = await fetchFixedVersionFromEndoflife(eolTarget.slug, cycleHint, eolCache, fetchJsonSafe, signal);
    if (fixed && isComparableVersion(fixed)) {
      upd.targetVersion = fixed;
      upd.threatIntelUpdatedAt = nowIso;
      resolvedCount++;
    }
  }

  return { resolvedCount };
}

async function fetchMsrcCvrfDocument(releaseId: string, signal?: AbortSignal): Promise<MsrcCvrfDocument | null> {
  if (signal?.aborted) return null;
  try {
    const res = await fetch(PATCH_FEED_URLS.msrcCvrfDocUrl(releaseId), {
      headers: { Accept: 'application/json' },
      signal: buildFetchSignal(6000, signal),
    });
    if (!res.ok) return null;
    return (await res.json()) as MsrcCvrfDocument;
  } catch {
    return null;
  }
}

function upsertMsrcKbRemediations(
  db: PatchPilotDatabase,
  releaseId: string,
  releaseDate: string,
  doc: MsrcCvrfDocument
): { imported: number; updated: number; expanded: boolean } {
  const { remediations } = extractMsrcCvrfDetails(doc);
  if (remediations.length === 0) return { imported: 0, updated: 0, expanded: false };

  // Count distinct builds per KB so single-build KBs use plain KB ID (KB5048654) and multi-build KBs disambiguate cleanly
  const kbCounts = new Map<string, number>();
  for (const r of remediations) {
    kbCounts.set(r.kbId, (kbCounts.get(r.kbId) ?? 0) + 1);
  }

  // Prioritize remediations relevant to fleet Windows products first, capping per-release expansion at 35
  const prioritized = remediations
    .slice()
    .sort((a, b) => {
      const aHit = db.assets.some((ast) => a.affectedProducts.some((p) => doesAssetMatchAffectedProduct(ast, p))) ? 1 : 0;
      const bHit = db.assets.some((ast) => b.affectedProducts.some((p) => doesAssetMatchAffectedProduct(ast, p))) ? 1 : 0;
      if (aHit !== bHit) return bHit - aHit;
      return b.cves.length - a.cves.length;
    })
    .slice(0, 35);

  let imported = 0;
  let updated = 0;
  const nowIso = new Date().toISOString();

  for (const rem of prioritized) {
    const isMultiBuild = (kbCounts.get(rem.kbId) ?? 1) > 1;
    const buildParts = rem.fixedBuild.split('.');
    const buildShort = buildParts.length >= 3 ? buildParts[2] : rem.fixedBuild;
    const extId = isMultiBuild ? `${rem.kbId}-${buildShort}` : rem.kbId;

    const existing = db.updates.find(
      (u) =>
        u.externalId.toUpperCase() === extId.toUpperCase() ||
        (u.bulletinId.toUpperCase() === rem.kbId.toUpperCase() && u.targetVersion === rem.fixedBuild) ||
        (!isMultiBuild && u.bulletinId.toUpperCase() === rem.kbId.toUpperCase() && !isComparableVersion(u.targetVersion))
    );

    if (existing) {
      let changed = false;
      if (!isComparableVersion(existing.targetVersion)) {
        existing.targetVersion = rem.fixedBuild;
        changed = true;
      }
      const mergedCves = Array.from(new Set([...(existing.cves || []), ...rem.cves]));
      if (mergedCves.length !== (existing.cves?.length ?? 0)) {
        existing.cves = mergedCves;
        changed = true;
      }
      if (existing.affectedProducts.length === 1 && existing.affectedProducts[0] === existing.title && rem.affectedProducts.length > 0) {
        existing.affectedProducts = rem.affectedProducts;
        changed = true;
      }
      if (rem.cvssScore > (existing.cvssScore || 0)) {
        existing.cvssScore = rem.cvssScore;
        changed = true;
      }
      if (changed) {
        existing.threatIntelUpdatedAt = nowIso;
        updated++;
      }
      continue;
    }

    db.updates.unshift({
      id: `upd-${crypto.randomUUID().slice(0, 8)}`,
      externalId: extId,
      title: rem.title,
      updateType: 'OS Patch',
      vendor: 'Microsoft',
      category: `Monthly Security Release (${releaseId})`,
      bulletinId: rem.kbId,
      cves: rem.cves,
      severity: rem.severity,
      cvssScore: rem.cvssScore,
      knownExploited: false,
      affectedProducts: rem.affectedProducts,
      targetVersion: rem.fixedBuild,
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate,
      downloadSizeMb: 0,
      source: 'Microsoft MSRC Live',
      supersededBy: rem.supersededBy,
      prerequisites: [],
      rebootRequired: rem.rebootRequired,
      serviceDisruption: rem.rebootRequired,
      upgradePathNotes: `Microsoft MSRC ${releaseId} remediation ${rem.kbId} (Fixed Build ${rem.fixedBuild}; ${rem.cves.length} CVE(s)).`,
      threatIntelUpdatedAt: nowIso,
      supportStatus: 'Supported',
      eolDate: null,
    });
    imported++;
  }

  // Remove the redundant un-assessable parent MSRC-{releaseId} summary once expanded into real KB+FixedBuild updates
  const umbrellaExtId = `MSRC-${releaseId}`;
  const umbrellaIdx = db.updates.findIndex(
    (u) => u.externalId === umbrellaExtId && !isComparableVersion(u.targetVersion)
  );
  if (umbrellaIdx >= 0) {
    const umbrellaId = db.updates[umbrellaIdx].id;
    db.updates.splice(umbrellaIdx, 1);
    db.assetUpdates = db.assetUpdates.filter(
      (au) => !(au.updateId === umbrellaId && (au.status === 'Not assessed' || au.status === 'Pending'))
    );
  }

  return { imported, updated, expanded: true };
}

export async function syncThreatIntelFeeds(
  db: PatchPilotDatabase,
  assessFleet: (db: PatchPilotDatabase) => number,
  signal?: AbortSignal
) {
  let importedCount = 0;
  let kevFetched = 0;
  let msrcFetched = 0;
  let ransomwareLinkedCount = 0;
  let fixedVersionsResolvedCount = 0;
  const newlyImportedCves: string[] = [];
  const errors: string[] = [];

  if (!signal?.aborted) {
    try {
      const res = await fetch(PATCH_FEED_URLS.msrcUpdatesUrl, {
        headers: { Accept: 'application/json' },
        signal: buildFetchSignal(10000, signal),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = (await res.json()) as { value?: Array<{ ID: string; DocumentTitle: string; Severity: string | null; InitialReleaseDate: string; CurrentReleaseDate: string }> };
      const recentMsrc = (data.value ?? []).slice().sort((a, b) => (b.CurrentReleaseDate || '').localeCompare(a.CurrentReleaseDate || '')).slice(0, 10);
      msrcFetched = recentMsrc.length;

      let cvrfRemaining = 3;
      for (const rel of recentMsrc) {
        if (signal?.aborted) break;
        if (!rel.ID) continue;
        const extId = `MSRC-${rel.ID}`;
        const existing = db.updates.find((u) => u.externalId === extId);
        const alreadyExpanded = db.updates.some(
          (u) => u.source === 'Microsoft MSRC Live' && u.category === `Monthly Security Release (${rel.ID})`
        );
        if (existing) {
          if (cvrfRemaining > 0 && (!isComparableVersion(existing.targetVersion) || !existing.cves?.length)) {
            cvrfRemaining--;
            const doc = await fetchMsrcCvrfDocument(rel.ID, signal);
            if (doc) {
              const details = extractMsrcCvrfDetails(doc);
              if (details.cves.length > 0 && !existing.cves?.length) existing.cves = details.cves.slice(0, 50);
              const exp = upsertMsrcKbRemediations(
                db,
                rel.ID,
                rel.CurrentReleaseDate || rel.InitialReleaseDate || existing.releaseDate,
                doc
              );
              importedCount += exp.imported;
              fixedVersionsResolvedCount += exp.imported + exp.updated;
            }
          }
          continue;
        }

        if (alreadyExpanded) continue;

        let extractedCves: string[] = [];
        let expanded = false;
        if (cvrfRemaining > 0) {
          cvrfRemaining--;
          const doc = await fetchMsrcCvrfDocument(rel.ID, signal);
          if (doc) {
            const details = extractMsrcCvrfDetails(doc);
            extractedCves = details.cves.slice(0, 50);
            const relDate = rel.CurrentReleaseDate || rel.InitialReleaseDate || new Date().toISOString();
            const exp = upsertMsrcKbRemediations(db, rel.ID, relDate, doc);
            importedCount += exp.imported;
            fixedVersionsResolvedCount += exp.imported + exp.updated;
            expanded = exp.expanded;
          }
        }
        if (expanded) continue;

        db.updates.unshift({
          id: `upd-${crypto.randomUUID().slice(0, 8)}`,
          externalId: extId,
          title: rel.DocumentTitle || `Microsoft Security Updates ${rel.ID}`,
          updateType: 'OS Patch',
          vendor: 'Microsoft',
          category: 'Monthly Security Release',
          bulletinId: rel.ID,
          cves: extractedCves,
          severity: rel.Severity === 'Critical' ? 'Critical' : 'Important',
          cvssScore: rel.Severity === 'Critical' ? 8.8 : 7.5,
          knownExploited: false,
          affectedProducts: ['Windows Server', 'Windows 10', 'Windows 11', 'Microsoft Edge'],
          targetVersion: rel.ID,
          minRequiredVersion: null,
          intermediateReleases: [],
          releaseDate: rel.CurrentReleaseDate || rel.InitialReleaseDate || new Date().toISOString(),
          downloadSizeMb: 0,
          source: 'Microsoft MSRC Live',
          supersededBy: null,
          prerequisites: [],
          rebootRequired: true,
          serviceDisruption: false,
          upgradePathNotes: `Live Microsoft Security Response Center release bulletin ${rel.ID}${extractedCves.length > 0 ? ` (${extractedCves.length} mapped CVEs)` : ''}.`,
          supportStatus: 'Supported',
          eolDate: null,
        });
        importedCount++;
      }
    } catch (err) {
      if (!signal?.aborted) {
        errors.push(`Microsoft MSRC feed error: ${err instanceof Error ? err.message : 'fetch failed'}`);
      }
    }
  }

  if (!signal?.aborted) {
    try {
      const res = await fetch(PATCH_FEED_URLS.cisaKevUrl, { signal: buildFetchSignal(10000, signal) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const allKevs = ((await res.json()) as { vulnerabilities?: CisaKevEntry[] }).vulnerabilities ?? [];
    const kevByCve = new Map<string, CisaKevEntry>();
    for (const v of allKevs) if (v.cveID) kevByCve.set(v.cveID.toUpperCase(), v);

    const nowIso = new Date().toISOString();
    for (const existing of db.updates) {
      const hit = kevByCve.get((existing.externalId || '').trim().toUpperCase()) || (existing.cves || []).map((c) => kevByCve.get(c.trim().toUpperCase())).find(Boolean);
      if (hit) {
        existing.knownExploited = true;
        existing.knownRansomwareCampaign = (hit.knownRansomwareCampaignUse || '').toLowerCase() === 'known';
        existing.kevDueDate = hit.dueDate || existing.kevDueDate || null;
        if (Array.isArray(hit.cwes) && hit.cwes.length > 0) existing.cwes = hit.cwes;
        if (!isComparableVersion(existing.targetVersion)) {
          const textFixed = extractFixedVersionFromText(`${hit.requiredAction || ''} ${hit.shortDescription || ''}`);
          if (textFixed) {
            existing.targetVersion = textFixed;
            fixedVersionsResolvedCount++;
          }
        }
        existing.threatIntelUpdatedAt = nowIso;
        if (existing.knownRansomwareCampaign) ransomwareLinkedCount++;
      }
    }

    const existingExtIds = new Set(db.updates.map((u) => (u.externalId || '').trim().toUpperCase()).filter(Boolean));
    const kevsToImport = selectKevsForImport(allKevs, db.assets, db.installedSoftware, existingExtIds, 60);
    kevFetched = allKevs.length;

    for (const vuln of kevsToImport) {
      const cveKey = vuln.cveID.trim().toUpperCase();
      if (!cveKey || existingExtIds.has(cveKey)) continue;
      existingExtIds.add(cveKey);
      const isRansomware = (vuln.knownRansomwareCampaignUse || '').toLowerCase() === 'known';
      if (isRansomware) ransomwareLinkedCount++;
      const prodLower = `${vuln.vendorProject} ${vuln.product}`.toLowerCase();
      const updateType: UpdateItem['updateType'] = prodLower.includes('windows')
        ? 'OS Patch'
        : ['cisco', 'fortinet', 'palo alto', 'juniper', 'firmware', 'router', 'switch'].some((k) => prodLower.includes(k))
          ? 'Firmware'
          : 'Application Update';

      db.updates.unshift({
        id: `upd-${crypto.randomUUID().slice(0, 8)}`,
        externalId: vuln.cveID,
        title: vuln.vulnerabilityName || `${vuln.vendorProject} ${vuln.product}`,
        updateType,
        vendor: vuln.vendorProject || 'Vendor Advisory',
        category: 'CISA Known Exploited Vulnerability',
        bulletinId: vuln.cveID,
        cves: [vuln.cveID],
        severity: 'Critical',
        cvssScore: isRansomware ? 9.8 : 9.0,
        knownExploited: true,
        knownRansomwareCampaign: isRansomware,
        kevDueDate: vuln.dueDate || null,
        cwes: Array.isArray(vuln.cwes) ? vuln.cwes : [],
        epssScore: null,
        epssPercentile: null,
        threatIntelUpdatedAt: nowIso,
        affectedProducts: [vuln.product].filter(Boolean),
        targetVersion: extractFixedVersionFromText(`${vuln.requiredAction || ''} ${vuln.shortDescription || ''}`) ?? UNSPECIFIED_TARGET_VERSION,
        minRequiredVersion: null,
        intermediateReleases: [],
        releaseDate: vuln.dateAdded ? new Date(vuln.dateAdded).toISOString() : nowIso,
        downloadSizeMb: 0,
        source: 'CISA KEV Live',
        supersededBy: null,
        prerequisites: [],
        rebootRequired: updateType !== 'Application Update',
        serviceDisruption: updateType === 'Firmware',
        upgradePathNotes: `${vuln.shortDescription} Required action: ${vuln.requiredAction} (Due: ${vuln.dueDate || 'Immediate'}).${isRansomware ? ' Known to be used in ransomware campaigns.' : ''}`,
        supportStatus: 'Supported',
        eolDate: null,
      });
      importedCount++;
      newlyImportedCves.push(vuln.cveID);
    }
    } catch (err) {
      if (!signal?.aborted) {
        errors.push(`CISA KEV feed error: ${err instanceof Error ? err.message : 'fetch failed'}`);
      }
    }
  }

  // Also include existing un-versioned KEV CVEs in NVD enrichment lookup queue
  const unversionedCves = db.updates
    .filter(isAdvisoryEligibleForFixedResolution)
    .flatMap(getAdvisoryCves);
  const nvdLookupCves = Array.from(new Set([...newlyImportedCves, ...unversionedCves]));

  const epssRes = signal?.aborted ? { enrichedCount: 0, error: null } : await enrichUpdatesWithEpss(db, signal);
  if (epssRes.error) errors.push(epssRes.error);
  const nvdRes = signal?.aborted
    ? { enrichedCount: 0, fixedVersionsResolved: 0 }
    : await enrichUpdatesWithNvdCvss(db, nvdLookupCves, undefined, signal);
  fixedVersionsResolvedCount += nvdRes.fixedVersionsResolved;

  const fixedRes = signal?.aborted
    ? { resolvedCount: 0 }
    : await enrichAdvisoriesWithFixedVersions(db, signal);
  fixedVersionsResolvedCount += fixedRes.resolvedCount;

  return {
    importedCount,
    kevFetched,
    msrcFetched,
    ransomwareLinkedCount,
    epssEnrichedCount: epssRes.enrichedCount,
    nvdEnrichedCount: nvdRes.enrichedCount,
    fixedVersionsResolvedCount,
    matchedPairs: assessFleet(db),
    stopped: Boolean(signal?.aborted),
    errors,
  };
}
