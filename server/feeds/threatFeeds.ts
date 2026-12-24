import crypto from 'node:crypto';
import type { Asset, InstalledSoftware, PatchPilotDatabase, UpdateItem } from '../../shared/types.ts';
import { PATCH_FEED_URLS } from '../../shared/updateSources.ts';
import { extractFixedVersionFromText, UNSPECIFIED_TARGET_VERSION } from '../adapters.ts';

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
    if (typeof timer.unref === 'function') timer.unref();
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
): Promise<{ enrichedCount: number }> {
  const nvdApiKey = (process.env.NVD_API_KEY || '').trim();
  const limit = typeof maxLookups === 'number' && maxLookups > 0 ? maxLookups : nvdApiKey ? 35 : 8;
  const uniqueCves = Array.from(new Set(cveIds.map((c) => c.trim().toUpperCase()).filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c)))).slice(0, limit);
  if (uniqueCves.length === 0 || signal?.aborted) return { enrichedCount: 0 };

  const headers: Record<string, string> = nvdApiKey ? { Accept: 'application/json', apiKey: nvdApiKey } : { Accept: 'application/json' };
  const scoresByCve = new Map<string, number>();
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
        vulnerabilities?: Array<{ cve?: { metrics?: { cvssMetricV31?: Array<{ cvssData?: { baseScore?: number } }>; cvssMetricV30?: Array<{ cvssData?: { baseScore?: number } }> } } }>;
      };
      const metrics = json.vulnerabilities?.[0]?.cve?.metrics;
      const score = metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ?? metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore;
      if (typeof score === 'number' && Number.isFinite(score) && score > 0) scoresByCve.set(cve, Math.min(10, Math.max(0, score)));
    } catch { break; }
  }

  let enrichedCount = 0;
  for (const upd of db.updates) {
    let bestScore: number | null = null;
    for (const c of [...(upd.cves || []), upd.externalId || '']) {
      const s = scoresByCve.get(c.trim().toUpperCase());
      if (typeof s === 'number' && (bestScore === null || s > bestScore)) bestScore = s;
    }
    if (bestScore !== null) {
      upd.cvssScore = bestScore;
      upd.severity = bestScore >= 9.0 ? 'Critical' : bestScore >= 7.0 ? 'Important' : bestScore >= 4.0 ? 'Moderate' : 'Low';
      enrichedCount++;
    }
  }
  return { enrichedCount };
}

async function fetchMsrcBulletinCves(releaseId: string, signal?: AbortSignal): Promise<string[]> {
  if (signal?.aborted) return [];
  try {
    const res = await fetch(PATCH_FEED_URLS.msrcCvrfDocUrl(releaseId), {
      headers: { Accept: 'application/json' },
      signal: buildFetchSignal(4000, signal),
    });
    if (!res.ok) return [];
    const doc = (await res.json()) as { Vulnerability?: Array<{ CVE?: string }> };
    const cves = new Set<string>();
    for (const v of doc.Vulnerability ?? []) {
      const id = (v.CVE || '').trim().toUpperCase();
      if (/^CVE-\d{4}-\d{4,}$/.test(id)) {
        cves.add(id);
        if (cves.size >= 50) break;
      }
    }
    return Array.from(cves);
  } catch { return []; }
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

      let cvrfRemaining = 2;
      for (const rel of recentMsrc) {
        if (signal?.aborted) break;
        if (!rel.ID) continue;
        const extId = `MSRC-${rel.ID}`;
        const existing = db.updates.find((u) => u.externalId === extId);
        if (existing) {
          if (!existing.cves?.length && cvrfRemaining > 0) {
            cvrfRemaining--;
            const cves = await fetchMsrcBulletinCves(rel.ID, signal);
            if (cves.length > 0) existing.cves = cves;
          }
          continue;
        }
        const extractedCves = cvrfRemaining > 0 ? (cvrfRemaining--, await fetchMsrcBulletinCves(rel.ID, signal)) : [];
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

  const epssRes = signal?.aborted ? { enrichedCount: 0, error: null } : await enrichUpdatesWithEpss(db, signal);
  if (epssRes.error) errors.push(epssRes.error);
  const nvdRes = signal?.aborted ? { enrichedCount: 0 } : await enrichUpdatesWithNvdCvss(db, newlyImportedCves, undefined, signal);
  return {
    importedCount,
    kevFetched,
    msrcFetched,
    ransomwareLinkedCount,
    epssEnrichedCount: epssRes.enrichedCount,
    nvdEnrichedCount: nvdRes.enrichedCount,
    matchedPairs: assessFleet(db),
    stopped: Boolean(signal?.aborted),
    errors,
  };
}
