import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import { promisify } from 'node:util';
import { parseCatalogSizeTextToBytes } from '../../shared/patchRepoUtils.ts';
import type { Asset, InstalledSoftware, UpdateItem } from '../../shared/types/index.ts';
import {
  isAllowedMicrosoftDownloadHost,
  PATCH_FEED_URLS,
} from '../../shared/update-sources/index.ts';
import {
  assertSufficientDiskSpace,
  computeFileSha256Async,
  isPathWithinDir,
  replaceFileSafe,
} from './paths.ts';
import { pinnedHttpsFetch, validateAndResolveSafeHttpsUrl } from '../security/sso.ts';

export { isAllowedMicrosoftDownloadHost };

const execFileAsync = promisify(execFile);

// Alert at >1 GB (LARGE_PATCH_ALERT_BYTES), but do not block legitimate larger updates; 5 GB prevents runaway transfers.
const MAX_AUTO_DOWNLOAD_BYTES = 5 * 1024 * 1024 * 1024;
const MAX_REDIRECT_HOPS = 4;
const ALLOWED_WINDOWS_INSTALLER_EXTS = new Set([
  '.msu', '.cab', '.msi', '.msp', '.exe', '.msix', '.msixbundle', '.zip', '.bin', '.rom', '.cap',
]);
const LINUX_OS_TOKENS = [
  'ubuntu', 'debian', 'rhel', 'red hat', 'centos', 'rocky linux', 'almalinux', 'suse', 'opensuse',
  'sles', 'fedora', 'alpine linux', 'arch linux', 'amazon linux', 'oracle linux', 'linux kernel',
];

interface CatalogCandidate {
  uid: string;
  title: string;
  products: string;
  classification: string;
  sizeText: string;
  score: number;
}

export interface StreamedDownloadResult {
  finalUrl: string;
  filename: string;
  filePath: string;
  sizeBytes: number;
  sha256: string;
  contentType: string;
}

export interface CatalogDownloadOutcome {
  ok: boolean;
  query: string;
  matchedTitle?: string;
  downloaded?: StreamedDownloadResult;
  reason?: string;
}

export function extractKbNumber(upd: Pick<UpdateItem, 'externalId' | 'bulletinId' | 'title'>): string | null {
  for (const field of [upd.externalId, upd.bulletinId, upd.title]) {
    const match = field?.match(/\b(KB\d{4,8})\b/i);
    if (match?.[1]) return match[1].toUpperCase();
  }
  return null;
}

export function isLinuxOnlyUpdate(upd: UpdateItem): boolean {
  if (upd.downloadUrl?.trim() || extractKbNumber(upd) || upd.source === 'Microsoft MSRC Live') return false;
  const joined = `${upd.vendor} ${upd.title} ${upd.affectedProducts.join(' ')}`.toLowerCase();
  if (upd.source === 'OS Package Repo' && !joined.includes('windows')) return true;
  if (upd.updateType === 'OS Patch') {
    return LINUX_OS_TOKENS.some((tok) => joined.includes(tok)) && !joined.includes('windows');
  }
  return false;
}

function isAllowedInstallerExtension(filename: string): boolean {
  return ALLOWED_WINDOWS_INSTALLER_EXTS.has(path.extname(filename).toLowerCase());
}

const stripHtmlTags = (raw: string) =>
  raw
    .replace(/<[^>]+>/g, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&nbsp;/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim();

function buildWindowsPreferenceTokens(affectedAssets: Asset[]) {
  let x64Count = 0;
  let arm64Count = 0;
  let x86Count = 0;
  const osHintSet = new Set<string>();

  for (const a of affectedAssets) {
    const osText = `${a.osOrFirmwareVersion || ''}`.toLowerCase();
    if (!osText.includes('windows')) continue;
    const arch = `${a.hardware?.architecture || ''} ${osText}`.toLowerCase();
    if (arch.includes('arm64') || arch.includes('aarch64')) arm64Count++;
    else if (arch.includes('x86') && !arch.includes('x86_64') && !arch.includes('64')) x86Count++;
    else x64Count++;

    for (const srv of ['server 2025', 'server 2022', 'server 2019', 'server 2016']) {
      if (osText.includes(srv)) {
        osHintSet.add(srv);
        break;
      }
    }
    if (osText.includes('windows 11')) {
      osHintSet.add('windows 11');
      const ver = osText.match(/\b(2[1-9]h[12])\b/)?.[1];
      if (ver) osHintSet.add(ver);
    } else if (osText.includes('windows 10')) {
      osHintSet.add('windows 10');
      const ver = osText.match(/\b(2[0-9]h[12]|190[39]|1809)\b/)?.[1];
      if (ver) osHintSet.add(ver);
    }
  }

  return {
    preferArm64: arm64Count > 0 && arm64Count > x64Count,
    preferX86: x86Count > 0 && x86Count > x64Count && arm64Count === 0,
    osHints: Array.from(osHintSet),
  };
}

export function parseCatalogSearchResults(
  html: string,
  query: string,
  affectedAssets: Asset[] = [],
  options?: { requireKbMatch?: boolean }
): CatalogCandidate[] {
  const rowRegex = /<tr[^>]*id="([0-9a-fA-F-]{36}_R\d+)"[^>]*>([\s\S]*?)<\/tr>/gi;
  const prefs = buildWindowsPreferenceTokens(affectedAssets);
  const queryUpper = query.trim().toUpperCase();
  const isKbQuery = /^KB\d{4,8}$/.test(queryUpper);
  const requireKb = options?.requireKbMatch ?? isKbQuery;

  const candidates: CatalogCandidate[] = [];
  let rowMatch: RegExpExecArray | null;
  while ((rowMatch = rowRegex.exec(html)) !== null) {
    const uid = rowMatch[1].split('_')[0].toLowerCase();
    const cells = Array.from(rowMatch[2].matchAll(/<td[^>]*>([\s\S]*?)<\/td>/gi)).map((m) => stripHtmlTags(m[1]));
    if (cells.length < 3) continue;

    const title = cells[1] || '';
    const products = cells[2] || '';
    const classification = cells[3] || '';
    const sizeText = cells[5] || cells[6] || '';
    if (!title || (requireKb && !title.toUpperCase().includes(queryUpper))) continue;

    const titleLower = title.toLowerCase();
    let score = 0;
    if (isKbQuery && title.toUpperCase().includes(queryUpper)) score += 40;
    if (titleLower.includes('cumulative update')) score += 12;
    if (titleLower.includes('security update')) score += 10;
    if (titleLower.includes('dynamic update')) score -= 25;
    if (titleLower.includes('setup dynamic')) score -= 25;
    if (titleLower.includes('preview')) score -= 12;

    if (prefs.preferArm64) score += titleLower.includes('arm64') ? 20 : titleLower.includes('x64') ? -10 : 0;
    else if (prefs.preferX86) score += titleLower.includes('x86') ? 20 : titleLower.includes('x64') ? -10 : 0;
    else score += titleLower.includes('x64') ? 20 : titleLower.includes('arm64') || titleLower.includes('x86') ? -10 : 0;

    for (const hint of prefs.osHints) {
      if (titleLower.includes(hint) || products.toLowerCase().includes(hint)) {
        score += hint.match(/^2[0-9]h[12]$/) ? 18 : 14;
      }
    }
    candidates.push({ uid, title, products, classification, sizeText, score });
  }
  return candidates.sort((a, b) => b.score - a.score);
}

export function parseCatalogDownloadUrls(html: string): string[] {
  const unescapedHtml = html
    .replace(/\\u002f/gi, '/')
    .replace(/\\x2f/gi, '/')
    .replace(/\\\//g, '/')
    .replace(/\\u0026/gi, '&')
    .replace(/\\x26/gi, '&')
    .replace(/\\u003d/gi, '=')
    .replace(/&amp;/gi, '&');
  const urls = new Set<string>();
  const urlRegex = /https?:\/\/[^\s"'<>\\]+/gi;
  let match: RegExpExecArray | null;
  while ((match = urlRegex.exec(unescapedHtml)) !== null) {
    try {
      const cleanedUrl = match[0].replace(/[),.;'"]+$/, '');
      const parsed = new URL(cleanedUrl.replace(/^http:\/\//i, 'https://'));
      const ext = path.extname(parsed.pathname).toLowerCase();
      if (parsed.protocol === 'https:' && isAllowedMicrosoftDownloadHost(parsed.hostname) && ext && ALLOWED_WINDOWS_INSTALLER_EXTS.has(ext)) {
        urls.add(parsed.toString());
      }
    } catch {
      // skip invalid URL
    }
  }
  const rank = (ext: string) => (ext === '.msu' ? 0 : ext === '.msi' ? 1 : ext === '.exe' ? 2 : ext === '.cab' ? 3 : 4);
  return Array.from(urls).sort((a, b) => rank(path.extname(new URL(a).pathname).toLowerCase()) - rank(path.extname(new URL(b).pathname).toLowerCase()));
}

const stripIpv6Brackets = (h: string) => (h.startsWith('[') && h.endsWith(']') ? h.slice(1, -1) : h);

function resolveValidatedFilename(raw: string, fallbackPrefix = 'patch'): string {
  const clean = path.basename(decodeURIComponent(raw || '').split('?')[0]).replace(/[^a-zA-Z0-9._-]/g, '_').replace(/^\.+/, '');
  return !clean || clean === '.' || clean === '..' ? `${fallbackPrefix}-${Date.now()}.bin` : clean.slice(0, 140);
}

export async function streamHttpsDownloadToDisk(
  rawUrl: string,
  destDir: string,
  opts: {
    customFilename?: string;
    expectedSha256?: string;
    estimatedBytes?: number;
    maxBytes?: number;
    timeoutMs?: number;
    allowedHostCheck?: (hostname: string) => boolean;
    requireAllowedExtension?: boolean;
    label?: string;
    getFreeBytes?: (dir: string) => number | null;
  } = {}
): Promise<StreamedDownloadResult> {
  const maxBytes = opts.maxBytes ?? MAX_AUTO_DOWNLOAD_BYTES;
  const timeoutMs = opts.timeoutMs ?? 60000;
  const label = opts.label || 'Patch Vendor URL';
  let currentUrl = rawUrl.trim();
  const resolvedDestDir = path.resolve(destDir);
  fs.mkdirSync(resolvedDestDir, { recursive: true });
  assertSufficientDiskSpace(resolvedDestDir, opts.estimatedBytes ?? 0, label, opts.getFreeBytes);

  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
    const { url: parsedUrl, address: pinnedAddress, family: pinnedFamily } =
      await validateAndResolveSafeHttpsUrl(currentUrl, label);
    if (opts.allowedHostCheck && !opts.allowedHostCheck(parsedUrl.hostname)) {
      throw new Error(`${label} host (${parsedUrl.hostname}) is not in the allowed vendor domains.`);
    }

    const address = parsedUrl.toString();
    const hostname = stripIpv6Brackets(parsedUrl.hostname);

    const hopResult = await new Promise<{ redirectUrl: string } | StreamedDownloadResult>((resolve, reject) => {
      let settled = false;
      let tempPath: string | null = null;
      let writeStream: fs.WriteStream | null = null;

      const fail = (err: Error) => {
        if (settled) return;
        settled = true;
        try { writeStream?.destroy(); } catch { /* ignore */ }
        writeStream = null;
        if (tempPath && fs.existsSync(tempPath)) {
          try { fs.unlinkSync(tempPath); } catch { /* ignore */ }
        }
        reject(err);
      };

      const req = https.request(
        {
          protocol: 'https:',
          hostname,
          port: parsedUrl.port ? Number(parsedUrl.port) : 443,
          path: `${parsedUrl.pathname}${parsedUrl.search}`,
          method: 'GET',
          headers: { 'User-Agent': 'SeefPatchPulse-Windows-RepoCollector/1.0', Accept: '*/*' },
          servername: net.isIP(hostname) ? undefined : hostname,
          lookup: (_host, lOpts, cb) => {
            if (typeof lOpts === 'object' && lOpts !== null && lOpts.all) {
              cb(null, [{ address: pinnedAddress, family: pinnedFamily }]);
            } else {
              cb(null, pinnedAddress, pinnedFamily);
            }
          },
        },
        (res) => {
          const status = res.statusCode || 0;
          if (status >= 300 && status < 400) {
            const loc = res.headers.location;
            res.resume();
            if (!loc) return fail(new Error(`${label} returned redirect (${status}) without Location header.`));
            try {
              const nextUrl = new URL(loc, address).toString();
              if (!settled) { settled = true; resolve({ redirectUrl: nextUrl }); }
            } catch {
              fail(new Error(`${label} returned an invalid redirect URL.`));
            }
            return;
          }
          if (status < 200 || status >= 300) {
            res.resume();
            return fail(new Error(`${label} download failed: HTTP ${status}`));
          }

          const contentType = String(res.headers['content-type'] || '').toLowerCase();
          if (contentType.includes('text/html')) {
            res.resume();
            return fail(new Error(`${label} returned a web page (HTML) instead of an installer file. Provide a direct file download URL.`));
          }

          const declaredLen = Number(res.headers['content-length'] || '0');
          if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
            res.resume();
            return fail(new Error(`${label} file size (${Math.round(declaredLen / (1024 * 1024))} MB) exceeds the ${Math.round(maxBytes / (1024 * 1024))} MB limit.`));
          }
          if (Number.isFinite(declaredLen) && declaredLen > 0) {
            try {
              assertSufficientDiskSpace(resolvedDestDir, declaredLen, label, opts.getFreeBytes);
            } catch (spaceErr) {
              res.resume();
              return fail(spaceErr instanceof Error ? spaceErr : new Error(String(spaceErr)));
            }
          }

          const cdMatch = String(res.headers['content-disposition'] || '').match(/filename\*?=(?:UTF-8'')?["']?([^"';]+)["']?/i);
          const safeFilename = resolveValidatedFilename(opts.customFilename?.trim() || cdMatch?.[1] || path.basename(parsedUrl.pathname), 'windows-patch');
          if (opts.requireAllowedExtension && !isAllowedInstallerExtension(safeFilename)) {
            res.resume();
            return fail(new Error(`${label} resolved to unsupported file extension (${path.extname(safeFilename) || 'none'}).`));
          }

          const finalPath = path.resolve(resolvedDestDir, safeFilename);
          if (!isPathWithinDir(resolvedDestDir, finalPath)) {
            res.resume();
            return fail(new Error('Resolved download filename escapes repository directory.'));
          }

          tempPath = path.resolve(resolvedDestDir, `.download-${crypto.randomUUID()}.part`);
          writeStream = fs.createWriteStream(tempPath);
          const hash = crypto.createHash('sha256');
          let sizeBytes = 0;

          writeStream.on('error', (err) => {
            const code = (err as NodeJS.ErrnoException)?.code;
            if (code === 'ENOSPC') {
              fail(new Error(`Insufficient disk space at "${resolvedDestDir}" while writing ${safeFilename}. Free up space and retry.`));
              return;
            }
            fail(err instanceof Error ? err : new Error(String(err)));
          });
          res.on('error', (err) => fail(err instanceof Error ? err : new Error(String(err))));
          res.on('data', (chunk: Buffer) => {
            sizeBytes += chunk.byteLength;
            if (sizeBytes > maxBytes) {
              req.destroy();
              res.destroy();
              fail(new Error(`${label} download exceeded ${Math.round(maxBytes / (1024 * 1024))} MB limit.`));
              return;
            }
            hash.update(chunk);
          });

          res.pipe(writeStream);
          writeStream.on('finish', () => {
            if (settled) return;
            if (sizeBytes === 0) return fail(new Error(`${label} returned an empty file (0 bytes).`));
            const sha256 = hash.digest('hex');
            if (opts.expectedSha256?.trim()) {
              const expected = opts.expectedSha256.trim().toLowerCase();
              if (sha256 !== expected) {
                return fail(new Error(`SHA-256 verification failed for ${safeFilename} (expected ${expected.slice(0, 12)}..., got ${sha256.slice(0, 12)}...).`));
              }
            }
            try {
              replaceFileSafe(tempPath!, finalPath);
              tempPath = null;
            } catch (err) {
              return fail(err instanceof Error ? err : new Error(String(err)));
            }
            settled = true;
            resolve({ finalUrl: address, filename: safeFilename, filePath: finalPath, sizeBytes, sha256, contentType });
          });
        }
      );

      req.setTimeout(timeoutMs, () => {
        req.destroy();
        fail(new Error(`${label} download timed out.`));
      });
      req.on('error', (err) => fail(err instanceof Error ? err : new Error(String(err))));
      req.end();
    });

    if ('redirectUrl' in hopResult) {
      if (hop === MAX_REDIRECT_HOPS) throw new Error(`${label} exceeded maximum redirect hops (${MAX_REDIRECT_HOPS}).`);
      currentUrl = hopResult.redirectUrl;
      continue;
    }
    return hopResult;
  }

  throw new Error(`${label} download failed after redirect handling.`);
}

export interface RemoteSizeProbeResult {
  ok: boolean;
  sizeBytes: number;
  contentType?: string;
  finalUrl?: string;
  error?: string;
}

/**
 * Verify remote file size via HTTPS HEAD before downloading (SSRF-safe, pinned DNS, redirect-limited).
 */
export async function probeRemotePackageSize(
  rawUrl: string,
  opts: {
    timeoutMs?: number;
    allowedHostCheck?: (hostname: string) => boolean;
    label?: string;
  } = {}
): Promise<RemoteSizeProbeResult> {
  const timeoutMs = opts.timeoutMs ?? 5000;
  const label = opts.label || 'Patch Vendor URL';
  let currentUrl = rawUrl.trim();

  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
    try {
      const { url: parsedUrl, address: pinnedAddress, family: pinnedFamily } =
        await validateAndResolveSafeHttpsUrl(currentUrl, label);
      if (opts.allowedHostCheck && !opts.allowedHostCheck(parsedUrl.hostname)) {
        return { ok: false, sizeBytes: 0, error: `${label} host is not in allowed domains.` };
      }
      const address = parsedUrl.toString();
      const hostname = stripIpv6Brackets(parsedUrl.hostname);

      const hopResult = await new Promise<{ redirectUrl: string } | RemoteSizeProbeResult>((resolve) => {
        let settled = false;
        const done = (val: { redirectUrl: string } | RemoteSizeProbeResult) => {
          if (settled) return;
          settled = true;
          resolve(val);
        };

        const req = https.request(
          {
            protocol: 'https:',
            hostname,
            port: parsedUrl.port ? Number(parsedUrl.port) : 443,
            path: `${parsedUrl.pathname}${parsedUrl.search}`,
            method: 'HEAD',
            headers: { 'User-Agent': 'SeefPatchPulse-Windows-RepoCollector/1.0', Accept: '*/*' },
            servername: net.isIP(hostname) ? undefined : hostname,
            lookup: (_host, lOpts, cb) => {
              if (typeof lOpts === 'object' && lOpts !== null && lOpts.all) {
                cb(null, [{ address: pinnedAddress, family: pinnedFamily }]);
              } else {
                cb(null, pinnedAddress, pinnedFamily);
              }
            },
          },
          (res) => {
            const status = res.statusCode || 0;
            res.resume();
            if (status >= 300 && status < 400 && res.headers.location) {
              try {
                done({ redirectUrl: new URL(res.headers.location, address).toString() });
              } catch {
                done({ ok: false, sizeBytes: 0, error: 'Invalid redirect URL.' });
              }
              return;
            }
            if (status < 200 || status >= 300) {
              done({ ok: false, sizeBytes: 0, error: `HTTP ${status}` });
              return;
            }
            const contentType = String(res.headers['content-type'] || '').toLowerCase();
            if (contentType.includes('text/html')) {
              done({ ok: false, sizeBytes: 0, contentType, error: 'Returned HTML page instead of installer file.' });
              return;
            }
            const len = Number(res.headers['content-length'] || '0');
            if (Number.isFinite(len) && len > 0) {
              done({ ok: true, sizeBytes: Math.round(len), contentType, finalUrl: address });
              return;
            }
            done({ ok: false, sizeBytes: 0, contentType, finalUrl: address, error: 'Server did not return Content-Length.' });
          }
        );

        req.setTimeout(timeoutMs, () => {
          req.destroy();
          done({ ok: false, sizeBytes: 0, error: 'Size check timed out.' });
        });
        req.on('error', (err) => {
          done({ ok: false, sizeBytes: 0, error: err instanceof Error ? err.message : 'Network error.' });
        });
        req.end();
      });

      if ('redirectUrl' in hopResult) {
        if (hop === MAX_REDIRECT_HOPS) {
          return { ok: false, sizeBytes: 0, error: 'Too many redirects during size check.' };
        }
        currentUrl = hopResult.redirectUrl;
        continue;
      }
      return hopResult;
    } catch (err) {
      return { ok: false, sizeBytes: 0, error: err instanceof Error ? err.message : 'URL validation failed.' };
    }
  }
  return { ok: false, sizeBytes: 0, error: 'Size verification failed.' };
}

/**
 * Look up the standalone package size listed on Microsoft Update Catalog for a KB or driver query.
 */
export async function probeMsCatalogPackageSize(
  query: string,
  affectedAssets: Asset[] = [],
  options?: {
    requireKbMatch?: boolean;
    timeoutMs?: number;
    fetchFn?: typeof pinnedHttpsFetch;
  }
): Promise<{ ok: boolean; sizeBytes: number; matchedTitle?: string; sizeText?: string }> {
  const trimmedQuery = query.trim();
  if (!trimmedQuery || trimmedQuery.length < 3) return { ok: false, sizeBytes: 0 };
  const fetchImpl = options?.fetchFn ?? pinnedHttpsFetch;
  try {
    const searchRes = await fetchImpl(
      PATCH_FEED_URLS.msCatalogSearchUrl(trimmedQuery),
      {
        method: 'GET',
        headers: { 'User-Agent': 'SeefPatchPulse-Windows-RepoCollector/1.0', Accept: 'text/html' },
        timeoutMs: options?.timeoutMs ?? 6000,
        maxBytes: 2 * 1024 * 1024,
      },
      'Microsoft Update Catalog'
    );
    if (searchRes.status < 200 || searchRes.status >= 300) return { ok: false, sizeBytes: 0 };
    const candidates = parseCatalogSearchResults(searchRes.body.toString('utf8'), trimmedQuery, affectedAssets, {
      requireKbMatch: options?.requireKbMatch,
    });
    const best = candidates.find((c) => parseCatalogSizeTextToBytes(c.sizeText) > 0);
    if (!best) return { ok: false, sizeBytes: 0 };
    return {
      ok: true,
      sizeBytes: parseCatalogSizeTextToBytes(best.sizeText),
      matchedTitle: best.title,
      sizeText: best.sizeText,
    };
  } catch {
    return { ok: false, sizeBytes: 0 };
  }
}

export async function resolveAndDownloadFromMsCatalog(
  query: string,
  destDir: string,
  affectedAssets: Asset[],
  options?: {
    requireKbMatch?: boolean;
    timeoutMs?: number;
    fetchFn?: typeof pinnedHttpsFetch;
    streamDownloadFn?: typeof streamHttpsDownloadToDisk;
  }
): Promise<CatalogDownloadOutcome> {
  const trimmedQuery = query.trim();
  if (!trimmedQuery || trimmedQuery.length < 3) {
    return { ok: false, query: trimmedQuery, reason: 'Query too short for Microsoft Update Catalog.' };
  }

  const fetchImpl = options?.fetchFn ?? pinnedHttpsFetch;
  const streamDownloadImpl = options?.streamDownloadFn ?? streamHttpsDownloadToDisk;

  let searchHtml = '';
  try {
    const searchRes = await fetchImpl(
      PATCH_FEED_URLS.msCatalogSearchUrl(trimmedQuery),
      { method: 'GET', headers: { 'User-Agent': 'SeefPatchPulse-Windows-RepoCollector/1.0', Accept: 'text/html' }, timeoutMs: options?.timeoutMs ?? 10000, maxBytes: 2 * 1024 * 1024 },
      'Microsoft Update Catalog'
    );
    if (searchRes.status < 200 || searchRes.status >= 300) {
      return { ok: false, query: trimmedQuery, reason: `Microsoft Update Catalog search returned HTTP ${searchRes.status}.` };
    }
    searchHtml = searchRes.body.toString('utf8');
  } catch (err) {
    return { ok: false, query: trimmedQuery, reason: `Microsoft Update Catalog unreachable: ${err instanceof Error ? err.message : 'network error'}` };
  }

  const candidates = parseCatalogSearchResults(searchHtml, trimmedQuery, affectedAssets, { requireKbMatch: options?.requireKbMatch });
  if (candidates.length === 0) {
    return { ok: false, query: trimmedQuery, reason: `No matching Windows package found on Microsoft Update Catalog for "${trimmedQuery}".` };
  }

  let lastMatchedTitle: string | undefined = candidates[0]?.title;
  let lastReason = `Failed to download "${candidates[0]?.title}" from Microsoft Update Catalog.`;

  for (const candidate of candidates.slice(0, 3)) {
    lastMatchedTitle = candidate.title;
    const formBody = `updateIDs=${encodeURIComponent(JSON.stringify([{ size: 0, languages: '', uidInfo: candidate.uid, updateID: candidate.uid }]))}`;

    let dialogHtml = '';
    try {
      const dialogRes = await fetchImpl(
        PATCH_FEED_URLS.msCatalogDownloadDialogUrl,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            'Content-Length': String(Buffer.byteLength(formBody, 'utf8')),
            'User-Agent': 'SeefPatchPulse-Windows-RepoCollector/1.0',
          },
          body: formBody,
          timeoutMs: options?.timeoutMs ?? 10000,
          maxBytes: 512 * 1024,
        },
        'Microsoft Update Catalog Download Dialog'
      );
      if (dialogRes.status < 200 || dialogRes.status >= 300) {
        lastReason = `Microsoft Update Catalog download dialog returned HTTP ${dialogRes.status}.`;
        continue;
      }
      dialogHtml = dialogRes.body.toString('utf8');
    } catch (err) {
      lastReason = `Failed to retrieve download link from Microsoft Update Catalog: ${err instanceof Error ? err.message : 'network error'}`;
      continue;
    }

    const downloadUrls = parseCatalogDownloadUrls(dialogHtml);
    if (downloadUrls.length === 0) {
      lastReason = `Matched "${candidate.title}" on Microsoft Update Catalog, but no direct .msu/.cab link was returned.`;
      continue;
    }

    for (const candidateUrl of downloadUrls.slice(0, 2)) {
      try {
        const downloaded = await streamDownloadImpl(candidateUrl, destDir, {
          allowedHostCheck: isAllowedMicrosoftDownloadHost,
          requireAllowedExtension: true,
          maxBytes: MAX_AUTO_DOWNLOAD_BYTES,
          timeoutMs: 120000,
          label: 'Microsoft Update Catalog CDN',
        });
        return { ok: true, query: trimmedQuery, matchedTitle: candidate.title, downloaded };
      } catch (err) {
        lastReason = err instanceof Error ? err.message : 'Download from Microsoft CDN failed.';
      }
    }
  }

  return { ok: false, query: trimmedQuery, matchedTitle: lastMatchedTitle, reason: lastReason };
}

export function getDriverCatalogQueries(upd: UpdateItem, affectedAssets: Asset[]): string[] {
  const queries = new Set<string>();
  const kb = extractKbNumber(upd);
  if (kb) queries.add(kb);

  for (const asset of affectedAssets) {
    const drivers = asset.hardware?.drivers;
    if (!drivers) continue;
    for (const prod of upd.affectedProducts) {
      const norm = prod.trim().toLowerCase();
      if (norm.length < 3) continue;
      const hit = drivers.find((d) => d.deviceName.toLowerCase().includes(norm) || norm.includes(d.deviceName.toLowerCase()) || (d.hardwareId || '').toLowerCase().includes(norm));
      if (hit?.hardwareId) {
        const cleanHw = hit.hardwareId.trim().slice(0, 80);
        if (/^[A-Za-z0-9\\&._-]+$/.test(cleanHw)) queries.add(cleanHw);
      }
    }
  }

  for (const prod of upd.affectedProducts) {
    const clean = prod.trim();
    if (clean.length >= 4 && clean.length <= 64 && !/^(all|windows|generic|driver)$/i.test(clean)) queries.add(clean);
  }
  return Array.from(queries).slice(0, 2);
}

function buildWingetExactQuery(upd: UpdateItem, installedSoftware: InstalledSoftware[]): string | null {
  const candidates = [
    ...upd.affectedProducts,
    ...installedSoftware.filter((s) => upd.affectedProducts.some((p) => p.length >= 3 && s.name.toLowerCase().includes(p.toLowerCase()))).map((s) => s.name),
  ];
  for (const raw of candidates) {
    const clean = raw.trim();
    if (clean.length >= 3 && clean.length <= 64 && /^[A-Za-z0-9][A-Za-z0-9 .+_()-]*$/.test(clean)) return clean;
  }
  return null;
}

export async function tryWingetDownload(
  upd: UpdateItem,
  installedSoftware: InstalledSoftware[],
  destDir: string
): Promise<{ ok: boolean; filename?: string; filePath?: string; sizeBytes?: number; sha256?: string; reason?: string }> {
  if (process.platform !== 'win32') return { ok: false, reason: 'winget auto-download is only available when running SeefPatchPulse on a Windows host.' };
  const query = buildWingetExactQuery(upd, installedSoftware);
  if (!query) return { ok: false, reason: 'No exact Windows package identifier found for winget download.' };

  const before = new Set(fs.readdirSync(destDir));
  try {
    await execFileAsync(
      'winget',
      ['download', '--name', query, '--exact', '--download-directory', destDir, '--accept-source-agreements', '--accept-package-agreements', '--disable-interactivity'],
      { timeout: 120000 }
    );
  } catch (err) {
    return { ok: false, reason: `winget download unavailable for "${query}": ${err instanceof Error ? err.message : 'failed'}` };
  }

  const created = fs.readdirSync(destDir).filter((f) => !before.has(f) && !f.startsWith('.') && isAllowedInstallerExtension(f));
  if (created.length === 0) return { ok: false, reason: `winget did not output a supported installer file for "${query}".` };

  const filename = created[0];
  const filePath = path.resolve(destDir, filename);
  if (!isPathWithinDir(destDir, filePath)) return { ok: false, reason: 'winget output path escaped repository directory.' };
  const stat = await fs.promises.stat(filePath);
  const sha256 = await computeFileSha256Async(filePath);

  return { ok: true, filename, filePath, sizeBytes: stat.size, sha256 };
}
