import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import { validateAndResolveSafeHttpsUrl } from '../security/sso.ts';
import {
  assertSufficientDiskSpace,
  computeFileSha256Async,
  isPathWithinDir,
  replaceFileSafe,
  sha256Cache,
} from './paths.ts';

const MAX_AUTO_DOWNLOAD_BYTES = 5 * 1024 * 1024 * 1024;
const MAX_REDIRECT_HOPS = 4;
const MAX_ORPHAN_WALK_DEPTH = 5;
const PART_FILE_RE = /^\.download-[a-f0-9-]+\.part(?:\.meta\.json)?$/i;

const ALLOWED_WINDOWS_INSTALLER_EXTS = new Set([
  '.msu',
  '.cab',
  '.msi',
  '.msp',
  '.exe',
  '.msix',
  '.msixbundle',
  '.zip',
  '.bin',
  '.rom',
  '.cap',
]);

export interface StreamedDownloadResult {
  finalUrl: string;
  filename: string;
  filePath: string;
  sizeBytes: number;
  sha256: string;
  contentType: string;
  resumedFromBytes?: number;
}

export interface StreamHttpsDownloadOptions {
  customFilename?: string;
  expectedSha256?: string;
  estimatedBytes?: number;
  maxBytes?: number;
  timeoutMs?: number;
  allowedHostCheck?: (hostname: string) => boolean;
  requireAllowedExtension?: boolean;
  label?: string;
  getFreeBytes?: (dir: string) => number | null;
  httpsRequestFn?: typeof https.request;
}

interface DownloadPartMetadata {
  url: string;
  filename: string;
  etag: string | null;
  lastModified: string | null;
  expectedSha256: string | null;
  updatedAt: string;
}

interface ResumablePartState {
  partPath: string;
  metaPath: string;
  partSize: number;
  meta: DownloadPartMetadata;
}

const stripIpv6Brackets = (h: string) => (h.startsWith('[') && h.endsWith(']') ? h.slice(1, -1) : h);

export function isAllowedInstallerExtension(filename: string): boolean {
  return ALLOWED_WINDOWS_INSTALLER_EXTS.has(path.extname(filename).toLowerCase());
}

function resolveValidatedFilename(raw: string, fallbackPrefix = 'patch'): string {
  const withoutQuery = (raw || '').split('?')[0];
  let decoded = withoutQuery;
  try {
    decoded = decodeURIComponent(withoutQuery);
  } catch {
    decoded = withoutQuery;
  }
  const clean = path
    .basename(decoded)
    .replace(/[^a-zA-Z0-9._-]/g, '_')
    .replace(/^\.+/, '');
  return !clean || clean === '.' || clean === '..' ? `${fallbackPrefix}-${Date.now()}.bin` : clean.slice(0, 140);
}

export function getDeterministicPartPaths(destDir: string, url: string): {
  partPath: string;
  metaPath: string;
} {
  const urlHash = crypto.createHash('sha256').update(url).digest('hex').slice(0, 16);
  const partPath = path.resolve(destDir, `.download-${urlHash}.part`);
  const metaPath = path.resolve(destDir, `.download-${urlHash}.part.meta.json`);
  if (!isPathWithinDir(destDir, partPath) || !isPathWithinDir(destDir, metaPath)) {
    throw new Error('Download temporary path escaped repository directory.');
  }
  return { partPath, metaPath };
}

function cleanupPartPair(partPath: string | null, metaPath: string | null): void {
  if (partPath) {
    sha256Cache.delete(partPath);
    try {
      if (fs.existsSync(partPath)) fs.unlinkSync(partPath);
    } catch {
      /* ignore cleanup error */
    }
  }
  if (metaPath) {
    try {
      if (fs.existsSync(metaPath)) fs.unlinkSync(metaPath);
    } catch {
      /* ignore cleanup error */
    }
  }
}

function readResumablePartState(
  destDir: string,
  url: string,
  expectedSha256?: string
): ResumablePartState | null {
  try {
    const { partPath, metaPath } = getDeterministicPartPaths(destDir, url);
    if (!fs.existsSync(partPath) || !fs.existsSync(metaPath)) return null;
    const partStat = fs.lstatSync(partPath);
    const metaStat = fs.lstatSync(metaPath);
    if (partStat.isSymbolicLink() || metaStat.isSymbolicLink() || !partStat.isFile() || !metaStat.isFile()) {
      return null;
    }
    if (partStat.size <= 0) {
      cleanupPartPair(partPath, metaPath);
      return null;
    }
    const rawMeta = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as Partial<DownloadPartMetadata>;
    if (!rawMeta || rawMeta.url !== url || (!rawMeta.etag && !rawMeta.lastModified)) {
      cleanupPartPair(partPath, metaPath);
      return null;
    }
    const normExpected = expectedSha256?.trim().toLowerCase() || null;
    if (normExpected && rawMeta.expectedSha256 && rawMeta.expectedSha256 !== normExpected) {
      cleanupPartPair(partPath, metaPath);
      return null;
    }
    return {
      partPath,
      metaPath,
      partSize: partStat.size,
      meta: {
        url: rawMeta.url,
        filename: rawMeta.filename || 'windows-patch.bin',
        etag: rawMeta.etag ?? null,
        lastModified: rawMeta.lastModified ?? null,
        expectedSha256: normExpected ?? rawMeta.expectedSha256 ?? null,
        updatedAt: rawMeta.updatedAt || new Date().toISOString(),
      },
    };
  } catch {
    return null;
  }
}

function writePartMetadata(metaPath: string, meta: DownloadPartMetadata): void {
  try {
    fs.writeFileSync(metaPath, JSON.stringify(meta), 'utf8');
  } catch {
    /* non-fatal: server will fall back to fresh download on next attempt */
  }
}

function parseContentRangeStart(headerVal: string | string[] | undefined): number | null {
  const raw = Array.isArray(headerVal) ? headerVal[0] : headerVal;
  if (!raw || typeof raw !== 'string') return null;
  const m = raw.trim().match(/^bytes\s+(\d+)-(\d+|\*)\/(\d+|\*)$/i);
  if (!m) return null;
  const start = Number(m[1]);
  return Number.isSafeInteger(start) && start >= 0 ? start : null;
}

/**
 * Remove stale incomplete `.download-*.part` temporary files and sidecar metadata.
 * Pass `maxAgeMs = 0` at server startup when no downloads are active to purge all abandoned fragments.
 */
export function cleanupOrphanedPartFiles(repoDir: string, maxAgeMs = 15 * 60_000): number {
  let removed = 0;
  const now = Date.now();
  const visit = (dir: string, depth: number) => {
    if (depth > MAX_ORPHAN_WALK_DEPTH || !fs.existsSync(dir)) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const fullPath = path.join(dir, entry.name);
      if (!isPathWithinDir(repoDir, fullPath)) continue;
      if (entry.isDirectory()) {
        if (
          entry.name.startsWith('.') ||
          (depth === 0 &&
            (entry.name.toLowerCase() === 'quarantine' || entry.name.toLowerCase() === 'logs'))
        ) {
          continue;
        }
        visit(fullPath, depth + 1);
        continue;
      }
      if (!entry.isFile() || !PART_FILE_RE.test(entry.name)) continue;
      try {
        const stat = fs.lstatSync(fullPath);
        if (stat.isSymbolicLink() || !stat.isFile()) continue;
        if (maxAgeMs <= 0 || now - stat.mtimeMs >= maxAgeMs) {
          sha256Cache.delete(fullPath);
          fs.unlinkSync(fullPath);
          removed++;
        }
      } catch {
        /* ignore individual unlink failure */
      }
    }
  };
  visit(path.resolve(repoDir), 0);
  return removed;
}

type HopOutcome =
  | { kind: 'redirect'; redirectUrl: string }
  | { kind: 'retryFresh' }
  | { kind: 'done'; result: StreamedDownloadResult };

export async function streamHttpsDownloadResumable(
  rawUrl: string,
  destDir: string,
  opts: StreamHttpsDownloadOptions = {}
): Promise<StreamedDownloadResult> {
  const maxBytes = opts.maxBytes ?? MAX_AUTO_DOWNLOAD_BYTES;
  const timeoutMs = opts.timeoutMs ?? 60000;
  const label = opts.label || 'Patch Vendor URL';
  const requestImpl = opts.httpsRequestFn ?? https.request;
  let currentUrl = rawUrl.trim();
  const resolvedDestDir = path.resolve(destDir);
  fs.mkdirSync(resolvedDestDir, { recursive: true });
  assertSufficientDiskSpace(resolvedDestDir, opts.estimatedBytes ?? 0, label, opts.getFreeBytes);

  let forceFreshAttempt = false;
  let freshRetriesUsed = 0;

  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
    const { url: parsedUrl, address: pinnedAddress, family: pinnedFamily } =
      await validateAndResolveSafeHttpsUrl(currentUrl, label);
    if (opts.allowedHostCheck && !opts.allowedHostCheck(parsedUrl.hostname)) {
      throw new Error(`${label} host (${parsedUrl.hostname}) is not in the allowed vendor domains.`);
    }

    const address = parsedUrl.toString();
    const hostname = stripIpv6Brackets(parsedUrl.hostname);
    const { partPath, metaPath } = getDeterministicPartPaths(resolvedDestDir, address);
    const existingState = forceFreshAttempt
      ? null
      : readResumablePartState(resolvedDestDir, address, opts.expectedSha256);

    const requestHeaders: Record<string, string> = {
      'User-Agent': 'SeefPatchPulse-Windows-RepoCollector/1.0',
      Accept: '*/*',
    };
    if (existingState && existingState.partSize > 0 && existingState.partSize < maxBytes) {
      const validator = existingState.meta.etag || existingState.meta.lastModified;
      if (validator) {
        requestHeaders.Range = `bytes=${existingState.partSize}-`;
        requestHeaders['If-Range'] = validator;
      }
    }

    const hopOutcome = await new Promise<HopOutcome>((resolve, reject) => {
      let settled = false;
      let writeStream: fs.WriteStream | null = null;
      let activeRes: (NodeJS.ReadableStream & { unpipe?: (dest?: NodeJS.WritableStream) => unknown }) | null = null;
      let keepPartialOnTransientFailure = Boolean(existingState);

      const fail = (err: Error, preservePart = false) => {
        if (settled) return;
        settled = true;
        const ws = writeStream;
        writeStream = null;
        if (preservePart && ws && !ws.destroyed && !ws.closed) {
          let finalized = false;
          const finishPreserve = () => {
            if (finalized) return;
            finalized = true;
            clearTimeout(flushTimer);
            reject(err);
          };
          const flushTimer = setTimeout(() => {
            try {
              ws.destroy();
            } catch {
              /* ignore */
            }
            finishPreserve();
          }, 1500);
          flushTimer.unref?.();
          ws.once('close', finishPreserve);
          try {
            activeRes?.unpipe?.(ws);
          } catch {
            /* ignore */
          }
          try {
            if (!ws.writableEnded) {
              ws.end();
            }
          } catch {
            finishPreserve();
          }
          return;
        }
        try {
          ws?.destroy();
        } catch {
          /* ignore */
        }
        if (!preservePart) {
          cleanupPartPair(partPath, metaPath);
        }
        reject(err);
      };

      const req = requestImpl(
        {
          protocol: 'https:',
          hostname,
          port: parsedUrl.port ? Number(parsedUrl.port) : 443,
          path: `${parsedUrl.pathname}${parsedUrl.search}`,
          method: 'GET',
          headers: requestHeaders,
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
          activeRes = res;
          const status = res.statusCode || 0;
          if (status >= 300 && status < 400) {
            const loc = res.headers.location;
            res.resume();
            if (!loc) return fail(new Error(`${label} returned redirect (${status}) without Location header.`));
            try {
              const nextUrl = new URL(loc, address).toString();
              if (!settled) {
                settled = true;
                resolve({ kind: 'redirect', redirectUrl: nextUrl });
              }
            } catch {
              fail(new Error(`${label} returned an invalid redirect URL.`));
            }
            return;
          }

          if (status === 416 && existingState) {
            res.resume();
            cleanupPartPair(partPath, metaPath);
            if (forceFreshAttempt || freshRetriesUsed >= 1) {
              return fail(new Error(`${label} returned HTTP 416 after resetting partial download state.`), false);
            }
            if (!settled) {
              settled = true;
              resolve({ kind: 'retryFresh' });
            }
            return;
          }

          if (status < 200 || status >= 300) {
            res.resume();
            return fail(new Error(`${label} download failed: HTTP ${status}`), false);
          }

          const contentType = String(res.headers['content-type'] || '').toLowerCase();
          if (contentType.includes('text/html')) {
            res.resume();
            return fail(
              new Error(`${label} returned a web page (HTML) instead of an installer file. Provide a direct file download URL.`),
              false
            );
          }

          const isPartialResume =
            status === 206 &&
            Boolean(existingState) &&
            parseContentRangeStart(res.headers['content-range']) === existingState!.partSize;

          if (status === 206 && !isPartialResume) {
            res.resume();
            cleanupPartPair(partPath, metaPath);
            if (forceFreshAttempt || freshRetriesUsed >= 1) {
              return fail(new Error(`${label} returned unexpected HTTP 206 partial content without a valid resume range.`), false);
            }
            if (!settled) {
              settled = true;
              resolve({ kind: 'retryFresh' });
            }
            return;
          }

          const resumedBytes = isPartialResume ? existingState!.partSize : 0;
          const declaredLen = Number(res.headers['content-length'] || '0');
          const expectedTotal = resumedBytes + (Number.isFinite(declaredLen) && declaredLen > 0 ? declaredLen : 0);
          if (Number.isFinite(expectedTotal) && expectedTotal > maxBytes) {
            res.resume();
            return fail(
              new Error(`${label} file size (${Math.round(expectedTotal / (1024 * 1024))} MB) exceeds the ${Math.round(maxBytes / (1024 * 1024))} MB limit.`),
              false
            );
          }
          if (Number.isFinite(declaredLen) && declaredLen > 0) {
            try {
              assertSufficientDiskSpace(resolvedDestDir, declaredLen, label, opts.getFreeBytes);
            } catch (spaceErr) {
              res.resume();
              return fail(spaceErr instanceof Error ? spaceErr : new Error(String(spaceErr)), false);
            }
          }

          const cdMatch = String(res.headers['content-disposition'] || '').match(
            /filename\*?=(?:UTF-8'')?["']?([^"';]+)["']?/i
          );
          const safeFilename = resolveValidatedFilename(
            opts.customFilename?.trim() || cdMatch?.[1] || existingState?.meta.filename || path.basename(parsedUrl.pathname),
            'windows-patch'
          );
          if (opts.requireAllowedExtension && !isAllowedInstallerExtension(safeFilename)) {
            res.resume();
            return fail(
              new Error(`${label} resolved to unsupported file extension (${path.extname(safeFilename) || 'none'}).`),
              false
            );
          }

          const finalPath = path.resolve(resolvedDestDir, safeFilename);
          if (!isPathWithinDir(resolvedDestDir, finalPath)) {
            res.resume();
            return fail(new Error('Resolved download filename escapes repository directory.'), false);
          }

          if (!isPartialResume) {
            cleanupPartPair(partPath, metaPath);
          }

          const etagHeader = typeof res.headers.etag === 'string' ? res.headers.etag.trim() : null;
          const lastModHeader =
            typeof res.headers['last-modified'] === 'string' ? res.headers['last-modified'].trim() : null;
          const acceptRanges = String(res.headers['accept-ranges'] || '').toLowerCase();
          const canResumeLater =
            acceptRanges !== 'none' && Boolean(etagHeader || lastModHeader || isPartialResume);
          keepPartialOnTransientFailure = canResumeLater;

          if (canResumeLater) {
            writePartMetadata(metaPath, {
              url: address,
              filename: safeFilename,
              etag: etagHeader ?? existingState?.meta.etag ?? null,
              lastModified: lastModHeader ?? existingState?.meta.lastModified ?? null,
              expectedSha256: opts.expectedSha256?.trim().toLowerCase() ?? null,
              updatedAt: new Date().toISOString(),
            });
          }

          writeStream = fs.createWriteStream(partPath, {
            flags: isPartialResume ? 'a' : 'w',
          });
          let streamedBytes = 0;

          writeStream.on('error', (err) => {
            const code = (err as NodeJS.ErrnoException)?.code;
            if (code === 'ENOSPC') {
              fail(
                new Error(`Insufficient disk space at "${resolvedDestDir}" while writing ${safeFilename}. Free up space and retry.`),
                false
              );
              return;
            }
            fail(err instanceof Error ? err : new Error(String(err)), false);
          });
          res.on('error', (err) =>
            fail(err instanceof Error ? err : new Error(String(err)), keepPartialOnTransientFailure && streamedBytes + resumedBytes > 0)
          );
          res.on('data', (chunk: Buffer) => {
            streamedBytes += chunk.byteLength;
            if (resumedBytes + streamedBytes > maxBytes) {
              req.destroy();
              res.destroy();
              fail(new Error(`${label} download exceeded ${Math.round(maxBytes / (1024 * 1024))} MB limit.`), false);
            }
          });

          res.pipe(writeStream);
          writeStream.on('finish', () => {
            if (settled) return;
            const totalSizeBytes = resumedBytes + streamedBytes;
            if (totalSizeBytes === 0) {
              return fail(new Error(`${label} returned an empty file (0 bytes).`), false);
            }

            // Always hash the complete file from byte 0 so resumed + initial bytes are fully verified together.
            sha256Cache.delete(partPath);
            computeFileSha256Async(partPath)
              .then((sha256) => {
                if (settled) return;
                if (opts.expectedSha256?.trim()) {
                  const expected = opts.expectedSha256.trim().toLowerCase();
                  if (sha256 !== expected) {
                    return fail(
                      new Error(
                        `SHA-256 verification failed for ${safeFilename} (expected ${expected.slice(0, 12)}..., got ${sha256.slice(0, 12)}...).`
                      ),
                      false
                    );
                  }
                }
                try {
                  sha256Cache.delete(partPath);
                  replaceFileSafe(partPath, finalPath);
                  cleanupPartPair(null, metaPath);
                } catch (err) {
                  return fail(err instanceof Error ? err : new Error(String(err)), false);
                }
                settled = true;
                resolve({
                  kind: 'done',
                  result: {
                    finalUrl: address,
                    filename: safeFilename,
                    filePath: finalPath,
                    sizeBytes: totalSizeBytes,
                    sha256,
                    contentType,
                    ...(resumedBytes > 0 ? { resumedFromBytes: resumedBytes } : {}),
                  },
                });
              })
              .catch((err) => fail(err instanceof Error ? err : new Error(String(err)), false));
          });
        }
      );

      req.setTimeout(timeoutMs, () => {
        req.destroy();
        fail(new Error(`${label} download timed out.`), keepPartialOnTransientFailure);
      });
      req.on('error', (err) =>
        fail(err instanceof Error ? err : new Error(String(err)), keepPartialOnTransientFailure)
      );
      req.end();
    });

    if (hopOutcome.kind === 'retryFresh') {
      if (freshRetriesUsed >= 1) {
        throw new Error(`${label} failed after resetting partial download state.`);
      }
      freshRetriesUsed++;
      forceFreshAttempt = true;
      hop--;
      continue;
    }
    if (hopOutcome.kind === 'redirect') {
      if (hop === MAX_REDIRECT_HOPS) {
        throw new Error(`${label} exceeded maximum redirect hops (${MAX_REDIRECT_HOPS}).`);
      }
      forceFreshAttempt = false;
      freshRetriesUsed = 0;
      currentUrl = hopOutcome.redirectUrl;
      continue;
    }
    return hopOutcome.result;
  }

  throw new Error(`${label} download failed after redirect handling.`);
}
