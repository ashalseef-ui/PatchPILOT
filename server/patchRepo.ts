import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { promisify } from 'node:util';
import type {
  PatchPilotDatabase,
  PatchRepoHealth,
  StagedPatchFile,
  UpdateItem,
} from '../shared/types.ts';
import { findExactInstalledPackage, isValidDebianPackageName } from './adapters.ts';

const execFileAsync = promisify(execFile);

const FORBIDDEN_EXACT_ROOTS = new Set(['/', '/var']);
const FORBIDDEN_PREFIX_ROOTS = [
  '/bin',
  '/boot',
  '/dev',
  '/etc',
  '/lib',
  '/lib64',
  '/proc',
  '/root',
  '/sbin',
  '/sys',
  '/usr',
];

export function resolvePatchRepoDir(configuredPath?: string): string {
  const raw = (configuredPath || './patch-repository').trim() || './patch-repository';
  if (raw.includes('\0')) {
    throw new Error('Patch repository path cannot contain null bytes.');
  }
  const resolved = path.resolve(process.cwd(), raw);
  if (FORBIDDEN_EXACT_ROOTS.has(resolved)) {
    throw new Error(`Unsafe patch repository path "${resolved}" is not permitted.`);
  }
  for (const prefix of FORBIDDEN_PREFIX_ROOTS) {
    if (resolved === prefix || resolved.startsWith(`${prefix}${path.sep}`)) {
      throw new Error(
        `Unsafe patch repository path "${resolved}" inside system directory "${prefix}" is not permitted.`
      );
    }
  }
  return resolved;
}

export function ensurePatchRepoDir(configuredPath?: string): string {
  const dir = resolvePatchRepoDir(configuredPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  const stat = fs.statSync(dir);
  if (!stat.isDirectory()) {
    throw new Error(`Configured patch repository path "${dir}" is not a directory.`);
  }
  return dir;
}

export function getPatchRepoHealth(configuredPath?: string): PatchRepoHealth {
  const raw = (configuredPath || './patch-repository').trim() || './patch-repository';
  let resolvedPath = raw;
  try {
    resolvedPath = resolvePatchRepoDir(raw);
  } catch (err) {
    return {
      configuredPath: raw,
      resolvedPath,
      exists: false,
      writable: false,
      fileCount: 0,
      totalBytes: 0,
      freeBytes: null,
      error: err instanceof Error ? err.message : 'Invalid repository path.',
    };
  }

  let exists = false;
  let writable = false;
  let fileCount = 0;
  let totalBytes = 0;
  let freeBytes: number | null = null;
  let error: string | null = null;

  try {
    exists = fs.existsSync(resolvedPath);
    if (exists) {
      const stat = fs.statSync(resolvedPath);
      if (!stat.isDirectory()) {
        return {
          configuredPath: raw,
          resolvedPath,
          exists: true,
          writable: false,
          fileCount: 0,
          totalBytes: 0,
          freeBytes: null,
          error: 'Path exists but is not a directory.',
        };
      }
      try {
        fs.accessSync(resolvedPath, fs.constants.R_OK | fs.constants.W_OK);
        writable = true;
      } catch {
        writable = false;
        error = 'Directory is not writable by the PatchPilot server process.';
      }
      for (const entry of fs.readdirSync(resolvedPath, { withFileTypes: true })) {
        if (!entry.isFile() || entry.name.startsWith('.')) continue;
        try {
          const st = fs.lstatSync(path.join(resolvedPath, entry.name));
          if (!st.isSymbolicLink() && st.isFile()) {
            fileCount++;
            totalBytes += st.size;
          }
        } catch {
          // Ignore unreadable entries
        }
      }
      if (typeof fs.statfsSync === 'function') {
        try {
          const fsStat = fs.statfsSync(resolvedPath);
          freeBytes = Number(fsStat.bavail) * Number(fsStat.bsize);
        } catch {
          freeBytes = null;
        }
      }
    } else {
      // Check whether the nearest existing ancestor is writable so we can create it cleanly.
      let probe = path.dirname(resolvedPath);
      while (!fs.existsSync(probe) && probe !== path.dirname(probe)) {
        probe = path.dirname(probe);
      }
      try {
        fs.accessSync(probe, fs.constants.W_OK);
        writable = true;
      } catch {
        writable = false;
        error = `Parent directory "${probe}" is not writable.`;
      }
    }
  } catch (err) {
    error = err instanceof Error ? err.message : 'Unable to inspect repository directory.';
  }

  return {
    configuredPath: raw,
    resolvedPath,
    exists,
    writable,
    fileCount,
    totalBytes,
    freeBytes,
    error,
  };
}

export function validateAndConfigurePatchRepoPath(
  db: PatchPilotDatabase,
  nextPath: string
): {
  repoPath: string;
  health: PatchRepoHealth;
  scan: ReturnType<typeof scanLocalPatchRepository>;
} {
  const cleaned = nextPath.trim();
  if (!cleaned) {
    throw new Error('Central repository folder path cannot be empty.');
  }
  const repoPath = ensurePatchRepoDir(cleaned);
  fs.accessSync(repoPath, fs.constants.R_OK | fs.constants.W_OK);
  db.settings.localPatchRepoPath = cleaned;
  const scan = scanLocalPatchRepository(db);
  const health = getPatchRepoHealth(db.settings.localPatchRepoPath);
  return { repoPath, health, scan };
}

export function sanitizePatchFilename(rawName: string): string {
  const base = path.basename(rawName.trim()).replace(/[^A-Za-z0-9._-]/g, '_');
  if (!base || base === '.' || base === '..') {
    throw new Error('Invalid patch filename.');
  }
  return base.slice(0, 140);
}

export function resolveSafeRepoFile(repoDir: string, filename: string): string {
  const safeName = sanitizePatchFilename(filename);
  const resolved = path.resolve(repoDir, safeName);
  if (!resolved.startsWith(repoDir + path.sep)) {
    throw new Error('Path traversal outside configured patch repository is blocked.');
  }
  if (fs.existsSync(resolved)) {
    const stat = fs.lstatSync(resolved);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new Error('Symlinks and directories cannot be served as patch artifacts.');
    }
  }
  return resolved;
}

function isPrivateOrLoopbackIp(ip: string): boolean {
  const norm = ip.toLowerCase();
  if (norm === '::1' || norm === '::' || norm.startsWith('fe80:') || norm.startsWith('fc') || norm.startsWith('fd')) {
    return true;
  }
  if (norm.startsWith('::ffff:')) {
    return isPrivateOrLoopbackIp(norm.slice(7));
  }
  if (!net.isIPv4(norm)) return true;
  const parts = norm.split('.').map(Number);
  if (parts[0] === 127 || parts[0] === 10 || parts[0] === 0) return true;
  if (parts[0] === 169 && parts[1] === 254) return true;
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
  if (parts[0] === 192 && parts[1] === 168) return true;
  if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true;
  if (parts[0] >= 224) return true;
  return false;
}

export async function validateSafeHttpsUrl(rawUrl: string): Promise<URL> {
  const parsed = new URL(rawUrl.trim());
  if (parsed.protocol !== 'https:') {
    throw new Error('Only HTTPS vendor URLs are permitted for remote patch downloads.');
  }
  const rawHost = parsed.hostname.toLowerCase();
  const host = rawHost.startsWith('[') && rawHost.endsWith(']') ? rawHost.slice(1, -1) : rawHost;
  if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error('Loopback and internal hostnames are blocked for remote patch downloads.');
  }
  if (net.isIP(host)) {
    if (isPrivateOrLoopbackIp(host)) {
      throw new Error('Private, loopback, and link-local IP targets are blocked.');
    }
  } else {
    const records = await dns.lookup(host, { all: true });
    if (records.length === 0 || records.some((r) => isPrivateOrLoopbackIp(r.address))) {
      throw new Error('Resolved URL target points to a private or loopback network address.');
    }
  }
  return parsed;
}

export function computeFileSha256(filePath: string): string {
  const hash = crypto.createHash('sha256');
  const data = fs.readFileSync(filePath);
  hash.update(data);
  return hash.digest('hex');
}

function matchUpdateForFilename(
  filename: string,
  updates: UpdateItem[],
  priorLinks: Map<string, string | null>
): UpdateItem | null {
  const linkedId = priorLinks.get(filename);
  if (linkedId) {
    const found = updates.find((u) => u.id === linkedId);
    if (found) return found;
  }
  const lower = filename.toLowerCase();
  for (const upd of updates) {
    if (upd.externalId && lower.includes(upd.externalId.toLowerCase())) return upd;
    if (upd.bulletinId && lower.includes(upd.bulletinId.toLowerCase())) return upd;
    if (upd.cves.some((c) => lower.includes(c.toLowerCase()))) return upd;
    if (
      upd.affectedProducts.some(
        (prod) => prod.length >= 3 && lower.startsWith(`${prod.toLowerCase()}_`)
      )
    ) {
      return upd;
    }
  }
  return null;
}

export function scanLocalPatchRepository(db: PatchPilotDatabase): {
  repoPath: string;
  scannedCount: number;
  matchedCount: number;
  stagedPatches: StagedPatchFile[];
} {
  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath);
  const existingList = db.stagedPatches ?? [];
  const priorLinks = new Map<string, string | null>();
  const priorMeta = new Map<string, StagedPatchFile>();
  for (const item of existingList) {
    priorLinks.set(item.filename, item.updateId);
    priorMeta.set(item.filename, item);
  }

  const entries = fs.readdirSync(repoDir, { withFileTypes: true });
  const nextStaged: StagedPatchFile[] = [];

  for (const entry of entries) {
    if (!entry.isFile() || entry.name.startsWith('.')) continue;
    let filePath: string;
    try {
      filePath = resolveSafeRepoFile(repoDir, entry.name);
    } catch {
      continue;
    }
    const stat = fs.statSync(filePath);
    const sha256 = computeFileSha256(filePath);
    const matchedUpdate = matchUpdateForFilename(entry.name, db.updates, priorLinks);
    const prev = priorMeta.get(entry.name);

    nextStaged.push({
      id: prev?.id || `pkg-${crypto.randomUUID().slice(0, 8)}`,
      updateId: matchedUpdate?.id ?? prev?.updateId ?? null,
      externalId: matchedUpdate?.externalId ?? prev?.externalId ?? 'Unlinked Local Artifact',
      filename: entry.name,
      sizeBytes: stat.size,
      sha256,
      sourceType: prev?.sourceType ?? 'Manual Local File',
      sourceUrl: prev?.sourceUrl ?? null,
      stagedAt: prev?.stagedAt ?? stat.mtime.toISOString(),
      verified: true,
    });
  }

  db.stagedPatches = nextStaged;
  return {
    repoPath: repoDir,
    scannedCount: nextStaged.length,
    matchedCount: nextStaged.filter((s) => Boolean(s.updateId)).length,
    stagedPatches: nextStaged,
  };
}

export function getRequiredPatchManifest(db: PatchPilotDatabase): Array<{
  updateId: string;
  externalId: string;
  title: string;
  vendor: string;
  severity: UpdateItem['severity'];
  knownExploited: boolean;
  affectedAssets: number;
  stagedFile: StagedPatchFile | null;
}> {
  const staged = db.stagedPatches ?? [];
  const actionableStatuses = new Set([
    'Pending',
    'Approved',
    'Scheduled',
    'Failed',
    'Reboot required',
  ]);
  const counts = new Map<string, number>();
  for (const au of db.assetUpdates) {
    if (actionableStatuses.has(au.status)) {
      counts.set(au.updateId, (counts.get(au.updateId) ?? 0) + 1);
    }
  }

  const rows: Array<{
    updateId: string;
    externalId: string;
    title: string;
    vendor: string;
    severity: UpdateItem['severity'];
    knownExploited: boolean;
    affectedAssets: number;
    stagedFile: StagedPatchFile | null;
  }> = [];

  for (const upd of db.updates) {
    const affectedAssets = counts.get(upd.id) ?? 0;
    if (affectedAssets === 0) continue;
    const stagedFile =
      staged.find((s) => s.updateId === upd.id && s.verified) ??
      staged.find((s) => s.externalId === upd.externalId && s.verified) ??
      null;
    rows.push({
      updateId: upd.id,
      externalId: upd.externalId,
      title: upd.title,
      vendor: upd.vendor,
      severity: upd.severity,
      knownExploited: upd.knownExploited,
      affectedAssets,
      stagedFile,
    });
  }

  return rows;
}

export function stagePatchBuffer(
  db: PatchPilotDatabase,
  rawFilename: string,
  buffer: Buffer,
  updateId: string | null,
  sourceType: StagedPatchFile['sourceType'],
  sourceUrl?: string | null,
  expectedSha256?: string
): StagedPatchFile {
  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath);
  const safeName = sanitizePatchFilename(rawFilename);
  const targetPath = resolveSafeRepoFile(repoDir, safeName);

  const actualSha = crypto.createHash('sha256').update(buffer).digest('hex');
  if (expectedSha256?.trim()) {
    const normExpected = expectedSha256.trim().toLowerCase();
    if (actualSha !== normExpected) {
      throw new Error(
        `SHA-256 verification failed for ${safeName} (expected ${normExpected.slice(0, 12)}..., got ${actualSha.slice(0, 12)}...).`
      );
    }
  }

  fs.writeFileSync(targetPath, buffer);
  const linkedUpdate = updateId ? db.updates.find((u) => u.id === updateId) ?? null : null;

  const list = db.stagedPatches ?? [];
  const filtered = list.filter((s) => s.filename !== safeName);
  const staged: StagedPatchFile = {
    id: `pkg-${crypto.randomUUID().slice(0, 8)}`,
    updateId: linkedUpdate?.id ?? null,
    externalId: linkedUpdate?.externalId ?? 'Unlinked Local Artifact',
    filename: safeName,
    sizeBytes: buffer.byteLength,
    sha256: actualSha,
    sourceType,
    sourceUrl: sourceUrl ?? null,
    stagedAt: new Date().toISOString(),
    verified: true,
  };
  filtered.unshift(staged);
  db.stagedPatches = filtered;
  return staged;
}

export async function downloadPatchFromVerifiedUrl(
  db: PatchPilotDatabase,
  rawUrl: string,
  updateId: string | null,
  customFilename?: string,
  expectedSha256?: string
): Promise<StagedPatchFile> {
  const url = await validateSafeHttpsUrl(rawUrl);
  const res = await fetch(url.toString(), {
    redirect: 'error',
    signal: AbortSignal.timeout(30000),
  });
  if (!res.ok) {
    throw new Error(`Remote vendor download failed: HTTP ${res.status}`);
  }
  const contentLength = Number(res.headers.get('content-length') || '0');
  const maxBytes = 25 * 1024 * 1024;
  if (contentLength > maxBytes) {
    throw new Error('Remote file exceeds 25 MB browser/API staging limit; place larger binaries directly into the manual storage folder and click Scan.');
  }
  const arrayBuf = await res.arrayBuffer();
  if (arrayBuf.byteLength > maxBytes) {
    throw new Error('Downloaded file exceeds 25 MB limit; place large installers directly in the manual storage folder.');
  }

  const urlBase = path.basename(url.pathname) || `patch-${Date.now()}.bin`;
  const filename = customFilename?.trim() || urlBase;
  return stagePatchBuffer(
    db,
    filename,
    Buffer.from(arrayBuf),
    updateId,
    'HTTPS Fetch',
    url.toString(),
    expectedSha256
  );
}

export async function collectRequiredPatchesToRepo(
  db: PatchPilotDatabase,
  updateIds?: string[]
): Promise<{
  repoPath: string;
  requiredCount: number;
  alreadyStagedCount: number;
  downloadedCount: number;
  awaitingManualIds: string[];
  notes: string[];
}> {
  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath);
  scanLocalPatchRepository(db);

  const manifest = getRequiredPatchManifest(db).filter(
    (m) => !updateIds || updateIds.length === 0 || updateIds.includes(m.updateId)
  );

  let alreadyStagedCount = 0;
  let downloadedCount = 0;
  const awaitingManualIds: string[] = [];
  const notes: string[] = [];

  for (const item of manifest) {
    if (item.stagedFile) {
      alreadyStagedCount++;
      continue;
    }

    const upd = db.updates.find((u) => u.id === item.updateId);
    if (!upd) continue;

    // Try real apt-get download only for exact, validated Debian package matches
    const matchingPkg = findExactInstalledPackage(db.installedSoftware, upd);

    if (matchingPkg && isValidDebianPackageName(matchingPkg.name)) {
      try {
        await execFileAsync('apt-get', ['download', '--', matchingPkg.name], {
          cwd: repoDir,
          timeout: 15000,
        });
        const files = fs
          .readdirSync(repoDir)
          .filter((f) => f.startsWith(`${matchingPkg.name}_`) && f.endsWith('.deb'));
        if (files.length > 0) {
          const newest = files[files.length - 1];
          const safePath = resolveSafeRepoFile(repoDir, newest);
          const stat = fs.statSync(safePath);
          const sha256 = computeFileSha256(safePath);
          db.stagedPatches = (db.stagedPatches ?? []).filter((s) => s.filename !== newest);
          db.stagedPatches.unshift({
            id: `pkg-${crypto.randomUUID().slice(0, 8)}`,
            updateId: upd.id,
            externalId: upd.externalId,
            filename: newest,
            sizeBytes: stat.size,
            sha256,
            sourceType: 'APT Collect',
            sourceUrl: null,
            stagedAt: new Date().toISOString(),
            verified: true,
          });
          downloadedCount++;
          notes.push(`Collected ${newest} for ${upd.externalId} via apt-get download`);
          continue;
        }
      } catch (err) {
        notes.push(
          `apt-get download unavailable for ${matchingPkg.name} (${upd.externalId}): ${
            err instanceof Error ? err.message : 'failed'
          }`
        );
      }
    }

    awaitingManualIds.push(upd.externalId);
  }

  return {
    repoPath: repoDir,
    requiredCount: manifest.length,
    alreadyStagedCount,
    downloadedCount,
    awaitingManualIds,
    notes,
  };
}

export function deleteStagedPatchFile(db: PatchPilotDatabase, patchId: string): StagedPatchFile | null {
  const list = db.stagedPatches ?? [];
  const target = list.find((s) => s.id === patchId);
  if (!target) return null;

  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath);
  try {
    const safePath = resolveSafeRepoFile(repoDir, target.filename);
    if (fs.existsSync(safePath)) {
      fs.unlinkSync(safePath);
    }
  } catch {
    // Remove index entry even if file already deleted externally
  }

  db.stagedPatches = list.filter((s) => s.id !== patchId);
  return target;
}

export function findVerifiedStagedPatchForUpdate(
  db: PatchPilotDatabase,
  updateId: string
): { record: StagedPatchFile; absolutePath: string } | null {
  const staged = (db.stagedPatches ?? []).find(
    (s) => s.updateId === updateId && s.verified
  );
  if (!staged) return null;
  try {
    const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath);
    const absolutePath = resolveSafeRepoFile(repoDir, staged.filename);
    if (!fs.existsSync(absolutePath)) return null;
    const actualSha = computeFileSha256(absolutePath);
    if (db.settings.requireStagedPackageChecksum && actualSha !== staged.sha256) {
      return null;
    }
    return { record: staged, absolutePath };
  } catch {
    return null;
  }
}
