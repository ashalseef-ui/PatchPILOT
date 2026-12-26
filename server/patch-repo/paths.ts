import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import type { PatchPilotDatabase, PatchRepoHealth, UpdateItem } from '../../shared/types/index.ts';
import { formatByteSize } from '../../shared/patchRepoUtils.ts';

const FORBIDDEN_EXACT_ROOTS = new Set(['/', '/var']);
const FORBIDDEN_PREFIX_ROOTS = ['/bin', '/boot', '/dev', '/etc', '/lib', '/lib64', '/proc', '/root', '/sbin', '/sys', '/usr'];
const DEFAULT_TENANT_ID = 'tenant-default';
const MAX_REPO_DEPTH = 5;

export function assertNotProtectedSystemPath(resolved: string, label: string): void {
  if (process.platform === 'win32') {
    const winRoot = path.parse(resolved).root.toLowerCase();
    const sysDrive = (process.env.SystemDrive || 'C:').toLowerCase();
    if (resolved.toLowerCase() === winRoot) {
      throw new Error(`Choose a dedicated ${label} subfolder rather than a drive root directory.`);
    }
    const winForbidden = [
      `${sysDrive}\\windows`,
      `${sysDrive}\\program files`,
      `${sysDrive}\\program files (x86)`,
      `${sysDrive}\\programdata\\microsoft`,
      `${sysDrive}\\system volume information`,
      `${sysDrive}\\$recycle.bin`,
    ];
    for (const prefix of winForbidden) {
      if (isPathWithinDir(prefix, resolved, true)) {
        throw new Error(`${label} cannot point inside a protected Windows system directory.`);
      }
    }
    return;
  }
  if (FORBIDDEN_EXACT_ROOTS.has(resolved)) {
    throw new Error(`Choose a dedicated ${label} subfolder rather than a system root directory.`);
  }
  for (const prefix of FORBIDDEN_PREFIX_ROOTS) {
    if (isPathWithinDir(prefix, resolved, true)) {
      throw new Error(`${label} cannot point inside a protected system directory ("${prefix}").`);
    }
  }
}
const METADATA_FILENAMES = new Set(['README_PATCH_INFO.txt', 'PATCH_INFO.txt', 'SHA256SUMS.txt', 'Thumbs.db', '.DS_Store']);

const UPDATE_TYPE_FOLDER_MAP: Record<UpdateItem['updateType'], string> = {
  'OS Patch': 'OS_Patches',
  'Application Update': 'Application_Updates',
  Driver: 'Drivers',
  Firmware: 'Firmware',
  'Config Backup': 'Config_Backups',
};

export const sha256Cache = new Map<string, { size: number; mtimeMs: number; sha256: string }>();

export function isPathWithinDir(
  parentDir: string,
  candidatePath: string,
  allowEqual = false
): boolean {
  const norm = (p: string) =>
    process.platform === 'win32' ? path.resolve(p).toLowerCase() : path.resolve(p);
  const parent = norm(parentDir);
  const candidate = norm(candidatePath);
  if (allowEqual && candidate === parent) return true;
  const prefix = parent.endsWith(path.sep) ? parent : `${parent}${path.sep}`;
  return candidate.startsWith(prefix);
}

export function replaceFileSafe(sourcePath: string, destPath: string): void {
  try {
    fs.renameSync(sourcePath, destPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'EEXIST' || code === 'EPERM' || code === 'EBUSY') {
      if (fs.existsSync(destPath)) {
        fs.rmSync(destPath, { force: true });
      }
      fs.renameSync(sourcePath, destPath);
      return;
    }
    throw err;
  }
}

function getBlockedWorkspaceDirs(): string[] {
  const cwd = process.cwd();
  const dataDir = path.resolve(cwd, process.env.PATCHPILOT_DATA_DIR?.trim() || 'data');
  const blocked = [dataDir, path.resolve(cwd, '.git'), path.resolve(cwd, 'node_modules')];
  const keysFile = process.env.PATCHPILOT_KEYS_FILE?.trim();
  if (keysFile) blocked.push(path.dirname(path.resolve(cwd, keysFile)));
  return blocked;
}

export function sanitizeFolderSegment(rawSegment: string): string {
  const trimmed = rawSegment.trim();
  if (!trimmed || trimmed === '.' || trimmed === '..' || trimmed.includes('\0')) {
    throw new Error('Invalid folder segment in patch repository.');
  }
  const safe = trimmed.replace(/[^A-Za-z0-9._-]/g, '_').replace(/^\.+/, '');
  if (!safe || safe === '.' || safe === '..') {
    throw new Error('Invalid folder segment in patch repository.');
  }
  return safe.slice(0, 80);
}

export function getUpdateFolderRelativePath(update: UpdateItem | null | undefined): string {
  if (!update) return 'General';
  const typeSeg = sanitizeFolderSegment(UPDATE_TYPE_FOLDER_MAP[update.updateType] || update.updateType);
  const idSeg = sanitizeFolderSegment(update.externalId || update.bulletinId || update.id);
  return `${typeSeg}/${idSeg}`;
}

export function isUpdateFolderOrganizationEnabled(db: PatchPilotDatabase): boolean {
  return Boolean(db.settings.organizeByUpdateFolders);
}

export function resolvePatchRepoDir(configuredPath?: string, tenantId?: string): string {
  const raw = (configuredPath || './patch-repository').trim() || './patch-repository';
  if (raw.includes('\0')) throw new Error('Patch repository path cannot contain null bytes.');
  if ((raw.startsWith('\\\\') || raw.startsWith('//')) && process.platform !== 'win32') {
    throw new Error(
      'Windows UNC share paths (\\\\server\\share) must be mounted locally on Linux/macOS (for example /mnt/patch-share) before setting the local folder path.'
    );
  }

  const cwd = process.cwd();
  const baseRepoRoot = path.resolve(cwd, 'patch-repository');
  let resolved: string;

  if (tenantId) {
    const safeTenant = tenantId.replace(/[^a-zA-Z0-9_-]/g, '');
    if (!safeTenant) throw new Error('Invalid tenant identifier for patch repository.');
    if (safeTenant !== DEFAULT_TENANT_ID && process.env.PATCHPILOT_ALLOW_SHARED_REPO_PATHS !== 'true') {
      const tenantRoot = path.resolve(baseRepoRoot, safeTenant);
      if (raw === './patch-repository' || raw === 'patch-repository') {
        resolved = tenantRoot;
      } else {
        resolved = path.resolve(tenantRoot, raw);
        if (!isPathWithinDir(tenantRoot, resolved, true)) {
          throw new Error('Cross-tenant or external patch repository paths are blocked for workspace isolation.');
        }
      }
    } else {
      resolved = path.resolve(cwd, raw);
      if (isPathWithinDir(baseRepoRoot, resolved, false)) {
        const firstSeg = path.relative(baseRepoRoot, resolved).split(path.sep)[0];
        if (firstSeg && firstSeg !== DEFAULT_TENANT_ID && firstSeg.startsWith('t-')) {
          throw new Error('Access to another tenant patch repository directory is blocked.');
        }
      }
    }
  } else {
    resolved = path.resolve(cwd, raw);
  }

  assertNotProtectedSystemPath(resolved, 'Patch repository');
  for (const internalDir of getBlockedWorkspaceDirs()) {
    if (isPathWithinDir(internalDir, resolved, true)) {
      throw new Error(`Unsafe patch repository path "${resolved}" inside protected internal directory is not permitted.`);
    }
  }
  if (fs.existsSync(resolved) && fs.lstatSync(resolved).isSymbolicLink()) {
    throw new Error('Symbolic links are not permitted as patch repository directories.');
  }
  return resolved;
}

export function ensurePatchRepoDir(configuredPath?: string, tenantId?: string): string {
  const dir = resolvePatchRepoDir(configuredPath, tenantId);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  const lstat = fs.lstatSync(dir);
  if (lstat.isSymbolicLink() || !lstat.isDirectory()) {
    throw new Error(`Configured patch repository path "${dir}" is not a regular directory.`);
  }
  return dir;
}

export function sanitizePatchFilename(rawName: string): string {
  const base = path.basename(rawName.trim()).replace(/[^A-Za-z0-9._-]/g, '_');
  if (!base || base === '.' || base === '..') throw new Error('Invalid patch filename.');
  return base.slice(0, 140);
}

function assertSafeChildEntry(repoDir: string, curPath: string, expectedKind: 'dir' | 'file'): string {
  if (!isPathWithinDir(repoDir, curPath, false)) {
    throw new Error('Path traversal outside configured patch repository is blocked.');
  }
  if (fs.existsSync(curPath)) {
    const stat = fs.lstatSync(curPath);
    if (stat.isSymbolicLink() || (expectedKind === 'dir' ? !stat.isDirectory() : !stat.isFile())) {
      throw new Error(
        expectedKind === 'dir'
          ? 'Symlinks or files cannot occupy a patch folder path.'
          : 'Symlinks and directories cannot be served as patch artifacts.'
      );
    }
  }
  return curPath;
}

export function resolveSafeRepoFile(repoDir: string, filename: string): string {
  return assertSafeChildEntry(repoDir, path.resolve(repoDir, sanitizePatchFilename(filename)), 'file');
}

export function resolveSafeRepoSubdir(repoDir: string, folderRelativePath: string): string {
  const rawParts = folderRelativePath.trim().replace(/^[/\\]+/, '').split(/[/\\]+/).filter(Boolean);
  if (rawParts.length === 0) return repoDir;
  if (rawParts.length > MAX_REPO_DEPTH) throw new Error('Patch repository folder nesting exceeds maximum depth.');
  let cur = repoDir;
  for (const seg of rawParts.map(sanitizeFolderSegment)) {
    cur = assertSafeChildEntry(repoDir, path.resolve(cur, seg), 'dir');
  }
  return cur;
}

export function ensureSafeRepoSubdir(repoDir: string, folderRelativePath: string): string {
  const subdir = resolveSafeRepoSubdir(repoDir, folderRelativePath);
  if (!fs.existsSync(subdir)) fs.mkdirSync(subdir, { recursive: true });
  return subdir === repoDir ? subdir : assertSafeChildEntry(repoDir, subdir, 'dir');
}

export function getQuarantineDir(repoDir: string): string {
  const qDir = path.resolve(repoDir, 'quarantine');
  if (!isPathWithinDir(repoDir, qDir, false)) {
    throw new Error('Quarantine directory escaped patch repository confinement.');
  }
  return qDir;
}

export function ensureQuarantineDir(repoDir: string): string {
  const qDir = getQuarantineDir(repoDir);
  if (!fs.existsSync(qDir)) fs.mkdirSync(qDir, { recursive: true, mode: 0o700 });
  return assertSafeChildEntry(repoDir, qDir, 'dir');
}

export function resolveSafeRepoRelativeFile(repoDir: string, relOrFlatPath: string): string {
  const trimmed = relOrFlatPath.trim();
  if (!trimmed || trimmed.includes('\0')) throw new Error('Invalid patch artifact path.');
  if (trimmed.startsWith('/') || trimmed.startsWith('\\') || /^[a-zA-Z]:/.test(trimmed)) {
    throw new Error('Absolute patch artifact paths are blocked.');
  }
  const rawParts = trimmed.split(/[/\\]+/).filter((s) => s.length > 0);
  if (rawParts.length === 0 || rawParts.length > MAX_REPO_DEPTH + 1) throw new Error('Invalid patch artifact path depth.');
  if (rawParts.some((p) => p === '.' || p === '..')) {
    throw new Error('Path traversal outside configured patch repository is blocked.');
  }
  let cur = repoDir;
  for (const seg of rawParts.slice(0, -1).map(sanitizeFolderSegment)) {
    cur = assertSafeChildEntry(repoDir, path.resolve(cur, seg), 'dir');
  }
  return assertSafeChildEntry(repoDir, path.resolve(cur, sanitizePatchFilename(rawParts[rawParts.length - 1])), 'file');
}

interface WalkedRepoFile {
  absolutePath: string;
  relativePath: string;
  folderName: string;
  filename: string;
  size: number;
  mtime: Date;
}

export function walkRepoFiles(repoDir: string, currentRel = '', depth = 0): WalkedRepoFile[] {
  if (depth > MAX_REPO_DEPTH) return [];
  const dirPath = currentRel ? path.resolve(repoDir, ...currentRel.split('/')) : repoDir;
  if (!fs.existsSync(dirPath)) return [];
  const results: WalkedRepoFile[] = [];
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || entry.isSymbolicLink()) continue;
    if (!currentRel && entry.isDirectory() && (entry.name.toLowerCase() === 'quarantine' || entry.name.toLowerCase() === 'logs')) continue;
    const entryPath = path.join(dirPath, entry.name);
    let stat: fs.Stats;
    try { stat = fs.lstatSync(entryPath); } catch { continue; }
    if (stat.isSymbolicLink()) continue;
    if (stat.isDirectory()) {
      results.push(...walkRepoFiles(repoDir, currentRel ? `${currentRel}/${entry.name}` : entry.name, depth + 1));
    } else if (stat.isFile() && !METADATA_FILENAMES.has(entry.name)) {
      results.push({
        absolutePath: entryPath,
        relativePath: currentRel ? `${currentRel}/${entry.name}` : entry.name,
        folderName: currentRel,
        filename: entry.name,
        size: stat.size,
        mtime: stat.mtime,
      });
    }
  }
  return results;
}

export function recordSha256Cache(filePath: string, size: number, mtimeMs: number, sha256: string): void {
  if (sha256Cache.size > 2000) sha256Cache.clear();
  sha256Cache.set(filePath, { size, mtimeMs, sha256 });
}

export function computeFileSha256(filePath: string): string {
  const stat = fs.statSync(filePath);
  const cached = sha256Cache.get(filePath);
  if (cached && cached.size === stat.size && cached.mtimeMs === stat.mtimeMs) return cached.sha256;
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(filePath, 'r');
  try {
    const chunk = Buffer.allocUnsafe(64 * 1024);
    let bytesRead = 0;
    while ((bytesRead = fs.readSync(fd, chunk, 0, chunk.length, null)) > 0) hash.update(chunk.subarray(0, bytesRead));
  } finally {
    fs.closeSync(fd);
  }
  const digest = hash.digest('hex');
  recordSha256Cache(filePath, stat.size, stat.mtimeMs, digest);
  return digest;
}

export async function computeFileSha256Async(filePath: string): Promise<string> {
  const stat = await fs.promises.stat(filePath);
  const cached = sha256Cache.get(filePath);
  if (cached && cached.size === stat.size && cached.mtimeMs === stat.mtimeMs) return cached.sha256;
  const hash = crypto.createHash('sha256');
  await pipeline(fs.createReadStream(filePath, { highWaterMark: 64 * 1024 }), hash);
  const digest = hash.digest('hex');
  recordSha256Cache(filePath, stat.size, stat.mtimeMs, digest);
  return digest;
}

export function getAvailableDiskBytes(targetPath: string): number | null {
  if (typeof fs.statfsSync !== 'function') return null;
  try {
    let probe = path.resolve(targetPath);
    while (!fs.existsSync(probe) && probe !== path.dirname(probe)) {
      probe = path.dirname(probe);
    }
    const fsStat = fs.statfsSync(probe);
    const bytes = Number(fsStat.bavail) * Number(fsStat.bsize);
    return Number.isFinite(bytes) && bytes >= 0 ? bytes : null;
  } catch {
    return null;
  }
}

export function computeRecommendedDiskReserve(estimatedBytes = 0): number {
  if (estimatedBytes > 0) {
    return Math.min(50 * 1024 * 1024, Math.max(1024 * 1024, Math.round(estimatedBytes * 0.1)));
  }
  return 50 * 1024 * 1024;
}

export function assertSufficientDiskSpace(
  targetDir: string,
  requiredBytes = 0,
  label = 'Download',
  getFreeBytesFn: (dir: string) => number | null = getAvailableDiskBytes
): { freeBytes: number | null; requiredWithReserveBytes: number } {
  const freeBytes = getFreeBytesFn(targetDir);
  const reserveBytes = computeRecommendedDiskReserve(requiredBytes);
  const requiredWithReserveBytes = requiredBytes > 0 ? requiredBytes + reserveBytes : reserveBytes;
  if (freeBytes !== null && freeBytes < requiredWithReserveBytes) {
    const needStr = formatByteSize(requiredWithReserveBytes);
    const freeStr = freeBytes <= 0 ? '0 B' : formatByteSize(freeBytes);
    throw new Error(
      `Insufficient disk space at "${targetDir}" for ${label}: needs at least ${needStr} (including safety buffer), but only ${freeStr} is available.`
    );
  }
  return { freeBytes, requiredWithReserveBytes };
}

export function getPatchRepoHealth(configuredPath?: string, tenantId?: string): PatchRepoHealth {
  const raw = (configuredPath || './patch-repository').trim() || './patch-repository';
  let resolvedPath = raw;
  try {
    resolvedPath = resolvePatchRepoDir(raw, tenantId);
  } catch (err) {
    return { configuredPath: raw, resolvedPath, exists: false, writable: false, fileCount: 0, totalBytes: 0, freeBytes: null, error: err instanceof Error ? err.message : 'Invalid repository path.' };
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
      const stat = fs.lstatSync(resolvedPath);
      if (stat.isSymbolicLink() || !stat.isDirectory()) {
        return { configuredPath: raw, resolvedPath, exists: true, writable: false, fileCount: 0, totalBytes: 0, freeBytes: null, error: 'Path exists but is not a regular directory.' };
      }
      try {
        fs.accessSync(resolvedPath, fs.constants.R_OK | fs.constants.W_OK);
        writable = true;
      } catch {
        error = 'Directory is not writable by the SeefPatchPulse server process.';
      }
      for (const item of walkRepoFiles(resolvedPath)) {
        fileCount++;
        totalBytes += item.size;
      }
      freeBytes = getAvailableDiskBytes(resolvedPath);
    } else {
      let probe = path.dirname(resolvedPath);
      while (!fs.existsSync(probe) && probe !== path.dirname(probe)) probe = path.dirname(probe);
      try {
        fs.accessSync(probe, fs.constants.W_OK);
        writable = true;
      } catch {
        error = `Parent directory "${probe}" is not writable.`;
      }
      freeBytes = getAvailableDiskBytes(probe);
    }
  } catch (err) {
    error = err instanceof Error ? err.message : 'Unable to inspect repository directory.';
  }

  return { configuredPath: raw, resolvedPath, exists, writable, fileCount, totalBytes, freeBytes, error };
}
