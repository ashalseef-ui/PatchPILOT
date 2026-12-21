import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import type {
  PatchPilotDatabase,
  PatchRepoHealth,
  StagedPatchFile,
  UpdateItem,
} from '../shared/types.ts';
import { findExactInstalledPackage, isValidDebianPackageName } from './adapters.ts';
import { pinnedHttpsFetch, validateSafeHttpsUrl } from './sso.ts';

export { validateSafeHttpsUrl };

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

const DEFAULT_TENANT_ID = 'tenant-default';
const MAX_REPO_DEPTH = 5;
const METADATA_FILENAMES = new Set([
  'README_PATCH_INFO.txt',
  'PATCH_INFO.txt',
  'SHA256SUMS.txt',
  'Thumbs.db',
  '.DS_Store',
]);

const UPDATE_TYPE_FOLDER_MAP: Record<UpdateItem['updateType'], string> = {
  'OS Patch': 'OS_Patches',
  'Application Update': 'Application_Updates',
  Driver: 'Drivers',
  Firmware: 'Firmware',
  'Config Backup': 'Config_Backups',
};

const sha256Cache = new Map<string, { size: number; mtimeMs: number; sha256: string }>();

function getBlockedWorkspaceDirs(): string[] {
  const cwd = process.cwd();
  const dataDir = path.resolve(cwd, process.env.PATCHPILOT_DATA_DIR?.trim() || 'data');
  const blocked = [
    dataDir,
    path.resolve(cwd, '.git'),
    path.resolve(cwd, 'node_modules'),
  ];
  const keysFile = process.env.PATCHPILOT_KEYS_FILE?.trim();
  if (keysFile) {
    blocked.push(path.dirname(path.resolve(cwd, keysFile)));
  }
  return blocked;
}

function sanitizeTenantRepoSegment(tenantId: string): string {
  const safe = tenantId.replace(/[^a-zA-Z0-9_-]/g, '');
  if (!safe) {
    throw new Error('Invalid tenant identifier for patch repository.');
  }
  return safe;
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
  if (raw.includes('\0')) {
    throw new Error('Patch repository path cannot contain null bytes.');
  }
  if ((raw.startsWith('\\\\') || raw.startsWith('//')) && process.platform !== 'win32') {
    throw new Error(
      'Windows UNC share paths (\\\\server\\share) must be mounted locally on Linux/macOS (for example /mnt/patch-share) before setting the local folder path.'
    );
  }

  const cwd = process.cwd();
  const baseRepoRoot = path.resolve(cwd, 'patch-repository');
  let resolved: string;

  if (tenantId) {
    const safeTenant = sanitizeTenantRepoSegment(tenantId);
    if (safeTenant !== DEFAULT_TENANT_ID && process.env.PATCHPILOT_ALLOW_SHARED_REPO_PATHS !== 'true') {
      const tenantRoot = path.resolve(baseRepoRoot, safeTenant);
      if (raw === './patch-repository' || raw === 'patch-repository') {
        resolved = tenantRoot;
      } else {
        resolved = path.resolve(tenantRoot, raw);
        if (resolved !== tenantRoot && !resolved.startsWith(`${tenantRoot}${path.sep}`)) {
          throw new Error(
            'Cross-tenant or external patch repository paths are blocked for workspace isolation.'
          );
        }
      }
    } else {
      resolved = path.resolve(cwd, raw);
      if (resolved.startsWith(`${baseRepoRoot}${path.sep}`)) {
        const rel = path.relative(baseRepoRoot, resolved);
        const firstSeg = rel.split(path.sep)[0];
        if (firstSeg && firstSeg !== DEFAULT_TENANT_ID && firstSeg.startsWith('t-')) {
          throw new Error('Access to another tenant patch repository directory is blocked.');
        }
      }
    }
  } else {
    resolved = path.resolve(cwd, raw);
  }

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
  for (const internalDir of getBlockedWorkspaceDirs()) {
    if (resolved === internalDir || resolved.startsWith(`${internalDir}${path.sep}`)) {
      throw new Error(
        `Unsafe patch repository path "${resolved}" inside protected internal directory is not permitted.`
      );
    }
  }
  if (fs.existsSync(resolved) && fs.lstatSync(resolved).isSymbolicLink()) {
    throw new Error('Symbolic links are not permitted as patch repository directories.');
  }
  return resolved;
}

export function ensurePatchRepoDir(configuredPath?: string, tenantId?: string): string {
  const dir = resolvePatchRepoDir(configuredPath, tenantId);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  const lstat = fs.lstatSync(dir);
  if (lstat.isSymbolicLink() || !lstat.isDirectory()) {
    throw new Error(`Configured patch repository path "${dir}" is not a regular directory.`);
  }
  return dir;
}

export function getPatchRepoHealth(configuredPath?: string, tenantId?: string): PatchRepoHealth {
  const raw = (configuredPath || './patch-repository').trim() || './patch-repository';
  let resolvedPath = raw;
  try {
    resolvedPath = resolvePatchRepoDir(raw, tenantId);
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
      const stat = fs.lstatSync(resolvedPath);
      if (stat.isSymbolicLink() || !stat.isDirectory()) {
        return {
          configuredPath: raw,
          resolvedPath,
          exists: true,
          writable: false,
          fileCount: 0,
          totalBytes: 0,
          freeBytes: null,
          error: 'Path exists but is not a regular directory.',
        };
      }
      try {
        fs.accessSync(resolvedPath, fs.constants.R_OK | fs.constants.W_OK);
        writable = true;
      } catch {
        writable = false;
        error = 'Directory is not writable by the PatchPilot server process.';
      }
      for (const item of walkRepoFiles(resolvedPath)) {
        fileCount++;
        totalBytes += item.size;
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
  nextPath: string,
  tenantId?: string
): {
  repoPath: string;
  health: PatchRepoHealth;
  scan: ReturnType<typeof scanLocalPatchRepository>;
} {
  const cleaned = nextPath.trim();
  if (!cleaned) {
    throw new Error('Central repository folder path cannot be empty.');
  }
  const repoPath = ensurePatchRepoDir(cleaned, tenantId);
  fs.accessSync(repoPath, fs.constants.R_OK | fs.constants.W_OK);
  db.settings.localPatchRepoPath = cleaned;
  const scan = scanLocalPatchRepository(db, tenantId);
  const health = getPatchRepoHealth(db.settings.localPatchRepoPath, tenantId);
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

export function resolveSafeRepoSubdir(repoDir: string, folderRelativePath: string): string {
  const rawParts = folderRelativePath
    .trim()
    .replace(/^[/\\]+/, '')
    .split(/[/\\]+/)
    .filter(Boolean);
  if (rawParts.length === 0) {
    return repoDir;
  }
  if (rawParts.length > MAX_REPO_DEPTH) {
    throw new Error('Patch repository folder nesting exceeds maximum depth.');
  }
  const cleanParts = rawParts.map((seg) => sanitizeFolderSegment(seg));
  let cur = repoDir;
  for (const seg of cleanParts) {
    cur = path.resolve(cur, seg);
    if (!cur.startsWith(repoDir + path.sep)) {
      throw new Error('Path traversal outside configured patch repository is blocked.');
    }
    if (fs.existsSync(cur)) {
      const stat = fs.lstatSync(cur);
      if (stat.isSymbolicLink() || !stat.isDirectory()) {
        throw new Error('Symlinks or files cannot occupy a patch folder path.');
      }
    }
  }
  return cur;
}

export function ensureSafeRepoSubdir(repoDir: string, folderRelativePath: string): string {
  const subdir = resolveSafeRepoSubdir(repoDir, folderRelativePath);
  if (!fs.existsSync(subdir)) {
    fs.mkdirSync(subdir, { recursive: true });
  }
  const stat = fs.lstatSync(subdir);
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error('Patch repository subfolder is not a regular directory.');
  }
  return subdir;
}

export function resolveSafeRepoRelativeFile(repoDir: string, relOrFlatPath: string): string {
  const trimmed = relOrFlatPath.trim();
  if (!trimmed || trimmed.includes('\0')) {
    throw new Error('Invalid patch artifact path.');
  }
  if (trimmed.startsWith('/') || trimmed.startsWith('\\') || /^[a-zA-Z]:/.test(trimmed)) {
    throw new Error('Absolute patch artifact paths are blocked.');
  }
  const rawParts = trimmed.split(/[/\\]+/).filter((s) => s.length > 0);
  if (rawParts.length === 0 || rawParts.length > MAX_REPO_DEPTH + 1) {
    throw new Error('Invalid patch artifact path depth.');
  }
  if (rawParts.some((p) => p === '.' || p === '..')) {
    throw new Error('Path traversal outside configured patch repository is blocked.');
  }
  const folderParts = rawParts.slice(0, -1).map((seg) => sanitizeFolderSegment(seg));
  const safeFile = sanitizePatchFilename(rawParts[rawParts.length - 1]);
  let cur = repoDir;
  for (const seg of folderParts) {
    cur = path.resolve(cur, seg);
    if (!cur.startsWith(repoDir + path.sep)) {
      throw new Error('Path traversal outside configured patch repository is blocked.');
    }
    if (fs.existsSync(cur)) {
      const st = fs.lstatSync(cur);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error('Invalid symlinked folder inside patch repository.');
      }
    }
  }
  const resolved = path.resolve(cur, safeFile);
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

interface WalkedRepoFile {
  absolutePath: string;
  relativePath: string;
  folderName: string;
  filename: string;
  size: number;
  mtime: Date;
}

function walkRepoFiles(repoDir: string, currentRel = '', depth = 0): WalkedRepoFile[] {
  if (depth > MAX_REPO_DEPTH) return [];
  const dirPath = currentRel ? path.resolve(repoDir, ...currentRel.split('/')) : repoDir;
  if (!fs.existsSync(dirPath)) return [];
  const results: WalkedRepoFile[] = [];

  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    if (entry.name.startsWith('.')) continue;
    if (entry.isSymbolicLink()) continue;
    const entryPath = path.join(dirPath, entry.name);
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(entryPath);
    } catch {
      continue;
    }
    if (stat.isSymbolicLink()) continue;

    if (stat.isDirectory()) {
      const nextRel = currentRel ? `${currentRel}/${entry.name}` : entry.name;
      results.push(...walkRepoFiles(repoDir, nextRel, depth + 1));
    } else if (stat.isFile()) {
      if (METADATA_FILENAMES.has(entry.name)) continue;
      const relativePath = currentRel ? `${currentRel}/${entry.name}` : entry.name;
      results.push({
        absolutePath: entryPath,
        relativePath,
        folderName: currentRel,
        filename: entry.name,
        size: stat.size,
        mtime: stat.mtime,
      });
    }
  }
  return results;
}

function recordSha256Cache(filePath: string, size: number, mtimeMs: number, sha256: string): void {
  if (sha256Cache.size > 2000) {
    sha256Cache.clear();
  }
  sha256Cache.set(filePath, { size, mtimeMs, sha256 });
}

export function computeFileSha256(filePath: string): string {
  const stat = fs.statSync(filePath);
  const cached = sha256Cache.get(filePath);
  if (cached && cached.size === stat.size && cached.mtimeMs === stat.mtimeMs) {
    return cached.sha256;
  }

  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(filePath, 'r');
  try {
    const chunk = Buffer.allocUnsafe(64 * 1024);
    let bytesRead = 0;
    while ((bytesRead = fs.readSync(fd, chunk, 0, chunk.length, null)) > 0) {
      hash.update(chunk.subarray(0, bytesRead));
    }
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
  if (cached && cached.size === stat.size && cached.mtimeMs === stat.mtimeMs) {
    return cached.sha256;
  }

  const digest = await new Promise<string>((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath, { highWaterMark: 64 * 1024 });
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', reject);
  });
  recordSha256Cache(filePath, stat.size, stat.mtimeMs, digest);
  return digest;
}

function matchUpdateForFilename(
  filename: string,
  updates: UpdateItem[],
  priorLinks: Map<string, string | null>,
  relativePath?: string
): UpdateItem | null {
  const linkedId = (relativePath ? priorLinks.get(relativePath) : undefined) ?? priorLinks.get(filename);
  if (linkedId) {
    const found = updates.find((u) => u.id === linkedId);
    if (found) return found;
  }
  const lower = filename.toLowerCase();
  const relLower = (relativePath || filename).toLowerCase();
  for (const upd of updates) {
    if (upd.externalId && (lower.includes(upd.externalId.toLowerCase()) || relLower.includes(upd.externalId.toLowerCase()))) return upd;
    if (upd.bulletinId && (lower.includes(upd.bulletinId.toLowerCase()) || relLower.includes(upd.bulletinId.toLowerCase()))) return upd;
    if (upd.cves.some((c) => lower.includes(c.toLowerCase()) || relLower.includes(c.toLowerCase()))) return upd;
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

export function scanLocalPatchRepository(
  db: PatchPilotDatabase,
  tenantId?: string
): {
  repoPath: string;
  scannedCount: number;
  matchedCount: number;
  stagedPatches: StagedPatchFile[];
} {
  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
  const existingList = db.stagedPatches ?? [];
  const priorLinks = new Map<string, string | null>();
  const priorMeta = new Map<string, StagedPatchFile>();
  for (const item of existingList) {
    const relKey = item.relativePath || item.filename;
    priorLinks.set(relKey, item.updateId);
    priorLinks.set(item.filename, item.updateId);
    priorMeta.set(relKey, item);
    if (!priorMeta.has(item.filename)) {
      priorMeta.set(item.filename, item);
    }
  }

  const walked = walkRepoFiles(repoDir);
  const nextStaged: StagedPatchFile[] = [];

  for (const entry of walked) {
    let filePath: string;
    try {
      filePath = resolveSafeRepoRelativeFile(repoDir, entry.relativePath);
    } catch {
      continue;
    }
    const sha256 = computeFileSha256(filePath);
    const matchedUpdate = matchUpdateForFilename(
      entry.filename,
      db.updates,
      priorLinks,
      entry.relativePath
    );
    const prev = priorMeta.get(entry.relativePath) ?? priorMeta.get(entry.filename);

    nextStaged.push({
      id: prev?.id || `pkg-${crypto.randomUUID().slice(0, 8)}`,
      updateId: matchedUpdate?.id ?? prev?.updateId ?? null,
      externalId: matchedUpdate?.externalId ?? prev?.externalId ?? 'Unlinked Local Artifact',
      filename: entry.filename,
      relativePath: entry.relativePath,
      folderName: entry.folderName,
      sizeBytes: entry.size,
      sha256,
      sourceType: prev?.sourceType ?? 'Manual Local File',
      sourceUrl: prev?.sourceUrl ?? null,
      stagedAt: prev?.stagedAt ?? entry.mtime.toISOString(),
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
  updateType: UpdateItem['updateType'];
  severity: UpdateItem['severity'];
  knownExploited: boolean;
  affectedAssets: number;
  recommendedFolder: string;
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
    updateType: UpdateItem['updateType'];
    severity: UpdateItem['severity'];
    knownExploited: boolean;
    affectedAssets: number;
    recommendedFolder: string;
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
      updateType: upd.updateType,
      severity: upd.severity,
      knownExploited: upd.knownExploited,
      affectedAssets,
      recommendedFolder: getUpdateFolderRelativePath(upd),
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
  expectedSha256?: string,
  tenantId?: string
): StagedPatchFile {
  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
  const safeName = sanitizePatchFilename(rawFilename);
  let linkedUpdate = updateId ? db.updates.find((u) => u.id === updateId) ?? null : null;
  const useFolders = isUpdateFolderOrganizationEnabled(db);
  if (!linkedUpdate && useFolders) {
    linkedUpdate = matchUpdateForFilename(safeName, db.updates, new Map());
  }

  const folderName = useFolders ? getUpdateFolderRelativePath(linkedUpdate) : '';
  if (folderName) {
    ensureSafeRepoSubdir(repoDir, folderName);
  }
  const relativePath = folderName ? `${folderName}/${safeName}` : safeName;
  const targetPath = folderName
    ? resolveSafeRepoRelativeFile(repoDir, relativePath)
    : resolveSafeRepoFile(repoDir, safeName);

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
  const stat = fs.statSync(targetPath);
  recordSha256Cache(targetPath, stat.size, stat.mtimeMs, actualSha);

  const list = db.stagedPatches ?? [];
  const filtered = list.filter((s) => (s.relativePath || s.filename) !== relativePath);
  const staged: StagedPatchFile = {
    id: `pkg-${crypto.randomUUID().slice(0, 8)}`,
    updateId: linkedUpdate?.id ?? null,
    externalId: linkedUpdate?.externalId ?? 'Unlinked Local Artifact',
    filename: safeName,
    relativePath,
    folderName,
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
  expectedSha256?: string,
  tenantId?: string
): Promise<StagedPatchFile> {
  const maxBytes = 25 * 1024 * 1024;
  const parsedUrl = await validateSafeHttpsUrl(rawUrl, 'Patch Vendor URL');
  const res = await pinnedHttpsFetch(
    parsedUrl.toString(),
    {
      method: 'GET',
      timeoutMs: 30000,
      maxBytes,
    },
    'Patch Vendor URL'
  );
  if (res.status < 200 || res.status >= 300) {
    throw new Error(`Remote vendor download failed: HTTP ${res.status}`);
  }
  if (res.body.byteLength > maxBytes) {
    throw new Error(
      'Downloaded file exceeds 25 MB limit; place large installers directly in the manual storage folder.'
    );
  }

  const urlBase = path.basename(parsedUrl.pathname) || `patch-${Date.now()}.bin`;
  const filename = customFilename?.trim() || urlBase;
  return stagePatchBuffer(
    db,
    filename,
    res.body,
    updateId,
    'HTTPS Fetch',
    parsedUrl.toString(),
    expectedSha256,
    tenantId
  );
}

function writeUpdateFolderManifest(
  targetDir: string,
  upd: UpdateItem,
  folderRel: string,
  sharedUncPath?: string
): void {
  const infoPath = path.join(targetDir, 'README_PATCH_INFO.txt');
  const lines = [
    `PatchPilot Offline Shared Folder Entry`,
    `======================================`,
    `Update ID:      ${upd.externalId}`,
    `Title:          ${upd.title}`,
    `Type:           ${upd.updateType}`,
    `Vendor:         ${upd.vendor}`,
    `Severity:       ${upd.severity} (CVSS ${upd.cvssScore.toFixed(1)})`,
    `CVEs:           ${upd.cves.length > 0 ? upd.cves.join(', ') : 'None'}`,
    `Target Version: ${upd.targetVersion || 'See advisory'}`,
    `Folder:         ${folderRel}`,
    sharedUncPath?.trim()
      ? `Shared Path:    ${sharedUncPath.trim().replace(/[\\/]+$/, '')}/${folderRel}`
      : '',
    ``,
    `Instructions:`,
    `Place the official vendor installer (.msu, .msi, .exe, .deb, .rpm, .bin) inside this folder`,
    `and click "Scan Local Folder" in PatchPilot -> Updates -> Central Repo Storage.`,
  ].filter((l) => l !== '');
  fs.writeFileSync(infoPath, `${lines.join('\n')}\n`, 'utf8');
}

export async function collectRequiredPatchesToRepo(
  db: PatchPilotDatabase,
  updateIds?: string[],
  tenantId?: string
): Promise<{
  repoPath: string;
  requiredCount: number;
  alreadyStagedCount: number;
  downloadedCount: number;
  createdFoldersCount: number;
  folderPaths: string[];
  awaitingManualIds: string[];
  notes: string[];
}> {
  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
  scanLocalPatchRepository(db, tenantId);

  const manifest = getRequiredPatchManifest(db).filter(
    (m) => !updateIds || updateIds.length === 0 || updateIds.includes(m.updateId)
  );
  const useFolders = isUpdateFolderOrganizationEnabled(db);

  let alreadyStagedCount = 0;
  let downloadedCount = 0;
  let createdFoldersCount = 0;
  const folderPaths: string[] = [];
  const awaitingManualIds: string[] = [];
  const notes: string[] = [];

  for (const item of manifest) {
    const upd = db.updates.find((u) => u.id === item.updateId);
    if (!upd) continue;

    let targetDir = repoDir;
    let folderRel = '';
    if (useFolders) {
      folderRel = getUpdateFolderRelativePath(upd);
      const plannedDir = resolveSafeRepoSubdir(repoDir, folderRel);
      const existed = fs.existsSync(plannedDir);
      targetDir = ensureSafeRepoSubdir(repoDir, folderRel);
      if (!existed) createdFoldersCount++;
      if (!folderPaths.includes(folderRel)) folderPaths.push(folderRel);
      writeUpdateFolderManifest(targetDir, upd, folderRel, db.settings.sharedPatchFolderPath);
    }

    if (item.stagedFile) {
      if (useFolders && item.stagedFile.folderName !== folderRel) {
        try {
          const oldPath = resolveSafeRepoRelativeFile(
            repoDir,
            item.stagedFile.relativePath || item.stagedFile.filename
          );
          const nextRel = `${folderRel}/${item.stagedFile.filename}`;
          const newPath = resolveSafeRepoRelativeFile(repoDir, nextRel);
          if (fs.existsSync(oldPath) && oldPath !== newPath) {
            fs.renameSync(oldPath, newPath);
            sha256Cache.delete(oldPath);
            item.stagedFile.relativePath = nextRel;
            item.stagedFile.folderName = folderRel;
            notes.push(`Organized ${item.stagedFile.filename} into ${folderRel}/`);
          }
        } catch {
          // Keep existing staged location if move cannot be performed
        }
      }
      alreadyStagedCount++;
      continue;
    }

    // Try real apt-get download only for exact, validated Debian package matches
    const matchingPkg = findExactInstalledPackage(db.installedSoftware, upd);

    if (matchingPkg && isValidDebianPackageName(matchingPkg.name)) {
      try {
        await execFileAsync('apt-get', ['download', '--', matchingPkg.name], {
          cwd: targetDir,
          timeout: 15000,
        });
        const files = fs
          .readdirSync(targetDir)
          .filter((f) => f.startsWith(`${matchingPkg.name}_`) && f.endsWith('.deb'));
        if (files.length > 0) {
          const newest = files[files.length - 1];
          const relPath = folderRel ? `${folderRel}/${newest}` : newest;
          const safePath = resolveSafeRepoRelativeFile(repoDir, relPath);
          const stat = await fs.promises.stat(safePath);
          const sha256 = await computeFileSha256Async(safePath);
          db.stagedPatches = (db.stagedPatches ?? []).filter(
            (s) => (s.relativePath || s.filename) !== relPath
          );
          db.stagedPatches.unshift({
            id: `pkg-${crypto.randomUUID().slice(0, 8)}`,
            updateId: upd.id,
            externalId: upd.externalId,
            filename: newest,
            relativePath: relPath,
            folderName: folderRel,
            sizeBytes: stat.size,
            sha256,
            sourceType: 'APT Collect',
            sourceUrl: null,
            stagedAt: new Date().toISOString(),
            verified: true,
          });
          downloadedCount++;
          notes.push(
            `Collected ${newest} for ${upd.externalId} into ${folderRel || 'repository root'} via apt-get download`
          );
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
    createdFoldersCount,
    folderPaths,
    awaitingManualIds,
    notes,
  };
}

export function deleteStagedPatchFile(
  db: PatchPilotDatabase,
  patchId: string,
  tenantId?: string
): StagedPatchFile | null {
  const list = db.stagedPatches ?? [];
  const target = list.find((s) => s.id === patchId);
  if (!target) return null;

  const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
  try {
    const safePath = resolveSafeRepoRelativeFile(repoDir, target.relativePath || target.filename);
    sha256Cache.delete(safePath);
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
  updateId: string,
  tenantId?: string
): { record: StagedPatchFile; absolutePath: string } | null {
  const staged = (db.stagedPatches ?? []).find(
    (s) => s.updateId === updateId && s.verified
  );
  if (!staged) return null;
  try {
    const repoDir = ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
    const absolutePath = resolveSafeRepoRelativeFile(
      repoDir,
      staged.relativePath || staged.filename
    );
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
