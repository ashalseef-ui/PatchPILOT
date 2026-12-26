import fs from 'node:fs';
import path from 'node:path';
import type {
  BackupArchiveSummary,
  MissingPatchBinaryItem,
  MissingPatchBinaryReport,
} from '../../../shared/types/index.ts';
import { isPathWithinDir, resolvePatchRepoDir, resolveSafeRepoRelativeFile } from '../../patch-repo/paths.ts';
import { getSqliteDatabasePath } from '../../storage/sqlite/db.ts';
import { DEFAULT_TENANT_ID, getPlatformState, getTenantDatabase } from '../../storage/store.ts';
import { getLocalBackupDir, readBackupConfig } from './config.ts';
import { parseEnvelope } from './crypto.ts';

const BACKUP_FILENAME_RE = /^[A-Za-z0-9._-]+\.ppbackup$/;
const MANAGED_BACKUP_RE = /^(?:seefpatchpulse|patchpilot)-backup-(manual|scheduled|pre-restore|pre-clear)-\d{8}-\d{6}-[a-f0-9]{6}\.ppbackup$/;

function isRegularNonSymlinkFile(filePath: string): boolean {
  try {
    const stat = fs.lstatSync(filePath);
    return !stat.isSymbolicLink() && stat.isFile();
  } catch {
    return false;
  }
}

function extractManagedBackupStamp(name: string): string {
  const m = name.match(/-(\d{8}-\d{6})-[a-f0-9]{6}\.ppbackup$/);
  return m ? m[1] : '';
}

export function countExcludedPatchBinaries(): number {
  try {
    const platform = getPlatformState();
    let total = 0;
    for (const tenant of platform.tenants) {
      total += getTenantDatabase(tenant.id).stagedPatches?.length ?? 0;
    }
    return total;
  } catch {
    return 0;
  }
}

export function pruneOldBackups(dirPath: string, retentionCount: number): number {
  if (!dirPath || !fs.existsSync(dirPath)) return 0;
  const entries = fs
    .readdirSync(dirPath)
    .filter((name) => MANAGED_BACKUP_RE.test(name))
    .map((name) => {
      const fullPath = path.join(dirPath, name);
      try {
        const stat = fs.lstatSync(fullPath);
        if (stat.isSymbolicLink() || !stat.isFile()) return null;
        return { name, fullPath, stamp: extractManagedBackupStamp(name), mtimeMs: stat.mtimeMs };
      } catch {
        return null;
      }
    })
    .filter((item): item is { name: string; fullPath: string; stamp: string; mtimeMs: number } => item !== null)
    .sort((a, b) => {
      if (a.stamp && b.stamp && a.stamp !== b.stamp) return b.stamp.localeCompare(a.stamp);
      return b.mtimeMs - a.mtimeMs;
    });

  let removed = 0;
  for (let i = retentionCount; i < entries.length; i++) {
    try {
      if (isPathWithinDir(dirPath, entries[i].fullPath)) {
        fs.unlinkSync(entries[i].fullPath);
        removed++;
      }
    } catch {
      // Ignore individual unlink failures during rotation
    }
  }
  return removed;
}

export function pruneOldPreRestoreCopies(dataDir: string, keepCount = 3): void {
  try {
    const baseName = `${path.basename(getSqliteDatabasePath(dataDir))}.pre-restore.`;
    const copies = fs
      .readdirSync(dataDir)
      .filter((name) => name.startsWith(baseName) && name.endsWith('.bak'))
      .sort()
      .reverse();
    for (let i = keepCount; i < copies.length; i++) {
      const full = path.join(dataDir, copies[i]);
      if (isPathWithinDir(dataDir, full) && isRegularNonSymlinkFile(full)) {
        try {
          fs.unlinkSync(full);
        } catch {
          // Ignore individual cleanup failures
        }
      }
    }
  } catch {
    // Best-effort cleanup
  }
}

function scanBackupDirectory(
  dirPath: string,
  map: Map<string, BackupArchiveSummary>,
  source: 'local' | 'external'
): void {
  if (!dirPath || !fs.existsSync(dirPath)) return;
  let names: string[] = [];
  try {
    names = fs.readdirSync(dirPath).filter((n) => BACKUP_FILENAME_RE.test(n));
  } catch {
    return;
  }
  for (const name of names) {
    const fullPath = path.join(dirPath, name);
    try {
      if (!isPathWithinDir(dirPath, fullPath)) continue;
      const stat = fs.lstatSync(fullPath);
      if (stat.isSymbolicLink() || !stat.isFile()) continue;
      const existing = map.get(name);
      if (existing) {
        existing.location = 'both';
        existing.externalCopyVerified = true;
        continue;
      }
      const env = parseEnvelope(fs.readFileSync(fullPath));
      map.set(name, {
        id: name,
        filename: name,
        reason: env.reason || 'manual',
        appVersion: env.appVersion || 'unknown',
        createdAt: env.createdAt || new Date(stat.mtimeMs).toISOString(),
        sizeBytes: stat.size,
        includesKeys: Boolean(env.includesKeys),
        payloadSha256: env.payloadSha256,
        location: source,
        externalCopyVerified: source === 'external',
      });
    } catch {
      // Skip unreadable or non-archive files inside the backup directory
    }
  }
}

export function listBackupArchives(): BackupArchiveSummary[] {
  const cfg = readBackupConfig();
  const map = new Map<string, BackupArchiveSummary>();
  scanBackupDirectory(getLocalBackupDir(), map, 'local');
  if (cfg.externalDir) scanBackupDirectory(cfg.externalDir, map, 'external');
  return Array.from(map.values()).sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
}

export function resolveSafeBackupFile(backupId: string): {
  filePath: string;
  filename: string;
  source: 'local' | 'external';
} {
  const cleaned = backupId.trim();
  if (!BACKUP_FILENAME_RE.test(cleaned)) {
    throw new Error('Invalid backup archive identifier.');
  }
  const localDir = getLocalBackupDir();
  const localCandidate = path.resolve(localDir, cleaned);
  if (isPathWithinDir(localDir, localCandidate) && isRegularNonSymlinkFile(localCandidate)) {
    return { filePath: localCandidate, filename: cleaned, source: 'local' };
  }
  const cfg = readBackupConfig();
  if (cfg.externalDir) {
    const extDir = path.resolve(cfg.externalDir);
    const extCandidate = path.resolve(extDir, cleaned);
    if (isPathWithinDir(extDir, extCandidate) && isRegularNonSymlinkFile(extCandidate)) {
      return { filePath: extCandidate, filename: cleaned, source: 'external' };
    }
  }
  throw new Error('Backup archive not found.');
}

export function deleteLocalBackupArchive(backupId: string): { deletedLocal: boolean; filename: string } {
  const cleaned = backupId.trim();
  if (!BACKUP_FILENAME_RE.test(cleaned)) {
    throw new Error('Invalid backup archive identifier.');
  }
  const localDir = getLocalBackupDir();
  const localCandidate = path.resolve(localDir, cleaned);
  if (!isPathWithinDir(localDir, localCandidate) || !isRegularNonSymlinkFile(localCandidate)) {
    throw new Error('Local backup archive not found.');
  }
  fs.unlinkSync(localCandidate);
  return { deletedLocal: true, filename: cleaned };
}

export function loadBackupContentFromInput(input: {
  backupId?: string;
  archiveContent?: string;
  filename?: string;
}): { raw: Buffer; filename: string } {
  if (typeof input.archiveContent === 'string' && input.archiveContent.trim().length > 0) {
    const safeName =
      typeof input.filename === 'string' && input.filename.trim()
        ? path.basename(input.filename.trim())
        : 'uploaded-backup.ppbackup';
    return { raw: Buffer.from(input.archiveContent, 'utf8'), filename: safeName };
  }
  if (typeof input.backupId === 'string' && input.backupId.trim().length > 0) {
    const resolved = resolveSafeBackupFile(input.backupId);
    return { raw: fs.readFileSync(resolved.filePath), filename: resolved.filename };
  }
  throw new Error('Choose a saved backup or upload a .ppbackup file.');
}

export function getMissingPatchBinariesReport(tenantId = DEFAULT_TENANT_ID): MissingPatchBinaryReport {
  const db = getTenantDatabase(tenantId);
  const staged = db.stagedPatches ?? [];
  if (staged.length === 0) {
    return { totalTracked: 0, presentCount: 0, missingCount: 0, missingFiles: [] };
  }
  let repoDir = '';
  try {
    repoDir = resolvePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
  } catch {
    repoDir = '';
  }
  const missingFiles: MissingPatchBinaryItem[] = [];
  let presentCount = 0;

  for (const patch of staged) {
    let exists = false;
    if (repoDir) {
      try {
        const safePath = resolveSafeRepoRelativeFile(repoDir, patch.relativePath || patch.filename);
        exists = fs.existsSync(safePath);
      } catch {
        exists = false;
      }
    }
    if (exists) {
      presentCount++;
    } else {
      missingFiles.push({
        id: patch.id,
        filename: patch.filename,
        relativePath: patch.relativePath,
        updateId: patch.updateId ?? null,
        sizeBytes: patch.sizeBytes || 0,
        sha256: patch.sha256,
      });
    }
  }

  return {
    totalTracked: staged.length,
    presentCount,
    missingCount: missingFiles.length,
    missingFiles,
  };
}
