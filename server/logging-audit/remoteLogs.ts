import fs from 'node:fs';
import path from 'node:path';
import type {
  Asset,
  PatchPilotDatabase,
  RemotePcLogFileInfo,
  RemotePcLogFolderInfo,
} from '../../shared/types/index.ts';
import {
  ensurePatchRepoDir,
  isPathWithinDir,
  resolvePatchRepoDir,
  sanitizeFolderSegment,
} from '../patch-repo/paths.ts';
import { redactSecrets } from './redact.ts';
import { recordSystemLog } from './systemLog.ts';

export type RemotePcLogCategory =
  | 'scan'
  | 'pending-updates'
  | 'deploy'
  | 'verify'
  | 'uninstall'
  | 'msi-install';

export type RemotePcLogStatus = 'INFO' | 'WARN' | 'ERROR';

export interface AppendRemotePcLogOptions {
  db: PatchPilotDatabase;
  tenantId?: string;
  asset: Pick<Asset, 'id' | 'hostname' | 'ipAddresses'>;
  category: RemotePcLogCategory;
  status: RemotePcLogStatus;
  summary: string;
  transport?: string | null;
  command?: string | null;
  details?: string[];
  error?: string | null;
  timestamp?: string;
}

const WINDOWS_RESERVED_NAME_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$/i;
const SAFE_LOG_FILENAME_RE = /^[A-Za-z0-9._-]+\.log$/;
const MAX_READ_BYTES = 512 * 1024;

export function getRemoteLogsRootDir(repoDir: string): string {
  const logsRoot = path.resolve(repoDir, 'logs');
  if (!isPathWithinDir(repoDir, logsRoot, false)) {
    throw new Error('Remote logs directory escaped patch repository confinement.');
  }
  return logsRoot;
}

export function getRemotePcLogFolderName(
  asset: Pick<Asset, 'id' | 'hostname' | 'ipAddresses'>
): string {
  const candidate =
    (asset.hostname || '').trim() ||
    (asset.ipAddresses?.[0] || '').trim() ||
    (asset.id || '').trim() ||
    'unknown-device';
  const cleaned = candidate.replace(/[.\s]+$/g, '');
  let safe = sanitizeFolderSegment(cleaned || 'unknown-device');
  if (WINDOWS_RESERVED_NAME_RE.test(safe)) {
    safe = `_${safe}`;
  }
  return safe;
}

function assertNotSymlinkIfExists(targetPath: string): void {
  if (fs.existsSync(targetPath) && fs.lstatSync(targetPath).isSymbolicLink()) {
    throw new Error('Symbolic links are not permitted in the remote logs directory.');
  }
}

function mapRemoteCategory(cat: RemotePcLogCategory) {
  switch (cat) {
    case 'deploy':
      return 'Deployment' as const;
    case 'uninstall':
      return 'Uninstall' as const;
    case 'msi-install':
      return 'Deployment' as const;
    case 'verify':
      return 'Scan' as const;
    case 'pending-updates':
      return 'Update' as const;
    default:
      return 'Scan' as const;
  }
}

/**
 * Appends a structured, secret-redacted log entry for a remote PC inside the
 * local patch repository: `<repoDir>/logs/<PC_FOLDER>/<YYYY-MM-DD>.log`,
 * and mirrors the entry into the unified system log index.
 */
export function appendRemotePcLog(opts: AppendRemotePcLogOptions): string | null {
  try {
    const repoDir = ensurePatchRepoDir(opts.db.settings.localPatchRepoPath, opts.tenantId);
    const logsRoot = getRemoteLogsRootDir(repoDir);
    assertNotSymlinkIfExists(logsRoot);
    if (!fs.existsSync(logsRoot)) {
      fs.mkdirSync(logsRoot, { recursive: true });
    }

    const folderName = getRemotePcLogFolderName(opts.asset);
    const deviceDir = path.resolve(logsRoot, folderName);
    if (!isPathWithinDir(logsRoot, deviceDir, false)) {
      return null;
    }
    assertNotSymlinkIfExists(deviceDir);
    if (!fs.existsSync(deviceDir)) {
      fs.mkdirSync(deviceDir, { recursive: true });
    }

    const tsIso = opts.timestamp || new Date().toISOString();
    const dayKey = /^\d{4}-\d{2}-\d{2}/.test(tsIso)
      ? tsIso.slice(0, 10)
      : new Date().toISOString().slice(0, 10);
    const logPath = path.resolve(deviceDir, `${dayKey}.log`);
    if (!isPathWithinDir(deviceDir, logPath, false)) {
      return null;
    }
    assertNotSymlinkIfExists(logPath);

    const ipLabel = opts.asset.ipAddresses?.[0] ? ` (${opts.asset.ipAddresses[0]})` : '';
    const header = `[${tsIso}] [${opts.status}] [${opts.category.toUpperCase()}] ${opts.asset.hostname || folderName}${ipLabel}`;
    const lines = [header];
    if (opts.transport) lines.push(`Transport: ${redactSecrets(opts.transport)}`);
    if (opts.command) lines.push(`Command: ${redactSecrets(opts.command)}`);
    lines.push(`Summary: ${redactSecrets(opts.summary)}`);
    if (opts.details && opts.details.length > 0) {
      for (const detail of opts.details.slice(0, 20)) {
        const clean = detail.trim();
        if (clean) lines.push(`  - ${redactSecrets(clean)}`);
      }
    }
    if (opts.error) lines.push(`Error: ${redactSecrets(opts.error)}`);
    lines.push('---');

    fs.appendFileSync(logPath, `${lines.join('\n')}\n`, { encoding: 'utf8', mode: 0o600 });

    recordSystemLog({
      tenantId: opts.tenantId,
      configuredRepoPath: opts.db.settings.localPatchRepoPath,
      source: 'remote-pc',
      category: mapRemoteCategory(opts.category),
      severity: opts.status === 'ERROR' ? 'error' : opts.status === 'WARN' ? 'warning' : 'info',
      outcome: opts.status === 'ERROR' ? 'failed' : opts.status === 'WARN' ? 'warning' : 'success',
      action: `REMOTE_PC_${opts.category.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}`,
      title: `Remote ${opts.category}: ${opts.asset.hostname || folderName}`,
      summary: opts.summary,
      targetLabel: `${opts.asset.hostname || folderName}${ipLabel}`,
      command: opts.command || null,
      details: [
        opts.transport ? `Transport: ${opts.transport}` : '',
        ...(opts.details || []).slice(0, 5),
        opts.error ? `Error: ${opts.error}` : '',
      ]
        .filter(Boolean)
        .join(' | ') || null,
      timestamp: tsIso,
    });

    return logPath;
  } catch {
    return null;
  }
}

export function listRemotePcLogs(
  db: PatchPilotDatabase,
  tenantId?: string
): RemotePcLogFolderInfo[] {
  try {
    const repoDir = resolvePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
    const logsRoot = getRemoteLogsRootDir(repoDir);
    if (!fs.existsSync(logsRoot) || fs.lstatSync(logsRoot).isSymbolicLink()) {
      return [];
    }

    const assetByFolder = new Map<string, Asset>();
    for (const asset of db.assets) {
      assetByFolder.set(getRemotePcLogFolderName(asset), asset);
    }

    const folders: RemotePcLogFolderInfo[] = [];
    for (const entry of fs.readdirSync(logsRoot, { withFileTypes: true })) {
      if (!entry.isDirectory() || entry.isSymbolicLink() || entry.name.startsWith('_') || entry.name.startsWith('.')) {
        continue;
      }
      const dirPath = path.resolve(logsRoot, entry.name);
      if (!isPathWithinDir(logsRoot, dirPath, false)) continue;

      const files: RemotePcLogFileInfo[] = [];
      for (const fileEnt of fs.readdirSync(dirPath, { withFileTypes: true })) {
        if (!fileEnt.isFile() || fileEnt.isSymbolicLink() || !SAFE_LOG_FILENAME_RE.test(fileEnt.name)) {
          continue;
        }
        const filePath = path.resolve(dirPath, fileEnt.name);
        if (!isPathWithinDir(dirPath, filePath, false)) continue;
        try {
          const stat = fs.lstatSync(filePath);
          if (stat.isSymbolicLink() || !stat.isFile()) continue;
          files.push({
            filename: fileEnt.name,
            sizeBytes: stat.size,
            updatedAt: stat.mtime.toISOString(),
          });
        } catch {
          // Skip unreadable log entry
        }
      }

      if (files.length === 0) continue;
      files.sort((a, b) => b.filename.localeCompare(a.filename));
      const matchedAsset = assetByFolder.get(entry.name);
      folders.push({
        folderName: entry.name,
        ...(matchedAsset ? { hostname: matchedAsset.hostname, assetId: matchedAsset.id } : {}),
        files,
      });
    }

    folders.sort((a, b) => a.folderName.localeCompare(b.folderName));
    return folders;
  } catch {
    return [];
  }
}

export function readRemotePcLogFile(
  db: PatchPilotDatabase,
  folderName: string,
  filename: string,
  tenantId?: string
): {
  folderName: string;
  filename: string;
  content: string;
  sizeBytes: number;
  truncated: boolean;
  updatedAt: string;
} {
  const cleanFolder = (folderName || '').trim();
  if (!cleanFolder || cleanFolder.startsWith('_') || cleanFolder.startsWith('.')) {
    throw new Error('Invalid remote PC log folder.');
  }
  const safeFolder = sanitizeFolderSegment(cleanFolder);
  if (safeFolder !== cleanFolder) {
    throw new Error('Invalid remote PC log folder.');
  }

  const cleanFile = (filename || '').trim();
  if (!cleanFile || !SAFE_LOG_FILENAME_RE.test(cleanFile) || cleanFile.includes('..')) {
    throw new Error('Invalid remote PC log filename.');
  }

  const repoDir = resolvePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
  const logsRoot = getRemoteLogsRootDir(repoDir);
  assertNotSymlinkIfExists(logsRoot);

  const deviceDir = path.resolve(logsRoot, safeFolder);
  if (!isPathWithinDir(logsRoot, deviceDir, false)) {
    throw new Error('Remote log folder path escaped confinement.');
  }
  assertNotSymlinkIfExists(deviceDir);

  const logPath = path.resolve(deviceDir, cleanFile);
  if (!isPathWithinDir(deviceDir, logPath, false)) {
    throw new Error('Remote log file path escaped confinement.');
  }
  assertNotSymlinkIfExists(logPath);

  if (!fs.existsSync(logPath)) {
    throw new Error('Remote PC log file not found.');
  }
  const stat = fs.lstatSync(logPath);
  if (!stat.isFile() || stat.isSymbolicLink()) {
    throw new Error('Remote PC log target is not a regular file.');
  }

  let content = '';
  let truncated = false;
  if (stat.size <= MAX_READ_BYTES) {
    content = fs.readFileSync(logPath, 'utf8');
  } else {
    truncated = true;
    const fd = fs.openSync(logPath, 'r');
    try {
      const startOffset = Math.max(0, stat.size - MAX_READ_BYTES);
      const buf = Buffer.allocUnsafe(stat.size - startOffset);
      fs.readSync(fd, buf, 0, buf.length, startOffset);
      content = buf.toString('utf8');
    } finally {
      fs.closeSync(fd);
    }
  }

  return {
    folderName: safeFolder,
    filename: cleanFile,
    content: redactSecrets(content),
    sizeBytes: stat.size,
    truncated,
    updatedAt: stat.mtime.toISOString(),
  };
}
