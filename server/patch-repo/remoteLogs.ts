import fs from 'node:fs';
import path from 'node:path';
import type { Asset, PatchPilotDatabase } from '../../shared/types/index.ts';
import { ensurePatchRepoDir, isPathWithinDir, sanitizeFolderSegment } from './paths.ts';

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

function redactSecrets(raw: string): string {
  return raw
    .replace(/(password|passwd|pwd|secret|api[_-]?key|token|site_token)\s*([=:])\s*("[^"]*"|'[^']*'|[^\s;,]+)/gi, '$1$2[REDACTED]')
    .replace(/(authorization\s*:\s*(?:bearer|basic)\s+)[^\s;,]+/gi, '$1[REDACTED]')
    .replace(/\b(bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, '$1[REDACTED]');
}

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

/**
 * Appends a structured, secret-redacted log entry for a remote PC inside the
 * local patch repository: `<repoDir>/logs/<PC_FOLDER>/<YYYY-MM-DD>.log`.
 * Never throws on disk errors so logging cannot interrupt scans or deployments.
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
    const dayKey = /^\d{4}-\d{2}-\d{2}/.test(tsIso) ? tsIso.slice(0, 10) : new Date().toISOString().slice(0, 10);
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
    return logPath;
  } catch {
    return null;
  }
}
