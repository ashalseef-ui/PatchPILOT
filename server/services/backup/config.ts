import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { BackupConfigSummary } from '../../../shared/types/index.ts';
import { assertNotProtectedSystemPath, isPathWithinDir } from '../../patch-repo/paths.ts';
import { decryptAutoBackupPassphrase, encryptAutoBackupPassphrase } from '../../security/vault.ts';
import { getDataDirPath } from '../../storage/store.ts';

export const MIN_PASSPHRASE_LENGTH = 12;

export interface BackupConfigDisk {
  enabled: boolean;
  intervalHours: number;
  retentionCount: number;
  externalDir: string;
  alertOnFailure: boolean;
  encryptedPassphrase?: { encrypted: string; iv: string; tag: string } | null;
  lastRunAt: string | null;
  lastStatus: 'ok' | 'warning' | 'failed' | null;
  lastError: string | null;
  lastBackupId: string | null;
}

function getBackupConfigFile(): string {
  return path.join(getDataDirPath(), '.patchpilot-backup-config.json');
}

export function getLocalBackupDir(): string {
  return path.join(getDataDirPath(), 'backups');
}

export function ensureDirRestricted(dirPath: string): void {
  if (!fs.existsSync(dirPath)) {
    fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  }
}

export function atomicWriteFileRestricted(filePath: string, content: string | Buffer): void {
  ensureDirRestricted(path.dirname(filePath));
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  try {
    const fd = fs.openSync(tmpPath, 'w', 0o600);
    try {
      fs.writeFileSync(fd, content);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    try {
      fs.renameSync(tmpPath, filePath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === 'EEXIST' || code === 'EPERM' || code === 'EBUSY') {
        if (fs.existsSync(filePath)) fs.rmSync(filePath, { force: true });
        fs.renameSync(tmpPath, filePath);
      } else {
        throw err;
      }
    }
    try {
      fs.chmodSync(filePath, 0o600);
    } catch {
      // Windows ignores POSIX chmod
    }
  } finally {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Already moved
    }
  }
}

export function validateExternalBackupDir(rawInput: string): string {
  const trimmed = rawInput.trim();
  if (!trimmed) return '';
  if (trimmed.includes('\0')) {
    throw new Error('External backup folder path cannot contain null characters.');
  }
  if ((trimmed.startsWith('\\\\') || trimmed.startsWith('//')) && process.platform !== 'win32') {
    throw new Error(
      'Windows network share paths (\\\\server\\share) can only be used when SeefPatchPulse runs on Windows. Use a mounted folder path on Linux.'
    );
  }
  const resolved = path.isAbsolute(trimmed) ? path.resolve(trimmed) : path.resolve(process.cwd(), trimmed);
  assertNotProtectedSystemPath(resolved, 'External backup folder');

  const blocked = [
    path.resolve(process.cwd(), '.git'),
    path.resolve(process.cwd(), 'node_modules'),
    path.resolve(getDataDirPath()),
  ];
  for (const dir of blocked) {
    if (isPathWithinDir(dir, resolved, true)) {
      throw new Error(
        'Choose an external backup folder outside SeefPatchPulse’s internal data, .git, or node_modules directories.'
      );
    }
  }

  ensureDirRestricted(resolved);
  const probe = path.join(resolved, `.pp-write-probe-${crypto.randomBytes(4).toString('hex')}`);
  try {
    fs.writeFileSync(probe, 'ok', { mode: 0o600 });
    fs.unlinkSync(probe);
  } catch (err) {
    throw new Error(
      `External backup folder is not writable: ${err instanceof Error ? err.message : 'permission denied'}`
    );
  }
  return resolved;
}

function defaultBackupConfig(): BackupConfigDisk {
  return {
    enabled: false,
    intervalHours: 24,
    retentionCount: 14,
    externalDir: process.env.PATCHPILOT_BACKUP_DIR?.trim() || '',
    alertOnFailure: true,
    encryptedPassphrase: null,
    lastRunAt: null,
    lastStatus: null,
    lastError: null,
    lastBackupId: null,
  };
}

export function readBackupConfig(): BackupConfigDisk {
  const file = getBackupConfigFile();
  if (!fs.existsSync(file)) return defaultBackupConfig();
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as Partial<BackupConfigDisk>;
    const defaults = defaultBackupConfig();
    return {
      enabled: Boolean(parsed.enabled),
      intervalHours:
        typeof parsed.intervalHours === 'number' && Number.isFinite(parsed.intervalHours)
          ? Math.max(1, Math.min(168, Math.round(parsed.intervalHours)))
          : defaults.intervalHours,
      retentionCount:
        typeof parsed.retentionCount === 'number' && Number.isFinite(parsed.retentionCount)
          ? Math.max(3, Math.min(100, Math.round(parsed.retentionCount)))
          : defaults.retentionCount,
      externalDir: typeof parsed.externalDir === 'string' ? parsed.externalDir.trim() : defaults.externalDir,
      alertOnFailure: parsed.alertOnFailure !== false,
      encryptedPassphrase: parsed.encryptedPassphrase ?? null,
      lastRunAt: typeof parsed.lastRunAt === 'string' ? parsed.lastRunAt : null,
      lastStatus:
        parsed.lastStatus === 'ok' || parsed.lastStatus === 'warning' || parsed.lastStatus === 'failed'
          ? parsed.lastStatus
          : null,
      lastError: typeof parsed.lastError === 'string' ? parsed.lastError : null,
      lastBackupId: typeof parsed.lastBackupId === 'string' ? parsed.lastBackupId : null,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unreadable backup config JSON.';
    let backupNote = '';
    try {
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      const backupPath = `${file}.corrupt.${stamp}.bak`;
      fs.copyFileSync(file, backupPath);
      try {
        fs.chmodSync(backupPath, 0o600);
      } catch {
        // Windows ignores POSIX chmod
      }
      backupNote = ` Corrupt file preserved at ${path.basename(backupPath)}.`;
    } catch {
      // Best-effort preservation copy
    }
    console.error(`[backup] Backup config file is corrupt and could not be parsed: ${message}.${backupNote}`);
    return {
      ...defaultBackupConfig(),
      lastStatus: 'failed',
      lastError: `Backup configuration file was corrupt (${message}).${backupNote} Reconfigure automatic backups.`,
    };
  }
}

export function writeBackupConfig(cfg: BackupConfigDisk): void {
  atomicWriteFileRestricted(getBackupConfigFile(), JSON.stringify(cfg, null, 2));
}

export function resolveConfiguredPassphrase(cfg: BackupConfigDisk): {
  passphrase: string | null;
  source: 'env' | 'saved' | 'none';
} {
  const envPass = process.env.PATCHPILOT_BACKUP_PASSPHRASE?.trim();
  if (envPass && envPass.length >= MIN_PASSPHRASE_LENGTH) {
    return { passphrase: envPass, source: 'env' };
  }
  if (cfg.encryptedPassphrase) {
    const dec = decryptAutoBackupPassphrase(cfg.encryptedPassphrase);
    if (dec && dec.length >= MIN_PASSPHRASE_LENGTH) {
      return { passphrase: dec, source: 'saved' };
    }
  }
  return { passphrase: null, source: 'none' };
}

export function getBackupConfigSummary(): BackupConfigSummary {
  const cfg = readBackupConfig();
  const resolvedPass = resolveConfiguredPassphrase(cfg);
  let nextScheduledAt: string | null = null;
  if (cfg.enabled && resolvedPass.passphrase) {
    const baseMs = cfg.lastRunAt ? Date.parse(cfg.lastRunAt) : Date.now();
    const nextMs = (Number.isFinite(baseMs) ? baseMs : Date.now()) + cfg.intervalHours * 3_600_000;
    nextScheduledAt = new Date(nextMs).toISOString();
  }
  return {
    enabled: cfg.enabled,
    intervalHours: cfg.intervalHours,
    retentionCount: cfg.retentionCount,
    externalDir: cfg.externalDir,
    alertOnFailure: cfg.alertOnFailure,
    passphraseConfigured: Boolean(resolvedPass.passphrase),
    passphraseSource: resolvedPass.source,
    localBackupDir: getLocalBackupDir(),
    lastRunAt: cfg.lastRunAt,
    lastStatus: cfg.lastStatus,
    lastError: cfg.lastError,
    lastBackupId: cfg.lastBackupId,
    nextScheduledAt,
  };
}

export function updateBackupConfig(patch: {
  enabled?: boolean;
  intervalHours?: number;
  retentionCount?: number;
  externalDir?: string;
  alertOnFailure?: boolean;
  passphrase?: string;
  clearSavedPassphrase?: boolean;
}): BackupConfigSummary {
  const cfg = readBackupConfig();
  if (patch.intervalHours !== undefined) {
    const hrs = Number(patch.intervalHours);
    if (!Number.isFinite(hrs) || hrs < 1 || hrs > 168) {
      throw new Error('Backup interval must be between 1 and 168 hours.');
    }
    cfg.intervalHours = Math.round(hrs);
  }
  if (patch.retentionCount !== undefined) {
    const keep = Number(patch.retentionCount);
    if (!Number.isFinite(keep) || keep < 3 || keep > 100) {
      throw new Error('Retention count must be between 3 and 100 backups.');
    }
    cfg.retentionCount = Math.round(keep);
  }
  if (patch.externalDir !== undefined) {
    cfg.externalDir = validateExternalBackupDir(patch.externalDir);
  }
  if (patch.alertOnFailure !== undefined) {
    cfg.alertOnFailure = Boolean(patch.alertOnFailure);
  }
  if (patch.clearSavedPassphrase) {
    cfg.encryptedPassphrase = null;
  }
  if (typeof patch.passphrase === 'string' && patch.passphrase.length > 0) {
    if (patch.passphrase.length < MIN_PASSPHRASE_LENGTH) {
      throw new Error(`Backup passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters.`);
    }
    cfg.encryptedPassphrase = encryptAutoBackupPassphrase(patch.passphrase);
  }
  if (patch.enabled !== undefined) {
    if (patch.enabled && !resolveConfiguredPassphrase(cfg).passphrase) {
      throw new Error(
        `Set a Backup Passphrase (${MIN_PASSPHRASE_LENGTH}+ characters) before turning on automatic backups.`
      );
    }
    cfg.enabled = Boolean(patch.enabled);
  }
  writeBackupConfig(cfg);
  return getBackupConfigSummary();
}
