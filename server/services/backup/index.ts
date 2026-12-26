/**
 * Thin barrel facade for encrypted backup & restore services.
 * Implementation modules live in `./backup/` (see AGENTS.md modularity rules).
 */
export {
  getBackupConfigSummary,
  getLocalBackupDir,
  updateBackupConfig,
  validateExternalBackupDir,
} from './config.ts';
export { type BackupEnvelope } from './crypto.ts';
export {
  deleteLocalBackupArchive,
  getMissingPatchBinariesReport,
  listBackupArchives,
  resolveSafeBackupFile,
} from './archives.ts';
export {
  createEncryptedBackup,
  previewEncryptedBackup,
  restoreEncryptedBackup,
  startBackupScheduler,
  tryCreatePreClearSafetyBackup,
} from './operations.ts';
