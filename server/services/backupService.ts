/**
 * Thin barrel facade for encrypted backup & restore services.
 * Implementation modules live in `./backup/` (see AGENTS.md modularity rules).
 */
export {
  getBackupConfigSummary,
  getLocalBackupDir,
  updateBackupConfig,
  validateExternalBackupDir,
} from './backup/backupConfig.ts';
export { type BackupEnvelope } from './backup/backupCrypto.ts';
export {
  deleteLocalBackupArchive,
  getMissingPatchBinariesReport,
  listBackupArchives,
  resolveSafeBackupFile,
} from './backup/backupArchives.ts';
export {
  createEncryptedBackup,
  previewEncryptedBackup,
  restoreEncryptedBackup,
  startBackupScheduler,
  tryCreatePreClearSafetyBackup,
} from './backup/backupOperations.ts';
