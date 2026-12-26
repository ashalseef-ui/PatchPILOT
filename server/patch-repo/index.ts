export { validateSafeHttpsUrl } from '../security/sso.ts';

export {
  assertSufficientDiskSpace,
  computeFileSha256,
  computeFileSha256Async,
  ensurePatchRepoDir,
  ensureSafeRepoSubdir,
  getAvailableDiskBytes,
  getPatchRepoHealth,
  getQuarantineDir,
  getUpdateFolderRelativePath,
  isPathWithinDir,
  isUpdateFolderOrganizationEnabled,
  replaceFileSafe,
  resolvePatchRepoDir,
  resolveSafeRepoFile,
  resolveSafeRepoRelativeFile,
  resolveSafeRepoSubdir,
  sanitizeFolderSegment,
  sanitizePatchFilename,
} from './paths.ts';

export {
  deleteQuarantinedPatchFile,
  deleteStagedPatchFile,
  findVerifiedStagedPatchForUpdate,
  getRequiredPatchManifest,
  quarantinePatchFile,
  scanLocalPatchRepository,
  validateAndConfigurePatchRepoPath,
} from './manifest.ts';

export {
  collectRequiredPatchesToRepo,
  downloadPatchFromVerifiedUrl,
  preflightPatchDownload,
  stagePatchBuffer,
  verifyPatchDownloadPreflight,
  type CollectProgressEvent,
  type CollectRequiredPatchesOptions,
} from './collector.ts';

export { cleanupOrphanedPartFiles } from './resumableDownload.ts';

export {
  appendRemotePcLog,
  getRemoteLogsRootDir,
  getRemotePcLogFolderName,
  listRemotePcLogs,
  readRemotePcLogFile,
  type AppendRemotePcLogOptions,
  type RemotePcLogCategory,
  type RemotePcLogStatus,
} from '../logging-audit/index.ts';
