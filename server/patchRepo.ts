export { validateSafeHttpsUrl } from './security/sso.ts';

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
} from './patchRepo/paths.ts';

export {
  deleteQuarantinedPatchFile,
  deleteStagedPatchFile,
  findVerifiedStagedPatchForUpdate,
  getRequiredPatchManifest,
  quarantinePatchFile,
  scanLocalPatchRepository,
  validateAndConfigurePatchRepoPath,
} from './patchRepo/manifest.ts';

export {
  collectRequiredPatchesToRepo,
  downloadPatchFromVerifiedUrl,
  preflightPatchDownload,
  stagePatchBuffer,
  type CollectProgressEvent,
  type CollectRequiredPatchesOptions,
} from './patchRepo/collector.ts';
