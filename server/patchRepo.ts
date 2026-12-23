export { validateSafeHttpsUrl } from './security/sso.ts';

export {
  computeFileSha256,
  computeFileSha256Async,
  ensurePatchRepoDir,
  ensureSafeRepoSubdir,
  getPatchRepoHealth,
  getUpdateFolderRelativePath,
  isUpdateFolderOrganizationEnabled,
  resolvePatchRepoDir,
  resolveSafeRepoFile,
  resolveSafeRepoRelativeFile,
  resolveSafeRepoSubdir,
  sanitizeFolderSegment,
  sanitizePatchFilename,
} from './patchRepo/paths.ts';

export {
  deleteStagedPatchFile,
  findVerifiedStagedPatchForUpdate,
  getRequiredPatchManifest,
  scanLocalPatchRepository,
  validateAndConfigurePatchRepoPath,
} from './patchRepo/manifest.ts';

export {
  collectRequiredPatchesToRepo,
  downloadPatchFromVerifiedUrl,
  stagePatchBuffer,
  type CollectProgressEvent,
  type CollectRequiredPatchesOptions,
} from './patchRepo/collector.ts';
