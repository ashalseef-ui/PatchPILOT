export {
  applyCredentialVerificationStatus,
  buildEphemeralDomainCredentialContext,
  formatFriendlyWindowsScanError,
  isSafeRemoteHost,
  isSafeRemoteUsername,
  parseStoredVaultSecretPayload,
  resolveVaultedCredentialContext,
  type RemoteScanOutcome,
  type VaultedCredentialContext,
} from './remoteScan/context.ts';
export {
  buildSnmpV2cSysDescrPacket,
  parseSnmpV2cSysDescrResponse,
  parseSshInventoryOutput,
} from './remoteScan/networkProbes.ts';
export {
  discoverRemoteAssetWithCredential,
  isWindowsAssetForAgentlessScan,
  normalizeRemoteWindowsCollectorPayload,
  type RawRemoteWindowsPayload,
} from './remoteScan/windowsInventory.ts';
export {
  buildPendingUpdatesPowerShellScript,
  normalizeRawWindowsPendingUpdates,
  parseWinGetUpgradeOutput,
  runWindowsPendingUpdatesScan,
  type RawWuaUpdateItem,
} from './remoteScan/windowsPending.ts';
export {
  buildRemoteUninstallPowerShellScript,
  runRemoteWindowsUninstall,
  type RemoteWindowsUninstallOutcome,
} from './remoteScan/windowsUninstall.ts';
export {
  buildRemoteWindowsDeployPsScript,
  buildRemoteWindowsVerifyPsScript,
  runRemoteWindowsDeploy,
  verifyRemoteWindowsUpdate,
} from './remoteScan/windowsDeploy.ts';
