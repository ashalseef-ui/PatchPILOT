import type { Asset } from '../../shared/types/index.ts';
import type { DeviceAdapter } from './types.ts';
import { LocalHostAdapter } from './localHost.ts';
import { NetworkProbeAdapter } from './networkProbe.ts';

export type {
  BackupResult,
  DeploymentExecutionResult,
  DeviceAdapter,
  DiscoveryResult,
  StagedLocalPatchRef,
  UninstallExecutionResult,
  VerificationResult,
} from './types.ts';
export { isLocalHostAsset } from './types.ts';
export { LocalHostAdapter } from './localHost.ts';
export { NetworkProbeAdapter, probeSnmpV3Udp, probeTcpPort } from './networkProbe.ts';
export {
  compareComparableVersions,
  compareLooseVersions,
  doesAssetMatchAffectedProduct,
  extractComparableFirmwareOrBiosVersion,
  extractComparableVersionToken,
  extractFixedVersionFromText,
  extractVersionAfterProduct,
  findExactInstalledPackage,
  isComparableVersion,
  isValidDebianPackageName,
  normalizePackageName,
  UNSPECIFIED_TARGET_VERSION,
} from './versions.ts';

const adapters: DeviceAdapter[] = [new LocalHostAdapter(), new NetworkProbeAdapter()];

export function resolveAdapterForAsset(asset: Asset): DeviceAdapter {
  return adapters.find((a) => a.supports(asset)) ?? adapters[1];
}
