import type { Asset } from '../shared/types.ts';
import type { DeviceAdapter } from './adapters/types.ts';
import { LocalHostAdapter } from './adapters/localHost.ts';
import { NetworkProbeAdapter } from './adapters/networkProbe.ts';

export type {
  BackupResult,
  DeploymentExecutionResult,
  DeviceAdapter,
  DiscoveryResult,
  StagedLocalPatchRef,
  UninstallExecutionResult,
  VerificationResult,
} from './adapters/types.ts';
export { isLocalHostAsset } from './adapters/types.ts';
export { LocalHostAdapter } from './adapters/localHost.ts';
export { NetworkProbeAdapter, probeSnmpV3Udp, probeTcpPort } from './adapters/networkProbe.ts';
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
} from './adapters/versions.ts';

const adapters: DeviceAdapter[] = [new LocalHostAdapter(), new NetworkProbeAdapter()];

export function resolveAdapterForAsset(asset: Asset): DeviceAdapter {
  return adapters.find((a) => a.supports(asset)) ?? adapters[1];
}
