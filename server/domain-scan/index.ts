export {
  countSpanTargets,
  expandIpv4Cidr,
  parseIpv4TargetSpans,
  suggestLocalCidrs,
} from './ipv4.ts';
export {
  evaluateHostEligibility,
  extractAdGroupingDetails,
  extractCnFromDn,
  inferAssetType,
  isNonPatchablePeripheralHint,
  isWindowsManagedHost,
  parseLdifComputerEntries,
  type AdGroupingDetails,
  type HostEligibilityResult,
} from './adParser.ts';
export {
  detectLocalDomainContext,
  type EphemeralAdAuth,
} from './adLdap.ts';
export {
  buildAssetLookupIndex,
  DEFAULT_READ_ONLY_PORTS,
  findMatchingAdEntries,
  indexAdDiscoveredEntry,
  scanDomainAndNetwork,
  type AssetLookupIndex,
} from './scanner.ts';
export {
  resolveDiscoveryCredentialId,
  runAutoDiscoveryForCurrentTenant,
  startDiscoveryScheduler,
} from './scheduler.ts';
export {
  applyAutoGroupAssignments,
  applySavedAutoGroupRules,
  doesRuleMatchAsset,
} from './groupRules.ts';
