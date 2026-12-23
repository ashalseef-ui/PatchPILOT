export {
  countSpanTargets,
  expandIpv4Cidr,
  parseIpv4TargetSpans,
  suggestLocalCidrs,
} from './domainScan/ipv4.ts';
export {
  extractAdGroupingDetails,
  extractCnFromDn,
  inferAssetType,
  parseLdifComputerEntries,
  type AdGroupingDetails,
} from './domainScan/adParser.ts';
export {
  detectLocalDomainContext,
  type EphemeralAdAuth,
} from './domainScan/adLdap.ts';
export {
  buildAssetLookupIndex,
  DEFAULT_READ_ONLY_PORTS,
  findMatchingAdEntries,
  indexAdDiscoveredEntry,
  scanDomainAndNetwork,
  type AssetLookupIndex,
} from './domainScan/scanner.ts';
export {
  resolveDiscoveryCredentialId,
  runAutoDiscoveryForCurrentTenant,
  startDiscoveryScheduler,
} from './domainScan/scheduler.ts';
export {
  applyAutoGroupAssignments,
  applySavedAutoGroupRules,
  doesRuleMatchAsset,
} from './domainScan/groupRules.ts';
