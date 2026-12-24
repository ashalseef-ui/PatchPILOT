export {
  discoverLiveLocalHost,
  upsertConnectorHostAsset,
  type HostTelemetryPayload,
} from './feeds/telemetry.ts';

export {
  enrichAdvisoriesWithFixedVersions,
  enrichUpdatesWithEpss,
  enrichUpdatesWithNvdCvss,
  selectKevsForImport,
  type CisaKevEntry,
} from './feeds/threatFeeds.ts';

export {
  extractFixedVersionFromEndoflife,
  extractFixedVersionFromNvdCve,
  extractFixedVersionFromOsvVuln,
  extractMsrcCvrfDetails,
  inferOsFirmwareEndoflifeSlug,
  normalizeMsrcProductName,
} from './feeds/fixedVersions.ts';

export {
  assessAllAssetsAgainstUpdates,
  syncLiveVulnerabilityFeeds,
  syncPendingUpdatesToCatalog,
} from './feeds/assessor.ts';
