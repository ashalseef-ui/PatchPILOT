export {
  discoverLiveLocalHost,
  upsertConnectorHostAsset,
  type HostTelemetryPayload,
} from './telemetry.ts';

export {
  enrichAdvisoriesWithFixedVersions,
  enrichUpdatesWithEpss,
  enrichUpdatesWithNvdCvss,
  selectKevsForImport,
  type CisaKevEntry,
} from './threatFeeds.ts';

export {
  extractFixedVersionFromEndoflife,
  extractFixedVersionFromNvdCve,
  extractFixedVersionFromOsvVuln,
  extractMsrcCvrfDetails,
  inferOsFirmwareEndoflifeSlug,
  normalizeMsrcProductName,
} from './fixedVersions.ts';

export {
  assessAllAssetsAgainstUpdates,
  syncLiveVulnerabilityFeeds,
  syncPendingUpdatesToCatalog,
} from './assessor.ts';
