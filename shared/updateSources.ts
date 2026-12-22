export { UPDATE_SOURCE_ENTRIES } from './updateSources/catalog.ts';
export {
  type ExportableUpdateSource,
  findMatchingSourceEntries,
  formatAllowlistExport,
  isAllowedMicrosoftDownloadHost,
  isAllowedUpdateSourceHost,
  matchesHostPattern,
  normalizeHostInput,
} from './updateSources/matching.ts';
export {
  type CustomUpdateSource,
  PATCH_FEED_URLS,
  UPDATE_SOURCE_CATEGORIES,
  type UpdateSourceCategoryId,
  type UpdateSourceCategoryMeta,
  type UpdateSourceCheckResult,
  type UpdateSourceEntry,
  type UpdateSourceProtocol,
  type UpdateSourceUsage,
} from './updateSources/types.ts';
