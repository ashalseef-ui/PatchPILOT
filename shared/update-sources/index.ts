export { UPDATE_SOURCE_ENTRIES } from './catalog.ts';
export {
  type ExportableUpdateSource,
  findMatchingSourceEntries,
  formatAllowlistExport,
  isAllowedMicrosoftDownloadHost,
  isAllowedUpdateSourceHost,
  matchesHostPattern,
  normalizeHostInput,
} from './matching.ts';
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
} from './types.ts';
