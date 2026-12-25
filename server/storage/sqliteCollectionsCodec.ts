import type { DatabaseSync } from 'node:sqlite';
import type { TenantCollectionKey } from './sqliteSchema.ts';
import type { CollectionDiffRecord } from './codecs/types.ts';
import {
  loadDeploymentTargets,
  loadDeployments,
  upsertDeploymentTargets,
  upsertDeployments,
} from './codecs/deploymentCodec.ts';
import {
  loadDiscoveryProfiles,
  loadDomainScanJobs,
  loadUninstallJobs,
  upsertDiscoveryProfiles,
  upsertDomainScanJobs,
  upsertUninstallJobs,
} from './codecs/discoveryCodec.ts';
import {
  loadConnectors,
  loadCredentialRefs,
  loadJobEvents,
  loadJobs,
  upsertConnectors,
  upsertCredentialRefs,
  upsertJobEvents,
  upsertJobs,
} from './codecs/opsCodec.ts';
import {
  loadApprovals,
  loadAutoGroupRules,
  loadConfigBackups,
  loadCustomSources,
  loadExclusions,
  loadMaintenanceWindows,
  loadQuarantinedPatches,
  loadSavedFilters,
  loadStagedPatches,
  loadTrendHistory,
  upsertApprovals,
  upsertAutoGroupRules,
  upsertConfigBackups,
  upsertCustomSources,
  upsertExclusions,
  upsertMaintenanceWindows,
  upsertQuarantinedPatches,
  upsertSavedFilters,
  upsertStagedPatches,
  upsertTrendHistory,
} from './codecs/patchCodec.ts';

export type { CollectionDiffRecord };

const COLLECTION_TABLE_MAP: Record<TenantCollectionKey, string> = {
  stagedPatches: 'staged_patches',
  quarantinedPatches: 'quarantined_patches',
  customUpdateSources: 'custom_update_sources',
  maintenanceWindows: 'maintenance_windows',
  deployments: 'deployments',
  deploymentTargets: 'deployment_targets',
  approvals: 'approvals',
  exclusions: 'exclusions',
  connectors: 'connectors',
  jobs: 'jobs',
  jobEvents: 'job_events',
  configurationBackups: 'configuration_backups',
  credentialRefs: 'credential_refs',
  savedFilters: 'saved_filters',
  trendHistory: 'trend_history',
  autoGroupRules: 'auto_group_rules',
  discoveryProfiles: 'discovery_profiles',
  domainScanJobs: 'domain_scan_jobs',
  uninstallJobs: 'uninstall_jobs',
};

export function getCollectionTableName(key: TenantCollectionKey): string {
  return COLLECTION_TABLE_MAP[key];
}

export function deleteAllTenantCollections(db: DatabaseSync, tenantId: string): void {
  for (const table of Object.values(COLLECTION_TABLE_MAP)) {
    db.prepare(`DELETE FROM ${table} WHERE tenant_id = ?`).run(tenantId);
  }
}

export function applyCollectionDiff(
  db: DatabaseSync,
  tenantId: string,
  key: TenantCollectionKey,
  hasPrev: boolean,
  deletes: string[],
  upserts: ReadonlyArray<CollectionDiffRecord>
): void {
  const table = COLLECTION_TABLE_MAP[key];
  if (!hasPrev) {
    db.prepare(`DELETE FROM ${table} WHERE tenant_id = ?`).run(tenantId);
  } else if (deletes.length > 0) {
    const delStmt = db.prepare(`DELETE FROM ${table} WHERE tenant_id = ? AND id = ?`);
    for (const id of deletes) delStmt.run(tenantId, id);
  }
  if (upserts.length === 0) return;

  switch (key) {
    case 'stagedPatches': return upsertStagedPatches(db, tenantId, upserts);
    case 'quarantinedPatches': return upsertQuarantinedPatches(db, tenantId, upserts);
    case 'customUpdateSources': return upsertCustomSources(db, tenantId, upserts);
    case 'maintenanceWindows': return upsertMaintenanceWindows(db, tenantId, upserts);
    case 'deployments': return upsertDeployments(db, tenantId, upserts);
    case 'deploymentTargets': return upsertDeploymentTargets(db, tenantId, upserts);
    case 'approvals': return upsertApprovals(db, tenantId, upserts);
    case 'exclusions': return upsertExclusions(db, tenantId, upserts);
    case 'connectors': return upsertConnectors(db, tenantId, upserts);
    case 'jobs': return upsertJobs(db, tenantId, upserts);
    case 'jobEvents': return upsertJobEvents(db, tenantId, upserts);
    case 'configurationBackups': return upsertConfigBackups(db, tenantId, upserts);
    case 'credentialRefs': return upsertCredentialRefs(db, tenantId, upserts);
    case 'savedFilters': return upsertSavedFilters(db, tenantId, upserts);
    case 'trendHistory': return upsertTrendHistory(db, tenantId, upserts);
    case 'autoGroupRules': return upsertAutoGroupRules(db, tenantId, upserts);
    case 'discoveryProfiles': return upsertDiscoveryProfiles(db, tenantId, upserts);
    case 'domainScanJobs': return upsertDomainScanJobs(db, tenantId, upserts);
    case 'uninstallJobs': return upsertUninstallJobs(db, tenantId, upserts);
  }
}

export function loadAllTenantCollections(db: DatabaseSync, tenantId: string) {
  return {
    stagedPatches: loadStagedPatches(db, tenantId),
    quarantinedPatches: loadQuarantinedPatches(db, tenantId),
    customUpdateSources: loadCustomSources(db, tenantId),
    maintenanceWindows: loadMaintenanceWindows(db, tenantId),
    deployments: loadDeployments(db, tenantId),
    deploymentTargets: loadDeploymentTargets(db, tenantId),
    approvals: loadApprovals(db, tenantId),
    exclusions: loadExclusions(db, tenantId),
    connectors: loadConnectors(db, tenantId),
    jobs: loadJobs(db, tenantId),
    jobEvents: loadJobEvents(db, tenantId),
    configurationBackups: loadConfigBackups(db, tenantId),
    credentialRefs: loadCredentialRefs(db, tenantId),
    savedFilters: loadSavedFilters(db, tenantId),
    trendHistory: loadTrendHistory(db, tenantId),
    autoGroupRules: loadAutoGroupRules(db, tenantId),
    discoveryProfiles: loadDiscoveryProfiles(db, tenantId),
    domainScanJobs: loadDomainScanJobs(db, tenantId),
    uninstallJobs: loadUninstallJobs(db, tenantId),
  };
}
