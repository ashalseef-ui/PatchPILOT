export {
  appendAudit,
  checkpointDatabaseBestEffort,
  createAutoSnapshotBestEffort,
  getDatabase,
  isAssetReachableAndFresh,
  persistDatabase,
} from './context.ts';

export {
  rearmDeferredRetriesForTenant,
  reconcileInterruptedWorkOnStartup,
  reconcileTenantInterruptedWork,
  type StartupRecoverySummary,
  type TenantRecoveryReport,
} from './crashRecovery.ts';

export {
  applyApprovalDecision,
  countActiveEligibleApprovers,
  determineApprovalRequirement,
  evaluateDeploymentReadiness,
  hasRecentVerifiedBackup,
  validateMaintenanceWindowEligibility,
} from './gates.ts';

export {
  applyConnectorJobResult,
  cancelDeferredInstallRetries,
  executeDeploymentRollback,
  orchestratePostPatchReboots,
  rollbackDeployment,
  runDeploymentExecution,
  verifyRebootedDeployment,
} from './deployments/index.ts';

export { createPrePatchRestorePoint } from './preInstallChecks.ts';

export {
  approveUninstallJob,
  cancelUninstallJob,
  createUninstallJob,
  doesSoftwareMatchPackage,
  executeUninstallJob,
  markUninstalledUpdatesPending,
  recomputeUninstallJobSummary,
} from './uninstalls.ts';

export {
  computeAlerts,
  computeDashboardSummary,
  recordDailyTrendSnapshot,
  resetDatabase,
  sanitizeForExport,
} from './reporting.ts';
