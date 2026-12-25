export {
  appendAudit,
  getDatabase,
  isAssetReachableAndFresh,
  persistDatabase,
} from './engine/context.ts';

export {
  applyApprovalDecision,
  countActiveEligibleApprovers,
  determineApprovalRequirement,
  evaluateDeploymentReadiness,
  hasRecentVerifiedBackup,
  validateMaintenanceWindowEligibility,
} from './engine/gates.ts';

export {
  applyConnectorJobResult,
  cancelDeferredInstallRetries,
  executeDeploymentRollback,
  orchestratePostPatchReboots,
  rollbackDeployment,
  runDeploymentExecution,
  verifyRebootedDeployment,
} from './engine/deployments.ts';

export { createPrePatchRestorePoint } from './engine/preInstallChecks.ts';

export {
  approveUninstallJob,
  cancelUninstallJob,
  createUninstallJob,
  doesSoftwareMatchPackage,
  executeUninstallJob,
  markUninstalledUpdatesPending,
  recomputeUninstallJobSummary,
} from './engine/uninstalls.ts';

export {
  computeAlerts,
  computeDashboardSummary,
  recordDailyTrendSnapshot,
  resetDatabase,
  sanitizeForExport,
} from './engine/reporting.ts';
