import type { SoftwareSourceCategory } from './assets.ts';
import type {
  ApprovalStatus,
  AssetUpdateStatus,
  DeploymentFailureType,
  DeploymentStatus,
  Severity,
  SupportStatus,
  TargetStatus,
  UpdateType,
  UserRole,
} from './auth.ts';

export interface UpdateItem {
  id: string;
  externalId: string;
  title: string;
  updateType: UpdateType;
  vendor: string;
  category: string;
  bulletinId: string;
  cves: string[];
  severity: Severity;
  cvssScore: number;
  knownExploited: boolean;
  knownRansomwareCampaign?: boolean;
  kevDueDate?: string | null;
  cwes?: string[];
  epssScore?: number | null;
  epssPercentile?: number | null;
  threatIntelUpdatedAt?: string | null;
  affectedProducts: string[];
  targetVersion: string;
  minRequiredVersion: string | null;
  intermediateReleases: string[];
  releaseDate: string;
  downloadSizeMb: number;
  source:
    | 'CISA KEV Live'
    | 'Microsoft MSRC Live'
    | 'OS Package Repo'
    | 'Vendor Catalog'
    | 'Manual Import';
  supersededBy: string | null;
  prerequisites: string[];
  rebootRequired: boolean;
  serviceDisruption: boolean;
  upgradePathNotes: string;
  downloadUrl?: string | null;
  expectedSha256?: string | null;
  sourceUpdateId?: string | null;
  revisionNumber?: number | null;
  supportStatus: SupportStatus;
  eolDate: string | null;
}

export interface StagedPatchFile {
  id: string;
  updateId: string | null;
  externalId: string;
  filename: string;
  relativePath?: string;
  folderName?: string;
  sizeBytes: number;
  sha256: string;
  sourceType:
    | 'MS Update Catalog'
    | 'Winget Collect'
    | 'HTTPS Fetch'
    | 'Uploaded'
    | 'Manual Local File'
    | 'APT Collect';
  sourceUrl?: string | null;
  sourceUpdateId?: string | null;
  revisionNumber?: number | null;
  stagedAt: string;
  verified: boolean;
}

export interface QuarantinedPatchFile {
  id: string;
  updateId: string | null;
  externalId: string;
  filename: string;
  quarantinePath: string;
  expectedSha256?: string | null;
  actualSha256?: string | null;
  reason: string;
  attempts: number;
  maxAttempts: number;
  quarantinedAt: string;
  terminalFailure: boolean;
}

export interface AssetUpdate {
  id: string;
  assetId: string;
  updateId: string;
  status: AssetUpdateStatus;
  evidence: string;
  detectedVersion: string | null;
  targetVersion: string | null;
  assessedAt: string | null;
  updatedAt: string;
  verifiedAt: string | null;
  exclusionId: string | null;
}

export interface MaintenanceWindow {
  id: string;
  name: string;
  assetGroup: string;
  recurrence: 'One-time' | 'Weekly' | 'Monthly';
  dayOfWeek: string;
  startTime: string;
  endTime: string;
  nextRunAt: string;
  timezone: string;
  blackoutDates: string[];
  maxConcurrentJobs: number;
  preHealthChecks: string[];
  postHealthChecks: string[];
  failureThresholdPercent: number;
  rebootCoordination: 'Automatic' | 'Staggered' | 'Suppress' | 'Cluster-Aware';
  sequencingStrategy: 'Parallel' | 'Rolling' | 'Redundant-Pair' | 'Controller-Failover';
  active: boolean;
}

export interface RollbackTargetResult {
  assetId: string;
  hostname: string;
  status: 'Rolled Back' | 'Queued' | 'Reboot Required' | 'Failed' | 'Cancelled' | 'Skipped';
  mode:
    | 'live-local'
    | 'live-remote-winrm'
    | 'connector-queued'
    | 'cancelled-queued'
    | 'control-plane-only'
    | 'failed';
  adapterUsed: string;
  commandExecuted: string | null;
  verifiedReverted: boolean;
  rebootRequired: boolean;
  preBackupId: string | null;
  previousVersion: string | null;
  error: string | null;
  completedAt: string | null;
}

export interface RollbackSummary {
  jobId: string;
  initiatedByUserId: string;
  initiatedByName: string;
  initiatedAt: string;
  completedAt: string | null;
  reason: string;
  mode: 'live' | 'hybrid' | 'queued' | 'record-only';
  overallStatus: 'Completed' | 'Partially Completed' | 'Running' | 'Failed';
  revertedCount: number;
  rebootRequiredCount: number;
  queuedCount: number;
  cancelledCount: number;
  failedCount: number;
  skippedCount: number;
  targets: RollbackTargetResult[];
}

export interface PreInstallSafetyCheck {
  safe: boolean;
  deferrable: boolean;
  pendingShutdown: boolean;
  pendingReboot: boolean;
  installerLockActive: boolean;
  lockDetails: string | null;
  diskOk: boolean;
  diskReason: string | null;
  bitlockerSuspended?: boolean;
  bitlockerStatus?: string | null;
  restorePointStatus?:
    | 'Created'
    | 'Existing Recent'
    | 'BitLocker Suspended'
    | 'Skipped'
    | 'Unavailable'
    | 'Failed'
    | null;
  restorePointDetail?: string | null;
  checkedAt: string;
  reason: string | null;
}

export interface DeploymentTargetExecutionReport {
  assetId: string;
  hostname: string;
  status:
    | 'Succeeded'
    | 'Reboot Required'
    | 'Unverified'
    | 'Not executed'
    | 'Waiting WoL'
    | 'Deferred'
    | 'Queued'
    | 'Failed'
    | 'Skipped'
    | 'Stopped';
  adapterUsed: string;
  attemptsMade: number;
  loginAttempts?: number;
  failureType?: DeploymentFailureType | null;
  skippedExcluded?: boolean;
  retriedTransientError: boolean;
  deferredRetryScheduledAt: string | null;
  deferredRetryAttempted: boolean;
  safetyCheck: PreInstallSafetyCheck | null;
  verifiedInstalled: boolean;
  durationMs: number;
  error: string | null;
  completedAt: string | null;
}

export interface DeploymentExecutionSummary {
  jobId: string;
  initiatedByUserId: string;
  initiatedByName: string;
  initiatedAt: string;
  completedAt: string | null;
  timeoutPerDeviceMs: number;
  deferredRetryDelayMs: number;
  overallStatus:
    | 'Running'
    | 'Completed'
    | 'Partially Completed'
    | 'Deferred'
    | 'Paused'
    | 'Failed'
    | 'Stopped'
    | 'Unsaved';
  succeededCount: number;
  rebootRequiredCount: number;
  unverifiedCount?: number;
  notExecutedCount?: number;
  deferredCount: number;
  skippedCount: number;
  skippedExcludedCount?: number;
  failedCount: number;
  authFailedCount?: number;
  safetyFailedCount?: number;
  execFailedCount?: number;
  wakeTimeoutCount?: number;
  queuedCount: number;
  retriedCount: number;
  autoRollbackTriggered?: boolean;
  rootCauseSummary?: string | null;
  requiresCredentialReentry?: boolean;
  unsavedError?: string | null;
  unsavedAt?: string | null;
  targets: DeploymentTargetExecutionReport[];
}

export interface Deployment {
  id: string;
  name: string;
  updateId: string;
  maintenanceWindowId: string | null;
  status: DeploymentStatus;
  requestedByUserId: string;
  requestedByName: string;
  outsideWindowOverride: boolean;
  overrideReason: string | null;
  requirePreBackup: boolean;
  adapterMode: 'Local Host Agent' | 'On-Premises Connector' | 'Direct Network Probe';
  createdAt: string;
  startedAt: string | null;
  completedAt: string | null;
  failureCount: number;
  successCount: number;
  pausedReason: string | null;
  rollbackPlan: string;
  validationSummary: string;
  unsavedError?: string | null;
  unsavedAt?: string | null;
  requiresCredentialReentry?: boolean;
  rollbackSummary?: RollbackSummary | null;
  executionSummary?: DeploymentExecutionSummary | null;
  rebootOrchestration?: RebootOrchestrationSummary | null;
}

export interface RebootOrchestrationTargetResult {
  assetId: string;
  hostname: string;
  wave?: number;
  status:
    | 'Rebooted & Verified'
    | 'Reboot Triggered'
    | 'Verification Failed'
    | 'Suppressed'
    | 'Queued'
    | 'Failed';
  mode: 'live-local' | 'live-remote-winrm' | 'connector-queued' | 'verify-only' | 'suppressed' | 'failed';
  rebootIssued: boolean;
  verifiedInstalled: boolean;
  detail: string | null;
  error: string | null;
  completedAt: string | null;
}

export interface RebootOrchestrationSummary {
  jobId: string;
  strategy: 'Staggered' | 'Immediate' | 'VerifyOnly';
  batchSize: number;
  delaySeconds: number;
  initiatedByUserId: string;
  initiatedByName: string;
  initiatedAt: string;
  completedAt: string | null;
  overallStatus: 'Completed' | 'Partially Completed' | 'Awaiting Reboot' | 'Suppressed' | 'Failed';
  rebootedAndVerifiedCount: number;
  triggeredCount: number;
  suppressedCount: number;
  failedCount: number;
  targets: RebootOrchestrationTargetResult[];
}

export interface DeploymentTarget {
  id: string;
  deploymentId: string;
  assetId: string;
  status: TargetStatus;
  progressPercent: number;
  preBackupId: string | null;
  attempts: number;
  loginAttempts?: number;
  failureType?: DeploymentFailureType | null;
  skippedExcluded?: boolean;
  wolAttemptedAt?: string | null;
  wolDeadlineAt?: string | null;
  lastError: string | null;
  verifiedByScanAt: string | null;
}

export interface ApprovalDecision {
  approverUserId: string;
  approverName: string;
  approverRole: UserRole;
  decision: 'Approved' | 'Rejected';
  comment: string;
  decidedAt: string;
}

export interface ApprovalRequest {
  id: string;
  deploymentId: string;
  updateId: string;
  targetCount: number;
  riskLevel: 'Standard' | 'High-Risk' | 'Critical Production';
  requiredApprovals: 1 | 2;
  status: ApprovalStatus;
  requestedByUserId: string;
  requestedByName: string;
  requestedAt: string;
  proposedTargetsSummary: string;
  maintenanceWindowSummary: string;
  rollbackPlan: string;
  validationResults: string;
  decisions: ApprovalDecision[];
}

export type ExclusionStatus = 'Pending Approval' | 'Active' | 'Expired' | 'Rejected';

export interface Exclusion {
  id: string;
  assetId: string;
  updateId: string;
  reason: string;
  owner: string;
  approvedBy: string;
  createdAt: string;
  expiresAt: string;
  active: boolean;
  status?: ExclusionStatus;
  requestedByUserId?: string;
  requestedByName?: string;
  approverUserId?: string | null;
  approvedAt?: string | null;
  soleAdminAutoApproved?: boolean;
  rejectedReason?: string | null;
  expiredAt?: string | null;
}

export type UninstallStatus =
  | 'Pending Approval'
  | 'Queued'
  | 'Running'
  | 'Completed'
  | 'Partially Completed'
  | 'Failed'
  | 'Cancelled';

export interface UninstallTargetResult {
  assetId: string;
  hostname: string;
  installedVersion: string;
  sourceCategory: SoftwareSourceCategory;
  status: 'Pending' | 'Running' | 'Succeeded' | 'Failed' | 'Skipped';
  adapterUsed: string;
  commandPreview: string;
  verifiedRemoved: boolean;
  error: string | null;
  completedAt: string | null;
}

export interface UninstallJob {
  id: string;
  packageName: string;
  normalizedPackageName: string;
  vendor: string;
  sourceCategory: SoftwareSourceCategory;
  targetAssetIds: string[];
  maintenanceWindowId: string | null;
  outsideWindowOverride: boolean;
  overrideReason: string | null;
  reason: string;
  status: UninstallStatus;
  requiresApproval: boolean;
  requiredApprovals: 1 | 2;
  requestedByUserId: string;
  requestedByName: string;
  approvedByUserIds: string[];
  approvedByNames: string[];
  createdAt: string;
  startedAt: string | null;
  completedAt: string | null;
  successCount: number;
  failureCount: number;
  skippedCount: number;
  targets: UninstallTargetResult[];
}
