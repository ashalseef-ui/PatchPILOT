import type { SoftwareSourceCategory } from './assets.ts';
import type {
  ApprovalStatus,
  AssetUpdateStatus,
  DeploymentStatus,
  RingName,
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

export interface DeploymentRing {
  id: string;
  name: RingName;
  order: number;
  description: string;
  criteriaSummary: string;
}

export interface RingMember {
  id: string;
  ringId: string;
  assetId: string;
  assignedBy: 'Rule' | 'Manual';
  assignedAt: string;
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

export interface Deployment {
  id: string;
  name: string;
  updateId: string;
  ringId: string;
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
}

export interface DeploymentTarget {
  id: string;
  deploymentId: string;
  assetId: string;
  status: TargetStatus;
  progressPercent: number;
  preBackupId: string | null;
  attempts: number;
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
