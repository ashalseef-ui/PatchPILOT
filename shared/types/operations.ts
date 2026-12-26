import type {
  Asset,
  AutoGroupRule,
  AutoGroupUndoSnapshot,
  DiscoveryProfile,
  DomainScanJobRecord,
  InstalledSoftware,
  SoftwareSourceCategory,
} from './assets.ts';
import type {
  AssetType,
  AssetUpdateStatus,
  DeploymentStatus,
  SetupWizardProgress,
  UserAccount,
  UserRole,
} from './auth.ts';
import type {
  ApprovalRequest,
  AssetUpdate,
  Deployment,
  DeploymentTarget,
  Exclusion,
  MaintenanceWindow,
  QuarantinedPatchFile,
  StagedPatchFile,
  UninstallJob,
  UpdateItem,
} from './updates.ts';

export interface Connector {
  id: string;
  name: string;
  site: string;
  hostname: string;
  version: string;
  status: 'Online' | 'Degraded' | 'Offline';
  authMode: string;
  tokenExpiresAt: string;
  lastHeartbeatAt: string;
  capabilities: string[];
  managedAssetCount: number;
}

export interface Job {
  id: string;
  deploymentId: string | null;
  connectorId: string;
  jobType: 'Discovery' | 'Assessment' | 'Backup' | 'Deployment' | 'Verification' | 'Uninstall' | 'Rollback' | 'Reboot';
  state: DeploymentStatus;
  idempotencyKey: string;
  attempts: number;
  maxRetries: number;
  timeoutSeconds: number;
  targetAssetIds?: string[];
  credentialRefId?: string | null;
  stagedPatch?: {
    filename: string;
    sha256: string;
    downloadPath: string;
  } | null;
  uninstallPayload?: {
    uninstallJobId: string;
    packageName: string;
    sourceCategory?: SoftwareSourceCategory;
  } | null;
  rollbackPayload?: {
    deploymentId: string;
    updateId: string;
    externalId: string;
    packageName: string;
    kbId?: string | null;
    previousVersion?: string | null;
    sourceCategory?: SoftwareSourceCategory;
    preBackupId?: string | null;
    preBackupChecksumSha256?: string | null;
    reason?: string;
  } | null;
  createdAt: string;
  updatedAt: string;
}

export interface JobEvent {
  id: string;
  jobId: string;
  deploymentId: string | null;
  assetId: string | null;
  timestamp: string;
  level: 'INFO' | 'WARN' | 'ERROR';
  message: string;
}

export interface ConfigurationBackup {
  id: string;
  assetId: string;
  createdAt: string;
  sizeKb: number;
  checksumSha256: string;
  configSummary: string;
  triggeredBy: string;
  status: 'Verified' | 'Expired' | 'Failed';
}

export type AuditCategory =
  | 'Auth'
  | 'Access Control'
  | 'Asset'
  | 'Scan'
  | 'Update'
  | 'Deployment'
  | 'Uninstall'
  | 'Rollback'
  | 'Reboot'
  | 'Credential'
  | 'Backup'
  | 'Settings'
  | 'Connector'
  | 'Exclusion'
  | 'Storage'
  | 'Report'
  | 'System';

export type LogSeverity = 'info' | 'warning' | 'error' | 'critical';

export type AuditOutcome = 'success' | 'warning' | 'denied' | 'failed';

export type SystemActivitySource =
  | 'audit'
  | 'api'
  | 'activity'
  | 'security'
  | 'remote-pc'
  | 'connector'
  | 'system';

export interface AuditEvent {
  id: string;
  timestamp: string;
  actorUserId: string;
  actorName: string;
  actorRole: UserRole;
  action: string;
  targetType: string;
  targetId: string;
  targetLabel: string;
  previousValue: string;
  newValue: string;
  reason: string;
  correlationId: string;
  category?: AuditCategory;
  severity?: LogSeverity;
  outcome?: AuditOutcome;
  integrityHash?: string;
  prevHash?: string;
}

export interface SystemActivityLogEntry {
  id: string;
  timestamp: string;
  tenantId: string;
  source: SystemActivitySource;
  category: AuditCategory;
  severity: LogSeverity;
  outcome: AuditOutcome;
  action: string;
  title: string;
  summary: string;
  actorUserId?: string;
  actorName?: string;
  actorRole?: string;
  targetLabel?: string;
  method?: string;
  path?: string;
  statusCode?: number;
  durationMs?: number;
  ip?: string;
  correlationId?: string;
  command?: string | null;
  details?: string | null;
}

export interface RemotePcLogFileInfo {
  filename: string;
  sizeBytes: number;
  updatedAt: string;
}

export interface RemotePcLogFolderInfo {
  folderName: string;
  hostname?: string;
  assetId?: string;
  files: RemotePcLogFileInfo[];
}

export interface AuditChainIntegrityReport {
  totalAuditEvents: number;
  chainEntriesCount: number;
  verifiedCount: number;
  unlinkedLegacyCount: number;
  tamperedCount: number;
  intact: boolean;
  lastVerifiedAt: string;
  issues: Array<{
    auditId: string;
    reason: string;
  }>;
}

export type CredentialProtocol =
  | 'Domain User / Password'
  | 'WinRM / Kerberos'
  | 'WinRM / NTLM'
  | 'AD / LDAP Bind'
  | 'SSH Ed25519'
  | 'SSH Password'
  | 'SNMPv3'
  | 'Vendor API Token';

export type CredentialCategory =
  | 'Windows / AD'
  | 'Linux / Unix'
  | 'Network / SNMP'
  | 'API & Cloud';

export type CredentialAuthType =
  | 'Password'
  | 'Kerberos'
  | 'Private Key'
  | 'API Token'
  | 'SNMPv3 USM';

export type PrivilegeEscalationMethod =
  | 'None'
  | 'sudo'
  | 'su'
  | 'doas'
  | 'pbrun'
  | 'dzdo'
  | 'RunAs Administrator';

export type CredentialRotationHealth =
  | 'Current'
  | 'Due Soon'
  | 'Overdue'
  | 'Missing Secret'
  | 'Manual';

export interface SnmpV3Config {
  securityLevel: 'authPriv' | 'authNoPriv' | 'noAuthNoPriv';
  authProtocol: 'SHA-256' | 'SHA-512' | 'SHA-1' | 'MD5';
  privProtocol: 'AES-128' | 'AES-256' | 'DES' | 'None';
  contextName?: string;
}

export interface CredentialRef {
  id: string;
  name: string;
  description?: string;
  protocol: CredentialProtocol;
  category?: CredentialCategory;
  authType?: CredentialAuthType;
  username?: string;
  domain?: string;
  port?: number;
  useTls?: boolean;
  privilegeEscalation?: PrivilegeEscalationMethod;
  snmpConfig?: SnmpV3Config;
  endpointUrl?: string;
  scope: string;
  targetAssetTypes?: AssetType[];
  targetSites?: string[];
  rotationIntervalDays?: number;
  expiresAt?: string | null;
  rotatedAt: string;
  vaultKeyId: string;
  secretPresent?: boolean;
  keyVersion?: number;
  fingerprint?: string | null;
  lastVerifiedAt?: string | null;
  lastVerifiedStatus?: 'Verified' | 'Failed' | 'Untested';
  lastVerifiedDetail?: string | null;
  createdAt?: string;
}

export interface SavedFilter {
  id: string;
  view: string;
  name: string;
  criteria: Record<string, string>;
}

export interface RiskSlaTargets {
  Critical: number;
  High: number;
  Medium: number;
  Low: number;
}

export interface GovernanceSettings {
  orgName: string;
  requireSecondApproverForCritical: boolean;
  requireSecondApproverForProdInfra: boolean;
  requireBackupBeforeFirmware: boolean;
  defaultFailureThresholdPercent: number;
  staleAssetHours: number;
  connectorTokenTtlMinutes: number;
  alertEmailRecipients: string;
  alertWebhookEnabled: boolean;
  alertWebhookUrl?: string;
  alertLastDispatchAt?: string | null;
  alertLastDispatchStatus?: string | null;
  alertOnKevMissing: boolean;
  alertOnDeploymentFailure: boolean;
  alertOnStaleConnector: boolean;
  localPatchRepoPath: string;
  patchRepoMode?: 'local' | 'shared';
  sharedPatchFolderPath?: string;
  organizeByUpdateFolders?: boolean;
  preferLocalPatchRepo: boolean;
  requireCentralRepoOnly?: boolean;
  requireStagedPackageChecksum: boolean;
  requireAuthenticodeSignature?: boolean;
  autoRollbackOnFailure?: boolean;
  manualScanOnly: boolean;
  auditRetentionDays?: number;
  riskSlaDays?: RiskSlaTargets;
  autoSyncFeedsHours?: number;
  lastFeedSyncAt?: string | null;
  lastGoodFeedSyncAt?: string | null;
  lastFeedSyncStatus?: 'ok' | 'partial' | 'failed' | null;
  lastFeedSyncError?: string | null;
  feedStale?: boolean;
  autoDiscoveryIntervalHours?: number;
  autoDiscoveryCidrs?: string;
  autoImportDiscoveredHosts?: boolean;
  lastAutoDiscoveryAt?: string | null;
  lastAutoDiscoverySummary?: string | null;
  postPatchRebootMode?: 'Manual' | 'Auto Staggered' | 'Suppress';
  requireRestorePointBeforeOsPatch?: boolean;
  suspendBitlockerForFirmware?: boolean;
  requireRebootApproval?: boolean;
}

export interface PatchRepoHealth {
  configuredPath: string;
  resolvedPath: string;
  exists: boolean;
  writable: boolean;
  fileCount: number;
  totalBytes: number;
  freeBytes: number | null;
  error: string | null;
}

export interface PatchDownloadPreflight {
  configuredPath: string;
  resolvedPath: string;
  patchRepoMode: 'local' | 'shared';
  sharedPatchFolderPath: string;
  organizeByUpdateFolders: boolean;
  exists: boolean;
  writable: boolean;
  freeBytes: number | null;
  estimatedBytes: number;
  recommendedReserveBytes: number;
  requiredWithReserveBytes: number;
  requestedCount: number;
  pendingCount: number;
  alreadyStagedCount: number;
  skippedLinuxCount: number;
  unknownSizeCount: number;
  largePackageCount?: number;
  largePackageAlert?: string | null;
  unverifiedEstimateCount?: number;
  verificationWarning?: string | null;
  sizeVerifiedAt?: string | null;
  sufficientSpace: boolean;
  warning: string | null;
  items: Array<{
    updateId: string;
    externalId: string;
    title: string;
    estimatedBytes: number;
    targetFolder: string;
    status?: 'pending' | 'already-staged' | 'skipped-linux';
    sizeSource?: 'staged' | 'verified-http' | 'catalog' | 'wua-estimate' | 'unknown';
    isLargePackage?: boolean;
    suspiciousEstimate?: boolean;
    rawEstimatedBytes?: number | null;
  }>;
}

export interface AlertNotification {
  id: string;
  severity: 'Critical' | 'Warning' | 'Info';
  category: 'Deployment' | 'Vulnerability' | 'Connector' | 'Approval' | 'Exclusion' | 'Storage';
  title: string;
  detail: string;
  timestamp: string;
  targetView: string;
  targetId?: string;
  acknowledged: boolean;
  acknowledgedBy?: string;
  acknowledgedAt?: string;
}

export interface ComplianceTrendPoint {
  date: string;
  compliancePercent: number;
  compliantPairs: number;
  nonCompliantPairs: number;
  excludedPairs: number;
}

export interface DeploymentReadinessReport {
  updateId: string;
  targetAssetCount: number;
  eligibleAssetCount: number;
  blocked: boolean;
  pendingPrerequisites: string[];
  unsupportedUpgradePaths: string[];
  unreachableOrFailedAssets: Array<{ assetId: string; hostname: string; reason: string }>;
  rebootRequiredCount: number;
  missingBackupAssets: Array<{ assetId: string; hostname: string }>;
  missingStagedRepoArtifact?: string | null;
}

export interface DashboardSummary {
  totalAssets: number;
  reachableAssets: number;
  unreachableAssets: number;
  staleAssets: number;
  eolAssets: number;
  overallCompliancePercent: number;
  applicableNonExcludedPairs: number;
  compliantPairs: number;
  excludedPairs: number;
  unverifiedOrMissingPairs: number;
  missingCriticalCount: number;
  missingKevCount: number;
  failedDeployments: Deployment[];
  activeDeployments: Deployment[];
  pendingApprovalsCount: number;
  upcomingWindowsCount: number;
  complianceBySeverity: Array<{ label: string; compliant: number; nonCompliant: number; excluded: number; percent: number }>;
  complianceBySite: Array<{ label: string; compliant: number; total: number; percent: number }>;
  complianceByDepartment: Array<{ label: string; compliant: number; total: number; percent: number }>;
  complianceByAssetType: Array<{ label: string; compliant: number; total: number; percent: number }>;
  complianceByOs: Array<{ label: string; compliant: number; total: number; percent: number }>;
  oldestUnpatchedCritical: Array<{
    assetUpdateId: string;
    assetId: string;
    hostname: string;
    site: string;
    updateId: string;
    externalId: string;
    title: string;
    knownExploited: boolean;
    cvssScore: number;
    releaseDate: string;
    ageDays: number;
    status: AssetUpdateStatus;
  }>;
  trend30Days: ComplianceTrendPoint[];
}

export interface PatchPilotDatabase {
  users: UserAccount[];
  assets: Asset[];
  installedSoftware: InstalledSoftware[];
  updates: UpdateItem[];
  stagedPatches?: StagedPatchFile[];
  quarantinedPatches?: QuarantinedPatchFile[];
  assetUpdates: AssetUpdate[];
  maintenanceWindows: MaintenanceWindow[];
  deployments: Deployment[];
  deploymentTargets: DeploymentTarget[];
  approvals: ApprovalRequest[];
  exclusions: Exclusion[];
  connectors: Connector[];
  jobs: Job[];
  jobEvents: JobEvent[];
  configurationBackups: ConfigurationBackup[];
  auditLog: AuditEvent[];
  credentialRefs: CredentialRef[];
  savedFilters: SavedFilter[];
  settings: GovernanceSettings;
  trendHistory: ComplianceTrendPoint[];
  acknowledgedAlerts?: Record<string, { by: string; at: string }>;
  autoGroupRules?: AutoGroupRule[];
  lastAutoGroupUndo?: AutoGroupUndoSnapshot | null;
  discoveryProfiles?: DiscoveryProfile[];
  domainScanJobs?: DomainScanJobRecord[];
  uninstallJobs?: UninstallJob[];
  customUpdateSources?: import('../update-sources/index.ts').CustomUpdateSource[];
  wizardProgress?: SetupWizardProgress | null;
}

export type ActivityStatus = 'running' | 'completed' | 'warning' | 'failed';

export type ActivityKind =
  | 'manual-scan'
  | 'local-scan'
  | 'domain-scan'
  | 'feed-sync'
  | 'uninstall'
  | 'patch-collect'
  | 'rollback'
  | 'reboot'
  | 'deployment'
  | 'recovery'
  | 'restore-point'
  | 'backup';

export interface ActivityStep {
  id: string;
  label: string;
  command?: string | null;
  status: ActivityStatus;
  startedAt: string;
  finishedAt?: string | null;
  detail?: string | null;
}

export interface ActivityTask {
  id: string;
  kind: ActivityKind;
  title: string;
  targetLabel: string;
  status: ActivityStatus;
  startedAt: string;
  updatedAt: string;
  finishedAt?: string | null;
  currentStep: string;
  currentCommand?: string | null;
  completedCount?: number;
  totalCount?: number;
  summary?: string | null;
  stoppedByUser?: boolean;
  targetView?: string | null;
  steps: ActivityStep[];
}

export interface ActivitySnapshot {
  active: ActivityTask[];
  recent: ActivityTask[];
  serverTime: string;
}

export type BackupReason = 'manual' | 'scheduled' | 'pre-restore' | 'pre-clear';

export type BackupRestoreMode = 'full' | 'data-only';

export interface BackupManifestCounts {
  tenants: number;
  assets: number;
  software: number;
  updates: number;
  deployments: number;
  credentials: number;
  users: number;
  auditEvents: number;
  vaultEntries: number;
}

export interface BackupConfigSummary {
  enabled: boolean;
  intervalHours: number;
  retentionCount: number;
  externalDir: string;
  alertOnFailure: boolean;
  passphraseConfigured: boolean;
  passphraseSource: 'env' | 'saved' | 'none';
  localBackupDir: string;
  lastRunAt: string | null;
  lastStatus: 'ok' | 'warning' | 'failed' | null;
  lastError: string | null;
  lastBackupId: string | null;
  nextScheduledAt: string | null;
}

export interface BackupArchiveSummary {
  id: string;
  filename: string;
  reason: BackupReason;
  appVersion: string;
  createdAt: string;
  sizeBytes: number;
  includesKeys: boolean;
  payloadSha256: string;
  location: 'local' | 'external' | 'both';
  externalCopyVerified: boolean;
}

export interface BackupPreviewResult {
  valid: boolean;
  filename: string;
  appVersion: string;
  formatVersion: number;
  createdAt: string;
  reason: BackupReason;
  includesKeys: boolean;
  sqliteBytes: number;
  dbSha256: string;
  integrityOk: boolean;
  excludedPatchBinaries: number;
  counts: BackupManifestCounts;
}

export interface MissingPatchBinaryItem {
  id: string;
  filename: string;
  relativePath?: string;
  updateId?: string | null;
  sizeBytes: number;
  sha256?: string;
}

export interface MissingPatchBinaryReport {
  totalTracked: number;
  presentCount: number;
  missingCount: number;
  missingFiles: MissingPatchBinaryItem[];
}

export interface BackupRestoreResult {
  ok: boolean;
  mode: BackupRestoreMode;
  restoredAt: string;
  safetyBackupId: string | null;
  safetyBackupError: string | null;
  keysRestored: boolean;
  reauthRecommended: boolean;
  counts: BackupManifestCounts;
  missingPatches: MissingPatchBinaryReport;
}

