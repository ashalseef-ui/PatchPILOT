export type UserRole =
  | 'Administrator'
  | 'Operator'
  | 'Approver'
  | 'Auditor'
  | 'Read-only user';

export type AssetType =
  | 'Linux Server'
  | 'Windows Server'
  | 'Windows Desktop'
  | 'Windows Laptop'
  | 'macOS Laptop'
  | 'macOS Desktop'
  | 'Virtual Machine'
  | 'Mobile Device'
  | 'Network Switch'
  | 'Firewall'
  | 'Router'
  | 'Wireless AP'
  | 'Storage Array'
  | 'Hypervisor'
  | 'UPS'
  | 'Backup Appliance';

export type Criticality = 'Critical' | 'High' | 'Medium' | 'Low';
export type EnvironmentType = 'Production' | 'Staging' | 'Lab' | 'Corporate';

export type ConnectionMethod =
  | 'Local Host Agent'
  | 'AD / WinRM'
  | 'WMI / CIM'
  | 'SNMPv3'
  | 'SSH'
  | 'Vendor REST API'
  | 'Manual / CSV';

export type ConnectorHealth = 'Healthy' | 'Degraded' | 'Unreachable' | 'Stale';

export type SupportStatus =
  | 'Supported'
  | 'Extended Support'
  | 'End of Support Soon'
  | 'End of Life';

export type UpdateType =
  | 'OS Patch'
  | 'Application Update'
  | 'Driver'
  | 'Firmware'
  | 'Config Backup';

export type Severity = 'Critical' | 'Important' | 'Moderate' | 'Low';

export type AssetUpdateStatus =
  | 'Not assessed'
  | 'Not applicable'
  | 'Pending'
  | 'Approved'
  | 'Scheduled'
  | 'Downloading'
  | 'Installing'
  | 'Verification pending'
  | 'Compliant'
  | 'Failed'
  | 'Reboot required'
  | 'Rolled back'
  | 'Excluded';

export type RingName = 'Test' | 'Pilot' | 'Broad' | 'All';

export type DeploymentStatus =
  | 'Queued'
  | 'Running'
  | 'Paused'
  | 'Completed'
  | 'Partially Completed'
  | 'Failed'
  | 'Cancelled';

export type TargetStatus =
  | 'Queued'
  | 'Backing Up'
  | 'Downloading'
  | 'Installing'
  | 'Verifying'
  | 'Reboot Required'
  | 'Succeeded'
  | 'Failed'
  | 'Rolled Back'
  | 'Paused'
  | 'Cancelled'
  | 'Skipped';

export type ApprovalStatus = 'Pending' | 'Approved' | 'Rejected';

export interface UserAccount {
  id: string;
  tenantId?: string;
  name: string;
  email: string;
  role: UserRole;
  department: string;
  active: boolean;
  passwordSet?: boolean;
  lastLoginAt?: string | null;
}

export type SubscriptionStatus = 'Active' | 'Suspended';

export interface SsoConfig {
  enabled: boolean;
  provider: 'OIDC' | 'Azure AD / Entra ID' | 'Okta' | 'Google Workspace' | 'SAML (Planned)';
  issuerUrl: string;
  clientId: string;
  domainHint: string;
  enforceSso: boolean;
  defaultRole: UserRole;
  hasClientSecret?: boolean;
  lastTestedAt?: string | null;
  lastTestStatus?: string | null;
}

export interface TenantRecord {
  id: string;
  name: string;
  slug: string;
  subscriptionStatus: SubscriptionStatus;
  billingEmail: string;
  createdAt: string;
  updatedAt: string;
  ssoConfig: SsoConfig;
}

export interface TenantUsageSummary {
  subscriptionStatus: SubscriptionStatus;
  usedAssets: number;
  usedSeats: number;
  usedConnectors: number;
  storageBytes: number;
}

export interface StorageHealthInfo {
  mode: 'sharded-tenant-fs';
  lastPersistAt: string | null;
  lastPersistError: string | null;
  tenantBytes: number;
  vaultEntries: number;
  persistentKeysActive: boolean;
  envSecretsConfigured: {
    sessionSecret: boolean;
    connectorSecret: boolean;
    vaultKey: boolean;
    adminPasscode: boolean;
  };
}

export interface AuthStatusResponse {
  needsBootstrap: boolean;
  envAdminPasscodeSet: boolean;
  allowSelfSignup: boolean;
  tenantCount: number;
  authDisabled?: boolean;
  ssoHint?: { enabled: boolean; provider: string; domainHint: string } | null;
}

export interface PaginationMeta {
  page: number;
  pageSize: number;
  total: number;
  totalPages: number;
}

export interface AssetDiskVolume {
  mount: string;
  device: string;
  label?: string;
  filesystem: string;
  totalGb: number;
  usedGb: number;
  freeGb: number;
  usedPercent?: number;
}

export interface AssetPhysicalDisk {
  model: string;
  mediaType: string;
  busType: string;
  sizeGb: number;
  serialNumber: string | null;
  healthStatus: string | null;
  firmwareVersion?: string | null;
}

export interface AssetMemoryModule {
  slot: string;
  capacityGb: number;
  speedMhz: number | null;
  memoryType: string;
  manufacturer: string | null;
  partNumber: string | null;
  serialNumber: string | null;
}

export interface AssetGpuInfo {
  name: string;
  vendor: string | null;
  vramMb: number | null;
  driverVersion: string | null;
  driverDate: string | null;
}

export interface AssetBatteryInfo {
  chargePercent: number | null;
  status: string;
  designCapacityMwh?: number | null;
}

export interface AssetDriverInfo {
  deviceName: string;
  deviceClass?: string | null;
  provider?: string | null;
  driverVersion?: string | null;
  driverDate?: string | null;
  signer?: string | null;
  infName?: string | null;
  hardwareId?: string | null;
}

export interface AssetNetworkInterface {
  name: string;
  description?: string;
  ip: string;
  mac: string;
  family: string;
  internal: boolean;
  speedMbps?: number | null;
  status?: string;
  gateway?: string | null;
  dnsServers?: string[];
}

export interface AssetHardwareDetails {
  systemManufacturer?: string | null;
  systemModel?: string | null;
  systemFamily?: string | null;
  chassisType?: string | null;
  domainOrWorkgroup?: string | null;
  cpuModel: string;
  cpuManufacturer?: string | null;
  cpuSocket?: string | null;
  cpuCores: number;
  cpuThreads: number;
  cpuSpeedMhz: number;
  cpuMaxClockMhz?: number | null;
  architecture: string;
  ramTotalMb: number;
  ramTotalGb: number;
  ramAvailableGb?: number | null;
  ramModules?: AssetMemoryModule[];
  physicalDisks?: AssetPhysicalDisk[];
  disks: AssetDiskVolume[];
  gpus?: AssetGpuInfo[];
  drivers?: AssetDriverInfo[];
  battery?: AssetBatteryInfo | null;
  networkInterfaces: AssetNetworkInterface[];
  biosVendor: string | null;
  biosVersion: string | null;
  biosReleaseDate: string | null;
  boardManufacturer: string | null;
  boardProduct: string | null;
  boardSerial?: string | null;
  systemUuid: string | null;
  osName: string;
  osVersion: string;
  osBuild: string | null;
  osDisplayVersion?: string | null;
  osInstallDate?: string | null;
  kernelVersion: string;
  uptimeHours: number;
  platform: string;
  virtualization: string | null;
  collectedAt: string;
  collectionSources: string[];
  warnings?: string[];
}

export type SoftwareSourceCategory = 'Registry' | 'On-Device' | 'Package Manager' | 'Runtime';

export interface AssetAdMetadata {
  distinguishedName?: string | null;
  ouPath?: string | null;
  domain?: string | null;
  site?: string | null;
  department?: string | null;
  description?: string | null;
  managedBy?: string | null;
  securityGroups?: string[];
  lastLogon?: string | null;
}

export type PendingUpdateCategory = 'OS Patch' | 'Driver' | 'Software' | 'Firmware';

export interface AssetPendingUpdate {
  id: string;
  category: PendingUpdateCategory;
  title: string;
  currentVersion?: string | null;
  availableVersion?: string | null;
  kbId?: string | null;
  severity?: string | null;
  source: 'Windows Update' | 'WinGet' | 'Catalog';
  rebootRequired?: boolean;
}

export interface Asset {
  id: string;
  hostname: string;
  ipAddresses: string[];
  macAddress: string;
  serialNumber: string;
  assetType: AssetType;
  manufacturer: string;
  model: string;
  osOrFirmwareVersion: string;
  site: string;
  department: string;
  owner: string;
  environment: EnvironmentType;
  criticality: Criticality;
  ringId: string;
  maintenanceGroup: string;
  groupTag?: string;
  subGroupTag?: string;
  adMetadata?: AssetAdMetadata | null;
  tags?: string[];
  internetFacing?: boolean;
  hardware?: AssetHardwareDetails | null;
  pendingUpdates?: AssetPendingUpdate[];
  pendingUpdatesScannedAt?: string | null;
  pendingUpdatesNote?: string | null;
  lastDiscoveryAt: string | null;
  lastCheckInAt: string | null;
  lastScanAt: string | null;
  lastSuccessfulUpdateAt: string | null;
  connectionMethod: ConnectionMethod;
  connectorId: string;
  connectorHealth: ConnectorHealth;
  discoveryError: string | null;
  supportStatus: SupportStatus;
  eolDate: string | null;
  credentialRefId: string | null;
}

export interface InstalledSoftware {
  id: string;
  assetId: string;
  name: string;
  vendor: string;
  version: string;
  installDate: string;
  source: string;
  sourceCategory?: SoftwareSourceCategory;
  architecture?: string;
  installPath?: string;
  sizeMb?: number;
}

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
  jobType: 'Discovery' | 'Assessment' | 'Backup' | 'Deployment' | 'Verification' | 'Uninstall';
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
  readOnlyMode: boolean;
  manualScanOnly: boolean;
  auditRetentionDays?: number;
  riskSlaDays?: RiskSlaTargets;
  autoSyncFeedsHours?: number;
  lastFeedSyncAt?: string | null;
  autoDiscoveryIntervalHours?: number;
  autoDiscoveryCidrs?: string;
  autoImportDiscoveredHosts?: boolean;
  lastAutoDiscoveryAt?: string | null;
  lastAutoDiscoverySummary?: string | null;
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

export interface AlertNotification {
  id: string;
  severity: 'Critical' | 'Warning' | 'Info';
  category: 'Deployment' | 'Vulnerability' | 'Connector' | 'Approval' | 'Exclusion';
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

export interface PromotionGateReport {
  updateId: string;
  fromRingId: string;
  toRingId: string;
  targetAssetCount: number;
  eligibleAssetCount: number;
  blocked: boolean;
  pendingPrerequisites: string[];
  unsupportedUpgradePaths: string[];
  unreachableOrFailedAssets: Array<{ assetId: string; hostname: string; reason: string }>;
  rebootRequiredCount: number;
  missingBackupAssets: Array<{ assetId: string; hostname: string }>;
  previousRingFailures: Array<{ assetId: string; hostname: string; status: AssetUpdateStatus }>;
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
  assetUpdates: AssetUpdate[];
  rings: DeploymentRing[];
  ringMembers: RingMember[];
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

export type DomainScanMode = 'ad' | 'subnet' | 'both';

export interface DomainContextInfo {
  platform: string;
  hostname: string;
  domainOrWorkgroup: string;
  isDomainJoined: boolean;
  adAvailable: boolean;
  suggestedCidrs: string[];
  detectedAt: string;
}

export interface DomainDiscoveredHost {
  id: string;
  hostname: string;
  fqdn: string | null;
  ip: string | null;
  osHint: string;
  osVersion: string | null;
  suggestedAssetType: AssetType;
  ouGroup: string;
  subGroup?: string;
  ouPath?: string | null;
  distinguishedName: string | null;
  domain: string | null;
  adSite?: string | null;
  adDepartment?: string | null;
  adDescription?: string | null;
  adManagedBy?: string | null;
  adGroups?: string[];
  lastLogon: string | null;
  openPorts: number[];
  reachable: boolean;
  portProbed?: boolean;
  source: 'AD Directory' | 'LAN Subnet Probe' | 'AD + LAN Probe';
  alreadyInInventory: boolean;
  existingAssetId: string | null;
}

export interface DomainScanRequest {
  mode: DomainScanMode;
  domain?: string;
  ouFilter?: string;
  cidr?: string;
  maxHosts?: number | null;
  probePorts?: boolean;
  ports?: number[];
  timeoutMs?: number;
  concurrency?: number;
  delayMs?: number;
  portProbeMode?: 'parallel' | 'sequential';
  includeDisabled?: boolean;
  adCredentialRefId?: string | null;
}

export interface DomainScanResult {
  mode: DomainScanMode;
  domainQueried: string | null;
  cidrScanned: string | null;
  hosts: DomainDiscoveredHost[];
  totalFound: number;
  reachableCount: number;
  newCount: number;
  existingCount: number;
  durationMs: number;
  warnings: string[];
  scannedAt: string;
  totalTargetsChecked?: number;
  aborted?: boolean;
  portProbingEnabled?: boolean;
}

export interface AutoGroupRule {
  id: string;
  name: string;
  field:
    | 'hostname'
    | 'ip'
    | 'os'
    | 'vendor'
    | 'domain'
    | 'assetType'
    | 'site'
    | 'department'
    | 'criticality'
    | 'environment';
  op: 'startsWith' | 'endsWith' | 'contains' | 'equals' | 'cidrPrefix';
  pattern: string;
  targetGroup: string; // Supports hierarchical paths like "HQ / Workstations"
  addTag?: string;
  enabled: boolean;
  createdAt: string;
}

export interface AutoGroupUndoSnapshot {
  id: string;
  createdAt: string;
  strategyLabel: string;
  entries: Array<{ assetId: string; hostname: string; previousGroupTag: string }>;
}

export interface DiscoveryProfile {
  id: string;
  name: string;
  request: DomainScanRequest;
  createdAt: string;
  lastRunAt?: string | null;
}

export interface DomainScanProgress {
  checked: number;
  total: number;
  found: number;
  phase: 'ad' | 'subnet';
}

export interface DomainScanJobRecord {
  id: string;
  status: 'Running' | 'Completed' | 'Cancelled' | 'Failed';
  startedAt: string;
  completedAt: string | null;
  label: string;
  request: DomainScanRequest;
  totalFound: number;
  reachableCount: number;
  newCount: number;
  existingCount: number;
  durationMs: number;
  warnings: string[];
  error?: string | null;
  progress?: DomainScanProgress | null;
  result: DomainScanResult | null;
}

export type ActivityStatus = 'running' | 'completed' | 'warning' | 'failed';

export type ActivityKind = 'manual-scan' | 'local-scan' | 'domain-scan' | 'uninstall';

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
  steps: ActivityStep[];
}

export interface ActivitySnapshot {
  active: ActivityTask[];
  recent: ActivityTask[];
  serverTime: string;
}



