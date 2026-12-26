import type {
  CustomUpdateSource,
  UpdateSourceCategoryMeta,
  UpdateSourceCheckResult,
  UpdateSourceEntry,
} from '../shared/update-sources/index.ts';
import type {
  ActivitySnapshot,
  AlertNotification,
  ApprovalRequest,
  Asset,
  AssetUpdate,
  AssetType,
  AuditChainIntegrityReport,
  AuditEvent,
  AuthStatusResponse,
  AutoGroupRule,
  AutoGroupUndoSnapshot,
  BackupArchiveSummary,
  BackupConfigSummary,
  BackupPreviewResult,
  BackupRestoreMode,
  BackupRestoreResult,
  ComplianceTrendPoint,
  ConfigurationBackup,
  Connector,
  CredentialRef,
  DashboardSummary,
  Deployment,
  DeploymentReadinessReport,
  DeploymentTarget,
  DiscoveryProfile,
  DomainContextInfo,
  DomainDiscoveredHost,
  DomainScanJobRecord,
  DomainScanRequest,
  DomainScanResult,
  Exclusion,
  GovernanceSettings,
  InstalledSoftware,
  Job,
  JobEvent,
  MaintenanceWindow,
  MissingPatchBinaryReport,
  PaginationMeta,
  PatchDownloadPreflight,
  PatchRepoHealth,
  PreInstallSafetyCheck,
  PrivilegeEscalationMethod,
  QuarantinedPatchFile,
  RebootOrchestrationSummary,
  RemotePcLogFolderInfo,
  SavedFilter,
  ScanScope,
  SetupWizardProgress,
  SnmpV3Config,
  SoftwareSourceCategory,
  StagedPatchFile,
  StorageHealthInfo,
  SystemActivityLogEntry,
  TenantRecord,
  UninstallJob,
  UpdateItem,
  UserAccount,
} from '../shared/types/index.ts';
import type { VaultedSecretPayload } from '../shared/credentials.ts';
import type { RankedVulnerabilityRow, RiskPrioritizationSummary } from '../shared/risk.ts';

interface RequiredPatchManifestRow {
  updateId: string;
  externalId: string;
  title: string;
  updateType?: UpdateItem['updateType'];
  vendor: string;
  severity: UpdateItem['severity'];
  knownExploited: boolean;
  affectedAssets: number;
  recommendedFolder?: string;
  downloadUrl?: string | null;
  expectedSha256?: string | null;
  sourceUpdateId?: string | null;
  revisionNumber?: number | null;
  estimatedSizeBytes?: number;
  stagedFile: StagedPatchFile | null;
}

export interface WorkspacePayload {
  summary: DashboardSummary;
  tenant: TenantRecord;
  storageHealth: StorageHealthInfo;
  users: UserAccount[];
  assets: Asset[];
  installedSoftware: InstalledSoftware[];
  softwareCountsByAsset: Record<string, number>;
  totalSoftwareCount: number;
  updates: UpdateItem[];
  stagedPatches: StagedPatchFile[];
  requiredPatchManifest: RequiredPatchManifestRow[];
  resolvedPatchRepoPath: string;
  patchRepoHealth?: PatchRepoHealth;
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
  totalAuditCount: number;
  credentialRefs: CredentialRef[];
  savedFilters: SavedFilter[];
  settings: GovernanceSettings;
  alerts: AlertNotification[];
  autoGroupRules?: AutoGroupRule[];
  lastAutoGroupUndo?: AutoGroupUndoSnapshot | null;
  discoveryProfiles?: DiscoveryProfile[];
  domainScanJobSummaries?: Array<Omit<DomainScanJobRecord, 'result'>>;
  uninstallJobs?: UninstallJob[];
  quarantinedPatches?: QuarantinedPatchFile[];
  wizardProgress?: SetupWizardProgress | null;
  customUpdateSources?: CustomUpdateSource[];
  currentUser: UserAccount;
}

// Held strictly in JS memory — never stored in localStorage/sessionStorage.
let memoryBearerToken: string | null = null;
let onUnauthorizedHandler: (() => void) | null = null;

export function setMemorySessionToken(token: string | null): void {
  memoryBearerToken = token;
}

export function setOnUnauthorized(handler: (() => void) | null): void {
  onUnauthorizedHandler = handler;
}

async function apiFetch<T>(url: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (!headers.has('Content-Type') && options.body) headers.set('Content-Type', 'application/json');
  if (memoryBearerToken) headers.set('Authorization', `Bearer ${memoryBearerToken}`);
  const res = await fetch(url, { ...options, headers });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && memoryBearerToken && !url.startsWith('/api/auth/login')) {
    memoryBearerToken = null;
    onUnauthorizedHandler?.();
  }
  if (!res.ok) throw new Error((data as { error?: string }).error || `Request failed (${res.status})`);
  return data as T;
}

const sendJson = <T>(method: 'POST' | 'PUT' | 'PATCH' | 'DELETE', url: string, body?: unknown, signal?: AbortSignal) =>
  apiFetch<T>(url, { method, ...(body !== undefined ? { body: JSON.stringify(body) } : {}), ...(signal ? { signal } : {}) });

const toQuery = (params: Record<string, string | number>) =>
  new URLSearchParams(Object.entries(params).map(([k, v]) => [k, String(v)])).toString();

async function fetchAuthBlob(url: string, fallbackError: string): Promise<{ res: Response; blob: Blob }> {
  const headers = new Headers();
  if (memoryBearerToken) headers.set('Authorization', `Bearer ${memoryBearerToken}`);
  const res = await fetch(url, { headers });
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    throw new Error((data as { error?: string }).error || `${fallbackError} (${res.status})`);
  }
  return { res, blob: await res.blob() };
}

export const api = {
  getAuthStatus: () => apiFetch<AuthStatusResponse>('/api/auth/status'),
  bootstrapAdmin: (payload: { orgName: string; name: string; email: string; password: string }) =>
    sendJson<{ token: string; user: UserAccount; tenant: TenantRecord }>('POST', '/api/auth/bootstrap', payload),
  signupTenant: (payload: { orgName: string; name: string; email: string; password: string }) =>
    sendJson<{ token: string; user: UserAccount; tenant: TenantRecord }>('POST', '/api/auth/signup-tenant', payload),
  login: (email: string, password: string) =>
    sendJson<{ token: string; user: UserAccount; tenant: TenantRecord }>('POST', '/api/auth/login', { email, password }),
  logout: () => sendJson<{ ok: boolean }>('POST', '/api/auth/logout'),
  changePassword: (currentPassword: string, newPassword: string) =>
    sendJson<{ ok: boolean; token: string }>('POST', '/api/auth/change-password', { currentPassword, newPassword }),
  requestPasswordReset: (email: string) =>
    sendJson<{ ok: boolean; message: string }>('POST', '/api/auth/request-reset', { email }),
  resetPassword: (payload: { email: string; resetToken: string; newPassword: string }) =>
    sendJson<{ ok: boolean }>('POST', '/api/auth/reset-password', payload),

  getWorkspace: (opts?: { lite?: boolean; auditLimit?: number }) => {
    const qs = toQuery({
      ...(opts?.lite ? { lite: 'true' } : {}),
      ...(opts?.auditLimit ? { auditLimit: opts.auditLimit } : {}),
    });
    return apiFetch<WorkspacePayload>(`/api/workspace${qs ? `?${qs}` : ''}`);
  },
  getAssetsPage: (params: Record<string, string | number>) =>
    apiFetch<{ items: Asset[]; pagination: PaginationMeta; softwareCountsByAsset: Record<string, number> }>(`/api/assets?${toQuery(params)}`),
  getAuditPage: (params: Record<string, string | number>) =>
    apiFetch<{ items: AuditEvent[]; pagination: PaginationMeta; integrity?: AuditChainIntegrityReport }>(
      `/api/logs-audit/events?${toQuery(params)}`
    ),
  verifyAuditIntegrity: (recordAudit = false) =>
    apiFetch<AuditChainIntegrityReport>(`/api/logs-audit/verify${recordAudit ? '?record=1' : ''}`),
  getSystemLogs: (params: Record<string, string | number>) =>
    apiFetch<{ items: SystemActivityLogEntry[]; pagination: PaginationMeta }>(
      `/api/logs-audit/system-logs?${toQuery(params)}`
    ),
  listRemotePcLogs: () =>
    apiFetch<{ folders: RemotePcLogFolderInfo[] }>('/api/logs-audit/remote-pc'),
  readRemotePcLogFile: (folder: string, file: string) =>
    apiFetch<{
      folderName: string;
      filename: string;
      content: string;
      sizeBytes: number;
      truncated: boolean;
      updatedAt: string;
    }>(`/api/logs-audit/remote-pc/file?${toQuery({ folder, file })}`),
  downloadRemotePcLogFile: async (
    folder: string,
    file: string
  ): Promise<{ blob: Blob; filename: string }> => {
    const { blob } = await fetchAuthBlob(
      `/api/logs-audit/remote-pc/file?${toQuery({ folder, file, download: '1' })}`,
      'Remote PC log download failed'
    );
    return { blob, filename: `${folder}-${file}` };
  },
  getStorageHealth: () => apiFetch<StorageHealthInfo>('/api/storage/health'),

  discoverLocalHost: () =>
    sendJson<{ asset: Asset; softwareCount: number; created: boolean; matchedPairs: number; stopped?: boolean }>('POST', '/api/assets/discover-local'),
  discoverAssets: (
    assetIds?: string[],
    credentialRefId?: string | null,
    domainCreds?: { username: string; password: string } | null,
    scanScope?: ScanScope
  ) =>
    sendJson<{
      discoveredCount: number;
      unreachableCount: number;
      queuedConnectorCount?: number;
      credentialedCount?: number;
      authFailedCount?: number;
      inventoryWarningCount?: number;
      lastInventoryWarning?: string | null;
      lastError?: string | null;
      softwareItemsCollected?: number;
      stopped?: boolean;
      matchedPairs: number;
      timestamp: string;
    }>('POST', '/api/assets/discover', {
      assetIds,
      ...(credentialRefId ? { credentialRefId } : {}),
      ...(domainCreds?.username.trim() || domainCreds?.password
        ? { domainUsername: domainCreds.username.trim(), domainPassword: domainCreds.password }
        : {}),
      scanScope: scanScope || 'all',
    }),
  getDomainInfo: () => apiFetch<DomainContextInfo>('/api/assets/domain-info'),
  runDomainScan: (payload: DomainScanRequest & { bindUsername?: string; bindPassword?: string }, signal?: AbortSignal) =>
    sendJson<DomainScanResult>('POST', '/api/assets/domain-scan', payload, signal),
  importDomainHosts: (payload: {
    hosts: DomainDiscoveredHost[];
    defaultSite?: string;
    defaultDepartment?: string;
    credentialRefId?: string | null;
    autoScanNewHosts?: boolean;
  }) =>
    sendJson<{
      createdCount: number;
      updatedCount: number;
      newAssetIds?: string[];
      assignedCredentialId?: string | null;
      autoScanStarted?: boolean;
    }>('POST', '/api/assets/domain-import', payload),
  runAutoDiscovery: (payload?: {
    cidrOverride?: string;
    autoEnroll?: boolean;
    credentialRefId?: string | null;
    autoScanNewHosts?: boolean;
  }) =>
    sendJson<{
      result: {
        cidrsScanned: string[];
        totalFound: number;
        reachableCount: number;
        enrolledCount: number;
        updatedExistingCount: number;
        newAssetIds?: string[];
        assignedCredentialId?: string | null;
        inventoryScannedCount?: number;
        softwareItemsCollected?: number;
        inventoryWarningCount?: number;
        stopped?: boolean;
        warnings: string[];
        summary: string;
      };
      settings: GovernanceSettings;
    }>('POST', '/api/assets/auto-discovery/run', payload || {}),
  createAsset: (payload: Partial<Asset>) => sendJson<{ asset: Asset }>('POST', '/api/assets', payload),
  importAssetsCsv: (rows: Array<{ hostname: string; ip: string; assetType: Asset['assetType']; site?: string; department?: string; osOrFirmwareVersion?: string; model?: string }>) =>
    sendJson<{ importedCount: number }>('POST', '/api/assets/import-csv', { rows }),
  updateAssetMetadata: (
    id: string,
    patch: Partial<
      Pick<
        Asset,
        'groupTag' | 'subGroupTag' | 'tags' | 'internetFacing' | 'site' | 'department' | 'owner' | 'environment' | 'criticality' | 'maintenanceGroup' | 'assetType' | 'credentialRefId' | 'warrantyEndDate' | 'purchaseDate' | 'eolDate'
      >
    >
  ) => sendJson<{ asset: Asset }>('PATCH', `/api/assets/${id}`, patch),
  createAssetRestorePoint: (
    id: string,
    payload?: {
      suspendBitlocker?: boolean;
      credentialRefId?: string;
      domainUsername?: string;
      domainPassword?: string;
    }
  ) =>
    sendJson<{ safetyCheck: PreInstallSafetyCheck }>(
      'POST',
      `/api/assets/${encodeURIComponent(id)}/restore-point`,
      payload ?? {}
    ),
  bulkUpdateAssets: (payload: {
    assetIds: string[];
    groupTag?: string;
    subGroupTag?: string;
    site?: string;
    department?: string;
    environment?: Asset['environment'];
    criticality?: Asset['criticality'];
    addTag?: string;
    credentialRefId?: string | null;
  }) => sendJson<{ updatedCount: number; skippedCount?: number; missingAssetIds?: string[] }>('POST', '/api/assets/bulk-update', payload),
  bulkDeleteAssets: (assetIds: string[]) =>
    sendJson<{ deletedCount: number; skippedCount?: number; missingAssetIds?: string[] }>('POST', '/api/assets/bulk-delete', { assetIds }),
  wakeOnLAN: (assetIds?: string[], macAddresses?: string[]) =>
    sendJson<{ successCount: number; totalCount: number; results: Array<{ mac: string; success: boolean; error?: string }> }>('POST', '/api/assets/wake-on-lan', { assetIds, macAddresses }),
  autoGroupAssets: (payload: { assignments: Array<{ assetId: string; groupTag: string; addTag?: string }>; strategyLabel?: string }) =>
    sendJson<{
      updatedCount: number;
      groupCount: number;
      skippedCount: number;
      conflictCount: number;
      skipped: Array<{ index: number; assetId: string; reason: 'invalid_asset_id' | 'missing_asset' | 'blank_group' | 'duplicate_asset' }>;
      conflicts: Array<{ assetId: string; hostname: string; firstGroup: string; conflictingGroup: string }>;
      undoAvailable: boolean;
    }>('POST', '/api/assets/auto-group', payload),

  syncLiveFeeds: () =>
    sendJson<{
      importedCount: number;
      kevFetched: number;
      msrcFetched: number;
      ransomwareLinkedCount: number;
      epssEnrichedCount: number;
      matchedPairs: number;
      stopped?: boolean;
      stale?: boolean;
      lastGoodFeedSyncAt?: string | null;
      lastFeedSyncError?: string | null;
      errors: string[];
    }>('POST', '/api/updates/sync-feeds'),
  getRiskPrioritization: () => apiFetch<{ rows: RankedVulnerabilityRow[]; summary: RiskPrioritizationSummary }>('/api/risk/prioritization'),
  importUpdateMetadata: (payload: Partial<UpdateItem>) => sendJson<{ update: UpdateItem }>('POST', '/api/updates/import', payload),

  getUpdateSources: () =>
    apiFetch<{
      categories: UpdateSourceCategoryMeta[];
      sources: UpdateSourceEntry[];
      customSources: CustomUpdateSource[];
      feedUrls: Record<string, string>;
      lastFeedSyncAt: string | null;
    }>('/api/update-sources'),
  checkUpdateSources: (sourceIds?: string[]) =>
    sendJson<{ checkedAt: string; results: UpdateSourceCheckResult[] }>('POST', '/api/update-sources/check', {
      ...(sourceIds?.length ? { sourceIds } : {}),
    }),
  createCustomUpdateSource: (payload: {
    label: string;
    category: CustomUpdateSource['category'];
    hostPattern?: string;
    url?: string;
    protocol?: CustomUpdateSource['protocol'];
    description?: string;
    allowBinaryDownload?: boolean;
  }) => sendJson<CustomUpdateSource>('POST', '/api/update-sources/custom', payload),
  updateCustomUpdateSource: (id: string, payload: Partial<CustomUpdateSource>) =>
    sendJson<CustomUpdateSource>('PATCH', `/api/update-sources/custom/${encodeURIComponent(id)}`, payload),
  deleteCustomUpdateSource: (id: string) =>
    sendJson<{ ok: boolean; id: string }>('DELETE', `/api/update-sources/custom/${encodeURIComponent(id)}`),

  getPatchRepoStatus: () =>
    apiFetch<{
      patchRepoHealth: PatchRepoHealth;
      localPatchRepoPath: string;
      patchRepoMode: 'local' | 'shared';
      sharedPatchFolderPath: string;
      organizeByUpdateFolders: boolean;
      preferLocalPatchRepo: boolean;
      requireCentralRepoOnly: boolean;
      requireStagedPackageChecksum: boolean;
      stagedPatches: StagedPatchFile[];
      requiredPatchManifest: RequiredPatchManifestRow[];
    }>('/api/patch-repo/status'),
  updatePatchRepoConfig: (payload: {
    localPatchRepoPath?: string;
    patchRepoMode?: 'local' | 'shared';
    sharedPatchFolderPath?: string;
    organizeByUpdateFolders?: boolean;
    preferLocalPatchRepo?: boolean;
    requireCentralRepoOnly?: boolean;
    requireStagedPackageChecksum?: boolean;
    requireAuthenticodeSignature?: boolean;
  }) =>
    sendJson<{
      resolvedPatchRepoPath: string;
      patchRepoHealth: PatchRepoHealth;
      scannedCount: number;
      matchedCount: number;
      settings: GovernanceSettings;
      stagedPatches: StagedPatchFile[];
      requiredPatchManifest: RequiredPatchManifestRow[];
    }>('PUT', '/api/patch-repo/config', payload),
  scanPatchRepo: () => sendJson<{ repoPath: string; scannedCount: number; matchedCount: number; stagedPatches: StagedPatchFile[] }>('POST', '/api/patch-repo/scan'),
  preflightPatchDownload: (payload: {
    updateIds?: string[];
    url?: string;
    updateId?: string | null;
    filename?: string;
    expectedSizeBytes?: number;
  }) => sendJson<PatchDownloadPreflight>('POST', '/api/patch-repo/preflight', payload),
  collectRequiredPatches: (updateIds?: string[], categoryLabel?: string) =>
    sendJson<{
      repoPath: string;
      requiredCount: number;
      alreadyStagedCount: number;
      downloadedCount: number;
      createdFoldersCount: number;
      skippedLinuxCount?: number;
      skippedLinuxIds?: string[];
      quarantinedIds?: string[];
      downloadFailedIds?: string[];
      folderPaths: string[];
      awaitingManualIds: string[];
      stopped?: boolean;
      activityId?: string;
      notes: string[];
    }>('POST', '/api/patch-repo/collect', { updateIds, categoryLabel }),
  saveUpdateDownloadUrl: (updateId: string, payload: { downloadUrl?: string | null; expectedSha256?: string | null }) =>
    sendJson<{ update: UpdateItem }>('PUT', `/api/updates/${encodeURIComponent(updateId)}/download-url`, payload),
  stagePatchFile: (payload: { filename: string; contentBase64: string; updateId?: string | null; expectedSha256?: string }) =>
    sendJson<{ staged: StagedPatchFile }>('POST', '/api/patch-repo/stage-file', payload),
  collectPatchFromUrl: (payload: { url: string; updateId?: string | null; filename?: string; expectedSha256?: string }) =>
    sendJson<{ staged: StagedPatchFile }>('POST', '/api/patch-repo/collect-url', payload),
  deleteStagedPatch: (id: string) => sendJson<{ ok: boolean }>('DELETE', `/api/patch-repo/${id}`),
  deleteQuarantinedPatch: (id: string) =>
    sendJson<{ ok: boolean; removed: QuarantinedPatchFile }>('DELETE', `/api/patch-repo/quarantine/${encodeURIComponent(id)}`),

  createExclusion: (payload: { assetId: string; updateId: string; reason: string; owner: string; expiresAt: string }) =>
    sendJson<{ exclusion: Exclusion; autoApproved?: boolean }>('POST', '/api/exclusions', payload),
  approveExclusion: (id: string) =>
    sendJson<{ exclusion: Exclusion; assetUpdate?: AssetUpdate }>('POST', `/api/exclusions/${encodeURIComponent(id)}/approve`),
  rejectExclusion: (id: string, reason?: string) =>
    sendJson<{ exclusion: Exclusion }>('POST', `/api/exclusions/${encodeURIComponent(id)}/reject`, { reason }),
  revokeExclusion: (id: string) => sendJson<{ exclusion: Exclusion }>('POST', `/api/exclusions/${id}/revoke`),
  checkDeploymentReadiness: (updateId: string, assetIds?: string[]) =>
    apiFetch<DeploymentReadinessReport>(
      `/api/deployments/readiness-check?${toQuery({
        updateId,
        ...(assetIds?.length ? { assetIds: assetIds.join(',') } : {}),
      })}`
    ),
  captureBackups: (assetIds: string[]) => sendJson<{ created: ConfigurationBackup[]; errors: string[] }>('POST', '/api/backups/capture', { assetIds }),

  createDeployment: (payload: { name?: string; updateId: string; targetAssetIds?: string[]; rollbackPlan?: string }) =>
    sendJson<{ deployment: Deployment; approval: ApprovalRequest }>('POST', '/api/deployments', payload),
  executeDeployment: (
    id: string,
    payload?: {
      credentialRefId?: string;
      domainUsername?: string;
      domainPassword?: string;
      targetAssetIds?: string[];
    }
  ) =>
    sendJson<{
      deployment: Deployment;
      pausedDueToThreshold: boolean;
      executionSummary?: Deployment['executionSummary'];
    }>(
      'POST',
      `/api/deployments/${id}/execute`,
      payload &&
        (payload.credentialRefId ||
          payload.domainUsername ||
          payload.domainPassword ||
          payload.targetAssetIds?.length)
        ? payload
        : undefined
    ),
  preflightDeploymentTargets: (id: string) =>
    sendJson<{
      deploymentId: string;
      requiresCredentialReentry: boolean;
      targets: Array<{
        assetId: string;
        hostname: string;
        state: 'online' | 'offline' | 'unsupported';
        reason: string | null;
        macAddress: string | null;
        canWol: boolean;
      }>;
    }>('POST', `/api/deployments/${encodeURIComponent(id)}/preflight-targets`),
  wakeDeploymentTargets: (id: string, assetIds?: string[]) =>
    sendJson<{
      ok: boolean;
      timeoutMs: number;
      results: Array<{ assetId: string; hostname: string; mac: string; success: boolean; error?: string; deadlineAt: string }>;
    }>('POST', `/api/deployments/${encodeURIComponent(id)}/wol`, { assetIds }),
  cancelDeploymentConfirm: (id: string, stage?: string) =>
    sendJson<{ ok: boolean }>('POST', `/api/deployments/${encodeURIComponent(id)}/cancel-confirm`, { stage }),
  retrySaveDeployment: (id: string) =>
    sendJson<{ ok: boolean; deployment: Deployment }>('POST', `/api/deployments/${encodeURIComponent(id)}/retry-save`),
  cancelDeployment: (id: string) => sendJson<{ deployment: Deployment }>('POST', `/api/deployments/${id}/cancel`),
  verifyRebootedDeployment: (
    id: string,
    creds?: { credentialRefId?: string; domainUsername?: string; domainPassword?: string }
  ) =>
    sendJson<{ deployment: Deployment; verifiedCount: number }>(
      'POST',
      `/api/deployments/${id}/reboot-verify`,
      creds && (creds.credentialRefId || creds.domainUsername || creds.domainPassword) ? creds : undefined
    ),
  orchestrateDeploymentReboots: (
    id: string,
    payload: {
      strategy: 'Staggered' | 'Immediate' | 'VerifyOnly';
      delaySeconds?: number;
      batchSize?: number;
      targetAssetIds?: string[];
      overrideSuppress?: boolean;
      approvedReboot?: boolean;
      credentialRefId?: string;
      domainUsername?: string;
      domainPassword?: string;
    }
  ) =>
    sendJson<{
      deployment: Deployment;
      summary: RebootOrchestrationSummary;
    }>('POST', `/api/deployments/${encodeURIComponent(id)}/reboot-orchestrate`, payload),
  rollbackDeployment: (
    id: string,
    payload?: {
      reason?: string;
      targetAssetIds?: string[];
      recordOnly?: boolean;
      credentialRefId?: string;
      domainUsername?: string;
      domainPassword?: string;
    }
  ) =>
    sendJson<{
      deployment: Deployment;
      rolledBackCount: number;
      queuedCount: number;
      rebootRequiredCount: number;
      failedCount: number;
      rollbackSummary: Deployment['rollbackSummary'];
    }>('POST', `/api/deployments/${encodeURIComponent(id)}/rollback`, payload ?? {}),

  getUninstallJob: (id: string) =>
    apiFetch<{ uninstallJob: UninstallJob }>(`/api/uninstalls/${encodeURIComponent(id)}`),
  createUninstallJob: (payload: {
    packageName: string;
    targetAssetIds: string[];
    sourceCategory?: SoftwareSourceCategory;
    maintenanceWindowId?: string | null;
    outsideWindowOverride?: boolean;
    overrideReason?: string;
    reason: string;
    executeNow?: boolean;
    asyncExecution?: boolean;
    credentialRefId?: string | null;
    domainUsername?: string;
    domainPassword?: string;
  }) => sendJson<{ uninstallJob: UninstallJob; inProgress?: boolean }>('POST', '/api/uninstalls', payload),
  approveUninstallJob: (id: string, executeIfReady = true, asyncExecution = false) =>
    sendJson<{ uninstallJob: UninstallJob; inProgress?: boolean }>('POST', `/api/uninstalls/${id}/approve`, { executeIfReady, asyncExecution }),
  executeUninstallJob: (id: string, domainCreds?: { username: string; password: string } | null, asyncExecution = false) =>
    sendJson<{ uninstallJob: UninstallJob; inProgress?: boolean }>(
      'POST',
      `/api/uninstalls/${id}/execute`,
      domainCreds?.username.trim() || domainCreds?.password
        ? { domainUsername: domainCreds.username.trim(), domainPassword: domainCreds.password, asyncExecution }
        : { asyncExecution }
    ),
  cancelUninstallJob: (id: string) => sendJson<{ uninstallJob: UninstallJob }>('POST', `/api/uninstalls/${id}/cancel`),

  acknowledgeAlert: (id: string) => sendJson<{ ok: boolean; alerts: AlertNotification[] }>('POST', `/api/alerts/${id}/acknowledge`),
  exportReportCsv: (reportType: string, filters: Record<string, string>) =>
    sendJson<{ filename: string; csv: string; rowCount: number }>('POST', '/api/reports/export-csv', { reportType, filters }),

  registerConnector: (payload: { name: string; site: string; hostname?: string }) =>
    sendJson<{ connector: Connector; token: string; payloadSigningKey?: string; expiresAt: string }>('POST', '/api/connectors', payload),
  rotateConnectorToken: (connectorId: string) =>
    sendJson<{ connectorId: string; token: string; payloadSigningKey?: string; expiresAt: string }>('POST', `/api/connectors/${connectorId}/rotate-token`),
  updateSettings: (settings: Partial<GovernanceSettings>) => sendJson<{ settings: GovernanceSettings }>('PUT', '/api/settings', settings),

  createUser: (payload: { name: string; email: string; role: UserAccount['role']; department: string; password: string }) =>
    sendJson<{ user: UserAccount }>('POST', '/api/users', payload),
  toggleUserActive: (id: string, active: boolean) => sendJson<{ user: UserAccount }>('PATCH', `/api/users/${id}`, { active }),
  updateUser: (id: string, payload: { name?: string; department?: string; role?: UserAccount['role']; active?: boolean }) =>
    sendJson<{ user: UserAccount }>('PATCH', `/api/users/${id}`, payload),
  deleteUser: (id: string) => sendJson<{ ok: boolean }>('DELETE', `/api/users/${id}`),
  updateConnector: (id: string, payload: { name?: string; site?: string; hostname?: string }) =>
    sendJson<{ connector: Connector }>('PATCH', `/api/connectors/${id}`, payload),
  revokeConnector: (id: string) => sendJson<{ connector: Connector }>('POST', `/api/connectors/${id}/revoke`),
  deleteConnector: (id: string) => sendJson<{ ok: boolean }>('DELETE', `/api/connectors/${id}`),

  createCredentialRef: (payload: {
    name: string;
    description?: string;
    protocol: CredentialRef['protocol'];
    username?: string;
    domain?: string;
    port?: number;
    useTls?: boolean;
    privilegeEscalation?: PrivilegeEscalationMethod;
    snmpConfig?: Partial<SnmpV3Config>;
    endpointUrl?: string;
    scope: string;
    targetAssetTypes?: AssetType[];
    targetSites?: string[];
    rotationIntervalDays?: number;
    expiresAt?: string | null;
    secrets?: Partial<VaultedSecretPayload>;
    secretMaterial?: string;
    bindAssetIds?: string[];
  }) => sendJson<{ credentialRef: CredentialRef }>('POST', '/api/credentials', payload),
  updateCredentialRef: (
    id: string,
    payload: {
      name?: string;
      description?: string;
      protocol?: CredentialRef['protocol'];
      username?: string;
      domain?: string;
      port?: number;
      useTls?: boolean;
      privilegeEscalation?: PrivilegeEscalationMethod;
      snmpConfig?: Partial<SnmpV3Config>;
      endpointUrl?: string;
      scope?: string;
      targetAssetTypes?: AssetType[];
      targetSites?: string[];
      rotationIntervalDays?: number;
      expiresAt?: string | null;
    }
  ) => sendJson<{ credentialRef: CredentialRef }>('PATCH', `/api/credentials/${id}`, payload),
  testCredentialRef: (id: string, target?: { assetId?: string; targetHost?: string; port?: number }) =>
    sendJson<{
      ok: boolean;
      keyVersion: number;
      byteLength: number;
      verifiedAt: string;
      transportProbe?: { tested: boolean; target?: string; port?: number; transport?: 'TCP' | 'UDP'; reachable?: boolean; latencyMs?: number; detail?: string };
      credentialRef?: CredentialRef;
    }>('POST', `/api/credentials/${id}/test`, target || {}),
  rotateCredentialRef: (id: string, payload: string | { secretMaterial?: string; secrets?: Partial<VaultedSecretPayload>; reason?: string }) =>
    sendJson<{ credentialRef: CredentialRef }>('POST', `/api/credentials/${id}/rotate`, typeof payload === 'string' ? { secretMaterial: payload } : payload),
  assignCredentialAssets: (id: string, payload: { assetIds?: string[]; mode?: 'add' | 'replace' | 'unassign'; autoMatch?: boolean; overwriteExisting?: boolean }) =>
    sendJson<{ boundCount: number; unassignedCount: number; totalBound: number; credentialRef: CredentialRef }>('POST', `/api/credentials/${id}/assign`, payload),
  deleteCredentialRef: (id: string) => sendJson<{ ok: boolean; clearedAssets?: number }>('DELETE', `/api/credentials/${id}`),

  saveFilter: (view: string, name: string, criteria: Record<string, string>) =>
    sendJson<{ savedFilter: SavedFilter }>('POST', '/api/saved-filters', { view, name, criteria }),
  updateSavedFilter: (id: string, payload: { name?: string; criteria?: Record<string, string> }) =>
    sendJson<{ savedFilter: SavedFilter }>('PATCH', `/api/saved-filters/${id}`, payload),
  deleteSavedFilter: (id: string) => sendJson<{ ok: boolean }>('DELETE', `/api/saved-filters/${id}`),

  undoLastAutoGroup: () => sendJson<{ restoredCount: number }>('POST', '/api/assets/auto-group/undo'),
  renameAssetGroup: (fromGroup: string, toGroup: string) =>
    sendJson<{ movedCount: number; fromGroup: string; toGroup: string }>('POST', '/api/assets/groups/rename', { fromGroup, toGroup }),
  deleteAssetGroup: (name: string) => sendJson<{ clearedCount: number }>('DELETE', `/api/assets/groups/${encodeURIComponent(name)}`),
  createAutoGroupRule: (payload: { name: string; field: AutoGroupRule['field']; op: AutoGroupRule['op']; pattern: string; targetGroup: string; addTag?: string; runNow?: boolean }) =>
    sendJson<{ rule: AutoGroupRule; matchedCount: number }>('POST', '/api/auto-group-rules', payload),
  deleteAutoGroupRule: (id: string) => sendJson<{ ok: boolean }>('DELETE', `/api/auto-group-rules/${id}`),

  startDomainScanJob: (payload: DomainScanRequest & { bindUsername?: string; bindPassword?: string }) =>
    sendJson<{ jobId: string; job: Omit<DomainScanJobRecord, 'result'> }>('POST', '/api/assets/domain-scan/jobs', payload),
  getDomainScanJobs: () => apiFetch<{ jobs: Array<Omit<DomainScanJobRecord, 'result'>> }>('/api/assets/domain-scan/jobs'),
  getDomainScanJob: (jobId: string) => apiFetch<{ job: DomainScanJobRecord }>(`/api/assets/domain-scan/jobs/${jobId}`),
  cancelDomainScanJob: (jobId: string) => sendJson<{ ok: boolean }>('POST', `/api/assets/domain-scan/jobs/${jobId}/cancel`),
  createDiscoveryProfile: (name: string, request: DomainScanRequest) =>
    sendJson<{ profile: DiscoveryProfile }>('POST', '/api/discovery-profiles', { name, request }),
  deleteDiscoveryProfile: (id: string) => sendJson<{ ok: boolean }>('DELETE', `/api/discovery-profiles/${id}`),

  exportAuditCsv: async (filters: {
    search?: string;
    action?: string;
    category?: string;
    severity?: string;
    dateFrom?: string;
    dateTo?: string;
  }): Promise<{ blob: Blob; filename: string }> => {
    const qs = toQuery({
      ...(filters.search?.trim() ? { search: filters.search.trim() } : {}),
      ...(filters.action && filters.action !== 'ALL' ? { action: filters.action } : {}),
      ...(filters.category && filters.category !== 'ALL' ? { category: filters.category } : {}),
      ...(filters.severity && filters.severity !== 'ALL' ? { severity: filters.severity } : {}),
      ...(filters.dateFrom ? { dateFrom: filters.dateFrom } : {}),
      ...(filters.dateTo ? { dateTo: filters.dateTo } : {}),
    });
    const { blob } = await fetchAuthBlob(`/api/logs-audit/events/export-csv?${qs}`, 'Audit export failed');
    return { blob, filename: `seefpatchpulse-audit-log-${new Date().toISOString().slice(0, 10)}.csv` };
  },
  exportSystemLogsCsv: async (filters: {
    search?: string;
    source?: string;
    category?: string;
    severity?: string;
    outcome?: string;
    dateFrom?: string;
    dateTo?: string;
  }): Promise<{ blob: Blob; filename: string }> => {
    const qs = toQuery({
      ...(filters.search?.trim() ? { search: filters.search.trim() } : {}),
      ...(filters.source && filters.source !== 'ALL' ? { source: filters.source } : {}),
      ...(filters.category && filters.category !== 'ALL' ? { category: filters.category } : {}),
      ...(filters.severity && filters.severity !== 'ALL' ? { severity: filters.severity } : {}),
      ...(filters.outcome && filters.outcome !== 'ALL' ? { outcome: filters.outcome } : {}),
      ...(filters.dateFrom ? { dateFrom: filters.dateFrom } : {}),
      ...(filters.dateTo ? { dateTo: filters.dateTo } : {}),
    });
    const { blob } = await fetchAuthBlob(
      `/api/logs-audit/system-logs/export-csv?${qs}`,
      'System log export failed'
    );
    return {
      blob,
      filename: `seefpatchpulse-activity-logs-${new Date().toISOString().slice(0, 10)}.csv`,
    };
  },
  archiveAuditLog: (retentionDays?: number) =>
    sendJson<{ ok: boolean; retentionDays: number; archivedCount: number; retainedCount: number }>(
      'POST',
      '/api/logs-audit/events/archive',
      { retentionDays }
    ),
  testAlertWebhook: (webhookUrl?: string) =>
    sendJson<{ ok: boolean; result: { ok: boolean; statusCode: number; sentAt: string; alertCount: number; error?: string }; settings: GovernanceSettings }>(
      'POST',
      '/api/alerts/test-webhook',
      { webhookUrl }
    ),
  exportAllDataExcel: async (): Promise<{ blob: Blob; filename: string; sheets: number; exportReceipt: string }> => {
    const { res, blob } = await fetchAuthBlob('/api/admin/export-all-excel', 'Excel export failed');
    if (!blob || blob.size === 0) throw new Error('Excel export returned an empty file. Database was not cleared.');
    const exportReceipt = res.headers.get('X-Export-Receipt') || '';
    if (!exportReceipt) throw new Error('Server did not return a backup verification receipt. Database was not cleared.');
    return {
      blob,
      filename: res.headers.get('X-Export-Filename') || `seefpatchpulse-full-backup-${new Date().toISOString().slice(0, 10)}.xlsx`,
      sheets: Number(res.headers.get('X-Export-Sheets') || 0),
      exportReceipt,
    };
  },
  clearAllDatabase: (confirmText: string, exportReceipt: string) =>
    sendJson<{ ok: boolean; clearedAt: string; preservedAdminId: string; cleanedPatchFiles: number; safetyBackupId?: string | null }>('POST', '/api/admin/clear-all', { confirmText, exportReceipt }),
  createSqliteBackup: () =>
    sendJson<{ ok: boolean; backup: { filename: string; sizeBytes: number; createdAt: string } }>('POST', '/api/admin/sqlite-backup'),
  saveWizardProgress: (payload: Omit<Partial<SetupWizardProgress>, 'skippedStepIds'> & { skippedStepIds?: string[] }) =>
    sendJson<{ wizardProgress: SetupWizardProgress }>('PUT', '/api/tenant/wizard-progress', payload),

  getBackups: () =>
    apiFetch<{
      config: BackupConfigSummary;
      archives: BackupArchiveSummary[];
      missingPatches: MissingPatchBinaryReport;
    }>('/api/admin/backups'),
  updateBackupConfig: (payload: {
    enabled?: boolean;
    intervalHours?: number;
    retentionCount?: number;
    externalDir?: string;
    alertOnFailure?: boolean;
    passphrase?: string;
    clearSavedPassphrase?: boolean;
  }) => sendJson<{ config: BackupConfigSummary }>('PUT', '/api/admin/backups/config', payload),
  runBackup: (payload?: { passphrase?: string; persistToDisk?: boolean }) =>
    sendJson<{
      archive: BackupArchiveSummary;
      externalCopyError: string | null;
      config: BackupConfigSummary;
      archives: BackupArchiveSummary[];
    }>('POST', '/api/admin/backups/run', payload ?? {}),
  runAndDownloadBackup: async (payload?: { passphrase?: string }): Promise<{ blob: Blob; filename: string; warning: string | null }> => {
    const headers = new Headers({ 'Content-Type': 'application/json' });
    if (memoryBearerToken) headers.set('Authorization', `Bearer ${memoryBearerToken}`);
    const res = await fetch('/api/admin/backups/run', {
      method: 'POST',
      headers,
      body: JSON.stringify({ ...(payload ?? {}), download: true }),
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new Error((data as { error?: string }).error || `Backup failed (${res.status})`);
    }
    const blob = await res.blob();
    const rawWarn = res.headers.get('X-Backup-Warning');
    return {
      blob,
      filename: res.headers.get('X-Backup-Filename') || `seefpatchpulse-backup-${new Date().toISOString().slice(0, 10)}.ppbackup`,
      warning: rawWarn ? decodeURIComponent(rawWarn) : null,
    };
  },
  downloadBackup: async (backupId: string): Promise<{ blob: Blob; filename: string }> => {
    const { blob } = await fetchAuthBlob(
      `/api/admin/backups/${encodeURIComponent(backupId)}/download`,
      'Backup download failed'
    );
    return { blob, filename: backupId };
  },
  deleteBackup: (backupId: string) =>
    sendJson<{ ok: boolean; filename: string; archives: BackupArchiveSummary[] }>(
      'DELETE',
      `/api/admin/backups/${encodeURIComponent(backupId)}`
    ),
  previewBackup: (payload: {
    backupId?: string;
    archiveContent?: string;
    filename?: string;
    passphrase: string;
  }) => sendJson<{ preview: BackupPreviewResult }>('POST', '/api/admin/backups/preview', payload),
  restoreBackup: (payload: {
    backupId?: string;
    archiveContent?: string;
    filename?: string;
    passphrase: string;
    mode: BackupRestoreMode;
    confirmText: string;
  }) => sendJson<{ result: BackupRestoreResult }>('POST', '/api/admin/backups/restore', payload),

  getActivity: () => apiFetch<ActivitySnapshot>('/api/activity'),
  stopActivity: (taskId: string) =>
    sendJson<{ ok: boolean; alreadyFinished?: boolean; status?: string; message?: string }>('POST', `/api/activity/${encodeURIComponent(taskId)}/stop`),
  stopAllActivities: () => sendJson<{ ok: boolean; stoppedCount: number }>('POST', '/api/activity/stop-all'),

  installAssetMsi: (
    assetId: string,
    payload: {
      filename: string;
      contentBase64: string;
      packageName?: string;
      siteToken?: string;
      additionalArgs?: string;
      credentialRefId?: string | null;
      domainUsername?: string;
      domainPassword?: string;
    }
  ) =>
    sendJson<{
      ok: boolean;
      verified: boolean;
      status: 'confirmed' | 'pending_verification' | 'dispatched' | 'failed';
      message: string;
      commandExecuted: string;
      logs: string[];
      detectedSoftware?: { name: string; version?: string };
    }>('POST', `/api/assets/${encodeURIComponent(assetId)}/install-msi`, payload),
  verifyAssetSoftware: (assetId: string, search?: string) =>
    sendJson<{ ok: boolean; verified: boolean; detectedSoftware?: InstalledSoftware; message: string }>(
      'POST',
      `/api/assets/${encodeURIComponent(assetId)}/verify-software`,
      { search }
    ),
  confirmAssetSoftware: (assetId: string, payload: { name: string; version?: string; vendor?: string }) =>
    sendJson<{ ok: boolean; verified: boolean; detectedSoftware: InstalledSoftware; message: string }>(
      'POST',
      `/api/assets/${encodeURIComponent(assetId)}/confirm-software`,
      payload
    ),
};

export type { ComplianceTrendPoint };
