import type {
  ActivitySnapshot,
  AlertNotification,
  ApprovalRequest,
  Asset,
  AssetUpdate,
  AssetType,
  AuditEvent,
  AuthStatusResponse,
  AutoGroupRule,
  AutoGroupUndoSnapshot,
  ComplianceTrendPoint,
  ConfigurationBackup,
  Connector,
  CredentialRef,
  DashboardSummary,
  Deployment,
  DeploymentRing,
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
  PaginationMeta,
  PatchRepoHealth,
  PrivilegeEscalationMethod,
  PromotionGateReport,
  RingMember,
  SavedFilter,
  SnmpV3Config,
  SoftwareSourceCategory,
  StagedPatchFile,
  StorageHealthInfo,
  TenantRecord,
  UninstallJob,
  UpdateItem,
  UserAccount,
} from '../shared/types.ts';
import type { VaultedSecretPayload } from '../shared/credentials.ts';
import type {
  RankedVulnerabilityRow,
  RiskPrioritizationSummary,
} from '../shared/risk.ts';

export interface RequiredPatchManifestRow {
  updateId: string;
  externalId: string;
  title: string;
  updateType?: UpdateItem['updateType'];
  vendor: string;
  severity: UpdateItem['severity'];
  knownExploited: boolean;
  affectedAssets: number;
  recommendedFolder?: string;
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
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (memoryBearerToken) {
    headers.set('Authorization', `Bearer ${memoryBearerToken}`);
  }
  const res = await fetch(url, { ...options, headers });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && memoryBearerToken && !url.startsWith('/api/auth/login')) {
    memoryBearerToken = null;
    onUnauthorizedHandler?.();
  }
  if (!res.ok) {
    throw new Error((data as { error?: string }).error || `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  getAuthStatus: () => apiFetch<AuthStatusResponse>('/api/auth/status'),
  bootstrapAdmin: (payload: {
    orgName: string;
    name: string;
    email: string;
    password: string;
  }) =>
    apiFetch<{ token: string; user: UserAccount; tenant: TenantRecord }>('/api/auth/bootstrap', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  signupTenant: (payload: {
    orgName: string;
    name: string;
    email: string;
    password: string;
  }) =>
    apiFetch<{ token: string; user: UserAccount; tenant: TenantRecord }>(
      '/api/auth/signup-tenant',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    ),
  login: (email: string, password: string) =>
    apiFetch<{ token: string; user: UserAccount; tenant: TenantRecord }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  logout: () => apiFetch<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }),
  changePassword: (currentPassword: string, newPassword: string) =>
    apiFetch<{ ok: boolean; token: string }>('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ currentPassword, newPassword }),
    }),
  requestPasswordReset: (email: string) =>
    apiFetch<{ ok: boolean; message: string }>('/api/auth/request-reset', {
      method: 'POST',
      body: JSON.stringify({ email }),
    }),
  resetPassword: (payload: { email: string; resetToken: string; newPassword: string }) =>
    apiFetch<{ ok: boolean }>('/api/auth/reset-password', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getWorkspace: (opts?: { lite?: boolean; auditLimit?: number }) => {
    const params = new URLSearchParams();
    if (opts?.lite) params.set('lite', 'true');
    if (opts?.auditLimit) params.set('auditLimit', String(opts.auditLimit));
    const qs = params.toString();
    return apiFetch<WorkspacePayload>(`/api/workspace${qs ? `?${qs}` : ''}`);
  },
  getAssetsPage: (params: Record<string, string | number>) => {
    const qs = new URLSearchParams(
      Object.entries(params).map(([k, v]) => [k, String(v)])
    ).toString();
    return apiFetch<{
      items: Asset[];
      pagination: PaginationMeta;
      softwareCountsByAsset: Record<string, number>;
    }>(`/api/assets?${qs}`);
  },
  getAuditPage: (params: Record<string, string | number>) => {
    const qs = new URLSearchParams(
      Object.entries(params).map(([k, v]) => [k, String(v)])
    ).toString();
    return apiFetch<{ items: AuditEvent[]; pagination: PaginationMeta }>(`/api/audit?${qs}`);
  },
  getStorageHealth: () => apiFetch<StorageHealthInfo>('/api/storage/health'),
  discoverLocalHost: () =>
    apiFetch<{ asset: Asset; softwareCount: number; created: boolean; matchedPairs: number }>(
      '/api/assets/discover-local',
      { method: 'POST' }
    ),
  discoverAssets: (
    assetIds?: string[],
    credentialRefId?: string | null,
    domainCreds?: { username: string; password: string } | null
  ) =>
    apiFetch<{
      discoveredCount: number;
      unreachableCount: number;
      queuedConnectorCount?: number;
      credentialedCount?: number;
      authFailedCount?: number;
      inventoryWarningCount?: number;
      lastInventoryWarning?: string | null;
      matchedPairs: number;
      timestamp: string;
    }>('/api/assets/discover', {
      method: 'POST',
      body: JSON.stringify({
        assetIds,
        ...(credentialRefId ? { credentialRefId } : {}),
        ...(domainCreds?.username.trim() || domainCreds?.password
          ? {
              domainUsername: domainCreds.username.trim(),
              domainPassword: domainCreds.password,
            }
          : {}),
      }),
    }),
  getDomainInfo: () => apiFetch<DomainContextInfo>('/api/assets/domain-info'),
  runDomainScan: (
    payload: DomainScanRequest & { bindUsername?: string; bindPassword?: string },
    signal?: AbortSignal
  ) =>
    apiFetch<DomainScanResult>('/api/assets/domain-scan', {
      method: 'POST',
      body: JSON.stringify(payload),
      signal,
    }),
  importDomainHosts: (payload: {
    hosts: DomainDiscoveredHost[];
    defaultSite?: string;
    defaultDepartment?: string;
  }) =>
    apiFetch<{ createdCount: number; updatedCount: number }>('/api/assets/domain-import', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  runAutoDiscovery: (payload?: { cidrOverride?: string; autoEnroll?: boolean }) =>
    apiFetch<{
      result: {
        cidrsScanned: string[];
        totalFound: number;
        reachableCount: number;
        enrolledCount: number;
        updatedExistingCount: number;
        warnings: string[];
        summary: string;
      };
      settings: GovernanceSettings;
    }>('/api/assets/auto-discovery/run', {
      method: 'POST',
      body: JSON.stringify(payload || {}),
    }),
  createAsset: (payload: Partial<Asset>) =>
    apiFetch<{ asset: Asset }>('/api/assets', { method: 'POST', body: JSON.stringify(payload) }),
  importAssetsCsv: (
    rows: Array<{
      hostname: string;
      ip: string;
      assetType: Asset['assetType'];
      site?: string;
      department?: string;
      osOrFirmwareVersion?: string;
      model?: string;
    }>
  ) =>
    apiFetch<{ importedCount: number }>('/api/assets/import-csv', {
      method: 'POST',
      body: JSON.stringify({ rows }),
    }),
  updateAssetMetadata: (
    id: string,
    patch: Partial<
      Pick<
        Asset,
        | 'groupTag'
        | 'subGroupTag'
        | 'tags'
        | 'internetFacing'
        | 'site'
        | 'department'
        | 'owner'
        | 'environment'
        | 'criticality'
        | 'ringId'
        | 'maintenanceGroup'
        | 'assetType'
        | 'credentialRefId'
      >
    >
  ) =>
    apiFetch<{ asset: Asset }>(`/api/assets/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),
  bulkUpdateAssets: (payload: {
    assetIds: string[];
    groupTag?: string;
    subGroupTag?: string;
    site?: string;
    department?: string;
    environment?: Asset['environment'];
    criticality?: Asset['criticality'];
    ringId?: string;
    addTag?: string;
    credentialRefId?: string | null;
  }) =>
    apiFetch<{ updatedCount: number; skippedCount?: number; missingAssetIds?: string[] }>(
      '/api/assets/bulk-update',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    ),
  bulkDeleteAssets: (assetIds: string[]) =>
    apiFetch<{ deletedCount: number; skippedCount?: number; missingAssetIds?: string[] }>(
      '/api/assets/bulk-delete',
      {
        method: 'POST',
        body: JSON.stringify({ assetIds }),
      }
    ),
  autoGroupAssets: (payload: {
    assignments: Array<{ assetId: string; groupTag: string; addTag?: string }>;
    strategyLabel?: string;
  }) =>
    apiFetch<{
      updatedCount: number;
      groupCount: number;
      skippedCount: number;
      conflictCount: number;
      skipped: Array<{
        index: number;
        assetId: string;
        reason: 'invalid_asset_id' | 'missing_asset' | 'blank_group' | 'duplicate_asset';
      }>;
      conflicts: Array<{
        assetId: string;
        hostname: string;
        firstGroup: string;
        conflictingGroup: string;
      }>;
      undoAvailable: boolean;
    }>('/api/assets/auto-group', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  syncLiveFeeds: () =>
    apiFetch<{
      importedCount: number;
      kevFetched: number;
      msrcFetched: number;
      ransomwareLinkedCount: number;
      epssEnrichedCount: number;
      matchedPairs: number;
      errors: string[];
    }>('/api/updates/sync-feeds', { method: 'POST' }),
  getRiskPrioritization: () =>
    apiFetch<{
      rows: RankedVulnerabilityRow[];
      summary: RiskPrioritizationSummary;
    }>('/api/risk/prioritization'),
  importUpdateMetadata: (payload: Partial<UpdateItem>) =>
    apiFetch<{ update: UpdateItem }>('/api/updates/import', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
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
  }) =>
    apiFetch<{
      resolvedPatchRepoPath: string;
      patchRepoHealth: PatchRepoHealth;
      scannedCount: number;
      matchedCount: number;
      settings: GovernanceSettings;
      stagedPatches: StagedPatchFile[];
      requiredPatchManifest: RequiredPatchManifestRow[];
    }>('/api/patch-repo/config', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  scanPatchRepo: () =>
    apiFetch<{
      repoPath: string;
      scannedCount: number;
      matchedCount: number;
      stagedPatches: StagedPatchFile[];
    }>('/api/patch-repo/scan', { method: 'POST' }),
  collectRequiredPatches: (updateIds?: string[]) =>
    apiFetch<{
      repoPath: string;
      requiredCount: number;
      alreadyStagedCount: number;
      downloadedCount: number;
      createdFoldersCount: number;
      folderPaths: string[];
      awaitingManualIds: string[];
      notes: string[];
    }>('/api/patch-repo/collect', {
      method: 'POST',
      body: JSON.stringify({ updateIds }),
    }),
  stagePatchFile: (payload: {
    filename: string;
    contentBase64: string;
    updateId?: string | null;
    expectedSha256?: string;
  }) =>
    apiFetch<{ staged: StagedPatchFile }>('/api/patch-repo/stage-file', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  collectPatchFromUrl: (payload: {
    url: string;
    updateId?: string | null;
    filename?: string;
    expectedSha256?: string;
  }) =>
    apiFetch<{ staged: StagedPatchFile }>('/api/patch-repo/collect-url', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteStagedPatch: (id: string) =>
    apiFetch<{ ok: boolean }>(`/api/patch-repo/${id}`, { method: 'DELETE' }),
  createExclusion: (payload: {
    assetId: string;
    updateId: string;
    reason: string;
    owner: string;
    expiresAt: string;
  }) =>
    apiFetch<{ exclusion: Exclusion }>('/api/exclusions', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  revokeExclusion: (id: string) =>
    apiFetch<{ exclusion: Exclusion }>(`/api/exclusions/${id}/revoke`, { method: 'POST' }),
  checkPromotionGate: (updateId: string, fromRingId: string, toRingId: string) =>
    apiFetch<PromotionGateReport>(
      `/api/rings/promotion-check?updateId=${encodeURIComponent(updateId)}&fromRingId=${encodeURIComponent(
        fromRingId
      )}&toRingId=${encodeURIComponent(toRingId)}`
    ),
  assignRing: (assetIds: string[], ringId: string) =>
    apiFetch<{ updated: number; ringName: string }>('/api/rings/assign', {
      method: 'POST',
      body: JSON.stringify({ assetIds, ringId }),
    }),
  captureBackups: (assetIds: string[]) =>
    apiFetch<{ created: ConfigurationBackup[]; errors: string[] }>('/api/backups/capture', {
      method: 'POST',
      body: JSON.stringify({ assetIds }),
    }),
  createDeployment: (payload: {
    name?: string;
    updateId: string;
    ringId: string;
    targetAssetIds?: string[];
    rollbackPlan?: string;
  }) =>
    apiFetch<{ deployment: Deployment; approval: ApprovalRequest }>('/api/deployments', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  executeDeployment: (id: string) =>
    apiFetch<{ deployment: Deployment; pausedDueToThreshold: boolean }>(
      `/api/deployments/${id}/execute`,
      { method: 'POST' }
    ),
  cancelDeployment: (id: string) =>
    apiFetch<{ deployment: Deployment }>(`/api/deployments/${id}/cancel`, { method: 'POST' }),
  verifyRebootedDeployment: (id: string) =>
    apiFetch<{ deployment: Deployment; verifiedCount: number }>(
      `/api/deployments/${id}/reboot-verify`,
      { method: 'POST' }
    ),
  rollbackDeployment: (id: string, reason?: string) =>
    apiFetch<{ deployment: Deployment; rolledBackCount: number }>(
      `/api/deployments/${id}/rollback`,
      { method: 'POST', body: JSON.stringify({ reason }) }
    ),
  createUninstallJob: (payload: {
    packageName: string;
    targetAssetIds: string[];
    sourceCategory?: SoftwareSourceCategory;
    maintenanceWindowId?: string | null;
    outsideWindowOverride?: boolean;
    overrideReason?: string;
    reason: string;
    executeNow?: boolean;
    credentialRefId?: string | null;
    domainUsername?: string;
    domainPassword?: string;
  }) =>
    apiFetch<{ uninstallJob: UninstallJob }>('/api/uninstalls', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  approveUninstallJob: (id: string, executeIfReady = true) =>
    apiFetch<{ uninstallJob: UninstallJob }>(`/api/uninstalls/${id}/approve`, {
      method: 'POST',
      body: JSON.stringify({ executeIfReady }),
    }),
  executeUninstallJob: (id: string, domainCreds?: { username: string; password: string } | null) =>
    apiFetch<{ uninstallJob: UninstallJob }>(`/api/uninstalls/${id}/execute`, {
      method: 'POST',
      ...(domainCreds?.username.trim() || domainCreds?.password
        ? {
            body: JSON.stringify({
              domainUsername: domainCreds.username.trim(),
              domainPassword: domainCreds.password,
            }),
          }
        : {}),
    }),
  cancelUninstallJob: (id: string) =>
    apiFetch<{ uninstallJob: UninstallJob }>(`/api/uninstalls/${id}/cancel`, {
      method: 'POST',
    }),
  acknowledgeAlert: (id: string) =>
    apiFetch<{ ok: boolean; alerts: AlertNotification[] }>(`/api/alerts/${id}/acknowledge`, {
      method: 'POST',
    }),
  exportReportCsv: (reportType: string, filters: Record<string, string>) =>
    apiFetch<{ filename: string; csv: string; rowCount: number }>('/api/reports/export-csv', {
      method: 'POST',
      body: JSON.stringify({ reportType, filters }),
    }),
  registerConnector: (payload: { name: string; site: string; hostname?: string }) =>
    apiFetch<{ connector: Connector; token: string; payloadSigningKey?: string; expiresAt: string }>('/api/connectors', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  rotateConnectorToken: (connectorId: string) =>
    apiFetch<{ connectorId: string; token: string; payloadSigningKey?: string; expiresAt: string }>(
      `/api/connectors/${connectorId}/rotate-token`,
      { method: 'POST' }
    ),
  updateSettings: (settings: Partial<GovernanceSettings>) =>
    apiFetch<{ settings: GovernanceSettings }>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(settings),
    }),
  createUser: (payload: {
    name: string;
    email: string;
    role: UserAccount['role'];
    department: string;
    password: string;
  }) =>
    apiFetch<{ user: UserAccount }>('/api/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  toggleUserActive: (id: string, active: boolean) =>
    apiFetch<{ user: UserAccount }>(`/api/users/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ active }),
    }),
  updateUser: (
    id: string,
    payload: { name?: string; department?: string; role?: UserAccount['role']; active?: boolean }
  ) =>
    apiFetch<{ user: UserAccount }>(`/api/users/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  deleteUser: (id: string) => apiFetch<{ ok: boolean }>(`/api/users/${id}`, { method: 'DELETE' }),
  updateConnector: (id: string, payload: { name?: string; site?: string; hostname?: string }) =>
    apiFetch<{ connector: Connector }>(`/api/connectors/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  revokeConnector: (id: string) =>
    apiFetch<{ connector: Connector }>(`/api/connectors/${id}/revoke`, { method: 'POST' }),
  deleteConnector: (id: string) =>
    apiFetch<{ ok: boolean }>(`/api/connectors/${id}`, { method: 'DELETE' }),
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
  }) =>
    apiFetch<{ credentialRef: CredentialRef }>('/api/credentials', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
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
  ) =>
    apiFetch<{ credentialRef: CredentialRef }>(`/api/credentials/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  testCredentialRef: (
    id: string,
    target?: { assetId?: string; targetHost?: string; port?: number }
  ) =>
    apiFetch<{
      ok: boolean;
      keyVersion: number;
      byteLength: number;
      verifiedAt: string;
      transportProbe?: {
        tested: boolean;
        target?: string;
        port?: number;
        transport?: 'TCP' | 'UDP';
        reachable?: boolean;
        latencyMs?: number;
        detail?: string;
      };
      credentialRef?: CredentialRef;
    }>(`/api/credentials/${id}/test`, {
      method: 'POST',
      body: JSON.stringify(target || {}),
    }),
  rotateCredentialRef: (
    id: string,
    payload:
      | string
      | {
          secretMaterial?: string;
          secrets?: Partial<VaultedSecretPayload>;
          reason?: string;
        }
  ) =>
    apiFetch<{ credentialRef: CredentialRef }>(`/api/credentials/${id}/rotate`, {
      method: 'POST',
      body: JSON.stringify(
        typeof payload === 'string' ? { secretMaterial: payload } : payload
      ),
    }),
  assignCredentialAssets: (
    id: string,
    payload: {
      assetIds?: string[];
      mode?: 'add' | 'replace' | 'unassign';
      autoMatch?: boolean;
      overwriteExisting?: boolean;
    }
  ) =>
    apiFetch<{
      boundCount: number;
      unassignedCount: number;
      totalBound: number;
      credentialRef: CredentialRef;
    }>(`/api/credentials/${id}/assign`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteCredentialRef: (id: string) =>
    apiFetch<{ ok: boolean; clearedAssets?: number }>(`/api/credentials/${id}`, {
      method: 'DELETE',
    }),
  saveFilter: (view: string, name: string, criteria: Record<string, string>) =>
    apiFetch<{ savedFilter: SavedFilter }>('/api/saved-filters', {
      method: 'POST',
      body: JSON.stringify({ view, name, criteria }),
    }),
  updateSavedFilter: (id: string, payload: { name?: string; criteria?: Record<string, string> }) =>
    apiFetch<{ savedFilter: SavedFilter }>(`/api/saved-filters/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  deleteSavedFilter: (id: string) =>
    apiFetch<{ ok: boolean }>(`/api/saved-filters/${id}`, { method: 'DELETE' }),
  undoLastAutoGroup: () =>
    apiFetch<{ restoredCount: number }>('/api/assets/auto-group/undo', { method: 'POST' }),
  renameAssetGroup: (fromGroup: string, toGroup: string) =>
    apiFetch<{ movedCount: number; fromGroup: string; toGroup: string }>(
      '/api/assets/groups/rename',
      { method: 'POST', body: JSON.stringify({ fromGroup, toGroup }) }
    ),
  deleteAssetGroup: (name: string) =>
    apiFetch<{ clearedCount: number }>(`/api/assets/groups/${encodeURIComponent(name)}`, {
      method: 'DELETE',
    }),
  createAutoGroupRule: (payload: {
    name: string;
    field: AutoGroupRule['field'];
    op: AutoGroupRule['op'];
    pattern: string;
    targetGroup: string;
    addTag?: string;
    runNow?: boolean;
  }) =>
    apiFetch<{ rule: AutoGroupRule; matchedCount: number }>('/api/auto-group-rules', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteAutoGroupRule: (id: string) =>
    apiFetch<{ ok: boolean }>(`/api/auto-group-rules/${id}`, { method: 'DELETE' }),
  startDomainScanJob: (
    payload: DomainScanRequest & { bindUsername?: string; bindPassword?: string }
  ) =>
    apiFetch<{ jobId: string; job: Omit<DomainScanJobRecord, 'result'> }>(
      '/api/assets/domain-scan/jobs',
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  getDomainScanJobs: () =>
    apiFetch<{ jobs: Array<Omit<DomainScanJobRecord, 'result'>> }>('/api/assets/domain-scan/jobs'),
  getDomainScanJob: (jobId: string) =>
    apiFetch<{ job: DomainScanJobRecord }>(`/api/assets/domain-scan/jobs/${jobId}`),
  cancelDomainScanJob: (jobId: string) =>
    apiFetch<{ ok: boolean }>(`/api/assets/domain-scan/jobs/${jobId}/cancel`, { method: 'POST' }),
  createDiscoveryProfile: (name: string, request: DomainScanRequest) =>
    apiFetch<{ profile: DiscoveryProfile }>('/api/discovery-profiles', {
      method: 'POST',
      body: JSON.stringify({ name, request }),
    }),
  deleteDiscoveryProfile: (id: string) =>
    apiFetch<{ ok: boolean }>(`/api/discovery-profiles/${id}`, { method: 'DELETE' }),
  exportAuditCsv: async (filters: {
    search?: string;
    action?: string;
    dateFrom?: string;
    dateTo?: string;
  }): Promise<{ blob: Blob; filename: string }> => {
    const params = new URLSearchParams();
    if (filters.search?.trim()) params.set('search', filters.search.trim());
    if (filters.action && filters.action !== 'ALL') params.set('action', filters.action);
    if (filters.dateFrom) params.set('dateFrom', filters.dateFrom);
    if (filters.dateTo) params.set('dateTo', filters.dateTo);
    const headers = new Headers();
    if (memoryBearerToken) headers.set('Authorization', `Bearer ${memoryBearerToken}`);
    const res = await fetch(`/api/audit/export-csv?${params.toString()}`, { headers });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new Error((data as { error?: string }).error || `Audit export failed (${res.status})`);
    }
    const blob = await res.blob();
    return {
      blob,
      filename: `patchpilot-audit-log-${new Date().toISOString().slice(0, 10)}.csv`,
    };
  },
  archiveAuditLog: (retentionDays?: number) =>
    apiFetch<{
      ok: boolean;
      retentionDays: number;
      archivedCount: number;
      retainedCount: number;
    }>('/api/audit/archive', {
      method: 'POST',
      body: JSON.stringify({ retentionDays }),
    }),
  testAlertWebhook: (webhookUrl?: string) =>
    apiFetch<{
      ok: boolean;
      result: { ok: boolean; statusCode: number; sentAt: string; alertCount: number; error?: string };
      settings: GovernanceSettings;
    }>('/api/alerts/test-webhook', {
      method: 'POST',
      body: JSON.stringify({ webhookUrl }),
    }),
  exportAllDataExcel: async (): Promise<{
    blob: Blob;
    filename: string;
    sheets: number;
    exportReceipt: string;
  }> => {
    const headers = new Headers();
    if (memoryBearerToken) {
      headers.set('Authorization', `Bearer ${memoryBearerToken}`);
    }
    const res = await fetch('/api/admin/export-all-excel', { method: 'GET', headers });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new Error((data as { error?: string }).error || `Excel export failed (${res.status})`);
    }
    const blob = await res.blob();
    if (!blob || blob.size === 0) {
      throw new Error('Excel export returned an empty file. Database was not cleared.');
    }
    const exportReceipt = res.headers.get('X-Export-Receipt') || '';
    if (!exportReceipt) {
      throw new Error('Server did not return a backup verification receipt. Database was not cleared.');
    }
    const filename =
      res.headers.get('X-Export-Filename') ||
      `patchpilot-full-backup-${new Date().toISOString().slice(0, 10)}.xlsx`;
    const sheets = Number(res.headers.get('X-Export-Sheets') || 0);
    return { blob, filename, sheets, exportReceipt };
  },
  clearAllDatabase: (confirmText: string, exportReceipt: string) =>
    apiFetch<{
      ok: boolean;
      clearedAt: string;
      preservedAdminId: string;
      cleanedPatchFiles: number;
    }>('/api/admin/clear-all', {
      method: 'POST',
      body: JSON.stringify({ confirmText, exportReceipt }),
    }),
  getActivity: () => apiFetch<ActivitySnapshot>('/api/activity'),
  stopActivity: (taskId: string) =>
    apiFetch<{ ok: boolean; alreadyFinished?: boolean; status?: string; message?: string }>(
      `/api/activity/${encodeURIComponent(taskId)}/stop`,
      { method: 'POST' }
    ),
  stopAllActivities: () =>
    apiFetch<{ ok: boolean; stoppedCount: number }>('/api/activity/stop-all', {
      method: 'POST',
    }),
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
    apiFetch<{
      ok: boolean;
      verified: boolean;
      status: 'confirmed' | 'pending_verification' | 'dispatched' | 'failed';
      message: string;
      commandExecuted: string;
      logs: string[];
      detectedSoftware?: { name: string; version?: string };
    }>(
      `/api/assets/${encodeURIComponent(assetId)}/install-msi`,
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  verifyAssetSoftware: (assetId: string, search?: string) =>
    apiFetch<{
      ok: boolean;
      verified: boolean;
      detectedSoftware?: InstalledSoftware;
      message: string;
    }>(`/api/assets/${encodeURIComponent(assetId)}/verify-software`, {
      method: 'POST',
      body: JSON.stringify({ search }),
    }),
  confirmAssetSoftware: (
    assetId: string,
    payload: { name: string; version?: string; vendor?: string }
  ) =>
    apiFetch<{
      ok: boolean;
      verified: boolean;
      detectedSoftware: InstalledSoftware;
      message: string;
    }>(`/api/assets/${encodeURIComponent(assetId)}/confirm-software`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
};

export type { ComplianceTrendPoint };
