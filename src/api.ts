import type {
  AlertNotification,
  ApprovalRequest,
  Asset,
  AssetUpdate,
  AuditEvent,
  ComplianceTrendPoint,
  ConfigurationBackup,
  Connector,
  CredentialRef,
  DashboardSummary,
  Deployment,
  DeploymentRing,
  DeploymentTarget,
  DomainContextInfo,
  DomainDiscoveredHost,
  DomainScanRequest,
  DomainScanResult,
  Exclusion,
  GovernanceSettings,
  InstalledSoftware,
  Job,
  JobEvent,
  MaintenanceWindow,
  PromotionGateReport,
  RingMember,
  SavedFilter,
  StagedPatchFile,
  UpdateItem,
  UserAccount,
} from '../shared/types.ts';

export interface RequiredPatchManifestRow {
  updateId: string;
  externalId: string;
  title: string;
  vendor: string;
  severity: UpdateItem['severity'];
  knownExploited: boolean;
  affectedAssets: number;
  stagedFile: StagedPatchFile | null;
}

export interface WorkspacePayload {
  summary: DashboardSummary;
  users: UserAccount[];
  assets: Asset[];
  installedSoftware: InstalledSoftware[];
  updates: UpdateItem[];
  stagedPatches: StagedPatchFile[];
  requiredPatchManifest: RequiredPatchManifestRow[];
  resolvedPatchRepoPath: string;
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
  alerts: AlertNotification[];
  currentUser: UserAccount;
}

// Held strictly in JS memory — never stored in localStorage/sessionStorage.
let memoryBearerToken: string | null = null;

export function setMemorySessionToken(token: string | null): void {
  memoryBearerToken = token;
}

export function getMemorySessionToken(): string | null {
  return memoryBearerToken;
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
  if (!res.ok) {
    throw new Error((data as { error?: string }).error || `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  getPersonas: () => apiFetch<{ users: UserAccount[] }>('/api/auth/personas'),
  startSession: (userId: string, passcode?: string) =>
    apiFetch<{ token: string; user: UserAccount }>('/api/auth/session', {
      method: 'POST',
      body: JSON.stringify({ userId, passcode }),
    }),
  getWorkspace: () => apiFetch<WorkspacePayload>('/api/workspace'),
  discoverLocalHost: () =>
    apiFetch<{ asset: Asset; softwareCount: number; created: boolean; matchedPairs: number }>(
      '/api/assets/discover-local',
      { method: 'POST' }
    ),
  discoverAssets: (assetIds?: string[]) =>
    apiFetch<{
      discoveredCount: number;
      unreachableCount: number;
      matchedPairs: number;
      timestamp: string;
    }>('/api/assets/discover', { method: 'POST', body: JSON.stringify({ assetIds }) }),
  getDomainInfo: () => apiFetch<DomainContextInfo>('/api/assets/domain-info'),
  runDomainScan: (payload: DomainScanRequest, signal?: AbortSignal) =>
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
      manufacturer?: string;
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
        | 'tags'
        | 'site'
        | 'department'
        | 'owner'
        | 'environment'
        | 'criticality'
        | 'ringId'
        | 'maintenanceGroup'
        | 'assetType'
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
    site?: string;
    department?: string;
    environment?: Asset['environment'];
    criticality?: Asset['criticality'];
    ringId?: string;
    addTag?: string;
  }) =>
    apiFetch<{ updatedCount: number }>('/api/assets/bulk-update', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  bulkDeleteAssets: (assetIds: string[]) =>
    apiFetch<{ deletedCount: number }>('/api/assets/bulk-delete', {
      method: 'POST',
      body: JSON.stringify({ assetIds }),
    }),
  autoGroupAssets: (payload: {
    assignments: Array<{ assetId: string; groupTag: string; addTag?: string }>;
    strategyLabel?: string;
  }) =>
    apiFetch<{ updatedCount: number; groupCount: number }>('/api/assets/auto-group', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  syncLiveFeeds: () =>
    apiFetch<{
      importedCount: number;
      kevFetched: number;
      msrcFetched: number;
      matchedPairs: number;
      errors: string[];
    }>('/api/updates/sync-feeds', { method: 'POST' }),
  importUpdateMetadata: (payload: Partial<UpdateItem>) =>
    apiFetch<{ update: UpdateItem }>('/api/updates/import', {
      method: 'POST',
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
  createMaintenanceWindow: (payload: Partial<MaintenanceWindow>) =>
    apiFetch<{ maintenanceWindow: MaintenanceWindow }>('/api/maintenance-windows', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateMaintenanceWindow: (id: string, payload: Partial<MaintenanceWindow>) =>
    apiFetch<{ maintenanceWindow: MaintenanceWindow }>(`/api/maintenance-windows/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  createDeployment: (payload: {
    name?: string;
    updateId: string;
    ringId: string;
    targetAssetIds?: string[];
    maintenanceWindowId?: string | null;
    outsideWindowOverride?: boolean;
    overrideReason?: string;
    rollbackPlan?: string;
  }) =>
    apiFetch<{ deployment: Deployment; approval: ApprovalRequest }>('/api/deployments', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  decideApproval: (id: string, decision: 'Approved' | 'Rejected', comment: string) =>
    apiFetch<{ approval: ApprovalRequest; deployment?: Deployment }>(
      `/api/approvals/${id}/decide`,
      { method: 'POST', body: JSON.stringify({ decision, comment }) }
    ),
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
    apiFetch<{ connector: Connector; token: string; expiresAt: string }>('/api/connectors', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  rotateConnectorToken: (connectorId: string) =>
    apiFetch<{ connectorId: string; token: string; expiresAt: string }>(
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
  createCredentialRef: (payload: {
    name: string;
    protocol: CredentialRef['protocol'];
    scope: string;
    secretMaterial: string;
  }) =>
    apiFetch<{ credentialRef: CredentialRef }>('/api/credentials', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  saveFilter: (view: string, name: string, criteria: Record<string, string>) =>
    apiFetch<{ savedFilter: SavedFilter }>('/api/saved-filters', {
      method: 'POST',
      body: JSON.stringify({ view, name, criteria }),
    }),
  exportAllDataExcel: async (): Promise<{ blob: Blob; filename: string; sheets: number }> => {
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
    const filename =
      res.headers.get('X-Export-Filename') ||
      `patchpilot-full-backup-${new Date().toISOString().slice(0, 10)}.xlsx`;
    const sheets = Number(res.headers.get('X-Export-Sheets') || 0);
    return { blob, filename, sheets };
  },
  clearAllDatabase: (confirmText: string) =>
    apiFetch<{ ok: boolean; clearedAt: string; preservedAdminId: string }>('/api/admin/clear-all', {
      method: 'POST',
      body: JSON.stringify({ confirmText, exportVerified: true }),
    }),
};

export type { ComplianceTrendPoint };
