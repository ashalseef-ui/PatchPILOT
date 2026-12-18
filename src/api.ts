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
  Exclusion,
  GovernanceSettings,
  InstalledSoftware,
  Job,
  JobEvent,
  MaintenanceWindow,
  PromotionGateReport,
  RingMember,
  SavedFilter,
  UpdateItem,
  UserAccount,
} from '../shared/types.ts';

export interface WorkspacePayload {
  summary: DashboardSummary;
  users: UserAccount[];
  assets: Asset[];
  installedSoftware: InstalledSoftware[];
  updates: UpdateItem[];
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
};

export type { ComplianceTrendPoint };
