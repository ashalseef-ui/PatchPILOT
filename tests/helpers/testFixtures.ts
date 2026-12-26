import type {
  ApprovalRequest,
  Asset,
  AssetUpdate,
  AuditEvent,
  Connector,
  Deployment,
  DeploymentTarget,
  DomainDiscoveredHost,
  InstalledSoftware,
  Job,
  MaintenanceWindow,
  UpdateItem,
  UserAccount,
} from '../../shared/types/index.ts';
import type { PlatformState } from '../../server/storage/index.ts';

export function makeHardware(
  overrides: Partial<NonNullable<Asset['hardware']>> = {}
): NonNullable<Asset['hardware']> {
  return {
    collectedAt: new Date().toISOString(),
    osName: 'Linux',
    osVersion: '6.1',
    osBuild: '6.1',
    kernelVersion: '6.1',
    architecture: 'x86_64',
    domainOrWorkgroup: 'CORP',
    uptimeHours: 12,
    platform: 'linux',
    virtualization: null,
    cpuModel: 'Xeon',
    cpuCores: 8,
    cpuThreads: 16,
    cpuSpeedMhz: 3200,
    ramTotalMb: 32768,
    ramTotalGb: 32,
    ramAvailableGb: 20,
    gpus: [],
    physicalDisks: [],
    disks: [],
    networkInterfaces: [],
    biosVendor: null,
    biosVersion: null,
    biosReleaseDate: null,
    boardManufacturer: null,
    boardProduct: null,
    systemUuid: null,
    collectionSources: ['test'],
    ...overrides,
  };
}

export function makeDomainHost(
  overrides: Partial<DomainDiscoveredHost> = {}
): DomainDiscoveredHost {
  return {
    id: 'disc-ad-1',
    hostname: 'APP-01.corp.local',
    fqdn: 'APP-01.corp.local',
    ip: null,
    osHint: 'Windows Server 2022',
    osVersion: '10.0',
    suggestedAssetType: 'Windows Server',
    ouGroup: 'Servers',
    distinguishedName: 'CN=APP-01,OU=Servers,DC=corp,DC=local',
    domain: 'corp.local',
    lastLogon: '2026-12-19',
    openPorts: [],
    reachable: false,
    source: 'AD Directory',
    alreadyInInventory: false,
    existingAssetId: null,
    ...overrides,
  };
}

export function makeAsset(overrides: Partial<Asset> & Pick<Asset, 'id' | 'hostname'>): Asset {
  const now = new Date().toISOString();
  return {
    ipAddresses: ['10.0.10.5'],
    macAddress: '00:11:22:33:44:55',
    serialNumber: 'SN-1234',
    assetType: 'Windows Desktop',
    manufacturer: 'Dell',
    model: 'Latitude 5540',
    osOrFirmwareVersion: 'Windows 11 Pro 23H2',
    site: 'HQ',
    department: 'IT',
    owner: 'Ops',
    environment: 'Production',
    criticality: 'Medium',
    maintenanceGroup: 'MG-1',
    tags: [],
    lastDiscoveryAt: now,
    lastCheckInAt: now,
    lastScanAt: now,
    lastSuccessfulUpdateAt: null,
    connectionMethod: 'AD / WinRM',
    connectorId: 'conn-1',
    connectorHealth: 'Healthy',
    discoveryError: null,
    supportStatus: 'Supported',
    eolDate: null,
    credentialRefId: null,
    ...overrides,
  };
}

export function makeUpdate(overrides: Partial<UpdateItem> = {}): UpdateItem {
  const now = new Date().toISOString();
  return {
    id: 'upd-1',
    externalId: 'CVE-2026-0001',
    title: 'Test Security Update',
    updateType: 'OS Patch',
    vendor: 'Microsoft',
    category: 'Security',
    bulletinId: 'BLT-1',
    cves: ['CVE-2026-0001'],
    severity: 'Critical',
    cvssScore: 9.0,
    knownExploited: false,
    affectedProducts: ['Windows 11'],
    targetVersion: '1.0.0',
    minRequiredVersion: null,
    intermediateReleases: [],
    releaseDate: now,
    downloadSizeMb: 25,
    source: 'Manual Import',
    supersededBy: null,
    prerequisites: [],
    rebootRequired: false,
    serviceDisruption: false,
    upgradePathNotes: '',
    supportStatus: 'Supported',
    eolDate: null,
    ...overrides,
  };
}

export function makeAssetUpdate(overrides: Partial<AssetUpdate> = {}): AssetUpdate {
  const now = new Date().toISOString();
  return {
    id: 'au-1',
    assetId: 'asset-1',
    updateId: 'upd-1',
    status: 'Pending',
    evidence: 'detected',
    detectedVersion: '1.0.0',
    targetVersion: '2.0.0',
    assessedAt: now,
    updatedAt: now,
    verifiedAt: null,
    exclusionId: null,
    ...overrides,
  };
}

export function makeSoftware(overrides: Partial<InstalledSoftware> = {}): InstalledSoftware {
  const now = new Date().toISOString();
  return {
    id: 'sw-1',
    assetId: 'asset-1',
    name: 'curl',
    vendor: 'Vendor',
    version: '8.5.0',
    installDate: now,
    source: 'dpkg',
    ...overrides,
  };
}

export function makeDeployment(overrides: Partial<Deployment> = {}): Deployment {
  const now = new Date().toISOString();
  return {
    id: 'dep-1',
    name: 'Test Deployment',
    updateId: 'upd-1',
    maintenanceWindowId: null,
    status: 'Queued',
    requestedByUserId: 'u-1',
    requestedByName: 'Admin',
    outsideWindowOverride: false,
    overrideReason: null,
    requirePreBackup: false,
    adapterMode: 'Local Host Agent',
    createdAt: now,
    startedAt: null,
    completedAt: null,
    failureCount: 0,
    successCount: 0,
    pausedReason: null,
    rollbackPlan: 'Revert package',
    validationSummary: 'Pre-checks passed',
    ...overrides,
  };
}

export function makeDeploymentTarget(overrides: Partial<DeploymentTarget> = {}): DeploymentTarget {
  return {
    id: 'dt-1',
    deploymentId: 'dep-1',
    assetId: 'asset-1',
    status: 'Queued',
    progressPercent: 0,
    preBackupId: null,
    attempts: 0,
    lastError: null,
    verifiedByScanAt: null,
    ...overrides,
  };
}

export function makeMaintenanceWindow(overrides: Partial<MaintenanceWindow> = {}): MaintenanceWindow {
  return {
    id: 'mw-1',
    name: 'Sunday Maintenance',
    assetGroup: 'MG-1',
    recurrence: 'Weekly',
    dayOfWeek: 'Sunday',
    startTime: '02:00',
    endTime: '05:00',
    nextRunAt: '2026-12-20T07:00:00.000Z',
    timezone: 'UTC',
    blackoutDates: [],
    maxConcurrentJobs: 2,
    preHealthChecks: [],
    postHealthChecks: [],
    failureThresholdPercent: 25,
    rebootCoordination: 'Staggered',
    sequencingStrategy: 'Rolling',
    active: true,
    ...overrides,
  };
}

export function makeApproval(overrides: Partial<ApprovalRequest> = {}): ApprovalRequest {
  return {
    id: 'apr-1',
    deploymentId: 'dep-1',
    updateId: 'upd-1',
    targetCount: 1,
    riskLevel: 'Standard',
    requiredApprovals: 1,
    status: 'Pending',
    requestedByUserId: 'u-1',
    requestedByName: 'Requester',
    requestedAt: new Date().toISOString(),
    proposedTargetsSummary: 'HOST-1',
    maintenanceWindowSummary: 'Sunday 02:00-05:00',
    rollbackPlan: 'Revert',
    validationResults: 'OK',
    decisions: [],
    ...overrides,
  };
}

export function makeConnector(overrides: Partial<Connector> = {}): Connector {
  const now = new Date().toISOString();
  return {
    id: 'conn-1',
    name: 'HQ Connector',
    site: 'HQ',
    hostname: 'conn-hq-01',
    version: '4.1.0',
    status: 'Online',
    authMode: 'Token',
    tokenExpiresAt: now,
    lastHeartbeatAt: now,
    capabilities: ['Discovery'],
    managedAssetCount: 1,
    ...overrides,
  };
}

export function makeUser(overrides: Partial<UserAccount> = {}): UserAccount {
  return {
    id: 'u-1',
    name: 'Alice Admin',
    email: 'alice@corp.local',
    role: 'Administrator',
    department: 'IT',
    active: true,
    ...overrides,
  };
}

export function makeJob(overrides: Partial<Job> = {}): Job {
  const now = new Date().toISOString();
  return {
    id: 'job-1',
    deploymentId: null,
    connectorId: 'conn-1',
    jobType: 'Discovery',
    state: 'Running',
    idempotencyKey: 'idem-1',
    attempts: 1,
    maxRetries: 3,
    timeoutSeconds: 300,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

export function makeAuditEvent(overrides: Partial<AuditEvent> = {}): AuditEvent {
  return {
    id: 'aud-1',
    timestamp: '2026-12-20T00:00:00.000Z',
    actorUserId: 'u-1',
    actorName: 'Admin',
    actorRole: 'Administrator',
    action: 'TEST_ACTION',
    targetType: 'Asset',
    targetId: 'a-1',
    targetLabel: 'HOST-1',
    previousValue: '',
    newValue: '',
    reason: 'test',
    correlationId: 'corr-1',
    ...overrides,
  };
}

export function makePlatformState(
  tenantId: string,
  name = 'Test Corp',
  billingEmail = 'admin@test.local',
  overrides: Partial<PlatformState> = {}
): PlatformState {
  const now = new Date().toISOString();
  return {
    schemaVersion: 3,
    bootstrapClaimed: true,
    tenants: [
      {
        id: tenantId,
        name,
        slug: name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, ''),
        subscriptionStatus: 'Active',
        billingEmail,
        createdAt: now,
        updatedAt: now,
        ssoConfig: {
          enabled: false,
          provider: 'OIDC',
          issuerUrl: '',
          clientId: '',
          domainHint: '',
          enforceSso: false,
          defaultRole: 'Read-only user',
          hasClientSecret: false,
          lastTestedAt: null,
          lastTestStatus: null,
        },
      },
    ],
    userCredentials: {},
    emailIndex: {},
    revokedSessionJtis: {},
    connectorRegistry: {},
    ...overrides,
  };
}
