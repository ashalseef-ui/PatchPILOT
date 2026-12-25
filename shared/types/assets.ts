import type {
  AssetType,
  ConnectionMethod,
  ConnectorHealth,
  Criticality,
  EnvironmentType,
  SupportStatus,
} from './auth.ts';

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
  sourceUpdateId?: string | null;
  revisionNumber?: number | null;
  maxDownloadSizeBytes?: number | null;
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
  pendingUpdatesWuaOk?: boolean | null;
  pendingUpdatesRebootPending?: boolean | null;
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
  warrantyEndDate?: string | null;
  purchaseDate?: string | null;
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

export type ScanScope =
  | 'all'
  | 'reachability'
  | 'hardware'
  | 'software'
  | 'pending_updates'
  | 'compliance';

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
  windowsConfidence?: 'verified' | 'likely' | 'low';
  verificationNote?: string;
  skipReason?: string;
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
  windowsOnly?: boolean;
  adCredentialRefId?: string | null;
}

export interface DomainScanResult {
  mode: DomainScanMode;
  domainQueried: string | null;
  cidrScanned: string | null;
  hosts: DomainDiscoveredHost[];
  skippedHosts?: DomainDiscoveredHost[];
  totalFound: number;
  reachableCount: number;
  newCount: number;
  existingCount: number;
  skippedNonWindowsCount?: number;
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
