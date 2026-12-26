import os from 'node:os';
import type {
  Asset,
  ConfigurationBackup,
  SoftwareSourceCategory,
  UpdateItem,
} from '../../shared/types/index.ts';

export interface DiscoveryResult {
  reachable: boolean;
  adapterName: string;
  osOrFirmwareVersion?: string;
  installedPackages?: Array<{ name: string; vendor: string; version: string }>;
  error?: string;
  timestamp: string;
}

export interface BackupResult {
  success: boolean;
  adapterName: string;
  backup?: Omit<ConfigurationBackup, 'id'>;
  error?: string;
}

export interface DeploymentExecutionResult {
  success: boolean;
  rebootTriggered: boolean;
  verifiedInstalled: boolean;
  adapterName: string;
  logs: Array<{ level: 'INFO' | 'WARN' | 'ERROR'; message: string }>;
  error?: string;
}

export interface VerificationResult {
  verified: boolean;
  adapterName: string;
  evidence: string;
  detectedVersion: string;
  error?: string;
}

export interface StagedLocalPatchRef {
  filename: string;
  sha256: string;
  absolutePath: string;
}

export interface UninstallExecutionResult {
  success: boolean;
  verifiedRemoved: boolean;
  rebootRequired?: boolean;
  adapterName: string;
  commandExecuted: string;
  logs: Array<{ level: 'INFO' | 'WARN' | 'ERROR'; message: string }>;
  error?: string;
}

export interface DeviceAdapter {
  readonly name: string;
  supports(asset: Asset): boolean;
  discover(asset: Asset): Promise<DiscoveryResult>;
  captureBackup?(asset: Asset, triggeredBy: string): Promise<BackupResult>;
  deploy(
    asset: Asset,
    update: UpdateItem,
    stagedPatch?: StagedLocalPatchRef | null,
    options?: { signal?: AbortSignal }
  ): Promise<DeploymentExecutionResult>;
  verify(
    asset: Asset,
    update: UpdateItem,
    options?: { signal?: AbortSignal }
  ): Promise<VerificationResult>;
  uninstall?(
    asset: Asset,
    packageName: string,
    sourceCategory?: SoftwareSourceCategory,
    options?: { signal?: AbortSignal }
  ): Promise<UninstallExecutionResult>;
}

export type AdapterLog = { level: 'INFO' | 'WARN' | 'ERROR'; message: string };

export function failDeploy(adapterName: string, logs: AdapterLog[], error: string): DeploymentExecutionResult {
  logs.push({ level: 'ERROR', message: error });
  return { success: false, rebootTriggered: false, verifiedInstalled: false, adapterName, logs, error };
}

export function failUninstall(adapterName: string, commandExecuted: string, error: string): UninstallExecutionResult {
  return { success: false, verifiedRemoved: false, adapterName, commandExecuted, logs: [{ level: 'ERROR', message: error }], error };
}

export function stripOptionalPort(target: string): { host: string; explicitPort?: number } {
  const trimmed = target.trim();
  const m = trimmed.match(/^([^:\[\]]+):(\d{1,5})$/);
  if (m) {
    const port = Number(m[2]);
    if (port >= 1 && port <= 65535) return { host: m[1], explicitPort: port };
  }
  return { host: trimmed };
}

export function isLocalHostAsset(asset: Asset): boolean {
  const localHost = os.hostname().toLowerCase();
  const localAddrs = new Set<string>(['localhost', '127.0.0.1', '::1', '0.0.0.0']);
  for (const entries of Object.values(os.networkInterfaces())) {
    for (const entry of entries ?? []) {
      if (entry.address) localAddrs.add(entry.address.toLowerCase());
    }
  }
  const normalizedHostname = stripOptionalPort(asset.hostname).host.toLowerCase();
  const ipList = asset.ipAddresses.map((ip) => stripOptionalPort(ip).host.toLowerCase());
  const hasExplicitPort =
    Boolean(stripOptionalPort(asset.hostname).explicitPort) ||
    asset.ipAddresses.some((ip) => Boolean(stripOptionalPort(ip).explicitPort));

  if (hasExplicitPort && asset.connectionMethod !== 'Local Host Agent') return false;
  if (
    asset.connectorId &&
    asset.connectorId !== 'local-host' &&
    asset.connectorId !== 'direct-probe' &&
    asset.connectionMethod !== 'Local Host Agent'
  ) {
    return false;
  }
  if (asset.connectionMethod === 'Local Host Agent' || asset.connectorId === 'local-host') return true;
  if (asset.connectorId === 'direct-probe' && asset.connectionMethod !== 'Manual / CSV') {
    return normalizedHostname === localHost;
  }
  return (
    normalizedHostname === localHost ||
    normalizedHostname === 'localhost' ||
    normalizedHostname === '127.0.0.1' ||
    normalizedHostname === '::1' ||
    ipList.some((ip) => localAddrs.has(ip))
  );
}
