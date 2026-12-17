import crypto from 'node:crypto';
import type {
  Asset,
  ConfigurationBackup,
  UpdateItem,
} from '../shared/types.ts';

export interface DiscoveryResult {
  reachable: boolean;
  isSimulated: boolean;
  adapterName: string;
  osOrFirmwareVersion?: string;
  installedPackages?: Array<{ name: string; vendor: string; version: string }>;
  error?: string;
  timestamp: string;
}

export interface BackupResult {
  success: boolean;
  isSimulated: boolean;
  adapterName: string;
  backup?: Omit<ConfigurationBackup, 'id'>;
  error?: string;
}

export interface DeploymentExecutionResult {
  success: boolean;
  rebootTriggered: boolean;
  verifiedInstalled: boolean;
  isSimulated: boolean;
  adapterName: string;
  logs: Array<{ level: 'INFO' | 'WARN' | 'ERROR'; message: string }>;
  error?: string;
}

export interface VerificationResult {
  verified: boolean;
  isSimulated: boolean;
  adapterName: string;
  evidence: string;
  detectedVersion: string;
  error?: string;
}

export interface DeviceAdapter {
  readonly name: string;
  readonly isSimulated: boolean;
  supports(asset: Asset): boolean;
  discover(asset: Asset): Promise<DiscoveryResult>;
  captureBackup?(asset: Asset, triggeredBy: string): Promise<BackupResult>;
  deploy(asset: Asset, update: UpdateItem, simulateFailure?: boolean): Promise<DeploymentExecutionResult>;
  verify(asset: Asset, update: UpdateItem): Promise<VerificationResult>;
}

/**
 * Simulated Windows Adapter (WinRM / WMI / CIM interface contract).
 * Clearly marked Simulated; never reports unreachable devices as compliant
 * and never treats a reboot prompt alone as verified installation.
 */
export class SimulatedWindowsAdapter implements DeviceAdapter {
  readonly name = 'Simulated Windows Adapter (WinRM/CIM)';
  readonly isSimulated = true;

  supports(asset: Asset): boolean {
    return (
      asset.assetType === 'Windows Server' ||
      asset.assetType === 'Windows Desktop' ||
      asset.assetType === 'Hypervisor'
    );
  }

  async discover(asset: Asset): Promise<DiscoveryResult> {
    const now = new Date().toISOString();
    if (asset.connectorHealth === 'Unreachable') {
      return {
        reachable: false,
        isSimulated: true,
        adapterName: this.name,
        error:
          asset.discoveryError ||
          'WinRM TCP/5985 connection timed out after 15000ms (Simulated)',
        timestamp: now,
      };
    }

    return {
      reachable: true,
      isSimulated: true,
      adapterName: this.name,
      osOrFirmwareVersion: asset.osOrFirmwareVersion,
      installedPackages: [
        { name: 'Google Chrome', vendor: 'Google LLC', version: '131.0.6778.86' },
        { name: 'Microsoft Edge', vendor: 'Microsoft', version: '131.0.2903.70' },
        { name: '7-Zip', vendor: 'Igor Pavlov', version: '24.08' },
      ],
      timestamp: now,
    };
  }

  async deploy(
    asset: Asset,
    update: UpdateItem,
    simulateFailure = false
  ): Promise<DeploymentExecutionResult> {
    const logs: Array<{ level: 'INFO' | 'WARN' | 'ERROR'; message: string }> = [
      {
        level: 'INFO',
        message: `[Simulated] Opening WinRM session to ${asset.hostname} via ${asset.connectionMethod} (credential ref ${asset.credentialRefId ?? 'none'})`,
      },
      {
        level: 'INFO',
        message: `[Simulated] Pre-flight disk & WUA service health check passed on ${asset.hostname}`,
      },
    ];

    if (asset.connectorHealth === 'Unreachable' || simulateFailure) {
      const err =
        asset.connectorHealth === 'Unreachable'
          ? `Host ${asset.hostname} unreachable during WinRM stage (${asset.discoveryError ?? 'timeout'})`
          : `Simulated installer exit code 0x800f0922 (CBS_E_INSTALLERS_FAILED) for ${update.externalId}`;
      logs.push({ level: 'ERROR', message: `[Simulated] ${err}` });
      return {
        success: false,
        rebootTriggered: false,
        verifiedInstalled: false,
        isSimulated: true,
        adapterName: this.name,
        logs,
        error: err,
      };
    }

    logs.push({
      level: 'INFO',
      message: `[Simulated] Downloaded ${update.externalId} (${update.downloadSizeMb} MB) and verified SHA-256 catalog signature`,
    });
    logs.push({
      level: 'INFO',
      message: `[Simulated] Staged ${update.title} via Windows Update Agent`,
    });

    if (update.rebootRequired) {
      logs.push({
        level: 'WARN',
        message: `[Simulated] Installer returned ERROR_SUCCESS_REBOOT_REQUIRED (3010). Reboot pending — verification cannot pass until post-reboot scan completes.`,
      });
    } else {
      logs.push({
        level: 'INFO',
        message: `[Simulated] Package applied cleanly without reboot; awaiting verification scan.`,
      });
    }

    return {
      success: true,
      rebootTriggered: update.rebootRequired,
      verifiedInstalled: false, // Enforces post-install verification rule!
      isSimulated: true,
      adapterName: this.name,
      logs,
    };
  }

  async verify(asset: Asset, update: UpdateItem): Promise<VerificationResult> {
    if (asset.connectorHealth === 'Unreachable') {
      return {
        verified: false,
        isSimulated: true,
        adapterName: this.name,
        evidence: 'Verification aborted: host unreachable',
        detectedVersion: asset.osOrFirmwareVersion,
        error: asset.discoveryError || 'Host unreachable during post-install scan',
      };
    }
    return {
      verified: true,
      isSimulated: true,
      adapterName: this.name,
      evidence: `[Simulated] Post-install WMI/CIM QuickFixEngineering & registry query confirmed ${update.externalId} (${update.targetVersion}) active`,
      detectedVersion: update.targetVersion,
    };
  }
}

/**
 * Simulated Network & Firewall Adapter (SNMPv3 / SSH / Vendor API contract).
 * Enforces configuration backup before firmware change and vendor health checks.
 */
export class SimulatedNetworkAdapter implements DeviceAdapter {
  readonly name = 'Simulated Network Adapter (SNMPv3/SSH)';
  readonly isSimulated = true;

  supports(asset: Asset): boolean {
    return (
      asset.assetType === 'Network Switch' ||
      asset.assetType === 'Firewall' ||
      asset.assetType === 'Router' ||
      asset.assetType === 'Wireless AP'
    );
  }

  async discover(asset: Asset): Promise<DiscoveryResult> {
    const now = new Date().toISOString();
    if (asset.connectorHealth === 'Unreachable') {
      return {
        reachable: false,
        isSimulated: true,
        adapterName: this.name,
        error:
          asset.discoveryError ||
          'SNMPv3 polling failed: usmStatsWrongDigests or UDP/161 timeout (Simulated)',
        timestamp: now,
      };
    }
    return {
      reachable: true,
      isSimulated: true,
      adapterName: this.name,
      osOrFirmwareVersion: asset.osOrFirmwareVersion,
      timestamp: now,
    };
  }

  async captureBackup(asset: Asset, triggeredBy: string): Promise<BackupResult> {
    if (asset.connectorHealth === 'Unreachable') {
      return {
        success: false,
        isSimulated: true,
        adapterName: this.name,
        error: `Cannot pull running-config from ${asset.hostname}: SSH/API unreachable`,
      };
    }
    const now = new Date().toISOString();
    const digest = crypto
      .createHash('sha256')
      .update(`${asset.id}:${asset.osOrFirmwareVersion}:${now}`)
      .digest('hex');

    return {
      success: true,
      isSimulated: true,
      adapterName: this.name,
      backup: {
        assetId: asset.id,
        createdAt: now,
        sizeKb: asset.assetType === 'Firewall' ? 412 : 128,
        checksumSha256: digest,
        configSummary: `[Simulated] running-config + startup-config + VLAN/BGP state snapshot (${asset.model})`,
        triggeredBy,
        status: 'Verified',
        isSimulated: true,
      },
    };
  }

  async deploy(
    asset: Asset,
    update: UpdateItem,
    simulateFailure = false
  ): Promise<DeploymentExecutionResult> {
    const logs: Array<{ level: 'INFO' | 'WARN' | 'ERROR'; message: string }> = [
      {
        level: 'INFO',
        message: `[Simulated] Initiating SSH/NETCONF firmware session on ${asset.hostname} (${asset.model})`,
      },
      {
        level: 'INFO',
        message: `[Simulated] Pre-change checks: flash free space OK, redundant PSU nominal, STP root topology recorded`,
      },
    ];

    if (asset.connectorHealth === 'Unreachable' || simulateFailure) {
      const err =
        asset.connectorHealth === 'Unreachable'
          ? `Device ${asset.hostname} unreachable on management plane`
          : `Simulated firmware image flash verification failed on ${asset.hostname}: MD5/SHA256 mismatch or bootvar write timeout`;
      logs.push({ level: 'ERROR', message: `[Simulated] ${err}` });
      logs.push({
        level: 'WARN',
        message: `[Simulated] Boot variable unchanged; device remains on ${asset.osOrFirmwareVersion}. Rollback not required.`,
      });
      return {
        success: false,
        rebootTriggered: false,
        verifiedInstalled: false,
        isSimulated: true,
        adapterName: this.name,
        logs,
        error: err,
      };
    }

    logs.push({
      level: 'INFO',
      message: `[Simulated] Staged image ${update.externalId} (${update.targetVersion}) to flash:/ and validated digital signature`,
    });
    logs.push({
      level: 'WARN',
      message: `[Simulated] Scheduled reload issued to boot ${update.targetVersion}; awaiting post-reload SNMPv3 health check`,
    });

    return {
      success: true,
      rebootTriggered: true,
      verifiedInstalled: false,
      isSimulated: true,
      adapterName: this.name,
      logs,
    };
  }

  async verify(asset: Asset, update: UpdateItem): Promise<VerificationResult> {
    if (asset.connectorHealth === 'Unreachable') {
      return {
        verified: false,
        isSimulated: true,
        adapterName: this.name,
        evidence: 'SNMPv3 sysDescr verification failed: unreachable',
        detectedVersion: asset.osOrFirmwareVersion,
        error: 'Device unreachable post-reload',
      };
    }
    return {
      verified: true,
      isSimulated: true,
      adapterName: this.name,
      evidence: `[Simulated] SNMPv3 sysDescr & interface operStatus verified ${update.targetVersion} online; zero port flap errors`,
      detectedVersion: update.targetVersion,
    };
  }
}

/**
 * Simulated Storage Array Adapter (Vendor REST API / SSH).
 * Enforces controller-by-controller non-disruptive upgrade (NDU) sequencing.
 */
export class SimulatedStorageAdapter implements DeviceAdapter {
  readonly name = 'Simulated Storage Adapter (Vendor API)';
  readonly isSimulated = true;

  supports(asset: Asset): boolean {
    return (
      asset.assetType === 'Storage Array' ||
      asset.assetType === 'Backup Appliance' ||
      asset.assetType === 'UPS'
    );
  }

  async discover(asset: Asset): Promise<DiscoveryResult> {
    const now = new Date().toISOString();
    if (asset.connectorHealth === 'Unreachable') {
      return {
        reachable: false,
        isSimulated: true,
        adapterName: this.name,
        error: asset.discoveryError || 'Storage management REST API 443 timeout (Simulated)',
        timestamp: now,
      };
    }
    return {
      reachable: true,
      isSimulated: true,
      adapterName: this.name,
      osOrFirmwareVersion: asset.osOrFirmwareVersion,
      timestamp: now,
    };
  }

  async captureBackup(asset: Asset, triggeredBy: string): Promise<BackupResult> {
    if (asset.connectorHealth === 'Unreachable') {
      return {
        success: false,
        isSimulated: true,
        adapterName: this.name,
        error: `Cannot pull cluster config bundle from ${asset.hostname}: storage management API unreachable`,
      };
    }
    const now = new Date().toISOString();
    const digest = crypto
      .createHash('sha256')
      .update(`${asset.id}:storage:${now}`)
      .digest('hex');

    return {
      success: true,
      isSimulated: true,
      adapterName: this.name,
      backup: {
        assetId: asset.id,
        createdAt: now,
        sizeKb: 840,
        checksumSha256: digest,
        configSummary: `[Simulated] Cluster config bundle, LUN masking & HA interconnect state (${asset.model})`,
        triggeredBy,
        status: 'Verified',
        isSimulated: true,
      },
    };
  }

  async deploy(
    asset: Asset,
    update: UpdateItem,
    simulateFailure = false
  ): Promise<DeploymentExecutionResult> {
    const logs: Array<{ level: 'INFO' | 'WARN' | 'ERROR'; message: string }> = [
      {
        level: 'INFO',
        message: `[Simulated] Connected to ${asset.hostname} management API; HA pair healthy`,
      },
      {
        level: 'INFO',
        message: `[Simulated] Controller-by-controller NDU sequence: Takeover Node B -> Upgrade -> Giveback -> Upgrade Node A`,
      },
    ];

    if (simulateFailure || asset.connectorHealth === 'Unreachable') {
      const err = `Simulated NDU pre-check halted: HA aggregate resilvering in progress on ${asset.hostname}`;
      logs.push({ level: 'ERROR', message: `[Simulated] ${err}` });
      return {
        success: false,
        rebootTriggered: false,
        verifiedInstalled: false,
        isSimulated: true,
        adapterName: this.name,
        logs,
        error: err,
      };
    }

    logs.push({
      level: 'INFO',
      message: `[Simulated] Both storage controllers transitioned to ${update.targetVersion}; awaiting post-upgrade multipath verification`,
    });

    return {
      success: true,
      rebootTriggered: false,
      verifiedInstalled: false,
      isSimulated: true,
      adapterName: this.name,
      logs,
    };
  }

  async verify(asset: Asset, update: UpdateItem): Promise<VerificationResult> {
    if (asset.connectorHealth === 'Unreachable') {
      return {
        verified: false,
        isSimulated: true,
        adapterName: this.name,
        evidence: 'Storage API verification aborted: management endpoint unreachable',
        detectedVersion: asset.osOrFirmwareVersion,
        error: asset.discoveryError || 'Storage controller unreachable during post-upgrade verification',
      };
    }
    return {
      verified: true,
      isSimulated: true,
      adapterName: this.name,
      evidence: `[Simulated] Storage API cluster-health & firmware-inventory confirmed ${update.targetVersion} active across all controllers`,
      detectedVersion: update.targetVersion,
    };
  }
}

const adapters: DeviceAdapter[] = [
  new SimulatedWindowsAdapter(),
  new SimulatedNetworkAdapter(),
  new SimulatedStorageAdapter(),
];

export function resolveAdapterForAsset(asset: Asset): DeviceAdapter {
  return adapters.find((a) => a.supports(asset)) ?? adapters[0];
}
