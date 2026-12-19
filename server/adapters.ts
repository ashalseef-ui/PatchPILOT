import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import { promisify } from 'node:util';
import type {
  Asset,
  ConfigurationBackup,
  ConnectionMethod,
  UpdateItem,
} from '../shared/types.ts';

const execFileAsync = promisify(execFile);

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

export interface DeviceAdapter {
  readonly name: string;
  supports(asset: Asset): boolean;
  discover(asset: Asset): Promise<DiscoveryResult>;
  captureBackup?(asset: Asset, triggeredBy: string): Promise<BackupResult>;
  deploy(
    asset: Asset,
    update: UpdateItem,
    stagedPatch?: StagedLocalPatchRef | null
  ): Promise<DeploymentExecutionResult>;
  verify(asset: Asset, update: UpdateItem): Promise<VerificationResult>;
}

function getLocalInterfaceAddresses(): Set<string> {
  const addrs = new Set<string>(['localhost', '127.0.0.1', '::1', '0.0.0.0']);
  const nets = os.networkInterfaces();
  for (const entries of Object.values(nets)) {
    if (!entries) continue;
    for (const entry of entries) {
      if (entry.address) {
        addrs.add(entry.address.toLowerCase());
      }
    }
  }
  return addrs;
}

function stripOptionalPort(target: string): { host: string; explicitPort?: number } {
  const trimmed = target.trim();
  const ipv4OrHostMatch = trimmed.match(/^([^:\[\]]+):(\d{1,5})$/);
  if (ipv4OrHostMatch) {
    const port = Number(ipv4OrHostMatch[2]);
    if (port >= 1 && port <= 65535) {
      return { host: ipv4OrHostMatch[1], explicitPort: port };
    }
  }
  return { host: trimmed };
}

export function isLocalHostAsset(asset: Asset): boolean {
  const localHost = os.hostname().toLowerCase();
  const localAddrs = getLocalInterfaceAddresses();
  const normalizedHostname = stripOptionalPort(asset.hostname).host.toLowerCase();
  const ipList = asset.ipAddresses.map((ip) => stripOptionalPort(ip).host.toLowerCase());
  const hasExplicitPort =
    Boolean(stripOptionalPort(asset.hostname).explicitPort) ||
    asset.ipAddresses.some((ip) => Boolean(stripOptionalPort(ip).explicitPort));

  // If user explicitly registered host:port (e.g. localhost:3000) with a network protocol, probe that port
  if (hasExplicitPort && asset.connectionMethod !== 'Local Host Agent') {
    return false;
  }

  return (
    asset.connectionMethod === 'Local Host Agent' ||
    asset.connectorId === 'local-host' ||
    normalizedHostname === localHost ||
    normalizedHostname === 'localhost' ||
    normalizedHostname === '127.0.0.1' ||
    normalizedHostname === '::1' ||
    ipList.some((ip) => localAddrs.has(ip))
  );
}

function readOsReleasePretty(): string {
  try {
    if (fs.existsSync('/etc/os-release')) {
      const content = fs.readFileSync('/etc/os-release', 'utf8');
      const match = content.match(/^PRETTY_NAME="?(.*?)"?$/m);
      if (match?.[1]) return `${match[1]} (Kernel ${os.release()})`;
    }
  } catch {
    // Fallback to Node os release
  }
  return `${os.type()} ${os.release()} (${os.arch()})`;
}

async function queryLocalInstalledPackages(): Promise<
  Array<{ name: string; vendor: string; version: string }>
> {
  try {
    const { stdout } = await execFileAsync(
      'dpkg-query',
      ['-W', '-f=${Package}\t${Version}\t${Maintainer}\n'],
      { timeout: 5000, maxBuffer: 4 * 1024 * 1024 }
    );
    const rows = stdout
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => {
        const [name, version, maintainer] = line.split('\t');
        const vendor = (maintainer || 'OS Distribution').replace(/<[^>]+>/g, '').trim() || 'OS Distribution';
        return { name, vendor, version };
      });
    return rows;
  } catch {
    return [
      { name: 'nodejs', vendor: 'Node.js Foundation', version: process.version.replace(/^v/, '') },
    ];
  }
}

function portForMethod(method: ConnectionMethod): number {
  switch (method) {
    case 'AD / WinRM':
    case 'WMI / CIM':
      return 5985;
    case 'SSH':
      return 22;
    case 'Vendor REST API':
      return 443;
    case 'SNMPv3':
      return 161;
    default:
      return 22;
  }
}

async function probeTcpPort(
  host: string,
  port: number,
  timeoutMs = 2500
): Promise<{ reachable: boolean; latencyMs: number; error?: string }> {
  const start = Date.now();
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    let settled = false;

    const finish = (reachable: boolean, error?: string) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ reachable, latencyMs: Date.now() - start, error });
    };

    socket.setTimeout(timeoutMs);
    socket.on('connect', () => finish(true));
    socket.on('timeout', () => finish(false, `TCP/${port} connection timed out after ${timeoutMs}ms`));
    socket.on('error', (err: NodeJS.ErrnoException) =>
      finish(false, `TCP/${port} ${err.code || 'ERROR'}: ${err.message}`)
    );
  });
}

export function compareLooseVersions(installed: string, target: string): boolean {
  const a = installed.replace(/^[^0-9]*/, '').split(/[^0-9]+/).filter(Boolean).map(Number);
  const b = target.replace(/^[^0-9]*/, '').split(/[^0-9]+/).filter(Boolean).map(Number);
  const len = Math.max(a.length, b.length);
  if (len === 0) return installed.trim() === target.trim();
  for (let i = 0; i < len; i++) {
    const av = a[i] ?? 0;
    const bv = b[i] ?? 0;
    if (av > bv) return true;
    if (av < bv) return false;
  }
  return true;
}

/**
 * Live Local Host Adapter: inspects the real running machine using OS APIs and dpkg-query.
 */
export class LocalHostAdapter implements DeviceAdapter {
  readonly name = 'Local Host Agent (OS/dpkg)';

  supports(asset: Asset): boolean {
    return isLocalHostAsset(asset);
  }

  async discover(_asset: Asset): Promise<DiscoveryResult> {
    const now = new Date().toISOString();
    const osVersion = readOsReleasePretty();
    const packages = await queryLocalInstalledPackages();
    return {
      reachable: true,
      adapterName: this.name,
      osOrFirmwareVersion: osVersion,
      installedPackages: packages,
      timestamp: now,
    };
  }

  async captureBackup(asset: Asset, triggeredBy: string): Promise<BackupResult> {
    const now = new Date().toISOString();
    const parts: string[] = [
      `host=${os.hostname()}`,
      `kernel=${os.release()}`,
      `os=${readOsReleasePretty()}`,
    ];
    for (const file of ['/etc/hosts', '/etc/resolv.conf', '/etc/os-release']) {
      try {
        if (fs.existsSync(file)) {
          parts.push(`--- ${file} ---\n${fs.readFileSync(file, 'utf8')}`);
        }
      } catch {
        // Ignore unreadable optional system files
      }
    }
    const pkgs = await queryLocalInstalledPackages();
    parts.push(`--- packages (${pkgs.length}) ---`);
    parts.push(pkgs.slice(0, 200).map((p) => `${p.name}=${p.version}`).join('\n'));

    const payload = parts.join('\n');
    const checksumSha256 = crypto.createHash('sha256').update(payload).digest('hex');
    const sizeKb = Math.max(1, Math.ceil(Buffer.byteLength(payload, 'utf8') / 1024));

    return {
      success: true,
      adapterName: this.name,
      backup: {
        assetId: asset.id,
        createdAt: now,
        sizeKb,
        checksumSha256,
        configSummary: `Live OS network/resolver & package manifest snapshot (${pkgs.length} packages)`,
        triggeredBy,
        status: 'Verified',
      },
    };
  }

  async deploy(
    asset: Asset,
    update: UpdateItem,
    stagedPatch?: StagedLocalPatchRef | null
  ): Promise<DeploymentExecutionResult> {
    const logs: Array<{ level: 'INFO' | 'WARN' | 'ERROR'; message: string }> = [
      {
        level: 'INFO',
        message: `Inspecting local host ${asset.hostname} (${readOsReleasePretty()}) for ${update.externalId}`,
      },
    ];

    if (stagedPatch) {
      logs.push({
        level: 'INFO',
        message: `Staged local repository file verified: ${stagedPatch.filename} (SHA-256 ${stagedPatch.sha256.slice(0, 12)}...)`,
      });
      if (stagedPatch.filename.toLowerCase().endsWith('.deb')) {
        try {
          await execFileAsync('dpkg', ['-i', stagedPatch.absolutePath], { timeout: 30000 });
          logs.push({
            level: 'INFO',
            message: `Installed ${stagedPatch.filename} directly from local repository without WAN download.`,
          });
          return {
            success: true,
            rebootTriggered: update.rebootRequired,
            verifiedInstalled: false,
            adapterName: this.name,
            logs,
          };
        } catch (err) {
          const msg = err instanceof Error ? err.message : 'dpkg local install failed';
          logs.push({ level: 'ERROR', message: `Local repository install failed: ${msg}` });
          return {
            success: false,
            rebootTriggered: false,
            verifiedInstalled: false,
            adapterName: this.name,
            logs,
            error: msg,
          };
        }
      }
    }

    const packages = await queryLocalInstalledPackages();
    const matchedPkg = packages.find(
      (p) =>
        update.affectedProducts.some((prod) => p.name.toLowerCase() === prod.toLowerCase()) ||
        update.title.toLowerCase().includes(p.name.toLowerCase())
    );

    if (matchedPkg && update.targetVersion && compareLooseVersions(matchedPkg.version, update.targetVersion)) {
      logs.push({
        level: 'INFO',
        message: `Live dpkg-query confirmed ${matchedPkg.name} is already at version ${matchedPkg.version} (>= ${update.targetVersion})`,
      });
      return {
        success: true,
        rebootTriggered: false,
        verifiedInstalled: true,
        adapterName: this.name,
        logs,
      };
    }

    if (matchedPkg) {
      try {
        await execFileAsync('apt-get', ['install', '-y', matchedPkg.name], {
          timeout: 30000,
        });
        logs.push({
          level: 'INFO',
          message: `Executed apt-get install -y ${matchedPkg.name}; proceeding to verification scan.`,
        });
        return {
          success: true,
          rebootTriggered: update.rebootRequired,
          verifiedInstalled: false,
          adapterName: this.name,
          logs,
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'apt-get execution failed';
        logs.push({
          level: 'ERROR',
          message: `Package remediation failed on ${asset.hostname}: ${msg}`,
        });
        return {
          success: false,
          rebootTriggered: false,
          verifiedInstalled: false,
          adapterName: this.name,
          logs,
          error: msg,
        };
      }
    }

    const reason = `No matching local Debian package or privilege to auto-apply ${update.externalId} (${update.vendor}). Apply vendor patch locally or dispatch via elevated connector.`;
    logs.push({ level: 'ERROR', message: reason });
    return {
      success: false,
      rebootTriggered: false,
      verifiedInstalled: false,
      adapterName: this.name,
      logs,
      error: reason,
    };
  }

  async verify(asset: Asset, update: UpdateItem): Promise<VerificationResult> {
    const packages = await queryLocalInstalledPackages();
    const matchedPkg = packages.find(
      (p) =>
        update.affectedProducts.some((prod) => p.name.toLowerCase() === prod.toLowerCase()) ||
        update.title.toLowerCase().includes(p.name.toLowerCase())
    );
    if (matchedPkg && update.targetVersion) {
      const ok = compareLooseVersions(matchedPkg.version, update.targetVersion);
      return {
        verified: ok,
        adapterName: this.name,
        evidence: ok
          ? `Live dpkg-query confirmed ${matchedPkg.name} version ${matchedPkg.version} (>= ${update.targetVersion})`
          : `Installed ${matchedPkg.name} version ${matchedPkg.version} is still below target ${update.targetVersion}`,
        detectedVersion: matchedPkg.version,
        error: ok ? undefined : `Version mismatch: found ${matchedPkg.version}`,
      };
    }

    return {
      verified: false,
      adapterName: this.name,
      evidence: `Unable to verify ${update.externalId} on ${asset.hostname}: no matching package or advisory marker detected on host.`,
      detectedVersion: readOsReleasePretty(),
      error: `Advisory ${update.externalId} not confirmed installed on host`,
    };
  }
}

/**
 * Live Direct Network Probe Adapter: conducts real TCP socket checks against target management ports.
 */
export class NetworkProbeAdapter implements DeviceAdapter {
  readonly name = 'Live Network Probe (TCP/TLS)';

  supports(asset: Asset): boolean {
    return !isLocalHostAsset(asset);
  }

  async discover(asset: Asset): Promise<DiscoveryResult> {
    const now = new Date().toISOString();
    const rawTarget = asset.ipAddresses[0] || asset.hostname;
    const parsed = stripOptionalPort(rawTarget);
    const port = parsed.explicitPort ?? portForMethod(asset.connectionMethod);
    const probe = await probeTcpPort(parsed.host, port, 2500);

    if (!probe.reachable) {
      return {
        reachable: false,
        adapterName: this.name,
        error: probe.error || `Target ${parsed.host}:${port} unreachable`,
        timestamp: now,
      };
    }

    return {
      reachable: true,
      adapterName: this.name,
      osOrFirmwareVersion: asset.osOrFirmwareVersion,
      timestamp: now,
    };
  }

  async captureBackup(asset: Asset, triggeredBy: string): Promise<BackupResult> {
    const targetHost = asset.ipAddresses[0] || asset.hostname;
    const port = portForMethod(asset.connectionMethod);
    const probe = await probeTcpPort(targetHost, port, 2500);

    if (!probe.reachable) {
      return {
        success: false,
        adapterName: this.name,
        error: `Cannot pull configuration from ${asset.hostname} (${targetHost}:${port}): ${probe.error}`,
      };
    }

    if (asset.connectionMethod === 'Vendor REST API') {
      try {
        const res = await fetch(`https://${targetHost}`, {
          method: 'HEAD',
          signal: AbortSignal.timeout(3000),
        });
        const headerManifest = JSON.stringify({
          host: asset.hostname,
          target: targetHost,
          status: res.status,
          server: res.headers.get('server'),
          date: res.headers.get('date'),
        });
        const checksumSha256 = crypto.createHash('sha256').update(headerManifest).digest('hex');
        return {
          success: true,
          adapterName: this.name,
          backup: {
            assetId: asset.id,
            createdAt: new Date().toISOString(),
            sizeKb: Math.max(1, Math.ceil(Buffer.byteLength(headerManifest) / 1024)),
            checksumSha256,
            configSummary: `Live HTTPS API metadata snapshot from ${targetHost} (HTTP ${res.status})`,
            triggeredBy,
            status: 'Verified',
          },
        };
      } catch (err) {
        return {
          success: false,
          adapterName: this.name,
          error: `HTTPS endpoint snapshot failed for ${targetHost}: ${err instanceof Error ? err.message : 'TLS error'}`,
        };
      }
    }

    return {
      success: false,
      adapterName: this.name,
      error: `Port ${port} reachable on ${asset.hostname}, but full ${asset.connectionMethod} running-config retrieval requires an active On-Premises Connector with vaulted credentials.`,
    };
  }

  async deploy(asset: Asset, update: UpdateItem): Promise<DeploymentExecutionResult> {
    const targetHost = asset.ipAddresses[0] || asset.hostname;
    const port = portForMethod(asset.connectionMethod);
    const probe = await probeTcpPort(targetHost, port, 2500);
    if (!probe.reachable) {
      const err = `Target ${asset.hostname} (${targetHost}:${port}) is unreachable: ${probe.error}`;
      return {
        success: false,
        rebootTriggered: false,
        verifiedInstalled: false,
        adapterName: this.name,
        logs: [{ level: 'ERROR', message: err }],
        error: err,
      };
    }

    const err = `Direct control-plane deployment for ${update.externalId} requires an Online On-Premises Connector (${asset.connectorId}) to execute ${asset.connectionMethod} inside the target subnet.`;
    return {
      success: false,
      rebootTriggered: false,
      verifiedInstalled: false,
      adapterName: this.name,
      logs: [{ level: 'ERROR', message: err }],
      error: err,
    };
  }

  async verify(asset: Asset, update: UpdateItem): Promise<VerificationResult> {
    const targetHost = asset.ipAddresses[0] || asset.hostname;
    const port = portForMethod(asset.connectionMethod);
    const probe = await probeTcpPort(targetHost, port, 2500);
    if (!probe.reachable) {
      return {
        verified: false,
        adapterName: this.name,
        evidence: `Host ${asset.hostname} unreachable on TCP/${port}: ${probe.error}`,
        detectedVersion: asset.osOrFirmwareVersion,
        error: probe.error,
      };
    }
    return {
      verified: false,
      adapterName: this.name,
      evidence: `Management port TCP/${port} responded (${probe.latencyMs}ms), awaiting signed On-Premises Connector verification for ${update.externalId}.`,
      detectedVersion: asset.osOrFirmwareVersion,
      error: 'Awaiting connector-signed version verification',
    };
  }
}

const adapters: DeviceAdapter[] = [
  new LocalHostAdapter(),
  new NetworkProbeAdapter(),
];

export function resolveAdapterForAsset(asset: Asset): DeviceAdapter {
  return adapters.find((a) => a.supports(asset)) ?? adapters[1];
}
