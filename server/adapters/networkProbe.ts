import dgram from 'node:dgram';
import net from 'node:net';
import os from 'node:os';
import type { Asset, ConnectionMethod, UpdateItem } from '../../shared/types.ts';
import { getProtectedPackageReason, isSafeUninstallPackageName } from '../../shared/uninstall.ts';
import { isWindowsAssetForAgentlessScan } from '../remoteScan.ts';
import {
  failDeploy,
  failUninstall,
  isLocalHostAsset,
  stripOptionalPort,
  type BackupResult,
  type DeploymentExecutionResult,
  type DeviceAdapter,
  type DiscoveryResult,
  type UninstallExecutionResult,
  type VerificationResult,
} from './types.ts';

function portForMethod(method: ConnectionMethod): number {
  if (method === 'AD / WinRM' || method === 'WMI / CIM') return 5985;
  if (method === 'Vendor REST API') return 443;
  if (method === 'SNMPv3') return 161;
  return 22;
}

const INFRA_TYPES = new Set<Asset['assetType']>([
  'Network Switch', 'Router', 'Firewall', 'Wireless AP',
  'Storage Array', 'Hypervisor', 'UPS', 'Backup Appliance',
]);

function discoveryPortsForAsset(asset: Asset): number[] {
  switch (asset.connectionMethod) {
    case 'AD / WinRM': return [5985, 5986];
    case 'WMI / CIM': return [5985, 135, 445];
    case 'Vendor REST API': return [443, 8443, 80];
    case 'SSH': return [22];
    case 'SNMPv3': return [161];
    case 'Manual / CSV':
      if (asset.assetType === 'Windows Desktop' || asset.assetType === 'Windows Server') return [5985, 5986, 445, 3389];
      if (INFRA_TYPES.has(asset.assetType)) return [443, 22, 161];
      return [22, 443];
    default: return [22];
  }
}

const SNMPV3_DISCOVERY_PDU = Buffer.from([
  0x30, 0x3a, 0x02, 0x01, 0x03, 0x30, 0x0f, 0x02, 0x02, 0x4a, 0x69, 0x02, 0x03, 0x00, 0xff, 0xe3,
  0x04, 0x01, 0x04, 0x02, 0x01, 0x03, 0x04, 0x10, 0x30, 0x0e, 0x04, 0x00, 0x02, 0x01, 0x00, 0x02,
  0x01, 0x00, 0x04, 0x00, 0x04, 0x00, 0x04, 0x00, 0x30, 0x12, 0x04, 0x00, 0x04, 0x00, 0xa0, 0x0c,
  0x02, 0x02, 0x4a, 0x69, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x00,
]);

export async function probeSnmpV3Udp(
  host: string,
  port = 161,
  timeoutMs = 2500
): Promise<{ reachable: boolean; latencyMs: number; transport: 'UDP'; error?: string }> {
  const start = Date.now();
  const cleanHost = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  const family: 'udp4' | 'udp6' = net.isIPv6(cleanHost) ? 'udp6' : 'udp4';
  return new Promise((resolve) => {
    const socket = dgram.createSocket(family);
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const finish = (reachable: boolean, error?: string) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      try { socket.close(); } catch { /* ignore */ }
      resolve({ reachable, latencyMs: Date.now() - start, transport: 'UDP', error });
    };
    timer = setTimeout(() => finish(false, `UDP/${port} SNMPv3 discovery timed out after ${timeoutMs}ms`), timeoutMs);
    socket.once('message', (msg) => finish(msg.length > 0 && msg[0] === 0x30, msg.length > 0 && msg[0] === 0x30 ? undefined : `UDP/${port} unexpected non-SNMP response`));
    socket.once('error', (err: NodeJS.ErrnoException) => finish(false, `UDP/${port} ${err.code || 'ERROR'}: ${err.message}`));
    try {
      socket.connect(port, cleanHost, () => {
        socket.send(SNMPV3_DISCOVERY_PDU, (sendErr) => {
          if (sendErr) finish(false, `UDP/${port} ${(sendErr as NodeJS.ErrnoException).code || 'SEND_ERROR'}: ${sendErr.message}`);
        });
      });
    } catch (err) {
      finish(false, `UDP/${port} ${err instanceof Error ? err.message : 'socket error'}`);
    }
  });
}

export async function probeTcpPort(
  host: string,
  port: number,
  timeoutMs = 2500,
  signal?: AbortSignal
): Promise<{ reachable: boolean; latencyMs: number; transport: 'TCP'; error?: string }> {
  const start = Date.now();
  if (signal?.aborted) {
    return { reachable: false, latencyMs: 0, transport: 'TCP', error: 'Probe aborted' };
  }
  const cleanHost = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  return new Promise((resolve) => {
    let socket: net.Socket | null = null;
    let settled = false;
    const onAbort = () => finish(false, 'Probe aborted');
    const finish = (reachable: boolean, error?: string) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', onAbort);
      if (socket) {
        socket.removeAllListeners();
        socket.destroy();
      }
      resolve({ reachable, latencyMs: Date.now() - start, transport: 'TCP', error });
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    try {
      socket = net.createConnection({ host: cleanHost, port });
    } catch (err) {
      finish(false, `TCP/${port} ${err instanceof Error ? err.message : 'ERROR'}`);
      return;
    }
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false, `TCP/${port} connection timed out after ${timeoutMs}ms`));
    socket.once('error', (err: NodeJS.ErrnoException) => finish(false, `TCP/${port} ${err.code || 'ERROR'}: ${err.message}`));
  });
}

async function probeProtocolPort(rawTarget: string, method: ConnectionMethod, timeoutMs = 2500) {
  const parsed = stripOptionalPort(rawTarget);
  const port = parsed.explicitPort ?? portForMethod(method);
  const res = method === 'SNMPv3' ? await probeSnmpV3Udp(parsed.host, port, timeoutMs) : await probeTcpPort(parsed.host, port, timeoutMs);
  return { host: parsed.host, port, ...res };
}

export class NetworkProbeAdapter implements DeviceAdapter {
  readonly name = 'Live Network Probe (TCP/UDP/TLS)';

  supports(asset: Asset): boolean {
    return !isLocalHostAsset(asset);
  }

  async discover(asset: Asset): Promise<DiscoveryResult> {
    const now = new Date().toISOString();
    const candidates = Array.from(new Set([...(asset.ipAddresses || []), asset.hostname].map((t) => (typeof t === 'string' ? t.trim() : '')).filter(Boolean)));
    if (candidates.length === 0) {
      return { reachable: false, adapterName: this.name, error: 'No IP address or hostname configured for probe.', timestamp: now };
    }
    const defaultPorts = discoveryPortsForAsset(asset);
    const errors: string[] = [];

    for (const rawTarget of candidates) {
      const parsed = stripOptionalPort(rawTarget);
      const ports = parsed.explicitPort ? [parsed.explicitPort] : defaultPorts;
      const results = await Promise.all(
        ports.map(async (port) => {
          if (asset.connectionMethod === 'SNMPv3' || port === 161) {
            const udp = await probeSnmpV3Udp(parsed.host, port, 2500);
            if (udp.reachable || asset.connectionMethod === 'SNMPv3') return { host: parsed.host, port, ...udp };
          }
          return { host: parsed.host, port, ...(await probeTcpPort(parsed.host, port, 2500)) };
        })
      );
      if (results.some((r) => r.reachable)) {
        return { reachable: true, adapterName: this.name, osOrFirmwareVersion: asset.osOrFirmwareVersion, timestamp: now };
      }
      for (const fail of results) if (fail.error) errors.push(`${fail.host}:${fail.port} (${fail.error})`);
    }
    return {
      reachable: false,
      adapterName: this.name,
      error: errors.slice(0, 3).join('; ') || `Target ${candidates[0]} unreachable on ${defaultPorts.join('/')}`,
      timestamp: now,
    };
  }

  async captureBackup(asset: Asset, _triggeredBy: string): Promise<BackupResult> {
    const probe = await probeProtocolPort(asset.ipAddresses[0] || asset.hostname, asset.connectionMethod, 2500);
    if (!probe.reachable) {
      return { success: false, adapterName: this.name, error: `Cannot pull configuration from ${asset.hostname} (${probe.host}:${probe.port} ${probe.transport}): ${probe.error}` };
    }
    if (asset.connectionMethod === 'Vendor REST API') {
      const clean = probe.host.startsWith('[') && probe.host.endsWith(']') ? probe.host.slice(1, -1) : probe.host;
      const authority = `${net.isIPv6(clean) ? `[${clean}]` : clean}${probe.port === 443 ? '' : `:${probe.port}`}`;
      try {
        const res = await fetch(`https://${authority}`, { method: 'HEAD', signal: AbortSignal.timeout(3000) });
        return {
          success: false,
          adapterName: this.name,
          error: `HTTPS endpoint ${authority} responded (HTTP ${res.status}), but HTTP HEAD metadata is not a running-configuration backup. Authenticated vendor backup export via an active On-Premises Connector with vaulted credentials is required before firmware gates can pass.`,
        };
      } catch (err) {
        return {
          success: false,
          adapterName: this.name,
          error: `HTTPS endpoint check failed for ${authority}: ${err instanceof Error ? err.message : 'TLS error'}. Full configuration backup requires an active On-Premises Connector with vaulted credentials.`,
        };
      }
    }
    return {
      success: false,
      adapterName: this.name,
      error: `${probe.transport}/${probe.port} reachable on ${asset.hostname}, but full ${asset.connectionMethod} running-config retrieval requires an active On-Premises Connector with vaulted credentials.`,
    };
  }

  async deploy(asset: Asset, update: UpdateItem): Promise<DeploymentExecutionResult> {
    const probe = await probeProtocolPort(asset.ipAddresses[0] || asset.hostname, asset.connectionMethod, 2500);
    if (!probe.reachable) {
      return failDeploy(this.name, [], `Target ${asset.hostname} (${probe.host}:${probe.port} ${probe.transport}) is unreachable: ${probe.error}`);
    }
    if (isWindowsAssetForAgentlessScan(asset) && os.platform() !== 'win32') {
      return failDeploy(
        this.name,
        [],
        `Direct control-plane deployment for ${update.externalId} on Windows (${asset.connectionMethod}) requires running PatchPilot on a Windows host or pairing an Online On-Premises Connector (${asset.connectorId}) in the target subnet.`
      );
    }
    return failDeploy(this.name, [], `Direct control-plane deployment for ${update.externalId} requires an Online On-Premises Connector (${asset.connectorId}) to execute ${asset.connectionMethod} inside the target subnet.`);
  }

  async verify(asset: Asset, update: UpdateItem): Promise<VerificationResult> {
    const probe = await probeProtocolPort(asset.ipAddresses[0] || asset.hostname, asset.connectionMethod, 2500);
    if (!probe.reachable) {
      return { verified: false, adapterName: this.name, evidence: `Host ${asset.hostname} unreachable on ${probe.transport}/${probe.port}: ${probe.error}`, detectedVersion: asset.osOrFirmwareVersion, error: probe.error };
    }
    return {
      verified: false,
      adapterName: this.name,
      evidence: `Management port ${probe.transport}/${probe.port} responded (${probe.latencyMs}ms), awaiting signed On-Premises Connector verification for ${update.externalId}.`,
      detectedVersion: asset.osOrFirmwareVersion,
      error: 'Awaiting connector-signed version verification',
    };
  }

  async uninstall(asset: Asset, packageName: string): Promise<UninstallExecutionResult> {
    const cleanName = packageName.trim();
    if (!isSafeUninstallPackageName(cleanName)) {
      return failUninstall(this.name, 'Rejected before probe', `Package name "${packageName}" failed strict safety validation.`);
    }
    const protectedReason = getProtectedPackageReason(cleanName);
    if (protectedReason) {
      return failUninstall(this.name, 'Blocked by core OS package safeguard', protectedReason);
    }
    const probe = await probeProtocolPort(asset.ipAddresses[0] || asset.hostname, asset.connectionMethod, 2500);
    if (!probe.reachable) {
      return failUninstall(this.name, `Probe ${probe.transport}/${probe.port}`, `Target ${asset.hostname} (${probe.host}:${probe.port} ${probe.transport}) is unreachable: ${probe.error}`);
    }
    return failUninstall(
      this.name,
      `${asset.connectionMethod} via ${asset.connectorId}`,
      `Direct control-plane uninstallation for "${cleanName}" requires an Online On-Premises Connector (${asset.connectorId}) to execute ${asset.connectionMethod} inside the target subnet.`
    );
  }
}
