import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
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
import {
  getProtectedPackageReason,
  isSafeUninstallPackageName,
} from '../shared/uninstall.ts';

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

export interface UninstallExecutionResult {
  success: boolean;
  verifiedRemoved: boolean;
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
    stagedPatch?: StagedLocalPatchRef | null
  ): Promise<DeploymentExecutionResult>;
  verify(asset: Asset, update: UpdateItem): Promise<VerificationResult>;
  uninstall?(asset: Asset, packageName: string): Promise<UninstallExecutionResult>;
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

  // Never hijack an asset managed by a remote On-Premises Connector into LocalHostAdapter
  if (
    asset.connectorId &&
    asset.connectorId !== 'local-host' &&
    asset.connectorId !== 'direct-probe' &&
    asset.connectionMethod !== 'Local Host Agent'
  ) {
    return false;
  }

  if (asset.connectionMethod === 'Local Host Agent' || asset.connectorId === 'local-host') {
    return true;
  }

  // If a user explicitly registered a network protocol with direct-probe on loopback, let NetworkProbeAdapter probe that port
  if (
    asset.connectorId === 'direct-probe' &&
    asset.connectionMethod !== 'Manual / CSV'
  ) {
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
        const vendor =
          (maintainer || 'OS Distribution').replace(/<[^>]+>/g, '').trim() || 'OS Distribution';
        return { name, vendor, version };
      });
    if (rows.length > 0) return rows;
  } catch {
    // Fallback to RPM on RHEL / Rocky / Alma / Fedora / SUSE hosts
  }

  try {
    const { stdout } = await execFileAsync(
      'rpm',
      ['-qa', '--queryformat', '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n'],
      { timeout: 5000, maxBuffer: 4 * 1024 * 1024 }
    );
    const rows = stdout
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => {
        const [name, version, vendor] = line.split('\t');
        return { name, vendor: (vendor || 'OS Distribution').trim(), version };
      });
    if (rows.length > 0) return rows;
  } catch {
    // Fallback to Node runtime entry
  }

  return [
    { name: 'nodejs', vendor: 'Node.js Foundation', version: process.version.replace(/^v/, '') },
  ];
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

function discoveryPortsForAsset(asset: Asset): number[] {
  switch (asset.connectionMethod) {
    case 'AD / WinRM':
      return [5985, 5986];
    case 'WMI / CIM':
      return [5985, 135, 445];
    case 'Vendor REST API':
      return [443, 8443, 80];
    case 'SSH':
      return [22];
    case 'SNMPv3':
      return [161];
    case 'Manual / CSV': {
      if (asset.assetType === 'Windows Desktop' || asset.assetType === 'Windows Server') {
        return [5985, 5986, 445, 3389];
      }
      if (
        asset.assetType === 'Network Switch' ||
        asset.assetType === 'Router' ||
        asset.assetType === 'Firewall' ||
        asset.assetType === 'Wireless AP' ||
        asset.assetType === 'Storage Array' ||
        asset.assetType === 'Hypervisor' ||
        asset.assetType === 'UPS' ||
        asset.assetType === 'Backup Appliance'
      ) {
        return [443, 22, 161];
      }
      return [22, 443];
    }
    default:
      return [22];
  }
}

// Minimal RFC 3414 SNMPv3 discovery GetRequest PDU (msgFlags=0x04 reportable, empty authoritativeEngineID)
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
      try {
        socket.close();
      } catch {
        // ignore close error
      }
      resolve({ reachable, latencyMs: Date.now() - start, transport: 'UDP', error });
    };

    timer = setTimeout(() => {
      finish(false, `UDP/${port} SNMPv3 discovery timed out after ${timeoutMs}ms`);
    }, timeoutMs);

    socket.once('message', (msg) => {
      if (msg.length > 0 && msg[0] === 0x30) {
        finish(true);
      } else {
        finish(false, `UDP/${port} unexpected non-SNMP response`);
      }
    });

    socket.once('error', (err: NodeJS.ErrnoException) => {
      finish(false, `UDP/${port} ${err.code || 'ERROR'}: ${err.message}`);
    });

    try {
      socket.connect(port, cleanHost, () => {
        socket.send(SNMPV3_DISCOVERY_PDU, (sendErr) => {
          if (sendErr) {
            const err = sendErr as NodeJS.ErrnoException;
            finish(false, `UDP/${port} ${err.code || 'SEND_ERROR'}: ${err.message}`);
          }
        });
      });
    } catch (err) {
      finish(false, `UDP/${port} ${err instanceof Error ? err.message : 'socket error'}`);
    }
  });
}

async function probeTcpPort(
  host: string,
  port: number,
  timeoutMs = 2500
): Promise<{ reachable: boolean; latencyMs: number; transport: 'TCP'; error?: string }> {
  const start = Date.now();
  const cleanHost = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  return new Promise((resolve) => {
    const socket = net.createConnection({ host: cleanHost, port });
    let settled = false;

    const finish = (reachable: boolean, error?: string) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ reachable, latencyMs: Date.now() - start, transport: 'TCP', error });
    };

    socket.setTimeout(timeoutMs);
    socket.on('connect', () => finish(true));
    socket.on('timeout', () => finish(false, `TCP/${port} connection timed out after ${timeoutMs}ms`));
    socket.on('error', (err: NodeJS.ErrnoException) =>
      finish(false, `TCP/${port} ${err.code || 'ERROR'}: ${err.message}`)
    );
  });
}

function formatHttpsTarget(host: string, port: number): string {
  const clean = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  const formattedHost = net.isIPv6(clean) ? `[${clean}]` : clean;
  return port === 443 ? formattedHost : `${formattedHost}:${port}`;
}

async function probeProtocolPort(
  rawTarget: string,
  method: ConnectionMethod,
  timeoutMs = 2500
): Promise<{
  host: string;
  port: number;
  reachable: boolean;
  latencyMs: number;
  transport: 'TCP' | 'UDP';
  error?: string;
}> {
  const parsed = stripOptionalPort(rawTarget);
  const port = parsed.explicitPort ?? portForMethod(method);
  if (method === 'SNMPv3') {
    const udp = await probeSnmpV3Udp(parsed.host, port, timeoutMs);
    return { host: parsed.host, port, ...udp };
  }
  const tcp = await probeTcpPort(parsed.host, port, timeoutMs);
  return { host: parsed.host, port, ...tcp };
}

export const UNSPECIFIED_TARGET_VERSION = 'Unspecified (verify advisory)';

const NON_VERSION_PLACEHOLDERS = new Set([
  '',
  'unknown',
  'unspecified',
  'n/a',
  'na',
  'none',
  'tbd',
  'latest',
  'latest patched release',
  'latest release',
  'vendor advisory',
  'see advisory',
  'unversioned',
  UNSPECIFIED_TARGET_VERSION.toLowerCase(),
]);

const GENERIC_PRODUCT_TOKENS = new Set([
  'linux',
  'windows',
  'unix',
  'macos',
  'darwin',
  'firmware',
  'software',
  'server',
  'os',
  'network',
  'router',
  'switch',
  'application',
  'endpoint',
  'system',
  'device',
  'kernel',
  'driver',
  'bios',
  'uefi',
  'all',
  'multiple',
  'various',
  'unspecified',
]);

const MSRC_BULLETIN_RE = /^\d{4}-(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)(?:\b|[-_])/i;
const SAFE_DEBIAN_PKG_RE = /^[a-z0-9][a-z0-9+.-]{1,127}$/;

export function isValidDebianPackageName(name: string): boolean {
  return SAFE_DEBIAN_PKG_RE.test(name.trim());
}

export function normalizePackageName(name: string): string {
  return name.trim().toLowerCase().replace(/:[a-z0-9][a-z0-9-]*$/i, '');
}

export function extractComparableVersionToken(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();
  if (
    !trimmed ||
    NON_VERSION_PLACEHOLDERS.has(lower) ||
    lower.includes('latest patched') ||
    lower.includes('verify advisory') ||
    lower.includes('see advisory') ||
    lower.includes('vendor patch') ||
    MSRC_BULLETIN_RE.test(trimmed)
  ) {
    return null;
  }

  // Reject prose sentences (e.g. "Update to version 1.2")
  const words = trimmed.split(/\s+/);
  if (words.length > 2) return null;

  // Direct version token (supports optional leading 'v'/'rel-' and Debian epoch '1:')
  const direct = trimmed.match(/^(?:v|rel[-_ ]?)?(\d+(?::\d+)?(?:[._+-~][0-9a-zA-Z]+)*)$/i);
  if (direct?.[1]) return direct[1];

  // Single non-numeric product prefix + version token (e.g. "OpenSSL 3.0.13", "nginx/1.24.0")
  const prefixed = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+._-]*)[ /]+(?:v)?(\d+(?::\d+)?(?:[._+-~][0-9a-zA-Z]+)*)$/i);
  if (prefixed && !/\d/.test(prefixed[1]) && prefixed[2]) {
    return prefixed[2];
  }

  return null;
}

export function isComparableVersion(raw: string | null | undefined): boolean {
  return extractComparableVersionToken(raw) !== null;
}

function splitEpoch(token: string): { epoch: number | null; rest: string } {
  const idx = token.indexOf(':');
  if (idx > 0 && /^\d+$/.test(token.slice(0, idx))) {
    return { epoch: Number(token.slice(0, idx)), rest: token.slice(idx + 1) };
  }
  return { epoch: null, rest: token };
}

function tokenizeVersionPart(part: string): number[] {
  return part
    .split(/[^0-9]+/)
    .filter(Boolean)
    .map(Number);
}

/**
 * Compares two version strings numerically.
 * Returns -1 (installed < target), 0 (equal), 1 (installed > target), or null if either side is not comparable.
 */
export function compareComparableVersions(
  installed: string | null | undefined,
  target: string | null | undefined
): -1 | 0 | 1 | null {
  const tokA = extractComparableVersionToken(installed);
  const tokB = extractComparableVersionToken(target);
  if (!tokA || !tokB) return null;

  const a = splitEpoch(tokA);
  const b = splitEpoch(tokB);
  if (a.epoch !== null && b.epoch !== null && a.epoch !== b.epoch) {
    return a.epoch > b.epoch ? 1 : -1;
  }

  const aNums = tokenizeVersionPart(a.rest);
  const bNums = tokenizeVersionPart(b.rest);
  const len = Math.max(aNums.length, bNums.length);
  if (len === 0) return null;

  for (let i = 0; i < len; i++) {
    const av = aNums[i] ?? 0;
    const bv = bNums[i] ?? 0;
    if (av > bv) return 1;
    if (av < bv) return -1;
  }
  return 0;
}

export function compareLooseVersions(installed: string, target: string): boolean {
  const cmp = compareComparableVersions(installed, target);
  if (cmp !== null) return cmp >= 0;

  const instTrim = (installed || '').trim();
  const targTrim = (target || '').trim();
  if (
    !instTrim ||
    !targTrim ||
    NON_VERSION_PLACEHOLDERS.has(instTrim.toLowerCase()) ||
    NON_VERSION_PLACEHOLDERS.has(targTrim.toLowerCase()) ||
    MSRC_BULLETIN_RE.test(instTrim) ||
    MSRC_BULLETIN_RE.test(targTrim)
  ) {
    return false;
  }

  // Only allow exact string fallback when neither side contains digits (e.g. 'custom-a' vs 'custom-a').
  if (!/\d/.test(instTrim) && !/\d/.test(targTrim)) {
    return instTrim === targTrim;
  }

  return false;
}

export function findExactInstalledPackage<T extends { name: string }>(
  packages: T[],
  update: Pick<UpdateItem, 'affectedProducts'>
): T | undefined {
  const productSet = new Set(
    update.affectedProducts
      .map((p) => normalizePackageName(p))
      .filter((p) => p.length >= 2 && !GENERIC_PRODUCT_TOKENS.has(p))
  );
  if (productSet.size === 0) return undefined;

  return packages.find((pkg) => {
    const normalized = normalizePackageName(pkg.name);
    return normalized.length >= 2 && productSet.has(normalized);
  });
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function doesAssetMatchAffectedProduct(asset: Asset, product: string): boolean {
  const normalized = product.trim().toLowerCase().replace(/\s+/g, ' ');
  if (normalized.length < 3 || GENERIC_PRODUCT_TOKENS.has(normalized)) {
    return false;
  }

  // Never match bare manufacturer name (e.g. "Dell", "Cisco", "HP") across all devices from that vendor.
  const manufacturerLower = (asset.manufacturer || '').trim().toLowerCase().replace(/\s+/g, ' ');
  if (manufacturerLower && normalized === manufacturerLower) {
    return false;
  }

  const pattern = new RegExp(`(?:^|[^a-z0-9])${escapeRegex(normalized)}(?:$|[^a-z0-9])`, 'i');
  if (pattern.test(asset.osOrFirmwareVersion || '')) {
    return true;
  }

  const modelStr = (asset.model || '').trim();
  if (modelStr && modelStr.toLowerCase() !== 'unknown' && modelStr.toLowerCase() !== 'managed endpoint') {
    if (pattern.test(`${asset.manufacturer || ''} ${modelStr}`) || pattern.test(modelStr)) {
      return true;
    }
  }

  return false;
}

export function extractVersionAfterProduct(text: string, product: string): string | null {
  const normalized = product.trim().replace(/\s+/g, ' ');
  if (!normalized) return null;
  const re = new RegExp(
    `(?:^|[^a-z0-9])${escapeRegex(normalized)}\\s*(?:version\\s+|ver\\.?\\s+|v)?(\\d+\\.\\d+(?:[._+-~][0-9a-zA-Z]+)*)`,
    'i'
  );
  const match = text.match(re);
  if (match?.[1] && isComparableVersion(match[1])) {
    return match[1];
  }
  return null;
}

export function extractFixedVersionFromText(text: string): string | null {
  if (!text) return null;
  const re =
    /(?:upgrade|update|patch|fixed\s+in|patched\s+in|remediated\s+in)\s+(?:to\s+)?(?:version\s+|v)?(\d+\.\d+(?:\.\d+)*(?:[._+-~][0-9a-zA-Z]+)?)/i;
  const match = text.match(re);
  if (match?.[1] && isComparableVersion(match[1])) {
    return match[1];
  }
  return null;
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
      if (!fs.existsSync(stagedPatch.absolutePath)) {
        const msg = `Staged patch file missing on disk before install: ${stagedPatch.filename}`;
        logs.push({ level: 'ERROR', message: msg });
        return {
          success: false,
          rebootTriggered: false,
          verifiedInstalled: false,
          adapterName: this.name,
          logs,
          error: msg,
        };
      }
      const liveSha = crypto
        .createHash('sha256')
        .update(fs.readFileSync(stagedPatch.absolutePath))
        .digest('hex');
      if (liveSha !== stagedPatch.sha256.toLowerCase()) {
        const msg = `SHA-256 verification failed for ${stagedPatch.filename} before install (expected ${stagedPatch.sha256.slice(0, 12)}..., got ${liveSha.slice(0, 12)}...).`;
        logs.push({ level: 'ERROR', message: msg });
        return {
          success: false,
          rebootTriggered: false,
          verifiedInstalled: false,
          adapterName: this.name,
          logs,
          error: msg,
        };
      }
      logs.push({
        level: 'INFO',
        message: `Staged local repository file verified: ${stagedPatch.filename} (SHA-256 ${liveSha.slice(0, 12)}...)`,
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
    const matchedPkg = findExactInstalledPackage(packages, update);

    if (matchedPkg) {
      if (!isComparableVersion(update.targetVersion)) {
        const reason = `Refused automatic apt-get remediation for exact package ${matchedPkg.name} (${matchedPkg.version}): advisory ${update.externalId} does not specify a comparable target version (${update.targetVersion || 'empty'}). Stage a checksum-verified .deb or specify a fixed target version first.`;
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

      const cmp = compareComparableVersions(matchedPkg.version, update.targetVersion);
      if (cmp !== null && cmp >= 0) {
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

      if (!isValidDebianPackageName(matchedPkg.name)) {
        const reason = `Refused automatic remediation: package name "${matchedPkg.name}" failed strict Debian package validation.`;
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

      try {
        await execFileAsync('apt-get', ['install', '-y', '--', matchedPkg.name], {
          timeout: 30000,
        });
        logs.push({
          level: 'INFO',
          message: `Executed apt-get install -y -- ${matchedPkg.name}; proceeding to verification scan.`,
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

    const reason = `No exact matching local Debian package for ${update.externalId} (${update.vendor}). Apply vendor patch locally, stage a verified .deb package, or dispatch via elevated connector.`;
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
    const matchedPkg = findExactInstalledPackage(packages, update);
    if (matchedPkg) {
      if (!isComparableVersion(update.targetVersion)) {
        return {
          verified: false,
          adapterName: this.name,
          evidence: `Exact package ${matchedPkg.name} (${matchedPkg.version}) found, but ${update.externalId} has no comparable target version (${update.targetVersion || 'empty'}) for automated verification.`,
          detectedVersion: matchedPkg.version,
          error: `Unverifiable target version for ${update.externalId}`,
        };
      }
      const cmp = compareComparableVersions(matchedPkg.version, update.targetVersion);
      const ok = cmp !== null && cmp >= 0;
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
      evidence: `Unable to verify ${update.externalId} on ${asset.hostname}: no exact matching package or advisory marker detected on host.`,
      detectedVersion: readOsReleasePretty(),
      error: `Advisory ${update.externalId} not confirmed installed on host`,
    };
  }

  async uninstall(asset: Asset, packageName: string): Promise<UninstallExecutionResult> {
    const cleanName = packageName.trim();
    const logs: Array<{ level: 'INFO' | 'WARN' | 'ERROR'; message: string }> = [];

    if (!isSafeUninstallPackageName(cleanName)) {
      const msg = `Refused uninstallation: package name "${packageName}" failed strict safety validation.`;
      logs.push({ level: 'ERROR', message: msg });
      return {
        success: false,
        verifiedRemoved: false,
        adapterName: this.name,
        commandExecuted: 'Rejected before execution',
        logs,
        error: msg,
      };
    }

    const protectedReason = getProtectedPackageReason(cleanName);
    if (protectedReason) {
      logs.push({ level: 'ERROR', message: protectedReason });
      return {
        success: false,
        verifiedRemoved: false,
        adapterName: this.name,
        commandExecuted: 'Blocked by core OS package safeguard',
        logs,
        error: protectedReason,
      };
    }

    const beforePkgs = await queryLocalInstalledPackages();
    const matched = beforePkgs.find((p) => p.name.trim().toLowerCase() === cleanName.toLowerCase());
    if (!matched) {
      const msg = `Live package inventory confirmed "${cleanName}" is not present on ${asset.hostname}.`;
      logs.push({ level: 'INFO', message: msg });
      return {
        success: true,
        verifiedRemoved: true,
        adapterName: this.name,
        commandExecuted: 'Live package presence check (already absent)',
        logs,
      };
    }

    // Check Debian dpkg first, then RPM
    let useDpkg = false;
    let useRpm = false;
    try {
      await execFileAsync('dpkg-query', ['-s', matched.name], { timeout: 5000 });
      useDpkg = true;
    } catch {
      try {
        await execFileAsync('rpm', ['-q', matched.name], { timeout: 5000 });
        useRpm = true;
      } catch {
        // Not managed by dpkg or rpm
      }
    }

    if (useDpkg) {
      if (!isValidDebianPackageName(matched.name)) {
        const msg = `Package "${matched.name}" failed strict Debian package validation.`;
        logs.push({ level: 'ERROR', message: msg });
        return {
          success: false,
          verifiedRemoved: false,
          adapterName: this.name,
          commandExecuted: 'dpkg validation blocked',
          logs,
          error: msg,
        };
      }
      const cmd = `apt-get remove -y -- ${matched.name}`;
      try {
        await execFileAsync('apt-get', ['remove', '-y', '--', matched.name], { timeout: 30000 });
        const afterPkgs = await queryLocalInstalledPackages();
        const stillPresent = afterPkgs.some(
          (p) => p.name.trim().toLowerCase() === matched.name.toLowerCase()
        );
        if (stillPresent) {
          const msg = `apt-get remove finished, but ${matched.name} still appeared in dpkg-query.`;
          logs.push({ level: 'ERROR', message: msg });
          return {
            success: false,
            verifiedRemoved: false,
            adapterName: this.name,
            commandExecuted: cmd,
            logs,
            error: msg,
          };
        }
        logs.push({
          level: 'INFO',
          message: `Uninstalled ${matched.name} (${matched.version}) and verified absence via dpkg-query.`,
        });
        return {
          success: true,
          verifiedRemoved: true,
          adapterName: this.name,
          commandExecuted: cmd,
          logs,
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'apt-get remove failed';
        logs.push({ level: 'ERROR', message: `apt-get remove failed on ${asset.hostname}: ${msg}` });
        return {
          success: false,
          verifiedRemoved: false,
          adapterName: this.name,
          commandExecuted: cmd,
          logs,
          error: msg,
        };
      }
    }

    if (useRpm) {
      const cmd = `rpm -e -- ${matched.name}`;
      try {
        await execFileAsync('rpm', ['-e', '--', matched.name], { timeout: 30000 });
        const afterPkgs = await queryLocalInstalledPackages();
        const stillPresent = afterPkgs.some(
          (p) => p.name.trim().toLowerCase() === matched.name.toLowerCase()
        );
        if (stillPresent) {
          const msg = `rpm -e finished, but ${matched.name} still appeared in rpm -qa.`;
          logs.push({ level: 'ERROR', message: msg });
          return {
            success: false,
            verifiedRemoved: false,
            adapterName: this.name,
            commandExecuted: cmd,
            logs,
            error: msg,
          };
        }
        logs.push({
          level: 'INFO',
          message: `Uninstalled ${matched.name} (${matched.version}) and verified absence via rpm -qa.`,
        });
        return {
          success: true,
          verifiedRemoved: true,
          adapterName: this.name,
          commandExecuted: cmd,
          logs,
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'rpm -e failed';
        logs.push({ level: 'ERROR', message: `rpm -e failed on ${asset.hostname}: ${msg}` });
        return {
          success: false,
          verifiedRemoved: false,
          adapterName: this.name,
          commandExecuted: cmd,
          logs,
          error: msg,
        };
      }
    }

    const msg = `"${matched.name}" is not managed by dpkg or rpm on ${asset.hostname}; automated OS package removal is unavailable for standalone runtimes.`;
    logs.push({ level: 'ERROR', message: msg });
    return {
      success: false,
      verifiedRemoved: false,
      adapterName: this.name,
      commandExecuted: 'No dpkg/rpm package owner found',
      logs,
      error: msg,
    };
  }
}

/**
 * Live Direct Network Probe Adapter: conducts real TCP socket & UDP SNMPv3 checks against target management ports.
 */
export class NetworkProbeAdapter implements DeviceAdapter {
  readonly name = 'Live Network Probe (TCP/UDP/TLS)';

  supports(asset: Asset): boolean {
    return !isLocalHostAsset(asset);
  }

  async discover(asset: Asset): Promise<DiscoveryResult> {
    const now = new Date().toISOString();
    const candidates = Array.from(
      new Set(
        [...(asset.ipAddresses || []), asset.hostname]
          .map((t) => (typeof t === 'string' ? t.trim() : ''))
          .filter(Boolean)
      )
    );
    if (candidates.length === 0) {
      return {
        reachable: false,
        adapterName: this.name,
        error: 'No IP address or hostname configured for probe.',
        timestamp: now,
      };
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
            if (udp.reachable) return { host: parsed.host, port, ...udp };
            if (asset.connectionMethod === 'SNMPv3') {
              return { host: parsed.host, port, ...udp };
            }
          }
          const tcp = await probeTcpPort(parsed.host, port, 2500);
          return { host: parsed.host, port, ...tcp };
        })
      );

      const hit = results.find((r) => r.reachable);
      if (hit) {
        return {
          reachable: true,
          adapterName: this.name,
          osOrFirmwareVersion: asset.osOrFirmwareVersion,
          timestamp: now,
        };
      }
      for (const fail of results) {
        if (fail.error) errors.push(`${fail.host}:${fail.port} (${fail.error})`);
      }
    }

    return {
      reachable: false,
      adapterName: this.name,
      error:
        errors.slice(0, 3).join('; ') ||
        `Target ${candidates[0]} unreachable on ${defaultPorts.join('/')}`,
      timestamp: now,
    };
  }

  async captureBackup(asset: Asset, _triggeredBy: string): Promise<BackupResult> {
    const rawTarget = asset.ipAddresses[0] || asset.hostname;
    const probe = await probeProtocolPort(rawTarget, asset.connectionMethod, 2500);

    if (!probe.reachable) {
      return {
        success: false,
        adapterName: this.name,
        error: `Cannot pull configuration from ${asset.hostname} (${probe.host}:${probe.port} ${probe.transport}): ${probe.error}`,
      };
    }

    if (asset.connectionMethod === 'Vendor REST API') {
      const httpsAuthority = formatHttpsTarget(probe.host, probe.port);
      try {
        const res = await fetch(`https://${httpsAuthority}`, {
          method: 'HEAD',
          signal: AbortSignal.timeout(3000),
        });
        return {
          success: false,
          adapterName: this.name,
          error: `HTTPS endpoint ${httpsAuthority} responded (HTTP ${res.status}), but HTTP HEAD metadata is not a running-configuration backup. Authenticated vendor backup export via an active On-Premises Connector with vaulted credentials is required before firmware gates can pass.`,
        };
      } catch (err) {
        return {
          success: false,
          adapterName: this.name,
          error: `HTTPS endpoint check failed for ${httpsAuthority}: ${err instanceof Error ? err.message : 'TLS error'}. Full configuration backup requires an active On-Premises Connector with vaulted credentials.`,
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
    const rawTarget = asset.ipAddresses[0] || asset.hostname;
    const probe = await probeProtocolPort(rawTarget, asset.connectionMethod, 2500);
    if (!probe.reachable) {
      const err = `Target ${asset.hostname} (${probe.host}:${probe.port} ${probe.transport}) is unreachable: ${probe.error}`;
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
    const rawTarget = asset.ipAddresses[0] || asset.hostname;
    const probe = await probeProtocolPort(rawTarget, asset.connectionMethod, 2500);
    if (!probe.reachable) {
      return {
        verified: false,
        adapterName: this.name,
        evidence: `Host ${asset.hostname} unreachable on ${probe.transport}/${probe.port}: ${probe.error}`,
        detectedVersion: asset.osOrFirmwareVersion,
        error: probe.error,
      };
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
      const msg = `Package name "${packageName}" failed strict safety validation.`;
      return {
        success: false,
        verifiedRemoved: false,
        adapterName: this.name,
        commandExecuted: 'Rejected before probe',
        logs: [{ level: 'ERROR', message: msg }],
        error: msg,
      };
    }
    const protectedReason = getProtectedPackageReason(cleanName);
    if (protectedReason) {
      return {
        success: false,
        verifiedRemoved: false,
        adapterName: this.name,
        commandExecuted: 'Blocked by core OS package safeguard',
        logs: [{ level: 'ERROR', message: protectedReason }],
        error: protectedReason,
      };
    }

    const rawTarget = asset.ipAddresses[0] || asset.hostname;
    const probe = await probeProtocolPort(rawTarget, asset.connectionMethod, 2500);
    if (!probe.reachable) {
      const err = `Target ${asset.hostname} (${probe.host}:${probe.port} ${probe.transport}) is unreachable: ${probe.error}`;
      return {
        success: false,
        verifiedRemoved: false,
        adapterName: this.name,
        commandExecuted: `Probe ${probe.transport}/${probe.port}`,
        logs: [{ level: 'ERROR', message: err }],
        error: err,
      };
    }

    const err = `Direct control-plane uninstallation for "${cleanName}" requires an Online On-Premises Connector (${asset.connectorId}) to execute ${asset.connectionMethod} inside the target subnet.`;
    return {
      success: false,
      verifiedRemoved: false,
      adapterName: this.name,
      commandExecuted: `${asset.connectionMethod} via ${asset.connectorId}`,
      logs: [{ level: 'ERROR', message: err }],
      error: err,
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
