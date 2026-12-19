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

  async captureBackup(asset: Asset, _triggeredBy: string): Promise<BackupResult> {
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
        return {
          success: false,
          adapterName: this.name,
          error: `HTTPS endpoint ${targetHost} responded (HTTP ${res.status}), but HTTP HEAD metadata is not a running-configuration backup. Authenticated vendor backup export via an active On-Premises Connector with vaulted credentials is required before firmware gates can pass.`,
        };
      } catch (err) {
        return {
          success: false,
          adapterName: this.name,
          error: `HTTPS endpoint check failed for ${targetHost}: ${err instanceof Error ? err.message : 'TLS error'}. Full configuration backup requires an active On-Premises Connector with vaulted credentials.`,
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
