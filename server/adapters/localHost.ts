import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import { promisify } from 'node:util';
import type { Asset, SoftwareSourceCategory, UpdateItem } from '../../shared/types/index.ts';
import { executeLocalOsUninstall } from '../engine/localUninstallExecutor.ts';
import {
  failDeploy,
  isLocalHostAsset,
  type AdapterLog,
  type BackupResult,
  type DeploymentExecutionResult,
  type DeviceAdapter,
  type DiscoveryResult,
  type StagedLocalPatchRef,
  type UninstallExecutionResult,
  type VerificationResult,
} from './types.ts';
import {
  compareComparableVersions,
  findExactInstalledPackage,
  isComparableVersion,
  isValidDebianPackageName,
} from './versions.ts';

const execFileAsync = promisify(execFile);

function readOsReleasePretty(): string {
  try {
    if (fs.existsSync('/etc/os-release')) {
      const match = fs.readFileSync('/etc/os-release', 'utf8').match(/^PRETTY_NAME="?(.*?)"?$/m);
      if (match?.[1]) return `${match[1]} (Kernel ${os.release()})`;
    }
  } catch { /* fallback below */ }
  return `${os.type()} ${os.release()} (${os.arch()})`;
}

async function queryLocalInstalledPackages(): Promise<Array<{ name: string; vendor: string; version: string }>> {
  try {
    const { stdout } = await execFileAsync('dpkg-query', ['-W', '-f=${Package}\t${Version}\t${Maintainer}\n'], {
      timeout: 5000,
      maxBuffer: 4 * 1024 * 1024,
    });
    const rows = stdout.split('\n').map((l) => l.trim()).filter(Boolean).map((line) => {
      const [name, version, maintainer] = line.split('\t');
      return { name, vendor: (maintainer || 'OS Distribution').replace(/<[^>]+>/g, '').trim() || 'OS Distribution', version };
    });
    if (rows.length > 0) return rows;
  } catch { /* try rpm fallback */ }

  try {
    const { stdout } = await execFileAsync('rpm', ['-qa', '--queryformat', '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n'], {
      timeout: 5000,
      maxBuffer: 4 * 1024 * 1024,
    });
    const rows = stdout.split('\n').map((l) => l.trim()).filter(Boolean).map((line) => {
      const [name, version, vendor] = line.split('\t');
      return { name, vendor: (vendor || 'OS Distribution').trim(), version };
    });
    if (rows.length > 0) return rows;
  } catch { /* fallback to Node runtime */ }

  return [{ name: 'nodejs', vendor: 'Node.js Foundation', version: process.version.replace(/^v/, '') }];
}

export class LocalHostAdapter implements DeviceAdapter {
  readonly name = 'Local Host Agent (OS/dpkg)';

  supports(asset: Asset): boolean {
    return isLocalHostAsset(asset);
  }

  async discover(_asset: Asset): Promise<DiscoveryResult> {
    return {
      reachable: true,
      adapterName: this.name,
      osOrFirmwareVersion: readOsReleasePretty(),
      installedPackages: await queryLocalInstalledPackages(),
      timestamp: new Date().toISOString(),
    };
  }

  async captureBackup(asset: Asset, triggeredBy: string): Promise<BackupResult> {
    const parts = [`host=${os.hostname()}`, `kernel=${os.release()}`, `os=${readOsReleasePretty()}`];
    for (const file of ['/etc/hosts', '/etc/resolv.conf', '/etc/os-release']) {
      try {
        if (fs.existsSync(file)) parts.push(`--- ${file} ---\n${fs.readFileSync(file, 'utf8')}`);
      } catch { /* ignore unreadable system files */ }
    }
    const pkgs = await queryLocalInstalledPackages();
    parts.push(`--- packages (${pkgs.length}) ---`, pkgs.slice(0, 200).map((p) => `${p.name}=${p.version}`).join('\n'));
    const payload = parts.join('\n');
    return {
      success: true,
      adapterName: this.name,
      backup: {
        assetId: asset.id,
        createdAt: new Date().toISOString(),
        sizeKb: Math.max(1, Math.ceil(Buffer.byteLength(payload, 'utf8') / 1024)),
        checksumSha256: crypto.createHash('sha256').update(payload).digest('hex'),
        configSummary: `Live OS network/resolver & package manifest snapshot (${pkgs.length} packages)`,
        triggeredBy,
        status: 'Verified',
      },
    };
  }

  async deploy(
    asset: Asset,
    update: UpdateItem,
    stagedPatch?: StagedLocalPatchRef | null,
    options?: { signal?: AbortSignal }
  ): Promise<DeploymentExecutionResult> {
    const signal = options?.signal;
    const logs: AdapterLog[] = [
      { level: 'INFO', message: `Inspecting local host ${asset.hostname} (${readOsReleasePretty()}) for ${update.externalId}` },
    ];

    if (stagedPatch) {
      if (!fs.existsSync(stagedPatch.absolutePath)) {
        return failDeploy(this.name, logs, `Staged patch file missing on disk before install: ${stagedPatch.filename}`);
      }
      const liveSha = crypto.createHash('sha256').update(fs.readFileSync(stagedPatch.absolutePath)).digest('hex');
      if (liveSha !== stagedPatch.sha256.toLowerCase()) {
        return failDeploy(
          this.name,
          logs,
          `SHA-256 verification failed for ${stagedPatch.filename} before install (expected ${stagedPatch.sha256.slice(0, 12)}..., got ${liveSha.slice(0, 12)}...).`
        );
      }
      logs.push({ level: 'INFO', message: `Staged local repository file verified: ${stagedPatch.filename} (SHA-256 ${liveSha.slice(0, 12)}...)` });
      if (stagedPatch.filename.toLowerCase().endsWith('.deb')) {
        try {
          await execFileAsync('dpkg', ['-i', stagedPatch.absolutePath], { timeout: 290_000, signal });
          logs.push({ level: 'INFO', message: `Installed ${stagedPatch.filename} directly from local repository without WAN download.` });
          return { success: true, rebootTriggered: update.rebootRequired, verifiedInstalled: false, adapterName: this.name, logs };
        } catch (err) {
          return failDeploy(this.name, logs, `Local repository install failed: ${err instanceof Error ? err.message : 'dpkg local install failed'}`);
        }
      }
    }

    const packages = await queryLocalInstalledPackages();
    const matchedPkg = findExactInstalledPackage(packages, update);
    if (!matchedPkg) {
      return failDeploy(
        this.name,
        logs,
        `No exact matching local Debian package for ${update.externalId} (${update.vendor}). Apply vendor patch locally, stage a verified .deb package, or dispatch via elevated connector.`
      );
    }
    if (!isComparableVersion(update.targetVersion)) {
      return failDeploy(
        this.name,
        logs,
        `Refused automatic apt-get remediation for exact package ${matchedPkg.name} (${matchedPkg.version}): advisory ${update.externalId} does not specify a comparable target version (${update.targetVersion || 'empty'}). Stage a checksum-verified .deb or specify a fixed target version first.`
      );
    }
    const cmp = compareComparableVersions(matchedPkg.version, update.targetVersion);
    if (cmp !== null && cmp >= 0) {
      logs.push({ level: 'INFO', message: `Live dpkg-query confirmed ${matchedPkg.name} is already at version ${matchedPkg.version} (>= ${update.targetVersion})` });
      return { success: true, rebootTriggered: false, verifiedInstalled: true, adapterName: this.name, logs };
    }
    if (!isValidDebianPackageName(matchedPkg.name)) {
      return failDeploy(this.name, logs, `Refused automatic remediation: package name "${matchedPkg.name}" failed strict Debian package validation.`);
    }
    try {
      await execFileAsync('apt-get', ['install', '-y', '--', matchedPkg.name], {
        timeout: 290_000,
        env: { ...process.env, DEBIAN_FRONTEND: 'noninteractive' },
        signal,
      });
      logs.push({ level: 'INFO', message: `Executed apt-get install -y -- ${matchedPkg.name}; proceeding to verification scan.` });
      return { success: true, rebootTriggered: update.rebootRequired, verifiedInstalled: false, adapterName: this.name, logs };
    } catch (err) {
      return failDeploy(this.name, logs, `Package remediation failed on ${asset.hostname}: ${err instanceof Error ? err.message : 'apt-get execution failed'}`);
    }
  }

  async verify(
    asset: Asset,
    update: UpdateItem,
    _options?: { signal?: AbortSignal }
  ): Promise<VerificationResult> {
    const packages = await queryLocalInstalledPackages();
    const matchedPkg = findExactInstalledPackage(packages, update);
    if (!matchedPkg) {
      return {
        verified: false,
        adapterName: this.name,
        evidence: `Unable to verify ${update.externalId} on ${asset.hostname}: no exact matching package or advisory marker detected on host.`,
        detectedVersion: readOsReleasePretty(),
        error: `Advisory ${update.externalId} not confirmed installed on host`,
      };
    }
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

  async uninstall(
    asset: Asset,
    packageName: string,
    sourceCategory?: SoftwareSourceCategory,
    options?: { signal?: AbortSignal }
  ): Promise<UninstallExecutionResult> {
    const res = await executeLocalOsUninstall(asset.hostname, packageName, sourceCategory, options);
    return { ...res, adapterName: this.name };
  }
}
