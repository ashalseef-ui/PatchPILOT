import type {
  Asset,
  AssetUpdate,
  Deployment,
  DeploymentTarget,
  InstalledSoftware,
  SoftwareSourceCategory,
  UpdateItem,
  UpdateType,
} from './types.ts';

export interface UninstallBatchOutcome {
  completedCount: number;
  runningCount: number;
  pendingApprovalCount: number;
  failedCount: number;
  firstError: string | null;
  failedPackageNames: string[];
  cancelled?: boolean;
}

const EXACT_PROTECTED_PACKAGES = new Set([
  'adduser',
  'apt',
  'apt-get',
  'base-files',
  'base-passwd',
  'bash',
  'ca-certificates',
  'coreutils',
  'csrss',
  'dash',
  'debianutils',
  'diffutils',
  'dnf',
  'dpkg',
  'explorer.exe',
  'findutils',
  'glibc',
  'grep',
  'gzip',
  'hostname',
  'init',
  'init-system-helpers',
  'kernel',
  'libc-bin',
  'libc6',
  'linux-base',
  'login',
  'lsass',
  'mount',
  'ncurses-base',
  'ncurses-bin',
  'node.js',
  'node.js runtime (host process)',
  'nodejs',
  'npm',
  'npm cli',
  'ntoskrnl',
  'openssh-client',
  'openssh-server',
  'openssl',
  'passwd',
  'perl-base',
  'procps',
  'rpm',
  'sed',
  'services.exe',
  'sh',
  'sudo',
  'systemd',
  'systemd-sysv',
  'sysvinit-utils',
  'tar',
  'usr-is-merged',
  'util-linux',
  'util-linux-extra',
  'wininit',
  'yum',
  'zlib1g',
]);

const PROTECTED_PREFIXES = [
  'apt-',
  'dpkg-',
  'linux-image',
  'linux-modules',
  'kernel-',
  'glibc-',
  'libc6-',
  'libapt-pkg',
  'libgcc-s',
  'libpam',
  'libselinux',
  'libssl',
  'libstdc++',
  'libsystemd',
  'systemd-',
  'microsoft-windows-',
  'windows-defender',
  'microsoft-defender',
];

export function extractKbId(text: string | null | undefined): string | null {
  if (!text) return null;
  const match = text.match(/\b(KB\d{5,8})\b/i);
  return match ? match[1].toUpperCase() : null;
}

export function isSafeUninstallPackageName(packageName: string): boolean {
  const trimmed = packageName.trim();
  if (!trimmed || trimmed.length > 128) return false;
  if (trimmed.startsWith('-') || trimmed.includes('..')) return false;
  if (/[`$;|&><\\'"\n\r\t]/.test(trimmed)) return false;
  return /^[a-zA-Z0-9][a-zA-Z0-9._+:@() /,-]{0,127}$/.test(trimmed);
}

export interface WindowsSilentUninstallCommand {
  exe: string;
  args: string[];
  commandLine: string;
  kind: 'msp-patch' | 'msi-product' | 'quiet-exe' | 'exe';
  productGuid?: string;
  patchGuid?: string;
  isOfficePatch?: boolean;
}

function splitWindowsCmdString(raw: string): { exe: string; args: string } | null {
  const s = raw.trim();
  if (!s) return null;
  if (s.startsWith('"')) {
    const end = s.indexOf('"', 1);
    if (end > 1) {
      return { exe: s.slice(1, end).trim(), args: s.slice(end + 1).trim() };
    }
  }
  const exeMatch = s.match(/^(.+?\.exe)\s*(.*)$/i);
  if (exeMatch) {
    return { exe: exeMatch[1].trim(), args: exeMatch[2].trim() };
  }
  return { exe: s, args: '' };
}

/**
 * Converts a Windows Uninstall registry entry into the safest silent uninstall command.
 * Specifically translates Microsoft Office Oarpmany.exe /removereleaseinpatch entries into
 * `msiexec.exe /package {PRODUCT_GUID} /uninstall {PATCH_GUID} /qn /norestart` so it removes
 * only the patch instead of appending invalid `/S` flags or removing the entire Office suite.
 */
export function buildWindowsSilentUninstallCommand(entry: {
  uninstallString?: string | null;
  quietUninstallString?: string | null;
  windowsInstaller?: number | null;
  psChildName?: string | null;
}): WindowsSilentUninstallCommand | null {
  const quiet = (entry.quietUninstallString || '').trim();
  const uninst = (entry.uninstallString || '').trim();
  const combo = `${quiet} ${uninst}`.trim();

  // 1. Microsoft Office Oarpmany.exe /removereleaseinpatch "{PROD_GUID}" "{PATCH_GUID}" ...
  const oarMatch = combo.match(
    /oarpmany\.exe["']?\s+\/removereleaseinpatch\s+["']?(\{[0-9a-fA-F-]{36}\})["']?\s+["']?(\{[0-9a-fA-F-]{36}\})["']?/i
  );
  if (oarMatch) {
    const productGuid = oarMatch[1];
    const patchGuid = oarMatch[2];
    return {
      exe: 'msiexec.exe',
      args: ['/package', productGuid, '/uninstall', patchGuid, '/qn', '/norestart'],
      commandLine: `msiexec.exe /package ${productGuid} /uninstall ${patchGuid} /qn /norestart`,
      kind: 'msp-patch',
      productGuid,
      patchGuid,
      isOfficePatch: true,
    };
  }

  // 1b. Office patch subkey pattern: {PROD_GUID}_Office16..._{PATCH_GUID}
  const officeChildMatch = (entry.psChildName || '').trim().match(
    /^(\{[0-9a-fA-F-]{36}\})_Office\d+.*_(\{[0-9a-fA-F-]{36}\})$/i
  );
  if (officeChildMatch && (/oarpmany|msiexec/i.test(combo) || !combo)) {
    const productGuid = officeChildMatch[1];
    const patchGuid = officeChildMatch[2];
    return {
      exe: 'msiexec.exe',
      args: ['/package', productGuid, '/uninstall', patchGuid, '/qn', '/norestart'],
      commandLine: `msiexec.exe /package ${productGuid} /uninstall ${patchGuid} /qn /norestart`,
      kind: 'msp-patch',
      productGuid,
      patchGuid,
      isOfficePatch: true,
    };
  }

  // 2. General Windows Installer MSP patch: msiexec /package {PROD} /uninstall {PATCH}
  const mspPkgMatch = combo.match(/\/(?:package|i)\s+["']?(\{[0-9a-fA-F-]{36}\})["']?/i);
  const mspPatchMatch = combo.match(/\/(?:uninstall|x)\s+["']?(\{[0-9a-fA-F-]{36}\})["']?/i);
  if (
    mspPkgMatch &&
    mspPatchMatch &&
    mspPkgMatch[1].toLowerCase() !== mspPatchMatch[1].toLowerCase() &&
    /msiexec/i.test(combo)
  ) {
    const productGuid = mspPkgMatch[1];
    const patchGuid = mspPatchMatch[1];
    return {
      exe: 'msiexec.exe',
      args: ['/package', productGuid, '/uninstall', patchGuid, '/qn', '/norestart'],
      commandLine: `msiexec.exe /package ${productGuid} /uninstall ${patchGuid} /qn /norestart`,
      kind: 'msp-patch',
      productGuid,
      patchGuid,
      isOfficePatch: /^\{901[456]|^\{911[456]/i.test(productGuid),
    };
  }

  // 3. Standard MSI product uninstall (single GUID)
  const guidMatch =
    (entry.psChildName || '').match(/^\{[0-9a-fA-F-]{36}\}$/)?.[0] ||
    quiet.match(/\{[0-9a-fA-F-]{36}\}/)?.[0] ||
    uninst.match(/\{[0-9a-fA-F-]{36}\}/)?.[0];
  if (guidMatch && (entry.windowsInstaller === 1 || /msiexec/i.test(combo))) {
    return {
      exe: 'msiexec.exe',
      args: ['/x', guidMatch, '/qn', '/norestart'],
      commandLine: `msiexec.exe /x ${guidMatch} /qn /norestart`,
      kind: 'msi-product',
      productGuid: guidMatch,
    };
  }

  // 4. Explicit QuietUninstallString (run as-is, never append /S)
  if (quiet) {
    const sp = splitWindowsCmdString(quiet);
    if (sp) {
      const argStr = sp.args;
      return {
        exe: sp.exe,
        args: argStr ? argStr.split(/\s+/) : [],
        commandLine: argStr ? `"${sp.exe}" ${argStr}` : `"${sp.exe}"`,
        kind: 'quiet-exe',
      };
    }
  }

  // 5. Fallback to UninstallString without appending /S to Microsoft system binaries
  if (uninst) {
    const sp = splitWindowsCmdString(uninst);
    if (sp) {
      let argStr = sp.args;
      const baseExe = sp.exe.split(/[\\/]/).pop()?.toLowerCase() || '';
      const isNoBlindSlashS =
        /^(oarpmany|msiexec|wusa|dism|rundll32|cmd|powershell|pwsh|cscript|wscript)\.exe$/.test(
          baseExe
        );
      if (
        !isNoBlindSlashS &&
        !/(?:\/quiet|\/qn|\/silent|\/verysilent|\s\/s(?:\s|$)|\s-s(?:\s|$)|^\/s(?:\s|$)|^-s(?:\s|$))/i.test(
          argStr
        )
      ) {
        if (/^unins\d*\.exe$/i.test(baseExe)) {
          argStr = `${argStr} /VERYSILENT /SUPPRESSMSGBOXES /NORESTART`.trim();
        } else {
          argStr = `${argStr} /S`.trim();
        }
      }
      return {
        exe: sp.exe,
        args: argStr ? argStr.split(/\s+/) : [],
        commandLine: argStr ? `"${sp.exe}" ${argStr}` : `"${sp.exe}"`,
        kind: 'exe',
      };
    }
  }

  return null;
}

export function getProtectedPackageReason(packageName: string): string | null {
  const normalized = packageName.trim().toLowerCase();
  if (!normalized) return 'Package name is required.';
  if (EXACT_PROTECTED_PACKAGES.has(normalized)) {
    return `"${packageName}" is a protected core OS, security, or runtime package and cannot be uninstalled from the control plane.`;
  }
  for (const prefix of PROTECTED_PREFIXES) {
    if (normalized.startsWith(prefix)) {
      return `"${packageName}" matches protected system component prefix "${prefix}" and is blocked to prevent host outage.`;
    }
  }
  return null;
}

export function isInstalledPatchRecord(
  sw: Pick<InstalledSoftware, 'name' | 'version' | 'source' | 'sourceCategory'>
): boolean {
  const name = (sw.name || '').trim();
  const version = (sw.version || '').trim();
  const source = (sw.source || '').trim();
  if (!name) return false;

  if (source === 'Win32_QuickFixEngineering') return true;
  if (extractKbId(name) || extractKbId(version)) return true;

  if (
    /(?:^|\b)(?:windows hotfix|security update|cumulative update|hotfix(?:\s+for)?|service pack|servicing stack|update for (?:windows|microsoft)|feature update|intel-microcode|amd64-microcode|linux-firmware|unattended-upgrades|tzdata|patch\b)/i.test(
      name
    )
  ) {
    return true;
  }

  // Distro security / point-release patch builds (e.g. +deb12u15, ~deb12u1, ubuntu2.1, .el9_4, +esm)
  if (
    sw.sourceCategory === 'Package Manager' &&
    /(?:\+deb\d+u\d+|~deb\d+u\d+|\+ubuntu\d+|ubuntu\d+\.\d+|\+esm\d*|\.el\d+_\d+|\+security|sec\d+)/i.test(
      version
    )
  ) {
    return true;
  }

  return false;
}

export function getUninstallCommandPreview(
  asset: Pick<Asset, 'assetType' | 'connectionMethod' | 'osOrFirmwareVersion'>,
  packageName: string,
  sourceCategory?: SoftwareSourceCategory
): string {
  const safeName = packageName.trim();
  const osLower = (asset.osOrFirmwareVersion || '').toLowerCase();
  const isWindows =
    asset.assetType === 'Windows Desktop' ||
    asset.assetType === 'Windows Laptop' ||
    asset.assetType === 'Windows Server' ||
    osLower.includes('windows');

  const kbId = extractKbId(safeName);
  if (isWindows && kbId) {
    return `PowerShell/WinRM: wusa.exe /uninstall /kb:${kbId.slice(2)} /quiet /norestart`;
  }

  if (isWindows) {
    if (sourceCategory === 'Runtime') {
      return `PowerShell/WinRM: winget uninstall --exact "${safeName}" || Get-Package "${safeName}" | Uninstall-Package -Force`;
    }
    return `PowerShell/WinRM: Uninstall-Package / msiexec /x "${safeName}" /qn /norestart`;
  }

  if (
    asset.assetType === 'macOS Laptop' ||
    asset.assetType === 'macOS Desktop' ||
    osLower.includes('macos') ||
    osLower.includes('darwin')
  ) {
    return `brew uninstall "${safeName}" || rm -rf "/Applications/${safeName}.app"`;
  }

  if (
    osLower.includes('rhel') ||
    osLower.includes('rocky') ||
    osLower.includes('alma') ||
    osLower.includes('centos') ||
    osLower.includes('fedora') ||
    osLower.includes('suse')
  ) {
    return `rpm -e -- ${safeName}`;
  }

  if (sourceCategory === 'Runtime') {
    return `Runtime package removal check for "${safeName}" (managed runtime/binary)`;
  }

  return `apt-get remove -y -- ${safeName}`;
}

export interface FleetSoftwareGroup {
  key: string;
  name: string;
  vendor: string;
  sourceCategory: SoftwareSourceCategory;
  versions: string[];
  assetIds: string[];
  hostCount: number;
  protectedReason: string | null;
}

export function aggregateFleetSoftware(
  assets: Asset[],
  installedSoftware: InstalledSoftware[]
): FleetSoftwareGroup[] {
  const assetIdSet = new Set(assets.map((a) => a.id));
  const map = new Map<
    string,
    {
      name: string;
      vendor: string;
      sourceCategory: SoftwareSourceCategory;
      versions: Set<string>;
      assetIds: Set<string>;
    }
  >();

  for (const sw of installedSoftware) {
    if (!assetIdSet.has(sw.assetId)) continue;
    const key = sw.name.trim().toLowerCase();
    if (!key) continue;
    let bucket = map.get(key);
    if (!bucket) {
      bucket = {
        name: sw.name.trim(),
        vendor: sw.vendor || 'Unknown',
        sourceCategory: sw.sourceCategory || 'On-Device',
        versions: new Set<string>(),
        assetIds: new Set<string>(),
      };
      map.set(key, bucket);
    }
    if (sw.version) bucket.versions.add(sw.version);
    bucket.assetIds.add(sw.assetId);
  }

  const list: FleetSoftwareGroup[] = [];
  for (const [key, entry] of map.entries()) {
    list.push({
      key,
      name: entry.name,
      vendor: entry.vendor,
      sourceCategory: entry.sourceCategory,
      versions: Array.from(entry.versions).sort(),
      assetIds: Array.from(entry.assetIds),
      hostCount: entry.assetIds.size,
      protectedReason: getProtectedPackageReason(entry.name),
    });
  }

  return list.sort((a, b) => b.hostCount - a.hostCount || a.name.localeCompare(b.name));
}

export type InstalledPatchKind =
  | 'Windows Hotfix (KB)'
  | 'Security / Distro Patch'
  | UpdateType;

export interface FleetInstalledPatchGroup {
  key: string;
  name: string;
  kbId: string | null;
  uninstallPackageName: string;
  sourceCategory: SoftwareSourceCategory;
  kind: InstalledPatchKind;
  vendor: string;
  versions: string[];
  statuses: string[];
  assetIds: string[];
  hostCount: number;
  relatedUpdate: UpdateItem | null;
  cves: string[];
  rollbackDeploymentId: string | null;
  protectedReason: string | null;
}

const INSTALLED_UPDATE_STATUSES = new Set([
  'Compliant',
  'Reboot required',
  'Verification pending',
  'Installing',
]);

export function aggregateInstalledPatchesAndUpdates(params: {
  assets: Asset[];
  installedSoftware: InstalledSoftware[];
  updates: UpdateItem[];
  assetUpdates: AssetUpdate[];
  deployments?: Deployment[];
  deploymentTargets?: DeploymentTarget[];
}): FleetInstalledPatchGroup[] {
  const {
    assets,
    installedSoftware,
    updates,
    assetUpdates,
    deployments = [],
    deploymentTargets = [],
  } = params;

  const assetIdSet = new Set(assets.map((a) => a.id));
  const updateById = new Map(updates.map((u) => [u.id, u]));
  const updateByKb = new Map<string, UpdateItem>();
  for (const u of updates) {
    const kb =
      extractKbId(u.externalId) || extractKbId(u.bulletinId) || extractKbId(u.title);
    if (kb && !updateByKb.has(kb)) updateByKb.set(kb, u);
  }

  // Index completed/partially completed deployments by (updateId, assetId) for rollback lookup
  const deploymentById = new Map(deployments.map((d) => [d.id, d]));
  const succeededDeploymentByAssetUpdate = new Map<string, string>();
  for (const dt of deploymentTargets) {
    if (dt.status !== 'Succeeded' && dt.status !== 'Reboot Required') continue;
    const dep = deploymentById.get(dt.deploymentId);
    if (!dep || (dep.status !== 'Completed' && dep.status !== 'Partially Completed')) continue;
    succeededDeploymentByAssetUpdate.set(`${dt.assetId}::${dep.updateId}`, dep.id);
  }

  // Index installed software per asset for resolving UpdateItem -> actual installed package
  const swByAsset = new Map<string, InstalledSoftware[]>();
  for (const sw of installedSoftware) {
    if (!assetIdSet.has(sw.assetId)) continue;
    const arr = swByAsset.get(sw.assetId) || [];
    arr.push(sw);
    swByAsset.set(sw.assetId, arr);
  }

  type Bucket = {
    key: string;
    name: string;
    kbId: string | null;
    uninstallPackageName: string;
    sourceCategory: SoftwareSourceCategory;
    kind: InstalledPatchKind;
    vendor: string;
    versions: Set<string>;
    statuses: Set<string>;
    assetIds: Set<string>;
    relatedUpdate: UpdateItem | null;
    cves: Set<string>;
    rollbackDeploymentId: string | null;
  };

  const buckets = new Map<string, Bucket>();

  const findRelatedUpdateForPackage = (sw: InstalledSoftware): UpdateItem | null => {
    const kb = extractKbId(sw.name) || extractKbId(sw.version);
    if (kb && updateByKb.has(kb)) return updateByKb.get(kb)!;
    const swNorm = sw.name.trim().toLowerCase();
    for (const u of updates) {
      if (u.affectedProducts.some((p) => p.trim().toLowerCase() === swNorm)) {
        return u;
      }
    }
    return null;
  };

  // 1. Collect installed hotfixes, KBs, and patched packages from installedSoftware
  for (const sw of installedSoftware) {
    if (!assetIdSet.has(sw.assetId)) continue;
    if (!isInstalledPatchRecord(sw)) continue;

    const kb = extractKbId(sw.name) || extractKbId(sw.version);
    const key = kb ? `kb:${kb.toLowerCase()}` : `pkg:${sw.name.trim().toLowerCase()}`;
    const relUpd = findRelatedUpdateForPackage(sw);

    const kind: InstalledPatchKind = kb
      ? 'Windows Hotfix (KB)'
      : sw.sourceCategory === 'Package Manager'
        ? 'Security / Distro Patch'
        : relUpd?.updateType || 'OS Patch';

    let bucket = buckets.get(key);
    if (!bucket) {
      bucket = {
        key,
        name: sw.name.trim(),
        kbId: kb,
        uninstallPackageName: kb || sw.name.trim(),
        sourceCategory: sw.sourceCategory || 'On-Device',
        kind,
        vendor: sw.vendor || relUpd?.vendor || 'OS Distribution',
        versions: new Set<string>(),
        statuses: new Set<string>(['Installed']),
        assetIds: new Set<string>(),
        relatedUpdate: relUpd,
        cves: new Set<string>(relUpd?.cves || []),
        rollbackDeploymentId: null,
      };
      buckets.set(key, bucket);
    }

    if (sw.version) bucket.versions.add(sw.version);
    bucket.assetIds.add(sw.assetId);
    if (!bucket.relatedUpdate && relUpd) {
      bucket.relatedUpdate = relUpd;
      relUpd.cves.forEach((c) => bucket!.cves.add(c));
    }
    if (relUpd && !bucket.rollbackDeploymentId) {
      bucket.rollbackDeploymentId =
        succeededDeploymentByAssetUpdate.get(`${sw.assetId}::${relUpd.id}`) || null;
    }
  }

  // 2. Collect verified/compliant or installed UpdateItem rows from assetUpdates
  for (const au of assetUpdates) {
    if (!assetIdSet.has(au.assetId)) continue;
    if (!INSTALLED_UPDATE_STATUSES.has(au.status)) continue;
    const upd = updateById.get(au.updateId);
    if (!upd) continue;

    const kb =
      extractKbId(upd.externalId) || extractKbId(upd.bulletinId) || extractKbId(upd.title);
    const hostSw = swByAsset.get(au.assetId) || [];
    const matchedSw =
      hostSw.find((s) => {
        const sNorm = s.name.trim().toLowerCase();
        if (kb && (extractKbId(s.name) === kb || extractKbId(s.version) === kb)) return true;
        return upd.affectedProducts.some((p) => p.trim().toLowerCase() === sNorm);
      }) || null;

    const targetPkgName =
      matchedSw?.name.trim() ||
      kb ||
      upd.affectedProducts.find((p) => isSafeUninstallPackageName(p)) ||
      upd.externalId;

    const key = kb
      ? `kb:${kb.toLowerCase()}`
      : matchedSw
        ? `pkg:${matchedSw.name.trim().toLowerCase()}`
        : `upd:${upd.id}`;

    let bucket = buckets.get(key);
    if (!bucket) {
      bucket = {
        key,
        name: upd.title ? `${upd.externalId} — ${upd.title}` : upd.externalId,
        kbId: kb,
        uninstallPackageName: targetPkgName,
        sourceCategory: matchedSw?.sourceCategory || (kb ? 'On-Device' : 'Package Manager'),
        kind: kb ? 'Windows Hotfix (KB)' : upd.updateType,
        vendor: upd.vendor,
        versions: new Set<string>(),
        statuses: new Set<string>(),
        assetIds: new Set<string>(),
        relatedUpdate: upd,
        cves: new Set<string>(upd.cves),
        rollbackDeploymentId: null,
      };
      buckets.set(key, bucket);
    }

    const ver =
      au.detectedVersion ||
      matchedSw?.version ||
      upd.targetVersion ||
      upd.externalId ||
      'Installed';
    if (ver) bucket.versions.add(ver);
    bucket.statuses.add(au.status);
    bucket.assetIds.add(au.assetId);
    if (!bucket.relatedUpdate) bucket.relatedUpdate = upd;
    upd.cves.forEach((c) => bucket!.cves.add(c));
    if (!bucket.rollbackDeploymentId) {
      bucket.rollbackDeploymentId =
        succeededDeploymentByAssetUpdate.get(`${au.assetId}::${upd.id}`) || null;
    }
  }

  const results: FleetInstalledPatchGroup[] = [];
  for (const b of buckets.values()) {
    const protectedReason = getProtectedPackageReason(b.uninstallPackageName);
    results.push({
      key: b.key,
      name: b.name,
      kbId: b.kbId,
      uninstallPackageName: b.uninstallPackageName,
      sourceCategory: b.sourceCategory,
      kind: b.kind,
      vendor: b.vendor,
      versions: Array.from(b.versions).sort(),
      statuses: Array.from(b.statuses),
      assetIds: Array.from(b.assetIds),
      hostCount: b.assetIds.size,
      relatedUpdate: b.relatedUpdate,
      cves: Array.from(b.cves),
      rollbackDeploymentId: b.rollbackDeploymentId,
      protectedReason,
    });
  }

  return results.sort((a, b) => {
    const aHasUpd = a.relatedUpdate ? 0 : 1;
    const bHasUpd = b.relatedUpdate ? 0 : 1;
    if (aHasUpd !== bHasUpd) return aHasUpd - bHasUpd;
    if (b.hostCount !== a.hostCount) return b.hostCount - a.hostCount;
    return a.name.localeCompare(b.name);
  });
}

