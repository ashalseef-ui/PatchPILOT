import type { Asset, InstalledSoftware, SoftwareSourceCategory } from './types.ts';

const EXACT_PROTECTED_PACKAGES = new Set([
  'apt',
  'apt-get',
  'bash',
  'ca-certificates',
  'coreutils',
  'csrss',
  'dash',
  'dnf',
  'dpkg',
  'explorer.exe',
  'glibc',
  'init',
  'kernel',
  'libc-bin',
  'libc6',
  'linux-base',
  'lsass',
  'nodejs',
  'npm',
  'ntoskrnl',
  'openssh-client',
  'openssh-server',
  'openssl',
  'passwd',
  'rpm',
  'services.exe',
  'sh',
  'sudo',
  'systemd',
  'systemd-sysv',
  'util-linux',
  'wininit',
  'yum',
]);

const PROTECTED_PREFIXES = [
  'linux-image',
  'linux-modules',
  'kernel-',
  'glibc-',
  'libc6-',
  'systemd-',
  'microsoft-windows-',
  'windows-defender',
  'microsoft-defender',
];

export function isSafeUninstallPackageName(packageName: string): boolean {
  const trimmed = packageName.trim();
  if (!trimmed || trimmed.length > 128) return false;
  if (trimmed.startsWith('-') || trimmed.includes('..')) return false;
  if (/[`$;|&><\\'"\n\r\t]/.test(trimmed)) return false;
  return /^[a-zA-Z0-9][a-zA-Z0-9._+:@() /,-]{0,127}$/.test(trimmed);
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

export function getUninstallCommandPreview(
  asset: Pick<Asset, 'assetType' | 'connectionMethod' | 'osOrFirmwareVersion'>,
  packageName: string,
  sourceCategory?: SoftwareSourceCategory
): string {
  const safeName = packageName.trim();
  const osLower = (asset.osOrFirmwareVersion || '').toLowerCase();
  const isWindows =
    asset.assetType === 'Windows Desktop' ||
    asset.assetType === 'Windows Server' ||
    osLower.includes('windows');

  if (isWindows) {
    if (sourceCategory === 'Runtime') {
      return `PowerShell/WinRM: winget uninstall --exact "${safeName}" || Get-Package "${safeName}" | Uninstall-Package -Force`;
    }
    return `PowerShell/WinRM: Uninstall-Package / msiexec /x "${safeName}" /qn /norestart`;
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
