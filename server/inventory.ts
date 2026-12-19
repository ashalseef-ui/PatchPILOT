import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import type {
  AssetDiskVolume,
  AssetHardwareDetails,
  AssetNetworkInterface,
  SoftwareSourceCategory,
} from '../shared/types.ts';

const execFileAsync = promisify(execFile);

export interface CollectedSoftwareItem {
  name: string;
  vendor: string;
  version: string;
  source: string;
  sourceCategory: SoftwareSourceCategory;
  architecture?: string;
  installPath?: string;
  sizeMb?: number;
}

export interface FullDeviceInventory {
  hostname: string;
  primaryIps: string[];
  primaryMac: string;
  serialNumber: string;
  manufacturer: string;
  model: string;
  osOrFirmwareVersion: string;
  hardware: AssetHardwareDetails;
  software: CollectedSoftwareItem[];
}

function readTrimmedFile(filePath: string): string | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    const raw = fs.readFileSync(filePath, 'utf8').trim();
    return raw.length > 0 ? raw : null;
  } catch {
    return null;
  }
}

function parseOsRelease(): { osName: string; osVersion: string; osBuild: string | null } {
  const raw = readTrimmedFile('/etc/os-release');
  if (!raw) {
    return {
      osName: os.type(),
      osVersion: os.release(),
      osBuild: null,
    };
  }
  const fields: Record<string, string> = {};
  for (const line of raw.split('\n')) {
    const idx = line.indexOf('=');
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim();
    const val = line
      .slice(idx + 1)
      .trim()
      .replace(/^"(.*)"$/, '$1');
    fields[key] = val;
  }
  const osName = fields.PRETTY_NAME || fields.NAME || os.type();
  const osVersion = fields.VERSION_ID || fields.VERSION || os.release();
  const osBuild = fields.BUILD_ID || fields.VERSION_CODENAME || null;
  return { osName, osVersion, osBuild };
}

function collectNetworkInterfaces(): {
  interfaces: AssetNetworkInterface[];
  primaryIps: string[];
  primaryMac: string;
} {
  const nets = os.networkInterfaces();
  const interfaces: AssetNetworkInterface[] = [];
  const primaryIps: string[] = [];
  let primaryMac = '00:00:00:00:00:00';

  for (const [name, entries] of Object.entries(nets)) {
    if (!entries) continue;
    for (const entry of entries) {
      interfaces.push({
        name,
        ip: entry.address,
        mac: entry.mac || '00:00:00:00:00:00',
        family: entry.family,
        internal: entry.internal,
      });
      if (entry.family === 'IPv4' && !entry.internal) {
        primaryIps.push(entry.address);
        if (entry.mac && entry.mac !== '00:00:00:00:00:00') {
          primaryMac = entry.mac;
        }
      }
    }
  }
  if (primaryIps.length === 0) {
    primaryIps.push('127.0.0.1');
  }
  return { interfaces, primaryIps, primaryMac };
}

async function collectDiskVolumes(): Promise<AssetDiskVolume[]> {
  if (os.platform() === 'win32') {
    try {
      const { stdout } = await execFileAsync(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          'Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Select-Object DeviceID,FileSystem,Size,FreeSpace | ConvertTo-Json -Compress',
        ],
        { timeout: 6000, maxBuffer: 2 * 1024 * 1024 }
      );
      const parsed = JSON.parse(stdout || '[]');
      const arr = Array.isArray(parsed) ? parsed : [parsed];
      return arr
        .filter((d) => d && d.DeviceID && Number(d.Size) > 0)
        .map((d) => {
          const totalGb = Number((Number(d.Size) / 1024 ** 3).toFixed(2));
          const freeGb = Number((Number(d.FreeSpace || 0) / 1024 ** 3).toFixed(2));
          const usedGb = Number(Math.max(0, totalGb - freeGb).toFixed(2));
          return {
            mount: String(d.DeviceID),
            device: String(d.DeviceID),
            filesystem: String(d.FileSystem || 'NTFS'),
            totalGb,
            usedGb,
            freeGb,
          };
        });
    } catch {
      return [];
    }
  }

  let stdout = '';
  try {
    const res = await execFileAsync('df', ['-P', '-k'], {
      timeout: 4000,
      maxBuffer: 2 * 1024 * 1024,
    });
    stdout = res.stdout || '';
  } catch (err) {
    // df exits non-zero if a single virtual mount is unreadable, while still printing valid rows to stdout.
    stdout = typeof (err as { stdout?: unknown })?.stdout === 'string'
      ? (err as { stdout: string }).stdout
      : '';
  }

  const lines = stdout.split('\n').slice(1);
  const seenMounts = new Set<string>();
  const volumes: AssetDiskVolume[] = [];
  for (const raw of lines) {
    const parts = raw.trim().split(/\s+/);
    if (parts.length < 6) continue;
    const [device, totalKbStr, usedKbStr, freeKbStr, , mount] = parts;
    if (device === 'tmpfs' || device === 'devtmpfs') continue;
    if (device === 'none' && mount !== '/') continue;
    if (
      mount === '/dev' ||
      mount === '/dev/shm' ||
      mount.startsWith('/proc') ||
      mount.startsWith('/sys')
    ) {
      continue;
    }
    if (seenMounts.has(mount)) continue;
    const totalKb = Number(totalKbStr);
    if (!Number.isFinite(totalKb) || totalKb <= 0) continue;
    seenMounts.add(mount);
    volumes.push({
      device,
      mount,
      filesystem: device === 'none' ? 'overlay/virtual' : 'POSIX',
      totalGb: Number((totalKb / (1024 * 1024)).toFixed(2)),
      usedGb: Number((Number(usedKbStr || 0) / (1024 * 1024)).toFixed(2)),
      freeGb: Number((Number(freeKbStr || 0) / (1024 * 1024)).toFixed(2)),
    });
  }
  return volumes.slice(0, 20);
}

async function detectVirtualization(): Promise<string | null> {
  if (os.platform() === 'linux') {
    const dmiProduct = readTrimmedFile('/sys/class/dmi/id/product_name');
    const dmiVendor = readTrimmedFile('/sys/class/dmi/id/sys_vendor');
    const hint = `${dmiVendor || ''} ${dmiProduct || ''}`.toLowerCase();
    if (hint.includes('vmware')) return 'VMware';
    if (hint.includes('virtualbox')) return 'VirtualBox';
    if (hint.includes('kvm') || hint.includes('qemu')) return 'KVM / QEMU';
    if (hint.includes('microsoft') && hint.includes('virtual')) return 'Hyper-V';
    if (hint.includes('amazon') || hint.includes('ec2')) return 'AWS EC2';
    if (hint.includes('google compute')) return 'Google Compute Engine';
    if (fs.existsSync('/.dockerenv')) return 'Docker Container';
  }
  return null;
}

async function collectLinuxPackages(): Promise<CollectedSoftwareItem[]> {
  const items: CollectedSoftwareItem[] = [];
  try {
    const { stdout } = await execFileAsync(
      'dpkg-query',
      ['-W', '-f=${Package}\t${Version}\t${Architecture}\t${Installed-Size}\t${Maintainer}\n'],
      { timeout: 6000, maxBuffer: 8 * 1024 * 1024 }
    );
    for (const line of stdout.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const [name, version, arch, sizeKbStr, maintainer] = trimmed.split('\t');
      if (!name || !version) continue;
      const vendor =
        (maintainer || 'OS Distribution').replace(/<[^>]+>/g, '').trim() || 'OS Distribution';
      const sizeKb = Number(sizeKbStr);
      items.push({
        name,
        version,
        vendor,
        architecture: arch || undefined,
        sizeMb: Number.isFinite(sizeKb) && sizeKb > 0 ? Number((sizeKb / 1024).toFixed(2)) : undefined,
        source: 'dpkg-query',
        sourceCategory: 'Package Manager',
      });
    }
    if (items.length > 0) return items.slice(0, 600);
  } catch {
    // Fallback to rpm
  }

  try {
    const { stdout } = await execFileAsync(
      'rpm',
      ['-qa', '--qf', '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SIZE}\t%{VENDOR}\n'],
      { timeout: 6000, maxBuffer: 8 * 1024 * 1024 }
    );
    for (const line of stdout.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const [name, version, arch, sizeBytesStr, vendor] = trimmed.split('\t');
      if (!name || !version) continue;
      const sizeBytes = Number(sizeBytesStr);
      items.push({
        name,
        version,
        vendor: vendor && vendor !== '(none)' ? vendor : 'RPM Distribution',
        architecture: arch || undefined,
        sizeMb:
          Number.isFinite(sizeBytes) && sizeBytes > 0
            ? Number((sizeBytes / (1024 * 1024)).toFixed(2))
            : undefined,
        source: 'rpm',
        sourceCategory: 'Package Manager',
      });
    }
  } catch {
    // Neither dpkg nor rpm available
  }
  return items.slice(0, 600);
}

async function collectWindowsRegistryAndDeviceSoftware(): Promise<CollectedSoftwareItem[]> {
  const psScript = `
$items = @()
$regPaths = @(
  @{ Path = 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'; Label = 'Registry (HKLM 64-bit)' },
  @{ Path = 'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'; Label = 'Registry (HKLM 32-bit)' },
  @{ Path = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'; Label = 'Registry (HKCU User)' }
)
foreach ($rp in $regPaths) {
  Get-ItemProperty -Path $rp.Path -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object {
    $items += [PSCustomObject]@{
      name = [string]$_.DisplayName
      version = [string]($_.DisplayVersion)
      vendor = [string]($_.Publisher)
      installPath = [string]($_.InstallLocation)
      source = $rp.Label
      sourceCategory = 'Registry'
    }
  }
}
Get-AppxPackage -ErrorAction SilentlyContinue | Select-Object -First 150 | ForEach-Object {
  $items += [PSCustomObject]@{
    name = [string]$_.Name
    version = [string]$_.Version
    vendor = [string]$_.Publisher
    installPath = [string]$_.InstallLocation
    architecture = [string]$_.Architecture
    source = 'AppxPackage (On-Device)'
    sourceCategory = 'On-Device'
  }
}
Get-CimInstance Win32_QuickFixEngineering -ErrorAction SilentlyContinue | Select-Object -First 100 | ForEach-Object {
  $items += [PSCustomObject]@{
    name = "Windows Hotfix " + [string]$_.HotFixID
    version = [string]$_.HotFixID
    vendor = 'Microsoft Corporation'
    source = 'Win32_QuickFixEngineering'
    sourceCategory = 'On-Device'
  }
}
$items | ConvertTo-Json -Compress -Depth 3
`;
  try {
    const { stdout } = await execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', psScript],
      { timeout: 15000, maxBuffer: 8 * 1024 * 1024 }
    );
    const parsed = JSON.parse(stdout || '[]');
    const arr = Array.isArray(parsed) ? parsed : [parsed];
    return arr
      .filter((x) => x && x.name)
      .slice(0, 600)
      .map((x) => ({
        name: String(x.name).trim(),
        version: String(x.version || 'Unknown').trim(),
        vendor: String(x.vendor || 'Unknown Publisher').trim(),
        architecture: x.architecture ? String(x.architecture) : undefined,
        installPath: x.installPath ? String(x.installPath) : undefined,
        source: String(x.source || 'Windows Registry'),
        sourceCategory:
          x.sourceCategory === 'On-Device' ? ('On-Device' as const) : ('Registry' as const),
      }));
  } catch {
    return [];
  }
}

interface BinaryProbeSpec {
  bin: string;
  args: string[];
  name: string;
  vendor: string;
  parseVersion: (out: string) => string;
}

const RUNTIME_PROBES: BinaryProbeSpec[] = [
  {
    bin: 'node',
    args: ['--version'],
    name: 'Node.js',
    vendor: 'Node.js Foundation',
    parseVersion: (s) => s.trim().replace(/^v/, ''),
  },
  {
    bin: 'npm',
    args: ['--version'],
    name: 'npm CLI',
    vendor: 'npm / GitHub',
    parseVersion: (s) => s.trim(),
  },
  {
    bin: 'python3',
    args: ['--version'],
    name: 'Python 3',
    vendor: 'Python Software Foundation',
    parseVersion: (s) => s.replace(/^Python\s+/i, '').trim(),
  },
  {
    bin: 'git',
    args: ['--version'],
    name: 'Git',
    vendor: 'Git SCM',
    parseVersion: (s) => s.replace(/^git version\s+/i, '').trim(),
  },
  {
    bin: 'openssl',
    args: ['version'],
    name: 'OpenSSL',
    vendor: 'OpenSSL Project',
    parseVersion: (s) => s.split(/\s+/)[1] || s.trim(),
  },
  {
    bin: 'curl',
    args: ['--version'],
    name: 'curl',
    vendor: 'cURL Project',
    parseVersion: (s) => s.split(/\s+/)[1] || s.split('\n')[0].trim(),
  },
  {
    bin: 'ssh',
    args: ['-V'],
    name: 'OpenSSH Client',
    vendor: 'OpenBSD',
    parseVersion: (s) => s.split(',')[0].trim(),
  },
  {
    bin: 'docker',
    args: ['--version'],
    name: 'Docker CLI',
    vendor: 'Docker Inc.',
    parseVersion: (s) => s.replace(/^Docker version\s+/i, '').split(',')[0].trim(),
  },
  {
    bin: 'java',
    args: ['-version'],
    name: 'Java Runtime',
    vendor: 'OpenJDK / Oracle',
    parseVersion: (s) => s.split('\n')[0].trim(),
  },
  {
    bin: 'go',
    args: ['version'],
    name: 'Go Runtime',
    vendor: 'Go Authors',
    parseVersion: (s) => s.replace(/^go version\s+go/i, '').split(/\s+/)[0].trim(),
  },
];

async function collectOnDeviceRuntimes(): Promise<CollectedSoftwareItem[]> {
  const results: CollectedSoftwareItem[] = [
    {
      name: 'Node.js Runtime (Host Process)',
      vendor: 'Node.js Foundation',
      version: process.version.replace(/^v/, ''),
      architecture: process.arch,
      installPath: process.execPath,
      source: 'process.version',
      sourceCategory: 'Runtime',
    },
  ];

  const probes = await Promise.all(
    RUNTIME_PROBES.map(async (spec) => {
      try {
        const { stdout, stderr } = await execFileAsync(spec.bin, spec.args, { timeout: 2500 });
        const raw = `${stdout || ''}\n${stderr || ''}`.trim();
        if (!raw) return null;
        return {
          name: spec.name,
          vendor: spec.vendor,
          version: spec.parseVersion(raw.split('\n')[0] || raw).slice(0, 80),
          architecture: os.arch(),
          source: `On-Device CLI (${spec.bin})`,
          sourceCategory: 'On-Device' as const,
        };
      } catch {
        return null;
      }
    })
  );

  for (const item of probes) {
    if (item) results.push(item);
  }

  // Also enumerate /opt directories on POSIX systems (read-only)
  if (os.platform() !== 'win32' && fs.existsSync('/opt')) {
    try {
      const entries = fs.readdirSync('/opt', { withFileTypes: true });
      for (const entry of entries) {
        if (!entry.isDirectory()) continue;
        const fullPath = path.join('/opt', entry.name);
        results.push({
          name: entry.name,
          vendor: 'On-Device (/opt)',
          version: readTrimmedFile(path.join(fullPath, 'VERSION')) || 'Installed',
          installPath: fullPath,
          source: '/opt directory scan',
          sourceCategory: 'On-Device',
        });
      }
    } catch {
      // Ignore permission-restricted /opt entries
    }
  }

  return results;
}

/**
 * Performs a strictly READ-ONLY hardware + OS + software inventory scan of the local host.
 * Collects both package/registry entries and on-device runtime/binary versions with full provenance.
 */
export async function collectLocalHostInventory(): Promise<FullDeviceInventory> {
  const now = new Date().toISOString();
  const hostname = os.hostname();
  const cpus = os.cpus();
  const rawCpuModel = cpus[0]?.model?.trim() || '';
  const cpuModel =
    rawCpuModel && rawCpuModel.toLowerCase() !== 'unknown'
      ? rawCpuModel
      : `${os.arch()} Processor`;
  const cpuThreads = Math.max(1, cpus.length);
  const cpuSpeedMhz = cpus[0]?.speed || 0;
  const ramTotalMb = Math.round(os.totalmem() / (1024 * 1024));
  const ramTotalGb = Number((os.totalmem() / 1024 ** 3).toFixed(2));
  const platform = os.platform();
  const { interfaces, primaryIps, primaryMac } = collectNetworkInterfaces();
  const disks = await collectDiskVolumes();
  const virtualization = await detectVirtualization();
  const { osName, osVersion, osBuild } = parseOsRelease();

  const biosVendor = readTrimmedFile('/sys/class/dmi/id/bios_vendor');
  const biosVersion = readTrimmedFile('/sys/class/dmi/id/bios_version');
  const biosReleaseDate = readTrimmedFile('/sys/class/dmi/id/bios_date');
  const boardManufacturer =
    readTrimmedFile('/sys/class/dmi/id/board_vendor') ||
    readTrimmedFile('/sys/class/dmi/id/sys_vendor');
  const boardProduct =
    readTrimmedFile('/sys/class/dmi/id/board_name') ||
    readTrimmedFile('/sys/class/dmi/id/product_name');
  const dmiSerial = readTrimmedFile('/sys/class/dmi/id/product_serial');
  const systemUuid = readTrimmedFile('/sys/class/dmi/id/product_uuid');

  const collectionSources: string[] = ['os.cpus/totalmem/networkInterfaces', '/etc/os-release'];
  let primarySoftware: CollectedSoftwareItem[] = [];

  if (platform === 'win32') {
    primarySoftware = await collectWindowsRegistryAndDeviceSoftware();
    collectionSources.push('Windows Registry (HKLM 64/32 + HKCU)', 'AppxPackage', 'Win32_QFE');
  } else {
    primarySoftware = await collectLinuxPackages();
    if (primarySoftware.some((p) => p.source === 'dpkg-query')) {
      collectionSources.push('dpkg-query (Package Registry)');
    } else if (primarySoftware.some((p) => p.source === 'rpm')) {
      collectionSources.push('rpm -qa (Package Registry)');
    }
  }

  const onDeviceSoftware = await collectOnDeviceRuntimes();
  collectionSources.push('On-Device Runtime/CLI Probes');
  if (biosVersion || boardProduct) collectionSources.push('DMI / SMBIOS (/sys/class/dmi/id)');
  if (disks.length > 0) collectionSources.push('Disk Volumes (df / Win32_LogicalDisk)');

  const software = [...onDeviceSoftware, ...primarySoftware];
  const manufacturer =
    boardManufacturer ||
    (cpuModel.includes('AMD') ? 'AMD' : cpuModel.includes('Intel') ? 'Intel' : platform);
  const model = boardProduct || `${cpuModel} · ${ramTotalGb} GB RAM`;
  const serialNumber = dmiSerial || systemUuid || `HOST-${hostname.slice(0, 12).toUpperCase()}`;

  const hardware: AssetHardwareDetails = {
    cpuModel,
    cpuCores: cpuThreads,
    cpuThreads,
    cpuSpeedMhz,
    architecture: os.arch(),
    ramTotalMb,
    ramTotalGb,
    disks,
    networkInterfaces: interfaces,
    biosVendor,
    biosVersion,
    biosReleaseDate,
    boardManufacturer,
    boardProduct,
    systemUuid,
    osName,
    osVersion,
    osBuild,
    kernelVersion: os.release(),
    uptimeHours: Number((os.uptime() / 3600).toFixed(1)),
    platform,
    virtualization,
    collectedAt: now,
    collectionSources,
  };

  return {
    hostname,
    primaryIps,
    primaryMac,
    serialNumber,
    manufacturer,
    model,
    osOrFirmwareVersion: `${osName} (Kernel ${os.release()})`,
    hardware,
    software,
  };
}
