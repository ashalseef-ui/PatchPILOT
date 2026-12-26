import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type {
  AssetBatteryInfo,
  AssetDiskVolume,
  AssetGpuInfo,
  AssetPhysicalDisk,
} from '../../shared/types/index.ts';
import {
  cleanStr,
  dedupeSoftware,
  detectVirtualizationFromStrings,
  ensureArray,
  isMeaningfulHardwareStr,
  parseJsonSafe,
  readTrimmedFile,
  safeExecFile,
  type CollectedSoftwareItem,
  type PlatformHardwareResult,
} from './helpers.ts';

function parseOsRelease(): { osName: string; osVersion: string; osBuild: string | null } {
  const raw = readTrimmedFile('/etc/os-release');
  if (!raw) {
    return { osName: os.type(), osVersion: os.release(), osBuild: null };
  }
  const fields: Record<string, string> = {};
  for (const line of raw.split('\n')) {
    const idx = line.indexOf('=');
    if (idx <= 0) continue;
    fields[line.slice(0, idx).trim()] = line
      .slice(idx + 1)
      .trim()
      .replace(/^"(.*)"$/, '$1');
  }
  return {
    osName: fields.PRETTY_NAME || fields.NAME || os.type(),
    osVersion: fields.VERSION_ID || fields.VERSION || os.release(),
    osBuild: fields.BUILD_ID || fields.VERSION_CODENAME || null,
  };
}

function parseLinuxCpuInfo(): {
  model: string | null;
  vendor: string | null;
  physicalCores: number | null;
  threads: number | null;
  speedMhz: number | null;
} {
  const raw = readTrimmedFile('/proc/cpuinfo');
  if (!raw) return { model: null, vendor: null, physicalCores: null, threads: null, speedMhz: null };
  let model: string | null = null;
  let vendor: string | null = null;
  let speedMhz: number | null = null;
  let threads = 0;
  const corePairs = new Set<string>();
  let curPhys = '';
  let curCore = '';

  for (const line of raw.split('\n')) {
    const sep = line.indexOf(':');
    if (sep <= 0) continue;
    const key = line.slice(0, sep).trim().toLowerCase();
    const val = line.slice(sep + 1).trim();
    if (key === 'processor') {
      threads++;
      if (curPhys || curCore) corePairs.add(`${curPhys}:${curCore}`);
      curPhys = '';
      curCore = '';
    } else if (!model && (key === 'model name' || key === 'hardware')) {
      model = isMeaningfulHardwareStr(val) ? val : null;
    } else if (!vendor && key === 'vendor_id') {
      vendor = val || null;
    } else if (!speedMhz && key === 'cpu mhz') {
      const m = Number(val);
      if (Number.isFinite(m) && m > 0) speedMhz = Math.round(m);
    } else if (key === 'physical id') {
      curPhys = val;
    } else if (key === 'core id') {
      curCore = val;
    }
  }
  if (curPhys || curCore) corePairs.add(`${curPhys}:${curCore}`);

  return {
    model,
    vendor,
    physicalCores: corePairs.size > 0 ? corePairs.size : null,
    threads: threads > 0 ? threads : null,
    speedMhz,
  };
}

function readLinuxAvailableRamGb(): number | null {
  const raw = readTrimmedFile('/proc/meminfo');
  if (!raw) return null;
  const m = raw.match(/MemAvailable:\s+(\d+)\s+kB/i);
  if (!m) return null;
  return Number((Number(m[1]) / (1024 * 1024)).toFixed(2));
}

function readLinuxBattery(): AssetBatteryInfo | null {
  const base = '/sys/class/power_supply';
  if (!fs.existsSync(base)) return null;
  try {
    const batDir = fs.readdirSync(base).find((n) => n.startsWith('BAT'));
    if (!batDir) return null;
    const cap = Number(readTrimmedFile(path.join(base, batDir, 'capacity')));
    const status = readTrimmedFile(path.join(base, batDir, 'status')) || 'Present';
    return {
      chargePercent: Number.isFinite(cap) ? cap : null,
      status,
    };
  } catch {
    return null;
  }
}

export function parsePosixDfOutput(stdout: string, hasTypeCol: boolean): AssetDiskVolume[] {
  const lines = stdout.split('\n').slice(1);
  const seenMounts = new Set<string>();
  const volumes: AssetDiskVolume[] = [];

  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const match = hasTypeCol
      ? trimmed.match(/^(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+%|-)\s+(.+)$/)
      : trimmed.match(/^(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+%|-)\s+(.+)$/);
    if (!match) continue;
    const device = match[1];
    const fsType = hasTypeCol
      ? match[2]
      : device === 'none'
        ? 'overlay/virtual'
        : 'POSIX';
    const totalKbStr = hasTypeCol ? match[3] : match[2];
    const usedKbStr = hasTypeCol ? match[4] : match[3];
    const freeKbStr = hasTypeCol ? match[5] : match[4];
    const mount = (hasTypeCol ? match[7] : match[6]).trim();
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
    const totalGb = Number((totalKb / (1024 * 1024)).toFixed(2));
    const usedGb = Number((Number(usedKbStr || 0) / (1024 * 1024)).toFixed(2));
    const freeGb = Number((Number(freeKbStr || 0) / (1024 * 1024)).toFixed(2));
    volumes.push({
      device,
      mount,
      filesystem: fsType,
      totalGb,
      usedGb,
      freeGb,
      usedPercent: totalGb > 0 ? Number(((usedGb / totalGb) * 100).toFixed(1)) : 0,
    });
  }
  return volumes.slice(0, 24);
}

async function collectPosixDiskVolumes(): Promise<AssetDiskVolume[]> {
  // Prefer df -P -T -k on Linux for real filesystem types; fall back to df -P -k on macOS/BusyBox.
  let res = await safeExecFile('df', ['-P', '-T', '-k'], 4000, 2 * 1024 * 1024);
  const hasTypeCol = res.stdout.includes('Type');
  if (!hasTypeCol) {
    res = await safeExecFile('df', ['-P', '-k'], 4000, 2 * 1024 * 1024);
  }
  return parsePosixDfOutput(res.stdout, hasTypeCol);
}

async function collectLinuxPhysicalDisks(): Promise<AssetPhysicalDisk[]> {
  const res = await safeExecFile(
    'lsblk',
    ['-d', '-b', '-J', '-o', 'NAME,MODEL,SIZE,ROTA,TRAN,SERIAL,TYPE'],
    4000,
    1024 * 1024
  );
  const parsed = parseJsonSafe<{
    blockdevices?: Array<{
      name?: string;
      model?: string;
      size?: number | string;
      rota?: boolean | number | string;
      tran?: string;
      serial?: string;
      type?: string;
    }>;
  }>(res.stdout);
  if (!parsed?.blockdevices) return [];
  return ensureArray(parsed.blockdevices)
    .filter((d) => d.type === 'disk' && Number(d.size) > 0)
    .map((d) => ({
      model: cleanStr(d.model) || cleanStr(d.name) || 'Disk',
      mediaType: d.rota === false || d.rota === 0 || d.rota === '0' ? 'SSD' : 'HDD',
      busType: cleanStr(d.tran)?.toUpperCase() || 'BLOCK',
      sizeGb: Number((Number(d.size) / 1024 ** 3).toFixed(2)),
      serialNumber: cleanStr(d.serial),
      healthStatus: null,
    }));
}

async function collectLinuxGpus(): Promise<AssetGpuInfo[]> {
  const res = await safeExecFile('lspci', ['-mm'], 3000, 1024 * 1024);
  if (!res.ok || !res.stdout) return [];
  const gpus: AssetGpuInfo[] = [];
  for (const line of res.stdout.split('\n')) {
    if (!/VGA compatible controller|3D controller|Display controller/i.test(line)) continue;
    const cols = Array.from(line.matchAll(/"([^"]*)"/g)).map((m) => m[1]);
    if (cols.length >= 3) {
      gpus.push({
        name: `${cols[1]} ${cols[2]}`.trim(),
        vendor: cols[1] || null,
        vramMb: null,
        driverVersion: null,
        driverDate: null,
      });
    }
  }
  return gpus;
}

function readMacOsBattery(pmsetStdout: string): AssetBatteryInfo | null {
  const m = pmsetStdout.match(/(\d{1,3})%;\s*([^;\r\n]+)/i);
  if (!m) return null;
  const pct = Number(m[1]);
  return {
    chargePercent: Number.isFinite(pct) ? pct : null,
    status: m[2].trim() || 'Present',
  };
}

export function parseHomebrewListOutput(stdout: string, sourceLabel: string): CollectedSoftwareItem[] {
  const items: CollectedSoftwareItem[] = [];
  for (const raw of stdout.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    const name = parts[0]?.trim();
    const version = parts.slice(1).join(', ').trim() || 'Unknown';
    if (!name) continue;
    items.push({
      name,
      version,
      vendor: sourceLabel.includes('Cask') ? 'macOS Third-Party (Homebrew Cask)' : 'Homebrew Formula',
      source: sourceLabel,
      sourceCategory: 'Package Manager',
    });
  }
  return items;
}

export function parseSnapListOutput(stdout: string): CollectedSoftwareItem[] {
  const items: CollectedSoftwareItem[] = [];
  const lines = stdout.split(/\r?\n/).filter((l) => l.trim());
  for (let i = 0; i < lines.length; i++) {
    const cols = lines[i].trim().split(/\s+/);
    if (i === 0 && cols[0]?.toLowerCase() === 'name') continue;
    const name = cols[0]?.trim();
    const version = cols[1]?.trim();
    if (!name || !version) continue;
    const publisher = (cols[4] || '').replace(/\*+$/, '').trim() || 'Snapcraft Publisher';
    items.push({
      name,
      version,
      vendor: publisher === '-' ? 'Snapcraft Publisher' : publisher,
      source: 'snap list',
      sourceCategory: 'Package Manager',
    });
  }
  return items;
}

export function parseFlatpakListOutput(stdout: string): CollectedSoftwareItem[] {
  const items: CollectedSoftwareItem[] = [];
  for (const raw of stdout.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const cols = line.split('\t').map((c) => c.trim());
    const name = cols[0];
    const version = cols[1] || 'installed';
    const origin = cols[2] || 'Flathub / Flatpak';
    if (!name || name.toLowerCase() === 'application' || name.toLowerCase() === 'name') continue;
    items.push({
      name,
      version,
      vendor: origin,
      source: 'flatpak list',
      sourceCategory: 'Package Manager',
    });
  }
  return items;
}

export async function collectPosixHardware(): Promise<PlatformHardwareResult> {
  const platform = os.platform();
  const sources: string[] = [];
  const warnings: string[] = [];
  const disks = await collectPosixDiskVolumes();
  if (disks.length > 0) sources.push('df -P -k');

  if (platform === 'darwin') {
    const [sw, sp, physCoresRes, pmsetRes] = await Promise.all([
      safeExecFile('sw_vers', [], 3000),
      safeExecFile('system_profiler', ['SPHardwareDataType', '-json'], 8000, 2 * 1024 * 1024),
      safeExecFile('sysctl', ['-n', 'hw.physicalcpu'], 2000),
      safeExecFile('pmset', ['-g', 'batt'], 2000),
    ]);
    const prodName = (sw.stdout.match(/ProductName:\s*(.+)/) || [])[1]?.trim() || 'macOS';
    const osVersion = (sw.stdout.match(/ProductVersion:\s*(.+)/) || [])[1]?.trim() || os.release();
    const osBuild = (sw.stdout.match(/BuildVersion:\s*(.+)/) || [])[1]?.trim() || null;
    const osName = osVersion && !prodName.includes(osVersion) ? `${prodName} ${osVersion}` : prodName;

    const spJson = parseJsonSafe<{
      SPHardwareDataType?: Array<{
        machine_model?: string;
        machine_name?: string;
        chip_type?: string;
        cpu_type?: string;
        serial_number?: string;
        platform_UUID?: string;
        boot_rom_version?: string;
        physical_memory?: string;
      }>;
    }>(sp.stdout);
    const hwItem = spJson?.SPHardwareDataType?.[0];
    const physCores = Number(physCoresRes.stdout.trim()) || null;
    const battery = readMacOsBattery(pmsetRes.stdout);
    const modelStr = cleanStr(hwItem?.machine_name) || cleanStr(hwItem?.machine_model);
    const isMacBook = Boolean(battery || (modelStr && /macbook/i.test(modelStr)));
    const virtualization = detectVirtualizationFromStrings(
      modelStr,
      cleanStr(hwItem?.boot_rom_version),
      os.hostname()
    );
    if (hwItem) sources.push('system_profiler');
    if (battery) sources.push('pmset');
    sources.push('sw_vers');

    return {
      systemManufacturer: 'Apple',
      systemModel: modelStr,
      systemFamily: cleanStr(hwItem?.machine_model),
      chassisType: isMacBook ? 'Laptop' : 'Mac Desktop',
      domainOrWorkgroup: null,
      serialNumber: cleanStr(hwItem?.serial_number),
      systemUuid: cleanStr(hwItem?.platform_UUID),
      biosVendor: 'Apple',
      biosVersion: cleanStr(hwItem?.boot_rom_version),
      biosReleaseDate: null,
      boardManufacturer: 'Apple',
      boardProduct: cleanStr(hwItem?.machine_model),
      boardSerial: null,
      cpuModel: cleanStr(hwItem?.chip_type) || cleanStr(hwItem?.cpu_type),
      cpuManufacturer: 'Apple',
      cpuSocket: null,
      cpuCores: physCores,
      cpuThreads: null,
      cpuSpeedMhz: null,
      cpuMaxClockMhz: null,
      ramTotalMb: null,
      ramTotalGb: null,
      ramAvailableGb: null,
      ramModules: [],
      physicalDisks: [],
      disks,
      gpus: [],
      battery,
      networkEnrichment: [],
      osName,
      osVersion,
      osBuild,
      osDisplayVersion: osVersion,
      osInstallDate: null,
      kernelVersion: os.release(),
      virtualization,
      sources,
      warnings,
    };
  }

  // Linux
  const { osName, osVersion, osBuild } = parseOsRelease();
  const cpuInfo = parseLinuxCpuInfo();
  const [physicalDisks, gpus] = await Promise.all([collectLinuxPhysicalDisks(), collectLinuxGpus()]);
  const battery = readLinuxBattery();

  const biosVendor = readTrimmedFile('/sys/class/dmi/id/bios_vendor');
  const biosVersion = readTrimmedFile('/sys/class/dmi/id/bios_version');
  const biosReleaseDate = readTrimmedFile('/sys/class/dmi/id/bios_date');
  const boardManufacturer =
    readTrimmedFile('/sys/class/dmi/id/board_vendor') ||
    readTrimmedFile('/sys/class/dmi/id/sys_vendor');
  const boardProduct =
    readTrimmedFile('/sys/class/dmi/id/board_name') ||
    readTrimmedFile('/sys/class/dmi/id/product_name');
  const boardSerial = readTrimmedFile('/sys/class/dmi/id/board_serial');
  const productSerial = readTrimmedFile('/sys/class/dmi/id/product_serial');
  const systemUuid = readTrimmedFile('/sys/class/dmi/id/product_uuid');

  sources.push('/etc/os-release');
  if (cpuInfo.model || cpuInfo.physicalCores) sources.push('/proc/cpuinfo');
  if (biosVersion || boardProduct) sources.push('DMI / SMBIOS');
  if (physicalDisks.length > 0) sources.push('lsblk');
  if (gpus.length > 0) sources.push('lspci');

  return {
    systemManufacturer: isMeaningfulHardwareStr(boardManufacturer) ? boardManufacturer : null,
    systemModel: isMeaningfulHardwareStr(boardProduct) ? boardProduct : null,
    systemFamily: null,
    chassisType: battery ? 'Laptop' : null,
    domainOrWorkgroup: null,
    serialNumber: isMeaningfulHardwareStr(productSerial) ? productSerial : null,
    systemUuid: isMeaningfulHardwareStr(systemUuid) ? systemUuid : null,
    biosVendor: isMeaningfulHardwareStr(biosVendor) ? biosVendor : null,
    biosVersion: isMeaningfulHardwareStr(biosVersion) ? biosVersion : null,
    biosReleaseDate,
    boardManufacturer: isMeaningfulHardwareStr(boardManufacturer) ? boardManufacturer : null,
    boardProduct: isMeaningfulHardwareStr(boardProduct) ? boardProduct : null,
    boardSerial: isMeaningfulHardwareStr(boardSerial) ? boardSerial : null,
    cpuModel: cpuInfo.model,
    cpuManufacturer: cpuInfo.vendor,
    cpuSocket: null,
    cpuCores: cpuInfo.physicalCores,
    cpuThreads: cpuInfo.threads,
    cpuSpeedMhz: cpuInfo.speedMhz,
    cpuMaxClockMhz: null,
    ramTotalMb: null,
    ramTotalGb: null,
    ramAvailableGb: readLinuxAvailableRamGb(),
    ramModules: [],
    physicalDisks,
    disks,
    gpus,
    battery,
    networkEnrichment: [],
    osName,
    osVersion,
    osBuild,
    osDisplayVersion: null,
    osInstallDate: null,
    kernelVersion: os.release(),
    virtualization: detectVirtualizationFromStrings(boardManufacturer, boardProduct, biosVendor),
    sources,
    warnings,
  };
}

export async function collectPosixSoftware(): Promise<{
  items: CollectedSoftwareItem[];
  sources: string[];
}> {
  const items: CollectedSoftwareItem[] = [];
  const sources: string[] = [];
  const platform = os.platform();

  if (platform === 'darwin') {
    const appRoots = ['/Applications', '/Applications/Utilities', path.join(os.homedir(), 'Applications')];
    for (const root of appRoots) {
      if (!fs.existsSync(root)) continue;
      try {
        const apps = fs.readdirSync(root).filter((f) => f.endsWith('.app'));
        for (const app of apps.slice(0, 200)) {
          const plist = path.join(root, app, 'Contents', 'Info.plist');
          if (!fs.existsSync(plist)) continue;
          const [verRes, bundleRes] = await Promise.all([
            safeExecFile('defaults', ['read', plist, 'CFBundleShortVersionString'], 2000),
            safeExecFile('defaults', ['read', plist, 'CFBundleIdentifier'], 2000),
          ]);
          const verStr = verRes.stdout.trim();
          const bundleId = bundleRes.stdout.trim();
          if (verStr) {
            const vendorFromBundle = bundleId.startsWith('com.apple.')
              ? 'Apple'
              : bundleId.split('.')[1]
                ? bundleId.split('.')[1].charAt(0).toUpperCase() + bundleId.split('.')[1].slice(1)
                : 'macOS Application';
            items.push({
              name: app.replace(/\.app$/, ''),
              version: verStr,
              vendor: vendorFromBundle,
              installPath: path.join(root, app),
              source: `${root} Info.plist`,
              sourceCategory: 'On-Device',
            });
          }
        }
      } catch {
        // Ignore unreadable app bundles
      }
    }
    if (items.length > 0) sources.push('/Applications Info.plist');

    const [brewFormula, brewCask] = await Promise.all([
      safeExecFile('brew', ['list', '--formula', '--versions'], 5000),
      safeExecFile('brew', ['list', '--cask', '--versions'], 5000),
    ]);
    if (brewFormula.ok && brewFormula.stdout.trim()) {
      items.push(...parseHomebrewListOutput(brewFormula.stdout, 'Homebrew Formula'));
      sources.push('Homebrew Formula');
    }
    if (brewCask.ok && brewCask.stdout.trim()) {
      items.push(...parseHomebrewListOutput(brewCask.stdout, 'Homebrew Cask'));
      sources.push('Homebrew Cask');
    }

    return { items: dedupeSoftware(items, 2000), sources };
  }

  // Linux dpkg-query -> rpm fallback, plus third-party Snap & Flatpak
  const [dpkg, snapRes, flatpakRes] = await Promise.all([
    safeExecFile(
      'dpkg-query',
      ['-W', '-f=${Package}\t${Version}\t${Architecture}\t${Installed-Size}\t${Maintainer}\n'],
      6000,
      10 * 1024 * 1024
    ),
    safeExecFile('snap', ['list', '--color=never'], 4000),
    safeExecFile('flatpak', ['list', '--app', '--columns=application,version,origin'], 4000),
  ]);
  if (dpkg.stdout.trim()) {
    for (const line of dpkg.stdout.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const [name, version, arch, sizeKbStr, maintainer] = trimmed.split('\t');
      if (!name || !version) continue;
      const sizeKb = Number(sizeKbStr);
      items.push({
        name,
        version,
        vendor: (maintainer || 'OS Distribution').replace(/<[^>]+>/g, '').trim() || 'OS Distribution',
        architecture: arch || undefined,
        sizeMb: Number.isFinite(sizeKb) && sizeKb > 0 ? Number((sizeKb / 1024).toFixed(2)) : undefined,
        source: 'dpkg-query',
        sourceCategory: 'Package Manager',
      });
    }
    if (items.length > 0) sources.push('dpkg-query (Package Registry)');
  } else {
    const rpm = await safeExecFile(
      'rpm',
      ['-qa', '--qf', '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SIZE}\t%{VENDOR}\n'],
      6000,
      10 * 1024 * 1024
    );
    if (rpm.stdout.trim()) {
      for (const line of rpm.stdout.split('\n')) {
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
      if (items.length > 0) sources.push('rpm -qa (Package Registry)');
    }
  }

  if (snapRes.ok && snapRes.stdout.trim()) {
    const snapPkgs = parseSnapListOutput(snapRes.stdout);
    if (snapPkgs.length > 0) {
      items.push(...snapPkgs);
      sources.push('snap list');
    }
  }
  if (flatpakRes.ok && flatpakRes.stdout.trim()) {
    const flatpakPkgs = parseFlatpakListOutput(flatpakRes.stdout);
    if (flatpakPkgs.length > 0) {
      items.push(...flatpakPkgs);
      sources.push('flatpak list');
    }
  }

  return { items: dedupeSoftware(items, 2000), sources };
}
