import os from 'node:os';
import type { Asset, AssetHardwareDetails } from '../../shared/types.ts';
import {
  collectNetworkInterfacesBase,
  collectOnDeviceRuntimes,
  dedupeSoftware,
  isMeaningfulHardwareStr,
  mergeNetworkEnrichment,
  type FullDeviceInventory,
} from './helpers.ts';
import { collectPosixHardware, collectPosixSoftware } from './posix.ts';
import { collectWindowsHardware, collectWindowsSoftware } from './windows.ts';

export type { CollectedSoftwareItem, FullDeviceInventory } from './helpers.ts';
export { runInventoryScanForTargets } from './batchScan.ts';

function resolveSuggestedAssetType(
  platform: string,
  chassisType: string | null,
  hasBattery: boolean,
  osName: string,
  virtualization: string | null
): Asset['assetType'] {
  if (platform === 'win32') {
    if (/server/i.test(osName)) return 'Windows Server';
    if (hasBattery || /laptop|notebook|portable|convertible|detachable/i.test(chassisType || '')) {
      return 'Windows Laptop';
    }
    if (virtualization && !/hyper-v host/i.test(virtualization)) {
      return 'Virtual Machine';
    }
    return 'Windows Desktop';
  }
  if (platform === 'darwin') {
    if (hasBattery || /laptop|macbook/i.test(chassisType || '')) {
      return 'macOS Laptop';
    }
    return 'macOS Desktop';
  }
  if (
    virtualization &&
    /vmware|virtualbox|kvm|qemu|xen|hyper-v/i.test(virtualization) &&
    !/server/i.test(osName)
  ) {
    return 'Virtual Machine';
  }
  return 'Linux Server';
}

/**
 * Strictly READ-ONLY cross-platform device inventory collector.
 * Collects full hardware specifications (CPU, RAM modules, physical/logical disks,
 * GPUs, BIOS/board, battery, network adapters, OS/build/kernel, virtualization) and
 * software versions from BOTH system/package registries AND on-device runtimes/CLI tools.
 */
export async function collectLocalHostInventory(): Promise<FullDeviceInventory> {
  const now = new Date().toISOString();
  const hostname = os.hostname();
  const platform = os.platform();
  const cpus = os.cpus();
  const baseCpuRaw = cpus[0]?.model?.trim() || '';
  const baseCpuModel = isMeaningfulHardwareStr(baseCpuRaw) ? baseCpuRaw : `${os.arch()} Processor`;
  const baseCpuThreads = Math.max(1, cpus.length);
  const baseCpuSpeedMhz = cpus[0]?.speed || 0;
  const baseRamMb = Math.round(os.totalmem() / (1024 * 1024));
  const baseRamGb = Number((os.totalmem() / 1024 ** 3).toFixed(2));
  const baseNet = collectNetworkInterfacesBase();

  const [platformHw, platformSw, onDeviceSw] = await Promise.all([
    platform === 'win32' ? collectWindowsHardware() : collectPosixHardware(),
    platform === 'win32' ? collectWindowsSoftware() : collectPosixSoftware(),
    collectOnDeviceRuntimes(),
  ]);

  const cpuModel = platformHw.cpuModel || baseCpuModel;
  const cpuThreads = platformHw.cpuThreads || baseCpuThreads;
  const cpuCores = platformHw.cpuCores || cpuThreads;
  const cpuSpeedMhz = platformHw.cpuSpeedMhz || baseCpuSpeedMhz;
  const ramTotalMb = platformHw.ramTotalMb || baseRamMb;
  const ramTotalGb = platformHw.ramTotalGb || baseRamGb;

  const networkInterfaces = mergeNetworkEnrichment(baseNet.interfaces, platformHw.networkEnrichment);
  const software = dedupeSoftware([...onDeviceSw, ...platformSw.items], 2000);

  const manufacturer =
    platformHw.systemManufacturer ||
    platformHw.boardManufacturer ||
    (cpuModel.includes('AMD') ? 'AMD' : cpuModel.includes('Intel') ? 'Intel' : platform);
  const model =
    platformHw.systemModel ||
    platformHw.boardProduct ||
    `${cpuModel} · ${ramTotalGb} GB RAM`;
  const serialNumber =
    platformHw.serialNumber ||
    platformHw.boardSerial ||
    platformHw.systemUuid ||
    `HOST-${hostname.slice(0, 12).toUpperCase()}`;

  const osBuildSuffix = platformHw.osBuild ? ` (Build ${platformHw.osBuild})` : '';
  const osDisplaySuffix =
    platformHw.osDisplayVersion && !platformHw.osName.includes(platformHw.osDisplayVersion)
      ? ` ${platformHw.osDisplayVersion}`
      : '';
  const osOrFirmwareVersion =
    platform === 'win32'
      ? `${platformHw.osName}${osDisplaySuffix}${osBuildSuffix}`
      : `${platformHw.osName} (Kernel ${platformHw.kernelVersion})`;

  const collectionSources = Array.from(
    new Set([
      ...platformHw.sources,
      ...platformSw.sources,
      'On-Device Runtime/CLI Probes',
      'os.networkInterfaces',
    ])
  );

  const hardware: AssetHardwareDetails = {
    systemManufacturer: platformHw.systemManufacturer,
    systemModel: platformHw.systemModel,
    systemFamily: platformHw.systemFamily,
    chassisType: platformHw.chassisType,
    domainOrWorkgroup: platformHw.domainOrWorkgroup,
    cpuModel,
    cpuManufacturer: platformHw.cpuManufacturer,
    cpuSocket: platformHw.cpuSocket,
    cpuCores,
    cpuThreads,
    cpuSpeedMhz,
    cpuMaxClockMhz: platformHw.cpuMaxClockMhz,
    architecture: os.arch(),
    ramTotalMb,
    ramTotalGb,
    ramAvailableGb: platformHw.ramAvailableGb,
    ramModules: platformHw.ramModules,
    physicalDisks: platformHw.physicalDisks,
    disks: platformHw.disks,
    gpus: platformHw.gpus,
    drivers: platformHw.drivers ?? [],
    battery: platformHw.battery,
    networkInterfaces,
    biosVendor: platformHw.biosVendor,
    biosVersion: platformHw.biosVersion,
    biosReleaseDate: platformHw.biosReleaseDate,
    boardManufacturer: platformHw.boardManufacturer,
    boardProduct: platformHw.boardProduct,
    boardSerial: platformHw.boardSerial,
    systemUuid: platformHw.systemUuid,
    osName: platformHw.osName,
    osVersion: platformHw.osVersion,
    osBuild: platformHw.osBuild,
    osDisplayVersion: platformHw.osDisplayVersion,
    osInstallDate: platformHw.osInstallDate,
    kernelVersion: platformHw.kernelVersion,
    uptimeHours: Number((os.uptime() / 3600).toFixed(1)),
    platform,
    virtualization: platformHw.virtualization,
    collectedAt: now,
    collectionSources,
    warnings: platformHw.warnings.length > 0 ? platformHw.warnings : undefined,
  };

  const suggestedAssetType = resolveSuggestedAssetType(
    platform,
    platformHw.chassisType,
    Boolean(platformHw.battery),
    platformHw.osName,
    platformHw.virtualization
  );

  return {
    hostname,
    primaryIps: baseNet.primaryIps,
    primaryMac: baseNet.primaryMac,
    serialNumber,
    manufacturer,
    model,
    suggestedAssetType,
    osOrFirmwareVersion,
    hardware,
    software,
  };
}
