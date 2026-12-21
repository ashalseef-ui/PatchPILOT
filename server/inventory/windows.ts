import os from 'node:os';
import type {
  AssetBatteryInfo,
  AssetDiskVolume,
  AssetDriverInfo,
  AssetGpuInfo,
  AssetHardwareDetails,
  AssetMemoryModule,
  AssetNetworkInterface,
  AssetPhysicalDisk,
} from '../../shared/types.ts';
import {
  cleanStr,
  dedupeSoftware,
  detectVirtualizationFromStrings,
  ensureArray,
  isMeaningfulHardwareStr,
  normalizeDateString,
  parseJsonSafe,
  runPowerShellPlain,
  type CollectedSoftwareItem,
  type PlatformHardwareResult,
} from './helpers.ts';

function decodeChassisType(code: number | null): string | null {
  if (code === null || !Number.isFinite(code)) return null;
  const map: Record<number, string> = {
    3: 'Desktop',
    4: 'Low Profile Desktop',
    5: 'Pizza Box',
    6: 'Mini Tower',
    7: 'Tower',
    8: 'Portable',
    9: 'Laptop',
    10: 'Notebook',
    11: 'Hand Held',
    12: 'Docking Station',
    13: 'All-in-One',
    14: 'Sub Notebook',
    15: 'Space-saving',
    17: 'Main Server Chassis',
    23: 'Rack Mount Chassis',
    24: 'Sealed-case PC',
    30: 'Tablet',
    31: 'Convertible',
    32: 'Detachable',
  };
  return map[code] || `Chassis #${code}`;
}

function decodeMemoryType(code: number | null): string {
  if (code === null || !Number.isFinite(code)) return 'RAM';
  const map: Record<number, string> = {
    20: 'DDR',
    21: 'DDR2',
    24: 'DDR3',
    26: 'DDR4',
    34: 'DDR5',
    35: 'LPDDR5',
    30: 'LPDDR4',
  };
  return map[code] || 'DRAM';
}

function decodeBatteryStatus(code: number | null): string {
  const map: Record<number, string> = {
    1: 'Discharging',
    2: 'AC Power / Charged',
    3: 'Fully Charged',
    4: 'Low',
    5: 'Critical',
    6: 'Charging',
    7: 'Charging (High)',
    8: 'Charging (Low)',
    9: 'Charging (Critical)',
  };
  return code !== null && map[code] ? map[code] : 'Present';
}

const WINDOWS_HW_SCRIPT = `
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function SafeCim($cls, $filter) {
  try {
    if ($filter) { return @(Get-CimInstance -ClassName $cls -Filter $filter -ErrorAction Stop) }
    return @(Get-CimInstance -ClassName $cls -ErrorAction Stop)
  } catch {
    try {
      if ($filter) { return @(Get-WmiObject -Class $cls -Filter $filter -ErrorAction Stop) }
      return @(Get-WmiObject -Class $cls -ErrorAction Stop)
    } catch { return @() }
  }
}

$os = SafeCim 'Win32_OperatingSystem' $null | Select-Object -First 1
$cv = Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' -ErrorAction SilentlyContinue
$cs = SafeCim 'Win32_ComputerSystem' $null | Select-Object -First 1
$csp = SafeCim 'Win32_ComputerSystemProduct' $null | Select-Object -First 1
$enc = SafeCim 'Win32_SystemEnclosure' $null | Select-Object -First 1
$bios = SafeCim 'Win32_BIOS' $null | Select-Object -First 1
$bb = SafeCim 'Win32_BaseBoard' $null | Select-Object -First 1
$cpus = SafeCim 'Win32_Processor' $null
$mem = SafeCim 'Win32_PhysicalMemory' $null
$logDisks = SafeCim 'Win32_LogicalDisk' 'DriveType=3'
$gpus = SafeCim 'Win32_VideoController' $null
$bat = SafeCim 'Win32_Battery' $null | Select-Object -First 1

$physDisks = @()
try {
  $physDisks = @(Get-PhysicalDisk -ErrorAction Stop | ForEach-Object {
    [PSCustomObject]@{
      model = [string]$_.FriendlyName
      mediaType = [string]$_.MediaType
      busType = [string]$_.BusType
      sizeGb = [math]::Round([double]$_.Size / 1GB, 2)
      serialNumber = [string]$_.SerialNumber
      healthStatus = [string]$_.HealthStatus
      firmwareVersion = [string]$_.FirmwareVersion
    }
  })
} catch {}
if ($physDisks.Count -eq 0) {
  $physDisks = @(SafeCim 'Win32_DiskDrive' $null | ForEach-Object {
    [PSCustomObject]@{
      model = [string]$_.Model
      mediaType = [string]$_.MediaType
      busType = [string]$_.InterfaceType
      sizeGb = [math]::Round([double]$_.Size / 1GB, 2)
      serialNumber = [string]$_.SerialNumber
      healthStatus = [string]$_.Status
      firmwareVersion = [string]$_.FirmwareRevision
    }
  })
}

$netInfo = @()
try {
  $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue)
  $ipConfigs = @(Get-NetIPConfiguration -ErrorAction SilentlyContinue)
  foreach ($a in $adapters) {
    $cfg = $ipConfigs | Where-Object { $_.InterfaceIndex -eq $a.ifIndex } | Select-Object -First 1
    $gw = $null
    $dns = @()
    if ($cfg) {
      if ($cfg.IPv4DefaultGateway) { $gw = [string]($cfg.IPv4DefaultGateway | Select-Object -First 1).NextHop }
      if ($cfg.DNSServer) { $dns = @($cfg.DNSServer.ServerAddresses | Where-Object { $_ } | Select-Object -First 4) }
    }
    $speedMbps = $null
    if ($a.Speed -and [double]$a.Speed -gt 0) { $speedMbps = [math]::Round([double]$a.Speed / 1000000, 0) }
    $netInfo += [PSCustomObject]@{
      name = [string]$a.Name
      description = [string]$a.InterfaceDescription
      mac = [string]$a.MacAddress
      speedMbps = $speedMbps
      status = [string]$a.Status
      gateway = $gw
      dnsServers = $dns
    }
  }
} catch {}

# 64-bit GPU VRAM lookup from registry (Win32_VideoController.AdapterRAM overflows uint32 at 4GB)
$gpuVramMap = @{}
try {
  Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0*' -ErrorAction SilentlyContinue | ForEach-Object {
    $desc = [string]$_.DriverDesc
    $qw = $_.'HardwareInformation.qwMemorySize'
    if ($desc -and $qw) {
      try { $gpuVramMap[$desc] = [math]::Round([double]$qw / 1MB, 0) } catch {}
    }
  }
} catch {}

$gpuOut = @($gpus | ForEach-Object {
  $gName = [string]$_.Name
  $vramMb = $null
  if ($gpuVramMap.ContainsKey($gName)) {
    $vramMb = $gpuVramMap[$gName]
  } elseif ($_.AdapterRAM -and [double]$_.AdapterRAM -gt 0) {
    $vramMb = [math]::Round([double]$_.AdapterRAM / 1MB, 0)
  }
  [PSCustomObject]@{
    name = $gName
    vendor = [string]$_.AdapterCompatibility
    vramMb = $vramMb
    driverVersion = [string]$_.DriverVersion
    driverDate = [string]$_.DriverDate
  }
})

$memOut = @($mem | ForEach-Object {
  [PSCustomObject]@{
    slot = [string]$(if ($_.DeviceLocator) { $_.DeviceLocator } else { $_.BankLabel })
    capacityGb = [math]::Round([double]$_.Capacity / 1GB, 2)
    speedMhz = if ($_.ConfiguredClockSpeed) { [int]$_.ConfiguredClockSpeed } elseif ($_.Speed) { [int]$_.Speed } else { $null }
    smbiosMemoryType = if ($_.SMBIOSMemoryType) { [int]$_.SMBIOSMemoryType } else { $null }
    manufacturer = [string]$_.Manufacturer
    partNumber = [string]$_.PartNumber
    serialNumber = [string]$_.SerialNumber
  }
})

$diskOut = @($logDisks | Where-Object { $_.Size -and [double]$_.Size -gt 0 } | ForEach-Object {
  $tot = [math]::Round([double]$_.Size / 1GB, 2)
  $free = [math]::Round([double]$_.FreeSpace / 1GB, 2)
  $used = [math]::Round([math]::Max(0, $tot - $free), 2)
  $pct = if ($tot -gt 0) { [math]::Round(($used / $tot) * 100, 1) } else { 0 }
  [PSCustomObject]@{
    device = [string]$_.DeviceID
    mount = [string]$_.DeviceID
    label = [string]$_.VolumeName
    filesystem = [string]$_.FileSystem
    totalGb = $tot
    usedGb = $used
    freeGb = $free
    usedPercent = $pct
  }
})

$driverOut = @()
try {
  $seenDrv = @{}
  foreach ($d in (SafeCim 'Win32_PnPSignedDriver' 'DeviceName IS NOT NULL')) {
    $dName = [string]$d.DeviceName
    $dVer = [string]$d.DriverVersion
    if (-not $dName -or (-not $dVer -and -not $d.DriverProviderName)) { continue }
    $dKey = "$($dName.ToLower())|$dVer"
    if ($seenDrv.ContainsKey($dKey)) { continue }
    $seenDrv[$dKey] = $true
    $hwId = if ($d.HardWareID -is [array]) { [string]($d.HardWareID | Select-Object -First 1) } else { [string]$d.HardWareID }
    $driverOut += [PSCustomObject]@{
      deviceName = $dName
      deviceClass = [string]$d.DeviceClass
      provider = [string]$d.DriverProviderName
      driverVersion = $dVer
      driverDate = [string]$d.DriverDate
      signer = [string]$d.Signer
      infName = [string]$d.InfName
      hardwareId = $hwId
    }
    if ($driverOut.Count -ge 250) { break }
  }
} catch {}

$cpuFirst = $cpus | Select-Object -First 1
$totalCores = ($cpus | Measure-Object -Property NumberOfCores -Sum).Sum
$totalThreads = ($cpus | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum
$ramFreeGb = if ($os -and $os.FreePhysicalMemory) { [math]::Round([double]$os.FreePhysicalMemory / 1MB, 2) } else { $null }
$ramTotalMb = if ($cs -and $cs.TotalPhysicalMemory) { [math]::Round([double]$cs.TotalPhysicalMemory / 1MB, 0) } else { $null }
$ramTotalGb = if ($cs -and $cs.TotalPhysicalMemory) { [math]::Round([double]$cs.TotalPhysicalMemory / 1GB, 2) } else { $null }

$ubr = if ($cv -and $null -ne $cv.UBR) { [string]$cv.UBR } else { $null }
$buildNum = if ($os -and $os.BuildNumber) { [string]$os.BuildNumber } elseif ($cv) { [string]$cv.CurrentBuildNumber } else { $null }
$fullBuild = if ($buildNum -and $ubr) { "$buildNum.$ubr" } else { $buildNum }
$chassisCode = if ($enc -and $enc.ChassisTypes) { [int]($enc.ChassisTypes | Select-Object -First 1) } else { $null }

$batteryOut = $null
if ($bat) {
  $batteryOut = [PSCustomObject]@{
    chargePercent = if ($null -ne $bat.EstimatedChargeRemaining) { [int]$bat.EstimatedChargeRemaining } else { $null }
    statusCode = if ($null -ne $bat.BatteryStatus) { [int]$bat.BatteryStatus } else { $null }
    designCapacityMwh = if ($bat.DesignCapacity) { [int]$bat.DesignCapacity } else { $null }
  }
}

[PSCustomObject]@{
  systemManufacturer = [string]$cs.Manufacturer
  systemModel = [string]$cs.Model
  systemFamily = [string]$cs.SystemSKUNumber
  domainOrWorkgroup = [string]$cs.Domain
  hypervisorPresent = [bool]$cs.HypervisorPresent
  chassisCode = $chassisCode
  productVendor = [string]$csp.Vendor
  productName = [string]$csp.Name
  productSerial = [string]$csp.IdentifyingNumber
  systemUuid = [string]$csp.UUID
  biosVendor = [string]$bios.Manufacturer
  biosVersion = [string]$bios.SMBIOSBIOSVersion
  biosReleaseDate = [string]$bios.ReleaseDate
  biosSerial = [string]$bios.SerialNumber
  boardManufacturer = [string]$bb.Manufacturer
  boardProduct = [string]$bb.Product
  boardSerial = [string]$bb.SerialNumber
  cpuModel = [string]$cpuFirst.Name
  cpuManufacturer = [string]$cpuFirst.Manufacturer
  cpuSocket = [string]$cpuFirst.SocketDesignation
  cpuCores = if ($totalCores) { [int]$totalCores } else { $null }
  cpuThreads = if ($totalThreads) { [int]$totalThreads } else { $null }
  cpuSpeedMhz = if ($cpuFirst.CurrentClockSpeed) { [int]$cpuFirst.CurrentClockSpeed } else { $null }
  cpuMaxClockMhz = if ($cpuFirst.MaxClockSpeed) { [int]$cpuFirst.MaxClockSpeed } else { $null }
  ramTotalMb = $ramTotalMb
  ramTotalGb = $ramTotalGb
  ramAvailableGb = $ramFreeGb
  ramModules = $memOut
  physicalDisks = $physDisks
  disks = $diskOut
  gpus = $gpuOut
  drivers = $driverOut
  battery = $batteryOut
  networkInfo = $netInfo
  osName = [string]$(if ($os.Caption) { $os.Caption } else { $cv.ProductName })
  osVersion = [string]$(if ($os.Version) { $os.Version } else { $cv.CurrentVersion })
  osBuild = $fullBuild
  osDisplayVersion = [string]$(if ($cv.DisplayVersion) { $cv.DisplayVersion } else { $cv.ReleaseId })
  osInstallDate = [string]$os.InstallDate
} | ConvertTo-Json -Compress -Depth 6
`;

const WINDOWS_SOFTWARE_SCRIPT = `
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$items = New-Object System.Collections.Generic.List[object]
$regPaths = @(
  @{ Path = 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'; Label = 'Registry (HKLM 64-bit)' },
  @{ Path = 'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'; Label = 'Registry (HKLM 32-bit)' },
  @{ Path = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'; Label = 'Registry (HKCU User)' }
)
foreach ($rp in $regPaths) {
  Get-ItemProperty -Path $rp.Path -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object {
    $szMb = $null
    if ($_.EstimatedSize -and [double]$_.EstimatedSize -gt 0) {
      $szMb = [math]::Round([double]$_.EstimatedSize / 1024, 2)
    }
    $items.Add([PSCustomObject]@{
      name = [string]$_.DisplayName
      version = [string]$_.DisplayVersion
      vendor = [string]$_.Publisher
      installPath = [string]$_.InstallLocation
      sizeMb = $szMb
      source = $rp.Label
      sourceCategory = 'Registry'
    })
  }
}

Get-AppxPackage -ErrorAction SilentlyContinue | Select-Object -First 250 | ForEach-Object {
  $items.Add([PSCustomObject]@{
    name = [string]$_.Name
    version = [string]$_.Version
    vendor = [string]$_.Publisher
    installPath = [string]$_.InstallLocation
    architecture = [string]$_.Architecture
    source = 'AppxPackage (On-Device)'
    sourceCategory = 'On-Device'
  })
}

Get-CimInstance Win32_QuickFixEngineering -ErrorAction SilentlyContinue | Sort-Object -Property InstalledOn -Descending | Select-Object -First 300 | ForEach-Object {
  $items.Add([PSCustomObject]@{
    name = "Windows Hotfix " + [string]$_.HotFixID
    version = [string]$_.HotFixID
    vendor = 'Microsoft Corporation'
    source = 'Win32_QuickFixEngineering'
    sourceCategory = 'On-Device'
  })
}

$items | ConvertTo-Json -Compress -Depth 3
`;

async function runPowerShell(script: string, timeoutMs = 20000): Promise<{ stdout: string; shell: string | null }> {
  for (const shell of ['powershell.exe', 'pwsh.exe'] as const) {
    const res = await runPowerShellPlain(shell, script, timeoutMs, 12 * 1024 * 1024);
    if (res.stdout.trim()) {
      return { stdout: res.stdout, shell };
    }
    if (res.ok) {
      return { stdout: res.stdout, shell };
    }
  }
  return { stdout: '', shell: null };
}

export interface RawWinHwPayload {
  systemManufacturer?: string;
  systemModel?: string;
  systemFamily?: string;
  domainOrWorkgroup?: string;
  hypervisorPresent?: boolean;
  chassisCode?: number | null;
  productVendor?: string;
  productName?: string;
  productSerial?: string;
  systemUuid?: string;
  biosVendor?: string;
  biosVersion?: string;
  biosReleaseDate?: string;
  biosSerial?: string;
  boardManufacturer?: string;
  boardProduct?: string;
  boardSerial?: string;
  cpuModel?: string;
  cpuManufacturer?: string;
  cpuSocket?: string;
  cpuCores?: number | null;
  cpuThreads?: number | null;
  cpuSpeedMhz?: number | null;
  cpuMaxClockMhz?: number | null;
  ramTotalMb?: number | null;
  ramTotalGb?: number | null;
  ramAvailableGb?: number | null;
  ramModules?: Array<{
    slot?: string;
    capacityGb?: number;
    speedMhz?: number | null;
    smbiosMemoryType?: number | null;
    manufacturer?: string;
    partNumber?: string;
    serialNumber?: string;
  }>;
  physicalDisks?: Array<{
    model?: string;
    mediaType?: string;
    busType?: string;
    sizeGb?: number;
    serialNumber?: string;
    healthStatus?: string;
    firmwareVersion?: string;
  }>;
  disks?: AssetDiskVolume[];
  gpus?: Array<{
    name?: string;
    vendor?: string;
    vramMb?: number | null;
    driverVersion?: string;
    driverDate?: string;
  }>;
  drivers?: Array<{
    deviceName?: string;
    deviceClass?: string;
    provider?: string;
    driverVersion?: string;
    driverDate?: string;
    signer?: string;
    infName?: string;
    hardwareId?: string;
  }>;
  battery?: {
    chargePercent?: number | null;
    statusCode?: number | null;
    designCapacityMwh?: number | null;
  } | null;
  networkInfo?: Array<{
    name?: string;
    description?: string;
    ip?: string;
    mac?: string;
    speedMbps?: number | null;
    status?: string;
    gateway?: string | null;
    dnsServers?: string[] | string;
  }>;
  osName?: string;
  osVersion?: string;
  osBuild?: string;
  osDisplayVersion?: string;
  osInstallDate?: string;
  osArchitecture?: string;
  uptimeHours?: number | null;
}

export interface RawWinSwItem {
  name?: string;
  version?: string;
  vendor?: string;
  architecture?: string;
  installPath?: string;
  sizeMb?: number | null;
  source?: string;
  sourceCategory?: string;
}

export function normalizeWindowsRawHardwarePayload(
  data: RawWinHwPayload,
  sourceLabel = 'Windows CIM / Registry',
  warnings: string[] = []
): PlatformHardwareResult {
  const sources: string[] = [sourceLabel];

  const sysMfg = cleanStr(data.systemManufacturer) || cleanStr(data.productVendor);
  const sysModel = cleanStr(data.systemModel) || cleanStr(data.productName);
  const serial =
    (isMeaningfulHardwareStr(cleanStr(data.biosSerial)) ? cleanStr(data.biosSerial) : null) ||
    (isMeaningfulHardwareStr(cleanStr(data.productSerial)) ? cleanStr(data.productSerial) : null) ||
    (isMeaningfulHardwareStr(cleanStr(data.boardSerial)) ? cleanStr(data.boardSerial) : null);

  const ramModules: AssetMemoryModule[] = ensureArray(data.ramModules)
    .filter((m) => m && Number(m.capacityGb) > 0)
    .map((m, idx) => ({
      slot: cleanStr(m.slot) || `DIMM ${idx + 1}`,
      capacityGb: Number(m.capacityGb),
      speedMhz: typeof m.speedMhz === 'number' && m.speedMhz > 0 ? m.speedMhz : null,
      memoryType: decodeMemoryType(m.smbiosMemoryType ?? null),
      manufacturer: cleanStr(m.manufacturer),
      partNumber: cleanStr(m.partNumber),
      serialNumber: cleanStr(m.serialNumber),
    }));

  const physicalDisks: AssetPhysicalDisk[] = ensureArray(data.physicalDisks)
    .filter((d) => d && (d.model || Number(d.sizeGb) > 0))
    .map((d) => ({
      model: cleanStr(d.model) || 'Disk Drive',
      mediaType: cleanStr(d.mediaType) || 'Unknown',
      busType: cleanStr(d.busType) || 'Unknown',
      sizeGb: Number(d.sizeGb || 0),
      serialNumber: cleanStr(d.serialNumber),
      healthStatus: cleanStr(d.healthStatus),
      firmwareVersion: cleanStr(d.firmwareVersion),
    }));

  const gpus: AssetGpuInfo[] = ensureArray(data.gpus)
    .filter((g) => g && g.name)
    .map((g) => ({
      name: cleanStr(g.name) || 'Display Adapter',
      vendor: cleanStr(g.vendor),
      vramMb: typeof g.vramMb === 'number' && g.vramMb > 0 ? g.vramMb : null,
      driverVersion: cleanStr(g.driverVersion),
      driverDate: normalizeDateString(g.driverDate),
    }));

  const drivers: AssetDriverInfo[] = ensureArray(data.drivers)
    .filter((d) => d && d.deviceName)
    .map((d) => ({
      deviceName: cleanStr(d.deviceName) || 'Device Driver',
      deviceClass: cleanStr(d.deviceClass),
      provider: cleanStr(d.provider),
      driverVersion: cleanStr(d.driverVersion),
      driverDate: normalizeDateString(d.driverDate),
      signer: cleanStr(d.signer),
      infName: cleanStr(d.infName),
      hardwareId: cleanStr(d.hardwareId),
    }))
    .slice(0, 250);

  const battery: AssetBatteryInfo | null = data.battery
    ? {
        chargePercent:
          typeof data.battery.chargePercent === 'number' ? data.battery.chargePercent : null,
        status: decodeBatteryStatus(data.battery.statusCode ?? null),
        designCapacityMwh: data.battery.designCapacityMwh ?? null,
      }
    : null;

  const virtualization =
    detectVirtualizationFromStrings(sysMfg, sysModel, data.biosVendor, data.biosVersion) ||
    (data.hypervisorPresent ? 'Hyper-V / Virtualized Host' : null);

  if (ramModules.length > 0) sources.push('Win32_PhysicalMemory');
  if (physicalDisks.length > 0) sources.push('PhysicalDisk / DiskDrive');
  if (gpus.length > 0) sources.push('Win32_VideoController');
  if (drivers.length > 0) sources.push('Win32_PnPSignedDriver');
  if (ensureArray(data.disks).length > 0) sources.push('Win32_LogicalDisk');
  if (ensureArray(data.networkInfo).length > 0) sources.push('NetAdapter / NetIPConfiguration');

  return {
    systemManufacturer: isMeaningfulHardwareStr(sysMfg) ? sysMfg : null,
    systemModel: isMeaningfulHardwareStr(sysModel) ? sysModel : null,
    systemFamily: isMeaningfulHardwareStr(cleanStr(data.systemFamily))
      ? cleanStr(data.systemFamily)
      : null,
    chassisType: decodeChassisType(data.chassisCode ?? null),
    domainOrWorkgroup: cleanStr(data.domainOrWorkgroup),
    serialNumber: serial,
    systemUuid: isMeaningfulHardwareStr(cleanStr(data.systemUuid))
      ? cleanStr(data.systemUuid)
      : null,
    biosVendor: cleanStr(data.biosVendor),
    biosVersion: cleanStr(data.biosVersion),
    biosReleaseDate: normalizeDateString(data.biosReleaseDate),
    boardManufacturer: isMeaningfulHardwareStr(cleanStr(data.boardManufacturer))
      ? cleanStr(data.boardManufacturer)
      : null,
    boardProduct: isMeaningfulHardwareStr(cleanStr(data.boardProduct))
      ? cleanStr(data.boardProduct)
      : null,
    boardSerial: isMeaningfulHardwareStr(cleanStr(data.boardSerial))
      ? cleanStr(data.boardSerial)
      : null,
    cpuModel: cleanStr(data.cpuModel),
    cpuManufacturer: cleanStr(data.cpuManufacturer),
    cpuSocket: cleanStr(data.cpuSocket),
    cpuCores: typeof data.cpuCores === 'number' && data.cpuCores > 0 ? data.cpuCores : null,
    cpuThreads: typeof data.cpuThreads === 'number' && data.cpuThreads > 0 ? data.cpuThreads : null,
    cpuSpeedMhz:
      typeof data.cpuSpeedMhz === 'number' && data.cpuSpeedMhz > 0 ? data.cpuSpeedMhz : null,
    cpuMaxClockMhz:
      typeof data.cpuMaxClockMhz === 'number' && data.cpuMaxClockMhz > 0
        ? data.cpuMaxClockMhz
        : null,
    ramTotalMb: typeof data.ramTotalMb === 'number' && data.ramTotalMb > 0 ? data.ramTotalMb : null,
    ramTotalGb: typeof data.ramTotalGb === 'number' && data.ramTotalGb > 0 ? data.ramTotalGb : null,
    ramAvailableGb:
      typeof data.ramAvailableGb === 'number' && data.ramAvailableGb >= 0
        ? data.ramAvailableGb
        : null,
    ramModules,
    physicalDisks,
    disks: ensureArray(data.disks).filter((d) => d && d.mount && Number(d.totalGb) > 0),
    gpus,
    drivers,
    battery,
    networkEnrichment: ensureArray(data.networkInfo).map((n) => ({
      name: cleanStr(n.name) || undefined,
      description: cleanStr(n.description) || undefined,
      mac: cleanStr(n.mac) || undefined,
      speedMbps: typeof n.speedMbps === 'number' && n.speedMbps > 0 ? n.speedMbps : null,
      status: cleanStr(n.status) || undefined,
      gateway: cleanStr(n.gateway),
      dnsServers: ensureArray(n.dnsServers).map(String).filter(Boolean),
    })),
    osName: cleanStr(data.osName) || 'Windows',
    osVersion: cleanStr(data.osVersion) || os.release(),
    osBuild: cleanStr(data.osBuild),
    osDisplayVersion: cleanStr(data.osDisplayVersion),
    osInstallDate: normalizeDateString(data.osInstallDate),
    kernelVersion: cleanStr(data.osVersion) || os.release(),
    virtualization,
    sources,
    warnings,
  };
}

export function buildRemoteWindowsAssetHardware(
  data: RawWinHwPayload,
  nowIso: string,
  collectionSourceLabel: string
): {
  hardware: AssetHardwareDetails;
  manufacturer: string | null;
  model: string | null;
  serialNumber: string | null;
  primaryMac: string | null;
  osOrFirmwareVersion: string;
} {
  const hw = normalizeWindowsRawHardwarePayload(data, collectionSourceLabel);
  const netIfaces: AssetNetworkInterface[] = ensureArray(data.networkInfo)
    .filter((n) => n && (n.name || n.mac || n.ip))
    .map((n) => ({
      name: cleanStr(n.name) || cleanStr(n.description) || 'Adapter',
      description: cleanStr(n.description) || undefined,
      ip: cleanStr(n.ip) || '',
      mac: cleanStr(n.mac) || '00:00:00:00:00:00',
      family: 'IPv4',
      internal: false,
      speedMbps: typeof n.speedMbps === 'number' && n.speedMbps > 0 ? n.speedMbps : null,
      status: cleanStr(n.status) || undefined,
      gateway: cleanStr(n.gateway),
      dnsServers: ensureArray(n.dnsServers).map(String).filter(Boolean),
    }));

  const primaryMac =
    netIfaces.find((n) => n.mac && n.mac !== '00:00:00:00:00:00')?.mac || null;

  const osBuildSuffix = hw.osBuild ? ` (Build ${hw.osBuild})` : '';
  const osDisplaySuffix =
    hw.osDisplayVersion && !hw.osName.includes(hw.osDisplayVersion)
      ? ` ${hw.osDisplayVersion}`
      : '';
  const osOrFirmwareVersion = `${hw.osName}${osDisplaySuffix}${osBuildSuffix}`;

  const hardware: AssetHardwareDetails = {
    systemManufacturer: hw.systemManufacturer,
    systemModel: hw.systemModel,
    systemFamily: hw.systemFamily,
    chassisType: hw.chassisType,
    domainOrWorkgroup: hw.domainOrWorkgroup,
    cpuModel: hw.cpuModel || 'x64 Processor',
    cpuManufacturer: hw.cpuManufacturer,
    cpuSocket: hw.cpuSocket,
    cpuCores: hw.cpuCores || 1,
    cpuThreads: hw.cpuThreads || hw.cpuCores || 1,
    cpuSpeedMhz: hw.cpuSpeedMhz || 0,
    cpuMaxClockMhz: hw.cpuMaxClockMhz,
    architecture: cleanStr(data.osArchitecture) || 'x64',
    ramTotalMb: hw.ramTotalMb || 0,
    ramTotalGb: hw.ramTotalGb || 0,
    ramAvailableGb: hw.ramAvailableGb,
    ramModules: hw.ramModules,
    physicalDisks: hw.physicalDisks,
    disks: hw.disks,
    gpus: hw.gpus,
    drivers: hw.drivers ?? [],
    battery: hw.battery,
    networkInterfaces: netIfaces,
    biosVendor: hw.biosVendor,
    biosVersion: hw.biosVersion,
    biosReleaseDate: hw.biosReleaseDate,
    boardManufacturer: hw.boardManufacturer,
    boardProduct: hw.boardProduct,
    boardSerial: hw.boardSerial,
    systemUuid: hw.systemUuid,
    osName: hw.osName,
    osVersion: hw.osVersion,
    osBuild: hw.osBuild,
    osDisplayVersion: hw.osDisplayVersion,
    osInstallDate: hw.osInstallDate,
    kernelVersion: hw.kernelVersion,
    uptimeHours:
      typeof data.uptimeHours === 'number' && Number.isFinite(data.uptimeHours)
        ? data.uptimeHours
        : 0,
    platform: 'win32',
    virtualization: hw.virtualization,
    collectedAt: nowIso,
    collectionSources: hw.sources,
  };

  return {
    hardware,
    manufacturer: hw.systemManufacturer || hw.boardManufacturer,
    model: hw.systemModel || hw.boardProduct,
    serialNumber: hw.serialNumber,
    primaryMac,
    osOrFirmwareVersion,
  };
}

export function normalizeWindowsSoftwareItems(
  parsed: RawWinSwItem[] | RawWinSwItem | null | undefined,
  defaultSource = 'Windows Registry'
): CollectedSoftwareItem[] {
  const rawItems: CollectedSoftwareItem[] = ensureArray(parsed)
    .filter((x) => x && x.name)
    .map((x) => ({
      name: String(x.name).trim(),
      version: String(x.version || 'Unknown').trim(),
      vendor: String(x.vendor || 'Unknown Publisher').trim(),
      architecture: cleanStr(x.architecture) || undefined,
      installPath: cleanStr(x.installPath) || undefined,
      sizeMb: typeof x.sizeMb === 'number' && x.sizeMb > 0 ? x.sizeMb : undefined,
      source: String(x.source || defaultSource),
      sourceCategory: x.sourceCategory === 'On-Device' ? 'On-Device' : 'Registry',
    }));
  return dedupeSoftware(rawItems, 2000);
}

export async function collectWindowsHardware(): Promise<PlatformHardwareResult> {
  const warnings: string[] = [];
  const { stdout, shell } = await runPowerShell(WINDOWS_HW_SCRIPT, 25000);
  const data = parseJsonSafe<RawWinHwPayload>(stdout);

  if (!data) {
    warnings.push(
      shell
        ? 'Windows CIM/PowerShell query returned unreadable output; only Node os.* fallback details are available.'
        : 'PowerShell was not accessible to read Windows CIM/WMI hardware details.'
    );
    return {
      systemManufacturer: null,
      systemModel: null,
      systemFamily: null,
      chassisType: null,
      domainOrWorkgroup: null,
      serialNumber: null,
      systemUuid: null,
      biosVendor: null,
      biosVersion: null,
      biosReleaseDate: null,
      boardManufacturer: null,
      boardProduct: null,
      boardSerial: null,
      cpuModel: null,
      cpuManufacturer: null,
      cpuSocket: null,
      cpuCores: null,
      cpuThreads: null,
      cpuSpeedMhz: null,
      cpuMaxClockMhz: null,
      ramTotalMb: null,
      ramTotalGb: null,
      ramAvailableGb: null,
      ramModules: [],
      physicalDisks: [],
      disks: [],
      gpus: [],
      drivers: [],
      battery: null,
      networkEnrichment: [],
      osName: 'Windows',
      osVersion: os.release(),
      osBuild: null,
      osDisplayVersion: null,
      osInstallDate: null,
      kernelVersion: os.release(),
      virtualization: null,
      sources: ['Node os.* fallback'],
      warnings,
    };
  }

  return normalizeWindowsRawHardwarePayload(data, `Windows CIM / Registry (${shell})`, warnings);
}

export async function collectWindowsSoftware(): Promise<{
  items: CollectedSoftwareItem[];
  sources: string[];
}> {
  const { stdout } = await runPowerShell(WINDOWS_SOFTWARE_SCRIPT, 25000);
  const parsed = parseJsonSafe<RawWinSwItem[]>(stdout);
  const items = normalizeWindowsSoftwareItems(parsed);
  const sources: string[] = [];
  if (items.some((i) => i.sourceCategory === 'Registry')) {
    sources.push('Windows Registry (HKLM 64/32 + HKCU)');
  }
  if (items.some((i) => i.source.includes('AppxPackage'))) sources.push('AppxPackage');
  if (items.some((i) => i.source.includes('QuickFix'))) sources.push('Win32_QuickFixEngineering');
  return { items, sources };
}
