export const WINDOWS_HW_SCRIPT = `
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

export const WINDOWS_SOFTWARE_SCRIPT = `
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

try {
  Get-AppxPackage -ErrorAction Stop | Select-Object -First 250 | ForEach-Object {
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
} catch {}

$qfeList = @()
try {
  $qfeList = @(Get-CimInstance Win32_QuickFixEngineering -ErrorAction Stop)
} catch {
  try {
    $qfeList = @(Get-WmiObject Win32_QuickFixEngineering -ErrorAction Stop)
  } catch { $qfeList = @() }
}
$qfeList | Sort-Object -Property InstalledOn -Descending | Select-Object -First 300 | ForEach-Object {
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
