import os from 'node:os';
import { getProtocolDefinition } from '../../shared/credentials.ts';
import type { Asset, AssetHardwareDetails } from '../../shared/types/index.ts';
import { probeTcpPort } from '../adapters/probes.ts';
import type { DiscoveryResult } from '../adapters/types.ts';
import {
  type CollectedSoftwareItem,
  cleanStr,
  parseJsonSafe,
  runPowerShellWithFallback,
} from '../inventory/helpers.ts';
import {
  type RawWinHwPayload,
  type RawWinSwItem,
  buildRemoteWindowsAssetHardware,
  normalizeWindowsSoftwareItems,
} from '../inventory/windows.ts';
import {
  buildWinRmConnectionConfig,
  buildWinRmShortErrPs,
  buildWinRmTlsOptionsPs,
  extractPrimaryTargetHost,
  formatFriendlyWindowsScanError,
  isSafeRemoteHost,
  isWindowsAuthFailureError,
  type RemoteScanOutcome,
  type VaultedCredentialContext,
  WINRM_PS_CONFIG_PRELUDE,
} from './context.ts';
import {
  probeTlsHandshake,
  runHttpApiOrBmcScan,
  runSnmpInventoryScan,
  runSshInventoryScan,
} from './networkProbes.ts';

export interface RawRemoteWindowsPayload {
  ok?: boolean;
  transport?: string | null;
  os?: string | null;
  hostname?: string | null;
  hardware?: RawWinHwPayload | null;
  software?: RawWinSwItem[];
  error?: string | null;
}

export function normalizeRemoteWindowsCollectorPayload(
  parsed: RawRemoteWindowsPayload,
  nowIso: string,
  sourceLabel: string
): {
  osOrFirmwareVersion?: string;
  hostname?: string;
  manufacturer?: string;
  model?: string;
  serialNumber?: string;
  primaryMac?: string;
  hardware?: AssetHardwareDetails;
  software: CollectedSoftwareItem[];
} {
  const software = normalizeWindowsSoftwareItems(parsed.software || [], sourceLabel);
  if (parsed.hardware && typeof parsed.hardware === 'object') {
    const built = buildRemoteWindowsAssetHardware(parsed.hardware, nowIso, sourceLabel);
    return {
      osOrFirmwareVersion: built.osOrFirmwareVersion || cleanStr(parsed.os) || undefined,
      hostname: cleanStr(parsed.hostname) || undefined,
      manufacturer: built.manufacturer || undefined,
      model: built.model || undefined,
      serialNumber: built.serialNumber || undefined,
      primaryMac: built.primaryMac || undefined,
      hardware: built.hardware,
      software,
    };
  }
  return {
    osOrFirmwareVersion: cleanStr(parsed.os) || undefined,
    hostname: cleanStr(parsed.hostname) || undefined,
    software,
  };
}

export function isWindowsAssetForAgentlessScan(asset: Asset): boolean {
  return (
    asset.assetType === 'Windows Desktop' ||
    asset.assetType === 'Windows Laptop' ||
    asset.assetType === 'Windows Server' ||
    asset.assetType === 'Virtual Machine' ||
    asset.connectionMethod === 'AD / WinRM' ||
    asset.connectionMethod === 'WMI / CIM'
  );
}

async function runWinRmOrWmiScan(
  host: string,
  port: number,
  ctx: VaultedCredentialContext | null,
  fallbackIp?: string,
  signal?: AbortSignal
): Promise<RemoteScanOutcome> {
  const now = new Date().toISOString();
  const cred = ctx?.cred ?? null;
  const winRmCfg = buildWinRmConnectionConfig({
    host,
    explicitPort: port,
    fallbackIp,
    ctx,
  });

  if (os.platform() === 'win32') {
    const stdinPayload = JSON.stringify(winRmCfg);

    const psScript = (
      WINRM_PS_CONFIG_PRELUDE +
      String.raw`
function Collect-Win($s,$targetName){
  $ErrorActionPreference='SilentlyContinue'
  function Q($c,$f){
    try{
      if($s){if($f){return @(Get-CimInstance -CimSession $s -ClassName $c -Filter $f -ErrorAction Stop)};return @(Get-CimInstance -CimSession $s -ClassName $c -ErrorAction Stop)}
      if($f){return @(Get-CimInstance -ClassName $c -Filter $f -ErrorAction Stop)};return @(Get-CimInstance -ClassName $c -ErrorAction Stop)
    }catch{
      if(-not $s){try{if($f){return @(Get-WmiObject -Class $c -Filter $f -ErrorAction Stop)};return @(Get-WmiObject -Class $c -ErrorAction Stop)}catch{}}
      return @()
    }
  }
  $os=Q 'Win32_OperatingSystem' $null|Select-Object -First 1
  if(-not $os){return $null}
  $cs=Q 'Win32_ComputerSystem' $null|Select-Object -First 1
  $csp=Q 'Win32_ComputerSystemProduct' $null|Select-Object -First 1
  $enc=Q 'Win32_SystemEnclosure' $null|Select-Object -First 1
  $bios=Q 'Win32_BIOS' $null|Select-Object -First 1
  $bb=Q 'Win32_BaseBoard' $null|Select-Object -First 1
  $cpus=Q 'Win32_Processor' $null
  $mem=Q 'Win32_PhysicalMemory' $null
  $bat=Q 'Win32_Battery' $null|Select-Object -First 1
  $cv=if(-not $s){
    Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
  }else{
    $cvObj=@{}
    $cvKey='SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    foreach($sv in @('CurrentBuildNumber','DisplayVersion','ReleaseId','ProductName','CurrentVersion')){
      try{$r=Invoke-CimMethod -CimSession $s -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$cvKey;sValueName=$sv} -ErrorAction SilentlyContinue;if($r -and $r.sValue){$cvObj[$sv]=[string]$r.sValue}}catch{}
    }
    try{$ur=Invoke-CimMethod -CimSession $s -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetDWORDValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$cvKey;sValueName='UBR'} -ErrorAction SilentlyContinue;if($ur -and $null -ne $ur.uValue){$cvObj['UBR']=[string]$ur.uValue}}catch{}
    if($cvObj.Count -gt 0){[PSCustomObject]$cvObj}else{$null}
  }
  $pd=@(Q 'Win32_DiskDrive' $null|ForEach-Object{[PSCustomObject]@{model=[string]$_.Model;mediaType=[string]$_.MediaType;busType=[string]$_.InterfaceType;sizeGb=[math]::Round([double]$_.Size/1GB,2);serialNumber=[string]$_.SerialNumber;healthStatus=[string]$_.Status;firmwareVersion=[string]$_.FirmwareRevision}})
  $ld=@(Q 'Win32_LogicalDisk' 'DriveType=3'|Where-Object{$_.Size -and [double]$_.Size -gt 0}|ForEach-Object{$t=[math]::Round([double]$_.Size/1GB,2);$fr=[math]::Round([double]$_.FreeSpace/1GB,2);$us=[math]::Round([math]::Max(0,$t-$fr),2);[PSCustomObject]@{device=[string]$_.DeviceID;mount=[string]$_.DeviceID;label=[string]$_.VolumeName;filesystem=[string]$_.FileSystem;totalGb=$t;usedGb=$us;freeGb=$fr;usedPercent=if($t -gt 0){[math]::Round(($us/$t)*100,1)}else{0}}})
  $gpus=@(Q 'Win32_VideoController' $null|ForEach-Object{[PSCustomObject]@{name=[string]$_.Name;vendor=[string]$_.AdapterCompatibility;vramMb=if($_.AdapterRAM -and [double]$_.AdapterRAM -gt 0){[math]::Round([double]$_.AdapterRAM/1MB,0)}else{$null};driverVersion=[string]$_.DriverVersion;driverDate=[string]$_.DriverDate}})
  $mems=@($mem|ForEach-Object{[PSCustomObject]@{slot=[string]$(if($_.DeviceLocator){$_.DeviceLocator}else{$_.BankLabel});capacityGb=[math]::Round([double]$_.Capacity/1GB,2);speedMhz=if($_.ConfiguredClockSpeed){[int]$_.ConfiguredClockSpeed}elseif($_.Speed){[int]$_.Speed}else{$null};smbiosMemoryType=if($_.SMBIOSMemoryType){[int]$_.SMBIOSMemoryType}else{$null};manufacturer=[string]$_.Manufacturer;partNumber=[string]$_.PartNumber;serialNumber=[string]$_.SerialNumber}})
  $nics=@(Q 'Win32_NetworkAdapterConfiguration' 'IPEnabled=TRUE'|ForEach-Object{$ip=@($_.IPAddress|Where-Object{$_ -and $_ -notmatch ':'})|Select-Object -First 1;$gw=if($_.DefaultIPGateway){[string]($_.DefaultIPGateway|Select-Object -First 1)}else{$null};$dns=if($_.DNSServerSearchOrder){@($_.DNSServerSearchOrder|Where-Object{$_}|Select-Object -First 4)}else{@()};[PSCustomObject]@{name=[string]$_.Description;description=[string]$_.Description;ip=[string]$ip;mac=[string]$_.MACAddress;status='Up';gateway=$gw;dnsServers=$dns}})
  $drvs=@();$sd=@{}
  foreach($d in (Q 'Win32_PnPSignedDriver' 'DeviceName IS NOT NULL')){
    $dn=[string]$d.DeviceName;$dv=[string]$d.DriverVersion
    if(-not $dn -or (-not $dv -and -not $d.DriverProviderName)){continue}
    $dk="$($dn.ToLower())|$dv";if($sd.ContainsKey($dk)){continue};$sd[$dk]=$true
    $hw=if($d.HardWareID -is [array]){[string]($d.HardWareID|Select-Object -First 1)}else{[string]$d.HardWareID}
    $drvs+=[PSCustomObject]@{deviceName=$dn;deviceClass=[string]$d.DeviceClass;provider=[string]$d.DriverProviderName;driverVersion=$dv;driverDate=[string]$d.DriverDate;signer=[string]$d.Signer;infName=[string]$d.InfName;hardwareId=$hw}
    if($drvs.Count -ge 1000){break}
  }
  $c1=$cpus|Select-Object -First 1
  $tc=($cpus|Measure-Object -Property NumberOfCores -Sum).Sum
  $tt=($cpus|Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum
  $bn=if($os.BuildNumber){[string]$os.BuildNumber}elseif($cv){[string]$cv.CurrentBuildNumber}else{$null}
  $ubr=if($cv -and $null -ne $cv.UBR){[string]$cv.UBR}else{$null}
  $fb=if($bn -and $ubr){"$bn.$ubr"}else{$bn}
  $cc=if($enc -and $enc.ChassisTypes){[int]($enc.ChassisTypes|Select-Object -First 1)}else{$null}
  $bo=if($bat){[PSCustomObject]@{chargePercent=if($null -ne $bat.EstimatedChargeRemaining){[int]$bat.EstimatedChargeRemaining}else{$null};statusCode=if($null -ne $bat.BatteryStatus){[int]$bat.BatteryStatus}else{$null};designCapacityMwh=if($bat.DesignCapacity){[int]$bat.DesignCapacity}else{$null}}}else{$null}
  $sw=New-Object System.Collections.Generic.List[object]
  $seenSw=@{}
  function Add-Sw($nm,$ver,$vnd,$ipth,$sz,$src,$cat){
    $n=([string]$nm).Trim();if(-not $n){return}
    $v=([string]$ver).Trim();if(-not $v){$v='Unknown'}
    $key="$($n.ToLower())|$($v.ToLower())|$cat"
    if($seenSw.ContainsKey($key)){return};$seenSw[$key]=$true
    $sw.Add([PSCustomObject]@{name=$n;version=$v;vendor=[string]$vnd;installPath=[string]$ipth;sizeMb=$sz;source=$src;sourceCategory=$cat})
  }
  if(-not $s){
    foreach($rp in @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','Registry::HKEY_USERS\*\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','Registry::HKEY_USERS\*\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')){
      Get-ItemProperty -Path $rp -ErrorAction SilentlyContinue|Where-Object{$_.DisplayName}|ForEach-Object{
        $sz=if($_.EstimatedSize -and [double]$_.EstimatedSize -gt 0){[math]::Round([double]$_.EstimatedSize/1024,2)}else{$null}
        $src=if($rp -like 'HKCU:*' -or $rp -like '*HKEY_USERS*'){'User Registry (HKCU/HKU)'}else{'Remote Registry'}
        Add-Sw $_.DisplayName $_.DisplayVersion $_.Publisher $_.InstallLocation $sz $src 'Registry'
      }
    }
    try{
      Get-AppxPackage -AllUsers -ErrorAction Stop|Where-Object{$_.Name -and -not $_.IsFramework}|Select-Object -First 400|ForEach-Object{
        Add-Sw $_.Name $_.Version $_.Publisher $_.InstallLocation $null 'Microsoft Store / Appx' 'On-Device'
      }
    }catch{
      try{
        Get-AppxPackage -ErrorAction Stop|Where-Object{$_.Name -and -not $_.IsFramework}|Select-Object -First 400|ForEach-Object{
          Add-Sw $_.Name $_.Version $_.Publisher $_.InstallLocation $null 'Microsoft Store / Appx' 'On-Device'
        }
      }catch{}
    }
    try{
      $wg=Get-Command winget.exe -ErrorAction SilentlyContinue
      if($wg){
        $wgOut=@(& $wg.Source list --accept-source-agreements --disable-interactivity 2>$null)
        $wgStart=-1
        for($wi=0;$wi -lt $wgOut.Count;$wi++){
          $cl=(($wgOut[$wi] -replace '\x1b\[[0-9;?]*[ -/]*[@-~]','') -replace '^.*\r','').Trim()
          if($cl -match '^-{5,}'){$wgStart=$wi+1;break}
        }
        if($wgStart -ge 0){
          for($wi=$wgStart;$wi -lt $wgOut.Count;$wi++){
            $ln=(($wgOut[$wi] -replace '\x1b\[[0-9;?]*[ -/]*[@-~]','') -replace '^.*\r','').Trim()
            if(-not $ln -or $ln.Length -lt 10){continue}
            if($ln -match '^\d+\s+(upgrades?|installed)\b|^\d+\s+package\(s\)|^[-\\|/]+$'){continue}
            $cols=$ln -split '\s{2,}'
            if($cols.Count -ge 3){
              Add-Sw $cols[0] $cols[2] '' '' $null 'WinGet Package List' 'Package Manager'
            }
          }
        }
      }
    }catch{}
  }else{
    $regOk=$false
    $tHost=[string]$(if($targetName){$targetName}else{$s.ComputerName})
    try{
      $rk=[Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine',$tHost)
      foreach($sp in @('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')){
        $sk=$rk.OpenSubKey($sp);if(-not $sk){continue}
        foreach($n in $sk.GetSubKeyNames()){
          $item=$sk.OpenSubKey($n);if(-not $item){continue}
          $dn=[string]$item.GetValue('DisplayName');if($dn){
            $es=$item.GetValue('EstimatedSize')
            $sz=if($es -and [double]$es -gt 0){[math]::Round([double]$es/1024,2)}else{$null}
            Add-Sw $dn $item.GetValue('DisplayVersion') $item.GetValue('Publisher') $item.GetValue('InstallLocation') $sz 'Remote Registry' 'Registry'
            $regOk=$true
          }
          $item.Close()
        }
        $sk.Close()
      }
      $rk.Close()
    }catch{}
    try{
      $rku=[Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('Users',$tHost)
      foreach($sid in $rku.GetSubKeyNames()){
        if($sid -notmatch '^S-1-5-21-'){continue}
        foreach($sp in @("$sid\Software\Microsoft\Windows\CurrentVersion\Uninstall","$sid\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")){
          $sk=$rku.OpenSubKey($sp);if(-not $sk){continue}
          foreach($n in $sk.GetSubKeyNames()){
            $item=$sk.OpenSubKey($n);if(-not $item){continue}
            $dn=[string]$item.GetValue('DisplayName');if($dn){
              $es=$item.GetValue('EstimatedSize')
              $sz=if($es -and [double]$es -gt 0){[math]::Round([double]$es/1024,2)}else{$null}
              Add-Sw $dn $item.GetValue('DisplayVersion') $item.GetValue('Publisher') $item.GetValue('InstallLocation') $sz 'Remote User Registry (HKU)' 'Registry'
              $regOk=$true
            }
            $item.Close()
          }
          $sk.Close()
        }
      }
      $rku.Close()
    }catch{}
    if(-not $regOk){
      foreach($sp in @('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')){
        try{
          $en=Invoke-CimMethod -CimSession $s -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'EnumKey' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$sp} -ErrorAction Stop
          foreach($n in ($en.sNames|Select-Object -First 600)){
            $kp="$sp\$n"
            $dr=Invoke-CimMethod -CimSession $s -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='DisplayName'} -ErrorAction SilentlyContinue
            if(-not $dr.sValue){continue}
            $vr=Invoke-CimMethod -CimSession $s -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='DisplayVersion'} -ErrorAction SilentlyContinue
            $pr=Invoke-CimMethod -CimSession $s -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='Publisher'} -ErrorAction SilentlyContinue
            Add-Sw $dr.sValue $vr.sValue $pr.sValue '' $null 'CIM StdRegProv' 'Registry'
          }
        }catch{}
      }
    }
  }
  foreach($q in (Q 'Win32_QuickFixEngineering' $null|Where-Object{$_.HotFixID}|Select-Object -First 600)){
    Add-Sw ('Windows Hotfix '+[string]$q.HotFixID) ([string]$q.HotFixID) 'Microsoft Corporation' '' $null 'Win32_QuickFixEngineering' 'On-Device'
  }
  $hw=[PSCustomObject]@{
    systemManufacturer=[string]$cs.Manufacturer;systemModel=[string]$cs.Model;systemFamily=[string]$cs.SystemSKUNumber;domainOrWorkgroup=[string]$cs.Domain;
    hypervisorPresent=[bool]$cs.HypervisorPresent;chassisCode=$cc;productVendor=[string]$csp.Vendor;productName=[string]$csp.Name;productSerial=[string]$csp.IdentifyingNumber;
    systemUuid=[string]$csp.UUID;biosVendor=[string]$bios.Manufacturer;biosVersion=[string]$bios.SMBIOSBIOSVersion;biosReleaseDate=[string]$bios.ReleaseDate;biosSerial=[string]$bios.SerialNumber;
    boardManufacturer=[string]$bb.Manufacturer;boardProduct=[string]$bb.Product;boardSerial=[string]$bb.SerialNumber;
    cpuModel=[string]$c1.Name;cpuManufacturer=[string]$c1.Manufacturer;cpuSocket=[string]$c1.SocketDesignation;
    cpuCores=if($tc){[int]$tc}else{$null};cpuThreads=if($tt){[int]$tt}else{$null};cpuSpeedMhz=if($c1.CurrentClockSpeed){[int]$c1.CurrentClockSpeed}else{$null};cpuMaxClockMhz=if($c1.MaxClockSpeed){[int]$c1.MaxClockSpeed}else{$null};
    ramTotalMb=if($cs -and $cs.TotalPhysicalMemory){[math]::Round([double]$cs.TotalPhysicalMemory/1MB,0)}else{$null};
    ramTotalGb=if($cs -and $cs.TotalPhysicalMemory){[math]::Round([double]$cs.TotalPhysicalMemory/1GB,2)}else{$null};
    ramAvailableGb=if($os.FreePhysicalMemory){[math]::Round([double]$os.FreePhysicalMemory/1MB,2)}else{$null};
    ramModules=$mems;physicalDisks=$pd;disks=$ld;gpus=$gpus;drivers=$drvs;battery=$bo;networkInfo=$nics;
    osName=[string]$(if($os.Caption){$os.Caption}elseif($cv){$cv.ProductName}else{'Windows'});
    osVersion=[string]$(if($os.Version){$os.Version}elseif($cv){$cv.CurrentVersion}else{''});
    osBuild=$fb;osDisplayVersion=[string]$(if($cv -and $cv.DisplayVersion){$cv.DisplayVersion}elseif($cv){$cv.ReleaseId}else{''});
    osInstallDate=[string]$os.InstallDate;osArchitecture=[string]$os.OSArchitecture
  }
  [PSCustomObject]@{os="$($os.Caption) ($($os.Version))";hostname=[string]$cs.Name;hardware=$hw;software=$sw.ToArray()}
}
` +
      buildWinRmShortErrPs(180) +
      `
` +
      buildWinRmTlsOptionsPs(60000) +
      String.raw`
$cimWsManOpt=New-CimSessionOption -Protocol Wsman
$cimWsManOpt.Timeout=New-TimeSpan -Seconds 20
$cimWsManOptSsl=New-CimSessionOption -UseSsl
$cimWsManOptSsl.Timeout=New-TimeSpan -Seconds 20
$cimWsManOptSslFallback=New-CimSessionOption -UseSsl -SkipCACheck -SkipCNCheck -SkipRevocationCheck
$cimWsManOptSslFallback.Timeout=New-TimeSpan -Seconds 20
$cimDcomOpt=New-CimSessionOption -Protocol Dcom
$errs=@()
foreach($t in $targets){
  $wsManDown=$false
  $isIp=$t -match '^(\d{1,3}\.){3}\d{1,3}$'
  $authList=if($isIp){@('Negotiate','Default')}elseif($auth -eq 'Kerberos'){@('Kerberos','Default')}elseif($auth -eq 'Negotiate'){@('Negotiate','Default')}else{@('Kerberos','Negotiate','Default')}
  foreach($am in $authList){
    if($am -eq 'Kerberos' -and $isIp){continue}
    try{
      $ia=@{ComputerName=$t;Port=$tPort;Authentication=$am;SessionOption=$winrmSessOpt;ScriptBlock=(Get-Command Collect-Win).ScriptBlock}
      if($cred){$ia['Credential']=$cred}
      if($ssl){$ia['UseSSL']=$true}
      $r=$null
      try{
        $r=Invoke-Command @ia
      }catch{
        $sm0=Short-Err $_.Exception.Message
        if($ssl -and ($sm0 -match $winrmCertErrRx)){
          $ia['SessionOption']=$winrmSessOptTlsFallback
          $r=Invoke-Command @ia
        }else{throw}
      }
      if($r -and $r.hardware){
        [PSCustomObject]@{ok=$true;transport='WinRM';os=[string]$r.os;hostname=[string]$r.hostname;hardware=$r.hardware;software=$r.software;error=$null}|ConvertTo-Json -Depth 6 -Compress
        exit 0
      }
      $errs+="WinRM/$am($t): empty result"
    }catch{
      $sm=Short-Err $_.Exception.Message
      $errs+="WinRM/$am($t): $sm"
      if($sm -match 'cannot connect to the destination|WinRM service|connection.*refused|timed out'){
        $wsManDown=$true
        break
      }
    }
  }
  $protos=if($wsManDown){@('Dcom')}else{@('WSMan','Dcom')}
  foreach($proto in $protos){
    $cim=$null
    try{
      $ca=@{ComputerName=$t;ErrorAction='Stop'}
      if($cred){$ca['Credential']=$cred}
      if($proto -eq 'Dcom'){
        $ca['SessionOption']=$cimDcomOpt
        $cim=New-CimSession @ca
      }else{
        $ca['Port']=$tPort
        $ca['SessionOption']=if($ssl){$cimWsManOptSsl}else{$cimWsManOpt}
        try{
          $cim=New-CimSession @ca
        }catch{
          $cm0=Short-Err $_.Exception.Message
          if($ssl -and ($cm0 -match $winrmCertErrRx)){
            $ca['SessionOption']=$cimWsManOptSslFallback
            $cim=New-CimSession @ca
          }else{throw}
        }
      }
      $r=Collect-Win $cim $t
      if($r -and $r.hardware){
        $tr=if($proto -eq 'Dcom'){'WMI / CIM (DCOM)'}else{'CIM / WSMan'}
        [PSCustomObject]@{ok=$true;transport=$tr;os=[string]$r.os;hostname=[string]$r.hostname;hardware=$r.hardware;software=$r.software;error=$null}|ConvertTo-Json -Depth 6 -Compress
        exit 0
      }
      $errs+="CIM/$proto($t): no Win32_OperatingSystem data"
    }catch{$errs+="CIM/$proto($t): $(Short-Err $_.Exception.Message)"}finally{if($cim){try{Remove-CimSession -CimSession $cim -ErrorAction SilentlyContinue}catch{}}}
  }
}
[PSCustomObject]@{ok=$false;transport=$null;os=$null;hostname=$null;hardware=$null;software=@();error=($errs -join ' | ')}|ConvertTo-Json -Depth 3 -Compress
`
    ).trim();

    const psRes = await runPowerShellWithFallback(psScript, {
      timeoutMs: 90_000,
      maxBuffer: 24 * 1024 * 1024,
      stdinPayload,
      signal,
    });
    const parsed = parseJsonSafe<RawRemoteWindowsPayload>(psRes.stdout);

    if (parsed?.ok) {
      const transportLabel = parsed.transport || (cred ? cred.protocol : 'Windows Integrated Auth (WinRM/CIM)');
      const normalized = normalizeRemoteWindowsCollectorPayload(parsed, now, transportLabel);
      const drvCount = normalized.hardware?.drivers?.length ?? 0;
      const kbCount = normalized.software.filter((s) => s.source === 'Win32_QuickFixEngineering').length;
      return {
        result: {
          reachable: true,
          adapterName: cred ? `Credentialed ${transportLabel}` : transportLabel,
          osOrFirmwareVersion: normalized.osOrFirmwareVersion,
          timestamp: now,
        },
        credentialUsed: Boolean(cred),
        credentialRefId: cred?.id,
        credentialName: cred?.name,
        credentialVerified: cred ? true : undefined,
        credentialDetail: `${transportLabel} authenticated on ${host} (${normalized.software.length} apps/KBs, ${kbCount} KBs, ${drvCount} drivers)`,
        collectedOsVersion: normalized.osOrFirmwareVersion,
        collectedHostname: normalized.hostname,
        collectedManufacturer: normalized.manufacturer,
        collectedModel: normalized.model,
        collectedSerial: normalized.serialNumber,
        collectedPrimaryMac: normalized.primaryMac,
        collectedHardware: normalized.hardware,
        collectedSoftware: normalized.software,
      };
    }

    const errMsg =
      parsed?.error ||
      psRes.stderr.trim() ||
      psRes.errorMessage ||
      'Windows remote WinRM/CIM execution failed';
    const friendlyErr = formatFriendlyWindowsScanError(errMsg, {
      host,
      hasCredentials: Boolean(cred),
      port: winRmCfg.port,
      purpose: 'inventory',
    });
    const isAuthErr = isWindowsAuthFailureError(errMsg);
    return {
      result: {
        reachable: false,
        adapterName: cred ? `Credentialed ${cred.protocol}` : 'Windows WinRM / CIM',
        error: friendlyErr,
        timestamp: now,
      },
      credentialUsed: Boolean(cred),
      credentialRefId: cred?.id,
      credentialName: cred?.name,
      credentialVerified: cred ? (isAuthErr ? false : undefined) : undefined,
      credentialDetail: friendlyErr.slice(0, 240),
    };
  }

  if (!cred) {
    return {
      result: {
        reachable: false,
        adapterName: 'Windows WinRM / CIM',
        error: 'Remote WinRM/CIM scan without endpoint agent requires running SeefPatchPulse on a domain-joined Windows host or assigning an On-Prem Connector.',
        timestamp: now,
      },
      credentialUsed: false,
    };
  }

  const tcp = await probeTcpPort(host, port, 2500);
  if (!tcp.reachable) {
    return {
      result: {
        reachable: false,
        adapterName: `${cred.protocol} Probe`,
        error: tcp.error,
        timestamp: now,
      },
      credentialUsed: true,
      credentialRefId: cred.id,
      credentialName: cred.name,
      credentialVerified: undefined,
      credentialDetail: tcp.error || `TCP/${port} unreachable`,
    };
  }

  if (cred.useTls || port === 5986) {
    const tlsRes = await probeTlsHandshake(host, port, 3000);
    if (!tlsRes.ok) {
      return {
        result: {
          reachable: false,
          adapterName: `${cred.protocol} TLS Probe`,
          error: tlsRes.error,
          timestamp: now,
        },
        credentialUsed: true,
        credentialRefId: cred.id,
        credentialName: cred.name,
        credentialVerified: undefined,
        credentialDetail: tlsRes.error || `TLS/${port} failed`,
      };
    }
  }

  return {
    result: {
      reachable: true,
      adapterName: `${cred.protocol} (Transport Verified)`,
      timestamp: now,
    },
    credentialUsed: true,
    credentialRefId: cred.id,
    credentialName: cred.name,
    credentialVerified: true,
    credentialDetail: `${cred.useTls || port === 5986 ? 'TLS' : 'TCP'}/${port} reachable (${tcp.latencyMs}ms); vaulted ${cred.protocol} ready for Windows connector`,
  };
}

export async function discoverRemoteAssetWithCredential(
  asset: Asset,
  ctx: VaultedCredentialContext | null,
  fallbackDiscover: (asset: Asset) => Promise<DiscoveryResult>,
  signal?: AbortSignal
): Promise<RemoteScanOutcome> {
  const now = new Date().toISOString();
  if (signal?.aborted) {
    return {
      result: {
        reachable: false,
        adapterName: ctx ? ctx.cred.protocol : 'NetworkProbeAdapter',
        error: 'Stopped by user.',
        timestamp: now,
      },
      credentialUsed: Boolean(ctx),
      credentialRefId: ctx?.cred.id,
      credentialName: ctx?.cred.name,
    };
  }
  const isWinCred =
    ctx?.cred.protocol === 'Domain User / Password' ||
    ctx?.cred.protocol === 'WinRM / Kerberos' ||
    ctx?.cred.protocol === 'WinRM / NTLM' ||
    ctx?.cred.protocol === 'AD / LDAP Bind';
  const preferHostname = isWinCred || isWindowsAssetForAgentlessScan(asset);
  const { host, explicitPort, fallbackIp } = extractPrimaryTargetHost(asset, preferHostname);

  if (!isSafeRemoteHost(host)) {
    const msg = `Blocked scan against invalid or restricted target address "${host}".`;
    return {
      result: {
        reachable: false,
        adapterName: ctx ? ctx.cred.protocol : 'NetworkProbeAdapter',
        error: msg,
        timestamp: now,
      },
      credentialUsed: Boolean(ctx),
      credentialRefId: ctx?.cred.id,
      credentialName: ctx?.cred.name,
      credentialVerified: ctx ? false : undefined,
      credentialDetail: msg,
    };
  }

  if (!ctx) {
    if (os.platform() === 'win32' && isWindowsAssetForAgentlessScan(asset)) {
      const winOutcome = await runWinRmOrWmiScan(host, explicitPort ?? 5985, null, fallbackIp, signal);
      if (winOutcome.result.reachable) {
        return winOutcome;
      }
      if (signal?.aborted) return winOutcome;
      const tcpRes = await fallbackDiscover(asset);
      return {
        result: {
          ...tcpRes,
          adapterName: tcpRes.reachable ? 'TCP Reachable (Login / Access Required)' : tcpRes.adapterName,
          error: tcpRes.reachable
            ? formatFriendlyWindowsScanError(winOutcome.result.error, {
                host,
                hasCredentials: false,
                reachable: true,
                purpose: 'inventory',
              })
            : winOutcome.result.error || tcpRes.error,
        },
        credentialUsed: false,
      };
    }
    const res = await fallbackDiscover(asset);
    return {
      result: res,
      credentialUsed: false,
    };
  }

  const { cred, hasSecret } = ctx;
  const def = getProtocolDefinition(cred.protocol);
  const port = explicitPort ?? cred.port ?? (cred.useTls && def.tlsPort ? def.tlsPort : def.defaultPort);

  if (!hasSecret) {
    const msg = `Bound vaulted credential "${cred.name}" (${cred.protocol}) is missing required secret material.`;
    return {
      result: {
        reachable: false,
        adapterName: cred.protocol,
        error: msg,
        timestamp: now,
      },
      credentialUsed: true,
      credentialRefId: cred.id,
      credentialName: cred.name,
      credentialVerified: false,
      credentialDetail: msg,
    };
  }

  switch (cred.protocol) {
    case 'SSH Ed25519':
    case 'SSH Password':
      return runSshInventoryScan(host, port, ctx);

    case 'Vendor API Token':
      return runHttpApiOrBmcScan(host, port, ctx);

    case 'SNMPv3':
      return runSnmpInventoryScan(host, port, ctx);

    case 'Domain User / Password':
    case 'WinRM / Kerberos':
    case 'WinRM / NTLM':
    case 'AD / LDAP Bind': {
      const winOutcome = await runWinRmOrWmiScan(host, port, ctx, fallbackIp, signal);
      if (winOutcome.result.reachable || os.platform() !== 'win32' || signal?.aborted) {
        return winOutcome;
      }
      const tcpRes = await fallbackDiscover(asset);
      if (!tcpRes.reachable) return winOutcome;
      return {
        ...winOutcome,
        result: {
          ...tcpRes,
          adapterName:
            winOutcome.credentialVerified === false
              ? `${cred.protocol} (Authentication Failed)`
              : 'TCP Reachable (WinRM / Access Failed)',
          error: winOutcome.result.error || tcpRes.error,
        },
      };
    }

    default: {
      const res = await fallbackDiscover(asset);
      return { result: res, credentialUsed: false };
    }
  }
}
