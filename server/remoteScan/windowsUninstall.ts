import os from 'node:os';
import { getProtocolDefinition } from '../../shared/credentials.ts';
import type { Asset, SoftwareSourceCategory } from '../../shared/types.ts';
import {
  extractKbId,
  getProtectedPackageReason,
  isSafeUninstallPackageName,
} from '../../shared/uninstall.ts';
import { parseJsonSafe, runPowerShellPlain } from '../inventory/helpers.ts';
import {
  extractPrimaryTargetHost,
  isSafeRemoteHost,
  type VaultedCredentialContext,
} from './context.ts';

export interface RemoteWindowsUninstallOutcome {
  attempted: boolean;
  success: boolean;
  verifiedRemoved: boolean;
  rebootRequired?: boolean;
  adapterName: string;
  commandExecuted: string;
  error?: string;
}

interface RawRemoteUninstallPayload {
  ok?: boolean;
  transport?: string;
  commandExecuted?: string;
  verifiedRemoved?: boolean;
  rebootRequired?: boolean;
  error?: string | null;
}

export async function runRemoteWindowsUninstall(
  asset: Asset,
  packageName: string,
  ctx: VaultedCredentialContext | null,
  _sourceCategory?: SoftwareSourceCategory
): Promise<RemoteWindowsUninstallOutcome> {
  const cleanName = packageName.trim();
  if (!isSafeUninstallPackageName(cleanName)) {
    return {
      attempted: true,
      success: false,
      verifiedRemoved: false,
      adapterName: 'Remote Windows Uninstall',
      commandExecuted: 'Rejected before execution',
      error: `Package name "${packageName}" failed strict safety validation.`,
    };
  }
  const protectedReason = getProtectedPackageReason(cleanName);
  if (protectedReason) {
    return {
      attempted: true,
      success: false,
      verifiedRemoved: false,
      adapterName: 'Remote Windows Uninstall',
      commandExecuted: 'Blocked by core OS package safeguard',
      error: protectedReason,
    };
  }

  if (os.platform() !== 'win32') {
    return {
      attempted: false,
      success: false,
      verifiedRemoved: false,
      adapterName: 'Remote Windows Uninstall',
      commandExecuted: 'Skipped (non-Windows control plane)',
      error:
        'Direct remote Windows uninstall requires running PatchPilot on a domain-joined Windows host or an Online On-Premises Connector.',
    };
  }

  const { host, explicitPort, fallbackIp } = extractPrimaryTargetHost(asset, true);
  if (!isSafeRemoteHost(host)) {
    return {
      attempted: true,
      success: false,
      verifiedRemoved: false,
      adapterName: 'Remote Windows Uninstall',
      commandExecuted: 'Blocked invalid target host',
      error: `Blocked uninstall against invalid or restricted target address "${host}".`,
    };
  }

  const cred = ctx?.cred ?? null;
  const secrets = ctx?.secrets;
  const rawUsername = cred?.username?.trim() || '';
  const username =
    rawUsername && cred?.domain?.trim() && !/[\\@]/.test(rawUsername)
      ? cred.domain.includes('.')
        ? `${rawUsername}@${cred.domain.trim()}`
        : `${cred.domain.trim()}\\${rawUsername}`
      : rawUsername;
  const pass = secrets?.password || secrets?.rawSecret || '';
  const def = cred ? getProtocolDefinition(cred.protocol) : null;
  const port =
    explicitPort ??
    (cred?.protocol === 'Domain User / Password' && cred.port === 445 ? 5985 : cred?.port) ??
    (cred?.useTls && def?.tlsPort ? def.tlsPort : def?.defaultPort === 445 ? 5985 : def?.defaultPort) ??
    5985;
  const authMode = !cred
    ? 'Default'
    : cred.protocol === 'WinRM / Kerberos'
      ? 'Kerberos'
      : cred.protocol === 'WinRM / NTLM'
        ? 'Negotiate'
        : 'Default';
  const useSsl = Boolean(cred?.useTls || port === 5986);
  const safeFallbackIp =
    fallbackIp && isSafeRemoteHost(fallbackIp) && fallbackIp.toLowerCase() !== host.toLowerCase()
      ? fallbackIp
      : '';
  const kbId = extractKbId(cleanName) || '';

  const stdinPayload = JSON.stringify({
    host,
    fallbackIp: safeFallbackIp,
    port,
    username,
    password: pass,
    authMode,
    useSsl,
    packageName: cleanName,
    kbId,
  });

  const psScript = buildRemoteUninstallPowerShellScript();

  let psRes = await runPowerShellPlain('powershell.exe', psScript, 180_000, 4 * 1024 * 1024, undefined, stdinPayload);
  let parsed = parseJsonSafe<RawRemoteUninstallPayload>(psRes.stdout);

  if (!parsed) {
    psRes = await runPowerShellPlain('pwsh.exe', psScript, 180_000, 4 * 1024 * 1024, undefined, stdinPayload);
    parsed = parseJsonSafe<RawRemoteUninstallPayload>(psRes.stdout);
  }

  if (parsed?.ok && parsed.verifiedRemoved) {
    return {
      attempted: true,
      success: true,
      verifiedRemoved: true,
      rebootRequired: Boolean(parsed.rebootRequired),
      adapterName: parsed.transport ? `Remote ${parsed.transport}` : 'Remote Windows Uninstall',
      commandExecuted: parsed.commandExecuted || cleanName,
    };
  }

  const errMsg =
    parsed?.error ||
    psRes.stderr?.trim() ||
    `Remote uninstall failed on ${host} (no WinRM/CIM/DCOM response).`;
  return {
    attempted: true,
    success: false,
    verifiedRemoved: false,
    rebootRequired: Boolean(parsed?.rebootRequired),
    adapterName: parsed?.transport ? `Remote ${parsed.transport}` : 'Remote Windows Uninstall',
    commandExecuted: parsed?.commandExecuted || 'WinRM/CIM remote uninstall',
    error: errMsg.slice(0, 900),
  };
}

/**
 * Built with String.raw so PowerShell regex tokens (\d, \s, \., \{, \}) are preserved verbatim
 * and never stripped by JS template-literal escaping.
 */
export function buildRemoteUninstallPowerShellScript(): string {
  return String.raw`
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8
$cfg=([Console]::In.ReadLine()|ConvertFrom-Json)
$targets=@([string]$cfg.host)
if($cfg.fallbackIp -and [string]$cfg.fallbackIp -ne [string]$cfg.host){$targets+=[string]$cfg.fallbackIp}
$tPort=[int]$cfg.port
$u=[string]$cfg.username
$p=[string]$cfg.password
$auth=if($cfg.authMode){[string]$cfg.authMode}else{'Default'}
$ssl=[bool]$cfg.useSsl
$pkg=[string]$cfg.packageName
$kb=[string]$cfg.kbId
$cred=$null
if(-not [string]::IsNullOrWhiteSpace($u) -and -not [string]::IsNullOrEmpty($p)){
  $sec=ConvertTo-SecureString -String $p -AsPlainText -Force
  $cred=New-Object System.Management.Automation.PSCredential($u,$sec)
}
function Short-Err($m){
  if(-not $m){return 'unknown error'}
  $x=([string]$m -replace '[\r\n]+',' ' -replace '\s*For more information, see the about_Remote_Troubleshooting.*$','' -replace '\s*Verify that the service on the destination is running.*$','' -replace '\s*Consult the logs and documentation.*$','').Trim()
  if($x.Length -gt 200){return $x.Substring(0,200)}
  return $x
}
function Split-Cmd($raw){
  $s=([string]$raw).Trim()
  if(-not $s){return $null}
  if($s.StartsWith('"')){
    $end=$s.IndexOf('"',1)
    if($end -gt 1){return @{exe=$s.Substring(1,$end-1).Trim();args=$s.Substring($end+1).Trim()}}
  }
  if($s -match '(?i)^(.+?\.exe)\s*(.*)$'){return @{exe=$Matches[1].Trim();args=$Matches[2].Trim()}}
  return @{exe=$s;args=''}
}
function Build-SilentCmd($entry){
  $q=[string]$entry.quiet
  $u=[string]$entry.uninst
  $wi=[int]$entry.wi
  $combo="$q $u"
  if($u -match '(?i)oarpmany\.exe["'']?\s+\/removereleaseinpatch\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?'){
    $prod=$Matches[1];$pat=$Matches[2]
    return @{exe='msiexec.exe';args="/package $prod /uninstall $pat /qn /norestart";line="msiexec.exe /package $prod /uninstall $pat /qn /norestart";isOfficePatch=$true;patchGuid=$pat;prodGuid=$prod}
  }
  $mp=if($combo -match '(?i)\/(?:package|i)\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?'){$Matches[1]}else{$null}
  $mx=if($combo -match '(?i)\/(?:uninstall|x)\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?'){$Matches[1]}else{$null}
  if($mp -and $mx -and ($mp.ToLowerInvariant() -ne $mx.ToLowerInvariant()) -and ($combo -match '(?i)msiexec')){
    return @{exe='msiexec.exe';args="/package $mp /uninstall $mx /qn /norestart";line="msiexec.exe /package $mp /uninstall $mx /qn /norestart";isOfficePatch=($mp -match '(?i)^\{901[456]|^\{911[456]');patchGuid=$mx;prodGuid=$mp}
  }
  if($combo -match '(\{[0-9a-fA-F-]{36}\})' -and ($wi -eq 1 -or $combo -match '(?i)msiexec')){
    $g=$Matches[1]
    return @{exe='msiexec.exe';args="/x $g /qn /norestart";line="msiexec.exe /x $g /qn /norestart";isOfficePatch=$false;patchGuid=$null;prodGuid=$g}
  }
  if($q){
    $sp=Split-Cmd $q
    if($sp){
      $ln=if($sp.args){'"'+$sp.exe+'" '+$sp.args}else{'"'+$sp.exe+'"'}
      return @{exe=$sp.exe;args=$sp.args;line=$ln;isOfficePatch=$false;patchGuid=$null;prodGuid=$null}
    }
  }
  if($u){
    $sp=Split-Cmd $u
    if($sp){
      $a=$sp.args
      $base=([System.IO.Path]::GetFileName($sp.exe)).ToLowerInvariant()
      $noBlind=$base -match '^(oarpmany|msiexec|wusa|dism|rundll32|cmd|powershell|pwsh|cscript|wscript)\.exe$'
      if(-not $noBlind -and $a -notmatch '(?i)(/quiet|/qn|/silent|/verysilent|\s/s(\s|$)|\s-s(\s|$)|^/s(\s|$)|^-s(\s|$))'){
        if($base -match '^unins\d*\.exe$'){$a=($a+' /VERYSILENT /SUPPRESSMSGBOXES /NORESTART').Trim()}
        else{$a=($a+' /S').Trim()}
      }
      $ln=if($a){'"'+$sp.exe+'" '+$a}else{'"'+$sp.exe+'"'}
      return @{exe=$sp.exe;args=$a;line=$ln;isOfficePatch=($base -eq 'oarpmany.exe');patchGuid=$null;prodGuid=$null}
    }
  }
  return $null
}
function Match-DisplayName($dn,$name,$kbId){
  if(-not $dn){return $false}
  $d=([string]$dn).Trim().ToLowerInvariant()
  $t=([string]$name).Trim().ToLowerInvariant()
  if($d -eq $t){return $true}
  if($kbId -and ($t -eq $kbId.ToLowerInvariant() -or $t -eq ('windows hotfix '+$kbId.ToLowerInvariant()))){
    if($d -match ('(?i)\b'+[regex]::Escape($kbId)+'\b')){return $true}
  }
  return $false
}
function WinRm-Uninstall($name,$kbId){
  $ErrorActionPreference='Stop'
  function Split-C($raw){
    $s=([string]$raw).Trim();if(-not $s){return $null}
    if($s.StartsWith('"')){$e=$s.IndexOf('"',1);if($e -gt 1){return @{exe=$s.Substring(1,$e-1).Trim();args=$s.Substring($e+1).Trim()}}}
    if($s -match '(?i)^(.+?\.exe)\s*(.*)$'){return @{exe=$Matches[1].Trim();args=$Matches[2].Trim()}}
    return @{exe=$s;args=''}
  }
  function Is-Match($dn,$nm,$k){
    if(-not $dn){return $false}
    $d=([string]$dn).Trim().ToLowerInvariant();$t=([string]$nm).Trim().ToLowerInvariant()
    if($d -eq $t){return $true}
    if($k -and ($t -eq $k.ToLowerInvariant() -or $t -eq ('windows hotfix '+$k.ToLowerInvariant()))){
      if($d -match ('(?i)\b'+[regex]::Escape($k)+'\b')){return $true}
    }
    return $false
  }
  if($kbId -match '^KB(\d{5,8})$'){
    $dig=$Matches[1]
    $osKb=Get-HotFix -Id $kbId -ErrorAction SilentlyContinue
    if($osKb){
      $pr=Start-Process -FilePath 'wusa.exe' -ArgumentList @('/uninstall',"/kb:$dig",'/quiet','/norestart') -Wait -PassThru
      $code=[int]$pr.ExitCode
      Start-Sleep -Seconds 2
      $still=Get-HotFix -Id $kbId -ErrorAction SilentlyContinue
      if(-not $still){return [PSCustomObject]@{ok=$true;verifiedRemoved=$true;rebootRequired=($code -eq 3010);commandExecuted="wusa.exe /uninstall /kb:$dig /quiet /norestart";error=$null}}
      try{
        $pkgHit=Get-WindowsPackage -Online -ErrorAction SilentlyContinue|Where-Object{$_.PackageName -match ('(?i)'+[regex]::Escape($kbId)) -and $_.PackageState -eq 'Installed'}|Select-Object -First 1
        if($pkgHit){
          $dp=Start-Process -FilePath 'dism.exe' -ArgumentList @('/online','/remove-package',"/packagename:$($pkgHit.PackageName)",'/quiet','/norestart') -Wait -PassThru
          $dcode=[int]$dp.ExitCode
          $still2=Get-HotFix -Id $kbId -ErrorAction SilentlyContinue
          if(-not $still2){return [PSCustomObject]@{ok=$true;verifiedRemoved=$true;rebootRequired=($dcode -eq 3010);commandExecuted="dism.exe /online /remove-package /packagename:$($pkgHit.PackageName) /quiet /norestart";error=$null}}
          return [PSCustomObject]@{ok=$false;verifiedRemoved=$false;rebootRequired=($dcode -eq 3010);commandExecuted="dism.exe /online /remove-package /packagename:$($pkgHit.PackageName) /quiet /norestart";error="wusa.exe exited $code and dism.exe exited $dcode; $kbId is still present (reboot may be required or update is permanent)."}
        }
      }catch{}
      return [PSCustomObject]@{ok=$false;verifiedRemoved=$false;rebootRequired=($code -eq 3010);commandExecuted="wusa.exe /uninstall /kb:$dig /quiet /norestart";error="wusa.exe exited with code $code and $kbId is still present (reboot may be required or update is not removable)."}
    }
  }
  $roots=@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
  $hit=$null
  foreach($r in $roots){
    foreach($it in (Get-ItemProperty -Path $r -ErrorAction SilentlyContinue)){
      if(Is-Match $it.DisplayName $name $kbId){$hit=$it;break}
    }
    if($hit){break}
  }
  if(-not $hit){return [PSCustomObject]@{ok=$false;verifiedRemoved=$false;rebootRequired=$false;commandExecuted='Registry lookup';error="Package or patch '$name' was not found in HotFix list or Uninstall registry keys."}}
  $q=[string]$hit.QuietUninstallString;$u=[string]$hit.UninstallString;$wi=if($hit.WindowsInstaller){[int]$hit.WindowsInstaller}else{0}
  $combo="$q $u";$exe='';$argStr='';$line='';$isOfficePatch=$false
  if($u -match '(?i)oarpmany\.exe["'']?\s+\/removereleaseinpatch\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?'){
    $prod=$Matches[1];$pat=$Matches[2];$exe='msiexec.exe';$argStr="/package $prod /uninstall $pat /qn /norestart";$line="msiexec.exe $argStr";$isOfficePatch=$true
  }else{
    $mp=if($combo -match '(?i)\/(?:package|i)\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?'){$Matches[1]}else{$null}
    $mx=if($combo -match '(?i)\/(?:uninstall|x)\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?'){$Matches[1]}else{$null}
    if($mp -and $mx -and ($mp.ToLowerInvariant() -ne $mx.ToLowerInvariant()) -and ($combo -match '(?i)msiexec')){
      $exe='msiexec.exe';$argStr="/package $mp /uninstall $mx /qn /norestart";$line="msiexec.exe $argStr";$isOfficePatch=($mp -match '(?i)^\{901[456]|^\{911[456]')
    }elseif($combo -match '(\{[0-9a-fA-F-]{36}\})' -and ($wi -eq 1 -or $combo -match '(?i)msiexec')){
      $g=$Matches[1];$exe='msiexec.exe';$argStr="/x $g /qn /norestart";$line="msiexec.exe $argStr"
    }elseif($q){
      $sp=Split-C $q;if($sp){$exe=$sp.exe;$argStr=$sp.args;$line=if($argStr){"$exe $argStr"}else{$exe}}
    }elseif($u){
      $sp=Split-C $u;if($sp){
        $exe=$sp.exe;$argStr=$sp.args;$base=([System.IO.Path]::GetFileName($exe)).ToLowerInvariant()
        $noBlind=$base -match '^(oarpmany|msiexec|wusa|dism|rundll32|cmd|powershell|pwsh|cscript|wscript)\.exe$'
        if(-not $noBlind -and $argStr -notmatch '(?i)(/quiet|/qn|/silent|/verysilent|\s/s(\s|$)|\s-s(\s|$)|^/s(\s|$)|^-s(\s|$))'){
          if($base -match '^unins\d*\.exe$'){$argStr=($argStr+' /VERYSILENT /SUPPRESSMSGBOXES /NORESTART').Trim()}
          else{$argStr=($argStr+' /S').Trim()}
        }
        $line=if($argStr){"$exe $argStr"}else{$exe};$isOfficePatch=($base -eq 'oarpmany.exe')
      }
    }
  }
  if(-not $exe){return [PSCustomObject]@{ok=$false;verifiedRemoved=$false;rebootRequired=$false;commandExecuted='Registry lookup';error="No uninstall command found for '$name'."}}
  $spArgs=@{FilePath=$exe;Wait=$true;PassThru=$true}
  if($argStr){$spArgs['ArgumentList']=$argStr}
  $proc=Start-Process @spArgs
  $code=[int]$proc.ExitCode
  Start-Sleep -Seconds 3
  $still=$false
  foreach($r in $roots){
    foreach($it in (Get-ItemProperty -Path $r -ErrorAction SilentlyContinue)){
      if(Is-Match $it.DisplayName $name $kbId){$still=$true;break}
    }
    if($still){break}
  }
  if($still){
    $hint=''
    if($isOfficePatch){
      $offProcs=@(Get-Process -Name OUTLOOK,WINWORD,EXCEL,POWERPNT,ONENOTE,MSACCESS -ErrorAction SilentlyContinue|Select-Object -ExpandProperty Name -Unique)
      if($offProcs.Count -gt 0){$hint=" Running Office app(s) detected: $($offProcs -join ', '). Close them and retry."}
    }elseif($code -eq 1618){$hint=' Another MSI installation is already in progress.'}
    elseif($code -eq 1603){$hint=' Windows Installer returned 1603 (app in use, reboot pending, or patch locked).'}
    return [PSCustomObject]@{ok=$false;verifiedRemoved=$false;rebootRequired=($code -eq 3010);commandExecuted=$line;error="Uninstall exited with code $code, but '$name' is still registered.$hint"}
  }
  return [PSCustomObject]@{ok=$true;verifiedRemoved=$true;rebootRequired=($code -eq 3010);commandExecuted=$line;error=$null}
}
function Find-RemoteApp($cim,$targetName,$name,$kbId){
  $subPaths=@('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
  if(-not $cred){
    try{
      $rk=[Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine',$targetName)
      try{
        foreach($sp in $subPaths){
          $uk=$rk.OpenSubKey($sp)
          if(-not $uk){continue}
          try{
            foreach($sn in $uk.GetSubKeyNames()){
              $sk=$uk.OpenSubKey($sn)
              if(-not $sk){continue}
              try{
                $dn=[string]$sk.GetValue('DisplayName','')
                if(Match-DisplayName $dn $name $kbId){
                  return [PSCustomObject]@{name=$dn;uninst=[string]$sk.GetValue('UninstallString','');quiet=[string]$sk.GetValue('QuietUninstallString','');wi=if($sk.GetValue('WindowsInstaller',$null)){[int]$sk.GetValue('WindowsInstaller',0)}else{0}}
                }
              }finally{$sk.Close()}
            }
          }finally{$uk.Close()}
        }
      }finally{$rk.Close()}
      return $null
    }catch{}
  }
  foreach($sp in $subPaths){
    try{
      $en=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'EnumKey' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$sp} -ErrorAction Stop
      foreach($sn in $en.sNames){
        $kp="$sp\$sn"
        $dr=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='DisplayName'} -ErrorAction SilentlyContinue
        if(Match-DisplayName $dr.sValue $name $kbId){
          $ur=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='UninstallString'} -ErrorAction SilentlyContinue
          $qr=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='QuietUninstallString'} -ErrorAction SilentlyContinue
          $wr=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetDWORDValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='WindowsInstaller'} -ErrorAction SilentlyContinue
          return [PSCustomObject]@{name=[string]$dr.sValue;uninst=[string]$ur.sValue;quiet=[string]$qr.sValue;wi=if($wr.uValue){[int]$wr.uValue}else{0}}
        }
      }
    }catch{}
  }
  return $null
}
$errs=@()
foreach($t in $targets){
  $wsManDown=$false
  $authList=if($auth -eq 'Default' -and -not $cred){@('Kerberos','Default')}elseif($auth -eq 'Default'){@('Default','Negotiate')}else{@($auth)}
  foreach($am in $authList){
    try{
      $ia=@{ComputerName=$t;Port=$tPort;Authentication=$am;ScriptBlock=(Get-Command WinRm-Uninstall).ScriptBlock;ArgumentList=@($pkg,$kb)}
      if($cred){$ia['Credential']=$cred}
      if($ssl){$ia['UseSSL']=$true}
      $r=Invoke-Command @ia
      if($r){
        [PSCustomObject]@{ok=[bool]$r.ok;transport='WinRM';commandExecuted=[string]$r.commandExecuted;verifiedRemoved=[bool]$r.verifiedRemoved;rebootRequired=[bool]$r.rebootRequired;error=$r.error}|ConvertTo-Json -Compress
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
      if($proto -eq 'Dcom'){$ca['SessionOption']=(New-CimSessionOption -Protocol Dcom)}
      $cim=New-CimSession @ca
      $isOsKb=$false
      $cmdLine=$null
      $isOfficePatch=$false
      $patchGuid=$null
      if($kb -match '^KB(\d{5,8})$'){
        $dig=$Matches[1]
        $hitKb=Get-CimInstance -CimSession $cim -ClassName 'Win32_QuickFixEngineering' -Filter "HotFixID='$kb'" -ErrorAction SilentlyContinue
        if($hitKb){
          $isOsKb=$true
          $cmdLine="wusa.exe /uninstall /kb:$dig /quiet /norestart"
        }
      }
      if(-not $cmdLine){
        $entry=Find-RemoteApp $cim $t $pkg $kb
        if(-not $entry){
          [PSCustomObject]@{ok=$false;transport="CIM ($proto)";commandExecuted='Remote lookup';verifiedRemoved=$false;rebootRequired=$false;error="Package or patch '$pkg' was not found in HotFix list or Uninstall registry keys on $t."}|ConvertTo-Json -Compress
          exit 0
        }
        $bc=Build-SilentCmd $entry
        if(-not $bc){
          [PSCustomObject]@{ok=$false;transport="CIM ($proto)";commandExecuted='Remote registry lookup';verifiedRemoved=$false;rebootRequired=$false;error="No uninstall command found for '$pkg' on $t."}|ConvertTo-Json -Compress
          exit 0
        }
        $cmdLine=$bc.line
        $isOfficePatch=[bool]$bc.isOfficePatch
        $patchGuid=$bc.patchGuid
      }
      $cr=Invoke-CimMethod -CimSession $cim -ClassName 'Win32_Process' -MethodName 'Create' -Arguments @{CommandLine=$cmdLine} -ErrorAction Stop
      if([uint32]$cr.ReturnValue -ne 0){
        [PSCustomObject]@{ok=$false;transport="CIM ($proto)";commandExecuted=$cmdLine;verifiedRemoved=$false;rebootRequired=$false;error="Win32_Process.Create failed on $t with ReturnValue $($cr.ReturnValue)."}|ConvertTo-Json -Compress
        exit 0
      }
      $rpid=[uint32]$cr.ProcessId
      for($i=0;$i -lt 75;$i++){
        Start-Sleep -Seconds 2
        $alive=Get-CimInstance -CimSession $cim -ClassName 'Win32_Process' -Filter "ProcessId=$rpid" -ErrorAction SilentlyContinue
        if(-not $alive){
          if($patchGuid){
            $msiChild=Get-CimInstance -CimSession $cim -ClassName 'Win32_Process' -Filter "Name='msiexec.exe'" -ErrorAction SilentlyContinue|Where-Object{$_.CommandLine -and $_.CommandLine -match [regex]::Escape($patchGuid)}
            if(-not $msiChild){break}
          }else{break}
        }
      }
      Start-Sleep -Seconds 3
      if($isOsKb){
        $stillKb=Get-CimInstance -CimSession $cim -ClassName 'Win32_QuickFixEngineering' -Filter "HotFixID='$kb'" -ErrorAction SilentlyContinue
        if($stillKb){
          [PSCustomObject]@{ok=$false;transport="CIM ($proto)";commandExecuted=$cmdLine;verifiedRemoved=$false;rebootRequired=$false;error="Uninstall launched on $t ($cmdLine), but $kb is still listed in Win32_QuickFixEngineering (reboot may be required or update is permanent)."}|ConvertTo-Json -Compress
          exit 0
        }
      }else{
        $stillApp=Find-RemoteApp $cim $t $pkg $kb
        if($stillApp){
          $hint=''
          if($isOfficePatch){
            $offRunning=@(Get-CimInstance -CimSession $cim -ClassName 'Win32_Process' -Filter "Name='OUTLOOK.EXE' OR Name='WINWORD.EXE' OR Name='EXCEL.EXE' OR Name='POWERPNT.EXE' OR Name='ONENOTE.EXE' OR Name='MSACCESS.EXE'" -ErrorAction SilentlyContinue|Select-Object -ExpandProperty Name -Unique)
            if($offRunning.Count -gt 0){$hint=" Close running Office app(s) on $t ($($offRunning -join ', ')) and retry."}
          }
          [PSCustomObject]@{ok=$false;transport="CIM ($proto)";commandExecuted=$cmdLine;verifiedRemoved=$false;rebootRequired=$false;error="Uninstall launched on $t ($cmdLine), but '$pkg' is still registered.$hint"}|ConvertTo-Json -Compress
          exit 0
        }
      }
      $tr=if($proto -eq 'Dcom'){'WMI / CIM (DCOM)'}else{'CIM / WSMan'}
      [PSCustomObject]@{ok=$true;transport=$tr;commandExecuted=$cmdLine;verifiedRemoved=$true;rebootRequired=$false;error=$null}|ConvertTo-Json -Compress
      exit 0
    }catch{$errs+="CIM/$proto($t): $(Short-Err $_.Exception.Message)"}finally{if($cim){try{Remove-CimSession -CimSession $cim -ErrorAction SilentlyContinue}catch{}}}
  }
}
[PSCustomObject]@{ok=$false;transport=$null;commandExecuted='WinRM/CIM remote uninstall';verifiedRemoved=$false;rebootRequired=$false;error=($errs -join ' | ')}|ConvertTo-Json -Compress
`.trim();
}
