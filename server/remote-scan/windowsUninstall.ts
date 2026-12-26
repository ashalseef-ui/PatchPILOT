import os from 'node:os';
import type { Asset, SoftwareSourceCategory } from '../../shared/types/index.ts';
import {
  extractKbId,
  getProtectedPackageReason,
  isSafeUninstallPackageName,
} from '../../shared/uninstall.ts';
import { parseJsonSafe, runPowerShellPlain } from '../inventory/helpers.ts';
import {
  buildWinRmConnectionConfig,
  buildWinRmShortErrPs,
  buildWinRmTlsOptionsPs,
  extractPrimaryTargetHost,
  formatFriendlyWindowsScanError,
  isSafeRemoteHost,
  type VaultedCredentialContext,
  WINRM_PS_CONFIG_PRELUDE,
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
  _sourceCategory?: SoftwareSourceCategory,
  signal?: AbortSignal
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
        'Direct remote Windows uninstall requires running SeefPatchPulse on a domain-joined Windows host or an Online On-Premises Connector.',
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

  const winRmCfg = buildWinRmConnectionConfig({ host, explicitPort, fallbackIp, ctx });
  const kbId = extractKbId(cleanName) || '';

  const stdinPayload = JSON.stringify({
    ...winRmCfg,
    packageName: cleanName,
    kbId,
  });

  const psScript = buildRemoteUninstallPowerShellScript();

  let psRes = await runPowerShellPlain('powershell.exe', psScript, 180_000, 4 * 1024 * 1024, undefined, stdinPayload, signal);
  let parsed = parseJsonSafe<RawRemoteUninstallPayload>(psRes.stdout);

  if (!parsed && psRes.code === 'ENOENT' && !signal?.aborted) {
    const pwshRes = await runPowerShellPlain('pwsh.exe', psScript, 180_000, 4 * 1024 * 1024, undefined, stdinPayload, signal);
    if (pwshRes.code !== 'ENOENT' || pwshRes.stdout.trim()) {
      psRes = pwshRes;
      parsed = parseJsonSafe<RawRemoteUninstallPayload>(pwshRes.stdout);
    }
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

  const rawErrMsg =
    parsed?.error ||
    psRes.errorMessage ||
    psRes.stderr?.trim() ||
    `Remote uninstall failed on ${host} (no WinRM/CIM/DCOM response).`;
  const finalErr =
    parsed?.transport && parsed.error
      ? rawErrMsg
      : formatFriendlyWindowsScanError(rawErrMsg, {
          host,
          hasCredentials: Boolean(ctx?.hasSecret),
          port: winRmCfg.port,
          purpose: 'uninstall',
        });
  return {
    attempted: true,
    success: false,
    verifiedRemoved: false,
    rebootRequired: Boolean(parsed?.rebootRequired),
    adapterName: parsed?.transport ? `Remote ${parsed.transport}` : 'Remote Windows Uninstall',
    commandExecuted: parsed?.commandExecuted || 'WinRM/CIM remote uninstall',
    error: finalErr.slice(0, 900),
  };
}

/**
 * Built with String.raw so PowerShell regex tokens (\d, \s, \., \{, \}) are preserved verbatim
 * and never stripped by JS template-literal escaping.
 */
export function buildRemoteUninstallPowerShellScript(): string {
  return (
    WINRM_PS_CONFIG_PRELUDE +
    String.raw`
$pkg=[string]$cfg.packageName
$kb=[string]$cfg.kbId
` +
    buildWinRmShortErrPs(200) +
    String.raw`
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
function To-MsiId($g){
  if(-not $g){return ''}
  $h=([string]$g -replace '[\{\}-]','').ToUpperInvariant()
  if($h.Length -ne 32){return ''}
  $idx=@(7,6,5,4,3,2,1,0,11,10,9,8,15,14,13,12,17,16,19,18,21,20,23,22,25,24,27,26,29,28,31,30)
  $sb=New-Object System.Text.StringBuilder
  foreach($i in $idx){[void]$sb.Append($h[$i])}
  return $sb.ToString()
}
function Build-SilentCmd($entry){
  $q=[string]$entry.quiet
  $u=[string]$entry.uninst
  $wi=[int]$entry.wi
  $cn=[string]$entry.childName
  $combo="$q $u"
  if($combo -match '(?i)oarpmany\.exe["'']?\s+\/removereleaseinpatch\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?'){
    $prod=$Matches[1];$pat=$Matches[2]
    return @{exe='msiexec.exe';args="/package $prod /uninstall $pat /qn /norestart";line="msiexec.exe /package $prod /uninstall $pat /qn /norestart";isOfficePatch=$true;isOarp=$true;patchGuid=$pat;prodGuid=$prod}
  }
  if($cn -match '(?i)^(\{[0-9a-fA-F-]{36}\})_Office\d+.*_(\{[0-9a-fA-F-]{36}\})$' -and ($combo -match '(?i)oarpmany|msiexec' -or -not $combo.Trim())){
    $prod=$Matches[1];$pat=$Matches[2]
    return @{exe='msiexec.exe';args="/package $prod /uninstall $pat /qn /norestart";line="msiexec.exe /package $prod /uninstall $pat /qn /norestart";isOfficePatch=$true;isOarp=($combo -match '(?i)oarpmany');patchGuid=$pat;prodGuid=$prod}
  }
  $mp=if($combo -match '(?i)\/(?:package|i)\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?'){$Matches[1]}else{$null}
  $mx=if($combo -match '(?i)\/(?:uninstall|x)\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?'){$Matches[1]}else{$null}
  if($mp -and $mx -and ($mp.ToLowerInvariant() -ne $mx.ToLowerInvariant()) -and ($combo -match '(?i)msiexec')){
    $iso=($mp -match '(?i)^\{901[456]|^\{911[456]')
    return @{exe='msiexec.exe';args="/package $mp /uninstall $mx /qn /norestart";line="msiexec.exe /package $mp /uninstall $mx /qn /norestart";isOfficePatch=$iso;isOarp=($combo -match '(?i)oarpmany');patchGuid=$mx;prodGuid=$mp}
  }
  if($combo -match '(\{[0-9a-fA-F-]{36}\})' -and ($wi -eq 1 -or $combo -match '(?i)msiexec')){
    $g=$Matches[1]
    return @{exe='msiexec.exe';args="/x $g /qn /norestart";line="msiexec.exe /x $g /qn /norestart";isOfficePatch=$false;isOarp=$false;patchGuid=$null;prodGuid=$g}
  }
  if($q){
    $sp=Split-Cmd $q
    if($sp){
      $ln=if($sp.args){'"'+$sp.exe+'" '+$sp.args}else{'"'+$sp.exe+'"'}
      return @{exe=$sp.exe;args=$sp.args;line=$ln;isOfficePatch=$false;isOarp=$false;patchGuid=$null;prodGuid=$null}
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
      return @{exe=$sp.exe;args=$a;line=$ln;isOfficePatch=($base -eq 'oarpmany.exe');isOarp=($base -eq 'oarpmany.exe');patchGuid=$null;prodGuid=$null}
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
  function Short-Err($m){
    if(-not $m){return 'unknown error'}
    $x=([string]$m -replace '[\r\n]+',' ' -replace '\s*For more information, see the about_Remote_Troubleshooting.*$','').Trim()
    if($x.Length -gt 200){return $x.Substring(0,200)}
    return $x
  }
  function Split-C($raw){
    $s=([string]$raw).Trim();if(-not $s){return $null}
    if($s.StartsWith('"')){$e=$s.IndexOf('"',1);if($e -gt 1){return @{exe=$s.Substring(1,$e-1).Trim();args=$s.Substring($e+1).Trim()}}}
    if($s -match '(?i)^(.+?\.exe)\s*(.*)$'){return @{exe=$Matches[1].Trim();args=$Matches[2].Trim()}}
    return @{exe=$s;args=''}
  }
  function To-MsiC($g){
    if(-not $g){return ''}
    $h=([string]$g -replace '[\{\}-]','').ToUpperInvariant()
    if($h.Length -ne 32){return ''}
    $idx=@(7,6,5,4,3,2,1,0,11,10,9,8,15,14,13,12,17,16,19,18,21,20,23,22,25,24,27,26,29,28,31,30)
    $sb=New-Object System.Text.StringBuilder
    foreach($i in $idx){[void]$sb.Append($h[$i])}
    return $sb.ToString()
  }
  function Test-LocalMsiPatch($prod,$pat){
    $cp=To-MsiC $prod;$cpat=To-MsiC $pat
    if(-not $cp -or -not $cpat){return @{known=$false;applied=$true;uninstallable=$null}}
    $prodKeys=@(Get-Item -Path ("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\*\Products\$cp") -ErrorAction SilentlyContinue)
    if($prodKeys.Count -gt 0){
      $patchProps=@(Get-ItemProperty -Path ("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\*\Products\$cp\Patches\$cpat") -ErrorAction SilentlyContinue)
      foreach($pp in $patchProps){
        if($null -eq $pp.State -or [int]$pp.State -eq 1){
          $uf=if($null -ne $pp.Uninstallable){[int]$pp.Uninstallable}else{$null}
          return @{known=$true;applied=$true;uninstallable=$uf}
        }
      }
      return @{known=$true;applied=$false;uninstallable=$null}
    }
    try{
      $wi=New-Object -ComObject WindowsInstaller.Installer
      $pl=@($wi.Patches($prod))
      $has=$false
      foreach($p in $pl){if(([string]$p).ToLowerInvariant() -eq $pat.ToLowerInvariant()){$has=$true;break}}
      return @{known=$true;applied=$has;uninstallable=$null}
    }catch{}
    return @{known=$false;applied=$true;uninstallable=$null}
  }
  function Wait-MsiPatchProc($pat){
    if(-not $pat){return}
    for($w=0;$w -lt 8;$w++){
      $alive=@(try{Get-CimInstance -ClassName 'Win32_Process' -Filter "Name='msiexec.exe'" -ErrorAction Stop}catch{Get-WmiObject -Class 'Win32_Process' -Filter "Name='msiexec.exe'" -ErrorAction SilentlyContinue}|Where-Object{$_.CommandLine -and $_.CommandLine -match [regex]::Escape($pat)})
      if($alive.Count -eq 0){break}
      Start-Sleep -Seconds 2
    }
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
  function Wait-ProcBounded($p,[int]$ms=120000){
    if(-not $p){return -1}
    if(-not $p.WaitForExit($ms)){try{$p.Kill()}catch{};return 1460}
    return [int]$p.ExitCode
  }
  function Invoke-WusaSystemTask($digArg){
    $td=Join-Path (Join-Path $env:SystemRoot 'Temp') ('pp-un-' + [guid]::NewGuid().ToString('N').Substring(0,8))
    $cf=Join-Path $td 'code.txt'
    $cfDone=Join-Path $td 'done.flag'
    $psCmd=Join-Path $td 'run.cmd'
    $tn='PPUn_' + [guid]::NewGuid().ToString('N').Substring(0,10)
    try{
      New-Item -ItemType Directory -Path $td -Force -ErrorAction Stop|Out-Null
      Set-Content -LiteralPath $psCmd -Value ((@('@echo off',"wusa.exe /uninstall /kb:$digArg /quiet /norestart","echo %ERRORLEVEL%>""$cf""","echo 1>""$cfDone""") -join [Environment]::NewLine)) -Encoding ASCII
      $co=& schtasks.exe /Create /TN $tn /TR ('cmd.exe /c "' + $psCmd + '"') /SC ONCE /ST 00:00 /RU SYSTEM /F 2>&1
      if($LASTEXITCODE -ne 0){return -5}
      $ro=& schtasks.exe /Run /TN $tn 2>&1
      if($LASTEXITCODE -ne 0){return -6}
      for($wi=0;$wi -lt 75;$wi++){
        if(Test-Path -LiteralPath $cfDone){break}
        Start-Sleep -Seconds 2
      }
      if(Test-Path -LiteralPath $cf){
        $rawCode=((Get-Content -LiteralPath $cf -Raw -ErrorAction SilentlyContinue) -as [string]).Trim()
        if($rawCode -match '^-?\d+$'){return [int]$rawCode}
      }
      return 1460
    }catch{
      return -1
    }finally{
      try{& schtasks.exe /End /TN $tn 2>$null|Out-Null;& schtasks.exe /Delete /TN $tn /F 2>$null|Out-Null}catch{}
      if(Test-Path -LiteralPath $td){try{Remove-Item -LiteralPath $td -Recurse -Force -ErrorAction SilentlyContinue}catch{}}
    }
  }
  if($kbId -match '^KB(\d{5,8})$'){
    $dig=$Matches[1]
    $osKb=Get-HotFix -Id $kbId -ErrorAction SilentlyContinue
    if($osKb){
      $pr=Start-Process -FilePath 'wusa.exe' -ArgumentList @('/uninstall',"/kb:$dig",'/quiet','/norestart') -WindowStyle Hidden -PassThru
      $code=Wait-ProcBounded $pr 150000
      Start-Sleep -Seconds 2
      $still=Get-HotFix -Id $kbId -ErrorAction SilentlyContinue
      if(-not $still -or $code -eq 3010){return [PSCustomObject]@{ok=$true;verifiedRemoved=$true;rebootRequired=($code -eq 3010);commandExecuted="wusa.exe /uninstall /kb:$dig /quiet /norestart";error=$null}}
      $dcode=$null;$pkgHit=$null
      try{
        $pkgHit=Get-WindowsPackage -Online -ErrorAction SilentlyContinue|Where-Object{$_.PackageName -match ('(?i)'+[regex]::Escape($kbId)) -and $_.PackageState -eq 'Installed'}|Select-Object -First 1 -ExpandProperty PackageName
        if(-not $pkgHit){
          $dismLines=& dism.exe /online /get-packages /format:list 2>$null
          foreach($dl in $dismLines){if($dl -match ('(?i)Package Identity\s*:\s*(.*'+[regex]::Escape($kbId)+'.*)$')){$pkgHit=$Matches[1].Trim();break}}
        }
        if($pkgHit){
          $dp=Start-Process -FilePath 'dism.exe' -ArgumentList @('/online','/remove-package',"/packagename:$pkgHit",'/quiet','/norestart') -WindowStyle Hidden -PassThru
          $dcode=Wait-ProcBounded $dp 150000
          Start-Sleep -Seconds 2
          $still2=Get-HotFix -Id $kbId -ErrorAction SilentlyContinue
          if(-not $still2 -or $dcode -eq 3010){return [PSCustomObject]@{ok=$true;verifiedRemoved=$true;rebootRequired=($dcode -eq 3010);commandExecuted="dism.exe /online /remove-package /packagename:$pkgHit /quiet /norestart";error=$null}}
        }
      }catch{}
      if($code -eq 5 -or -not $pkgHit){
        $tcode=Invoke-WusaSystemTask $dig
        Start-Sleep -Seconds 2
        $still3=Get-HotFix -Id $kbId -ErrorAction SilentlyContinue
        if(-not $still3 -or $tcode -eq 3010){
          return [PSCustomObject]@{ok=$true;verifiedRemoved=$true;rebootRequired=($tcode -eq 3010);commandExecuted="schtasks /RU SYSTEM -> wusa.exe /uninstall /kb:$dig /quiet /norestart";error=$null}
        }
        $code=$tcode
      }
      if($pkgHit){
        return [PSCustomObject]@{ok=$false;verifiedRemoved=$false;rebootRequired=($dcode -eq 3010);commandExecuted="dism.exe /online /remove-package /packagename:$pkgHit /quiet /norestart";error="wusa.exe exited $code and dism.exe exited $dcode; $kbId is still present (reboot may be required or update is permanent)."}
      }
      return [PSCustomObject]@{ok=$false;verifiedRemoved=$false;rebootRequired=($code -eq 3010);commandExecuted="wusa.exe /uninstall /kb:$dig /quiet /norestart";error="wusa.exe exited with code $code and $kbId is still present (reboot may be required or update is not removable)."}
    }
  }
  $roots=@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
  $hits=@()
  foreach($r in $roots){
    foreach($it in (Get-ItemProperty -Path $r -ErrorAction SilentlyContinue)){
      if(Is-Match $it.DisplayName $name $kbId){$hits+=$it}
    }
  }
  if($hits.Count -eq 0){return [PSCustomObject]@{ok=$false;verifiedRemoved=$false;rebootRequired=$false;commandExecuted='Registry lookup';error="Package or patch '$name' was not found in HotFix list or Uninstall registry keys."}}
  $seenCmds=@{}
  $execLines=@()
  $anyReboot=$false
  $lastCode=0
  $lastErr=''
  $lastLine=''
  $lastIsOffice=$false
  $permErr=$null
  foreach($hit in $hits){
    if(-not (Test-Path -LiteralPath $hit.PSPath -ErrorAction SilentlyContinue)){continue}
    $q=[string]$hit.QuietUninstallString;$u=[string]$hit.UninstallString;$wi=if($hit.WindowsInstaller){[int]$hit.WindowsInstaller}else{0}
    $cn=[string]$hit.PSChildName
    $combo="$q $u";$exe='';$argStr='';$line='';$isOfficePatch=$false;$isOarp=$false;$prodGuid=$null;$patchGuid=$null
    if($combo -match '(?i)oarpmany\.exe["'']?\s+\/removereleaseinpatch\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?'){
      $prodGuid=$Matches[1];$patchGuid=$Matches[2];$exe='msiexec.exe';$argStr="/package $prodGuid /uninstall $patchGuid /qn /norestart";$line="msiexec.exe $argStr";$isOfficePatch=$true;$isOarp=$true
    }elseif($cn -match '(?i)^(\{[0-9a-fA-F-]{36}\})_Office\d+.*_(\{[0-9a-fA-F-]{36}\})$' -and ($combo -match '(?i)oarpmany|msiexec' -or -not $combo.Trim())){
      $prodGuid=$Matches[1];$patchGuid=$Matches[2];$exe='msiexec.exe';$argStr="/package $prodGuid /uninstall $patchGuid /qn /norestart";$line="msiexec.exe $argStr";$isOfficePatch=$true;$isOarp=($combo -match '(?i)oarpmany')
    }else{
      $mp=if($combo -match '(?i)\/(?:package|i)\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?'){$Matches[1]}else{$null}
      $mx=if($combo -match '(?i)\/(?:uninstall|x)\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?'){$Matches[1]}else{$null}
      if($mp -and $mx -and ($mp.ToLowerInvariant() -ne $mx.ToLowerInvariant()) -and ($combo -match '(?i)msiexec')){
        $prodGuid=$mp;$patchGuid=$mx;$exe='msiexec.exe';$argStr="/package $mp /uninstall $mx /qn /norestart";$line="msiexec.exe $argStr";$isOfficePatch=($mp -match '(?i)^\{901[456]|^\{911[456]');$isOarp=($combo -match '(?i)oarpmany')
      }elseif($combo -match '(\{[0-9a-fA-F-]{36}\})' -and ($wi -eq 1 -or $combo -match '(?i)msiexec')){
        $g=$Matches[1];$prodGuid=$g;$exe='msiexec.exe';$argStr="/x $g /qn /norestart";$line="msiexec.exe $argStr"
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
          $line=if($argStr){"$exe $argStr"}else{$exe};$isOfficePatch=($base -eq 'oarpmany.exe');$isOarp=($base -eq 'oarpmany.exe')
        }
      }
    }
    if(-not $exe){continue}
    $lastLine=$line;$lastIsOffice=$isOfficePatch
    if(-not $seenCmds.ContainsKey($line.ToLowerInvariant())){
      $seenCmds[$line.ToLowerInvariant()]=$true
      $execLines+=$line
      $spArgs=@{FilePath=$exe;WindowStyle='Hidden';PassThru=$true}
      if($argStr){$spArgs['ArgumentList']=$argStr}
      try{
        $proc=Start-Process @spArgs
        $lastCode=Wait-ProcBounded $proc 120000
      }catch{
        $lastCode=-1
        $lastErr=Short-Err $_.Exception.Message
      }
      if($lastCode -eq 3010 -or $lastCode -eq 1641){$anyReboot=$true}
      if($patchGuid){Wait-MsiPatchProc $patchGuid}
      for($w=0;$w -lt 3;$w++){
        if(-not (Test-Path -LiteralPath $hit.PSPath -ErrorAction SilentlyContinue)){break}
        Start-Sleep -Seconds 2
      }
    }
    if((Test-Path -LiteralPath $hit.PSPath -ErrorAction SilentlyContinue) -and $isOfficePatch -and $prodGuid -and $patchGuid -and ($lastCode -eq 0 -or $lastCode -eq 1605 -or $lastCode -eq 1642)){
      $msiSt=Test-LocalMsiPatch $prodGuid $patchGuid
      if($msiSt.applied){
        if($msiSt.uninstallable -eq 0){
          $permErr="Update '$name' is marked permanent (Uninstallable=0) by Microsoft Office/Windows Installer and cannot be removed."
        }elseif($lastCode -eq 0){
          $altArgs="/i $prodGuid MSIPATCHREMOVE=$patchGuid /qn /norestart REBOOT=REALLYSUPPRESS"
          $execLines+="msiexec.exe $altArgs"
          $altProc=Start-Process -FilePath 'msiexec.exe' -ArgumentList $altArgs -WindowStyle Hidden -PassThru
          $altCode=Wait-ProcBounded $altProc 120000
          if($altCode -eq 3010 -or $altCode -eq 1641){$anyReboot=$true}
          Wait-MsiPatchProc $patchGuid
          Start-Sleep -Seconds 2
          $msiSt=Test-LocalMsiPatch $prodGuid $patchGuid
          if($msiSt.applied -and $msiSt.uninstallable -eq 0){
            $permErr="Update '$name' is marked permanent (Uninstallable=0) by Microsoft Office/Windows Installer and cannot be removed."
          }
        }
      }
      if((Test-Path -LiteralPath $hit.PSPath -ErrorAction SilentlyContinue) -and $msiSt.known -and -not $msiSt.applied -and ($isOarp -or ($cn -match ('(?i)'+[regex]::Escape($patchGuid))))){
        try{Remove-Item -LiteralPath $hit.PSPath -Force -ErrorAction SilentlyContinue}catch{}
      }
    }
  }
  if($execLines.Count -eq 0){return [PSCustomObject]@{ok=$false;verifiedRemoved=$false;rebootRequired=$false;commandExecuted='Registry lookup';error="No uninstall command found for '$name'."}}
  $still=$false;$stillName=''
  for($chk=0;$chk -lt 4;$chk++){
    $still=$false;$stillName=''
    foreach($r in $roots){
      foreach($it in (Get-ItemProperty -Path $r -ErrorAction SilentlyContinue)){
        if(Is-Match $it.DisplayName $name $kbId){$still=$true;$stillName=[string]$it.DisplayName;break}
      }
      if($still){break}
    }
    if(-not $still -or $anyReboot){break}
    Start-Sleep -Seconds 2
  }
  $finalCmd=($execLines -join '; ')
  if($still -and -not $anyReboot){
    if($permErr){return [PSCustomObject]@{ok=$false;verifiedRemoved=$false;rebootRequired=$false;commandExecuted=$finalCmd;error=$permErr}}
    $hint=''
    if($lastIsOffice){
      $offProcs=@(Get-Process -Name OUTLOOK,WINWORD,EXCEL,POWERPNT,ONENOTE,MSACCESS -ErrorAction SilentlyContinue|Select-Object -ExpandProperty Name -Unique)
      if($offProcs.Count -gt 0){$hint=" Running Office app(s) detected: $($offProcs -join ', '). Close them and retry."}
    }
    if(-not $hint){
      if($lastCode -eq 1618){$hint=' Another MSI installation is already in progress.'}
      elseif($lastCode -eq 1603){$hint=' Windows Installer returned 1603 (app in use, reboot pending, or patch locked).'}
      elseif($lastCode -eq 1646){$hint=' Windows Installer returned 1646 (uninstallation of this patch is disallowed).'}
    }
    $remNote=if($stillName -and $stillName -ne $name){" ($stillName)"}else{''}
    $extraDetail=if($lastErr){" ($lastErr)"}else{''}
    return [PSCustomObject]@{ok=$false;verifiedRemoved=$false;rebootRequired=$false;commandExecuted=$finalCmd;error="Uninstall exited with code $lastCode, but '$name'$remNote is still registered.$hint$extraDetail"}
  }
  return [PSCustomObject]@{ok=$true;verifiedRemoved=$true;rebootRequired=$anyReboot;commandExecuted=$finalCmd;error=$null}
}
function Find-RemoteApps($cim,$targetName,$name,$kbId){
  $subPaths=@('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
  $found=@()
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
                  $found+=[PSCustomObject]@{name=$dn;childName=$sn;parentPath=$sp;subKeyPath="$sp\$sn";uninst=[string]$sk.GetValue('UninstallString','');quiet=[string]$sk.GetValue('QuietUninstallString','');wi=if($sk.GetValue('WindowsInstaller',$null)){[int]$sk.GetValue('WindowsInstaller',0)}else{0}}
                }
              }finally{$sk.Close()}
            }
          }finally{$uk.Close()}
        }
      }finally{$rk.Close()}
      return [PSCustomObject]@{entries=$found;regErr=$null}
    }catch{}
  }
  $regErr=$null
  foreach($sp in $subPaths){
    try{
      $en=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'EnumKey' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$sp} -ErrorAction Stop
      if($en.ReturnValue -ne 0 -and -not $regErr){$regErr="StdRegProv EnumKey($sp) returned code $($en.ReturnValue)";continue}
      foreach($sn in $en.sNames){
        $kp="$sp\$sn"
        $dr=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='DisplayName'} -ErrorAction SilentlyContinue
        if(Match-DisplayName $dr.sValue $name $kbId){
          $ur=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='UninstallString'} -ErrorAction SilentlyContinue
          $qr=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='QuietUninstallString'} -ErrorAction SilentlyContinue
          $wr=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetDWORDValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='WindowsInstaller'} -ErrorAction SilentlyContinue
          $found+=[PSCustomObject]@{name=[string]$dr.sValue;childName=$sn;parentPath=$sp;subKeyPath=$kp;uninst=[string]$ur.sValue;quiet=[string]$qr.sValue;wi=if($wr.uValue){[int]$wr.uValue}else{0}}
        }
      }
    }catch{if(-not $regErr){$regErr=Short-Err $_.Exception.Message}}
  }
  return [PSCustomObject]@{entries=$found;regErr=$regErr}
}
function Test-RemoteMsiPatch($cim,$targetName,$prod,$pat){
  $cp=To-MsiId $prod;$cpat=To-MsiId $pat
  if(-not $cp -or -not $cpat){return @{known=$false;applied=$true;uninstallable=$null}}
  $ud='SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData'
  if(-not $cred){
    try{
      $rk=[Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine',$targetName)
      try{
        $uk=$rk.OpenSubKey($ud)
        if($uk){
          try{
            $sawProd=$false
            foreach($sid in $uk.GetSubKeyNames()){
              $pk=$uk.OpenSubKey("$sid\Products\$cp")
              if(-not $pk){continue}
              $sawProd=$true
              try{
                $patk=$pk.OpenSubKey("Patches\$cpat")
                if($patk){
                  try{
                    $sv=$patk.GetValue('State',$null)
                    if($null -eq $sv -or [int]$sv -eq 1){
                      $uv=$patk.GetValue('Uninstallable',$null)
                      return @{known=$true;applied=$true;uninstallable=$(if($null -ne $uv){[int]$uv}else{$null})}
                    }
                  }finally{$patk.Close()}
                }
              }finally{$pk.Close()}
            }
            if($sawProd){return @{known=$true;applied=$false;uninstallable=$null}}
          }finally{$uk.Close()}
        }
      }finally{$rk.Close()}
    }catch{}
  }
  try{
    $en=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'EnumKey' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$ud} -ErrorAction Stop
    if($en.ReturnValue -eq 0){
      $sawProd=$false
      foreach($sid in $en.sNames){
        $pp="$ud\$sid\Products\$cp"
        $pe=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'EnumKey' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$pp} -ErrorAction SilentlyContinue
        if($pe -and $pe.ReturnValue -eq 0){
          $sawProd=$true
          $patp="$pp\Patches\$cpat"
          $sr=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetDWORDValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$patp;sValueName='State'} -ErrorAction SilentlyContinue
          if($sr -and $sr.ReturnValue -eq 0 -and ([int]$sr.uValue -eq 1)){
            $ur=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetDWORDValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$patp;sValueName='Uninstallable'} -ErrorAction SilentlyContinue
            return @{known=$true;applied=$true;uninstallable=$(if($ur -and $ur.ReturnValue -eq 0){[int]$ur.uValue}else{$null})}
          }
          $pkChk=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'EnumValues' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$patp} -ErrorAction SilentlyContinue
          if($pkChk -and $pkChk.ReturnValue -eq 0 -and (-not $sr -or $sr.ReturnValue -ne 0)){
            $ur=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetDWORDValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$patp;sValueName='Uninstallable'} -ErrorAction SilentlyContinue
            return @{known=$true;applied=$true;uninstallable=$(if($ur -and $ur.ReturnValue -eq 0){[int]$ur.uValue}else{$null})}
          }
        }
      }
      if($sawProd){return @{known=$true;applied=$false;uninstallable=$null}}
    }
  }catch{}
  return @{known=$false;applied=$true;uninstallable=$null}
}
function Remove-RemoteArpKey($cim,$targetName,$entry){
  if(-not $entry -or -not $entry.subKeyPath){return $false}
  if(-not $cred){
    try{
      $rk=[Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine',$targetName)
      try{
        $pk=$rk.OpenSubKey($entry.parentPath,$true)
        if($pk){
          try{$pk.DeleteSubKeyTree($entry.childName,$false);return $true}finally{$pk.Close()}
        }
      }finally{$rk.Close()}
    }catch{}
  }
  try{
    $dr=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'DeleteKey' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$entry.subKeyPath} -ErrorAction SilentlyContinue
    if($dr -and $dr.ReturnValue -eq 0){return $true}
  }catch{}
  return $false
}
` +
    buildWinRmTlsOptionsPs(180000) +
    String.raw`
$cimWsManOpt=New-CimSessionOption -Protocol Wsman
$cimWsManOpt.Timeout=New-TimeSpan -Seconds 15
$cimWsManOptSsl=New-CimSessionOption -UseSsl
$cimWsManOptSsl.Timeout=New-TimeSpan -Seconds 15
$cimWsManOptSslFallback=New-CimSessionOption -UseSsl -SkipCACheck -SkipCNCheck -SkipRevocationCheck
$cimWsManOptSslFallback.Timeout=New-TimeSpan -Seconds 15
$cimDcomOpt=New-CimSessionOption -Protocol Dcom
$errs=@()
foreach($t in $targets){
  $wsManDown=$false
  $isIp=$t -match '^(\d{1,3}\.){3}\d{1,3}$'
  $authList=if($isIp){@('Negotiate','Default')}elseif($auth -eq 'Kerberos'){@('Kerberos','Default')}elseif($auth -eq 'Negotiate'){@('Negotiate','Default')}else{@('Kerberos','Negotiate','Default')}
  foreach($am in $authList){
    if($am -eq 'Kerberos' -and $isIp){continue}
    try{
      $ia=@{ComputerName=$t;Port=$tPort;Authentication=$am;SessionOption=$winrmSessOpt;ScriptBlock=(Get-Command WinRm-Uninstall).ScriptBlock;ArgumentList=@($pkg,$kb)}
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
      $isOsKb=$false
      $cmdLine=$null
      if($kb -match '^KB(\d{5,8})$'){
        $dig=$Matches[1]
        $hitKb=Get-CimInstance -CimSession $cim -ClassName 'Win32_QuickFixEngineering' -Filter "HotFixID='$kb'" -ErrorAction SilentlyContinue
        if($hitKb){
          $isOsKb=$true
          $cmdLine="wusa.exe /uninstall /kb:$dig /quiet /norestart"
        }
      }
      if($isOsKb){
        $cr=Invoke-CimMethod -CimSession $cim -ClassName 'Win32_Process' -MethodName 'Create' -Arguments @{CommandLine=$cmdLine} -ErrorAction Stop
        if([uint32]$cr.ReturnValue -ne 0){
          [PSCustomObject]@{ok=$false;transport="CIM ($proto)";commandExecuted=$cmdLine;verifiedRemoved=$false;rebootRequired=$false;error="Win32_Process.Create failed on $t with ReturnValue $($cr.ReturnValue)."}|ConvertTo-Json -Compress
          exit 0
        }
        $rpid=[uint32]$cr.ProcessId
        for($i=0;$i -lt 75;$i++){
          Start-Sleep -Seconds 2
          $alive=Get-CimInstance -CimSession $cim -ClassName 'Win32_Process' -Filter "ProcessId=$rpid" -ErrorAction SilentlyContinue
          if(-not $alive){break}
        }
        Start-Sleep -Seconds 3
        $stillKb=Get-CimInstance -CimSession $cim -ClassName 'Win32_QuickFixEngineering' -Filter "HotFixID='$kb'" -ErrorAction SilentlyContinue
        if($stillKb){
          $dismCode='$p=Get-WindowsPackage -Online -ErrorAction SilentlyContinue|Where-Object{$_.PackageName -match ''(?i)'+[regex]::Escape($kb)+''' -and $_.PackageState -eq ''Installed''}|Select-Object -First 1 -ExpandProperty PackageName;if(-not $p){$dl=& dism.exe /online /get-packages /format:list 2>$null;foreach($l in $dl){if($l -match ''(?i)Package Identity\s*:\s*(.*'+[regex]::Escape($kb)+'.*)$''){$p=$Matches[1].Trim();break}}};if($p){$dp=Start-Process dism.exe -ArgumentList @(''/online'',''/remove-package'',(''/packagename:''+$p),''/quiet'',''/norestart'') -WindowStyle Hidden -PassThru;if($dp -and -not $dp.WaitForExit(150000)){try{$dp.Kill()}catch{}}}else{$tn=''PPCim_'';$tn=$tn+[guid]::NewGuid().ToString(''N'').Substring(0,8);try{& schtasks.exe /Create /TN $tn /TR ''wusa.exe /uninstall /kb:'+($kb -replace '^KB','')+' /quiet /norestart'' /SC ONCE /ST 00:00 /RU SYSTEM /F 2>$null|Out-Null;& schtasks.exe /Run /TN $tn 2>$null|Out-Null;for($w=0;$w -lt 60;$w++){Start-Sleep -Seconds 2;$q=(& schtasks.exe /Query /TN $tn /FO CSV /NH 2>$null) -join '''';if($q -notmatch ''Running''){break}}}finally{try{& schtasks.exe /End /TN $tn 2>$null|Out-Null;& schtasks.exe /Delete /TN $tn /F 2>$null|Out-Null}catch{}}}'
          $dismB64=[Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($dismCode))
          $dismPs="powershell.exe -NoProfile -NonInteractive -EncodedCommand $dismB64"
          $dcr=Invoke-CimMethod -CimSession $cim -ClassName 'Win32_Process' -MethodName 'Create' -Arguments @{CommandLine=$dismPs} -ErrorAction SilentlyContinue
          if($dcr -and [uint32]$dcr.ReturnValue -eq 0){
            $dpid=[uint32]$dcr.ProcessId
            for($j=0;$j -lt 60;$j++){
              Start-Sleep -Seconds 2
              $da=Get-CimInstance -CimSession $cim -ClassName 'Win32_Process' -Filter "ProcessId=$dpid" -ErrorAction SilentlyContinue
              if(-not $da){break}
            }
            Start-Sleep -Seconds 2
            $stillKb=Get-CimInstance -CimSession $cim -ClassName 'Win32_QuickFixEngineering' -Filter "HotFixID='$kb'" -ErrorAction SilentlyContinue
          }
          if($stillKb){
            [PSCustomObject]@{ok=$false;transport="CIM ($proto)";commandExecuted=$cmdLine;verifiedRemoved=$false;rebootRequired=$false;error="Uninstall launched on $t ($cmdLine), but $kb is still listed in Win32_QuickFixEngineering (a reboot may be required, update is permanent, or WinRM is needed for wusa.exe)."}|ConvertTo-Json -Compress
            exit 0
          }
        }
      }else{
        $findRes=Find-RemoteApps $cim $t $pkg $kb
        if($findRes.regErr -and $findRes.entries.Count -eq 0){
          $errs+="CIM/$proto($t): $($findRes.regErr)"
          continue
        }
        $entries=@($findRes.entries)
        if($entries.Count -eq 0){
          [PSCustomObject]@{ok=$false;transport="CIM ($proto)";commandExecuted='Remote lookup';verifiedRemoved=$false;rebootRequired=$false;error="Package or patch '$pkg' was not found in HotFix list or Uninstall registry keys on $t."}|ConvertTo-Json -Compress
          exit 0
        }
        $cimCmds=@{}
        $cimLines=@()
        $lastOffice=$false
        $permErr=$null
        foreach($entry in $entries){
          $bc=Build-SilentCmd $entry
          if(-not $bc){continue}
          $cl=$bc.line
          $lastOffice=[bool]$bc.isOfficePatch
          $pg=$bc.patchGuid
          $prg=$bc.prodGuid
          if(-not $cimCmds.ContainsKey($cl.ToLowerInvariant())){
            $cimCmds[$cl.ToLowerInvariant()]=$true
            $cimLines+=$cl
            $cr=Invoke-CimMethod -CimSession $cim -ClassName 'Win32_Process' -MethodName 'Create' -Arguments @{CommandLine=$cl} -ErrorAction Stop
            if([uint32]$cr.ReturnValue -ne 0){
              [PSCustomObject]@{ok=$false;transport="CIM ($proto)";commandExecuted=$cl;verifiedRemoved=$false;rebootRequired=$false;error="Win32_Process.Create failed on $t with ReturnValue $($cr.ReturnValue)."}|ConvertTo-Json -Compress
              exit 0
            }
            $rpid=[uint32]$cr.ProcessId
            for($i=0;$i -lt 75;$i++){
              Start-Sleep -Seconds 2
              $alive=Get-CimInstance -CimSession $cim -ClassName 'Win32_Process' -Filter "ProcessId=$rpid" -ErrorAction SilentlyContinue
              if(-not $alive){
                if($pg){
                  $msiChild=Get-CimInstance -CimSession $cim -ClassName 'Win32_Process' -Filter "Name='msiexec.exe'" -ErrorAction SilentlyContinue|Where-Object{$_.CommandLine -and $_.CommandLine -match [regex]::Escape($pg)}
                  if(-not $msiChild){break}
                }else{break}
              }
            }
            Start-Sleep -Seconds 3
          }
          if($bc.isOfficePatch -and $prg -and $pg){
            $rmsi=Test-RemoteMsiPatch $cim $t $prg $pg
            if($rmsi.applied){
              if($rmsi.uninstallable -eq 0){
                $permErr="Update '$pkg' on $t is marked permanent (Uninstallable=0) by Microsoft Office/Windows Installer and cannot be removed."
              }else{
                $altCl="msiexec.exe /i $prg MSIPATCHREMOVE=$pg /qn /norestart REBOOT=REALLYSUPPRESS"
                $cimLines+=$altCl
                $acr=Invoke-CimMethod -CimSession $cim -ClassName 'Win32_Process' -MethodName 'Create' -Arguments @{CommandLine=$altCl} -ErrorAction SilentlyContinue
                if($acr -and [uint32]$acr.ReturnValue -eq 0){
                  $apid=[uint32]$acr.ProcessId
                  for($k=0;$k -lt 60;$k++){
                    Start-Sleep -Seconds 2
                    $aa=Get-CimInstance -CimSession $cim -ClassName 'Win32_Process' -Filter "ProcessId=$apid" -ErrorAction SilentlyContinue
                    if(-not $aa){
                      $mc=Get-CimInstance -CimSession $cim -ClassName 'Win32_Process' -Filter "Name='msiexec.exe'" -ErrorAction SilentlyContinue|Where-Object{$_.CommandLine -and $_.CommandLine -match [regex]::Escape($pg)}
                      if(-not $mc){break}
                    }
                  }
                  Start-Sleep -Seconds 2
                  $rmsi=Test-RemoteMsiPatch $cim $t $prg $pg
                  if($rmsi.applied -and $rmsi.uninstallable -eq 0){
                    $permErr="Update '$pkg' on $t is marked permanent (Uninstallable=0) by Microsoft Office/Windows Installer and cannot be removed."
                  }
                }
              }
            }
            if($rmsi.known -and -not $rmsi.applied -and ($bc.isOarp -or ($entry.childName -match ('(?i)'+[regex]::Escape($pg))))){
              [void](Remove-RemoteArpKey $cim $t $entry)
            }
          }
        }
        if($cimLines.Count -eq 0){
          [PSCustomObject]@{ok=$false;transport="CIM ($proto)";commandExecuted='Remote registry lookup';verifiedRemoved=$false;rebootRequired=$false;error="No uninstall command found for '$pkg' on $t."}|ConvertTo-Json -Compress
          exit 0
        }
        $cmdLine=($cimLines -join '; ')
        $stillFind=Find-RemoteApps $cim $t $pkg $kb
        if($stillFind.entries.Count -gt 0){
          if($permErr){
            [PSCustomObject]@{ok=$false;transport="CIM ($proto)";commandExecuted=$cmdLine;verifiedRemoved=$false;rebootRequired=$false;error=$permErr}|ConvertTo-Json -Compress
            exit 0
          }
          $hint=''
          if($lastOffice){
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
`
  ).trim();
}
