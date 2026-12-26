import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import type { Asset, UpdateItem } from '../../shared/types/index.ts';
import { extractKbId } from '../../shared/uninstall.ts';
import {
  type AdapterLog,
  type DeploymentExecutionResult,
  type StagedLocalPatchRef,
  type VerificationResult,
  failDeploy,
} from '../adapters/types.ts';
import { compareComparableVersions, isComparableVersion } from '../adapters/versions.ts';
import { parseJsonSafe, runPowerShellPlain } from '../inventory/helpers.ts';
import { sanitizePatchFilename } from '../patch-repo/paths.ts';
import {
  WINRM_PS_CONFIG_PRELUDE,
  type VaultedCredentialContext,
  buildWinRmConnectionConfig,
  buildWinRmShortErrPs,
  buildWinRmTlsOptionsPs,
  extractPrimaryTargetHost,
  formatFriendlyWindowsScanError,
  isSafeRemoteHost,
} from './context.ts';

interface RawRemoteDeployPayload {
  ok?: boolean;
  transport?: string | null;
  rebootRequired?: boolean;
  alreadyInstalled?: boolean;
  commandExecuted?: string | null;
  details?: string | null;
  error?: string | null;
}

interface RawRemoteVerifyPayload {
  ok?: boolean;
  verified?: boolean;
  transport?: string | null;
  method?: string | null;
  detectedVersion?: string | null;
  rebootPending?: boolean;
  installPending?: boolean;
  evidence?: string | null;
  error?: string | null;
}

function resolveUpdateMetadataForWindows(asset: Asset, update: UpdateItem) {
  const kbId =
    extractKbId(update.externalId) ||
    extractKbId(update.bulletinId || '') ||
    extractKbId(update.title) ||
    '';
  const pendingMatch = (asset.pendingUpdates ?? []).find((p) => {
    if (kbId && p.kbId && p.kbId.toUpperCase() === kbId) return true;
    if (
      update.sourceUpdateId &&
      p.sourceUpdateId &&
      p.sourceUpdateId.toLowerCase() === update.sourceUpdateId.toLowerCase()
    ) {
      return true;
    }
    return p.title.trim().toLowerCase() === update.title.trim().toLowerCase();
  });
  const sourceUpdateId = update.sourceUpdateId || pendingMatch?.sourceUpdateId || '';
  const productHints = Array.from(
    new Set(
      [
        ...(update.affectedProducts || []),
        pendingMatch?.title || '',
        update.title,
      ]
        .map((s) => s.trim())
        .filter((s) => s.length >= 2)
    )
  ).slice(0, 8);

  return { kbId, pendingMatch, sourceUpdateId, productHints };
}

/**
 * Built with String.raw so PowerShell regex tokens (\d, \s, \., \{, \}) are preserved verbatim
 * and never stripped by JS template-literal escaping.
 */
export function buildRemoteWindowsDeployPsScript(): string {
  return (
    WINRM_PS_CONFIG_PRELUDE +
    String.raw`
$isLocal=[bool]$cfg.local
$kb=[string]$cfg.kbId
$extId=[string]$cfg.externalId
$uTitle=[string]$cfg.updateTitle
$uType=[string]$cfg.updateType
$srcUid=[string]$cfg.sourceUpdateId
$targetVer=[string]$cfg.targetVersion
$hints=@($cfg.productHints|Where-Object{$_})
$stagedLocal=[string]$cfg.stagedFilePath
$stagedName=[string]$cfg.stagedFilename
$stagedSha=[string]$cfg.stagedSha256
$reqAuthSig=[bool]$cfg.requireAuthenticode
` +
    buildWinRmShortErrPs(240) +
    String.raw`
$execStagedOrWua={
  param(
    [string]$filePath,
    [string]$fileName,
    [string]$expectedSha,
    [string]$kbId,
    [string]$externalId,
    [string]$updateTitle,
    [string]$updateType,
    [string]$sourceUpdateId,
    [string]$targetVersion,
    [string]$hintsJoined,
    [string]$workDir,
    [bool]$runningLocally,
    [bool]$requireAuthenticode
  )
  $ErrorActionPreference='Stop'
  $ProgressPreference='SilentlyContinue'

  function Test-RbReg {
    foreach($rp in @(
      'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
      'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending',
      'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )){
      if(Test-Path $rp -ErrorAction SilentlyContinue){return $true}
    }
    return $false
  }

  function Get-ProductMatches([string]$joined){
    $arr=@()
    if($joined){
      foreach($p in ($joined -split '\|')){
        $t=$p.Trim()
        if($t.Length -ge 2){$arr+=$t}
      }
    }
    return $arr
  }

  function Invoke-WuaViaSystemTask([string]$kbArg,[string]$uidArg,[string]$titleArg,[string]$extArg,[string]$taskWorkDir,[bool]$directRun){
    $wuaDir=$taskWorkDir
    $ownWuaDir=$false
    if(-not $directRun -and ($taskWorkDir -match '\s' -or -not $taskWorkDir)){
      try{
        $candDir=Join-Path (Join-Path $env:SystemRoot 'Temp') ('pp-wua-' + [guid]::NewGuid().ToString('N').Substring(0,8))
        New-Item -ItemType Directory -Path $candDir -Force -ErrorAction Stop|Out-Null
        $wuaDir=$candDir
        $ownWuaDir=$true
      }catch{}
    }
    $outJson=Join-Path $wuaDir ('wua-res-' + [guid]::NewGuid().ToString('N').Substring(0,8) + '.json')
    $psFile=Join-Path $wuaDir ('wua-run-' + [guid]::NewGuid().ToString('N').Substring(0,8) + '.ps1')
    $kbDig=if($kbArg -match '^KB(\d{4,8})$'){$Matches[1]}else{''}

    $wuaInner = @'
param($kbIn,$kbDigIn,$uidIn,$titleIn,$extIn,$outPath)
$ErrorActionPreference='Stop'
function SafeMsg($m){if(-not $m){return 'Unknown error'};return (([string]$m) -replace '[\r\n\s]+',' ').Trim()}
try{
  $ses=New-Object -ComObject Microsoft.Update.Session
  $srch=$ses.CreateUpdateSearcher()
  try{
    $sm=$ses.CreateUpdateServiceManager()
    $hasWsus=$false;$hasMu=$false
    foreach($svc in $sm.Services){
      if($svc.IsManaged){$hasWsus=$true}
      if($svc.ServiceID -eq '7971f918-a847-4430-9279-4a52d1efe18d'){$hasMu=$true}
    }
    if($hasMu -and -not $hasWsus){$srch.ServerSelection=3;$srch.ServiceID='7971f918-a847-4430-9279-4a52d1efe18d'}
  }catch{}
  $res=$null
  try{
    $res=$srch.Search('IsInstalled=0 and IsHidden=0')
  }catch{
    $srch.Online=$false
    $res=$srch.Search('IsInstalled=0 and IsHidden=0')
  }
  $coll=New-Object -ComObject Microsoft.Update.UpdateColl
  $matchedTitles=@()
  $normTarget=($titleIn -replace '\s+',' ').Trim().ToLowerInvariant()
  foreach($u in $res.Updates){
    $hit=$false
    $uUid='';try{$uUid=([string]$u.Identity.UpdateID).Trim().ToLowerInvariant()}catch{}
    if($uidIn -and $uUid -and $uUid -eq $uidIn.Trim().ToLowerInvariant()){$hit=$true}
    if(-not $hit -and $kbDigIn){
      foreach($k in $u.KBArticleIDs){if(([string]$k).Trim() -eq $kbDigIn){$hit=$true;break}}
      if(-not $hit -and ([string]$u.Title) -match ('(?i)\b' + [regex]::Escape($kbIn) + '\b')){$hit=$true}
    }
    if(-not $hit -and $normTarget){
      $ut=(([string]$u.Title) -replace '\s+',' ').Trim().ToLowerInvariant()
      if($ut -eq $normTarget){$hit=$true}
    }
    if($hit){
      if(-not $u.EulaAccepted){try{$u.AcceptEula()}catch{}}
      [void]$coll.Add($u)
      $matchedTitles+=[string]$u.Title
    }
  }
  if($coll.Count -eq 0){
    [PSCustomObject]@{ok=$false;notFound=$true;rebootRequired=$false;commandExecuted='Windows Update Agent search';details=$null;error="$extArg is not currently listed as pending in Windows Update on $env:COMPUTERNAME."}|ConvertTo-Json -Compress|Set-Content -LiteralPath $outPath -Encoding UTF8
    exit 0
  }
  $dl=$ses.CreateUpdateDownloader()
  $dl.Updates=$coll
  $dlRes=$dl.Download()
  if($dlRes.ResultCode -ne 2 -and $dlRes.ResultCode -ne 3){
    [PSCustomObject]@{ok=$false;notFound=$false;rebootRequired=$false;commandExecuted='WUA UpdateDownloader';details=$null;error="Windows Update download failed with ResultCode $($dlRes.ResultCode) (HResult $($dlRes.HResult)) for $extArg."}|ConvertTo-Json -Compress|Set-Content -LiteralPath $outPath -Encoding UTF8
    exit 0
  }
  $inst=$ses.CreateUpdateInstaller()
  $inst.Updates=$coll
  $instRes=$inst.Install()
  $okCode=($instRes.ResultCode -eq 2 -or $instRes.ResultCode -eq 3)
  [PSCustomObject]@{
    ok=$okCode;notFound=$false;rebootRequired=[bool]$instRes.RebootRequired
    commandExecuted="Windows Update Agent ($($coll.Count) update(s))"
    details="Installed $($matchedTitles -join ', ') via Windows Update Agent (ResultCode $($instRes.ResultCode))."
    error=$(if($okCode){$null}else{"Windows Update installer returned ResultCode $($instRes.ResultCode) (HResult $($instRes.HResult)) for $extArg."})
  }|ConvertTo-Json -Compress|Set-Content -LiteralPath $outPath -Encoding UTF8
}catch{
  [PSCustomObject]@{ok=$false;notFound=$false;rebootRequired=$false;commandExecuted='Windows Update Agent';details=$null;error=(SafeMsg $_.Exception.Message)}|ConvertTo-Json -Compress|Set-Content -LiteralPath $outPath -Encoding UTF8
}
'@

    if($directRun){
      $sb=[ScriptBlock]::Create($wuaInner)
      & $sb $kbArg $kbDig $uidArg $titleArg $extArg $outJson
      if(Test-Path -LiteralPath $outJson){
        return (Get-Content -LiteralPath $outJson -Raw | ConvertFrom-Json)
      }
      return [PSCustomObject]@{ok=$false;notFound=$false;rebootRequired=$false;commandExecuted='Windows Update Agent';details=$null;error='Windows Update script produced no output.'}
    }

    Set-Content -LiteralPath $psFile -Value $wuaInner -Encoding UTF8
    $argJsonPath=Join-Path $wuaDir ('wua-args-' + [guid]::NewGuid().ToString('N').Substring(0,8) + '.json')
    [PSCustomObject]@{kbIn=$kbArg;kbDigIn=$kbDig;uidIn=$uidArg;titleIn=$titleArg;extIn=$extArg;outPath=$outJson}|ConvertTo-Json -Compress|Set-Content -LiteralPath $argJsonPath -Encoding UTF8

    $wrapFile=Join-Path $wuaDir ('wua-wrap-' + [guid]::NewGuid().ToString('N').Substring(0,8) + '.ps1')
    $escArgJson=$argJsonPath.Replace("'","''")
    $escPsFile=$psFile.Replace("'","''")
    $wrapBody = '$a = Get-Content -LiteralPath ''' + $escArgJson + ''' -Raw | ConvertFrom-Json' + [Environment]::NewLine + '& ''' + $escPsFile + ''' $a.kbIn $a.kbDigIn $a.uidIn $a.titleIn $a.extIn $a.outPath'
    Set-Content -LiteralPath $wrapFile -Value $wrapBody -Encoding UTF8

    $taskName='PPWUA_' + [guid]::NewGuid().ToString('N').Substring(0,10)
    $quotedWrap=if($wrapFile -match '\s'){'"' + $wrapFile + '"'}else{$wrapFile}
    $trCmd='powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + $quotedWrap
    try{
      $cOut=& schtasks.exe /Create /TN $taskName /TR $trCmd /SC ONCE /ST 00:00 /RU SYSTEM /F 2>&1
      if($LASTEXITCODE -ne 0){
        return [PSCustomObject]@{ok=$false;notFound=$false;rebootRequired=$false;commandExecuted='schtasks.exe /Create';details=$null;error="Failed to register SYSTEM update task: $($cOut -join ' ')"}
      }
      $rOut=& schtasks.exe /Run /TN $taskName 2>&1
      if($LASTEXITCODE -ne 0){
        return [PSCustomObject]@{ok=$false;notFound=$false;rebootRequired=$false;commandExecuted='schtasks.exe /Run';details=$null;error="Failed to launch SYSTEM update task: $($rOut -join ' ')"}
      }
      for($i=0;$i -lt 120;$i++){
        if(Test-Path -LiteralPath $outJson){
          Start-Sleep -Milliseconds 300
          $rawTxt=(Get-Content -LiteralPath $outJson -Raw -ErrorAction SilentlyContinue)
          if($rawTxt){
            try{return ($rawTxt|ConvertFrom-Json)}catch{}
          }
        }
        Start-Sleep -Seconds 2
      }
      return [PSCustomObject]@{ok=$false;notFound=$false;rebootRequired=$false;commandExecuted="schtasks /Run $taskName";details=$null;error="Timed out waiting for Windows Update Agent to install $extArg on $env:COMPUTERNAME."}
    }finally{
      try{& schtasks.exe /End /TN $taskName 2>$null|Out-Null;& schtasks.exe /Delete /TN $taskName /F 2>$null|Out-Null}catch{}
      foreach($tf in @($outJson,$psFile,$argJsonPath,$wrapFile)){
        if($tf -and (Test-Path -LiteralPath $tf)){try{Remove-Item -LiteralPath $tf -Force -ErrorAction SilentlyContinue}catch{}}
      }
      if($ownWuaDir -and (Test-Path -LiteralPath $wuaDir)){
        try{Remove-Item -LiteralPath $wuaDir -Recurse -Force -ErrorAction SilentlyContinue}catch{}
      }
    }
  }

  function Invoke-ProcBounded([string]$exe,[string[]]$argList,[int]$timeoutMs=240000){
    $quoted=@($argList|ForEach-Object{
      $a=[string]$_
      if($a.Length -eq 0){'""'}
      elseif($a -match '[\s"]'){
        $esc=$a -replace '(\\*)"','$1$1\"'
        $esc=$esc -replace '(\\+)$','$1$1'
        '"'+$esc+'"'
      }else{$a}
    })
    $psi=New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName=$exe
    $wd=Split-Path -Parent $exe
    if($wd -and (Test-Path -LiteralPath $wd -ErrorAction SilentlyContinue)){$psi.WorkingDirectory=$wd}
    $psi.Arguments=($quoted -join ' ')
    $psi.UseShellExecute=$false
    $psi.CreateNoWindow=$true
    $p=[System.Diagnostics.Process]::Start($psi)
    if(-not $p){return -1}
    if(-not $p.WaitForExit($timeoutMs)){
      try{$p.Kill()}catch{}
      return 1460
    }
    return [int]$p.ExitCode
  }

  function Install-StagedArchiveOrBinary([string]$targetFile,[string]$displayName,[string]$stageDir){
    $ext=[System.IO.Path]::GetExtension($targetFile).ToLowerInvariant()
    if($ext -in @('.msu','.cab','.msi','.msp','.exe','.msix','.msixbundle','.appx')){
      try{
        $sig=Get-AuthenticodeSignature -LiteralPath $targetFile -ErrorAction Stop
        $st=[string]$sig.Status
        if($st -eq 'HashMismatch' -or $st -eq 'NotTrusted'){
          return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted='Get-AuthenticodeSignature';details=$null;error="Authenticode signature check failed ($st) for $displayName on $env:COMPUTERNAME."}
        }
        if($requireAuthenticode -and $st -ne 'Valid'){
          return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted='Get-AuthenticodeSignature';details=$null;error="Authenticode policy blocked unsigned or untrusted installer $displayName (status: $st)."}
        }
      }catch{
        if($requireAuthenticode){
          return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted='Get-AuthenticodeSignature';details=$null;error="Authenticode verification error for $($displayName): $(Short-Err $_.Exception.Message)"}
        }
      }
    }
    if($ext -eq '.msu'){
      if($kbId -match '^KB\d{4,8}$' -and (Get-HotFix -Id $kbId -ErrorAction SilentlyContinue)){
        return [PSCustomObject]@{ok=$true;rebootRequired=$false;alreadyInstalled=$true;commandExecuted="Get-HotFix -Id $kbId";details="$kbId is already installed on $env:COMPUTERNAME.";error=$null}
      }
      $cabDir=Join-Path $stageDir 'cabs'
      New-Item -ItemType Directory -Path $cabDir -Force|Out-Null
      $expCode=Invoke-ProcBounded 'expand.exe' @('-F:*',$targetFile,$cabDir) 120000
      $cabs=@(Get-ChildItem -LiteralPath $cabDir -Filter '*.cab' -Recurse -ErrorAction SilentlyContinue|Where-Object{$_.Name -notmatch '^WSUSSCAN\.cab$'})
      if($cabs.Count -gt 0){
        $ordered=@($cabs|Where-Object{$_.Name -match '(?i)ssu|servicing'}) + @($cabs|Where-Object{$_.Name -notmatch '(?i)ssu|servicing'})
        $cmds=@();$anyRb=$false
        foreach($cab in $ordered){
          $dArgs=@('/Online','/Add-Package',('/PackagePath:' + $cab.FullName),'/Quiet','/NoRestart')
          $cmds+=('dism.exe ' + ($dArgs -join ' '))
          $dc=Invoke-ProcBounded 'dism.exe' $dArgs 240000
          if($dc -eq 3010 -or $dc -eq 1641){$anyRb=$true}
          elseif($dc -ne 0 -and $dc -ne 2359302){
            $mArgs=@('/Online','/Add-Package',('/PackagePath:' + $targetFile),'/Quiet','/NoRestart')
            $dc2=Invoke-ProcBounded 'dism.exe' $mArgs 240000
            if($dc2 -eq 3010 -or $dc2 -eq 1641){$anyRb=$true;$cmds+=('dism.exe ' + ($mArgs -join ' '))}
            elseif($dc2 -eq 0 -or $dc2 -eq 2359302){$cmds+=('dism.exe ' + ($mArgs -join ' '))}
            else{
              return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted=($cmds -join '; ');details=$null;error="DISM failed with exit code $dc (MSU direct $dc2) for $($cab.Name)."}
            }
          }
        }
        return [PSCustomObject]@{ok=$true;rebootRequired=($anyRb -or (Test-RbReg));alreadyInstalled=$false;commandExecuted=($cmds -join '; ');details="Installed $($ordered.Count) cabinet package(s) from $displayName via DISM.";error=$null}
      }else{
        $mArgs=@('/Online','/Add-Package',('/PackagePath:' + $targetFile),'/Quiet','/NoRestart')
        $dc=Invoke-ProcBounded 'dism.exe' $mArgs 240000
        if($dc -eq 3010 -or $dc -eq 1641 -or $dc -eq 0 -or $dc -eq 2359302){
          $rb=($dc -eq 3010 -or $dc -eq 1641 -or (Test-RbReg))
          return [PSCustomObject]@{ok=$true;rebootRequired=$rb;alreadyInstalled=($dc -eq 2359302);commandExecuted=('dism.exe ' + ($mArgs -join ' '));details="Processed $displayName via DISM (exit $dc).";error=$null}
        }
        if($runningLocally){
          $wc=Invoke-ProcBounded 'wusa.exe' @($targetFile,'/quiet','/norestart') 240000
          if($wc -eq 0 -or $wc -eq 3010 -or $wc -eq 1641 -or $wc -eq 2359302){
            return [PSCustomObject]@{ok=$true;rebootRequired=($wc -eq 3010 -or $wc -eq 1641);alreadyInstalled=($wc -eq 2359302);commandExecuted="wusa.exe '$displayName' /quiet /norestart";details="Installed $displayName via wusa.exe (exit $wc).";error=$null}
          }
        }
        return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted=('dism.exe ' + ($mArgs -join ' '));error="DISM exited with code $dc (expand.exe exited $expCode) for $displayName."}
      }
    }
    if($ext -eq '.cab'){
      $cArgs=@('/Online','/Add-Package',('/PackagePath:' + $targetFile),'/Quiet','/NoRestart')
      $dc=Invoke-ProcBounded 'dism.exe' $cArgs 240000
      if($dc -eq 0 -or $dc -eq 3010 -or $dc -eq 1641 -or $dc -eq 2359302){
        return [PSCustomObject]@{ok=$true;rebootRequired=($dc -eq 3010 -or $dc -eq 1641 -or (Test-RbReg));alreadyInstalled=($dc -eq 2359302);commandExecuted=('dism.exe ' + ($cArgs -join ' '));details="Installed $displayName via DISM (exit $dc).";error=$null}
      }
      return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted=('dism.exe ' + ($cArgs -join ' '));error="DISM exited with code $dc for $displayName."}
    }
    if($ext -eq '.msi' -or $ext -eq '.msp'){
      $flag=if($ext -eq '.msp'){'/p'}else{'/i'}
      $mArgs=@($flag,$targetFile,'/qn','/norestart')
      $mc=Invoke-ProcBounded 'msiexec.exe' $mArgs 240000
      if($mc -eq 0 -or $mc -eq 3010 -or $mc -eq 1641){
        return [PSCustomObject]@{ok=$true;rebootRequired=($mc -eq 3010 -or $mc -eq 1641);alreadyInstalled=$false;commandExecuted="msiexec.exe $flag '$displayName' /qn /norestart";details="Installed $displayName via Windows Installer (exit $mc).";error=$null}
      }
      return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted="msiexec.exe $flag '$displayName' /qn /norestart";error="msiexec.exe exited with code $mc for $displayName."}
    }
    if($ext -eq '.msix' -or $ext -eq '.msixbundle' -or $ext -eq '.appx'){
      Add-AppxPackage -Path $targetFile -ErrorAction Stop
      return [PSCustomObject]@{ok=$true;rebootRequired=$false;alreadyInstalled=$false;commandExecuted="Add-AppxPackage -Path '$displayName'";details="Installed modern package $displayName.";error=$null}
    }
    if($ext -eq '.exe'){
      $ec=Invoke-ProcBounded $targetFile @('/quiet','/norestart') 240000
      if($ec -eq 0 -or $ec -eq 3010 -or $ec -eq 1641){
        return [PSCustomObject]@{ok=$true;rebootRequired=($ec -eq 3010 -or $ec -eq 1641);alreadyInstalled=$false;commandExecuted="'$displayName' /quiet /norestart";details="Executed silent installer $displayName (exit $ec).";error=$null}
      }
      return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted="'$displayName' /quiet /norestart";error="Installer $displayName exited with code $ec."}
    }
    if($ext -eq '.zip'){
      $zDir=Join-Path $stageDir 'zip'
      Expand-Archive -LiteralPath $targetFile -DestinationPath $zDir -Force
      $infs=@(Get-ChildItem -LiteralPath $zDir -Filter '*.inf' -Recurse -ErrorAction SilentlyContinue)
      if($infs.Count -gt 0){
        $pnpOut=& pnputil.exe /add-driver (Join-Path $zDir '*.inf') /subdirs /install 2>&1
        $pc=$LASTEXITCODE
        if($pc -eq 0 -or $pc -eq 3010 -or $pc -eq 259){
          return [PSCustomObject]@{ok=$true;rebootRequired=($pc -eq 3010);alreadyInstalled=$false;commandExecuted="pnputil.exe /add-driver *.inf /subdirs /install";details="Installed $($infs.Count) driver INF package(s) from $displayName.";error=$null}
        }
        $legacyRb=$false;$legacyOk=$false
        foreach($inf in $infs){
          $lo=& pnputil.exe -i -a $inf.FullName 2>&1
          $lc=$LASTEXITCODE
          if($lc -eq 0 -or $lc -eq 259){$legacyOk=$true}
          elseif($lc -eq 3010){$legacyOk=$true;$legacyRb=$true}
        }
        if($legacyOk){
          return [PSCustomObject]@{ok=$true;rebootRequired=$legacyRb;alreadyInstalled=$false;commandExecuted="pnputil.exe -i -a *.inf";details="Installed driver INF package(s) from $displayName via legacy pnputil.";error=$null}
        }
        return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted='pnputil.exe /add-driver';error="pnputil exited with code $($pc): $($pnpOut -join ' ')"}
      }
      $nested=Get-ChildItem -LiteralPath $zDir -File -Recurse -ErrorAction SilentlyContinue|Where-Object{$_.Extension -match '^\.(msu|cab|msi|exe)$'}|Select-Object -First 1
      if($nested){return (Install-StagedArchiveOrBinary $nested.FullName $nested.Name $stageDir)}
      return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted='Expand-Archive';error="Archive $displayName contains no supported .inf, .msu, .cab, .msi, or .exe installer."}
    }
    return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted="Inspect $displayName";error="Unsupported installer extension '$ext' for automated Windows deployment."}
  }

  $ownedDir=$false
  if(-not $workDir){
    $workDir=Join-Path $env:TEMP ('pp-dep-' + [guid]::NewGuid().ToString('N').Substring(0,8))
    New-Item -ItemType Directory -Path $workDir -Force|Out-Null
    $ownedDir=$true
  }

  try{
    if($filePath){
      if(-not (Test-Path -LiteralPath $filePath)){
        return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted='Check staged file';details=$null;error="Staged installer file not found on target at $filePath."}
      }
      if($expectedSha){
        $liveSha=(Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if($liveSha -ne $expectedSha.ToLowerInvariant()){
          return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted='SHA-256 verification';details=$null;error="Staged installer SHA-256 mismatch on $env:COMPUTERNAME (expected $($expectedSha.Substring(0,12))..., got $($liveSha.Substring(0,12))...)."}
        }
      }
      $blSuspended=$false
      try{
        if($updateType -eq 'Firmware' -and (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)){
          $blVol=Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue
          if($blVol -and [string]$blVol.ProtectionStatus -eq 'On'){
            Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 1 -ErrorAction Stop | Out-Null
            $blSuspended=$true
          }
        }
        $instOut=(Install-StagedArchiveOrBinary $filePath $fileName $workDir)
        if($blSuspended -and -not $instOut.rebootRequired){
          try{Resume-BitLocker -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue | Out-Null}catch{}
          $blSuspended=$false
        }
        return $instOut
      }finally{
        if($blSuspended){
          try{Resume-BitLocker -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue | Out-Null}catch{}
        }
      }
    }

    if($kbId -match '^KB\d{4,8}$'){
      if(Get-HotFix -Id $kbId -ErrorAction SilentlyContinue){
        return [PSCustomObject]@{ok=$true;rebootRequired=$false;alreadyInstalled=$true;commandExecuted="Get-HotFix -Id $kbId";details="$kbId is already installed on $env:COMPUTERNAME.";error=$null}
      }
    }

    $wuaOut=Invoke-WuaViaSystemTask $kbId $sourceUpdateId $updateTitle $externalId $workDir $runningLocally
    if($wuaOut.ok){return $wuaOut}

    if($updateType -eq 'Application Update'){
      $wgCands=@();$apxDenied=$false
      $wgCmd=Get-Command 'winget.exe' -ErrorAction SilentlyContinue
      if($wgCmd -and $wgCmd.Source){$wgCands+=[string]$wgCmd.Source}
      try{
        foreach($ax in (@(Get-AppxPackage -Name 'Microsoft.DesktopAppInstaller' -AllUsers -ErrorAction Stop)+@(Get-AppxPackage -Name 'Microsoft.DesktopAppInstaller' -ErrorAction SilentlyContinue))){
          if($ax -and $ax.InstallLocation){
            $ep=Join-Path $ax.InstallLocation 'winget.exe'
            if(($wgCands -notcontains $ep) -and (Test-Path -LiteralPath $ep -ErrorAction SilentlyContinue)){$wgCands+=$ep}
          }
        }
      }catch{if(([string]$_.Exception.Message) -match 'access is denied|unauthorized'){$apxDenied=$true}}
      foreach($c in @(Get-ChildItem 'C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*__8wekyb3d8bbwe\winget.exe' -ErrorAction SilentlyContinue|Sort-Object LastWriteTime -Descending)){
        if($wgCands -notcontains $c.FullName){$wgCands+=$c.FullName}
      }
      $sawWgDenied=$false
      foreach($hint in (Get-ProductMatches $hintsJoined)){
        $wArgs=@('upgrade','--name',$hint,'--exact','--silent','--accept-package-agreements','--accept-source-agreements','--disable-interactivity')
        foreach($cand in $wgCands){
          try{
            $wc=Invoke-ProcBounded $cand $wArgs 240000
            if($wc -eq 0 -or $wc -eq -1978335189){
              return [PSCustomObject]@{ok=$true;rebootRequired=$false;alreadyInstalled=($wc -eq -1978335189);commandExecuted="winget.exe upgrade --name '$hint' --exact --silent";details="Upgraded $hint via winget on $env:COMPUTERNAME.";error=$null}
            }
          }catch{
            if(([string]$_.Exception.Message) -match 'access is denied|unauthorized|cannot be accessed'){$sawWgDenied=$true}
          }
        }
      }
      $wid=[Security.Principal.WindowsIdentity]::GetCurrent()
      $isAdm=([Security.Principal.WindowsPrincipal]$wid).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
      $isSys=($wid.User.Value -eq 'S-1-5-18')
      if(($sawWgDenied -or $apxDenied) -and -not $isSys -and $isAdm){
        $wgDir=Join-Path (Join-Path $env:SystemRoot 'Temp') ('pp-wgd-'+[guid]::NewGuid().ToString('N').Substring(0,8))
        New-Item -ItemType Directory -Path $wgDir -Force|Out-Null
        $outJ=Join-Path $wgDir 'out.json';$psF=Join-Path $wgDir 'run.ps1';$tn='PPWGD_'+[guid]::NewGuid().ToString('N').Substring(0,10)
        $hintsEsc=($hintsJoined -replace "'","''")
        $outEsc=($outJ -replace "'","''")
        $sysScript=@(
          '$ErrorActionPreference=''Stop''',
          ('$out='''+$outEsc+''''),
          ('$hj='''+$hintsEsc+''''),
          'try{',
          '  $b=$null;$ax=@(Get-AppxPackage -Name ''Microsoft.DesktopAppInstaller'' -AllUsers -ErrorAction SilentlyContinue|Select-Object -First 1)',
          '  if($ax.Count -gt 0 -and $ax[0].InstallLocation){$p=Join-Path $ax[0].InstallLocation ''winget.exe'';if(Test-Path -LiteralPath $p){$b=$p}}',
          '  if(-not $b){$c=@(Get-ChildItem ''C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*__8wekyb3d8bbwe\winget.exe'' -ErrorAction SilentlyContinue|Sort-Object LastWriteTime -Descending|Select-Object -First 1);if($c.Count -gt 0){$b=$c[0].FullName}}',
          '  if(-not $b){[PSCustomObject]@{ok=$false}|ConvertTo-Json -Compress|Set-Content -LiteralPath $out -Encoding UTF8;exit 0}',
          '  foreach($h in ($hj -split ''\|'')){',
          '    $t=$h.Trim();if($t.Length -lt 2){continue}',
          '    $esc=($t -replace ''(\\*)"'',''$1$1\"'') -replace ''(\\+)$'',''$1$1''',
          '    $q=if($t -match ''[\s"]''){''"''+$esc+''"''}else{$t}',
          '    $psi=New-Object System.Diagnostics.ProcessStartInfo;$psi.FileName=$b;$psi.WorkingDirectory=(Split-Path -Parent $b)',
          '    $psi.Arguments=("upgrade --name $q --exact --silent --accept-package-agreements --accept-source-agreements --disable-interactivity")',
          '    $psi.UseShellExecute=$false;$psi.CreateNoWindow=$true',
          '    $pr=[System.Diagnostics.Process]::Start($psi);$null=$pr.WaitForExit(210000)',
          '    $ec=if(-not $pr.HasExited){try{$pr.Kill()}catch{};1460}else{[int]$pr.ExitCode}',
          '    if($ec -eq 0 -or $ec -eq -1978335189){[PSCustomObject]@{ok=$true;code=$ec;hint=$t}|ConvertTo-Json -Compress|Set-Content -LiteralPath $out -Encoding UTF8;exit 0}',
          '  }',
          '  [PSCustomObject]@{ok=$false}|ConvertTo-Json -Compress|Set-Content -LiteralPath $out -Encoding UTF8',
          '}catch{[PSCustomObject]@{ok=$false;err=$_.Exception.Message}|ConvertTo-Json -Compress|Set-Content -LiteralPath $out -Encoding UTF8}'
        )
        try{
          Set-Content -LiteralPath $psF -Value ($sysScript -join [Environment]::NewLine) -Encoding UTF8
          $qPs=if($psF -match '\s'){'"'+$psF+'"'}else{$psF}
          $null=& schtasks.exe /Create /TN $tn /TR ('powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '+$qPs) /SC ONCE /ST 00:00 /RU SYSTEM /F 2>&1
          if($LASTEXITCODE -eq 0){
            $null=& schtasks.exe /Run /TN $tn 2>&1
            if($LASTEXITCODE -eq 0){
              for($i=0;$i -lt 150;$i++){
                if(Test-Path -LiteralPath $outJ){
                  Start-Sleep -Milliseconds 300
                  $raw=Get-Content -LiteralPath $outJ -Raw -ErrorAction SilentlyContinue
                  if($raw){
                    try{
                      $jr=$raw|ConvertFrom-Json
                      if($jr.ok){
                        $alr=([int]$jr.code -eq -1978335189)
                        return [PSCustomObject]@{ok=$true;rebootRequired=$false;alreadyInstalled=$alr;commandExecuted="winget.exe upgrade --name '$($jr.hint)' --exact --silent";details="Upgraded $($jr.hint) via winget on $env:COMPUTERNAME.";error=$null}
                      }
                      break
                    }catch{}
                  }
                }
                Start-Sleep -Milliseconds 1500
              }
            }
          }
        }finally{
          try{& schtasks.exe /End /TN $tn 2>$null|Out-Null;& schtasks.exe /Delete /TN $tn /F 2>$null|Out-Null}catch{}
          if(Test-Path -LiteralPath $wgDir){try{Remove-Item -LiteralPath $wgDir -Recurse -Force -ErrorAction SilentlyContinue}catch{}}
        }
      }
    }

    $errTxt=if($wuaOut.error){[string]$wuaOut.error}else{"$externalId could not be installed on $env:COMPUTERNAME."}
    if($wuaOut.notFound){
      $errTxt="$errTxt Stage the installer under Patches -> Storage & Sources or configure Windows Update access on this device."
    }
    return [PSCustomObject]@{ok=$false;rebootRequired=$false;alreadyInstalled=$false;commandExecuted=[string]$wuaOut.commandExecuted;details=$null;error=$errTxt}
  }finally{
    if($ownedDir -and (Test-Path -LiteralPath $workDir)){
      try{Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue}catch{}
    }
  }
}

$hintsJoined=($hints -join '|')
if($isLocal){
  $r=& $execStagedOrWua $stagedLocal $stagedName $stagedSha $kb $extId $uTitle $uType $srcUid $targetVer $hintsJoined '' $true $reqAuthSig
  [PSCustomObject]@{
    ok=[bool]$r.ok;transport='Local Host (Windows)';rebootRequired=[bool]$r.rebootRequired
    alreadyInstalled=[bool]$r.alreadyInstalled;commandExecuted=[string]$r.commandExecuted
    details=$r.details;error=$r.error
  }|ConvertTo-Json -Compress
  exit 0
}

` +
    buildWinRmTlsOptionsPs(300000, 15000) +
    String.raw`
$errs=@()
foreach($t in $targets){
  $isIp=$t -match '^(\d{1,3}\.){3}\d{1,3}$'
  $authList=if($isIp){@('Negotiate','Default')}elseif($auth -eq 'Kerberos'){@('Kerberos','Default')}elseif($auth -eq 'Negotiate'){@('Negotiate','Default')}else{@('Kerberos','Negotiate','Default')}
  foreach($am in $authList){
    if($am -eq 'Kerberos' -and $isIp){continue}
    $sess=$null
    $rDir=$null
    try{
      $so=@{ComputerName=$t;Port=$tPort;Authentication=$am;SessionOption=$winrmSessOpt;ErrorAction='Stop'}
      if($cred){$so['Credential']=$cred}
      if($ssl){$so['UseSSL']=$true}
      try{
        $sess=New-PSSession @so
      }catch{
        $sm0=Short-Err $_.Exception.Message
        if($ssl -and ($sm0 -match $winrmCertErrRx)){
          $so['SessionOption']=$winrmSessOptTlsFallback
          $sess=New-PSSession @so
        }else{throw}
      }
      $rFile=''
      if($stagedLocal -and (Test-Path -LiteralPath $stagedLocal)){
        $rDir=Invoke-Command -Session $sess -ScriptBlock {
          $d=Join-Path $env:TEMP ('pp-dep-' + [guid]::NewGuid().ToString('N').Substring(0,8))
          New-Item -ItemType Directory -Path $d -Force|Out-Null
          $d
        }
        $rFile=Join-Path $rDir $stagedName
        Copy-Item -LiteralPath $stagedLocal -Destination $rFile -ToSession $sess -Force
      }
      $res=Invoke-Command -Session $sess -ScriptBlock $execStagedOrWua -ArgumentList @(
        $rFile,$stagedName,$stagedSha,$kb,$extId,$uTitle,$uType,$srcUid,$targetVer,$hintsJoined,$rDir,$false,$reqAuthSig
      )
      if($res){
        [PSCustomObject]@{
          ok=[bool]$res.ok;transport='WinRM';rebootRequired=[bool]$res.rebootRequired
          alreadyInstalled=[bool]$res.alreadyInstalled;commandExecuted=[string]$res.commandExecuted
          details=$res.details;error=$res.error
        }|ConvertTo-Json -Compress
        exit 0
      }
      $errs+="WinRM/$am($t): empty deployment response"
    }catch{
      $sm=Short-Err $_.Exception.Message
      $errs+="WinRM/$am($t): $sm"
      if($sm -match 'cannot connect to the destination|WinRM service|connection.*refused|timed out'){break}
    }finally{
      if($sess -and $rDir){
        try{
          Invoke-Command -Session $sess -ScriptBlock {
            param($d)
            if(-not $d){return}
            for($ri=0;$ri -lt 3;$ri++){
              if(-not (Test-Path -LiteralPath $d)){break}
              Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
              if(Test-Path -LiteralPath $d){Start-Sleep -Milliseconds 300}
            }
          } -ArgumentList @($rDir) -ErrorAction SilentlyContinue
        }catch{}
      }
      if($sess){try{Remove-PSSession -Session $sess -ErrorAction SilentlyContinue}catch{}}
    }
  }
}
[PSCustomObject]@{ok=$false;transport=$null;rebootRequired=$false;alreadyInstalled=$false;commandExecuted='WinRM remote deployment';details=$null;error=($errs -join ' | ')}|ConvertTo-Json -Compress
`
  ).trim();
}

export function buildRemoteWindowsVerifyPsScript(): string {
  return (
    WINRM_PS_CONFIG_PRELUDE +
    String.raw`
$isLocal=[bool]$cfg.local
$kb=[string]$cfg.kbId
$extId=[string]$cfg.externalId
$uTitle=[string]$cfg.updateTitle
$uType=[string]$cfg.updateType
$srcUid=[string]$cfg.sourceUpdateId
$hints=@($cfg.productHints|Where-Object{$_})
` +
    buildWinRmShortErrPs(200) +
    String.raw`
$verifyBlock={
  param([string]$kbId,[string]$externalId,[string]$updateTitle,[string]$updateType,[string]$sourceUpdateId,[string]$hintsJoined)
  $ErrorActionPreference='SilentlyContinue'
  function Test-RbReg {
    foreach($rp in @(
      'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
      'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending',
      'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )){
      if(Test-Path $rp -ErrorAction SilentlyContinue){return $true}
    }
    return $false
  }
  $rb=Test-RbReg
  $osCaption=try{Get-CimInstance -ClassName 'Win32_OperatingSystem' -ErrorAction Stop|Select-Object -First 1}catch{try{Get-WmiObject -Class 'Win32_OperatingSystem' -ErrorAction SilentlyContinue|Select-Object -First 1}catch{$null}}
  $osVer=if($osCaption){"$($osCaption.Caption) ($($osCaption.Version))"}else{'Windows'}

  if($kbId -match '^KB\d{4,8}$'){
    $hf=Get-HotFix -Id $kbId -ErrorAction SilentlyContinue|Select-Object -First 1
    if($hf){
      return [PSCustomObject]@{ok=$true;verified=$true;method='Win32_QuickFixEngineering';detectedVersion=$kbId;rebootPending=$rb;installPending=$false;evidence="Win32_QuickFixEngineering confirmed $kbId installed on $env:COMPUTERNAME ($osVer).";error=$null}
    }
    try{
      $pkg=Get-WindowsPackage -Online -ErrorAction Stop|Where-Object{$_.PackageName -match ('(?i)'+[regex]::Escape($kbId))}|Select-Object -First 1
      if($pkg){
        if($pkg.PackageState -eq 'Installed'){
          return [PSCustomObject]@{ok=$true;verified=$true;method='DISM Get-WindowsPackage';detectedVersion=$kbId;rebootPending=$rb;installPending=$false;evidence="DISM confirmed package $($pkg.PackageName) is Installed on $env:COMPUTERNAME.";error=$null}
        }
        if($pkg.PackageState -eq 'InstallPending'){
          return [PSCustomObject]@{ok=$true;verified=$false;method='DISM Get-WindowsPackage';detectedVersion=$osVer;rebootPending=$true;installPending=$true;evidence="$kbId package $($pkg.PackageName) is InstallPending on $env:COMPUTERNAME.";error="$kbId requires a reboot before it becomes active."}
        }
      }
    }catch{
      $dl=& dism.exe /online /get-packages /format:list 2>$null
      $lastName=$null
      foreach($ln in $dl){
        if($ln -match 'Package Identity\s*:\s*(.+)$'){$lastName=$Matches[1].Trim()}
        elseif($lastName -and $lastName -match ('(?i)'+[regex]::Escape($kbId)) -and $ln -match 'State\s*:\s*(.+)$'){
          $st=$Matches[1].Trim()
          if($st -eq 'Installed'){
            return [PSCustomObject]@{ok=$true;verified=$true;method='DISM /get-packages';detectedVersion=$kbId;rebootPending=$rb;installPending=$false;evidence="DISM confirmed $lastName is Installed on $env:COMPUTERNAME.";error=$null}
          }
          if($st -eq 'Install Pending'){
            return [PSCustomObject]@{ok=$true;verified=$false;method='DISM /get-packages';detectedVersion=$osVer;rebootPending=$true;installPending=$true;evidence="$lastName is Install Pending on $env:COMPUTERNAME.";error="$kbId requires a reboot before verification can pass."}
          }
        }
      }
    }
    try{
      $ses=New-Object -ComObject Microsoft.Update.Session
      $srch=$ses.CreateUpdateSearcher()
      $srch.Online=$false
      $hist=$srch.QueryHistory(0, 40)
      foreach($h in $hist){
        if(([int]$h.ResultCode -eq 2 -or [int]$h.ResultCode -eq 3) -and ([string]$h.Title) -match ('(?i)\b'+[regex]::Escape($kbId)+'\b')){
          return [PSCustomObject]@{ok=$true;verified=$true;method='WUA Update History';detectedVersion=$kbId;rebootPending=$rb;installPending=$false;evidence="Windows Update history confirmed '$($h.Title)' installed on $env:COMPUTERNAME (ResultCode $($h.ResultCode)).";error=$null}
        }
      }
    }catch{}
    return [PSCustomObject]@{ok=$true;verified=$false;method='HotFix / DISM / WUA';detectedVersion=$osVer;rebootPending=$rb;installPending=$false;evidence="$kbId was not detected in Win32_QuickFixEngineering, DISM, or Windows Update history on $env:COMPUTERNAME.";error="$kbId not confirmed installed on $env:COMPUTERNAME"}
  }

  $hintArr=@()
  if($hintsJoined){foreach($h in ($hintsJoined -split '\|')){$t=$h.Trim();if($t.Length -ge 2){$hintArr+=$t.ToLowerInvariant()}}}
  if($updateType -eq 'Application Update' -and $hintArr.Count -gt 0){
    $roots=@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    foreach($r in $roots){
      foreach($it in (Get-ItemProperty -Path $r -ErrorAction SilentlyContinue)){
        $dn=([string]$it.DisplayName).Trim()
        if(-not $dn){continue}
        $dl=$dn.ToLowerInvariant()
        foreach($h in $hintArr){
          if($dl -eq $h -or $dl.Contains($h) -or $h.Contains($dl)){
            $dv=([string]$it.DisplayVersion).Trim()
            return [PSCustomObject]@{ok=$true;verified=$true;method='Registry DisplayVersion';detectedVersion=$(if($dv){$dv}else{'Installed'});rebootPending=$rb;installPending=$false;evidence="Registry confirmed $dn ($dv) installed on $env:COMPUTERNAME.";error=$null}
          }
        }
      }
    }
  }

  try{
    $ses=New-Object -ComObject Microsoft.Update.Session
    $srch=$ses.CreateUpdateSearcher()
    $srch.Online=$false
    $pending=$srch.Search('IsInstalled=0 and IsHidden=0')
    $stillPending=$false
    foreach($u in $pending.Updates){
      $uUid='';try{$uUid=([string]$u.Identity.UpdateID).Trim().ToLowerInvariant()}catch{}
      if($sourceUpdateId -and $uUid -eq $sourceUpdateId.Trim().ToLowerInvariant()){$stillPending=$true;break}
      if($updateTitle -and ([string]$u.Title).Trim().ToLowerInvariant() -eq $updateTitle.Trim().ToLowerInvariant()){$stillPending=$true;break}
    }
    if(-not $stillPending){
      $hist=$srch.QueryHistory(0, 30)
      foreach($h in $hist){
        $ht=([string]$h.Title).Trim().ToLowerInvariant()
        if(([int]$h.ResultCode -eq 2 -or [int]$h.ResultCode -eq 3) -and ($ht -eq $updateTitle.Trim().ToLowerInvariant() -or ($externalId -and $ht.Contains($externalId.Trim().ToLowerInvariant())))){
          return [PSCustomObject]@{ok=$true;verified=$true;method='WUA History';detectedVersion=$osVer;rebootPending=$rb;installPending=$false;evidence="Windows Update history confirmed '$($h.Title)' installed on $env:COMPUTERNAME.";error=$null}
        }
      }
    }else{
      return [PSCustomObject]@{ok=$true;verified=$false;method='WUA Pending Check';detectedVersion=$osVer;rebootPending=$rb;installPending=$false;evidence="$externalId is still listed as pending in Windows Update on $env:COMPUTERNAME.";error="$externalId is still pending on $env:COMPUTERNAME"}
    }
  }catch{}

  return [PSCustomObject]@{ok=$true;verified=$false;method='WinRM Verify';detectedVersion=$osVer;rebootPending=$rb;installPending=$false;evidence="Could not positively confirm installation of $externalId on $env:COMPUTERNAME.";error="Post-install verification did not confirm $externalId on $env:COMPUTERNAME"}
}

$hintsJoined=($hints -join '|')
if($isLocal){
  $r=& $verifyBlock $kb $extId $uTitle $uType $srcUid $hintsJoined
  [PSCustomObject]@{
    ok=[bool]$r.ok;verified=[bool]$r.verified;transport='Local Host (Windows)'
    method=[string]$r.method;detectedVersion=[string]$r.detectedVersion
    rebootPending=[bool]$r.rebootPending;installPending=[bool]$r.installPending
    evidence=[string]$r.evidence;error=$r.error
  }|ConvertTo-Json -Compress
  exit 0
}

` +
    buildWinRmTlsOptionsPs(60000, 12000) +
    String.raw`
$errs=@()
foreach($t in $targets){
  $isIp=$t -match '^(\d{1,3}\.){3}\d{1,3}$'
  $authList=if($isIp){@('Negotiate','Default')}elseif($auth -eq 'Kerberos'){@('Kerberos','Default')}elseif($auth -eq 'Negotiate'){@('Negotiate','Default')}else{@('Kerberos','Negotiate','Default')}
  foreach($am in $authList){
    if($am -eq 'Kerberos' -and $isIp){continue}
    try{
      $ia=@{ComputerName=$t;Port=$tPort;Authentication=$am;SessionOption=$winrmSessOpt;ScriptBlock=$verifyBlock;ArgumentList=@($kb,$extId,$uTitle,$uType,$srcUid,$hintsJoined)}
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
        [PSCustomObject]@{
          ok=[bool]$r.ok;verified=[bool]$r.verified;transport='WinRM'
          method=[string]$r.method;detectedVersion=[string]$r.detectedVersion
          rebootPending=[bool]$r.rebootPending;installPending=[bool]$r.installPending
          evidence=[string]$r.evidence;error=$r.error
        }|ConvertTo-Json -Compress
        exit 0
      }
      $errs+="WinRM/$am($t): empty verification response"
    }catch{
      $sm=Short-Err $_.Exception.Message
      $errs+="WinRM/$am($t): $sm"
      if($sm -match 'cannot connect to the destination|WinRM service|connection.*refused|timed out'){break}
    }
  }
  if($kb -match '^KB\d{4,8}$'){
    $cim=$null
    try{
      $ca=@{ComputerName=$t;ErrorAction='Stop'}
      if($cred){$ca['Credential']=$cred}
      $ca['SessionOption']=(New-CimSessionOption -Protocol Dcom)
      $cim=New-CimSession @ca
      $hfCim=Get-CimInstance -CimSession $cim -ClassName 'Win32_QuickFixEngineering' -Filter "HotFixID='$kb'" -ErrorAction SilentlyContinue|Select-Object -First 1
      if($hfCim){
        [PSCustomObject]@{
          ok=$true;verified=$true;transport='WMI / CIM (DCOM)';method='CIM Win32_QuickFixEngineering'
          detectedVersion=$kb;rebootPending=$false;installPending=$false
          evidence="CIM Win32_QuickFixEngineering confirmed $kb installed on $t.";error=$null
        }|ConvertTo-Json -Compress
        exit 0
      }
    }catch{$errs+="CIM/DCOM($t): $(Short-Err $_.Exception.Message)"}finally{if($cim){try{Remove-CimSession -CimSession $cim -ErrorAction SilentlyContinue}catch{}}}
  }
}
[PSCustomObject]@{ok=$false;verified=$false;transport=$null;method='WinRM Verify';detectedVersion='';rebootPending=$false;installPending=$false;evidence=($errs -join ' | ');error=($errs -join ' | ')}|ConvertTo-Json -Compress
`
  ).trim();
}

export async function runRemoteWindowsDeploy(
  asset: Asset,
  update: UpdateItem,
  stagedPatch: StagedLocalPatchRef | null,
  ctx: VaultedCredentialContext | null,
  options?: { isLocal?: boolean; signal?: AbortSignal; requireAuthenticodeSignature?: boolean }
): Promise<DeploymentExecutionResult> {
  const isLocal = Boolean(options?.isLocal);
  const logs: AdapterLog[] = [
    {
      level: 'INFO',
      message: `${isLocal ? 'Executing local Windows deployment' : 'Connecting via WinRM'} to ${asset.hostname} for ${update.externalId}`,
    },
  ];

  if (os.platform() !== 'win32') {
    return failDeploy(
      'Remote Windows WinRM',
      logs,
      `Direct control-plane deployment for ${update.externalId} on Windows (${asset.connectionMethod}) cannot run from a ${os.platform()} server host without an Online On-Premises Connector (${asset.connectorId}). Run SeefPatchPulse on a Windows host or install an Online On-Premises Connector in the target subnet.`
    );
  }

  let verifiedStaged: StagedLocalPatchRef | null = stagedPatch ?? null;
  if (verifiedStaged) {
    if (!fs.existsSync(verifiedStaged.absolutePath)) {
      return failDeploy(
        'Remote Windows WinRM',
        logs,
        `Staged patch file missing on disk before deployment: ${verifiedStaged.filename}`
      );
    }
    const liveSha = await new Promise<string>((resolve, reject) => {
      const hash = crypto.createHash('sha256');
      const stream = fs.createReadStream(verifiedStaged!.absolutePath);
      stream.on('data', (chunk) => hash.update(chunk));
      stream.on('error', reject);
      stream.on('end', () => resolve(hash.digest('hex')));
    });
    if (liveSha !== verifiedStaged.sha256.toLowerCase()) {
      return failDeploy(
        'Remote Windows WinRM',
        logs,
        `SHA-256 verification failed for ${verifiedStaged.filename} (expected ${verifiedStaged.sha256.slice(0, 12)}..., got ${liveSha.slice(0, 12)}...).`
      );
    }
    logs.push({
      level: 'INFO',
      message: `Verified local repository package ${verifiedStaged.filename} (SHA-256 ${liveSha.slice(0, 12)}...)`,
    });
  }

  const { host, explicitPort, fallbackIp } = isLocal
    ? { host: 'localhost', explicitPort: 5985, fallbackIp: undefined }
    : extractPrimaryTargetHost(asset, true);

  if (!isLocal && !isSafeRemoteHost(host)) {
    return failDeploy(
      'Remote Windows WinRM',
      logs,
      `Blocked deployment against invalid or restricted target address "${host}".`
    );
  }

  if (!isLocal && ctx && !ctx.hasSecret) {
    return failDeploy(
      ctx.cred.protocol,
      logs,
      `Bound credential "${ctx.cred.name}" (${ctx.cred.protocol}) is missing password/secret material.`
    );
  }

  const winRmCfg = isLocal
    ? {
        host: 'localhost',
        fallbackIp: '',
        port: 5985,
        username: '',
        password: '',
        authMode: 'Default' as const,
        useSsl: false,
      }
    : buildWinRmConnectionConfig({ host, explicitPort, fallbackIp, ctx });

  const { kbId, sourceUpdateId, productHints } = resolveUpdateMetadataForWindows(asset, update);
  const stdinPayload = JSON.stringify({
    local: isLocal,
    ...winRmCfg,
    kbId,
    externalId: update.externalId,
    updateTitle: update.title,
    updateType: update.updateType,
    sourceUpdateId,
    targetVersion: update.targetVersion || '',
    productHints,
    stagedFilePath: verifiedStaged ? verifiedStaged.absolutePath : '',
    stagedFilename: verifiedStaged ? sanitizePatchFilename(verifiedStaged.filename) : '',
    stagedSha256: verifiedStaged ? verifiedStaged.sha256 : '',
    requireAuthenticode: Boolean(options?.requireAuthenticodeSignature),
  });

  const psScript = buildRemoteWindowsDeployPsScript();
  let psRes = await runPowerShellPlain(
    'powershell.exe',
    psScript,
    300_000,
    4 * 1024 * 1024,
    undefined,
    stdinPayload,
    options?.signal
  );
  let parsed = parseJsonSafe<RawRemoteDeployPayload>(psRes.stdout);

  if (!parsed && psRes.code === 'ENOENT' && !options?.signal?.aborted) {
    const pwshRes = await runPowerShellPlain(
      'pwsh.exe',
      psScript,
      300_000,
      4 * 1024 * 1024,
      undefined,
      stdinPayload,
      options?.signal
    );
    if (pwshRes.code !== 'ENOENT' || pwshRes.stdout.trim()) {
      psRes = pwshRes;
      parsed = parseJsonSafe<RawRemoteDeployPayload>(pwshRes.stdout);
    }
  }

  const adapterName =
    parsed?.transport || (isLocal ? 'Local Host (Windows)' : ctx ? `WinRM (${ctx.cred.protocol})` : 'WinRM');

  if (parsed?.ok) {
    const cmdInfo = parsed.commandExecuted ? ` [${parsed.commandExecuted}]` : '';
    logs.push({
      level: parsed.rebootRequired ? 'WARN' : 'INFO',
      message: `${parsed.details || `Installed ${update.externalId} on ${asset.hostname}`}${cmdInfo}`,
    });
    return {
      success: true,
      rebootTriggered: Boolean(parsed.rebootRequired),
      verifiedInstalled: Boolean(parsed.alreadyInstalled),
      adapterName,
      logs,
    };
  }

  const rawErr =
    parsed?.error ||
    psRes.stderr?.trim() ||
    psRes.errorMessage ||
    `Remote Windows deployment failed on ${host}.`;
  const formattedErr = isLocal
    ? rawErr
    : formatFriendlyWindowsScanError(rawErr, {
        host,
        hasCredentials: Boolean(ctx?.hasSecret),
        port: winRmCfg.port,
        purpose: 'deploy',
      });
  return failDeploy(adapterName, logs, formattedErr.slice(0, 900));
}

export async function verifyRemoteWindowsUpdate(
  asset: Asset,
  update: UpdateItem,
  ctx: VaultedCredentialContext | null,
  options?: { isLocal?: boolean; signal?: AbortSignal }
): Promise<VerificationResult> {
  const isLocal = Boolean(options?.isLocal);
  if (os.platform() !== 'win32') {
    return {
      verified: false,
      adapterName: 'Remote Windows WinRM',
      evidence: `Remote Windows verification cannot run from a ${os.platform()} server host without an Online On-Premises Connector.`,
      detectedVersion: asset.osOrFirmwareVersion,
      error: 'Windows host or Online On-Premises Connector required for verification',
    };
  }

  const { host, explicitPort, fallbackIp } = isLocal
    ? { host: 'localhost', explicitPort: 5985, fallbackIp: undefined }
    : extractPrimaryTargetHost(asset, true);

  if (!isLocal && !isSafeRemoteHost(host)) {
    return {
      verified: false,
      adapterName: 'Remote Windows WinRM',
      evidence: `Blocked verification against invalid target address "${host}".`,
      detectedVersion: asset.osOrFirmwareVersion,
      error: 'Invalid target host',
    };
  }

  const winRmCfg = isLocal
    ? {
        host: 'localhost',
        fallbackIp: '',
        port: 5985,
        username: '',
        password: '',
        authMode: 'Default' as const,
        useSsl: false,
      }
    : buildWinRmConnectionConfig({ host, explicitPort, fallbackIp, ctx });

  const { kbId, sourceUpdateId, productHints } = resolveUpdateMetadataForWindows(asset, update);
  const stdinPayload = JSON.stringify({
    local: isLocal,
    ...winRmCfg,
    kbId,
    externalId: update.externalId,
    updateTitle: update.title,
    updateType: update.updateType,
    sourceUpdateId,
    productHints,
  });

  const psScript = buildRemoteWindowsVerifyPsScript();
  let psRes = await runPowerShellPlain(
    'powershell.exe',
    psScript,
    120_000,
    2 * 1024 * 1024,
    undefined,
    stdinPayload,
    options?.signal
  );
  let parsed = parseJsonSafe<RawRemoteVerifyPayload>(psRes.stdout);

  if (!parsed && psRes.code === 'ENOENT' && !options?.signal?.aborted) {
    const pwshRes = await runPowerShellPlain(
      'pwsh.exe',
      psScript,
      120_000,
      2 * 1024 * 1024,
      undefined,
      stdinPayload,
      options?.signal
    );
    if (pwshRes.code !== 'ENOENT' || pwshRes.stdout.trim()) {
      psRes = pwshRes;
      parsed = parseJsonSafe<RawRemoteVerifyPayload>(pwshRes.stdout);
    }
  }

  const adapterName = parsed?.transport || (isLocal ? 'Local Host (Windows)' : 'WinRM');
  if (!parsed) {
    const rawErr = psRes.stderr?.trim() || psRes.errorMessage || 'Verification command returned no response';
    return {
      verified: false,
      adapterName,
      evidence: rawErr,
      detectedVersion: asset.osOrFirmwareVersion,
      error: rawErr,
    };
  }

  if (!parsed.ok) {
    const friendly = isLocal
      ? parsed.error || 'Verification failed'
      : formatFriendlyWindowsScanError(parsed.error, {
          host,
          hasCredentials: Boolean(ctx?.hasSecret),
          port: winRmCfg.port,
          purpose: 'verify',
        });
    return {
      verified: false,
      adapterName,
      evidence: friendly,
      detectedVersion: asset.osOrFirmwareVersion,
      error: friendly,
    };
  }

  const detectedVer = parsed.detectedVersion?.trim() || asset.osOrFirmwareVersion;
  if (
    parsed.verified &&
    update.updateType === 'Application Update' &&
    isComparableVersion(update.targetVersion) &&
    isComparableVersion(detectedVer)
  ) {
    const cmp = compareComparableVersions(detectedVer, update.targetVersion);
    if (cmp !== null && cmp < 0) {
      return {
        verified: false,
        adapterName,
        detectedVersion: detectedVer,
        evidence: `${parsed.evidence || 'Registry check'} — installed version ${detectedVer} is still older than target ${update.targetVersion}.`,
        error: `Version mismatch: found ${detectedVer}, expected >= ${update.targetVersion}`,
      };
    }
  }

  return {
    verified: Boolean(parsed.verified),
    adapterName,
    evidence: parsed.evidence || `Checked ${update.externalId} via ${parsed.method || adapterName}`,
    detectedVersion: detectedVer,
    error: parsed.verified ? undefined : parsed.error || `Could not confirm ${update.externalId} installed`,
  };
}
