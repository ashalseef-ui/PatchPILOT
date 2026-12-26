import os from 'node:os';
import { sanitizeWuaDownloadSizeBytes } from '../../shared/patchRepoUtils.ts';
import type {
  Asset,
  AssetPendingUpdate,
  PendingUpdateCategory,
} from '../../shared/types/index.ts';
import { extractKbId } from '../../shared/uninstall.ts';
import {
  cleanStr,
  normalizeDateString,
  parseJsonSafe,
  runPowerShellWithFallback,
} from '../inventory/helpers.ts';
import {
  buildWinRmConnectionConfig,
  buildWinRmTlsOptionsPs,
  extractPrimaryTargetHost,
  formatFriendlyWindowsScanError,
  isSafeRemoteHost,
  type VaultedCredentialContext,
} from './context.ts';
import { isWindowsAssetForAgentlessScan } from './windowsInventory.ts';

export interface RawWuaUpdateItem {
  title?: string | null;
  updateId?: string | null;
  revisionNumber?: number | null;
  maxDownloadSizeBytes?: number | null;
  minDownloadSizeBytes?: number | null;
  type?: number | null;
  kbIds?: string[] | null;
  severity?: string | null;
  categories?: string[] | null;
  rebootRequired?: boolean | null;
  driverVerDate?: string | null;
  driverClass?: string | null;
  driverModel?: string | null;
}

interface RawPendingUpdatesPayload {
  ok?: boolean;
  transport?: string | null;
  wua?: RawWuaUpdateItem[] | null;
  wuaError?: string | null;
  wuaCached?: boolean | null;
  rebootPending?: boolean | null;
  wingetText?: string | null;
  wingetError?: string | null;
  error?: string | null;
}

export function normalizeRawWindowsPendingUpdates(
  rawItems: RawWuaUpdateItem[] | null | undefined
): AssetPendingUpdate[] {
  if (!Array.isArray(rawItems) || rawItems.length === 0) return [];
  const out: AssetPendingUpdate[] = [];
  const seen = new Set<string>();

  for (const item of rawItems) {
    const title = cleanStr(item?.title);
    if (!title) continue;
    const categories = Array.isArray(item.categories)
      ? item.categories.map((c) => cleanStr(c)).filter(Boolean)
      : [];
    const catJoined = categories.join(' ');
    const kbCandidate =
      (Array.isArray(item.kbIds)
        ? item.kbIds
            .map((k) => (cleanStr(k) || '').replace(/^KB/i, ''))
            .find((k) => /^\d{5,8}$/.test(k))
        : undefined) || '';
    const kbId = kbCandidate ? `KB${kbCandidate}` : extractKbId(title) || null;

    let category: PendingUpdateCategory = 'OS Patch';
    if (/\b(bios|uefi|firmware)\b/i.test(`${catJoined} ${title}`)) {
      category = 'Firmware';
    } else if (
      item.type === 2 ||
      /\bdriver(s)?\b/i.test(catJoined) ||
      Boolean(cleanStr(item.driverClass) || cleanStr(item.driverModel))
    ) {
      category = 'Driver';
    }

    const sourceUpdateId = cleanStr(item.updateId) || null;
    const rawRev = Number(item.revisionNumber);
    const revisionNumber =
      sourceUpdateId && Number.isFinite(rawRev) && rawRev >= 0 ? Math.trunc(rawRev) : null;
    // WUA IUpdate.MaxDownloadSize inflates Express/UUP cumulative updates to 100 GB+ (all optional
    // languages/deltas combined). Prefer MinDownloadSize when MaxDownloadSize is implausible, and
    // drop any unverified estimate above MAX_PLAUSIBLE_WUA_SIZE_BYTES (1 GB).
    const rawMaxSize = Number(item.maxDownloadSizeBytes);
    const rawMinSize = Number(item.minDownloadSizeBytes);
    const maxDownloadSizeBytes =
      sanitizeWuaDownloadSizeBytes(rawMaxSize) ??
      sanitizeWuaDownloadSizeBytes(rawMinSize);

    const id = sourceUpdateId
      ? revisionNumber !== null && revisionNumber > 0
        ? `wua-${sourceUpdateId.toLowerCase()}-r${revisionNumber}`
        : `wua-${sourceUpdateId.toLowerCase()}`
      : `wua-${title.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 64)}-${(kbId || '').toLowerCase()}`;
    const dedupeKey = sourceUpdateId
      ? `uid::${sourceUpdateId.toLowerCase()}::${revisionNumber ?? 0}`
      : `${category}|${kbId || ''}|${title.toLowerCase()}`;
    if (seen.has(id) || seen.has(dedupeKey)) continue;
    seen.add(id);
    seen.add(dedupeKey);

    const severity = cleanStr(item.severity) || null;
    const availableVersion =
      category === 'Driver'
        ? normalizeDateString(item.driverVerDate) || cleanStr(item.driverVerDate) || null
        : null;

    out.push({
      id,
      category,
      title,
      currentVersion: null,
      availableVersion,
      kbId,
      severity,
      source: 'Windows Update',
      rebootRequired: Boolean(item.rebootRequired),
      sourceUpdateId,
      revisionNumber,
      maxDownloadSizeBytes,
    });
  }

  return out;
}

export function parseWinGetUpgradeOutput(stdout: string | null | undefined): AssetPendingUpdate[] {
  if (!stdout || typeof stdout !== 'string') return [];

  const lines = stdout
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\r\n/g, '\n')
    .split('\n')
    .map((raw) => {
      const segs = raw.split('\r');
      return segs[segs.length - 1] ?? '';
    })
    .map((l) => l.replace(/\s+$/, ''));

  const joinedLower = lines.join('\n').toLowerCase();
  if (
    joinedLower.includes('no installed package found matching input criteria') ||
    joinedLower.includes('no applicable update found')
  ) {
    return [];
  }

  let headerIdx = -1;
  let idCol = -1;
  let verCol = -1;
  let availCol = -1;
  let srcCol = -1;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/\bName\s+Id\s+Version\s+Available\b/i.test(line)) {
      headerIdx = i;
      idCol = line.indexOf('Id');
      verCol = line.indexOf('Version');
      availCol = line.indexOf('Available');
      srcCol = line.indexOf('Source');
      break;
    }
  }

  if (headerIdx < 0) return [];

  let dataStart = headerIdx + 1;
  if (dataStart < lines.length && /^-{5,}$/.test(lines[dataStart].trim())) {
    dataStart++;
  }

  const out: AssetPendingUpdate[] = [];
  const seen = new Set<string>();

  for (let i = dataStart; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (
      /^\d+\s+upgrades?\s+available\b/i.test(trimmed) ||
      /^\d+\s+package\(s\)\s+have\s+version\s+numbers/i.test(trimmed) ||
      /^the following packages have an upgrade available/i.test(trimmed) ||
      /^no installed package found/i.test(trimmed) ||
      /^to view all/i.test(trimmed) ||
      /^[-\\|/]+$/.test(trimmed)
    ) {
      if (/^\d+\s+upgrades?\s+available\b/i.test(trimmed)) break;
      continue;
    }

    let name = '';
    let pkgId = '';
    let currentVersion = '';
    let availableVersion = '';

    const canUseFixedSlices =
      idCol > 0 && verCol > idCol && availCol > verCol && line.length >= availCol;
    let slicedLooksValid = false;
    if (canUseFixedSlices) {
      const boundaryClean =
        (line[idCol - 1] === ' ' || line[idCol] === ' ') &&
        (line[verCol - 1] === ' ' || line[verCol] === ' ') &&
        (line[availCol - 1] === ' ' || line[availCol] === ' ');
      name = line.slice(0, idCol).trim();
      pkgId = line.slice(idCol, verCol).trim();
      currentVersion = line.slice(verCol, availCol).trim();
      availableVersion =
        srcCol > availCol ? line.slice(availCol, srcCol).trim() : line.slice(availCol).trim();
      slicedLooksValid =
        boundaryClean &&
        Boolean(name) &&
        Boolean(pkgId) &&
        !pkgId.includes(' ') &&
        Boolean(availableVersion);
    }

    if (!slicedLooksValid) {
      const cols = trimmed.split(/\s{2,}/);
      if (cols.length >= 4) {
        name = cols[0].trim();
        pkgId = cols[1].trim();
        currentVersion = cols[2].trim();
        availableVersion = cols[3].trim();
      } else {
        name = '';
        pkgId = '';
        currentVersion = '';
        availableVersion = '';
      }
    }

    name = name.replace(/…$/, '').trim();
    pkgId = pkgId.replace(/…$/, '').trim();
    currentVersion = currentVersion.replace(/…$/, '').replace(/^<\s+(?=\d)/, '').trim();
    availableVersion = availableVersion.replace(/…$/, '').replace(/^<\s+(?=\d)/, '').trim();

    if (!name || !pkgId || !availableVersion || /^unknown$/i.test(availableVersion)) continue;
    if (/^(name|id)$/i.test(pkgId) || pkgId.includes(' ')) continue;

    const id = `winget-${pkgId.toLowerCase().replace(/[^a-z0-9._-]+/g, '-')}`;
    if (seen.has(id)) continue;
    seen.add(id);

    out.push({
      id,
      category: 'Software',
      title: name,
      currentVersion: currentVersion && !/^unknown$/i.test(currentVersion) ? currentVersion : null,
      availableVersion,
      kbId: null,
      severity: null,
      source: 'WinGet',
      rebootRequired: false,
    });
  }

  return out;
}

export function buildPendingUpdatesPowerShellScript(): string {
  return (
    String.raw`
$ErrorActionPreference='Stop'
$in=[Console]::In.ReadToEnd()|ConvertFrom-Json
function Short-Err($m){if(-not $m){return 'unknown'};$s=($m -replace '[\r\n\s]+',' ').Trim();if($s.Length -gt 240){return $s.Substring(0,240)};return $s}
function Search-WuaSession($ses){
$w=@();$wErr=$null;$cached=$false;$srch=$ses.CreateUpdateSearcher()
try{
$sm=$ses.CreateUpdateServiceManager();$ws=$false;$mu=$false
foreach($sv in $sm.Services){if($sv.IsManaged){$ws=$true};if($sv.ServiceID -eq '7971f918-a847-4430-9279-4a52d1efe18d'){$mu=$true}}
if($mu -and -not $ws){$srch.ServerSelection=3;$srch.ServiceID='7971f918-a847-4430-9279-4a52d1efe18d'}
}catch{}
$res=$null
try{$res=$srch.Search('IsInstalled=0 and IsHidden=0')}catch{$onErr=($_.Exception.Message -replace '[\r\n\s]+',' ').Trim();if($onErr.Length -gt 240){$onErr=$onErr.Substring(0,240)};try{$srch.Online=$false;$res=$srch.Search('IsInstalled=0 and IsHidden=0');$cached=$true}catch{$wErr=$onErr}}
if($res -and $res.Updates){
foreach($u in $res.Updates){
$kbs=@(foreach($k in $u.KBArticleIDs){[string]$k});$cats=@(foreach($c in $u.Categories){[string]$c.Name})
$dD=$null;$dC=$null;$dM=$null
if($u.Type -eq 2){try{if($u.DriverVerDate){$dD=$u.DriverVerDate.ToString('yyyy-MM-dd')}}catch{};try{$dC=[string]$u.DriverClass}catch{};try{$dM=[string]$u.DriverModel}catch{}}
$uid=$null;$rev=$null;$maxSz=$null;$minSz=$null
try{$uid=[string]$u.Identity.UpdateID}catch{};try{$rev=[int]$u.Identity.RevisionNumber}catch{};try{$maxSz=[double]$u.MaxDownloadSize}catch{};try{$minSz=[double]$u.MinDownloadSize}catch{}
$w+=@{title=[string]$u.Title;updateId=$uid;revisionNumber=$rev;maxDownloadSizeBytes=$maxSz;minDownloadSizeBytes=$minSz;type=[int]$u.Type;kbIds=$kbs;severity=[string]$u.MsrcSeverity;categories=$cats;rebootRequired=[bool]$u.RebootRequired;driverVerDate=$dD;driverClass=$dC;driverModel=$dM}
}}
return @{wua=$w;wuaError=$wErr;wuaCached=$cached}
}
function Get-LocalPending{
param($sw)
function Tr($m){if(-not $m){return 'unknown'};$s=($m -replace '[\r\n\s]+',' ').Trim();if($s.Length -gt 240){return $s.Substring(0,240)};return $s}
$rb=$false
foreach($rp in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')){
if(Test-Path $rp -EA 0){$rb=$true;break}
}
$wua=@();$wuaErr=$null;$wuaCached=$false
try{
$ses=New-Object -ComObject Microsoft.Update.Session
$wr=& ([scriptblock]::Create([string]$sw)) $ses
$wua=$wr.wua;$wuaErr=$wr.wuaError;$wuaCached=[bool]$wr.wuaCached
}catch{$wuaErr=Tr $_.Exception.Message}
$wgText=$null;$wgErr=$null
try{
$wgCands=@();$apxDenied=$false
$wgCmd=Get-Command 'winget.exe' -EA 0
if($wgCmd -and $wgCmd.Source){$wgCands+=[string]$wgCmd.Source}
foreach($au in @($true,$false)){try{
$ls=if($au){@(Get-AppxPackage -Name 'Microsoft.DesktopAppInstaller' -AllUsers -EA Stop)}else{@(Get-AppxPackage -Name 'Microsoft.DesktopAppInstaller' -EA 0)}
foreach($ax in $ls){if($ax -and $ax.InstallLocation){$ep=Join-Path $ax.InstallLocation 'winget.exe';if(($wgCands -notcontains $ep) -and (Test-Path -LiteralPath $ep -EA 0)){$wgCands+=$ep}}}
}catch{if($au -and (Tr $_.Exception.Message) -match 'access is denied|unauthorized'){$apxDenied=$true}}}
foreach($wc in @(Get-ChildItem 'C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*__8wekyb3d8bbwe\winget.exe' -EA 0|Sort LastWriteTime -Desc)){
if($wgCands -notcontains $wc.FullName){$wgCands+=$wc.FullName}
}
$runWg={
param([string]$exe)
$psi=New-Object Diagnostics.ProcessStartInfo;$psi.FileName=$exe;$wd=Split-Path -Parent $exe
if($wd -and (Test-Path -LiteralPath $wd -EA 0)){$psi.WorkingDirectory=$wd}
$psi.Arguments='upgrade --accept-source-agreements --disable-interactivity';$psi.UseShellExecute=$false;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$psi.CreateNoWindow=$true
$psi.StandardOutputEncoding=[Text.Encoding]::UTF8;$psi.StandardErrorEncoding=[Text.Encoding]::UTF8
$p=[Diagnostics.Process]::Start($psi);$soT=$p.StandardOutput.ReadToEndAsync();$seT=$p.StandardError.ReadToEndAsync()
if(-not $p.WaitForExit(28000)){try{$p.Kill()}catch{};return @{ok=$false;err='winget timed out'}}
$so=$soT.GetAwaiter().GetResult();$se=$seT.GetAwaiter().GetResult()
if($p.ExitCode -ne 0 -and -not $so -and $se){return @{ok=$false;err=(Tr $se)}}
return @{ok=$true;text=$so}
}
$wgOk=$false;$sawDenied=$false
foreach($cand in $wgCands){
try{$r=& $runWg $cand;if($r.ok){$wgText=$r.text;$wgErr=$null;$wgOk=$true;break};$wgErr=$r.err}catch{$wgErr=Tr $_.Exception.Message}
if($wgErr -match 'access is denied|unauthorized|cannot be accessed'){$sawDenied=$true}
}
$wid=[Security.Principal.WindowsIdentity]::GetCurrent()
$isAdm=([Security.Principal.WindowsPrincipal]$wid).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if(-not $wgOk -and $wid.User.Value -ne 'S-1-5-18' -and $isAdm -and ($sawDenied -or $apxDenied)){
$wgDir=Join-Path (Join-Path $env:SystemRoot 'Temp') ('pp-wg-'+[guid]::NewGuid().ToString('N').Substring(0,8));New-Item -ItemType Directory -Path $wgDir -Force|Out-Null
$outJ=Join-Path $wgDir 'o.json';$psF=Join-Path $wgDir 'r.ps1';$tn='PPWG_'+[guid]::NewGuid().ToString('N').Substring(0,10)
$body='$out='''+$outJ.Replace("'","''")+''';function W($o,$t,$e){@{ok=$o;text=$t;err=$e}|ConvertTo-Json -Compress|Set-Content -LiteralPath $out -Encoding UTF8}'+[Environment]::NewLine+
'try{$b=$null;$ax=@(Get-AppxPackage -Name ''Microsoft.DesktopAppInstaller'' -AllUsers -EA 0|Select -First 1);if($ax.Count -gt 0 -and $ax[0].InstallLocation){$p=Join-Path $ax[0].InstallLocation ''winget.exe'';if(Test-Path -LiteralPath $p){$b=$p}};if(-not $b){$c=@(Get-ChildItem ''C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*__8wekyb3d8bbwe\winget.exe'' -EA 0|Sort LastWriteTime -Desc|Select -First 1);if($c.Count -gt 0 -and $c[0]){$b=$c[0].FullName}};if(-not $b){W $true $null $null;exit};$psi=New-Object Diagnostics.ProcessStartInfo;$psi.FileName=$b;$psi.WorkingDirectory=(Split-Path -Parent $b);$psi.Arguments=''upgrade --accept-source-agreements --disable-interactivity'';$psi.UseShellExecute=$false;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$psi.CreateNoWindow=$true;$psi.StandardOutputEncoding=[Text.Encoding]::UTF8;$psi.StandardErrorEncoding=[Text.Encoding]::UTF8;$pr=[Diagnostics.Process]::Start($psi);$sot=$pr.StandardOutput.ReadToEndAsync();$set=$pr.StandardError.ReadToEndAsync();if(-not $pr.WaitForExit(28000)){try{$pr.Kill()}catch{};W $false $null ''winget timed out'';exit};$so=$sot.GetAwaiter().GetResult();$se=$set.GetAwaiter().GetResult();if($pr.ExitCode -ne 0 -and -not $so -and $se){W $false $null $se;exit};W $true $so $null}catch{W $false $null $_.Exception.Message}'
try{
Set-Content -LiteralPath $psF -Value $body -Encoding UTF8
$qPs=if($psF -match '\s'){'"'+$psF+'"'}else{$psF}
$null=& schtasks.exe /Create /TN $tn /TR ('powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '+$qPs) /SC ONCE /ST 00:00 /RU SYSTEM /F 2>&1
if($LASTEXITCODE -eq 0 -and (& schtasks.exe /Run /TN $tn 2>&1 | Out-String) -ne $null -and $LASTEXITCODE -eq 0){
$gotRes=$false
for($i=0;$i -lt 85;$i++){
if(Test-Path -LiteralPath $outJ){
Start-Sleep -Milliseconds 200;$raw=Get-Content -LiteralPath $outJ -Raw -EA 0
if($raw){try{$jr=$raw|ConvertFrom-Json;if($jr.ok){$wgText=$jr.text;$wgErr=$null}else{$wgErr=Tr ([string]$jr.err)};$gotRes=$true;break}catch{}}
}
Start-Sleep -Milliseconds 400
}
if(-not $gotRes -and -not $wgErr){$wgErr='winget SYSTEM task timed out'}
}
}finally{try{& schtasks.exe /End /TN $tn 2>$null|Out-Null;& schtasks.exe /Delete /TN $tn /F 2>$null|Out-Null}catch{};if(Test-Path -LiteralPath $wgDir){try{Remove-Item -LiteralPath $wgDir -Recurse -Force -EA 0}catch{}}}
}
}catch{$wgErr=Tr $_.Exception.Message}
return @{wua=$wua;wuaError=$wuaErr;wuaCached=$wuaCached;rebootPending=$rb;wingetText=$wgText;wingetError=$wgErr}
}
function Emit-Res($tr,$w,$we,$wc,$rb,$wt,$wge){@{ok=$true;transport=$tr;wua=$w;wuaError=$we;wuaCached=[bool]$wc;rebootPending=[bool]$rb;wingetText=$wt;wingetError=$wge;error=$null}|ConvertTo-Json -Depth 6 -Compress}
$wuaFn=(Get-Command Search-WuaSession).ScriptBlock
if($in.local){$r=Get-LocalPending $wuaFn;Emit-Res 'Local Host' $r.wua $r.wuaError $r.wuaCached $r.rebootPending $r.wingetText $r.wingetError;exit 0}
$targets=@([string]$in.host);if($in.fallbackIp -and [string]$in.fallbackIp -ne [string]$in.host){$targets+=[string]$in.fallbackIp}
$tPort=[int]$in.port;$ssl=[bool]$in.useSsl;$cred=$null
if($in.username -and $in.password){$sec=ConvertTo-SecureString ([string]$in.password) -AsPlainText -Force;$cred=New-Object Management.Automation.PSCredential([string]$in.username,$sec)}
function Test-RemoteReboot($h){
if($cred){return $false}
try{$rk=[Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine',$h);try{foreach($p in @('SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending','SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')){$sk=$rk.OpenSubKey($p);if($sk){$sk.Close();return $true}}}finally{$rk.Close()}}catch{}
return $false
}
` +
    buildWinRmTlsOptionsPs(90000) +
    String.raw`$errs=@()
foreach($t in $targets){
$isIp=$t -match '^(\d{1,3}\.){3}\d{1,3}$'
$authList=if($isIp){@('Negotiate','Default')}elseif([string]$in.authMode -eq 'Kerberos'){@('Kerberos','Default')}elseif([string]$in.authMode -eq 'Negotiate'){@('Negotiate','Default')}else{@('Kerberos','Negotiate','Default')}
$winrmRes=$null
foreach($am in $authList){
if($am -eq 'Kerberos' -and $isIp){continue}
try{
$ia=@{ComputerName=$t;Port=$tPort;Authentication=$am;SessionOption=$winrmSessOpt;ScriptBlock=(Get-Command Get-LocalPending).ScriptBlock;ArgumentList=@($wuaFn)}
if($cred){$ia['Credential']=$cred};if($ssl){$ia['UseSSL']=$true}
$r=$null
try{$r=Invoke-Command @ia}catch{$sm0=Short-Err $_.Exception.Message;if($ssl -and ($sm0 -match $winrmCertErrRx)){$ia['SessionOption']=$winrmSessOptTlsFallback;$r=Invoke-Command @ia}else{throw}}
if($r){$winrmRes=$r;if(-not $r.wuaError -or ($r.wua -and @($r.wua).Count -gt 0)){Emit-Res 'WinRM' $r.wua $r.wuaError $r.wuaCached $r.rebootPending $r.wingetText $r.wingetError;exit 0};break}
$errs+="WinRM/$am($t): empty result"
}catch{$sm=Short-Err $_.Exception.Message;$errs+="WinRM/$am($t): $sm";if($sm -match 'cannot connect to the destination|WinRM service|connection.*refused|timed out'){break}}
}
try{
$typ=[type]::GetTypeFromProgID('Microsoft.Update.Session',$t)
if($typ){
$dw=Search-WuaSession ([activator]::CreateInstance($typ));$rb=(Test-RemoteReboot $t) -or ($winrmRes -and [bool]$winrmRes.rebootPending)
if(-not $dw.wuaError -or @($dw.wua).Count -gt 0){Emit-Res $(if($winrmRes){'WinRM + DCOM'}else{'DCOM'}) $dw.wua $dw.wuaError $dw.wuaCached $rb $(if($winrmRes){$winrmRes.wingetText}else{$null}) $(if($winrmRes){$winrmRes.wingetError}else{'WinGet check requires WinRM'});exit 0}
$errs+="DCOM($t): $($dw.wuaError)"
}
}catch{$errs+="DCOM($t): $(Short-Err $_.Exception.Message)"}
if($winrmRes){Emit-Res 'WinRM' $winrmRes.wua $winrmRes.wuaError $winrmRes.wuaCached $winrmRes.rebootPending $winrmRes.wingetText $winrmRes.wingetError;exit 0}
}
@{ok=$false;transport=$null;wua=@();wuaError=$null;wuaCached=$false;rebootPending=$false;wingetText=$null;wingetError=$null;error=($errs -join ' | ')}|ConvertTo-Json -Depth 4 -Compress
`
  ).trim();
}

export async function runWindowsPendingUpdatesScan(
  asset: Asset,
  ctx: VaultedCredentialContext | null,
  isLocal = false,
  signal?: AbortSignal
): Promise<{
  items: AssetPendingUpdate[];
  scannedAt: string;
  note: string | null;
  wuaSucceeded: boolean;
  rebootPending: boolean;
}> {
  const scannedAt = new Date().toISOString();
  if (signal?.aborted) {
    return { items: [], scannedAt, note: 'Stopped by user.', wuaSucceeded: false, rebootPending: false };
  }
  if (os.platform() !== 'win32') {
    return { items: [], scannedAt, note: null, wuaSucceeded: false, rebootPending: false };
  }
  if (!isLocal && !isWindowsAssetForAgentlessScan(asset)) {
    return { items: [], scannedAt, note: null, wuaSucceeded: false, rebootPending: false };
  }

  let stdinPayload: string;
  if (isLocal) {
    stdinPayload = JSON.stringify({
      local: true,
      host: 'localhost',
      fallbackIp: '',
      port: 5985,
      username: '',
      password: '',
      authMode: 'Default',
      useSsl: false,
    });
  } else {
    const { host, explicitPort, fallbackIp } = extractPrimaryTargetHost(asset, true);
    if (!isSafeRemoteHost(host)) {
      return {
        items: [],
        scannedAt,
        note: `Skipped live update check for invalid host "${host}".`,
        wuaSucceeded: false,
        rebootPending: false,
      };
    }
    const winRmCfg = buildWinRmConnectionConfig({ host, explicitPort, fallbackIp, ctx });
    stdinPayload = JSON.stringify({
      local: false,
      ...winRmCfg,
    });
  }

  const psScript = buildPendingUpdatesPowerShellScript();
  const psRes = await runPowerShellWithFallback(psScript, {
    timeoutMs: 120_000,
    maxBuffer: 4 * 1024 * 1024,
    stdinPayload,
    signal,
  });
  const parsed = parseJsonSafe<RawPendingUpdatesPayload>(psRes.stdout);

  if (!parsed) {
    return {
      items: [],
      scannedAt,
      note:
        psRes.stderr?.trim().slice(0, 220) ||
        'Live Windows Update / WinGet check returned no response.',
      wuaSucceeded: false,
      rebootPending: false,
    };
  }

  if (!parsed.ok) {
    const targetHost = isLocal ? 'localhost' : extractPrimaryTargetHost(asset, true).host;
    return {
      items: [],
      scannedAt,
      note: formatFriendlyWindowsScanError(parsed.error, {
        host: targetHost,
        hasCredentials: Boolean(ctx?.hasSecret),
        purpose: 'updates',
      }),
      wuaSucceeded: false,
      rebootPending: false,
    };
  }

  const wuaItems = normalizeRawWindowsPendingUpdates(parsed.wua);
  const wgItems = parseWinGetUpgradeOutput(parsed.wingetText);
  const targetHost = isLocal ? 'localhost' : extractPrimaryTargetHost(asset, true).host;
  const rebootPending = Boolean(parsed.rebootPending);
  const wuaSucceeded = !parsed.wuaError;
  const notes: string[] = [];

  if (rebootPending) {
    notes.push(
      wuaItems.length === 0
        ? `Reboot pending on ${targetHost} — Windows Update may not list recently uninstalled updates until the device restarts.`
        : `Reboot pending on ${targetHost}.`
    );
  }
  if (parsed.wuaCached && wuaSucceeded) {
    notes.push(`Using cached local Windows Update scan on ${targetHost} (online check was unavailable).`);
  }
  if (parsed.wuaError) {
    notes.push(
      /access is denied|unauthorized|0x80070005/i.test(parsed.wuaError)
        ? ctx?.hasSecret
          ? `Windows Update access denied on ${targetHost}.`
          : `Windows Update check needs login credentials for ${targetHost}.`
        : `Windows Update: ${parsed.wuaError}`
    );
  }
  if (parsed.wingetError) {
    const cleanedWgErr = parsed.wingetError
      .replace(/^Exception calling "[^"]+" with "\d+" argument\(s\):\s*"?/i, '')
      .replace(/"\s*$/, '')
      .trim();
    notes.push(
      /access is denied|unauthorized|0x80070005|cannot be accessed/i.test(cleanedWgErr)
        ? `WinGet check was denied on ${targetHost} (requires Administrator / SYSTEM access or is restricted by Windows policy).`
        : `WinGet: ${cleanedWgErr || parsed.wingetError}`
    );
  }

  return {
    items: [...wuaItems, ...wgItems],
    scannedAt,
    note: notes.length > 0 ? notes.join(' · ') : null,
    wuaSucceeded,
    rebootPending,
  };
}
