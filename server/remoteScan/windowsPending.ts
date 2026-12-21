import os from 'node:os';
import { getProtocolDefinition } from '../../shared/credentials.ts';
import type {
  Asset,
  AssetPendingUpdate,
  PendingUpdateCategory,
} from '../../shared/types.ts';
import { extractKbId } from '../../shared/uninstall.ts';
import { cleanStr, parseJsonSafe, runPowerShellPlain } from '../inventory/helpers.ts';
import {
  extractPrimaryTargetHost,
  formatFriendlyWindowsScanError,
  isSafeRemoteHost,
  type VaultedCredentialContext,
} from './context.ts';
import { isWindowsAssetForAgentlessScan } from './windowsInventory.ts';

export interface RawWuaUpdateItem {
  title?: string | null;
  updateId?: string | null;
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

    const updateId = cleanStr(item.updateId);
    const id = updateId
      ? `wua-${updateId.toLowerCase()}`
      : `wua-${title.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 64)}-${(kbId || '').toLowerCase()}`;
    const dedupeKey = `${category}|${kbId || ''}|${title.toLowerCase()}`;
    if (seen.has(id) || seen.has(dedupeKey)) continue;
    seen.add(id);
    seen.add(dedupeKey);

    const severity = cleanStr(item.severity) || null;
    const availableVersion =
      category === 'Driver' ? cleanStr(item.driverVerDate) || null : null;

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
    });
  }

  return out;
}

export function parseWinGetUpgradeOutput(stdout: string | null | undefined): AssetPendingUpdate[] {
  if (!stdout || typeof stdout !== 'string') return [];

  const lines = stdout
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

    if (idCol > 0 && verCol > idCol && availCol > verCol && line.length >= availCol) {
      name = line.slice(0, idCol).trim();
      pkgId = line.slice(idCol, verCol).trim();
      currentVersion = line.slice(verCol, availCol).trim();
      availableVersion =
        srcCol > availCol ? line.slice(availCol, srcCol).trim() : line.slice(availCol).trim();
    } else {
      const cols = trimmed.split(/\s{2,}/);
      if (cols.length >= 4) {
        name = cols[0].trim();
        pkgId = cols[1].trim();
        currentVersion = cols[2].trim();
        availableVersion = cols[3].trim();
      }
    }

    name = name.replace(/…$/, '').trim();
    pkgId = pkgId.replace(/…$/, '').trim();
    currentVersion = currentVersion.replace(/…$/, '').trim();
    availableVersion = availableVersion.replace(/…$/, '').trim();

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
  return String.raw`
$ErrorActionPreference='Stop'
$in=[Console]::In.ReadToEnd()|ConvertFrom-Json
function Short-Err($m){if(-not $m){return 'unknown'};$s=($m -replace '[\r\n\s]+',' ').Trim();if($s.Length -gt 240){return $s.Substring(0,240)};return $s}
function Get-LocalPending{
  $wua=@()
  $wuaErr=$null
  try{
    $ses=New-Object -ComObject Microsoft.Update.Session
    $srch=$ses.CreateUpdateSearcher()
    $res=$srch.Search('IsInstalled=0 and IsHidden=0')
    foreach($u in $res.Updates){
      $kbs=@(foreach($k in $u.KBArticleIDs){[string]$k})
      $cats=@(foreach($c in $u.Categories){[string]$c.Name})
      $dDate=$null;$dClass=$null;$dModel=$null
      if($u.Type -eq 2){
        try{if($u.DriverVerDate){$dDate=$u.DriverVerDate.ToString('yyyy-MM-dd')}}catch{}
        try{$dClass=[string]$u.DriverClass}catch{}
        try{$dModel=[string]$u.DriverModel}catch{}
      }
      $uid=$null
      try{$uid=[string]$u.Identity.UpdateID}catch{}
      $wua+=[PSCustomObject]@{
        title=[string]$u.Title
        updateId=$uid
        type=[int]$u.Type
        kbIds=$kbs
        severity=[string]$u.MsrcSeverity
        categories=$cats
        rebootRequired=[bool]$u.RebootRequired
        driverVerDate=$dDate
        driverClass=$dClass
        driverModel=$dModel
      }
    }
  }catch{$wuaErr=Short-Err $_.Exception.Message}
  $wgText=$null
  $wgErr=$null
  try{
    $wgCmd=Get-Command 'winget.exe' -ErrorAction SilentlyContinue
    if(-not $wgCmd){
      $cands=@(Get-ChildItem 'C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe' -ErrorAction SilentlyContinue|Sort-Object LastWriteTime -Descending|Select-Object -First 1)
      if($cands.Count -gt 0){$wgCmd=$cands[0].FullName}
    }else{$wgCmd=$wgCmd.Source}
    if($wgCmd){
      $psi=New-Object System.Diagnostics.ProcessStartInfo
      $psi.FileName=$wgCmd
      $psi.Arguments='upgrade --accept-source-agreements --disable-interactivity'
      $psi.UseShellExecute=$false
      $psi.RedirectStandardOutput=$true
      $psi.RedirectStandardError=$true
      $psi.CreateNoWindow=$true
      $p=[System.Diagnostics.Process]::Start($psi)
      $soTask=$p.StandardOutput.ReadToEndAsync()
      $seTask=$p.StandardError.ReadToEndAsync()
      $null=$p.WaitForExit(35000)
      if(-not $p.HasExited){try{$p.Kill()}catch{};$wgErr='winget timed out'}else{$wgText=$soTask.GetAwaiter().GetResult()}
    }
  }catch{$wgErr=Short-Err $_.Exception.Message}
  return [PSCustomObject]@{wua=$wua;wuaError=$wuaErr;wingetText=$wgText;wingetError=$wgErr}
}
if($in.local){
  $r=Get-LocalPending
  [PSCustomObject]@{ok=$true;transport='Local Host';wua=$r.wua;wuaError=$r.wuaError;wingetText=$r.wingetText;wingetError=$r.wingetError;error=$null}|ConvertTo-Json -Depth 6 -Compress
  exit 0
}
$targets=@([string]$in.host)
if($in.fallbackIp -and [string]$in.fallbackIp -ne [string]$in.host){$targets+=[string]$in.fallbackIp}
$tPort=[int]$in.port
$ssl=[bool]$in.useSsl
$cred=$null
if($in.username -and $in.password){
  $sec=ConvertTo-SecureString ([string]$in.password) -AsPlainText -Force
  $cred=New-Object System.Management.Automation.PSCredential([string]$in.username,$sec)
}
$errs=@()
foreach($t in $targets){
  $isIp=$t -match '^(\d{1,3}\.){3}\d{1,3}$'
  $authList=if($isIp){@('Negotiate','Default')}elseif([string]$in.authMode -eq 'Kerberos'){@('Kerberos','Default')}elseif([string]$in.authMode -eq 'Negotiate'){@('Negotiate','Default')}else{@('Kerberos','Negotiate','Default')}
  $wsManDown=$false
  foreach($am in $authList){
    if($am -eq 'Kerberos' -and $isIp){continue}
    try{
      $ia=@{ComputerName=$t;Port=$tPort;Authentication=$am;ScriptBlock=(Get-Command Get-LocalPending).ScriptBlock}
      if($cred){$ia['Credential']=$cred}
      if($ssl){$ia['UseSSL']=$true}
      $r=Invoke-Command @ia
      if($r){
        [PSCustomObject]@{ok=$true;transport='WinRM';wua=$r.wua;wuaError=$r.wuaError;wingetText=$r.wingetText;wingetError=$r.wingetError;error=$null}|ConvertTo-Json -Depth 6 -Compress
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
  try{
    $typ=[type]::GetTypeFromProgID('Microsoft.Update.Session',$t)
    if($typ){
      $ses=[activator]::CreateInstance($typ)
      $srch=$ses.CreateUpdateSearcher()
      $res=$srch.Search('IsInstalled=0 and IsHidden=0')
      $wua=@()
      foreach($u in $res.Updates){
        $kbs=@(foreach($k in $u.KBArticleIDs){[string]$k})
        $cats=@(foreach($c in $u.Categories){[string]$c.Name})
        $dDate=$null;$dClass=$null;$dModel=$null
        if($u.Type -eq 2){
          try{if($u.DriverVerDate){$dDate=$u.DriverVerDate.ToString('yyyy-MM-dd')}}catch{}
          try{$dClass=[string]$u.DriverClass}catch{}
          try{$dModel=[string]$u.DriverModel}catch{}
        }
        $uid=$null
        try{$uid=[string]$u.Identity.UpdateID}catch{}
        $wua+=[PSCustomObject]@{
          title=[string]$u.Title
          updateId=$uid
          type=[int]$u.Type
          kbIds=$kbs
          severity=[string]$u.MsrcSeverity
          categories=$cats
          rebootRequired=[bool]$u.RebootRequired
          driverVerDate=$dDate
          driverClass=$dClass
          driverModel=$dModel
        }
      }
      [PSCustomObject]@{ok=$true;transport='DCOM';wua=$wua;wuaError=$null;wingetText=$null;wingetError='WinGet check requires WinRM';error=$null}|ConvertTo-Json -Depth 6 -Compress
      exit 0
    }
  }catch{$errs+="DCOM($t): $(Short-Err $_.Exception.Message)"}
}
[PSCustomObject]@{ok=$false;transport=$null;wua=@();wuaError=$null;wingetText=$null;wingetError=$null;error=($errs -join ' | ')}|ConvertTo-Json -Depth 4 -Compress
`.trim();
}

export async function runWindowsPendingUpdatesScan(
  asset: Asset,
  ctx: VaultedCredentialContext | null,
  isLocal = false
): Promise<{ items: AssetPendingUpdate[]; scannedAt: string; note: string | null }> {
  const scannedAt = new Date().toISOString();
  if (os.platform() !== 'win32') {
    return { items: [], scannedAt, note: null };
  }
  if (!isLocal && !isWindowsAssetForAgentlessScan(asset)) {
    return { items: [], scannedAt, note: null };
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
      return { items: [], scannedAt, note: `Skipped live update check for invalid host "${host}".` };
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

    stdinPayload = JSON.stringify({
      local: false,
      host,
      fallbackIp: safeFallbackIp,
      port,
      username,
      password: pass,
      authMode,
      useSsl,
    });
  }

  const psScript = buildPendingUpdatesPowerShellScript();
  let psRes = await runPowerShellPlain('powershell.exe', psScript, 90_000, 4 * 1024 * 1024, undefined, stdinPayload);
  let parsed = parseJsonSafe<RawPendingUpdatesPayload>(psRes.stdout);
  if (!parsed) {
    psRes = await runPowerShellPlain('pwsh.exe', psScript, 90_000, 4 * 1024 * 1024, undefined, stdinPayload);
    parsed = parseJsonSafe<RawPendingUpdatesPayload>(psRes.stdout);
  }

  if (!parsed) {
    return {
      items: [],
      scannedAt,
      note:
        psRes.stderr?.trim().slice(0, 220) ||
        'Live Windows Update / WinGet check returned no response.',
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
    };
  }

  const wuaItems = normalizeRawWindowsPendingUpdates(parsed.wua);
  const wgItems = parseWinGetUpgradeOutput(parsed.wingetText);
  const targetHost = isLocal ? 'localhost' : extractPrimaryTargetHost(asset, true).host;
  const notes: string[] = [];
  if (parsed.wuaError) {
    notes.push(
      /access is denied|unauthorized|0x80070005/i.test(parsed.wuaError)
        ? ctx?.hasSecret
          ? `Windows Update access denied on ${targetHost}.`
          : `Windows Update check needs login credentials for ${targetHost}.`
        : `Windows Update: ${parsed.wuaError}`
    );
  }
  if (parsed.wingetError) notes.push(`WinGet: ${parsed.wingetError}`);

  return {
    items: [...wuaItems, ...wgItems],
    scannedAt,
    note: notes.length > 0 ? notes.join(' · ') : null,
  };
}
