import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { SoftwareSourceCategory } from '../../shared/types/index.ts';
import {
  buildWindowsSilentUninstallCommand,
  extractKbId,
  getProtectedPackageReason,
  isSafeUninstallPackageName,
} from '../../shared/uninstall.ts';
import { execFileAsync, parseJsonSafe, runPowerShellWithFallback } from '../inventory/helpers.ts';

type LogEntry = { level: 'INFO' | 'WARN' | 'ERROR'; message: string };

interface OsUninstallExecutionResult {
  success: boolean;
  verifiedRemoved: boolean;
  rebootRequired?: boolean;
  commandExecuted: string;
  logs: LogEntry[];
  error?: string;
}

function failResult(logs: LogEntry[], commandExecuted: string, error: string, logMsg = error): OsUninstallExecutionResult {
  logs.push({ level: 'ERROR', message: logMsg });
  return { success: false, verifiedRemoved: false, commandExecuted, logs, error };
}

function okResult(logs: LogEntry[], commandExecuted: string, logMsg: string, rebootRequired = false): OsUninstallExecutionResult {
  logs.push({ level: 'INFO', message: logMsg });
  return { success: true, verifiedRemoved: true, rebootRequired, commandExecuted, logs };
}

const isValidDebianPackageName = (n: string) => /^[a-z0-9][a-z0-9+.-]{0,127}(?::[a-z0-9-]+)?$/i.test(n.trim());
const isValidRpmOrRuntimeName = (n: string) => /^[a-zA-Z0-9][a-zA-Z0-9._+:@/-]{0,127}$/.test(n.trim()) && !n.trim().startsWith('-');
const isPrivilegeFailure = (t: string) => /permission denied|are you root|must be root|sudo:\s+a password is required|not in the sudoers|operation not permitted|requested operation requires elevation|access is denied/i.test(t);

function getExecErrorText(err: unknown) {
  const e = err as { code?: number | string; stderr?: string; stdout?: string; message?: string };
  return {
    code: e?.code,
    stderr: String(e?.stderr || '').trim(),
    stdout: String(e?.stdout || '').trim(),
    message: err instanceof Error ? err.message : String(err || 'Command failed'),
  };
}

async function execPrivileged(
  cmd: string,
  args: string[],
  options: { timeout?: number; env?: NodeJS.ProcessEnv; signal?: AbortSignal } = {}
) {
  const timeout = options.timeout ?? 60_000;
  const env = options.env ? { ...process.env, ...options.env } : process.env;
  const signal = options.signal;
  const isRoot = typeof process.getuid === 'function' ? process.getuid() === 0 : false;
  if (isRoot || os.platform() === 'win32') {
    const res = await execFileAsync(cmd, args, { timeout, env, maxBuffer: 4 * 1024 * 1024, signal });
    return { stdout: res.stdout, stderr: res.stderr, usedSudo: false };
  }
  try {
    const res = await execFileAsync('sudo', ['-n', cmd, ...args], { timeout, env, maxBuffer: 4 * 1024 * 1024, signal });
    return { stdout: res.stdout, stderr: res.stderr, usedSudo: true };
  } catch (sudoErr) {
    const sudoInfo = getExecErrorText(sudoErr);
    if (sudoInfo.code === 'ENOENT') {
      const res = await execFileAsync(cmd, args, { timeout, env, maxBuffer: 4 * 1024 * 1024, signal });
      return { stdout: res.stdout, stderr: res.stderr, usedSudo: false };
    }
    if (isPrivilegeFailure(`${sudoInfo.stderr} ${sudoInfo.message}`)) {
      throw new Error(`Elevated privileges required to run "${cmd}": configure passwordless sudo (NOPASSWD) for ${cmd} or run the SeefPatchPulse service/connector as root.`);
    }
    throw sudoErr;
  }
}

async function runPowerShellWithEnv(
  script: string,
  extraEnv: Record<string, string>,
  timeoutMs = 45_000,
  signal?: AbortSignal
) {
  const res = await runPowerShellWithFallback(script, { timeoutMs, extraEnv, signal });
  return { ok: res.ok, stdout: res.stdout, stderr: res.stderr || res.errorMessage || '', exitCode: res.ok ? 0 : res.notFound ? 'ENOENT' : res.code ?? 1 };
}

function parseWindowsExeAndArgs(cmdLine: string): { exe: string; args: string[] } | null {
  const trimmed = cmdLine.trim();
  if (!trimmed) return null;
  let exe = '';
  let rest = '';
  if (trimmed.startsWith('"')) {
    const endQuote = trimmed.indexOf('"', 1);
    if (endQuote <= 1) return null;
    exe = trimmed.slice(1, endQuote);
    rest = trimmed.slice(endQuote + 1).trim();
  } else {
    const m = trimmed.match(/^(.+?\.exe)(?:\s+(.*))?$/i);
    if (!m) return null;
    exe = m[1];
    rest = (m[2] || '').trim();
  }
  if (!exe || !fs.existsSync(exe)) return null;
  const args: string[] = [];
  const tokenRe = /"([^"]*)"|(\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = tokenRe.exec(rest)) !== null) args.push(m[1] ?? m[2]);
  return { exe, args };
}

async function uninstallOnWindows(
  hostname: string,
  cleanName: string,
  sourceCategory?: SoftwareSourceCategory,
  signal?: AbortSignal
): Promise<OsUninstallExecutionResult> {
  const logs: LogEntry[] = [];
  const kbId = extractKbId(cleanName);

  if (kbId) {
    const checkKbScript = `
$kb = $env:PATCHPILOT_KB_ID
$found = try { Get-HotFix -Id $kb -ErrorAction Stop | Select-Object -First 1 -ExpandProperty HotFixID } catch { $null }
if (-not $found) {
  $found = try {
    Get-CimInstance Win32_QuickFixEngineering -ErrorAction Stop | Where-Object { $_.HotFixID -ieq $kb } | Select-Object -First 1 -ExpandProperty HotFixID
  } catch {
    try {
      Get-WmiObject Win32_QuickFixEngineering -ErrorAction Stop | Where-Object { $_.HotFixID -ieq $kb } | Select-Object -First 1 -ExpandProperty HotFixID
    } catch { $null }
  }
}
if ($found) { Write-Output $found }
`;
    const kbDigits = kbId.slice(2);
    const cmd = `wusa.exe /uninstall /kb:${kbDigits} /quiet /norestart`;
    const beforeKb = await runPowerShellWithEnv(checkKbScript, { PATCHPILOT_KB_ID: kbId }, 20_000, signal);
    if (!beforeKb.ok && beforeKb.exitCode === 'ENOENT') return failResult(logs, cmd, beforeKb.stderr);

    // Only use wusa.exe / DISM when the KB is actually present as a Windows QFE hotfix.
    // Office, .NET, SQL, and app KBs live in the Uninstall registry keys and must fall through below.
    if (beforeKb.stdout.trim()) {
      let rebootPending = false;
      let wusaFailedReason = '';
      try {
        await execFileAsync('wusa.exe', ['/uninstall', `/kb:${kbDigits}`, '/quiet', '/norestart'], { timeout: 180_000, windowsHide: true, signal });
      } catch (err) {
        const info = getExecErrorText(err);
        if (info.code === 3010 || info.code === '3010') rebootPending = true;
        else if (info.code !== 2359303 && info.code !== '2359303') {
          wusaFailedReason = isPrivilegeFailure(`${info.stderr} ${info.message}`)
            ? `Administrator elevation is required to run wusa.exe on ${hostname}.`
            : info.stderr || info.message;
        }
      }

      const afterKb = await runPowerShellWithEnv(checkKbScript, { PATCHPILOT_KB_ID: kbId }, 20_000, signal);
      if (!afterKb.stdout.trim() || rebootPending) {
        return okResult(
          logs,
          cmd,
          rebootPending
            ? `Uninstalled ${kbId} via wusa.exe (exit 3010: reboot required to finalize removal).`
            : `Uninstalled ${kbId} and verified removal via Win32_QuickFixEngineering.`,
          rebootPending
        );
      }

      // Fallback to DISM package removal when wusa.exe could not remove a present QFE hotfix
      const dismPkgFindScript = `
$kb = $env:PATCHPILOT_KB_ID
$pkg = Get-WindowsPackage -Online -ErrorAction SilentlyContinue | Where-Object { $_.PackageName -match ('(?i)' + [regex]::Escape($kb)) -and $_.PackageState -eq 'Installed' } | Select-Object -First 1 -ExpandProperty PackageName
if ($pkg) { Write-Output $pkg }
`;
      const dismPkgRes = await runPowerShellWithEnv(dismPkgFindScript, { PATCHPILOT_KB_ID: kbId }, 25_000, signal);
      const dismPkgName = dismPkgRes.stdout.trim();
      if (dismPkgName) {
        const dismCmd = `dism.exe /online /remove-package /packagename:${dismPkgName} /quiet /norestart`;
        let dismReboot = false;
        let dismErr = '';
        try {
          await execFileAsync('dism.exe', ['/online', '/remove-package', `/packagename:${dismPkgName}`, '/quiet', '/norestart'], { timeout: 180_000, windowsHide: true, signal });
        } catch (err) {
          const info = getExecErrorText(err);
          if (info.code === 3010 || info.code === '3010') dismReboot = true;
          else dismErr = info.stderr || info.message;
        }
        const afterDism = await runPowerShellWithEnv(checkKbScript, { PATCHPILOT_KB_ID: kbId }, 20_000, signal);
        if (!afterDism.stdout.trim() || dismReboot) {
          return okResult(
            logs,
            dismCmd,
            dismReboot
              ? `Uninstalled ${kbId} via dism.exe (exit 3010: reboot required to finalize removal).`
              : `Uninstalled ${kbId} via dism.exe and verified removal via Win32_QuickFixEngineering.`,
            dismReboot
          );
        }
        return failResult(logs, dismCmd, dismErr || wusaFailedReason || `Both wusa.exe and dism.exe completed, but ${kbId} is still present on ${hostname}.`);
      }

      return failResult(
        logs,
        cmd,
        wusaFailedReason || `wusa.exe exited cleanly, but ${kbId} still appears in Win32_QuickFixEngineering (reboot may be required or update is permanent).`
      );
    }
  }

  const lookupScript = `
$target = $env:PATCHPILOT_PKG_NAME
$kbId = $env:PATCHPILOT_KB_ID
$regPaths = @(
  'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',
  'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',
  'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'
)
$items = @()
foreach ($rp in $regPaths) {
  $found = Get-ItemProperty -Path $rp -ErrorAction SilentlyContinue | Where-Object {
    $dn = if ($_.DisplayName) { [string]$_.DisplayName.Trim() } else { '' }
    $dn -and (
      ($dn -ieq $target) -or
      ($kbId -and $dn -match ('(?i)\\b' + [regex]::Escape($kbId) + '\\b'))
    )
  }
  foreach ($item in $found) {
    $items += [PSCustomObject]@{ kind = 'registry'; name = [string]$item.DisplayName; psPath = [string]$item.PSPath; psChildName = [string]$item.PSChildName; uninstallString = [string]$item.UninstallString; quietUninstallString = [string]$item.QuietUninstallString; windowsInstaller = [int]($item.WindowsInstaller -as [int]) }
  }
}
if ($items.Count -eq 0) {
  $appx = Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { $_.Name -ieq $target } | Select-Object -First 1
  if ($appx) { $items += [PSCustomObject]@{ kind = 'appx'; name = [string]$appx.Name; packageFullName = [string]$appx.PackageFullName } }
}
@{ items = @($items) } | ConvertTo-Json -Depth 4 -Compress
`;

  const officePatchVerifyScript = `
$prod = $env:PATCHPILOT_PROD
$pat = $env:PATCHPILOT_PAT
$psPath = $env:PATCHPILOT_PSPATH
$cn = $env:PATCHPILOT_CHILD
$u = $env:PATCHPILOT_UNINST
function To-MsiC($g) {
  if (-not $g) { return '' }
  $h = ([string]$g -replace '[\\{\\}-]', '').ToUpperInvariant()
  if ($h.Length -ne 32) { return '' }
  $idx = @(7,6,5,4,3,2,1,0,11,10,9,8,15,14,13,12,17,16,19,18,21,20,23,22,25,24,27,26,29,28,31,30)
  $sb = New-Object System.Text.StringBuilder
  foreach ($i in $idx) { [void]$sb.Append($h[$i]) }
  return $sb.ToString()
}
function Test-LocalMsiPatch($p, $pt) {
  $cp = To-MsiC $p; $cpat = To-MsiC $pt
  if (-not $cp -or -not $cpat) { return @{ known = $false; applied = $true; uninstallable = $null } }
  $prodKeys = @(Get-Item -Path ("HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\*\\Products\\$cp") -ErrorAction SilentlyContinue)
  if ($prodKeys.Count -gt 0) {
    $patchProps = @(Get-ItemProperty -Path ("HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\*\\Products\\$cp\\Patches\\$cpat") -ErrorAction SilentlyContinue)
    foreach ($pp in $patchProps) {
      if ($null -eq $pp.State -or [int]$pp.State -eq 1) {
        $uf = if ($null -ne $pp.Uninstallable) { [int]$pp.Uninstallable } else { $null }
        return @{ known = $true; applied = $true; uninstallable = $uf }
      }
    }
    return @{ known = $true; applied = $false; uninstallable = $null }
  }
  try {
    $wi = New-Object -ComObject WindowsInstaller.Installer
    $pl = @($wi.Patches($p))
    $has = $false
    foreach ($item in $pl) { if (([string]$item).ToLowerInvariant() -eq $pt.ToLowerInvariant()) { $has = $true; break } }
    return @{ known = $true; applied = $has; uninstallable = $null }
  } catch {}
  return @{ known = $false; applied = $true; uninstallable = $null }
}
for ($w = 0; $w -lt 6; $w++) {
  $alive = @(Get-CimInstance Win32_Process -Filter "Name='msiexec.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -and $_.CommandLine -match [regex]::Escape($pat) })
  if ($alive.Count -eq 0) { break }
  Start-Sleep -Seconds 2
}
if ($psPath -and (Test-Path -LiteralPath $psPath -ErrorAction SilentlyContinue)) {
  $st = Test-LocalMsiPatch $prod $pat
  $retried = $false
  if ($st.known -and $st.applied -and $st.uninstallable -ne 0 -and $prod -and $pat) {
    $retried = $true
    $alt = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/i', $prod, "MSIPATCHREMOVE=$pat", '/qn', '/norestart', 'REBOOT=REALLYSUPPRESS') -WindowStyle Hidden -PassThru
    if ($alt -and -not $alt.WaitForExit(120000)) { try { $alt.Kill() } catch {} }
    Start-Sleep -Seconds 2
    $st = Test-LocalMsiPatch $prod $pat
  }
  if ((Test-Path -LiteralPath $psPath -ErrorAction SilentlyContinue) -and $st.known -and -not $st.applied -and (($u -match '(?i)oarpmany\\.exe') -or ($cn -match ('(?i)' + [regex]::Escape($pat))))) {
    try { Remove-Item -LiteralPath $psPath -Force -ErrorAction SilentlyContinue } catch {}
  }
  [PSCustomObject]@{ applied = [bool]$st.applied; uninstallable = $st.uninstallable; retried = $retried; stillExists = [bool](Test-Path -LiteralPath $psPath -ErrorAction SilentlyContinue) } | ConvertTo-Json -Compress
} else {
  [PSCustomObject]@{ applied = $false; uninstallable = $null; retried = $false; stillExists = $false } | ConvertTo-Json -Compress
}
`;

  const lookupEnv: Record<string, string> = {
    PATCHPILOT_PKG_NAME: cleanName,
    ...(kbId ? { PATCHPILOT_KB_ID: kbId } : {}),
  };
  const beforeRes = await runPowerShellWithEnv(lookupScript, lookupEnv, 25_000, signal);
  if (!beforeRes.ok && beforeRes.exitCode === 'ENOENT') return failResult(logs, 'PowerShell lookup unavailable', beforeRes.stderr);

  interface WinMatchItem {
    kind?: string;
    name?: string;
    psPath?: string;
    psChildName?: string;
    uninstallString?: string;
    quietUninstallString?: string;
    windowsInstaller?: number;
    packageFullName?: string;
  }
  const beforePayload = parseJsonSafe<{ items?: WinMatchItem[] }>(beforeRes.stdout);
  let matchedItems: WinMatchItem[] = Array.isArray(beforePayload?.items) ? beforePayload.items : [];

  if (matchedItems.length === 0 && sourceCategory === 'Runtime') {
    const runtimeRes = await uninstallRuntimePackage(hostname, cleanName, signal);
    if (runtimeRes) return runtimeRes;
  }

  if (matchedItems.length === 0) {
    let wingetFound = false;
    if (!kbId) {
      try {
        const wg = await execFileAsync('winget', ['list', '--exact', '--name', cleanName, '--accept-source-agreements'], { timeout: 20_000, windowsHide: true, signal });
        wingetFound = wg.stdout.toLowerCase().includes(cleanName.toLowerCase());
      } catch {
        wingetFound = false;
      }
    }
    if (!wingetFound) {
      return okResult(
        logs,
        kbId ? `Windows QFE & Registry presence check (${kbId} absent)` : 'Windows Registry & Appx presence check (already absent)',
        kbId
          ? `Live Windows QFE & Registry inventory confirmed ${kbId} is not installed on ${hostname}.`
          : `Live Windows Registry & Appx inventory confirmed "${cleanName}" is not installed on ${hostname}.`
      );
    }
    matchedItems = [{ kind: 'winget', name: cleanName }];
  }

  const executedCommands: string[] = [];
  const seenCommands = new Set<string>();
  let anyRemovedOk = false;
  let rebootPending = false;
  let lastErr = '';
  let permanentPatchErr = '';

  for (const matched of matchedItems) {
    let commandExecuted = '';
    let removedOk = false;

    if (matched.kind === 'appx' && matched.packageFullName) {
      commandExecuted = `Remove-AppxPackage -Package "${matched.packageFullName}"`;
      if (!seenCommands.has(commandExecuted.toLowerCase())) {
        seenCommands.add(commandExecuted.toLowerCase());
        executedCommands.push(commandExecuted);
        const appxRes = await runPowerShellWithEnv(`Remove-AppxPackage -Package $env:PATCHPILOT_APPX_FULL -ErrorAction Stop`, { PATCHPILOT_APPX_FULL: matched.packageFullName }, 60_000, signal);
        removedOk = appxRes.ok;
        if (!removedOk) lastErr = appxRes.stderr;
      } else {
        removedOk = true;
      }
    } else {
      const winCmd = buildWindowsSilentUninstallCommand(matched);
      if (winCmd && (winCmd.kind === 'msp-patch' || winCmd.kind === 'msi-product')) {
        commandExecuted = winCmd.commandLine;
        const cmdKey = commandExecuted.toLowerCase();
        if (!seenCommands.has(cmdKey)) {
          seenCommands.add(cmdKey);
          executedCommands.push(commandExecuted);
          try {
            await execFileAsync(winCmd.exe, winCmd.args, { timeout: 180_000, windowsHide: true, signal });
            removedOk = true;
          } catch (err) {
            const info = getExecErrorText(err);
            if ([3010, '3010', 1641, '1641'].includes(info.code as string | number)) {
              removedOk = true;
              rebootPending = true;
            } else if (winCmd.kind === 'msp-patch' && [1605, '1605', 1642, '1642'].includes(info.code as string | number)) {
              removedOk = true;
            } else {
              lastErr = info.stderr || info.message;
            }
          }
        } else {
          removedOk = true;
        }

        if (removedOk && !rebootPending && winCmd.kind === 'msp-patch' && winCmd.isOfficePatch && winCmd.productGuid && winCmd.patchGuid && matched.psPath) {
          const vRes = await runPowerShellWithEnv(
            officePatchVerifyScript,
            {
              PATCHPILOT_PROD: winCmd.productGuid,
              PATCHPILOT_PAT: winCmd.patchGuid,
              PATCHPILOT_PSPATH: matched.psPath,
              PATCHPILOT_CHILD: matched.psChildName || '',
              PATCHPILOT_UNINST: `${matched.quietUninstallString || ''} ${matched.uninstallString || ''}`,
            },
            60_000,
            signal
          );
          const vJson = parseJsonSafe<{ applied?: boolean; uninstallable?: number | null; retried?: boolean }>(vRes.stdout);
          if (vJson?.retried) {
            executedCommands.push(`msiexec.exe /i ${winCmd.productGuid} MSIPATCHREMOVE=${winCmd.patchGuid} /qn /norestart REBOOT=REALLYSUPPRESS`);
          }
          if (vJson?.applied && vJson?.uninstallable === 0) {
            permanentPatchErr = `Update "${cleanName}" is marked permanent (Uninstallable=0) by Microsoft Office/Windows Installer and cannot be removed.`;
          }
        }
      }

      if (!removedOk && winCmd?.kind !== 'msp-patch') {
        const wgCmd = `winget uninstall --exact --name "${matched.name || cleanName}" --silent`;
        if (!seenCommands.has(wgCmd.toLowerCase())) {
          seenCommands.add(wgCmd.toLowerCase());
          commandExecuted = wgCmd;
          try {
            await execFileAsync('winget', ['uninstall', '--exact', '--name', matched.name || cleanName, '--silent', '--accept-source-agreements', '--disable-interactivity'], { timeout: 180_000, windowsHide: true, signal });
            executedCommands.push(commandExecuted);
            removedOk = true;
          } catch (wgErr) {
            const info = getExecErrorText(wgErr);
            lastErr = info.stderr || info.message;
          }
        }
      }

      // Try parsed QuietUninstallString or UninstallString-derived silent command (covers NSIS /S, Inno /VERYSILENT, etc.)
      if (!removedOk && winCmd?.kind !== 'msp-patch' && winCmd && (winCmd.kind === 'quiet-exe' || winCmd.kind === 'exe')) {
        const parsed = matched.quietUninstallString
          ? parseWindowsExeAndArgs(matched.quietUninstallString)
          : null;
        const runExe = parsed?.exe || winCmd.exe;
        const runArgs = parsed?.args || winCmd.args;
        if (runExe) {
          commandExecuted = `${runExe} ${runArgs.join(' ')}`.trim();
          if (!seenCommands.has(commandExecuted.toLowerCase())) {
            seenCommands.add(commandExecuted.toLowerCase());
            executedCommands.push(commandExecuted);
            try {
              await execFileAsync(runExe, runArgs, { timeout: 180_000, windowsHide: true, signal });
              removedOk = true;
            } catch (qErr) {
              const info = getExecErrorText(qErr);
              if ([3010, '3010', 1641, '1641'].includes(info.code as string | number)) {
                removedOk = true;
                rebootPending = true;
              } else {
                lastErr = info.stderr || info.message;
              }
            }
          } else {
            removedOk = true;
          }
        }
      }

      if (!removedOk && winCmd?.kind !== 'msp-patch') {
        commandExecuted = `PowerShell: Get-Package "${matched.name || cleanName}" | Uninstall-Package -Force`;
        if (!seenCommands.has(commandExecuted.toLowerCase())) {
          seenCommands.add(commandExecuted.toLowerCase());
          executedCommands.push(commandExecuted);
          const psPkg = await runPowerShellWithEnv(`Get-Package -Name $env:PATCHPILOT_PKG_NAME -ErrorAction Stop | Uninstall-Package -Force -ErrorAction Stop`, { PATCHPILOT_PKG_NAME: matched.name || cleanName }, 180_000, signal);
          if (psPkg.ok) removedOk = true;
          else lastErr = psPkg.stderr || lastErr || 'Windows PackageManagement could not silently uninstall package.';
        }
      }
    }

    if (removedOk) anyRemovedOk = true;
  }

  const commandExecuted = executedCommands.join('; ') || 'Windows silent uninstaller';
  if (!anyRemovedOk) {
    const reason = permanentPatchErr || (isPrivilegeFailure(lastErr) ? `Administrator elevation is required to uninstall "${cleanName}" on ${hostname}.` : lastErr || `Silent uninstallation failed for "${cleanName}".`);
    return failResult(logs, commandExecuted, reason);
  }

  const afterRes = await runPowerShellWithEnv(lookupScript, lookupEnv, 25_000, signal);
  const afterPayload = parseJsonSafe<{ items?: WinMatchItem[] }>(afterRes.stdout);
  const remainingItems = Array.isArray(afterPayload?.items) ? afterPayload.items : [];
  if (remainingItems.length > 0 && !rebootPending) {
    return failResult(
      logs,
      commandExecuted,
      permanentPatchErr || `Uninstaller finished (${commandExecuted}), but "${cleanName}" still appeared in Windows inventory.`
    );
  }
  return okResult(
    logs,
    commandExecuted,
    rebootPending
      ? `Uninstalled "${cleanName}" (reboot required to finalize removal).`
      : `Uninstalled "${cleanName}" and verified absence from Windows Registry & Appx inventory.`,
    rebootPending
  );
}

async function uninstallRuntimePackage(hostname: string, cleanName: string, signal?: AbortSignal): Promise<OsUninstallExecutionResult | null> {
  if (!isValidRpmOrRuntimeName(cleanName)) return null;
  const logs: LogEntry[] = [];

  try {
    const { stdout } = await execFileAsync('npm', ['ls', '-g', cleanName, '--depth=0', '--json'], { timeout: 8000, signal });
    const deps = (JSON.parse(stdout || '{}') as { dependencies?: Record<string, unknown> }).dependencies || {};
    const targetKey = Object.keys(deps).find((k) => k.toLowerCase() === cleanName.toLowerCase());
    if (targetKey) {
      const cmd = `npm uninstall -g ${targetKey}`;
      try {
        await execPrivileged('npm', ['uninstall', '-g', targetKey], { timeout: 60_000, signal });
        return okResult(logs, cmd, `Removed global npm runtime package "${targetKey}" on ${hostname}.`);
      } catch (err) {
        const info = getExecErrorText(err);
        const msg = info.stderr || info.message;
        return failResult(logs, cmd, msg, `${cmd} failed: ${msg}`);
      }
    }
  } catch {
    // Not a global npm package
  }

  for (const pipBin of ['pip3', 'pip']) {
    try {
      await execFileAsync(pipBin, ['show', cleanName], { timeout: 8000, signal });
      const cmd = `${pipBin} uninstall -y ${cleanName}`;
      try {
        await execPrivileged(pipBin, ['uninstall', '-y', '--break-system-packages', cleanName], { timeout: 60_000, signal });
      } catch {
        await execPrivileged(pipBin, ['uninstall', '-y', cleanName], { timeout: 60_000, signal });
      }
      return okResult(logs, cmd, `Removed Python runtime package "${cleanName}" via ${pipBin} on ${hostname}.`);
    } catch {
      // Not installed in this pip binary or pip unavailable
    }
  }

  return null;
}

async function uninstallOnMacOs(hostname: string, cleanName: string): Promise<OsUninstallExecutionResult> {
  const logs: LogEntry[] = [];

  if (isValidRpmOrRuntimeName(cleanName)) {
    for (const caskFlag of [false, true]) {
      try {
        await execFileAsync('brew', caskFlag ? ['list', '--cask', cleanName] : ['list', '--formula', cleanName], { timeout: 8000 });
        const uninstallArgs = caskFlag ? ['uninstall', '--cask', cleanName] : ['uninstall', cleanName];
        const cmd = `brew ${uninstallArgs.join(' ')}`;
        await execFileAsync('brew', uninstallArgs, { timeout: 120_000 });
        return okResult(logs, cmd, `Uninstalled "${cleanName}" via Homebrew on ${hostname}.`);
      } catch {
        // Not installed via this brew formula/cask
      }
    }
  }

  const runtimeRes = await uninstallRuntimePackage(hostname, cleanName);
  if (runtimeRes) return runtimeRes;

  const appPath = path.join('/Applications', path.basename(cleanName.replace(/\.app$/i, '')) + '.app');
  if (!cleanName.includes('/') && !cleanName.includes('..') && fs.existsSync(appPath) && path.dirname(appPath) === '/Applications') {
    const cmd = `rm -rf ${appPath}`;
    try {
      await execPrivileged('rm', ['-rf', '--', appPath], { timeout: 30_000 });
      return okResult(logs, cmd, `Removed macOS app bundle ${appPath} on ${hostname}.`);
    } catch (err) {
      const info = getExecErrorText(err);
      return failResult(logs, cmd, info.stderr || info.message);
    }
  }

  return failResult(logs, 'macOS package lookup', `Could not find "${cleanName}" in Homebrew, /Applications, npm, or pip on ${hostname}.`);
}

async function queryDpkgInstalled(cleanName: string): Promise<{ queried: boolean; pkgName: string | null; version: string | null }> {
  try {
    const { stdout } = await execFileAsync('dpkg-query', ['-W', '-f=${Package}\t${Version}\t${Status}\n'], { timeout: 6000, maxBuffer: 6 * 1024 * 1024 });
    const targetLower = cleanName.toLowerCase();
    const targetBase = targetLower.split(':')[0];
    for (const line of stdout.split('\n')) {
      const [pkg, ver, status] = line.split('\t');
      if (!pkg || !status?.includes('install ok installed')) continue;
      const pkgLower = pkg.trim().toLowerCase();
      if (pkgLower === targetLower || pkgLower.split(':')[0] === targetBase) {
        return { queried: true, pkgName: pkg.trim(), version: (ver || '').trim() };
      }
    }
    return { queried: true, pkgName: null, version: null };
  } catch {
    return { queried: false, pkgName: null, version: null };
  }
}

async function queryRpmInstalled(cleanName: string): Promise<{ queried: boolean; pkgName: string | null; version: string | null }> {
  try {
    const { stdout } = await execFileAsync('rpm', ['-qa', '--queryformat', '%{NAME}\t%{VERSION}-%{RELEASE}\n'], { timeout: 6000, maxBuffer: 6 * 1024 * 1024 });
    const targetLower = cleanName.toLowerCase();
    for (const line of stdout.split('\n')) {
      const [pkg, ver] = line.split('\t');
      if (pkg && pkg.trim().toLowerCase() === targetLower) return { queried: true, pkgName: pkg.trim(), version: (ver || '').trim() };
    }
    return { queried: true, pkgName: null, version: null };
  } catch {
    return { queried: false, pkgName: null, version: null };
  }
}

function resolveLinuxCandidatePkgName(cleanName: string, sourceCategory?: SoftwareSourceCategory): string {
  const lower = cleanName.trim().toLowerCase();
  if (sourceCategory === 'On-Device' || sourceCategory === 'Runtime') {
    const aliases: Record<string, string> = { git: 'git', python: 'python3', 'python 3': 'python3', curl: 'curl', openssl: 'openssl' };
    if (aliases[lower]) return aliases[lower];
  }
  return cleanName;
}

function formatLinuxPrivilegeError(hostname: string, cmd: string, rawMsg: string): string {
  if (!isPrivilegeFailure(rawMsg)) return rawMsg;
  let who = 'non-root';
  try {
    const uid = typeof process.getuid === 'function' ? process.getuid() : '?';
    who = `${os.userInfo().username} (uid ${uid})`;
  } catch {
    // ignore
  }
  return `Root privileges required on ${hostname} (running as ${who}): "${cmd}" failed with permission denied. Run SeefPatchPulse or an On-Premises Connector (--execute-jobs) as root/Administrator, or configure passwordless sudo.`;
}

async function isBinaryPresentOnPath(binName: string): Promise<string | null> {
  if (!/^[a-zA-Z0-9._-]+$/.test(binName)) return null;
  try {
    const { stdout } = await execFileAsync('which', [binName], { timeout: 3000 });
    return stdout.trim().split('\n')[0]?.trim() || null;
  } catch {
    return null;
  }
}

async function uninstallOnLinux(
  hostname: string,
  cleanName: string,
  sourceCategory?: SoftwareSourceCategory,
  signal?: AbortSignal
): Promise<OsUninstallExecutionResult> {
  const logs: LogEntry[] = [];
  if (sourceCategory === 'Runtime') {
    const rt = await uninstallRuntimePackage(hostname, cleanName, signal);
    if (rt) return rt;
  }

  const candidatePkg = resolveLinuxCandidatePkgName(cleanName, sourceCategory);
  const dpkgCheck = await queryDpkgInstalled(candidatePkg);
  if (dpkgCheck.pkgName) {
    if (!isValidDebianPackageName(dpkgCheck.pkgName)) return failResult(logs, 'dpkg validation blocked', `Package "${dpkgCheck.pkgName}" failed strict Debian package validation.`);
    const cmd = `apt-get remove -y -- ${dpkgCheck.pkgName}`;
    try {
      await execPrivileged('apt-get', ['remove', '-y', '--', dpkgCheck.pkgName], { timeout: 90_000, env: { DEBIAN_FRONTEND: 'noninteractive' }, signal });
      if ((await queryDpkgInstalled(dpkgCheck.pkgName)).pkgName) return failResult(logs, cmd, `apt-get remove finished, but ${dpkgCheck.pkgName} still appears installed in dpkg-query.`);
      return okResult(logs, cmd, `Uninstalled ${dpkgCheck.pkgName} (${dpkgCheck.version}) and verified absence via dpkg-query.`);
    } catch (err) {
      const info = getExecErrorText(err);
      const msg = formatLinuxPrivilegeError(hostname, cmd, info.stderr || info.message);
      return failResult(logs, cmd, msg, `apt-get remove failed on ${hostname}: ${msg}`);
    }
  }

  const rpmCheck = await queryRpmInstalled(candidatePkg);
  if (rpmCheck.pkgName) {
    if (!isValidRpmOrRuntimeName(rpmCheck.pkgName)) return failResult(logs, 'rpm validation blocked', `Package "${rpmCheck.pkgName}" failed strict RPM package validation.`);
    const cmd = `rpm -e -- ${rpmCheck.pkgName}`;
    try {
      await execPrivileged('rpm', ['-e', '--', rpmCheck.pkgName], { timeout: 90_000, signal });
      if ((await queryRpmInstalled(rpmCheck.pkgName)).pkgName) return failResult(logs, cmd, `rpm -e finished, but ${rpmCheck.pkgName} still appears in rpm -qa.`);
      return okResult(logs, cmd, `Uninstalled ${rpmCheck.pkgName} (${rpmCheck.version}) and verified absence via rpm -qa.`);
    } catch (err) {
      const info = getExecErrorText(err);
      const msg = formatLinuxPrivilegeError(hostname, cmd, info.stderr || info.message);
      return failResult(logs, cmd, msg, `rpm -e failed on ${hostname}: ${msg}`);
    }
  }

  const rtFallback = await uninstallRuntimePackage(hostname, cleanName, signal);
  if (rtFallback) return rtFallback;

  if (sourceCategory === 'On-Device' || sourceCategory === 'Runtime') {
    const binPath = await isBinaryPresentOnPath(candidatePkg);
    const msg = binPath
      ? `"${cleanName}" (${binPath}) is an On-Device/Runtime installation not managed by dpkg/rpm/npm/pip on ${hostname}; remove it manually or with root privileges.`
      : `"${cleanName}" is an On-Device/Runtime entry not managed by dpkg/rpm/npm/pip and cannot be uninstalled automatically on ${hostname}.`;
    return failResult(logs, 'On-Device / Runtime uninstall check', msg);
  }

  if (!dpkgCheck.queried && !rpmCheck.queried) {
    return failResult(logs, 'No OS package manager found', `Neither dpkg-query nor rpm is available on ${hostname}; cannot verify or uninstall "${cleanName}".`);
  }

  return okResult(logs, 'Live package presence check (already absent)', `Live package inventory confirmed "${cleanName}" is not present on ${hostname}.`);
}

export async function executeLocalOsUninstall(
  hostname: string,
  packageName: string,
  sourceCategory?: SoftwareSourceCategory,
  options?: { signal?: AbortSignal }
): Promise<OsUninstallExecutionResult> {
  const cleanName = packageName.trim();
  const logs: LogEntry[] = [];
  if (!isSafeUninstallPackageName(cleanName)) return failResult(logs, 'Rejected before execution', `Refused uninstallation: package name "${packageName}" failed strict safety validation.`);
  const protectedReason = getProtectedPackageReason(cleanName);
  if (protectedReason) return failResult(logs, 'Blocked by core OS package safeguard', protectedReason);

  const platform = os.platform();
  if (platform === 'win32') return uninstallOnWindows(hostname, cleanName, sourceCategory, options?.signal);
  if (platform === 'darwin') return uninstallOnMacOs(hostname, cleanName);
  return uninstallOnLinux(hostname, cleanName, sourceCategory, options?.signal);
}
