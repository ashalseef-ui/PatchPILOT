import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { SoftwareSourceCategory } from '../shared/types.ts';
import {
  buildWindowsSilentUninstallCommand,
  extractKbId,
  getProtectedPackageReason,
  isSafeUninstallPackageName,
} from '../shared/uninstall.ts';
import { execFileAsync, runPowerShellWithFallback } from './inventory/helpers.ts';

type LogEntry = { level: 'INFO' | 'WARN' | 'ERROR'; message: string };

export interface OsUninstallExecutionResult {
  success: boolean;
  verifiedRemoved: boolean;
  commandExecuted: string;
  logs: LogEntry[];
  error?: string;
}

function failResult(logs: LogEntry[], commandExecuted: string, error: string, logMsg = error): OsUninstallExecutionResult {
  logs.push({ level: 'ERROR', message: logMsg });
  return { success: false, verifiedRemoved: false, commandExecuted, logs, error };
}

function okResult(logs: LogEntry[], commandExecuted: string, logMsg: string): OsUninstallExecutionResult {
  logs.push({ level: 'INFO', message: logMsg });
  return { success: true, verifiedRemoved: true, commandExecuted, logs };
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

async function execPrivileged(cmd: string, args: string[], options: { timeout?: number; env?: NodeJS.ProcessEnv } = {}) {
  const timeout = options.timeout ?? 60_000;
  const env = options.env ? { ...process.env, ...options.env } : process.env;
  const isRoot = typeof process.getuid === 'function' ? process.getuid() === 0 : false;
  if (isRoot || os.platform() === 'win32') {
    const res = await execFileAsync(cmd, args, { timeout, env, maxBuffer: 4 * 1024 * 1024 });
    return { stdout: res.stdout, stderr: res.stderr, usedSudo: false };
  }
  try {
    const res = await execFileAsync('sudo', ['-n', cmd, ...args], { timeout, env, maxBuffer: 4 * 1024 * 1024 });
    return { stdout: res.stdout, stderr: res.stderr, usedSudo: true };
  } catch (sudoErr) {
    const sudoInfo = getExecErrorText(sudoErr);
    if (sudoInfo.code === 'ENOENT') {
      const res = await execFileAsync(cmd, args, { timeout, env, maxBuffer: 4 * 1024 * 1024 });
      return { stdout: res.stdout, stderr: res.stderr, usedSudo: false };
    }
    if (isPrivilegeFailure(`${sudoInfo.stderr} ${sudoInfo.message}`)) {
      throw new Error(`Elevated privileges required to run "${cmd}": configure passwordless sudo (NOPASSWD) for ${cmd} or run the PatchPilot service/connector as root.`);
    }
    throw sudoErr;
  }
}

async function runPowerShellWithEnv(script: string, extraEnv: Record<string, string>, timeoutMs = 45_000) {
  const res = await runPowerShellWithFallback(script, { timeoutMs, extraEnv });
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

async function uninstallOnWindows(hostname: string, cleanName: string, sourceCategory?: SoftwareSourceCategory): Promise<OsUninstallExecutionResult> {
  const logs: LogEntry[] = [];
  const kbId = extractKbId(cleanName);

  if (kbId) {
    const checkKbScript = `\n$kb = $env:PATCHPILOT_KB_ID\n$found = Get-CimInstance Win32_QuickFixEngineering -ErrorAction SilentlyContinue | Where-Object { $_.HotFixID -ieq $kb } | Select-Object -First 1 -ExpandProperty HotFixID\nif ($found) { Write-Output $found }\n`;
    const kbDigits = kbId.slice(2);
    const cmd = `wusa.exe /uninstall /kb:${kbDigits} /quiet /norestart`;
    const beforeKb = await runPowerShellWithEnv(checkKbScript, { PATCHPILOT_KB_ID: kbId }, 20_000);
    if (!beforeKb.ok && beforeKb.exitCode === 'ENOENT') return failResult(logs, cmd, beforeKb.stderr);
    if (!beforeKb.stdout.trim()) return okResult(logs, `Win32_QuickFixEngineering presence check (${kbId} absent)`, `Win32_QuickFixEngineering confirmed ${kbId} is not installed on ${hostname}.`);

    let rebootPending = false;
    try {
      await execFileAsync('wusa.exe', ['/uninstall', `/kb:${kbDigits}`, '/quiet', '/norestart'], { timeout: 180_000, windowsHide: true });
    } catch (err) {
      const info = getExecErrorText(err);
      if (info.code === 3010 || info.code === '3010') rebootPending = true;
      else if (info.code !== 2359303 && info.code !== '2359303') {
        const reason = isPrivilegeFailure(`${info.stderr} ${info.message}`) ? `Administrator elevation is required to run wusa.exe on ${hostname}.` : info.stderr || info.message;
        return failResult(logs, cmd, reason, `${cmd} failed: ${reason}`);
      }
    }

    const afterKb = await runPowerShellWithEnv(checkKbScript, { PATCHPILOT_KB_ID: kbId }, 20_000);
    if (afterKb.stdout.trim() && !rebootPending) {
      return failResult(logs, cmd, `wusa.exe exited cleanly, but ${kbId} still appears in Win32_QuickFixEngineering (a reboot may be required).`);
    }
    return okResult(
      logs,
      cmd,
      rebootPending ? `Uninstalled ${kbId} via wusa.exe (exit 3010: reboot required to finalize removal).` : `Uninstalled ${kbId} and verified removal via Win32_QuickFixEngineering.`
    );
  }

  const lookupScript = `
$target = $env:PATCHPILOT_PKG_NAME
$regPaths = @(
  'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',
  'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',
  'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'
)
$match = $null
foreach ($rp in $regPaths) {
  $item = Get-ItemProperty -Path $rp -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and $_.DisplayName.Trim() -ieq $target } | Select-Object -First 1
  if ($item) {
    $match = [PSCustomObject]@{ kind = 'registry'; name = [string]$item.DisplayName; psChildName = [string]$item.PSChildName; uninstallString = [string]$item.UninstallString; quietUninstallString = [string]$item.QuietUninstallString; windowsInstaller = [int]($item.WindowsInstaller -as [int]) }
    break
  }
}
if (-not $match) {
  $appx = Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { $_.Name -ieq $target } | Select-Object -First 1
  if ($appx) { $match = [PSCustomObject]@{ kind = 'appx'; name = [string]$appx.Name; packageFullName = [string]$appx.PackageFullName } }
}
if ($match) { $match | ConvertTo-Json -Compress }
`;

  const beforeRes = await runPowerShellWithEnv(lookupScript, { PATCHPILOT_PKG_NAME: cleanName }, 25_000);
  if (!beforeRes.ok && beforeRes.exitCode === 'ENOENT') return failResult(logs, 'PowerShell lookup unavailable', beforeRes.stderr);

  let matched: {
    kind?: string;
    name?: string;
    psChildName?: string;
    uninstallString?: string;
    quietUninstallString?: string;
    windowsInstaller?: number;
    packageFullName?: string;
  } | null = null;
  if (beforeRes.stdout.trim()) {
    try {
      matched = JSON.parse(beforeRes.stdout.trim());
    } catch {
      matched = null;
    }
  }

  if (!matched && sourceCategory === 'Runtime') {
    const runtimeRes = await uninstallRuntimePackage(hostname, cleanName);
    if (runtimeRes) return runtimeRes;
  }

  if (!matched) {
    let wingetFound = false;
    try {
      const wg = await execFileAsync('winget', ['list', '--exact', '--name', cleanName, '--accept-source-agreements'], { timeout: 20_000, windowsHide: true });
      wingetFound = wg.stdout.toLowerCase().includes(cleanName.toLowerCase());
    } catch {
      wingetFound = false;
    }
    if (!wingetFound) return okResult(logs, 'Windows Registry & Appx presence check (already absent)', `Live Windows Registry & Appx inventory confirmed "${cleanName}" is not installed on ${hostname}.`);
    matched = { kind: 'winget', name: cleanName };
  }

  let commandExecuted = '';
  let removedOk = false;
  let lastErr = '';

  if (matched.kind === 'appx' && matched.packageFullName) {
    commandExecuted = `Remove-AppxPackage -Package "${matched.packageFullName}"`;
    const appxRes = await runPowerShellWithEnv(`Remove-AppxPackage -Package $env:PATCHPILOT_APPX_FULL -ErrorAction Stop`, { PATCHPILOT_APPX_FULL: matched.packageFullName }, 60_000);
    removedOk = appxRes.ok;
    lastErr = appxRes.stderr;
  } else {
    const winCmd = buildWindowsSilentUninstallCommand(matched);
    if (winCmd && (winCmd.kind === 'msp-patch' || winCmd.kind === 'msi-product')) {
      commandExecuted = winCmd.commandLine;
      try {
        await execFileAsync(winCmd.exe, winCmd.args, { timeout: 180_000, windowsHide: true });
        removedOk = true;
      } catch (err) {
        const info = getExecErrorText(err);
        if ([3010, '3010', 1641, '1641'].includes(info.code as string | number)) removedOk = true;
        else lastErr = info.stderr || info.message;
      }
    }

    if (!removedOk && winCmd?.kind !== 'msp-patch') {
      try {
        commandExecuted = `winget uninstall --exact --name "${cleanName}" --silent`;
        await execFileAsync('winget', ['uninstall', '--exact', '--name', matched.name || cleanName, '--silent', '--accept-source-agreements', '--disable-interactivity'], { timeout: 180_000, windowsHide: true });
        removedOk = true;
      } catch (wgErr) {
        const info = getExecErrorText(wgErr);
        lastErr = info.stderr || info.message;
      }
    }

    if (!removedOk && winCmd?.kind !== 'msp-patch' && matched.quietUninstallString) {
      const parsed = parseWindowsExeAndArgs(matched.quietUninstallString);
      if (parsed) {
        commandExecuted = `${parsed.exe} ${parsed.args.join(' ')}`.trim();
        try {
          await execFileAsync(parsed.exe, parsed.args, { timeout: 180_000, windowsHide: true });
          removedOk = true;
        } catch (qErr) {
          const info = getExecErrorText(qErr);
          lastErr = info.stderr || info.message;
        }
      }
    }

    if (!removedOk && winCmd?.kind !== 'msp-patch') {
      commandExecuted = `PowerShell: Get-Package "${cleanName}" | Uninstall-Package -Force`;
      const psPkg = await runPowerShellWithEnv(`Get-Package -Name $env:PATCHPILOT_PKG_NAME -ErrorAction Stop | Uninstall-Package -Force -ErrorAction Stop`, { PATCHPILOT_PKG_NAME: matched.name || cleanName }, 180_000);
      if (psPkg.ok) removedOk = true;
      else lastErr = psPkg.stderr || lastErr || 'Windows PackageManagement could not silently uninstall package.';
    }
  }

  if (!removedOk) {
    const reason = isPrivilegeFailure(lastErr) ? `Administrator elevation is required to uninstall "${cleanName}" on ${hostname}.` : lastErr || `Silent uninstallation failed for "${cleanName}".`;
    return failResult(logs, commandExecuted || 'Windows silent uninstaller', reason);
  }

  const afterRes = await runPowerShellWithEnv(lookupScript, { PATCHPILOT_PKG_NAME: cleanName }, 25_000);
  if (afterRes.stdout.trim()) return failResult(logs, commandExecuted, `Uninstaller finished (${commandExecuted}), but "${cleanName}" still appeared in Windows inventory.`);
  return okResult(logs, commandExecuted, `Uninstalled "${cleanName}" and verified absence from Windows Registry & Appx inventory.`);
}

async function uninstallRuntimePackage(hostname: string, cleanName: string): Promise<OsUninstallExecutionResult | null> {
  if (!isValidRpmOrRuntimeName(cleanName)) return null;
  const logs: LogEntry[] = [];

  try {
    const { stdout } = await execFileAsync('npm', ['ls', '-g', cleanName, '--depth=0', '--json'], { timeout: 8000 });
    const deps = (JSON.parse(stdout || '{}') as { dependencies?: Record<string, unknown> }).dependencies || {};
    const targetKey = Object.keys(deps).find((k) => k.toLowerCase() === cleanName.toLowerCase());
    if (targetKey) {
      const cmd = `npm uninstall -g ${targetKey}`;
      try {
        await execPrivileged('npm', ['uninstall', '-g', targetKey], { timeout: 60_000 });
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
      await execFileAsync(pipBin, ['show', cleanName], { timeout: 8000 });
      const cmd = `${pipBin} uninstall -y ${cleanName}`;
      try {
        await execPrivileged(pipBin, ['uninstall', '-y', '--break-system-packages', cleanName], { timeout: 60_000 });
      } catch {
        await execPrivileged(pipBin, ['uninstall', '-y', cleanName], { timeout: 60_000 });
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
  return `Root privileges required on ${hostname} (running as ${who}): "${cmd}" failed with permission denied. Run PatchPilot or an On-Premises Connector (--execute-jobs) as root/Administrator, or configure passwordless sudo.`;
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

async function uninstallOnLinux(hostname: string, cleanName: string, sourceCategory?: SoftwareSourceCategory): Promise<OsUninstallExecutionResult> {
  const logs: LogEntry[] = [];
  if (sourceCategory === 'Runtime') {
    const rt = await uninstallRuntimePackage(hostname, cleanName);
    if (rt) return rt;
  }

  const candidatePkg = resolveLinuxCandidatePkgName(cleanName, sourceCategory);
  const dpkgCheck = await queryDpkgInstalled(candidatePkg);
  if (dpkgCheck.pkgName) {
    if (!isValidDebianPackageName(dpkgCheck.pkgName)) return failResult(logs, 'dpkg validation blocked', `Package "${dpkgCheck.pkgName}" failed strict Debian package validation.`);
    const cmd = `apt-get remove -y -- ${dpkgCheck.pkgName}`;
    try {
      await execPrivileged('apt-get', ['remove', '-y', '--', dpkgCheck.pkgName], { timeout: 90_000, env: { DEBIAN_FRONTEND: 'noninteractive' } });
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
      await execPrivileged('rpm', ['-e', '--', rpmCheck.pkgName], { timeout: 90_000 });
      if ((await queryRpmInstalled(rpmCheck.pkgName)).pkgName) return failResult(logs, cmd, `rpm -e finished, but ${rpmCheck.pkgName} still appears in rpm -qa.`);
      return okResult(logs, cmd, `Uninstalled ${rpmCheck.pkgName} (${rpmCheck.version}) and verified absence via rpm -qa.`);
    } catch (err) {
      const info = getExecErrorText(err);
      const msg = formatLinuxPrivilegeError(hostname, cmd, info.stderr || info.message);
      return failResult(logs, cmd, msg, `rpm -e failed on ${hostname}: ${msg}`);
    }
  }

  const rtFallback = await uninstallRuntimePackage(hostname, cleanName);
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
  sourceCategory?: SoftwareSourceCategory
): Promise<OsUninstallExecutionResult> {
  const cleanName = packageName.trim();
  const logs: LogEntry[] = [];
  if (!isSafeUninstallPackageName(cleanName)) return failResult(logs, 'Rejected before execution', `Refused uninstallation: package name "${packageName}" failed strict safety validation.`);
  const protectedReason = getProtectedPackageReason(cleanName);
  if (protectedReason) return failResult(logs, 'Blocked by core OS package safeguard', protectedReason);

  const platform = os.platform();
  if (platform === 'win32') return uninstallOnWindows(hostname, cleanName, sourceCategory);
  if (platform === 'darwin') return uninstallOnMacOs(hostname, cleanName);
  return uninstallOnLinux(hostname, cleanName, sourceCategory);
}
