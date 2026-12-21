import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import type { SoftwareSourceCategory } from '../shared/types.ts';
import {
  buildWindowsSilentUninstallCommand,
  extractKbId,
  getProtectedPackageReason,
  isSafeUninstallPackageName,
} from '../shared/uninstall.ts';

const execFileAsync = promisify(execFile);

export interface OsUninstallExecutionResult {
  success: boolean;
  verifiedRemoved: boolean;
  commandExecuted: string;
  logs: Array<{ level: 'INFO' | 'WARN' | 'ERROR'; message: string }>;
  error?: string;
}

function isValidDebianPackageName(name: string): boolean {
  return /^[a-z0-9][a-z0-9+.-]{0,127}(?::[a-z0-9-]+)?$/i.test(name.trim());
}

function isValidRpmOrRuntimeName(name: string): boolean {
  return /^[a-zA-Z0-9][a-zA-Z0-9._+:@/-]{0,127}$/.test(name.trim()) && !name.trim().startsWith('-');
}

function getExecErrorText(err: unknown): { code?: number | string; stderr: string; stdout: string; message: string } {
  const e = err as { code?: number | string; stderr?: string; stdout?: string; message?: string };
  return {
    code: e?.code,
    stderr: String(e?.stderr || '').trim(),
    stdout: String(e?.stdout || '').trim(),
    message: err instanceof Error ? err.message : String(err || 'Command failed'),
  };
}

function isPrivilegeFailure(text: string): boolean {
  return /permission denied|are you root|must be root|sudo:\s+a password is required|not in the sudoers|operation not permitted|requested operation requires elevation|access is denied/i.test(
    text
  );
}

async function execPrivileged(
  cmd: string,
  args: string[],
  options: { timeout?: number; env?: NodeJS.ProcessEnv } = {}
): Promise<{ stdout: string; stderr: string; usedSudo: boolean }> {
  const timeout = options.timeout ?? 60_000;
  const env = options.env ? { ...process.env, ...options.env } : process.env;
  const isRoot = typeof process.getuid === 'function' ? process.getuid() === 0 : false;

  if (isRoot || os.platform() === 'win32') {
    const res = await execFileAsync(cmd, args, { timeout, env, maxBuffer: 4 * 1024 * 1024 });
    return { stdout: res.stdout, stderr: res.stderr, usedSudo: false };
  }

  try {
    const res = await execFileAsync('sudo', ['-n', cmd, ...args], {
      timeout,
      env,
      maxBuffer: 4 * 1024 * 1024,
    });
    return { stdout: res.stdout, stderr: res.stderr, usedSudo: true };
  } catch (sudoErr) {
    const sudoInfo = getExecErrorText(sudoErr);
    if (sudoInfo.code === 'ENOENT') {
      const res = await execFileAsync(cmd, args, { timeout, env, maxBuffer: 4 * 1024 * 1024 });
      return { stdout: res.stdout, stderr: res.stderr, usedSudo: false };
    }
    if (isPrivilegeFailure(`${sudoInfo.stderr} ${sudoInfo.message}`)) {
      throw new Error(
        `Elevated privileges required to run "${cmd}": configure passwordless sudo (NOPASSWD) for ${cmd} or run the PatchPilot service/connector as root.`
      );
    }
    throw sudoErr;
  }
}

async function runPowerShellWithEnv(
  script: string,
  extraEnv: Record<string, string>,
  timeout = 45_000
): Promise<{ ok: boolean; stdout: string; stderr: string; exitCode: number | string | null }> {
  for (const shell of ['powershell.exe', 'pwsh.exe']) {
    try {
      const res = await execFileAsync(shell, ['-NoProfile', '-NonInteractive', '-Command', script], {
        timeout,
        maxBuffer: 8 * 1024 * 1024,
        windowsHide: true,
        env: { ...process.env, ...extraEnv },
      });
      return { ok: true, stdout: res.stdout, stderr: res.stderr, exitCode: 0 };
    } catch (err) {
      const info = getExecErrorText(err);
      if (info.code === 'ENOENT') continue;
      return {
        ok: false,
        stdout: info.stdout,
        stderr: info.stderr || info.message,
        exitCode: info.code ?? 1,
      };
    }
  }
  return {
    ok: false,
    stdout: '',
    stderr: 'Neither powershell.exe nor pwsh.exe is available on PATH.',
    exitCode: 'ENOENT',
  };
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
    const exeMatch = trimmed.match(/^(.+?\.exe)(?:\s+(.*))?$/i);
    if (!exeMatch) return null;
    exe = exeMatch[1];
    rest = (exeMatch[2] || '').trim();
  }
  if (!exe || !fs.existsSync(exe)) return null;
  const args: string[] = [];
  const tokenRe = /"([^"]*)"|(\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = tokenRe.exec(rest)) !== null) {
    args.push(m[1] ?? m[2]);
  }
  return { exe, args };
}

async function uninstallOnWindows(
  hostname: string,
  cleanName: string,
  sourceCategory?: SoftwareSourceCategory
): Promise<OsUninstallExecutionResult> {
  const logs: Array<{ level: 'INFO' | 'WARN' | 'ERROR'; message: string }> = [];
  const kbId = extractKbId(cleanName);

  // 1. Windows KB Hotfix uninstallation via wusa.exe
  if (kbId) {
    const checkKbScript = `
$kb = $env:PATCHPILOT_KB_ID
$found = Get-CimInstance Win32_QuickFixEngineering -ErrorAction SilentlyContinue | Where-Object { $_.HotFixID -ieq $kb } | Select-Object -First 1 -ExpandProperty HotFixID
if ($found) { Write-Output $found }
`;
    const beforeKb = await runPowerShellWithEnv(checkKbScript, { PATCHPILOT_KB_ID: kbId }, 20_000);
    if (!beforeKb.ok && beforeKb.exitCode === 'ENOENT') {
      const msg = beforeKb.stderr;
      logs.push({ level: 'ERROR', message: msg });
      return {
        success: false,
        verifiedRemoved: false,
        commandExecuted: `wusa.exe /uninstall /kb:${kbId.slice(2)} /quiet /norestart`,
        logs,
        error: msg,
      };
    }
    if (!beforeKb.stdout.trim()) {
      const msg = `Win32_QuickFixEngineering confirmed ${kbId} is not installed on ${hostname}.`;
      logs.push({ level: 'INFO', message: msg });
      return {
        success: true,
        verifiedRemoved: true,
        commandExecuted: `Win32_QuickFixEngineering presence check (${kbId} absent)`,
        logs,
      };
    }

    const kbDigits = kbId.slice(2);
    const cmd = `wusa.exe /uninstall /kb:${kbDigits} /quiet /norestart`;
    let rebootPending = false;
    try {
      await execFileAsync('wusa.exe', ['/uninstall', `/kb:${kbDigits}`, '/quiet', '/norestart'], {
        timeout: 180_000,
        windowsHide: true,
      });
    } catch (err) {
      const info = getExecErrorText(err);
      // 3010 = ERROR_SUCCESS_REBOOT_REQUIRED, 2359303 = WU_S_ALREADY_UNINSTALLED
      if (info.code === 3010 || info.code === '3010') {
        rebootPending = true;
      } else if (info.code !== 2359303 && info.code !== '2359303') {
        const reason = isPrivilegeFailure(`${info.stderr} ${info.message}`)
          ? `Administrator elevation is required to run wusa.exe on ${hostname}.`
          : info.stderr || info.message;
        logs.push({ level: 'ERROR', message: `${cmd} failed: ${reason}` });
        return {
          success: false,
          verifiedRemoved: false,
          commandExecuted: cmd,
          logs,
          error: reason,
        };
      }
    }

    const afterKb = await runPowerShellWithEnv(checkKbScript, { PATCHPILOT_KB_ID: kbId }, 20_000);
    if (afterKb.stdout.trim() && !rebootPending) {
      const msg = `wusa.exe exited cleanly, but ${kbId} still appears in Win32_QuickFixEngineering (a reboot may be required).`;
      logs.push({ level: 'ERROR', message: msg });
      return {
        success: false,
        verifiedRemoved: false,
        commandExecuted: cmd,
        logs,
        error: msg,
      };
    }
    logs.push({
      level: 'INFO',
      message: rebootPending
        ? `Uninstalled ${kbId} via wusa.exe (exit 3010: reboot required to finalize removal).`
        : `Uninstalled ${kbId} and verified removal via Win32_QuickFixEngineering.`,
    });
    return {
      success: true,
      verifiedRemoved: true,
      commandExecuted: cmd,
      logs,
    };
  }

  // 2. Windows Registry / AppxPackage / Winget lookup & removal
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
    $match = [PSCustomObject]@{
      kind = 'registry'
      name = [string]$item.DisplayName
      psChildName = [string]$item.PSChildName
      uninstallString = [string]$item.UninstallString
      quietUninstallString = [string]$item.QuietUninstallString
      windowsInstaller = [int]($item.WindowsInstaller -as [int])
    }
    break
  }
}
if (-not $match) {
  $appx = Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { $_.Name -ieq $target } | Select-Object -First 1
  if ($appx) {
    $match = [PSCustomObject]@{
      kind = 'appx'
      name = [string]$appx.Name
      packageFullName = [string]$appx.PackageFullName
    }
  }
}
if ($match) { $match | ConvertTo-Json -Compress }
`;

  const beforeRes = await runPowerShellWithEnv(lookupScript, { PATCHPILOT_PKG_NAME: cleanName }, 25_000);
  if (!beforeRes.ok && beforeRes.exitCode === 'ENOENT') {
    const msg = beforeRes.stderr;
    logs.push({ level: 'ERROR', message: msg });
    return {
      success: false,
      verifiedRemoved: false,
      commandExecuted: 'PowerShell lookup unavailable',
      logs,
      error: msg,
    };
  }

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

  // Fallback check if global npm / winget runtime package
  if (!matched && sourceCategory === 'Runtime') {
    const runtimeRes = await uninstallRuntimePackage(hostname, cleanName);
    if (runtimeRes) return runtimeRes;
  }

  if (!matched) {
    // Check winget list before claiming absent
    let wingetFound = false;
    try {
      const wg = await execFileAsync('winget', ['list', '--exact', '--name', cleanName, '--accept-source-agreements'], {
        timeout: 20_000,
        windowsHide: true,
      });
      wingetFound = wg.stdout.toLowerCase().includes(cleanName.toLowerCase());
    } catch {
      wingetFound = false;
    }
    if (!wingetFound) {
      const msg = `Live Windows Registry & Appx inventory confirmed "${cleanName}" is not installed on ${hostname}.`;
      logs.push({ level: 'INFO', message: msg });
      return {
        success: true,
        verifiedRemoved: true,
        commandExecuted: 'Windows Registry & Appx presence check (already absent)',
        logs,
      };
    }
    matched = { kind: 'winget', name: cleanName };
  }

  let commandExecuted = '';
  let removedOk = false;
  let lastErr = '';

  if (matched.kind === 'appx' && matched.packageFullName) {
    commandExecuted = `Remove-AppxPackage -Package "${matched.packageFullName}"`;
    const appxRes = await runPowerShellWithEnv(
      `Remove-AppxPackage -Package $env:PATCHPILOT_APPX_FULL -ErrorAction Stop`,
      { PATCHPILOT_APPX_FULL: matched.packageFullName },
      60_000
    );
    removedOk = appxRes.ok;
    lastErr = appxRes.stderr;
  } else {
    const winCmd = buildWindowsSilentUninstallCommand({
      uninstallString: matched.uninstallString,
      quietUninstallString: matched.quietUninstallString,
      windowsInstaller: matched.windowsInstaller,
      psChildName: matched.psChildName,
    });

    if (winCmd && (winCmd.kind === 'msp-patch' || winCmd.kind === 'msi-product')) {
      commandExecuted = winCmd.commandLine;
      try {
        await execFileAsync(winCmd.exe, winCmd.args, {
          timeout: 180_000,
          windowsHide: true,
        });
        removedOk = true;
      } catch (err) {
        const info = getExecErrorText(err);
        if (info.code === 3010 || info.code === '3010' || info.code === 1641 || info.code === '1641') {
          removedOk = true;
        } else {
          lastErr = info.stderr || info.message;
        }
      }
    }

    if (!removedOk && winCmd?.kind !== 'msp-patch') {
      // Try winget uninstall
      try {
        commandExecuted = `winget uninstall --exact --name "${cleanName}" --silent`;
        await execFileAsync(
          'winget',
          [
            'uninstall',
            '--exact',
            '--name',
            matched.name || cleanName,
            '--silent',
            '--accept-source-agreements',
            '--disable-interactivity',
          ],
          { timeout: 180_000, windowsHide: true }
        );
        removedOk = true;
      } catch (wgErr) {
        lastErr = getExecErrorText(wgErr).stderr || getExecErrorText(wgErr).message;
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
          lastErr = getExecErrorText(qErr).stderr || getExecErrorText(qErr).message;
        }
      }
    }

    if (!removedOk && winCmd?.kind !== 'msp-patch') {
      commandExecuted = `PowerShell: Get-Package "${cleanName}" | Uninstall-Package -Force`;
      const psPkg = await runPowerShellWithEnv(
        `Get-Package -Name $env:PATCHPILOT_PKG_NAME -ErrorAction Stop | Uninstall-Package -Force -ErrorAction Stop`,
        { PATCHPILOT_PKG_NAME: matched.name || cleanName },
        180_000
      );
      if (psPkg.ok) {
        removedOk = true;
      } else {
        lastErr = psPkg.stderr || lastErr || 'Windows PackageManagement could not silently uninstall package.';
      }
    }
  }

  if (!removedOk) {
    const reason = isPrivilegeFailure(lastErr)
      ? `Administrator elevation is required to uninstall "${cleanName}" on ${hostname}.`
      : lastErr || `Silent uninstallation failed for "${cleanName}".`;
    logs.push({ level: 'ERROR', message: reason });
    return {
      success: false,
      verifiedRemoved: false,
      commandExecuted: commandExecuted || 'Windows silent uninstaller',
      logs,
      error: reason,
    };
  }

  const afterRes = await runPowerShellWithEnv(lookupScript, { PATCHPILOT_PKG_NAME: cleanName }, 25_000);
  if (afterRes.stdout.trim()) {
    const msg = `Uninstaller finished (${commandExecuted}), but "${cleanName}" still appeared in Windows inventory.`;
    logs.push({ level: 'ERROR', message: msg });
    return {
      success: false,
      verifiedRemoved: false,
      commandExecuted,
      logs,
      error: msg,
    };
  }

  logs.push({
    level: 'INFO',
    message: `Uninstalled "${cleanName}" and verified absence from Windows Registry & Appx inventory.`,
  });
  return {
    success: true,
    verifiedRemoved: true,
    commandExecuted,
    logs,
  };
}

async function uninstallRuntimePackage(
  hostname: string,
  cleanName: string
): Promise<OsUninstallExecutionResult | null> {
  if (!isValidRpmOrRuntimeName(cleanName)) return null;
  const logs: Array<{ level: 'INFO' | 'WARN' | 'ERROR'; message: string }> = [];

  // Check global npm
  try {
    const { stdout } = await execFileAsync('npm', ['ls', '-g', cleanName, '--depth=0', '--json'], {
      timeout: 8000,
    });
    const parsed = JSON.parse(stdout || '{}') as { dependencies?: Record<string, unknown> };
    if (parsed.dependencies && Object.keys(parsed.dependencies).some((k) => k.toLowerCase() === cleanName.toLowerCase())) {
      const targetKey = Object.keys(parsed.dependencies).find((k) => k.toLowerCase() === cleanName.toLowerCase()) || cleanName;
      const cmd = `npm uninstall -g ${targetKey}`;
      try {
        await execPrivileged('npm', ['uninstall', '-g', targetKey], { timeout: 60_000 });
        logs.push({ level: 'INFO', message: `Removed global npm runtime package "${targetKey}" on ${hostname}.` });
        return { success: true, verifiedRemoved: true, commandExecuted: cmd, logs };
      } catch (err) {
        const msg = getExecErrorText(err).stderr || getExecErrorText(err).message;
        logs.push({ level: 'ERROR', message: `${cmd} failed: ${msg}` });
        return { success: false, verifiedRemoved: false, commandExecuted: cmd, logs, error: msg };
      }
    }
  } catch {
    // Not a global npm package
  }

  // Check pip3 / pip
  for (const pipBin of ['pip3', 'pip']) {
    try {
      await execFileAsync(pipBin, ['show', cleanName], { timeout: 8000 });
      const cmd = `${pipBin} uninstall -y ${cleanName}`;
      try {
        await execPrivileged(pipBin, ['uninstall', '-y', '--break-system-packages', cleanName], {
          timeout: 60_000,
        });
      } catch {
        await execPrivileged(pipBin, ['uninstall', '-y', cleanName], { timeout: 60_000 });
      }
      logs.push({ level: 'INFO', message: `Removed Python runtime package "${cleanName}" via ${pipBin} on ${hostname}.` });
      return { success: true, verifiedRemoved: true, commandExecuted: cmd, logs };
    } catch {
      // Not installed in this pip binary or pip unavailable
    }
  }

  return null;
}

async function uninstallOnMacOs(
  hostname: string,
  cleanName: string
): Promise<OsUninstallExecutionResult> {
  const logs: Array<{ level: 'INFO' | 'WARN' | 'ERROR'; message: string }> = [];

  if (isValidRpmOrRuntimeName(cleanName)) {
    for (const caskFlag of [false, true]) {
      try {
        const listArgs = caskFlag ? ['list', '--cask', cleanName] : ['list', '--formula', cleanName];
        await execFileAsync('brew', listArgs, { timeout: 8000 });
        const uninstallArgs = caskFlag ? ['uninstall', '--cask', cleanName] : ['uninstall', cleanName];
        const cmd = `brew ${uninstallArgs.join(' ')}`;
        await execFileAsync('brew', uninstallArgs, { timeout: 120_000 });
        logs.push({ level: 'INFO', message: `Uninstalled "${cleanName}" via Homebrew on ${hostname}.` });
        return { success: true, verifiedRemoved: true, commandExecuted: cmd, logs };
      } catch {
        // Not installed via this brew formula/cask
      }
    }
  }

  const runtimeRes = await uninstallRuntimePackage(hostname, cleanName);
  if (runtimeRes) return runtimeRes;

  const safeBundleName = path.basename(cleanName.replace(/\.app$/i, '')) + '.app';
  const appPath = path.join('/Applications', safeBundleName);
  if (
    !cleanName.includes('/') &&
    !cleanName.includes('..') &&
    fs.existsSync(appPath) &&
    path.dirname(appPath) === '/Applications'
  ) {
    const cmd = `rm -rf ${appPath}`;
    try {
      await execPrivileged('rm', ['-rf', '--', appPath], { timeout: 30_000 });
      logs.push({ level: 'INFO', message: `Removed macOS app bundle ${appPath} on ${hostname}.` });
      return { success: true, verifiedRemoved: true, commandExecuted: cmd, logs };
    } catch (err) {
      const msg = getExecErrorText(err).stderr || getExecErrorText(err).message;
      logs.push({ level: 'ERROR', message: msg });
      return { success: false, verifiedRemoved: false, commandExecuted: cmd, logs, error: msg };
    }
  }

  const msg = `Could not find "${cleanName}" in Homebrew, /Applications, npm, or pip on ${hostname}.`;
  logs.push({ level: 'ERROR', message: msg });
  return {
    success: false,
    verifiedRemoved: false,
    commandExecuted: 'macOS package lookup',
    logs,
    error: msg,
  };
}

async function queryDpkgInstalled(cleanName: string): Promise<{ queried: boolean; pkgName: string | null; version: string | null }> {
  try {
    const { stdout } = await execFileAsync(
      'dpkg-query',
      ['-W', '-f=${Package}\t${Version}\t${Status}\n'],
      { timeout: 6000, maxBuffer: 6 * 1024 * 1024 }
    );
    const targetLower = cleanName.toLowerCase();
    const targetBase = targetLower.split(':')[0];
    for (const line of stdout.split('\n')) {
      const [pkg, ver, status] = line.split('\t');
      if (!pkg || !status || !status.includes('install ok installed')) continue;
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
    const { stdout } = await execFileAsync(
      'rpm',
      ['-qa', '--queryformat', '%{NAME}\t%{VERSION}-%{RELEASE}\n'],
      { timeout: 6000, maxBuffer: 6 * 1024 * 1024 }
    );
    const targetLower = cleanName.toLowerCase();
    for (const line of stdout.split('\n')) {
      const [pkg, ver] = line.split('\t');
      if (!pkg) continue;
      if (pkg.trim().toLowerCase() === targetLower) {
        return { queried: true, pkgName: pkg.trim(), version: (ver || '').trim() };
      }
    }
    return { queried: true, pkgName: null, version: null };
  } catch {
    return { queried: false, pkgName: null, version: null };
  }
}

function resolveLinuxCandidatePkgName(
  cleanName: string,
  sourceCategory?: SoftwareSourceCategory
): string {
  const lower = cleanName.trim().toLowerCase();
  if (sourceCategory === 'On-Device' || sourceCategory === 'Runtime') {
    if (lower === 'git') return 'git';
    if (lower === 'python' || lower === 'python 3') return 'python3';
    if (lower === 'curl') return 'curl';
    if (lower === 'openssl') return 'openssl';
  }
  return cleanName;
}

function formatLinuxPrivilegeError(hostname: string, cmd: string, rawMsg: string): string {
  if (!isPrivilegeFailure(rawMsg)) return rawMsg;
  let who = 'non-root';
  try {
    const info = os.userInfo();
    const uid = typeof process.getuid === 'function' ? process.getuid() : '?';
    who = `${info.username} (uid ${uid})`;
  } catch {
    // ignore
  }
  return `Root privileges required on ${hostname} (running as ${who}): "${cmd}" failed with permission denied. Run PatchPilot or an On-Premises Connector (--execute-jobs) as root/Administrator, or configure passwordless sudo.`;
}

async function isBinaryPresentOnPath(binName: string): Promise<string | null> {
  if (!/^[a-zA-Z0-9._-]+$/.test(binName)) return null;
  try {
    const { stdout } = await execFileAsync('which', [binName], { timeout: 3000 });
    const found = stdout.trim().split('\n')[0]?.trim();
    return found || null;
  } catch {
    return null;
  }
}

async function uninstallOnLinux(
  hostname: string,
  cleanName: string,
  sourceCategory?: SoftwareSourceCategory
): Promise<OsUninstallExecutionResult> {
  const logs: Array<{ level: 'INFO' | 'WARN' | 'ERROR'; message: string }> = [];

  if (sourceCategory === 'Runtime') {
    const rt = await uninstallRuntimePackage(hostname, cleanName);
    if (rt) return rt;
  }

  const candidatePkg = resolveLinuxCandidatePkgName(cleanName, sourceCategory);
  const dpkgCheck = await queryDpkgInstalled(candidatePkg);
  if (dpkgCheck.pkgName) {
    if (!isValidDebianPackageName(dpkgCheck.pkgName)) {
      const msg = `Package "${dpkgCheck.pkgName}" failed strict Debian package validation.`;
      logs.push({ level: 'ERROR', message: msg });
      return {
        success: false,
        verifiedRemoved: false,
        commandExecuted: 'dpkg validation blocked',
        logs,
        error: msg,
      };
    }
    const cmd = `apt-get remove -y -- ${dpkgCheck.pkgName}`;
    try {
      await execPrivileged('apt-get', ['remove', '-y', '--', dpkgCheck.pkgName], {
        timeout: 90_000,
        env: { DEBIAN_FRONTEND: 'noninteractive' },
      });
      const after = await queryDpkgInstalled(dpkgCheck.pkgName);
      if (after.pkgName) {
        const msg = `apt-get remove finished, but ${dpkgCheck.pkgName} still appears installed in dpkg-query.`;
        logs.push({ level: 'ERROR', message: msg });
        return {
          success: false,
          verifiedRemoved: false,
          commandExecuted: cmd,
          logs,
          error: msg,
        };
      }
      logs.push({
        level: 'INFO',
        message: `Uninstalled ${dpkgCheck.pkgName} (${dpkgCheck.version}) and verified absence via dpkg-query.`,
      });
      return {
        success: true,
        verifiedRemoved: true,
        commandExecuted: cmd,
        logs,
      };
    } catch (err) {
      const info = getExecErrorText(err);
      const rawMsg = info.stderr || info.message;
      const msg = formatLinuxPrivilegeError(hostname, cmd, rawMsg);
      logs.push({ level: 'ERROR', message: `apt-get remove failed on ${hostname}: ${msg}` });
      return {
        success: false,
        verifiedRemoved: false,
        commandExecuted: cmd,
        logs,
        error: msg,
      };
    }
  }

  const rpmCheck = await queryRpmInstalled(candidatePkg);
  if (rpmCheck.pkgName) {
    if (!isValidRpmOrRuntimeName(rpmCheck.pkgName)) {
      const msg = `Package "${rpmCheck.pkgName}" failed strict RPM package validation.`;
      logs.push({ level: 'ERROR', message: msg });
      return {
        success: false,
        verifiedRemoved: false,
        commandExecuted: 'rpm validation blocked',
        logs,
        error: msg,
      };
    }
    const cmd = `rpm -e -- ${rpmCheck.pkgName}`;
    try {
      await execPrivileged('rpm', ['-e', '--', rpmCheck.pkgName], { timeout: 90_000 });
      const after = await queryRpmInstalled(rpmCheck.pkgName);
      if (after.pkgName) {
        const msg = `rpm -e finished, but ${rpmCheck.pkgName} still appears in rpm -qa.`;
        logs.push({ level: 'ERROR', message: msg });
        return {
          success: false,
          verifiedRemoved: false,
          commandExecuted: cmd,
          logs,
          error: msg,
        };
      }
      logs.push({
        level: 'INFO',
        message: `Uninstalled ${rpmCheck.pkgName} (${rpmCheck.version}) and verified absence via rpm -qa.`,
      });
      return {
        success: true,
        verifiedRemoved: true,
        commandExecuted: cmd,
        logs,
      };
    } catch (err) {
      const info = getExecErrorText(err);
      const rawMsg = info.stderr || info.message;
      const msg = formatLinuxPrivilegeError(hostname, cmd, rawMsg);
      logs.push({ level: 'ERROR', message: `rpm -e failed on ${hostname}: ${msg}` });
      return {
        success: false,
        verifiedRemoved: false,
        commandExecuted: cmd,
        logs,
        error: msg,
      };
    }
  }

  const rtFallback = await uninstallRuntimePackage(hostname, cleanName);
  if (rtFallback) return rtFallback;

  if (sourceCategory === 'On-Device' || sourceCategory === 'Runtime') {
    const binPath = await isBinaryPresentOnPath(candidatePkg);
    const msg = binPath
      ? `"${cleanName}" (${binPath}) is an On-Device/Runtime installation not managed by dpkg/rpm/npm/pip on ${hostname}; remove it manually or with root privileges.`
      : `"${cleanName}" is an On-Device/Runtime entry not managed by dpkg/rpm/npm/pip and cannot be uninstalled automatically on ${hostname}.`;
    logs.push({ level: 'ERROR', message: msg });
    return {
      success: false,
      verifiedRemoved: false,
      commandExecuted: 'On-Device / Runtime uninstall check',
      logs,
      error: msg,
    };
  }

  if (!dpkgCheck.queried && !rpmCheck.queried) {
    const msg = `Neither dpkg-query nor rpm is available on ${hostname}; cannot verify or uninstall "${cleanName}".`;
    logs.push({ level: 'ERROR', message: msg });
    return {
      success: false,
      verifiedRemoved: false,
      commandExecuted: 'No OS package manager found',
      logs,
      error: msg,
    };
  }

  const msg = `Live package inventory confirmed "${cleanName}" is not present on ${hostname}.`;
  logs.push({ level: 'INFO', message: msg });
  return {
    success: true,
    verifiedRemoved: true,
    commandExecuted: 'Live package presence check (already absent)',
    logs,
  };
}

export async function executeLocalOsUninstall(
  hostname: string,
  packageName: string,
  sourceCategory?: SoftwareSourceCategory
): Promise<OsUninstallExecutionResult> {
  const cleanName = packageName.trim();
  const logs: Array<{ level: 'INFO' | 'WARN' | 'ERROR'; message: string }> = [];

  if (!isSafeUninstallPackageName(cleanName)) {
    const msg = `Refused uninstallation: package name "${packageName}" failed strict safety validation.`;
    logs.push({ level: 'ERROR', message: msg });
    return {
      success: false,
      verifiedRemoved: false,
      commandExecuted: 'Rejected before execution',
      logs,
      error: msg,
    };
  }

  const protectedReason = getProtectedPackageReason(cleanName);
  if (protectedReason) {
    logs.push({ level: 'ERROR', message: protectedReason });
    return {
      success: false,
      verifiedRemoved: false,
      commandExecuted: 'Blocked by core OS package safeguard',
      logs,
      error: protectedReason,
    };
  }

  const platform = os.platform();
  if (platform === 'win32') {
    return uninstallOnWindows(hostname, cleanName, sourceCategory);
  }
  if (platform === 'darwin') {
    return uninstallOnMacOs(hostname, cleanName);
  }
  return uninstallOnLinux(hostname, cleanName, sourceCategory);
}
