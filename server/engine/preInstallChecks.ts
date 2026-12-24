import fs from 'node:fs';
import os from 'node:os';
import type {
  Asset,
  PreInstallSafetyCheck,
  UpdateItem,
} from '../../shared/types.ts';
import {
  execFileAsync,
  parseJsonSafe,
  runPowerShellWithFallback,
} from '../inventory/helpers.ts';
import {
  buildWinRmConnectionConfig,
  extractPrimaryTargetHost,
  isSafeRemoteHost,
  type VaultedCredentialContext,
  WINRM_PS_CONFIG_PRELUDE,
} from '../remoteScan/context.ts';
import { isWindowsAssetForAgentlessScan } from '../remoteScan/windowsInventory.ts';
import { checkAssetDiskPreHealth } from './deploymentHelpers.ts';

export const DEVICE_INSTALL_TIMEOUT_MS = 5 * 60_000;
export const DEFERRED_RETRY_DELAY_MS = 3 * 60_000;
const PRE_INSTALL_PROBE_TIMEOUT_MS = 25_000;

export function isTransientInstallError(rawError: string | null | undefined): boolean {
  const msg = (rawError || '').trim();
  if (!msg) return false;
  if (/stopped by user|cancelled by user/i.test(msg)) return false;
  return /\b1618\b|another installation is already in progress|econnreset|etimedout|eai_again|socket hang up|connection reset|winrm.*(reset|temporarily|busy|timeout)|0x80070652|dpkg frontend lock|could not get lock|unable to lock the administration directory|resource temporarily unavailable|timed out/i.test(
    msg
  );
}

export function isRemoteLoginAuthError(rawError: string | null | undefined): boolean {
  const msg = (rawError || '').trim();
  if (!msg) return false;
  return /access (?:is )?denied|permission denied|logon failure|authentication failed|invalid credentials|unauthorized|\b401\b|0x80070005|0x8007052e|credentials were rejected/i.test(
    msg
  );
}

export async function abortableSleep(ms: number, signal?: AbortSignal): Promise<boolean> {
  if (ms <= 0) return !signal?.aborted;
  if (signal?.aborted) return false;
  return new Promise<boolean>((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve(false);
    };
    const timer = setTimeout(() => {
      if (signal) signal.removeEventListener('abort', onAbort);
      resolve(true);
    }, ms);
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }
  });
}

export async function withTimeoutAbort<T>(
  fn: (signal: AbortSignal) => Promise<T>,
  timeoutMs: number,
  parentSignal: AbortSignal | undefined,
  label: string
): Promise<T> {
  if (parentSignal?.aborted) {
    throw new Error('Stopped by user.');
  }

  const controller = new AbortController();
  let timedOut = false;
  let stoppedByParent = false;

  const onParentAbort = () => {
    stoppedByParent = true;
    controller.abort(new Error('Stopped by user.'));
  };
  if (parentSignal) {
    parentSignal.addEventListener('abort', onParentAbort, { once: true });
  }

  const minutesLabel =
    timeoutMs >= 60_000
      ? `${Math.round(timeoutMs / 60_000)} minute(s)`
      : `${Math.max(1, Math.round(timeoutMs / 1000))} second(s)`;

  let rejectTimer: ((err: Error) => void) | null = null;
  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    rejectTimer = reject;
  });

  const timer = setTimeout(() => {
    timedOut = true;
    const err = new Error(`Timed out after ${minutesLabel} waiting for ${label}; hung process aborted.`);
    controller.abort(err);
    rejectTimer?.(err);
  }, Math.max(10, timeoutMs));

  let onParentReject: (() => void) | null = null;
  const parentAbortPromise = new Promise<never>((_resolve, reject) => {
    if (!parentSignal) return;
    onParentReject = () => {
      reject(new Error('Stopped by user.'));
    };
    parentSignal.addEventListener('abort', onParentReject, { once: true });
  });

  try {
    return await Promise.race([fn(controller.signal), timeoutPromise, parentAbortPromise]);
  } catch (err) {
    if (stoppedByParent || parentSignal?.aborted) {
      throw new Error('Stopped by user.');
    }
    if (timedOut) {
      throw new Error(`Timed out after ${minutesLabel} waiting for ${label}; hung process aborted.`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
    if (parentSignal) {
      parentSignal.removeEventListener('abort', onParentAbort);
      if (onParentReject) parentSignal.removeEventListener('abort', onParentReject);
    }
  }
}

interface RawWindowsSafetyProbe {
  ok?: boolean;
  pendingShutdown?: boolean;
  pendingReboot?: boolean;
  installerLockActive?: boolean;
  lockDetails?: string | null;
  bitlockerStatus?: string | null;
  reason?: string | null;
}

function buildWindowsSafetyProbeScript(): string {
  return `${WINRM_PS_CONFIG_PRELUDE}
$probeScript = {
  $pendingShutdown = $false
  $pendingReboot = $false
  $installerLockActive = $false
  $lockItems = @()
  $reasons = @()

  try {
    $shutProc = Get-CimInstance Win32_Process -Filter "Name='shutdown.exe'" -ErrorAction SilentlyContinue
    if ($shutProc) {
      $pendingShutdown = $true
      $reasons += 'Pending shutdown process (shutdown.exe) detected'
    }
  } catch {}

  try {
    if (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') {
      $pendingReboot = $true
      $reasons += 'Windows Servicing reboot pending'
    }
  } catch {}

  try {
    if (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired') {
      $pendingReboot = $true
      $reasons += 'Windows Update reboot required'
    }
  } catch {}

  try {
    $pfro = Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction SilentlyContinue
    if ($pfro -and $pfro.PendingFileRenameOperations -and $pfro.PendingFileRenameOperations.Count -gt 0) {
      $pendingReboot = $true
      $reasons += 'Pending file rename operations require reboot'
    }
  } catch {}

  try {
    $mutex = $null
    try {
      $mutex = [System.Threading.Mutex]::OpenExisting('Global\\_MSIExecute')
      if ($mutex) {
        $installerLockActive = $true
        $lockItems += 'Windows Installer mutex (_MSIExecute)'
      }
    } catch {} finally {
      if ($mutex) { $mutex.Dispose() }
    }
  } catch {}

  try {
    $busy = Get-CimInstance Win32_Process -Filter "Name='wusa.exe' OR Name='dism.exe' OR Name='TiWorker.exe' OR Name='msiexec.exe'" -ErrorAction SilentlyContinue
    foreach ($proc in @($busy)) {
      $n = [string]$proc.Name
      $cmd = [string]$proc.CommandLine
      if ($n -ieq 'msiexec.exe') {
        if ($cmd -match '(?i)\\s(/i|/x|/p|/update|/uninstall|/package)\\b') {
          $installerLockActive = $true
          $lockItems += 'msiexec.exe (active install/uninstall)'
        }
      } elseif ($n) {
        $installerLockActive = $true
        $lockItems += $n
      }
    }
  } catch {}

  $lockItems = @($lockItems | Select-Object -Unique)
  if ($lockItems.Count -gt 0) {
    $reasons += ('Active installer lock: ' + ($lockItems -join ', '))
  }

  $bitlockerStatus = $null
  try {
    if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
      $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue
      if ($bl) { $bitlockerStatus = [string]$bl.ProtectionStatus }
    }
  } catch {}

  return @{
    ok = $true
    pendingShutdown = $pendingShutdown
    pendingReboot = $pendingReboot
    installerLockActive = $installerLockActive
    lockDetails = if ($lockItems.Count -gt 0) { ($lockItems -join ', ') } else { $null }
    bitlockerStatus = $bitlockerStatus
    reason = if ($reasons.Count -gt 0) { ($reasons -join '; ') } else { $null }
  }
}

try {
  if ([bool]$cfg.local) {
    $res = & $probeScript
    $res | ConvertTo-Json -Compress -Depth 4
    exit 0
  }
  $winrmSessOpt = New-PSSessionOption -OpenTimeout 8000 -OperationTimeout 15000 -CancelTimeout 4000
  $lastErr = $null
  foreach ($tgt in $targets) {
    $isIp = $tgt -match '^(\d{1,3}\.){3}\d{1,3}$'
    $authList = if ($isIp) { @('Negotiate', 'Default') } elseif ($auth -eq 'Kerberos') { @('Kerberos', 'Default') } elseif ($auth -eq 'Negotiate') { @('Negotiate', 'Default') } else { @('Kerberos', 'Negotiate', 'Default') }
    foreach ($am in $authList) {
      if ($am -eq 'Kerberos' -and $isIp) { continue }
      try {
        $icm = @{
          ComputerName = $tgt
          Port = $tPort
          Authentication = $am
          SessionOption = $winrmSessOpt
          ScriptBlock = $probeScript
          ErrorAction = 'Stop'
        }
        if ($ssl) { $icm.UseSSL = $true }
        if ($cred) { $icm.Credential = $cred }
        $res = Invoke-Command @icm
        $res | ConvertTo-Json -Compress -Depth 4
        exit 0
      } catch {
        $lastErr = $_.Exception.Message
        if ($lastErr -match 'cannot connect to the destination|WinRM service|connection.*refused|timed out') { break }
      }
    }
  }
  @{ ok = $false; pendingShutdown = $false; pendingReboot = $false; installerLockActive = $false; reason = $lastErr } | ConvertTo-Json -Compress -Depth 4
} catch {
  @{ ok = $false; pendingShutdown = $false; pendingReboot = $false; installerLockActive = $false; reason = $_.Exception.Message } | ConvertTo-Json -Compress -Depth 4
}`;
}

export async function runPreInstallSafetyCheck(
  asset: Asset,
  update: UpdateItem,
  options: {
    isLocal: boolean;
    credCtx: VaultedCredentialContext | null;
    signal?: AbortSignal;
    checkDisk?: boolean;
  }
): Promise<PreInstallSafetyCheck> {
  const checkedAt = new Date().toISOString();
  const shouldCheckDisk = options.checkDisk !== false;
  const diskRes = shouldCheckDisk ? checkAssetDiskPreHealth(asset, update.downloadSizeMb) : { ok: true as const };

  let pendingShutdown = false;
  let pendingReboot = false;
  let installerLockActive = false;
  let bitlockerStatus: string | null = null;
  const lockItems: string[] = [];
  const reasons: string[] = [];

  if (!diskRes.ok) {
    reasons.push(diskRes.reason);
  }

  // Windows local or remote agentless probe (WinRM stdin JSON config, no shell interpolation)
  if (os.platform() === 'win32' && (options.isLocal || isWindowsAssetForAgentlessScan(asset))) {
    const { host, explicitPort, fallbackIp } = options.isLocal
      ? { host: 'localhost', explicitPort: 5985, fallbackIp: undefined }
      : extractPrimaryTargetHost(asset, true);
    if (options.isLocal || isSafeRemoteHost(host)) {
      const winRmCfg = options.isLocal
        ? {
            host: 'localhost',
            fallbackIp: '',
            port: 5985,
            username: '',
            password: '',
            authMode: 'Default' as const,
            useSsl: false,
          }
        : buildWinRmConnectionConfig({ host, explicitPort, fallbackIp, ctx: options.credCtx });
      const stdinPayload = JSON.stringify({ local: options.isLocal, ...winRmCfg });
      const psRes = await runPowerShellWithFallback(buildWindowsSafetyProbeScript(), {
        timeoutMs: PRE_INSTALL_PROBE_TIMEOUT_MS,
        maxBuffer: 512 * 1024,
        stdinPayload,
        signal: options.signal,
      });
      const parsed = parseJsonSafe<RawWindowsSafetyProbe>(psRes.stdout);
      if (parsed?.ok) {
        pendingShutdown = Boolean(parsed.pendingShutdown);
        pendingReboot = Boolean(parsed.pendingReboot);
        installerLockActive = Boolean(parsed.installerLockActive);
        bitlockerStatus = parsed.bitlockerStatus ?? null;
        if (parsed.lockDetails) lockItems.push(parsed.lockDetails);
        if (parsed.reason) reasons.push(parsed.reason);
      }
    }
  } else if (options.isLocal && os.platform() !== 'win32') {
    // Linux local host safety checks (direct fs + execFile, no shell)
    try {
      if (fs.existsSync('/run/systemd/shutdown/scheduled')) {
        pendingShutdown = true;
        reasons.push('Scheduled system shutdown or restart detected (/run/systemd/shutdown/scheduled)');
      }
    } catch {
      // ignore inaccessible path
    }
    try {
      if (fs.existsSync('/var/run/reboot-required')) {
        pendingReboot = true;
        reasons.push('System reboot required (/var/run/reboot-required)');
      }
    } catch {
      // ignore inaccessible path
    }
    try {
      const { stdout } = await execFileAsync('ps', ['-eo', 'comm='], {
        timeout: 5_000,
        signal: options.signal,
      });
      const busyProcs = Array.from(
        new Set(
          stdout
            .split(/\r?\n/)
            .map((line) => line.trim())
            .filter((proc) => proc === 'apt-get' || proc === 'apt' || proc === 'dpkg' || proc === 'unattended-upgr')
        )
      );
      if (busyProcs.length > 0) {
        installerLockActive = true;
        lockItems.push(...busyProcs);
        reasons.push(`Active package manager lock: ${busyProcs.join(', ')}`);
      }
    } catch {
      // ignore ps failures in restricted containers
    }
  }

  const deferrable = pendingShutdown || pendingReboot || installerLockActive;
  const safe = diskRes.ok && !deferrable;

  return {
    safe,
    deferrable,
    pendingShutdown,
    pendingReboot,
    installerLockActive,
    lockDetails: lockItems.length > 0 ? lockItems.join(', ') : null,
    diskOk: diskRes.ok,
    diskReason: diskRes.ok ? null : diskRes.reason,
    bitlockerStatus: update.updateType === 'Firmware' ? bitlockerStatus : null,
    bitlockerSuspended: false,
    checkedAt,
    reason: reasons.length > 0 ? reasons.join('; ') : null,
  };
}
