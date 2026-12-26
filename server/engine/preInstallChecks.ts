import fs from 'node:fs';
import os from 'node:os';
import type {
  Asset,
  PreInstallSafetyCheck,
  UpdateItem,
} from '../../shared/types/index.ts';
import {
  execFileAsync,
  parseJsonSafe,
  runPowerShellWithFallback,
} from '../inventory/helpers.ts';
import {
  buildWinRmConnectionConfig,
  buildWinRmShortErrPs,
  buildWinRmTlsOptionsPs,
  extractPrimaryTargetHost,
  isSafeRemoteHost,
  type VaultedCredentialContext,
  WINRM_PS_CONFIG_PRELUDE,
} from '../remote-scan/context.ts';
import { isWindowsAssetForAgentlessScan } from '../remote-scan/windowsInventory.ts';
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
  bitlockerSuspended?: boolean;
  restorePointStatus?:
    | 'Created'
    | 'Existing Recent'
    | 'BitLocker Suspended'
    | 'Skipped'
    | 'Unavailable'
    | 'Failed'
    | null;
  restorePointDetail?: string | null;
  reason?: string | null;
}

function buildWindowsSafetyProbeScript(): string {
  return `${WINRM_PS_CONFIG_PRELUDE}
$probeScript = {
  param([bool]$createRestorePoint, [bool]$suspendBitlocker)
  $pendingShutdown = $false
  $pendingReboot = $false
  $installerLockActive = $false
  $lockItems = @()
  $reasons = @()

  try {
    $shutProc = try { Get-CimInstance Win32_Process -Filter "Name='shutdown.exe'" -ErrorAction Stop } catch { Get-WmiObject Win32_Process -Filter "Name='shutdown.exe'" -ErrorAction SilentlyContinue }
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
    $busy = try { Get-CimInstance Win32_Process -Filter "Name='wusa.exe' OR Name='dism.exe' OR Name='TiWorker.exe' OR Name='msiexec.exe'" -ErrorAction Stop } catch { Get-WmiObject Win32_Process -Filter "Name='wusa.exe' OR Name='dism.exe' OR Name='TiWorker.exe' OR Name='msiexec.exe'" -ErrorAction SilentlyContinue }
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
  $bitlockerSuspended = $false
  try {
    if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
      $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue
      if ($bl) {
        $bitlockerStatus = [string]$bl.ProtectionStatus
        if ($suspendBitlocker -and $bitlockerStatus -eq 'On' -and (Get-Command Suspend-BitLocker -ErrorAction SilentlyContinue)) {
          try {
            Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 1 -ErrorAction Stop | Out-Null
            $bitlockerSuspended = $true
            $bitlockerStatus = 'Suspended (1 reboot)'
          } catch {}
        }
      }
    }
  } catch {}

  $restorePointStatus = $null
  $restorePointDetail = $null
  if ($createRestorePoint) {
    try {
      $hasRecent = $false
      if (Get-Command Get-ComputerRestorePoint -ErrorAction SilentlyContinue) {
        $recent = @(Get-ComputerRestorePoint -ErrorAction SilentlyContinue | Where-Object {
          try {
            $dt = [System.Management.ManagementDateTimeConverter]::ToDateTime($_.CreationTime)
            $dt -ge (Get-Date).AddHours(-24)
          } catch { $false }
        })
        if ($recent.Count -gt 0) {
          $hasRecent = $true
          $latest = $recent[-1]
          $restorePointStatus = 'Existing Recent'
          $restorePointDetail = ('Recent restore point #' + $latest.SequenceNumber + ': ' + $latest.Description)
        }
      }
      if (-not $hasRecent) {
        if (Get-Command Checkpoint-Computer -ErrorAction SilentlyContinue) {
          Checkpoint-Computer -Description 'SeefPatchPulse Pre-Patch Safeguard' -RestorePointType MODIFY_SETTINGS -ErrorAction Stop
          $restorePointStatus = 'Created'
          $restorePointDetail = 'Created System Restore point before patching'
        } else {
          $restorePointStatus = 'Unavailable'
          $restorePointDetail = 'System Restore (Checkpoint-Computer) not supported on this OS SKU'
        }
      }
    } catch {
      $msg = $_.Exception.Message
      if ($msg -match 'disabled|frequency|1440|not supported|service') {
        $restorePointStatus = 'Unavailable'
      } else {
        $restorePointStatus = 'Failed'
      }
      $restorePointDetail = $msg
    }
  }

  return @{
    ok = $true
    pendingShutdown = $pendingShutdown
    pendingReboot = $pendingReboot
    installerLockActive = $installerLockActive
    lockDetails = if ($lockItems.Count -gt 0) { ($lockItems -join ', ') } else { $null }
    bitlockerStatus = $bitlockerStatus
    bitlockerSuspended = $bitlockerSuspended
    restorePointStatus = $restorePointStatus
    restorePointDetail = $restorePointDetail
    reason = if ($reasons.Count -gt 0) { ($reasons -join '; ') } else { $null }
  }
}

$doRestorePoint = [bool]$cfg.createRestorePoint
$doSuspendBl = [bool]$cfg.suspendBitlocker

try {
  if ([bool]$cfg.local) {
    $res = & $probeScript $doRestorePoint $doSuspendBl
    $res | ConvertTo-Json -Compress -Depth 4
    exit 0
  }
  ${buildWinRmShortErrPs(200)}
  ${buildWinRmTlsOptionsPs(15000, 8000)}
  $lastErr = $null
  foreach ($tgt in $targets) {
    $isIp = $tgt -match '^(\\d{1,3}\\.){3}\\d{1,3}$'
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
          ArgumentList = @($doRestorePoint, $doSuspendBl)
          ErrorAction = 'Stop'
        }
        if ($ssl) { $icm.UseSSL = $true }
        if ($cred) { $icm.Credential = $cred }
        $res = $null
        try {
          $res = Invoke-Command @icm
        } catch {
          $sm0 = Short-Err $_.Exception.Message
          if ($ssl -and ($sm0 -match $winrmCertErrRx)) {
            $icm.SessionOption = $winrmSessOptTlsFallback
            $res = Invoke-Command @icm
          } else { throw }
        }
        $res | ConvertTo-Json -Compress -Depth 4
        exit 0
      } catch {
        $lastErr = Short-Err $_.Exception.Message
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
    createRestorePoint?: boolean;
    suspendBitlocker?: boolean;
    windowsProbeRunner?: (
      script: string,
      stdinPayload: string
    ) => Promise<RawWindowsSafetyProbe | null>;
  }
): Promise<PreInstallSafetyCheck> {
  const checkedAt = new Date().toISOString();
  const shouldCheckDisk = options.checkDisk !== false;
  const diskRes = shouldCheckDisk ? checkAssetDiskPreHealth(asset, update.downloadSizeMb) : { ok: true as const };

  let pendingShutdown = false;
  let pendingReboot = false;
  let installerLockActive = false;
  let bitlockerStatus: string | null = null;
  let bitlockerSuspended = false;
  let restorePointStatus: PreInstallSafetyCheck['restorePointStatus'] = null;
  let restorePointDetail: string | null = null;
  const lockItems: string[] = [];
  const reasons: string[] = [];

  if (!diskRes.ok) {
    reasons.push(diskRes.reason);
  }

  const wantsWindowsSafeguard = Boolean(options.createRestorePoint || options.suspendBitlocker);
  const canProbeWindows =
    (os.platform() === 'win32' || Boolean(options.windowsProbeRunner)) &&
    (options.isLocal || isWindowsAssetForAgentlessScan(asset));

  // Windows local or remote agentless probe (WinRM stdin JSON config, no shell interpolation)
  if (canProbeWindows) {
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
      const stdinPayload = JSON.stringify({
        local: options.isLocal,
        createRestorePoint: Boolean(options.createRestorePoint),
        suspendBitlocker: Boolean(options.suspendBitlocker),
        ...winRmCfg,
      });
      const parsed = options.windowsProbeRunner
        ? await options.windowsProbeRunner(buildWindowsSafetyProbeScript(), stdinPayload)
        : parseJsonSafe<RawWindowsSafetyProbe>(
            (
              await runPowerShellWithFallback(buildWindowsSafetyProbeScript(), {
                timeoutMs: PRE_INSTALL_PROBE_TIMEOUT_MS,
                maxBuffer: 512 * 1024,
                stdinPayload,
                signal: options.signal,
              })
            ).stdout
          );
      if (parsed?.ok) {
        pendingShutdown = Boolean(parsed.pendingShutdown);
        pendingReboot = Boolean(parsed.pendingReboot);
        installerLockActive = Boolean(parsed.installerLockActive);
        bitlockerStatus = parsed.bitlockerStatus ?? null;
        bitlockerSuspended = Boolean(parsed.bitlockerSuspended);
        restorePointStatus = parsed.restorePointStatus ?? (options.createRestorePoint ? 'Unavailable' : null);
        restorePointDetail = parsed.restorePointDetail ?? null;
        if (parsed.lockDetails) lockItems.push(parsed.lockDetails);
        if (parsed.reason) reasons.push(parsed.reason);
      } else if (wantsWindowsSafeguard) {
        restorePointStatus = options.createRestorePoint ? 'Unavailable' : null;
        restorePointDetail = parsed?.reason || 'Unable to query Windows restore point state.';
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
    if (options.createRestorePoint) {
      restorePointStatus = 'Skipped';
      restorePointDetail = 'Windows System Restore points apply to Windows endpoints only.';
    }
  } else if (options.createRestorePoint) {
    restorePointStatus = 'Unavailable';
    restorePointDetail = 'Pre-patch System Restore point check requires a Windows host or online Windows WinRM target.';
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
    bitlockerStatus: update.updateType === 'Firmware' || bitlockerSuspended ? bitlockerStatus : null,
    bitlockerSuspended,
    restorePointStatus,
    restorePointDetail,
    checkedAt,
    reason: reasons.length > 0 ? reasons.join('; ') : null,
  };
}

export async function createPrePatchRestorePoint(
  asset: Asset,
  options: {
    isLocal: boolean;
    credCtx: VaultedCredentialContext | null;
    suspendBitlocker?: boolean;
    signal?: AbortSignal;
    windowsProbeRunner?: (
      script: string,
      stdinPayload: string
    ) => Promise<RawWindowsSafetyProbe | null>;
  }
): Promise<PreInstallSafetyCheck> {
  const placeholderUpdate: UpdateItem = {
    id: 'pre-patch-safeguard',
    externalId: 'PRE-PATCH-SAFEGUARD',
    title: 'Pre-Patch Restore Point & Safeguard Check',
    updateType: options.suspendBitlocker ? 'Firmware' : 'OS Patch',
    vendor: 'Microsoft',
    category: 'Safeguard',
    bulletinId: 'SAFEGUARD',
    cves: [],
    severity: 'Moderate',
    cvssScore: 0,
    knownExploited: false,
    affectedProducts: [],
    targetVersion: '1.0',
    minRequiredVersion: null,
    intermediateReleases: [],
    releaseDate: new Date().toISOString().slice(0, 10),
    downloadSizeMb: 0,
    source: 'Manual Import',
    supersededBy: null,
    prerequisites: [],
    rebootRequired: false,
    serviceDisruption: false,
    upgradePathNotes: '',
    supportStatus: 'Supported',
    eolDate: null,
  };
  return runPreInstallSafetyCheck(asset, placeholderUpdate, {
    isLocal: options.isLocal,
    credCtx: options.credCtx,
    signal: options.signal,
    checkDisk: true,
    createRestorePoint: true,
    suspendBitlocker: Boolean(options.suspendBitlocker),
    windowsProbeRunner: options.windowsProbeRunner,
  });
}
