import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import type {
  Asset,
  AssetBatteryInfo,
  AssetDiskVolume,
  AssetDriverInfo,
  AssetGpuInfo,
  AssetHardwareDetails,
  AssetMemoryModule,
  AssetNetworkInterface,
  AssetPhysicalDisk,
  SoftwareSourceCategory,
} from '../../shared/types/index.ts';

export const execFileAsync = promisify(execFile);

export interface CollectedSoftwareItem {
  name: string;
  vendor: string;
  version: string;
  source: string;
  sourceCategory: SoftwareSourceCategory;
  architecture?: string;
  installPath?: string;
  sizeMb?: number;
}

export interface PlatformHardwareResult {
  systemManufacturer: string | null;
  systemModel: string | null;
  systemFamily: string | null;
  chassisType: string | null;
  domainOrWorkgroup: string | null;
  serialNumber: string | null;
  systemUuid: string | null;
  biosVendor: string | null;
  biosVersion: string | null;
  biosReleaseDate: string | null;
  boardManufacturer: string | null;
  boardProduct: string | null;
  boardSerial: string | null;
  cpuModel: string | null;
  cpuManufacturer: string | null;
  cpuSocket: string | null;
  cpuCores: number | null;
  cpuThreads: number | null;
  cpuSpeedMhz: number | null;
  cpuMaxClockMhz: number | null;
  ramTotalMb: number | null;
  ramTotalGb: number | null;
  ramAvailableGb: number | null;
  ramModules: AssetMemoryModule[];
  physicalDisks: AssetPhysicalDisk[];
  disks: AssetDiskVolume[];
  gpus: AssetGpuInfo[];
  drivers?: AssetDriverInfo[];
  battery: AssetBatteryInfo | null;
  networkEnrichment: Array<{
    name?: string;
    description?: string;
    mac?: string;
    speedMbps?: number | null;
    status?: string;
    gateway?: string | null;
    dnsServers?: string[];
  }>;
  osName: string;
  osVersion: string;
  osBuild: string | null;
  osDisplayVersion: string | null;
  osInstallDate: string | null;
  kernelVersion: string;
  virtualization: string | null;
  sources: string[];
  warnings: string[];
}

export interface FullDeviceInventory {
  hostname: string;
  primaryIps: string[];
  primaryMac: string;
  serialNumber: string;
  manufacturer: string;
  model: string;
  suggestedAssetType: Asset['assetType'];
  osOrFirmwareVersion: string;
  hardware: AssetHardwareDetails;
  software: CollectedSoftwareItem[];
}

export function cleanStr(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  const s = String(value).trim();
  if (!s || s === 'null' || s === 'undefined') return null;
  return s;
}

export function isMeaningfulHardwareStr(value: string | null): value is string {
  if (!value) return false;
  const lower = value.toLowerCase();
  return ![
    'unknown',
    'none',
    'n/a',
    'to be filled by o.e.m.',
    'default string',
    'system manufacturer',
    'system product name',
    'system serial number',
    'not specified',
    'not available',
    '0',
  ].includes(lower);
}

export function readTrimmedFile(filePath: string): string | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    const raw = fs.readFileSync(filePath, 'utf8').trim();
    return raw.length > 0 ? raw : null;
  } catch {
    return null;
  }
}

export function ensureArray<T>(val: T | T[] | null | undefined): T[] {
  if (val === null || val === undefined) return [];
  return Array.isArray(val) ? val : [val];
}

export function normalizeDateString(raw: unknown): string | null {
  if (raw === null || raw === undefined) return null;
  const s = String(raw).trim();
  if (!s) return null;
  // Handle PowerShell ConvertTo-Json /Date(1612345678000)/ format
  const msMatch = s.match(/\/Date\((-?\d+)/);
  if (msMatch) {
    const d = new Date(Number(msMatch[1]));
    if (!Number.isNaN(d.getTime())) return d.toISOString().slice(0, 10);
  }
  // Handle CIM YYYYMMDDHHMMSS... format
  const cimMatch = s.match(/^(\d{4})(\d{2})(\d{2})/);
  if (cimMatch && !s.includes('-')) {
    const yr = Number(cimMatch[1]);
    const mo = Number(cimMatch[2]);
    const dy = Number(cimMatch[3]);
    if (yr >= 1970 && yr <= 2100 && mo >= 1 && mo <= 12 && dy >= 1 && dy <= 31) {
      return `${cimMatch[1]}-${cimMatch[2]}-${cimMatch[3]}`;
    }
    return null;
  }
  const parsed = new Date(s);
  if (!Number.isNaN(parsed.getTime())) {
    return parsed.toISOString().slice(0, 10);
  }
  return s.slice(0, 32);
}

export function parseJsonSafe<T>(raw: string): T | null {
  const cleaned = raw.replace(/^\uFEFF/, '').trim();
  if (!cleaned) return null;
  try {
    return JSON.parse(cleaned) as T;
  } catch {
    // Attempt extracting JSON object/array if noisy warnings preceded stdout
    const objStart = cleaned.indexOf('{');
    const arrStart = cleaned.indexOf('[');
    const start =
      objStart >= 0 && arrStart >= 0
        ? Math.min(objStart, arrStart)
        : Math.max(objStart, arrStart);
    if (start > 0) {
      try {
        return JSON.parse(cleaned.slice(start)) as T;
      } catch {
        return null;
      }
    }
    return null;
  }
}

export async function safeExecFile(
  bin: string,
  args: string[],
  timeoutMs = 8000,
  maxBuffer = 8 * 1024 * 1024
): Promise<{
  stdout: string;
  stderr: string;
  ok: boolean;
  exitCode: number | string | null;
  errorMessage?: string;
}> {
  try {
    const { stdout, stderr } = await execFileAsync(bin, args, {
      timeout: timeoutMs,
      maxBuffer,
      windowsHide: true,
    });
    return { stdout: stdout || '', stderr: stderr || '', ok: true, exitCode: 0 };
  } catch (err) {
    const e = err as {
      stdout?: unknown;
      stderr?: unknown;
      code?: unknown;
      status?: unknown;
      message?: unknown;
    };
    const rawCode = e?.code ?? e?.status ?? null;
    const exitCode =
      typeof rawCode === 'number' || typeof rawCode === 'string' ? rawCode : null;
    return {
      stdout: typeof e?.stdout === 'string' ? e.stdout : '',
      stderr: typeof e?.stderr === 'string' ? e.stderr : '',
      ok: false,
      exitCode,
      errorMessage: typeof e?.message === 'string' ? e.message : undefined,
    };
  }
}

export const PS_INLINE_COMMAND_MAX_CHARS = 12_000;

export interface PreparedPowerShellExecution {
  mode: 'command' | 'file';
  args: string[];
  tempFilePath: string | null;
  cleanup: () => void;
}

/**
 * Prepares PowerShell CLI arguments safely.
 * Windows CreateProcessW enforces a 32,767-character command-line limit, so scripts at or above
 * 12,000 characters are written to an ephemeral 0600 UTF-8 BOM .ps1 file and invoked via -File.
 * This prevents `spawn ENAMETOOLONG` and keeps stdin exclusively free for JSON credential payloads.
 */
export function preparePowerShellExecution(script: string): PreparedPowerShellExecution {
  if (script.length < PS_INLINE_COMMAND_MAX_CHARS) {
    return {
      mode: 'command',
      args: ['-NoProfile', '-NonInteractive', '-Command', script],
      tempFilePath: null,
      cleanup: () => {},
    };
  }

  const tempFilePath = path.join(os.tmpdir(), `patchpilot-ps-${crypto.randomUUID()}.ps1`);
  fs.writeFileSync(tempFilePath, `\uFEFF${script}`, { encoding: 'utf8', mode: 0o600 });
  let cleaned = false;
  return {
    mode: 'file',
    args: ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', tempFilePath],
    tempFilePath,
    cleanup: () => {
      if (cleaned) return;
      cleaned = true;
      try {
        if (fs.existsSync(tempFilePath)) fs.unlinkSync(tempFilePath);
      } catch {
        // Ignore already-removed temp file
      }
    },
  };
}

/**
 * Runs a plain-text PowerShell script cleanly without -EncodedCommand.
 * Short scripts (< 12KB) run inline via `-Command`; larger scripts (such as WinRM/CIM remote
 * uninstall or full inventory collectors) run via a temporary `-File` script so they never exceed
 * Windows command-line limits (`spawn ENAMETOOLONG`) while keeping `stdin` open for `stdinPayload`.
 */
export function runPowerShellPlain(
  shell: 'powershell.exe' | 'pwsh.exe',
  script: string,
  timeoutMs = 20000,
  maxBuffer = 12 * 1024 * 1024,
  extraEnv?: Record<string, string>,
  stdinPayload?: string,
  signal?: AbortSignal
): Promise<{ stdout: string; stderr: string; ok: boolean; errorMessage?: string; code?: string }> {
  if (signal?.aborted) {
    return Promise.resolve({
      stdout: '',
      stderr: '',
      ok: false,
      errorMessage: 'Stopped by user.',
    });
  }
  const env = extraEnv ? { ...process.env, ...extraEnv } : process.env;
  const fallbackShell =
    shell === 'powershell.exe' && os.platform() === 'win32'
      ? path.join(
          process.env.SystemRoot || 'C:\\Windows',
          'System32',
          'WindowsPowerShell',
          'v1.0',
          'powershell.exe'
        )
      : null;

  let prepared: PreparedPowerShellExecution;
  try {
    prepared = preparePowerShellExecution(script);
  } catch (err) {
    const e = err as NodeJS.ErrnoException;
    return Promise.resolve({
      stdout: '',
      stderr: '',
      ok: false,
      code: e?.code,
      errorMessage: e?.message || 'Failed to prepare PowerShell script.',
    });
  }

  const execAttempt = (
    bin: string
  ): Promise<{ stdout: string; stderr: string; ok: boolean; code?: string; errorMessage?: string }> =>
    new Promise((resolve) => {
      let settled = false;
      let onAbort: (() => void) | null = null;
      const done = (res: {
        stdout: string;
        stderr: string;
        ok: boolean;
        code?: string;
        errorMessage?: string;
      }) => {
        if (settled) return;
        settled = true;
        if (onAbort && signal) signal.removeEventListener('abort', onAbort);
        resolve(res);
      };

      let child;
      try {
        child = execFile(
          bin,
          prepared.args,
          { timeout: timeoutMs, maxBuffer, windowsHide: true, env },
          (err, stdout, stderr) => {
            const e = err as (NodeJS.ErrnoException & { killed?: boolean }) | null;
            done({
              stdout: typeof stdout === 'string' ? stdout : '',
              stderr: typeof stderr === 'string' ? stderr : '',
              ok: !err,
              code: e?.code,
              errorMessage: signal?.aborted ? 'Stopped by user.' : e?.message,
            });
          }
        );
      } catch (spawnErr) {
        const e = spawnErr as NodeJS.ErrnoException;
        done({
          stdout: '',
          stderr: '',
          ok: false,
          code: e?.code,
          errorMessage: e?.message || String(spawnErr),
        });
        return;
      }

      if (signal) {
        onAbort = () => {
          try {
            if (os.platform() === 'win32' && child.pid) {
              execFile('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true }, () => {});
            } else {
              child.kill();
            }
          } catch {
            // Ignore already-exited child
          }
        };
        if (signal.aborted) onAbort();
        else signal.addEventListener('abort', onAbort, { once: true });
      }

      if (child.stdin) {
        child.stdin.on('error', () => {});
        if (stdinPayload !== undefined) {
          child.stdin.end(`${stdinPayload}\n`, 'utf8');
        } else {
          child.stdin.end();
        }
      }
    });

  return execAttempt(shell)
    .then(async (first) => {
      if (!first.ok && first.code === 'ENOENT' && fallbackShell && fs.existsSync(fallbackShell)) {
        const second = await execAttempt(fallbackShell);
        return {
          stdout: second.stdout,
          stderr: second.stderr,
          ok: second.ok,
          code: second.code,
          errorMessage: second.errorMessage,
        };
      }
      return {
        stdout: first.stdout,
        stderr: first.stderr,
        ok: first.ok,
        code: first.code,
        errorMessage: first.errorMessage,
      };
    })
    .finally(() => {
      prepared.cleanup();
    });
}

/** Runs PowerShell using powershell.exe first, falling back to pwsh.exe if powershell.exe is missing (or errored with empty stdout when fallbackOnError is set). */
export async function runPowerShellWithFallback(
  script: string,
  options: {
    timeoutMs?: number;
    maxBuffer?: number;
    extraEnv?: Record<string, string>;
    stdinPayload?: string;
    signal?: AbortSignal;
    fallbackOnError?: boolean;
  } = {}
): Promise<{ stdout: string; stderr: string; ok: boolean; errorMessage?: string; code?: string; notFound?: boolean }> {
  const { timeoutMs = 45_000, maxBuffer = 8 * 1024 * 1024, extraEnv, stdinPayload, signal, fallbackOnError = false } = options;
  const first = await runPowerShellPlain('powershell.exe', script, timeoutMs, maxBuffer, extraEnv, stdinPayload, signal);
  if (first.ok) return first;
  const shouldFallback = first.code === 'ENOENT' || (fallbackOnError && !first.stdout.trim() && !signal?.aborted);
  if (!shouldFallback) return first;
  const second = await runPowerShellPlain('pwsh.exe', script, timeoutMs, maxBuffer, extraEnv, stdinPayload, signal);
  if (!second.ok && second.code === 'ENOENT') {
    return {
      ...second,
      notFound: true,
      stderr: second.stderr || 'Neither powershell.exe nor pwsh.exe is available on PATH.',
    };
  }
  return second;
}

function normalizeMac(mac: string | undefined | null): string {
  if (!mac) return '';
  return mac.toLowerCase().replace(/-/g, ':').trim();
}

export function collectNetworkInterfacesBase(): {
  interfaces: AssetNetworkInterface[];
  primaryIps: string[];
  primaryMac: string;
} {
  const nets = os.networkInterfaces();
  const interfaces: AssetNetworkInterface[] = [];
  const primaryIps: string[] = [];
  let primaryMac = '00:00:00:00:00:00';

  for (const [name, entries] of Object.entries(nets)) {
    if (!entries) continue;
    for (const entry of entries) {
      interfaces.push({
        name,
        ip: entry.address,
        mac: entry.mac || '00:00:00:00:00:00',
        family: entry.family,
        internal: entry.internal,
      });
      if (entry.family === 'IPv4' && !entry.internal) {
        primaryIps.push(entry.address);
        if (entry.mac && entry.mac !== '00:00:00:00:00:00') {
          primaryMac = entry.mac;
        }
      }
    }
  }
  if (primaryIps.length === 0) {
    primaryIps.push('127.0.0.1');
  }
  return { interfaces, primaryIps, primaryMac };
}

export function mergeNetworkEnrichment(
  base: AssetNetworkInterface[],
  enrichment: PlatformHardwareResult['networkEnrichment']
): AssetNetworkInterface[] {
  if (enrichment.length === 0) return base;
  return base.map((nic) => {
    const nicMac = normalizeMac(nic.mac);
    const match = enrichment.find(
      (e) =>
        (e.mac && nicMac && normalizeMac(e.mac) === nicMac && nicMac !== '00:00:00:00:00:00') ||
        (e.name && e.name.toLowerCase() === nic.name.toLowerCase())
    );
    if (!match) return nic;
    return {
      ...nic,
      description: match.description || nic.description,
      speedMbps: match.speedMbps ?? nic.speedMbps,
      status: match.status || nic.status,
      gateway: match.gateway ?? nic.gateway,
      dnsServers: match.dnsServers && match.dnsServers.length > 0 ? match.dnsServers : nic.dnsServers,
    };
  });
}

export function detectVirtualizationFromStrings(
  ...hints: Array<string | null | undefined>
): string | null {
  const combined = hints.filter(Boolean).join(' ').toLowerCase();
  if (!combined) return null;
  if (combined.includes('vmware')) return 'VMware';
  if (combined.includes('virtualbox') || combined.includes('innotek') || combined.includes('vbox')) {
    return 'VirtualBox';
  }
  if (combined.includes('kvm') || combined.includes('qemu')) return 'KVM / QEMU';
  if (combined.includes('virtual machine') || combined.includes('hyper-v')) return 'Hyper-V';
  if (combined.includes('parallels')) return 'Parallels';
  if (combined.includes('xen')) return 'Xen';
  if (combined.includes('amazon') || combined.includes('ec2')) return 'AWS EC2';
  if (combined.includes('google compute')) return 'Google Compute Engine';
  if (combined.includes('azure')) return 'Microsoft Azure';
  if (os.platform() === 'linux' && fs.existsSync('/.dockerenv')) return 'Docker Container';
  return null;
}

export function dedupeSoftware(items: CollectedSoftwareItem[], maxItems = 2000): CollectedSoftwareItem[] {
  const seen = new Set<string>();
  const out: CollectedSoftwareItem[] = [];
  for (const item of items) {
    const name = item.name.trim();
    if (!name) continue;
    const version = (item.version || 'Unknown').trim();
    const key = `${name.toLowerCase()}|${version.toLowerCase()}|${item.sourceCategory}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      ...item,
      name,
      version,
      vendor: (item.vendor || 'Unknown Publisher').trim(),
    });
    if (out.length >= maxItems) break;
  }
  return out;
}

interface BinaryProbeSpec {
  bin: string;
  winBin?: string;
  args: string[];
  name: string;
  vendor: string;
  parseVersion: (out: string) => string;
}

const RUNTIME_PROBES: BinaryProbeSpec[] = [
  {
    bin: 'node',
    args: ['--version'],
    name: 'Node.js',
    vendor: 'Node.js Foundation',
    parseVersion: (s) => s.trim().replace(/^v/, ''),
  },
  {
    bin: 'npm',
    winBin: 'npm.cmd',
    args: ['--version'],
    name: 'npm CLI',
    vendor: 'npm / GitHub',
    parseVersion: (s) => s.trim(),
  },
  {
    bin: 'python3',
    winBin: 'python',
    args: ['--version'],
    name: 'Python',
    vendor: 'Python Software Foundation',
    parseVersion: (s) => s.replace(/^Python\s+/i, '').trim(),
  },
  {
    bin: 'git',
    args: ['--version'],
    name: 'Git',
    vendor: 'Git SCM',
    parseVersion: (s) => s.replace(/^git version\s+/i, '').trim(),
  },
  {
    bin: 'openssl',
    args: ['version'],
    name: 'OpenSSL',
    vendor: 'OpenSSL Project',
    parseVersion: (s) => s.split(/\s+/)[1] || s.trim(),
  },
  {
    bin: 'curl',
    winBin: 'curl.exe',
    args: ['--version'],
    name: 'curl',
    vendor: 'cURL Project',
    parseVersion: (s) => s.split(/\s+/)[1] || s.split('\n')[0].trim(),
  },
  {
    bin: 'ssh',
    winBin: 'ssh.exe',
    args: ['-V'],
    name: 'OpenSSH Client',
    vendor: 'OpenBSD',
    parseVersion: (s) => s.split(',')[0].trim(),
  },
  {
    bin: 'docker',
    args: ['--version'],
    name: 'Docker CLI',
    vendor: 'Docker Inc.',
    parseVersion: (s) => s.replace(/^Docker version\s+/i, '').split(',')[0].trim(),
  },
  {
    bin: 'java',
    args: ['-version'],
    name: 'Java Runtime',
    vendor: 'OpenJDK / Oracle',
    parseVersion: (s) => s.split('\n')[0].trim(),
  },
  {
    bin: 'go',
    args: ['version'],
    name: 'Go Runtime',
    vendor: 'Go Authors',
    parseVersion: (s) => s.replace(/^go version\s+go/i, '').split(/\s+/)[0].trim(),
  },
  {
    bin: 'winget',
    winBin: 'winget.exe',
    args: ['--version'],
    name: 'Windows Package Manager (winget)',
    vendor: 'Microsoft Corporation',
    parseVersion: (s) => s.trim().replace(/^v/, ''),
  },
];

export async function collectOnDeviceRuntimes(): Promise<CollectedSoftwareItem[]> {
  const isWin = os.platform() === 'win32';
  const results: CollectedSoftwareItem[] = [
    {
      name: 'Node.js Runtime (Host Process)',
      vendor: 'Node.js Foundation',
      version: process.version.replace(/^v/, ''),
      architecture: process.arch,
      installPath: process.execPath,
      source: 'process.version',
      sourceCategory: 'Runtime',
    },
  ];

  const probes = await Promise.all(
    RUNTIME_PROBES.map(async (spec) => {
      if (spec.bin === 'winget' && !isWin) return null;
      const bin = isWin && spec.winBin ? spec.winBin : spec.bin;
      const res = await safeExecFile(bin, spec.args, 3000, 1024 * 1024);
      const raw = `${res.stdout}\n${res.stderr}`.trim();
      if (!raw || !res.ok) {
        // ssh -V / java -version sometimes exit 0 on stderr; allow only if version text looks valid
        if (!raw || (!res.stderr.includes('OpenSSH') && !res.stderr.includes('version "'))) {
          return null;
        }
      }
      const firstLine = raw.split(/\r?\n/)[0] || raw;
      return {
        name: spec.name,
        vendor: spec.vendor,
        version: spec.parseVersion(firstLine).slice(0, 80),
        architecture: os.arch(),
        source: `On-Device CLI (${bin})`,
        sourceCategory: 'On-Device' as const,
      };
    })
  );

  for (const item of probes) {
    if (item && item.version) results.push(item);
  }

  // Read-only /opt enumeration on POSIX systems
  if (!isWin && fs.existsSync('/opt')) {
    try {
      const entries = fs.readdirSync('/opt', { withFileTypes: true });
      for (const entry of entries) {
        if (!entry.isDirectory()) continue;
        const fullPath = path.join('/opt', entry.name);
        results.push({
          name: entry.name,
          vendor: 'On-Device (/opt)',
          version: readTrimmedFile(path.join(fullPath, 'VERSION')) || 'Installed',
          installPath: fullPath,
          source: '/opt directory scan',
          sourceCategory: 'On-Device',
        });
      }
    } catch {
      // Ignore permission errors in read-only mode
    }
  }

  return results;
}
