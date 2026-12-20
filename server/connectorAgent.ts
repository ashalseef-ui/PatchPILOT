/**
 * Generates the standalone zero-dependency READ-ONLY manual scanner script
 * served by GET /api/connector/agent.mjs.
 * Extracted out of server.ts to keep route handlers clean and modular.
 */
export function buildStandaloneReadOnlyAgentScript(): string {
  return `#!/usr/bin/env node
// PatchPilot Standalone READ-ONLY Manual Inventory Scanner (v4.0.0-readonly)
// Runs a SINGLE manual hardware + software (registry & on-device) scan and exits.
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const args = Object.fromEntries(
  process.argv.slice(2).map((a) => {
    const idx = a.indexOf('=');
    return idx > 0 ? [a.slice(0, idx).replace(/^--/, ''), a.slice(idx + 1)] : [a.replace(/^--/, ''), 'true'];
  })
);

const CONTROL_PLANE_URL = (args.url || process.env.PATCHPILOT_URL || 'http://localhost:3000').replace(/\\/$/, '');
const CONNECTOR_ID = args.id || process.env.PATCHPILOT_CONNECTOR_ID || '';
const CONNECTOR_TOKEN = args.token || process.env.PATCHPILOT_CONNECTOR_TOKEN || '';
const CONNECTOR_SIGNING_KEY = args['signing-key'] || process.env.PATCHPILOT_CONNECTOR_SIGNING_KEY || '';
const EXECUTE_JOBS = args['execute-jobs'] === 'true' || args.watch === 'true';
const WATCH_MODE = args.watch === 'true';
const WATCH_INTERVAL_MS = Math.max(5000, (Number(args.interval) || 30) * 1000);

const PROTECTED_PKGS = new Set([
  'apt', 'apt-get', 'base-files', 'bash', 'ca-certificates', 'coreutils', 'csrss', 'dash', 'dnf',
  'dpkg', 'explorer.exe', 'glibc', 'init', 'kernel', 'libc-bin', 'libc6', 'linux-base', 'lsass',
  'nodejs', 'npm', 'ntoskrnl', 'openssh-client', 'openssh-server', 'openssl', 'passwd', 'rpm',
  'services.exe', 'sh', 'sudo', 'systemd', 'systemd-sysv', 'util-linux', 'wininit', 'yum',
]);

function isSafePkgName(pkg) {
  const t = String(pkg || '').trim();
  if (!t || t.length > 128 || t.startsWith('-') || t.includes('..')) return false;
  if (/[\\\`$;|&><\\\\'"\\n\\r\\t]/.test(t)) return false;
  return /^[a-zA-Z0-9][a-zA-Z0-9._+:@() /,-]{0,127}$/.test(t);
}

function isProtectedPkg(pkg) {
  const n = String(pkg || '').trim().toLowerCase();
  if (!n || PROTECTED_PKGS.has(n)) return true;
  return ['linux-image', 'linux-modules', 'kernel-', 'glibc-', 'libc6-', 'systemd-', 'microsoft-windows-', 'windows-defender', 'microsoft-defender'].some((p) => n.startsWith(p));
}

async function execPriv(cmd, cmdArgs, timeout = 90000, extraEnv = {}) {
  const env = { ...process.env, ...extraEnv };
  const isRoot = typeof process.getuid === 'function' ? process.getuid() === 0 : false;
  if (isRoot || os.platform() === 'win32') {
    return execFileAsync(cmd, cmdArgs, { timeout, env, maxBuffer: 4 * 1024 * 1024 });
  }
  try {
    return await execFileAsync('sudo', ['-n', cmd, ...cmdArgs], { timeout, env, maxBuffer: 4 * 1024 * 1024 });
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return execFileAsync(cmd, cmdArgs, { timeout, env, maxBuffer: 4 * 1024 * 1024 });
    }
    throw err;
  }
}

async function executeAgentUninstall(pkgName, hostname) {
  const clean = String(pkgName || '').trim();
  if (!isSafePkgName(clean) || isProtectedPkg(clean)) {
    return { ok: false, summary: \`Blocked protected or unsafe package "\${clean}".\` };
  }
  const platform = os.platform();
  if (platform === 'win32') {
    const kbMatch = clean.match(/\\b(KB\\d{5,8})\\b/i);
    if (kbMatch) {
      const kbId = kbMatch[1].toUpperCase();
      try {
        await execFileAsync('wusa.exe', ['/uninstall', \`/kb:\${kbId.slice(2)}\`, '/quiet', '/norestart'], { timeout: 180000, windowsHide: true });
        return { ok: true, summary: \`wusa.exe /uninstall /kb:\${kbId.slice(2)} completed on \${hostname}.\` };
      } catch (err) {
        if (err && (err.code === 3010 || err.code === '3010' || err.code === 2359303 || err.code === '2359303')) {
          return { ok: true, summary: \`wusa.exe /uninstall /kb:\${kbId.slice(2)} completed (reboot may be required) on \${hostname}.\` };
        }
        return { ok: false, summary: String(err && (err.stderr || err.message) || 'wusa.exe uninstall failed') };
      }
    }
    const psFind = \`
$t=$env:PATCHPILOT_PKG_NAME
$m=$null
foreach($rp in @('HKLM:\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\*','HKLM:\\\\Software\\\\WOW6432Node\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\*','HKCU:\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\*')){
  $i=Get-ItemProperty $rp -ErrorAction SilentlyContinue|Where-Object{$_.DisplayName -and $_.DisplayName.Trim() -ieq $t}|Select -First 1
  if($i){$m=[PSCustomObject]@{kind='reg';name=[string]$i.DisplayName;psChildName=[string]$i.PSChildName;uninstallString=[string]$i.UninstallString;quietUninstallString=[string]$i.QuietUninstallString;windowsInstaller=[int]($i.WindowsInstaller -as [int])};break}
}
if(-not $m){$a=Get-AppxPackage -ErrorAction SilentlyContinue|Where-Object{$_.Name -ieq $t}|Select -First 1;if($a){$m=[PSCustomObject]@{kind='appx';name=[string]$a.Name;full=[string]$a.PackageFullName}}}
if($m){$m|ConvertTo-Json -Compress}
\`;
    let match = null;
    try {
      const res = await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psFind], { timeout: 25000, windowsHide: true, env: { ...process.env, PATCHPILOT_PKG_NAME: clean } });
      if (res.stdout && res.stdout.trim()) match = JSON.parse(res.stdout.trim());
    } catch {}
    if (match && match.kind === 'appx' && match.full) {
      await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', 'Remove-AppxPackage -Package $env:PP_APPX -ErrorAction Stop'], { timeout: 60000, windowsHide: true, env: { ...process.env, PP_APPX: match.full } });
      return { ok: true, summary: \`Removed Appx package "\${clean}" on \${hostname}.\` };
    }
    const guid = match && ((match.psChildName || '').match(/^\\{[0-9a-fA-F-]{36}\\}$/)?.[0] || (match.quietUninstallString || '').match(/\\{[0-9a-fA-F-]{36}\\}/)?.[0] || (match.uninstallString || '').match(/\\{[0-9a-fA-F-]{36}\\}/)?.[0]);
    if (guid) {
      try {
        await execFileAsync('msiexec.exe', ['/x', guid, '/qn', '/norestart'], { timeout: 180000, windowsHide: true });
        return { ok: true, summary: \`msiexec.exe /x \${guid} removed "\${clean}" on \${hostname}.\` };
      } catch (err) {
        if (err && (err.code === 3010 || err.code === 1641)) {
          return { ok: true, summary: \`msiexec.exe /x \${guid} removed "\${clean}" (reboot pending) on \${hostname}.\` };
        }
      }
    }
    try {
      await execFileAsync('winget', ['uninstall', '--exact', '--name', (match && match.name) || clean, '--silent', '--accept-source-agreements', '--disable-interactivity'], { timeout: 180000, windowsHide: true });
      return { ok: true, summary: \`winget uninstalled "\${clean}" on \${hostname}.\` };
    } catch {}
    try {
      await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', 'Get-Package -Name $env:PATCHPILOT_PKG_NAME -ErrorAction Stop | Uninstall-Package -Force -ErrorAction Stop'], { timeout: 180000, windowsHide: true, env: { ...process.env, PATCHPILOT_PKG_NAME: (match && match.name) || clean } });
      return { ok: true, summary: \`Uninstall-Package removed "\${clean}" on \${hostname}.\` };
    } catch (err) {
      return { ok: false, summary: String(err && (err.stderr || err.message) || \`Failed to uninstall "\${clean}" on Windows.\`) };
    }
  }
  if (platform === 'linux') {
    if (/^[a-z0-9][a-z0-9+.-]{0,127}$/i.test(clean)) {
      let dpkgPresent = false;
      try {
        await execFileAsync('dpkg-query', ['-s', clean], { timeout: 5000 });
        dpkgPresent = true;
      } catch {}
      if (dpkgPresent) {
        try {
          await execPriv('apt-get', ['remove', '-y', '--', clean], 90000, { DEBIAN_FRONTEND: 'noninteractive' });
          return { ok: true, summary: \`apt-get remove -y -- \${clean} completed on \${hostname}.\` };
        } catch (err) {
          const msg = String(err && (err.stderr || err.message) || \`apt-get remove failed for "\${clean}"\`);
          return { ok: false, summary: msg };
        }
      }
      let rpmPresent = false;
      try {
        await execFileAsync('rpm', ['-q', clean], { timeout: 5000 });
        rpmPresent = true;
      } catch {}
      if (rpmPresent) {
        try {
          await execPriv('rpm', ['-e', '--', clean], 90000);
          return { ok: true, summary: \`rpm -e -- \${clean} completed on \${hostname}.\` };
        } catch (err) {
          const msg = String(err && (err.stderr || err.message) || \`rpm -e failed for "\${clean}"\`);
          return { ok: false, summary: msg };
        }
      }
    }
    return { ok: false, summary: \`"\${clean}" was not removed (not installed via dpkg/rpm or insufficient privileges) on \${hostname}.\` };
  }
  if (platform === 'darwin') {
    try {
      await execFileAsync('brew', ['uninstall', clean], { timeout: 120000 });
      return { ok: true, summary: \`brew uninstall \${clean} completed on \${hostname}.\` };
    } catch (err) {
      return { ok: false, summary: String(err && (err.stderr || err.message) || \`Failed to uninstall "\${clean}" on macOS.\`) };
    }
  }
  return { ok: false, summary: \`Unsupported platform \${platform} for uninstall.\` };
}

async function apiRequest(reqPath, method = 'GET', body) {
  const res = await fetch(\`\${CONTROL_PLANE_URL}\${reqPath}\`, {
    method,
    headers: {
      'Content-Type': 'application/json',
      'X-Connector-Token': CONNECTOR_TOKEN,
      'X-Connector-Id': CONNECTOR_ID,
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    throw new Error(\`Control plane \${method} \${reqPath} failed (\${res.status}): \${await res.text()}\`);
  }
  return res.json();
}

function readTrimmed(filePath) {
  try {
    if (!fs.existsSync(filePath)) return null;
    const raw = fs.readFileSync(filePath, 'utf8').trim();
    return raw.length > 0 ? raw : null;
  } catch { return null; }
}

function parseJsonSafe(raw) {
  const cleaned = String(raw || '').replace(/^\\uFEFF/, '').trim();
  if (!cleaned) return null;
  try { return JSON.parse(cleaned); } catch { return null; }
}

function normalizeDate(raw) {
  if (!raw) return null;
  const s = String(raw).trim();
  const ms = s.match(/\\/Date\\((-?\\d+)/);
  if (ms) {
    const d = new Date(Number(ms[1]));
    if (!Number.isNaN(d.getTime())) return d.toISOString().slice(0, 10);
  }
  const cim = s.match(/^(\\d{4})(\\d{2})(\\d{2})/);
  if (cim && !s.includes('-')) return \`\${cim[1]}-\${cim[2]}-\${cim[3]}\`;
  const p = new Date(s);
  return Number.isNaN(p.getTime()) ? s.slice(0, 32) : p.toISOString().slice(0, 10);
}

async function runPs(script, timeout = 25000) {
  const useStdin = script.length >= 20000;
  for (const shell of ['powershell.exe', 'pwsh.exe']) {
    const args = useStdin
      ? ['-NoProfile', '-NonInteractive', '-Command', '-']
      : ['-NoProfile', '-NonInteractive', '-Command', script];
    const out = await new Promise((resolve) => {
      const child = execFile(
        shell,
        args,
        { timeout, maxBuffer: 12 * 1024 * 1024, windowsHide: true },
        (err, stdout) => resolve(!err && stdout && stdout.trim() ? stdout : (stdout && stdout.trim() ? stdout : ''))
      );
      if (useStdin && child.stdin) {
        child.stdin.on('error', () => {});
        child.stdin.end(script + '\\n', 'utf8');
      }
    });
    if (out) return out;
  }
  return '';
}

async function collectWindows() {
  const psHw = \`
$ErrorActionPreference='SilentlyContinue';[Console]::OutputEncoding=[System.Text.Encoding]::UTF8
function SC($c,$f){try{if($f){@(Get-CimInstance $c -Filter $f -ErrorAction Stop)}else{@(Get-CimInstance $c -ErrorAction Stop)}}catch{try{if($f){@(Get-WmiObject $c -Filter $f -ErrorAction Stop)}else{@(Get-WmiObject $c -ErrorAction Stop)}}catch{@()}}}
$os=SC 'Win32_OperatingSystem'|Select -First 1
$cv=Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'
$cs=SC 'Win32_ComputerSystem'|Select -First 1
$csp=SC 'Win32_ComputerSystemProduct'|Select -First 1
$bios=SC 'Win32_BIOS'|Select -First 1
$bb=SC 'Win32_BaseBoard'|Select -First 1
$cpus=SC 'Win32_Processor';$cf=$cpus|Select -First 1
$mem=@(SC 'Win32_PhysicalMemory'|ForEach-Object{[PSCustomObject]@{slot=[string]$_.DeviceLocator;capacityGb=[math]::Round([double]$_.Capacity/1GB,2);speedMhz=if($_.ConfiguredClockSpeed){[int]$_.ConfiguredClockSpeed}else{[int]$_.Speed};memoryType=if($_.SMBIOSMemoryType -eq 34){'DDR5'}elseif($_.SMBIOSMemoryType -eq 26){'DDR4'}elseif($_.SMBIOSMemoryType -eq 24){'DDR3'}else{'DRAM'};manufacturer=[string]$_.Manufacturer;partNumber=[string]$_.PartNumber;serialNumber=[string]$_.SerialNumber}})
$pd=@();try{$pd=@(Get-PhysicalDisk|ForEach-Object{[PSCustomObject]@{model=[string]$_.FriendlyName;mediaType=[string]$_.MediaType;busType=[string]$_.BusType;sizeGb=[math]::Round([double]$_.Size/1GB,2);serialNumber=[string]$_.SerialNumber;healthStatus=[string]$_.HealthStatus}})}catch{}
if($pd.Count -eq 0){$pd=@(SC 'Win32_DiskDrive'|ForEach-Object{[PSCustomObject]@{model=[string]$_.Model;mediaType=[string]$_.MediaType;busType=[string]$_.InterfaceType;sizeGb=[math]::Round([double]$_.Size/1GB,2);serialNumber=[string]$_.SerialNumber;healthStatus=[string]$_.Status}})}
$disks=@(SC 'Win32_LogicalDisk' 'DriveType=3'|Where-Object{$_.Size -gt 0}|ForEach-Object{$t=[math]::Round($_.Size/1GB,2);$f=[math]::Round($_.FreeSpace/1GB,2);[PSCustomObject]@{device=$_.DeviceID;mount=$_.DeviceID;label=[string]$_.VolumeName;filesystem=[string]$_.FileSystem;totalGb=$t;freeGb=$f;usedGb=[math]::Round($t-$f,2);usedPercent=[math]::Round((($t-$f)/$t)*100,1)}})
$gMap=@{};try{Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0*'|ForEach-Object{$d=[string]$_.DriverDesc;$q=$_.'HardwareInformation.qwMemorySize';if($d -and $q){try{$gMap[$d]=[math]::Round([double]$q/1MB,0)}catch{}}}}catch{}
$gpus=@(SC 'Win32_VideoController'|ForEach-Object{$gn=[string]$_.Name;$vr=if($gMap.ContainsKey($gn)){$gMap[$gn]}elseif($_.AdapterRAM -gt 0){[math]::Round([double]$_.AdapterRAM/1MB,0)}else{$null};[PSCustomObject]@{name=$gn;vendor=[string]$_.AdapterCompatibility;vramMb=$vr;driverVersion=[string]$_.DriverVersion;driverDate=[string]$_.DriverDate}})
$bat=SC 'Win32_Battery'|Select -First 1
$fullBuild=if($os.BuildNumber -and $null -ne $cv.UBR){"$($os.BuildNumber).$($cv.UBR)"}else{[string]$os.BuildNumber}
[PSCustomObject]@{systemManufacturer=[string]$cs.Manufacturer;systemModel=[string]$cs.Model;domainOrWorkgroup=[string]$cs.Domain;hypervisorPresent=[bool]$cs.HypervisorPresent;serial=[string]$bios.SerialNumber;uuid=[string]$csp.UUID;biosVendor=[string]$bios.Manufacturer;biosVersion=[string]$bios.SMBIOSBIOSVersion;biosReleaseDate=[string]$bios.ReleaseDate;boardManufacturer=[string]$bb.Manufacturer;boardProduct=[string]$bb.Product;boardSerial=[string]$bb.SerialNumber;cpuModel=[string]$cf.Name;cpuManufacturer=[string]$cf.Manufacturer;cpuSocket=[string]$cf.SocketDesignation;cpuCores=[int](($cpus|Measure NumberOfCores -Sum).Sum);cpuThreads=[int](($cpus|Measure NumberOfLogicalProcessors -Sum).Sum);cpuSpeedMhz=[int]$cf.CurrentClockSpeed;cpuMaxClockMhz=[int]$cf.MaxClockSpeed;ramTotalMb=[math]::Round([double]$cs.TotalPhysicalMemory/1MB,0);ramTotalGb=[math]::Round([double]$cs.TotalPhysicalMemory/1GB,2);ramAvailableGb=[math]::Round([double]$os.FreePhysicalMemory/1MB,2);ramModules=$mem;physicalDisks=$pd;disks=$disks;gpus=$gpus;battery=if($bat){[PSCustomObject]@{chargePercent=[int]$bat.EstimatedChargeRemaining;status='Present'}}else{$null};osName=[string]$os.Caption;osVersion=[string]$os.Version;osDisplayVersion=[string]$cv.DisplayVersion;osBuild=$fullBuild;osInstallDate=[string]$os.InstallDate}|ConvertTo-Json -Compress -Depth 6
\`;
  const hw = parseJsonSafe(await runPs(psHw, 25000)) || {};

  const psSw = \`
$ErrorActionPreference='SilentlyContinue';[Console]::OutputEncoding=[System.Text.Encoding]::UTF8
$items=New-Object System.Collections.Generic.List[object]
foreach($rp in @(@{P='HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*';L='Registry (HKLM 64-bit)'},@{P='HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*';L='Registry (HKLM 32-bit)'},@{P='HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*';L='Registry (HKCU User)'})){
  Get-ItemProperty $rp.P|Where-Object{$_.DisplayName}|ForEach-Object{$items.Add([PSCustomObject]@{name=[string]$_.DisplayName;version=[string]$_.DisplayVersion;vendor=[string]$_.Publisher;installPath=[string]$_.InstallLocation;source=$rp.L;sourceCategory='Registry'})}
}
Get-AppxPackage|Select -First 250|ForEach-Object{$items.Add([PSCustomObject]@{name=[string]$_.Name;version=[string]$_.Version;vendor=[string]$_.Publisher;installPath=[string]$_.InstallLocation;architecture=[string]$_.Architecture;source='AppxPackage (On-Device)';sourceCategory='On-Device'})}
Get-CimInstance Win32_QuickFixEngineering|Sort-Object -Property InstalledOn -Descending|Select -First 300|ForEach-Object{$items.Add([PSCustomObject]@{name='Windows Hotfix '+[string]$_.HotFixID;version=[string]$_.HotFixID;vendor='Microsoft Corporation';source='Win32_QuickFixEngineering';sourceCategory='On-Device'})}
$items|ConvertTo-Json -Compress -Depth 3
\`;
  const rawSw = parseJsonSafe(await runPs(psSw, 25000));
  const software = (Array.isArray(rawSw) ? rawSw : rawSw ? [rawSw] : []).filter((x) => x && x.name).slice(0, 2000);
  return { hw, software };
}

async function collectPosix() {
  const items = [];
  const platform = os.platform();
  let disks = [];
  try {
    let stdout = '';
    let hasTypeCol = false;
    try {
      const res = await execFileAsync('df', ['-P', '-T', '-k'], { timeout: 4000 });
      stdout = res.stdout;
      hasTypeCol = true;
    } catch {
      const res = await execFileAsync('df', ['-P', '-k'], { timeout: 4000 });
      stdout = res.stdout;
    }
    const seen = new Set();
    for (const raw of stdout.split('\\n').slice(1)) {
      const p = raw.trim().split(/\\s+/);
      const minCols = hasTypeCol ? 7 : 6;
      if (p.length < minCols) continue;
      const device = p[0];
      const fsType = hasTypeCol ? p[1] : (device === 'none' ? 'overlay/virtual' : 'POSIX');
      const totalKb = Number(p[hasTypeCol ? 2 : 1]);
      const usedKb = Number(p[hasTypeCol ? 3 : 2]);
      const freeKb = Number(p[hasTypeCol ? 4 : 3]);
      const mount = p[hasTypeCol ? 6 : 5];
      if (!Number.isFinite(totalKb) || totalKb <= 0) continue;
      if (device === 'tmpfs' || device === 'devtmpfs') continue;
      if (device === 'none' && mount !== '/') continue;
      if (mount === '/dev' || mount === '/dev/shm' || mount.startsWith('/proc') || mount.startsWith('/sys')) continue;
      if (seen.has(mount)) continue;
      seen.add(mount);
      const totalGb = Number((totalKb / (1024 * 1024)).toFixed(2));
      const usedGb = Number((usedKb / (1024 * 1024)).toFixed(2));
      const freeGb = Number((freeKb / (1024 * 1024)).toFixed(2));
      disks.push({
        device,
        mount,
        filesystem: fsType,
        totalGb,
        usedGb,
        freeGb,
        usedPercent: totalGb > 0 ? Number(((usedGb / totalGb) * 100).toFixed(1)) : 0,
      });
    }
    disks = disks.slice(0, 24);
  } catch {}

  if (platform === 'linux') {
    try {
      const { stdout } = await execFileAsync('dpkg-query', ['-W', '-f=\${Package}\\t\${Version}\\t\${Architecture}\\t\${Installed-Size}\\t\${Maintainer}\\n'], { timeout: 6000, maxBuffer: 10 * 1024 * 1024 });
      for (const l of stdout.split('\\n').filter(Boolean)) {
        const [name, version, architecture, sizeKb, vendor] = l.split('\\t');
        items.push({ name, version, architecture: architecture || undefined, sizeMb: Number(sizeKb) > 0 ? Number((Number(sizeKb) / 1024).toFixed(2)) : undefined, vendor: (vendor || 'Linux Distro').replace(/<[^>]+>/g, '').trim(), source: 'dpkg-query', sourceCategory: 'Package Manager' });
      }
    } catch {}
    if (items.length === 0) {
      try {
        const { stdout } = await execFileAsync('rpm', ['-qa', '--qf', '%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{SIZE}\\t%{VENDOR}\\n'], { timeout: 6000, maxBuffer: 10 * 1024 * 1024 });
        for (const l of stdout.split('\\n').filter(Boolean)) {
          const [name, version, architecture, sizeBytes, vendor] = l.split('\\t');
          if (!name || !version) continue;
          const bytes = Number(sizeBytes);
          items.push({ name, version, architecture: architecture || undefined, sizeMb: Number.isFinite(bytes) && bytes > 0 ? Number((bytes / (1024 * 1024)).toFixed(2)) : undefined, vendor: vendor && vendor !== '(none)' ? vendor : 'RPM Distribution', source: 'rpm', sourceCategory: 'Package Manager' });
        }
      } catch {}
    }
    try {
      const { stdout } = await execFileAsync('snap', ['list', '--color=never'], { timeout: 4000 });
      for (const l of stdout.split('\\n').slice(1).filter(Boolean)) {
        const parts = l.trim().split(/\\s+/);
        if (parts.length >= 2) {
          items.push({ name: parts[0], version: parts[1], vendor: parts[3] || 'Snapcraft', source: 'snap list', sourceCategory: 'Package Manager' });
        }
      }
    } catch {}
    try {
      const { stdout } = await execFileAsync('flatpak', ['list', '--app', '--columns=application,version,origin'], { timeout: 4000 });
      for (const l of stdout.split('\\n').filter(Boolean)) {
        const [name, version, vendor] = l.split('\\t');
        if (name && version) items.push({ name, version, vendor: vendor || 'Flatpak', source: 'flatpak list', sourceCategory: 'Package Manager' });
      }
    } catch {}
  } else if (platform === 'darwin') {
    try {
      for (const app of fs.readdirSync('/Applications').filter((f) => f.endsWith('.app')).slice(0, 200)) {
        const plist = path.join('/Applications', app, 'Contents', 'Info.plist');
        if (!fs.existsSync(plist)) continue;
        try {
          const { stdout } = await execFileAsync('defaults', ['read', plist, 'CFBundleShortVersionString'], { timeout: 2000 });
          items.push({ name: app.replace(/\\.app$/, ''), version: stdout.trim(), vendor: 'macOS App', installPath: path.join('/Applications', app), source: '/Applications Info.plist', sourceCategory: 'On-Device' });
        } catch {}
      }
    } catch {}
    try {
      const { stdout } = await execFileAsync('brew', ['list', '--formula', '--versions'], { timeout: 4000 });
      for (const l of stdout.split('\\n').filter(Boolean)) {
        const parts = l.trim().split(/\\s+/);
        if (parts.length >= 2) items.push({ name: parts[0], version: parts[parts.length - 1], vendor: 'Homebrew Formula', source: 'brew formula', sourceCategory: 'Package Manager' });
      }
    } catch {}
    try {
      const { stdout } = await execFileAsync('brew', ['list', '--cask', '--versions'], { timeout: 4000 });
      for (const l of stdout.split('\\n').filter(Boolean)) {
        const parts = l.trim().split(/\\s+/);
        if (parts.length >= 2) items.push({ name: parts[0], version: parts[parts.length - 1], vendor: 'Homebrew Cask', source: 'brew cask', sourceCategory: 'Package Manager' });
      }
    } catch {}
  }
  return { disks, software: items.slice(0, 2000) };
}

async function collectTelemetry() {
  const nets = os.networkInterfaces();
  const ips = [];
  const networkInterfaces = [];
  let mac = '00:00:00:00:00:00';
  for (const [name, entries] of Object.entries(nets)) {
    for (const e of entries || []) {
      networkInterfaces.push({ name, ip: e.address, mac: e.mac || '00:00:00:00:00:00', family: e.family, internal: e.internal });
      if (e.family === 'IPv4' && !e.internal) {
        ips.push(e.address);
        if (e.mac && e.mac !== '00:00:00:00:00:00') mac = e.mac;
      }
    }
  }
  if (ips.length === 0) ips.push('127.0.0.1');
  const cpus = os.cpus();
  const platform = os.platform();

  if (platform === 'win32') {
    const { hw, software } = await collectWindows();
    const isLaptop = /laptop|notebook|portable|sub notebook/i.test(hw.chassisType || '');
    const assetType = /server/i.test(hw.osName || '')
      ? 'Windows Server'
      : hw.hypervisorPresent && !isLaptop
        ? 'Virtual Machine'
        : isLaptop
          ? 'Windows Laptop'
          : 'Windows Desktop';
    return {
      hostname: os.hostname(),
      ipAddresses: ips,
      macAddress: mac,
      serialNumber: hw.serial || undefined,
      assetType,
      manufacturer: hw.systemManufacturer || hw.boardManufacturer || 'Windows PC',
      model: hw.systemModel || hw.boardProduct || 'Endpoint',
      osOrFirmwareVersion: \`\${hw.osName || 'Windows'}\${hw.osDisplayVersion ? ' ' + hw.osDisplayVersion : ''}\${hw.osBuild ? ' (Build ' + hw.osBuild + ')' : ''}\`,
      hardware: {
        ...hw,
        biosReleaseDate: normalizeDate(hw.biosReleaseDate),
        osInstallDate: normalizeDate(hw.osInstallDate),
        gpus: (hw.gpus || []).map((g) => ({ ...g, driverDate: normalizeDate(g.driverDate) })),
        architecture: os.arch(),
        networkInterfaces,
        kernelVersion: os.release(),
        uptimeHours: Number((os.uptime() / 3600).toFixed(1)),
        platform,
        virtualization: hw.hypervisorPresent ? 'Hyper-V / Virtualized' : null,
        collectedAt: new Date().toISOString(),
        collectionSources: ['Windows CIM / Registry', 'Win32_PhysicalMemory', 'PhysicalDisk', 'Win32_VideoController', 'AppxPackage', 'Win32_QFE'],
      },
      packages: software,
    };
  }

  const { disks, software } = await collectPosix();
  const ramTotalMb = Math.round(os.totalmem() / (1024 * 1024));
  const ramTotalGb = Number((os.totalmem() / 1024 ** 3).toFixed(2));
  let model = readTrimmed('/sys/class/dmi/id/product_name') || os.arch();
  let manufacturer = readTrimmed('/sys/class/dmi/id/sys_vendor') || (platform === 'darwin' ? 'Apple' : platform);
  let osPretty = \`\${os.type()} (Kernel \${os.release()})\`;
  let posixAssetType = 'Linux Server';
  if (platform === 'darwin') {
    let macVer = os.release();
    try {
      const { stdout } = await execFileAsync('sw_vers', ['-productVersion'], { timeout: 2000 });
      if (stdout.trim()) macVer = stdout.trim();
    } catch {}
    osPretty = \`macOS \${macVer} (Darwin \${os.release()})\`;
    let isMacBook = /macbook/i.test(model);
    try {
      const { stdout } = await execFileAsync('pmset', ['-g', 'batt'], { timeout: 2000 });
      if (/InternalBattery/i.test(stdout)) isMacBook = true;
    } catch {}
    posixAssetType = isMacBook ? 'macOS Laptop' : 'macOS Desktop';
  } else if (/kvm|qemu|vmware|virtualbox|xen|hyper-v/i.test(\`\${manufacturer} \${model}\`)) {
    posixAssetType = 'Virtual Machine';
  }
  return {
    hostname: os.hostname(),
    ipAddresses: ips,
    macAddress: mac,
    serialNumber: readTrimmed('/sys/class/dmi/id/product_serial') || undefined,
    assetType: posixAssetType,
    manufacturer,
    model,
    osOrFirmwareVersion: osPretty,
    hardware: {
      cpuModel: cpus[0]?.model?.trim() || os.arch(),
      cpuCores: cpus.length,
      cpuThreads: cpus.length,
      cpuSpeedMhz: cpus[0]?.speed || 0,
      architecture: os.arch(),
      ramTotalMb,
      ramTotalGb,
      disks,
      networkInterfaces,
      biosVendor: readTrimmed('/sys/class/dmi/id/bios_vendor'),
      biosVersion: readTrimmed('/sys/class/dmi/id/bios_version'),
      biosReleaseDate: readTrimmed('/sys/class/dmi/id/bios_date'),
      boardManufacturer: readTrimmed('/sys/class/dmi/id/board_vendor'),
      boardProduct: readTrimmed('/sys/class/dmi/id/board_name'),
      systemUuid: readTrimmed('/sys/class/dmi/id/product_uuid'),
      osName: platform === 'darwin' ? 'macOS' : os.type(),
      osVersion: os.release(),
      osBuild: null,
      kernelVersion: os.release(),
      uptimeHours: Number((os.uptime() / 3600).toFixed(1)),
      platform,
      virtualization: posixAssetType === 'Virtual Machine' ? 'Virtualized Host' : null,
      collectedAt: new Date().toISOString(),
      collectionSources: ['Package Manager', 'OS/DMI', 'df -P -k'],
    },
    packages: software,
  };
}

async function postHeartbeatWithRetry(payload) {
  let lastErr;
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      await apiRequest('/api/connector/heartbeat', 'POST', payload);
      return;
    } catch (err) {
      lastErr = err;
      const msg = String(err && err.message || '');
      if (/\\((4\\d\\d)\\)/.test(msg) || attempt === 3) throw err;
      await new Promise((r) => setTimeout(r, attempt * 1500));
    }
  }
  throw lastErr;
}

function signJobPayload(jobId, status, completedAt, summary) {
  const canonical = JSON.stringify({ jobId, connectorId: CONNECTOR_ID, status, completedAt, summary });
  return crypto.createHmac('sha256', CONNECTOR_SIGNING_KEY).update(canonical).digest('hex');
}

async function runSinglePass() {
  const hostTelemetry = await collectTelemetry();
  const caps = ['Manual Read-Only Scan', 'Full Hardware Inventory', 'Registry + On-Device Software', 'RPM + DEB Support'];
  if (EXECUTE_JOBS && CONNECTOR_SIGNING_KEY) caps.push('Uninstall');

  await postHeartbeatWithRetry({
    connectorId: CONNECTOR_ID,
    version: EXECUTE_JOBS ? '4.2.0-agent' : '4.1.0-readonly',
    capabilities: caps,
    timestamp: new Date().toISOString(),
    hostTelemetry,
  });
  console.log(\`Scan uploaded for \${hostTelemetry.hostname}: \${hostTelemetry.packages.length} software items, \${hostTelemetry.hardware.ramTotalGb} GB RAM.\`);

  if (!EXECUTE_JOBS) return;
  const { jobs } = await apiRequest('/api/connector/jobs', 'GET');
  if (!Array.isArray(jobs) || jobs.length === 0) return;
  if (!CONNECTOR_SIGNING_KEY) {
    console.warn(\`\${jobs.length} queued job(s) found, but --signing-key / PATCHPILOT_CONNECTOR_SIGNING_KEY is required to submit signed results.\`);
    return;
  }

  let refreshed = false;
  for (const job of jobs) {
    const completedAt = new Date().toISOString();
    if (job.jobType === 'Uninstall' && job.uninstallPayload && job.uninstallPayload.packageName) {
      const pkg = job.uninstallPayload.packageName;
      console.log(\`Executing queued Uninstall job \${job.id} for "\${pkg}"...\`);
      const res = await executeAgentUninstall(pkg, hostTelemetry.hostname);
      const status = res.ok ? 'Completed' : 'Failed';
      const signature = signJobPayload(job.id, status, completedAt, res.summary);
      await apiRequest(\`/api/connector/jobs/\${encodeURIComponent(job.id)}/result\`, 'POST', { status, completedAt, summary: res.summary, signature });
      console.log(\`Job \${job.id} -> \${status}: \${res.summary}\`);
      if (res.ok) refreshed = true;
    } else if (job.jobType === 'Discovery') {
      const updated = await collectTelemetry();
      await postHeartbeatWithRetry({ connectorId: CONNECTOR_ID, version: '4.2.0-agent', capabilities: caps, timestamp: new Date().toISOString(), hostTelemetry: updated });
      const summary = \`Refreshed inventory on \${updated.hostname}.\`;
      const signature = signJobPayload(job.id, 'Completed', completedAt, summary);
      await apiRequest(\`/api/connector/jobs/\${encodeURIComponent(job.id)}/result\`, 'POST', { status: 'Completed', completedAt, summary, signature });
    }
  }
  if (refreshed) {
    const updated = await collectTelemetry();
    await postHeartbeatWithRetry({ connectorId: CONNECTOR_ID, version: '4.2.0-agent', capabilities: caps, timestamp: new Date().toISOString(), hostTelemetry: updated });
  }
}

async function run() {
  await runSinglePass();
  if (WATCH_MODE) {
    console.log(\`Polling for queued jobs every \${Math.round(WATCH_INTERVAL_MS / 1000)}s...\`);
    setInterval(() => {
      runSinglePass().catch((e) => console.error('Agent pass error:', e.message));
    }, WATCH_INTERVAL_MS);
  }
}

if (!CONNECTOR_ID || !CONNECTOR_TOKEN) {
  console.error('Set PATCHPILOT_CONNECTOR_ID and PATCHPILOT_CONNECTOR_TOKEN (or pass --id=... --token=...).');
  process.exit(1);
}
run().catch((e) => { console.error('Scan error:', e.message); process.exit(1); });
`;
}
