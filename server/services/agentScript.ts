/**
 * Generates the standalone zero-dependency manual scanner & agent script
 * served by GET /api/connector/agent.mjs (v1.0.0).
 * Extracted out of server.ts to keep route handlers clean and modular.
 */
export function buildStandaloneAgentScript(): string {
  return `#!/usr/bin/env node
// SeefPatchPulse Standalone Inventory Scanner & Agent (v1.0.0)
// Runs a SINGLE manual hardware + software (registry & on-device) scan and exits (or polls with --watch).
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
const ALLOW_INSECURE_HTTP = args['allow-insecure-http'] === 'true' || process.env.PATCHPILOT_ALLOW_INSECURE_HTTP === 'true';
const EXECUTE_JOBS = args['execute-jobs'] === 'true' || args.watch === 'true';
const WATCH_MODE = args.watch === 'true';
const WATCH_INTERVAL_MS = Math.max(5000, (Number(args.interval) || 30) * 1000);

if (args.token || args['signing-key']) {
  console.warn('Warning: Passing --token or --signing-key via CLI arguments exposes secrets in process listings. Prefer PATCHPILOT_CONNECTOR_TOKEN and PATCHPILOT_CONNECTOR_SIGNING_KEY environment variables.');
}
try {
  const parsedUrl = new URL(CONTROL_PLANE_URL);
  const host = parsedUrl.hostname.toLowerCase();
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
  if (parsedUrl.protocol === 'http:' && !isLoopback && !ALLOW_INSECURE_HTTP) {
    console.error(\`Refusing to send connector credentials over plaintext HTTP to \${CONTROL_PLANE_URL}. Use HTTPS or explicitly pass --allow-insecure-http=true.\`);
    process.exit(1);
  }
} catch {
  console.error(\`Invalid control-plane URL: \${CONTROL_PLANE_URL}\`);
  process.exit(1);
}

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
    const kbId = kbMatch ? kbMatch[1].toUpperCase() : '';
    if (kbId) {
      let hasHotFix = false;
      try {
        const hf = await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', \`if (Get-HotFix -Id $env:PP_KB -ErrorAction SilentlyContinue) { Write-Output $env:PP_KB }\`], { timeout: 20000, windowsHide: true, env: { ...process.env, PP_KB: kbId } });
        hasHotFix = Boolean(hf.stdout && hf.stdout.trim());
      } catch {}
      if (hasHotFix) {
        try {
          await execFileAsync('wusa.exe', ['/uninstall', \`/kb:\${kbId.slice(2)}\`, '/quiet', '/norestart'], { timeout: 180000, windowsHide: true });
          return { ok: true, summary: \`wusa.exe /uninstall /kb:\${kbId.slice(2)} completed on \${hostname}.\` };
        } catch (err) {
          if (err && (err.code === 3010 || err.code === '3010' || err.code === 2359303 || err.code === '2359303')) {
            return { ok: true, summary: \`wusa.exe /uninstall /kb:\${kbId.slice(2)} completed (reboot may be required) on \${hostname}.\` };
          }
          try {
            const pkgRes = await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', \`$p=Get-WindowsPackage -Online -ErrorAction SilentlyContinue|Where-Object{$_.PackageName -match ('(?i)'+[regex]::Escape($env:PP_KB)) -and $_.PackageState -eq 'Installed'}|Select-Object -First 1 -ExpandProperty PackageName;if($p){Write-Output $p}\`], { timeout: 25000, windowsHide: true, env: { ...process.env, PP_KB: kbId } });
            const pkgIdentity = String(pkgRes.stdout || '').trim();
            if (pkgIdentity) {
              await execFileAsync('dism.exe', ['/online', '/remove-package', \`/packagename:\${pkgIdentity}\`, '/quiet', '/norestart'], { timeout: 180000, windowsHide: true });
              return { ok: true, summary: \`dism.exe removed \${kbId} (\${pkgIdentity}) on \${hostname}.\` };
            }
          } catch (dismErr) {
            if (dismErr && (dismErr.code === 3010 || dismErr.code === '3010')) {
              return { ok: true, summary: \`dism.exe removed \${kbId} (reboot may be required) on \${hostname}.\` };
            }
          }
          return { ok: false, summary: String(err && (err.stderr || err.message) || 'wusa.exe uninstall failed') };
        }
      }
    }
    const psFind = \`
$t=$env:PATCHPILOT_PKG_NAME
$kb=$env:PP_KB
$items=@()
foreach($rp in @('HKLM:\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\*','HKLM:\\\\Software\\\\WOW6432Node\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\*','HKCU:\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\*')){
  $found=Get-ItemProperty $rp -ErrorAction SilentlyContinue|Where-Object{
    $dn=if($_.DisplayName){[string]$_.DisplayName.Trim()}else{''}
    $dn -and (($dn -ieq $t) -or ($kb -and $dn -match ('(?i)\\\\b'+[regex]::Escape($kb)+'\\\\b')))
  }
  foreach($i in $found){
    $items+=[PSCustomObject]@{kind='reg';name=[string]$i.DisplayName;psPath=[string]$i.PSPath;psChildName=[string]$i.PSChildName;uninstallString=[string]$i.UninstallString;quietUninstallString=[string]$i.QuietUninstallString;windowsInstaller=[int]($i.WindowsInstaller -as [int])}
  }
}
if($items.Count -eq 0){$a=Get-AppxPackage -ErrorAction SilentlyContinue|Where-Object{$_.Name -ieq $t}|Select -First 1;if($a){$items+=[PSCustomObject]@{kind='appx';name=[string]$a.Name;full=[string]$a.PackageFullName}}}
@{items=@($items)}|ConvertTo-Json -Depth 4 -Compress
\`;
    const psVerifyOffice = \`
$prod=$env:PP_PROD;$pat=$env:PP_PAT;$psPath=$env:PP_PSPATH;$cn=$env:PP_CHILD;$u=$env:PP_UNINST
function To-MsiC($g){if(-not $g){return ''};$h=([string]$g -replace '[\\\\{\\\\}-]','').ToUpperInvariant();if($h.Length -ne 32){return ''};$idx=@(7,6,5,4,3,2,1,0,11,10,9,8,15,14,13,12,17,16,19,18,21,20,23,22,25,24,27,26,29,28,31,30);$sb=New-Object System.Text.StringBuilder;foreach($i in $idx){[void]$sb.Append($h[$i])};return $sb.ToString()}
function Test-LocalMsiPatch($p,$pt){$cp=To-MsiC $p;$cpat=To-MsiC $pt;if(-not $cp -or -not $cpat){return @{known=$false;applied=$true;uninstallable=$null}};$pk=@(Get-Item -Path ("HKLM:\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Installer\\\\UserData\\\\*\\\\Products\\\\$cp") -ErrorAction SilentlyContinue);if($pk.Count -gt 0){$pp=@(Get-ItemProperty -Path ("HKLM:\\\\SOFTWARE\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Installer\\\\UserData\\\\*\\\\Products\\\\$cp\\\\Patches\\\\$cpat") -ErrorAction SilentlyContinue);foreach($x in $pp){if($null -eq $x.State -or [int]$x.State -eq 1){$uf=if($null -ne $x.Uninstallable){[int]$x.Uninstallable}else{$null};return @{known=$true;applied=$true;uninstallable=$uf}}};return @{known=$true;applied=$false;uninstallable=$null}};try{$wi=New-Object -ComObject WindowsInstaller.Installer;$pl=@($wi.Patches($p));$has=$false;foreach($it in $pl){if(([string]$it).ToLowerInvariant() -eq $pt.ToLowerInvariant()){$has=$true;break}};return @{known=$true;applied=$has;uninstallable=$null}}catch{};return @{known=$false;applied=$true;uninstallable=$null}}
for($w=0;$w -lt 6;$w++){$alive=@(try{Get-CimInstance Win32_Process -Filter "Name='msiexec.exe'" -ErrorAction Stop}catch{Get-WmiObject Win32_Process -Filter "Name='msiexec.exe'" -ErrorAction SilentlyContinue}|Where-Object{$_.CommandLine -and $_.CommandLine -match [regex]::Escape($pat)});if($alive.Count -eq 0){break};Start-Sleep -Seconds 2}
if($psPath -and (Test-Path -LiteralPath $psPath -ErrorAction SilentlyContinue)){
  $st=Test-LocalMsiPatch $prod $pat
  if($st.known -and $st.applied -and $st.uninstallable -ne 0 -and $prod -and $pat){
    $altP=Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/i',$prod,"MSIPATCHREMOVE=$pat",'/qn','/norestart','REBOOT=REALLYSUPPRESS') -WindowStyle Hidden -PassThru
    if($altP -and -not $altP.WaitForExit(120000)){try{$altP.Kill()}catch{}}
    Start-Sleep -Seconds 2
    $st=Test-LocalMsiPatch $prod $pat
  }
  if((Test-Path -LiteralPath $psPath -ErrorAction SilentlyContinue) -and $st.known -and -not $st.applied -and (($u -match '(?i)oarpmany\\\\.exe') -or ($cn -match ('(?i)'+[regex]::Escape($pat))))){
    try{Remove-Item -LiteralPath $psPath -Force -ErrorAction SilentlyContinue}catch{}
  }
  [PSCustomObject]@{applied=[bool]$st.applied;uninstallable=$st.uninstallable}|ConvertTo-Json -Compress
}else{[PSCustomObject]@{applied=$false;uninstallable=$null}|ConvertTo-Json -Compress}
\`;
    let items = [];
    try {
      const res = await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psFind], { timeout: 25000, windowsHide: true, env: { ...process.env, PATCHPILOT_PKG_NAME: clean, PP_KB: kbId } });
      const parsed = res.stdout && res.stdout.trim() ? JSON.parse(res.stdout.trim()) : null;
      items = Array.isArray(parsed && parsed.items) ? parsed.items : [];
    } catch {}
    if (items.length === 0) {
      return { ok: true, summary: \`Confirmed "\${clean}" is absent from HotFix/Registry on \${hostname}.\` };
    }
    const seenCmds = new Set();
    const summaries = [];
    let anyReboot = false;
    let permErr = '';
    for (const match of items) {
      if (match.kind === 'appx' && match.full) {
        try {
          await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', 'Remove-AppxPackage -Package $env:PP_APPX -ErrorAction Stop'], { timeout: 60000, windowsHide: true, env: { ...process.env, PP_APPX: match.full } });
          summaries.push(\`Remove-AppxPackage \${match.full}\`);
        } catch (err) {
          return { ok: false, summary: String(err && (err.stderr || err.message) || \`Failed to remove Appx package "\${clean}".\`) };
        }
        continue;
      }
      const qStr = (match.quietUninstallString || '').trim();
      const uStr = (match.uninstallString || '').trim();
      const cn = (match.psChildName || '').trim();
      const combo = \`\${qStr} \${uStr}\`.trim();
      const oarMatch = combo.match(/oarpmany\\.exe["']?\\s+\\/removereleaseinpatch\\s+["']?(\\{[0-9a-fA-F-]{36}\\})["']?\\s+["']?(\\{[0-9a-fA-F-]{36}\\})["']?/i);
      const childOff = cn.match(/^(\\{[0-9a-fA-F-]{36}\\})_Office\\d+.*_(\\{[0-9a-fA-F-]{36}\\})$/i);
      const mspPkg = oarMatch ? oarMatch[1] : (childOff && (/oarpmany|msiexec/i.test(combo) || !combo) ? childOff[1] : combo.match(/\\/(?:package|i)\\s+["']?(\\{[0-9a-fA-F-]{36}\\})["']?/i)?.[1]);
      const mspPat = oarMatch ? oarMatch[2] : (childOff && (/oarpmany|msiexec/i.test(combo) || !combo) ? childOff[2] : combo.match(/\\/(?:uninstall|x)\\s+["']?(\\{[0-9a-fA-F-]{36}\\})["']?/i)?.[1]);
      const isMsp = Boolean(mspPkg && mspPat && mspPkg.toLowerCase() !== mspPat.toLowerCase() && (Boolean(oarMatch || childOff) || /msiexec/i.test(combo)));
      if (isMsp) {
        const cmdLine = \`msiexec.exe /package \${mspPkg} /uninstall \${mspPat} /qn /norestart\`;
        if (!seenCmds.has(cmdLine.toLowerCase())) {
          seenCmds.add(cmdLine.toLowerCase());
          summaries.push(cmdLine);
          try {
            await execFileAsync('msiexec.exe', ['/package', mspPkg, '/uninstall', mspPat, '/qn', '/norestart'], { timeout: 180000, windowsHide: true });
          } catch (err) {
            const rc = Number(err && err.code);
            if (rc === 3010 || rc === 1641) anyReboot = true;
            else if (rc !== 1605 && rc !== 1642) {
              return { ok: false, summary: String(err && (err.stderr || err.message) || \`Office/MSP patch uninstall failed for "\${clean}".\`) };
            }
          }
        }
        if ((oarMatch || childOff || /^\\{901[456]|^\\{911[456]/i.test(mspPkg)) && match.psPath) {
          try {
            const vr = await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psVerifyOffice], { timeout: 60000, windowsHide: true, env: { ...process.env, PP_PROD: mspPkg, PP_PAT: mspPat, PP_PSPATH: match.psPath, PP_CHILD: cn, PP_UNINST: combo } });
            const vj = vr.stdout && vr.stdout.trim() ? JSON.parse(vr.stdout.trim()) : null;
            if (vj && vj.applied && vj.uninstallable === 0) permErr = \`Update "\${clean}" is marked permanent (Uninstallable=0) by Microsoft Office/Windows Installer.\`;
          } catch {}
        }
        continue;
      }
      const guid = cn.match(/^\\{[0-9a-fA-F-]{36}\\}$/)?.[0] || qStr.match(/\\{[0-9a-fA-F-]{36}\\}/)?.[0] || uStr.match(/\\{[0-9a-fA-F-]{36}\\}/)?.[0];
      if (guid && (match.windowsInstaller === 1 || /msiexec/i.test(combo))) {
        const cmdLine = \`msiexec.exe /x \${guid} /qn /norestart\`;
        if (!seenCmds.has(cmdLine.toLowerCase())) {
          seenCmds.add(cmdLine.toLowerCase());
          summaries.push(cmdLine);
          try {
            await execFileAsync('msiexec.exe', ['/x', guid, '/qn', '/norestart'], { timeout: 180000, windowsHide: true });
            continue;
          } catch (err) {
            const rc = Number(err && err.code);
            if (rc === 3010 || rc === 1641) { anyReboot = true; continue; }
          }
        } else {
          continue;
        }
      }
      if (!kbId) {
        try {
          await execFileAsync('winget', ['uninstall', '--exact', '--name', match.name || clean, '--silent', '--accept-source-agreements', '--disable-interactivity'], { timeout: 180000, windowsHide: true });
          summaries.push(\`winget uninstall "\${match.name || clean}"\`);
          continue;
        } catch {}
      }
      try {
        await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', 'Get-Package -Name $env:PATCHPILOT_PKG_NAME -ErrorAction Stop | Uninstall-Package -Force -ErrorAction Stop'], { timeout: 180000, windowsHide: true, env: { ...process.env, PATCHPILOT_PKG_NAME: match.name || clean } });
        summaries.push(\`Uninstall-Package "\${match.name || clean}"\`);
      } catch (err) {
        return { ok: false, summary: String(err && (err.stderr || err.message) || \`Failed to uninstall "\${clean}" on Windows.\`) };
      }
    }
    if (permErr) return { ok: false, summary: permErr };
    if (!anyReboot) {
      try {
        const chk = await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psFind], { timeout: 25000, windowsHide: true, env: { ...process.env, PATCHPILOT_PKG_NAME: clean, PP_KB: kbId } });
        const rem = chk.stdout && chk.stdout.trim() ? JSON.parse(chk.stdout.trim()) : null;
        if (rem && Array.isArray(rem.items) && rem.items.length > 0) {
          return { ok: false, summary: \`Uninstall exited with code 0, but "\${clean}" is still registered on \${hostname}.\` };
        }
      } catch {}
    }
    return { ok: true, summary: \`\${summaries.join('; ') || clean} removed "\${clean}"\${anyReboot ? ' (reboot pending)' : ''} on \${hostname}.\` };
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
    signal: AbortSignal.timeout(30000),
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
  let tempFile = null;
  let psArgs;
  if (script.length >= 12000) {
    tempFile = path.join(os.tmpdir(), \`patchpilot-agent-\${crypto.randomUUID()}.ps1\`);
    fs.writeFileSync(tempFile, \`\\uFEFF\${script}\`, { encoding: 'utf8', mode: 0o600 });
    psArgs = ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', tempFile];
  } else {
    psArgs = ['-NoProfile', '-NonInteractive', '-Command', script];
  }
  try {
    for (const shell of ['powershell.exe', 'pwsh.exe']) {
      const out = await new Promise((resolve) => {
        try {
          const child = execFile(
            shell,
            psArgs,
            { timeout, maxBuffer: 12 * 1024 * 1024, windowsHide: true },
            (err, stdout, stderr) => {
              if (err) {
                const detail = String(stderr || err.message || '').trim().slice(0, 240);
                if (detail) console.error(\`[agent] \${shell} failed: \${detail}\`);
                resolve('');
                return;
              }
              resolve(stdout && stdout.trim() ? stdout : '');
            }
          );
          if (child.stdin) {
            child.stdin.on('error', () => {});
            child.stdin.end();
          }
        } catch {
          resolve('');
        }
      });
      if (out) return out;
    }
    return '';
  } finally {
    if (tempFile) {
      try { if (fs.existsSync(tempFile)) fs.unlinkSync(tempFile); } catch {}
    }
  }
}

async function collectWindows() {
  const psHw = \`
$ErrorActionPreference='SilentlyContinue';[Console]::OutputEncoding=[System.Text.Encoding]::UTF8
function SC($c,$f){try{if($f){@(Get-CimInstance $c -Filter $f -ErrorAction Stop)}else{@(Get-CimInstance $c -ErrorAction Stop)}}catch{try{if($f){@(Get-WmiObject $c -Filter $f -ErrorAction Stop)}else{@(Get-WmiObject $c -ErrorAction Stop)}}catch{@()}}}
$os=SC 'Win32_OperatingSystem'|Select -First 1
$cv=Get-ItemProperty 'HKLM:\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion'
$cs=SC 'Win32_ComputerSystem'|Select -First 1
$csp=SC 'Win32_ComputerSystemProduct'|Select -First 1
$bios=SC 'Win32_BIOS'|Select -First 1
$bb=SC 'Win32_BaseBoard'|Select -First 1
$cpus=SC 'Win32_Processor';$cf=$cpus|Select -First 1
$mem=@(SC 'Win32_PhysicalMemory'|ForEach-Object{[PSCustomObject]@{slot=[string]$_.DeviceLocator;capacityGb=[math]::Round([double]$_.Capacity/1GB,2);speedMhz=if($_.ConfiguredClockSpeed){[int]$_.ConfiguredClockSpeed}else{[int]$_.Speed};memoryType=if($_.SMBIOSMemoryType -eq 34){'DDR5'}elseif($_.SMBIOSMemoryType -eq 26){'DDR4'}elseif($_.SMBIOSMemoryType -eq 24){'DDR3'}else{'DRAM'};manufacturer=[string]$_.Manufacturer;partNumber=[string]$_.PartNumber;serialNumber=[string]$_.SerialNumber}})
$pd=@();try{$pd=@(Get-PhysicalDisk|ForEach-Object{[PSCustomObject]@{model=[string]$_.FriendlyName;mediaType=[string]$_.MediaType;busType=[string]$_.BusType;sizeGb=[math]::Round([double]$_.Size/1GB,2);serialNumber=[string]$_.SerialNumber;healthStatus=[string]$_.HealthStatus}})}catch{}
if($pd.Count -eq 0){$pd=@(SC 'Win32_DiskDrive'|ForEach-Object{[PSCustomObject]@{model=[string]$_.Model;mediaType=[string]$_.MediaType;busType=[string]$_.InterfaceType;sizeGb=[math]::Round([double]$_.Size/1GB,2);serialNumber=[string]$_.SerialNumber;healthStatus=[string]$_.Status}})}
$disks=@(SC 'Win32_LogicalDisk' 'DriveType=3'|Where-Object{$_.Size -gt 0}|ForEach-Object{$t=[math]::Round($_.Size/1GB,2);$f=[math]::Round($_.FreeSpace/1GB,2);[PSCustomObject]@{device=$_.DeviceID;mount=$_.DeviceID;label=[string]$_.VolumeName;filesystem=[string]$_.FileSystem;totalGb=$t;freeGb=$f;usedGb=[math]::Round($t-$f,2);usedPercent=[math]::Round((($t-$f)/$t)*100,1)}})
$gMap=@{};try{Get-ItemProperty 'HKLM:\\\\SYSTEM\\\\CurrentControlSet\\\\Control\\\\Class\\\\{4d36e968-e325-11ce-bfc1-08002be10318}\\\\0*'|ForEach-Object{$d=[string]$_.DriverDesc;$q=$_.'HardwareInformation.qwMemorySize';if($d -and $q){try{$gMap[$d]=[math]::Round([double]$q/1MB,0)}catch{}}}}catch{}
$gpus=@(SC 'Win32_VideoController'|ForEach-Object{$gn=[string]$_.Name;$vr=if($gMap.ContainsKey($gn)){$gMap[$gn]}elseif($_.AdapterRAM -gt 0){[math]::Round([double]$_.AdapterRAM/1MB,0)}else{$null};[PSCustomObject]@{name=$gn;vendor=[string]$_.AdapterCompatibility;vramMb=$vr;driverVersion=[string]$_.DriverVersion;driverDate=[string]$_.DriverDate}})
$bat=SC 'Win32_Battery'|Select -First 1
$fullBuild=if($os.BuildNumber -and $null -ne $cv.UBR){"$($os.BuildNumber).$($cv.UBR)"}else{[string]$os.BuildNumber}
[PSCustomObject]@{systemManufacturer=[string]$cs.Manufacturer;systemModel=[string]$cs.Model;domainOrWorkgroup=[string]$cs.Domain;hypervisorPresent=[bool]$cs.HypervisorPresent;serial=[string]$bios.SerialNumber;uuid=[string]$csp.UUID;biosVendor=[string]$bios.Manufacturer;biosVersion=[string]$bios.SMBIOSBIOSVersion;biosReleaseDate=[string]$bios.ReleaseDate;boardManufacturer=[string]$bb.Manufacturer;boardProduct=[string]$bb.Product;boardSerial=[string]$bb.SerialNumber;cpuModel=[string]$cf.Name;cpuManufacturer=[string]$cf.Manufacturer;cpuSocket=[string]$cf.SocketDesignation;cpuCores=[int](($cpus|Measure NumberOfCores -Sum).Sum);cpuThreads=[int](($cpus|Measure NumberOfLogicalProcessors -Sum).Sum);cpuSpeedMhz=[int]$cf.CurrentClockSpeed;cpuMaxClockMhz=[int]$cf.MaxClockSpeed;ramTotalMb=[math]::Round([double]$cs.TotalPhysicalMemory/1MB,0);ramTotalGb=[math]::Round([double]$cs.TotalPhysicalMemory/1GB,2);ramAvailableGb=[math]::Round([double]$os.FreePhysicalMemory/1MB,2);ramModules=$mem;physicalDisks=$pd;disks=$disks;gpus=$gpus;battery=if($bat){[PSCustomObject]@{chargePercent=[int]$bat.EstimatedChargeRemaining;status='Present'}}else{$null};osName=[string]$os.Caption;osVersion=[string]$os.Version;osDisplayVersion=[string]$cv.DisplayVersion;osBuild=$fullBuild;osInstallDate=[string]$os.InstallDate}|ConvertTo-Json -Compress -Depth 6
\`;
  const hw = parseJsonSafe(await runPs(psHw, 25000)) || {};

  const psSw = \`
$ErrorActionPreference='SilentlyContinue';[Console]::OutputEncoding=[System.Text.Encoding]::UTF8
$items=New-Object System.Collections.Generic.List[object]
foreach($rp in @(@{P='HKLM:\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\*';L='Registry (HKLM 64-bit)'},@{P='HKLM:\\\\Software\\\\WOW6432Node\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\*';L='Registry (HKLM 32-bit)'},@{P='HKCU:\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\*';L='Registry (HKCU User)'})){
  Get-ItemProperty $rp.P|Where-Object{$_.DisplayName}|ForEach-Object{$items.Add([PSCustomObject]@{name=[string]$_.DisplayName;version=[string]$_.DisplayVersion;vendor=[string]$_.Publisher;installPath=[string]$_.InstallLocation;source=$rp.L;sourceCategory='Registry'})}
}
Get-AppxPackage|Select -First 250|ForEach-Object{$items.Add([PSCustomObject]@{name=[string]$_.Name;version=[string]$_.Version;vendor=[string]$_.Publisher;installPath=[string]$_.InstallLocation;architecture=[string]$_.Architecture;source='AppxPackage (On-Device)';sourceCategory='On-Device'})}
$qfe=@();try{$qfe=@(Get-CimInstance Win32_QuickFixEngineering -ErrorAction Stop)}catch{try{$qfe=@(Get-WmiObject Win32_QuickFixEngineering -ErrorAction Stop)}catch{}}
$qfe|Sort-Object -Property InstalledOn -Descending|Select -First 300|ForEach-Object{$items.Add([PSCustomObject]@{name='Windows Hotfix '+[string]$_.HotFixID;version=[string]$_.HotFixID;vendor='Microsoft Corporation';source='Win32_QuickFixEngineering';sourceCategory='On-Device'})}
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
  const caps = ['Manual Inventory Scan', 'Full Hardware Inventory', 'Registry + On-Device Software', 'RPM + DEB Support'];
  if (EXECUTE_JOBS && CONNECTOR_SIGNING_KEY) caps.push('Uninstall', 'Rollback');

  await postHeartbeatWithRetry({
    connectorId: CONNECTOR_ID,
    version: EXECUTE_JOBS ? '1.0.0-agent' : '1.0.0',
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
    } else if (job.jobType === 'Rollback' && job.rollbackPayload && job.rollbackPayload.packageName) {
      const pkg = job.rollbackPayload.packageName;
      console.log(\`Executing queued Rollback job \${job.id} for "\${pkg}"...\`);
      const res = await executeAgentUninstall(pkg, hostTelemetry.hostname);
      const status = res.ok ? 'Completed' : 'Failed';
      const summary = res.ok ? \`Rollback verified: \${res.summary}\` : \`Rollback failed: \${res.summary}\`;
      const signature = signJobPayload(job.id, status, completedAt, summary);
      await apiRequest(\`/api/connector/jobs/\${encodeURIComponent(job.id)}/result\`, 'POST', { status, completedAt, summary, signature });
      console.log(\`Rollback job \${job.id} -> \${status}: \${summary}\`);
      if (res.ok) refreshed = true;
    } else if (job.jobType === 'Discovery') {
      const updated = await collectTelemetry();
      await postHeartbeatWithRetry({ connectorId: CONNECTOR_ID, version: '1.0.0-agent', capabilities: caps, timestamp: new Date().toISOString(), hostTelemetry: updated });
      const summary = \`Refreshed inventory on \${updated.hostname}.\`;
      const signature = signJobPayload(job.id, 'Completed', completedAt, summary);
      await apiRequest(\`/api/connector/jobs/\${encodeURIComponent(job.id)}/result\`, 'POST', { status: 'Completed', completedAt, summary, signature });
    }
  }
  if (refreshed) {
    const updated = await collectTelemetry();
    await postHeartbeatWithRetry({ connectorId: CONNECTOR_ID, version: '1.0.0-agent', capabilities: caps, timestamp: new Date().toISOString(), hostTelemetry: updated });
  }
}

async function run() {
  await runSinglePass();
  if (WATCH_MODE) {
    let passInFlight = false;
    console.log(\`Polling for queued jobs every \${Math.round(WATCH_INTERVAL_MS / 1000)}s...\`);
    const timer = setInterval(() => {
      if (passInFlight) return;
      passInFlight = true;
      runSinglePass()
        .catch((e) => console.error('Agent pass error:', e.message))
        .finally(() => { passInFlight = false; });
    }, WATCH_INTERVAL_MS);
    const stop = () => {
      clearInterval(timer);
      process.exit(0);
    };
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
  }
}

if (!CONNECTOR_ID || !CONNECTOR_TOKEN) {
  console.error('Set PATCHPILOT_CONNECTOR_ID and PATCHPILOT_CONNECTOR_TOKEN (or pass --id=... --token=...).');
  process.exit(1);
}
run().catch((e) => { console.error('Scan error:', e.message); process.exit(1); });
`;
}
