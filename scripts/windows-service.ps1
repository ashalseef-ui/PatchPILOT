<#
.SYNOPSIS
  Installs, manages, or removes the native SeefPatchPulse Windows Service.

.DESCRIPTION
  Compiles a lightweight, zero-dependency .NET Windows Service wrapper
  (dist-service\SeefPatchPulseService.exe) using the built-in Windows .NET
  Framework compiler (csc.exe), registers SeefPatchPulse with Windows SCM
  (auto-start at boot + auto-restart on crash), opens the configured firewall
  port, and starts the service so administrators can open SeefPatchPulse from
  any browser on the network.

  Falls back to a SYSTEM-level On-Startup Scheduled Task if csc.exe is absent.
  Never deletes the data\ database or backups on uninstall.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows-service.ps1 -Action install

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows-service.ps1 -Action status
#>
[CmdletBinding()]
param(
  [ValidateSet('install', 'uninstall', 'start', 'stop', 'restart', 'status')]
  [string]$Action = 'install',
  [string]$ServiceName = 'SeefPatchPulse',
  [string]$DisplayName = 'SeefPatchPulse Patch & Governance Server',
  [string]$InstallDir = (Split-Path -Parent $PSScriptRoot),
  [int]$Port = 3000
)

$ErrorActionPreference = 'Stop'

function Assert-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = New-Object Security.Principal.WindowsPrincipal($id)
  if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Administrator privileges are required to manage the SeefPatchPulse Windows Service.'
  }
}

function Find-CscCompiler {
  $candidates = @(
    (Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
    (Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
  )
  foreach ($c in $candidates) {
    if (Test-Path -LiteralPath $c) { return $c }
  }
  return $null
}

function Ensure-FirewallRule([int]$ListenPort) {
  $ruleName = "SeefPatchPulse Web Console (TCP $ListenPort)"
  & netsh.exe advfirewall firewall delete rule name="PatchPilot Web Console (TCP $ListenPort)" 2>$null | Out-Null
  & netsh.exe advfirewall firewall delete rule name="$ruleName" 2>$null | Out-Null
  & netsh.exe advfirewall firewall add rule name="$ruleName" dir=in action=allow protocol=TCP localport=$ListenPort | Out-Null
  if ($LASTEXITCODE -eq 0) {
    Write-Host "[OK] Windows Firewall rule enabled for TCP $ListenPort." -ForegroundColor Green
  } else {
    Write-Warning "Could not update Windows Firewall rule for TCP $ListenPort automatically."
  }
}

function Get-PrimaryLanIp {
  try {
    $ip = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
      Where-Object {
        $_.IPAddress -notlike '127.*' -and
        $_.IPAddress -notlike '169.254.*' -and
        $_.PrefixOrigin -ne 'WellKnown'
      } |
      Sort-Object InterfaceMetric |
      Select-Object -First 1 -ExpandProperty IPAddress
    return $ip
  } catch {
    return $null
  }
}

function Build-ServiceWrapper([string]$CscPath, [string]$OutExe) {
  $outDir = Split-Path -Parent $OutExe
  New-Item -ItemType Directory -Path $outDir -Force | Out-Null
  $csPath = Join-Path $outDir 'SeefPatchPulseService.cs'

  $csCode = @'
using System;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using System.Text;
using System.Threading;

namespace SeefPatchPulse.HostService
{
    public sealed class ControlPlaneService : ServiceBase
    {
        private readonly string _installDir;
        private readonly string _nodeExe;
        private readonly string _serverEntry;
        private readonly string _port;
        private readonly string _logDir;
        private readonly object _logLock = new object();
        private Process _child;
        private volatile bool _stopping;
        private string _logFile;

        public ControlPlaneService(string serviceName, string installDir, string nodeExe, string serverEntry, string port)
        {
            ServiceName = string.IsNullOrWhiteSpace(serviceName) ? "SeefPatchPulse" : serviceName;
            CanStop = true;
            CanShutdown = true;
            AutoLog = true;
            _installDir = installDir;
            _nodeExe = nodeExe;
            _serverEntry = serverEntry;
            _port = port;
            _logDir = Path.Combine(_installDir, "data", "logs");
            _logFile = Path.Combine(_logDir, "service.log");
        }

        private void WriteLog(string line)
        {
            try
            {
                lock (_logLock)
                {
                    Directory.CreateDirectory(_logDir);
                    if (File.Exists(_logFile) && new FileInfo(_logFile).Length > 10 * 1024 * 1024)
                    {
                        string backup = _logFile + ".1";
                        if (File.Exists(backup)) File.Delete(backup);
                        File.Move(_logFile, backup);
                    }
                    File.AppendAllText(_logFile, "[" + DateTime.UtcNow.ToString("o") + "] " + line + Environment.NewLine, Encoding.UTF8);
                }
            }
            catch { }
        }

        private static string UnquoteEnvValue(string rawVal)
        {
            string val = rawVal.Trim();
            if (val.Length >= 2 && ((val.StartsWith("\"") && val.EndsWith("\"")) || (val.StartsWith("'") && val.EndsWith("'"))))
            {
                return val.Substring(1, val.Length - 2).Trim();
            }
            int hashIdx = val.IndexOf('#');
            if (hashIdx >= 0)
            {
                val = val.Substring(0, hashIdx).Trim();
            }
            return val;
        }

        private bool HasEnvSecretsFile()
        {
            try
            {
                string envPath = Path.Combine(_installDir, ".env");
                if (!File.Exists(envPath)) return false;
                string[] lines = File.ReadAllLines(envPath);
                bool hasSession = false, hasConn = false, hasVault = false;
                foreach (string raw in lines)
                {
                    string line = raw.Trim();
                    if (line.StartsWith("#") || !line.Contains("=")) continue;
                    int eq = line.IndexOf('=');
                    string k = line.Substring(0, eq).Trim();
                    string v = UnquoteEnvValue(line.Substring(eq + 1));
                    if (k == "PATCHPILOT_SESSION_SECRET" && v.Length >= 32) hasSession = true;
                    if (k == "PATCHPILOT_CONNECTOR_SECRET" && v.Length >= 32) hasConn = true;
                    if (k == "PATCHPILOT_VAULT_KEY" && v.Length >= 32) hasVault = true;
                }
                return hasSession && hasConn && hasVault;
            }
            catch { return false; }
        }

        protected override void OnStart(string[] args)
        {
            _stopping = false;
            WriteLog("Starting SeefPatchPulse control plane service...");

            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = _nodeExe;
            psi.Arguments = "\"" + _serverEntry + "\"";
            psi.WorkingDirectory = _installDir;
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.EnvironmentVariables["NODE_ENV"] = "production";
            psi.EnvironmentVariables["PORT"] = _port;
            if (!HasEnvSecretsFile() && string.IsNullOrEmpty(psi.EnvironmentVariables["PATCHPILOT_ALLOW_DISK_KEYS"]))
            {
                psi.EnvironmentVariables["PATCHPILOT_ALLOW_DISK_KEYS"] = "true";
            }

            _child = new Process();
            _child.StartInfo = psi;
            _child.EnableRaisingEvents = true;
            _child.OutputDataReceived += delegate(object s, DataReceivedEventArgs e)
            {
                if (!string.IsNullOrEmpty(e.Data)) WriteLog(e.Data);
            };
            _child.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e)
            {
                if (!string.IsNullOrEmpty(e.Data)) WriteLog("[ERR] " + e.Data);
            };
            _child.Exited += delegate(object s, EventArgs e)
            {
                if (!_stopping)
                {
                    int code = 1;
                    try { code = _child.ExitCode; } catch { }
                    WriteLog("Node process exited unexpectedly with code " + code + ". Requesting SCM restart.");
                    ExitCode = code != 0 ? code : 1;
                    Stop();
                }
            };

            _child.Start();
            _child.BeginOutputReadLine();
            _child.BeginErrorReadLine();
            WriteLog("SeefPatchPulse started (PID " + _child.Id + ") on port " + _port + ".");
        }

        protected override void OnStop()
        {
            StopChildProcess("Service stop requested");
        }

        protected override void OnShutdown()
        {
            StopChildProcess("System shutdown requested");
        }

        private void StopChildProcess(string reason)
        {
            _stopping = true;
            WriteLog(reason + "; stopping Node.js process...");
            try
            {
                if (_child != null && !_child.HasExited)
                {
                    ProcessStartInfo tk = new ProcessStartInfo();
                    tk.FileName = "taskkill.exe";
                    tk.Arguments = "/PID " + _child.Id + " /T /F";
                    tk.UseShellExecute = false;
                    tk.CreateNoWindow = true;
                    Process p = Process.Start(tk);
                    if (p != null) p.WaitForExit(8000);
                    if (!_child.HasExited) _child.WaitForExit(3000);
                }
            }
            catch (Exception ex)
            {
                WriteLog("Error stopping child process: " + ex.Message);
            }
            WriteLog("SeefPatchPulse service stopped cleanly.");
        }
    }

    internal static class Program
    {
        private static int Main(string[] args)
        {
            string installDir = args.Length > 0 ? args[0] : AppDomain.CurrentDomain.BaseDirectory;
            string nodeExe = args.Length > 1 ? args[1] : "node.exe";
            string serverEntry = args.Length > 2 ? args[2] : Path.Combine(installDir, "dist-server", "server.js");
            string port = args.Length > 3 ? args[3] : "3000";
            string serviceName = args.Length > 4 ? args[4] : "SeefPatchPulse";

            ServiceBase.Run(new ServiceBase[] {
                new ControlPlaneService(serviceName, installDir, nodeExe, serverEntry, port)
            });
            return 0;
        }
    }
}
'@

  Set-Content -LiteralPath $csPath -Value $csCode -Encoding UTF8
  & $CscPath /nologo /target:exe /optimize+ /out:"$OutExe" /r:System.ServiceProcess.dll "$csPath" | Out-Null
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $OutExe)) {
    throw "Failed to compile native Windows Service wrapper with $CscPath."
  }
  Remove-Item -LiteralPath $csPath -Force -ErrorAction SilentlyContinue
}

function Stop-And-Remove-Service([string]$Name) {
  $existing = Get-Service -Name $Name -ErrorAction SilentlyContinue
  if ($existing) {
    if ($existing.Status -ne 'Stopped') {
      Write-Host "[*] Stopping service $Name..." -ForegroundColor Cyan
      Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
      $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }
    Write-Host "[*] Removing Windows Service registration..." -ForegroundColor Cyan
    & sc.exe delete "$Name" | Out-Null
    Start-Sleep -Milliseconds 750
  }
  & schtasks.exe /Delete /TN "$Name Server" /F 2>$null | Out-Null
}

function Show-ServiceStatus([string]$Name, [int]$ListenPort) {
  $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
  if ($svc) {
    Write-Host "Service '$Name': $($svc.Status) (StartType: $($svc.StartType))" -ForegroundColor Cyan
  } else {
    $taskCheck = & schtasks.exe /Query /TN "$Name Server" 2>$null
    if ($LASTEXITCODE -eq 0) {
      Write-Host "Scheduled Task '$Name Server': Installed (boot startup)." -ForegroundColor Cyan
    } else {
      Write-Host "Service '$Name': Not installed." -ForegroundColor Yellow
      return
    }
  }
  $lanIp = Get-PrimaryLanIp
  Write-Host "Local URL:   http://localhost:$ListenPort" -ForegroundColor Gray
  if ($lanIp) {
    Write-Host "Network URL: http://$($lanIp):$ListenPort" -ForegroundColor Gray
  }
  Write-Host "Host URL:    http://$($env:COMPUTERNAME):$ListenPort" -ForegroundColor Gray
}

switch ($Action) {
  'status' {
    Show-ServiceStatus -Name $ServiceName -ListenPort $Port
    exit 0
  }
  'start' {
    Assert-Admin
    Start-Service -Name $ServiceName
    Write-Host "[OK] Service '$ServiceName' started." -ForegroundColor Green
    Show-ServiceStatus -Name $ServiceName -ListenPort $Port
    exit 0
  }
  'stop' {
    Assert-Admin
    Stop-Service -Name $ServiceName -Force
    Write-Host "[OK] Service '$ServiceName' stopped." -ForegroundColor Green
    exit 0
  }
  'restart' {
    Assert-Admin
    Restart-Service -Name $ServiceName -Force
    Write-Host "[OK] Service '$ServiceName' restarted." -ForegroundColor Green
    Show-ServiceStatus -Name $ServiceName -ListenPort $Port
    exit 0
  }
  'uninstall' {
    Assert-Admin
    Stop-And-Remove-Service -Name $ServiceName
    Write-Host "[OK] Windows Service '$ServiceName' removed (database and backups in data\ preserved)." -ForegroundColor Green
    exit 0
  }
  'install' {
    Assert-Admin
    $resolvedDir = (Resolve-Path -LiteralPath $InstallDir).Path.TrimEnd('\')
    $nodeCmd = Get-Command node.exe -ErrorAction SilentlyContinue
    if (-not $nodeCmd) {
      throw 'node.exe was not found in PATH. Run install.bat first to install Node.js 26 LTS.'
    }
    $nodeExe = $nodeCmd.Source
    $serverEntry = Join-Path $resolvedDir 'dist-server\server.js'
    $indexHtml = Join-Path $resolvedDir 'dist\index.html'
    if (-not (Test-Path -LiteralPath $serverEntry) -or -not (Test-Path -LiteralPath $indexHtml)) {
      Write-Host '[*] Production artifacts missing — running npm run build...' -ForegroundColor Cyan
      Push-Location $resolvedDir
      try {
        & npm.cmd run build
        if ($LASTEXITCODE -ne 0) { throw 'npm run build failed.' }
      } finally {
        Pop-Location
      }
    }

    if (-not $PSBoundParameters.ContainsKey('Port')) {
      $envFile = Join-Path $resolvedDir '.env'
      if (Test-Path -LiteralPath $envFile) {
        foreach ($rawLine in Get-Content -LiteralPath $envFile -ErrorAction SilentlyContinue) {
          $trimLine = $rawLine.Trim()
          if ($trimLine -match '^PORT\s*=\s*"?''?(\d{1,5})"?''?') {
            $parsedPort = [int]$Matches[1]
            if ($parsedPort -ge 1 -and $parsedPort -le 65535) { $Port = $parsedPort }
          }
        }
      }
    }

    Stop-And-Remove-Service -Name $ServiceName
    Ensure-FirewallRule -ListenPort $Port

    $csc = Find-CscCompiler
    if ($csc) {
      $serviceExe = Join-Path $resolvedDir 'dist-service\SeefPatchPulseService.exe'
      Write-Host "[*] Compiling native Windows Service host..." -ForegroundColor Cyan
      Build-ServiceWrapper -CscPath $csc -OutExe $serviceExe

      $binPath = "`"$serviceExe`" `"$resolvedDir`" `"$nodeExe`" `"$serverEntry`" `"$Port`" `"$ServiceName`""
      & sc.exe create "$ServiceName" binPath= "$binPath" start= auto DisplayName= "$DisplayName" | Out-Null
      if ($LASTEXITCODE -ne 0) {
        throw "sc.exe create failed for '$ServiceName'."
      }
      & sc.exe description "$ServiceName" "SeefPatchPulse Enterprise Patch Management, Inventory & Governance Control Plane." | Out-Null
      & sc.exe failure "$ServiceName" reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null

      Write-Host "[*] Starting Windows Service '$ServiceName'..." -ForegroundColor Cyan
      Start-Service -Name $ServiceName
      Start-Sleep -Milliseconds 1200
      $svc = Get-Service -Name $ServiceName
      if ($svc.Status -ne 'Running') {
        throw "Service '$ServiceName' did not reach Running state (status: $($svc.Status)). Check data\logs\service.log."
      }
      Write-Host "[OK] SeefPatchPulse is now running as an automatic Windows Service!" -ForegroundColor Green
    } else {
      Write-Warning '.NET Framework compiler (csc.exe) not found; registering SYSTEM On-Startup Scheduled Task instead.'
      $taskDir = Join-Path $resolvedDir 'dist-service'
      New-Item -ItemType Directory -Path $taskDir -Force | Out-Null
      $taskRunner = Join-Path $taskDir 'start-task.cmd'
      @(
        '@echo off',
        "cd /d `"$resolvedDir`"",
        'set NODE_ENV=production',
        "set PORT=$Port",
        'set PATCHPILOT_ALLOW_DISK_KEYS=true',
        "`"$nodeExe`" `"$serverEntry`""
      ) | Set-Content -LiteralPath $taskRunner -Encoding ASCII
      $cmd = "`"$taskRunner`""
      & schtasks.exe /Create /F /SC ONSTART /RU SYSTEM /RL HIGHEST /TN "$ServiceName Server" /TR $cmd | Out-Null
      if ($LASTEXITCODE -ne 0) {
        throw 'Failed to create startup Scheduled Task fallback.'
      }
      & schtasks.exe /Run /TN "$ServiceName Server" | Out-Null
      Write-Host "[OK] Registered and started '$ServiceName Server' Scheduled Task." -ForegroundColor Green
    }

    Show-ServiceStatus -Name $ServiceName -ListenPort $Port
    Write-Host "Service Log: $(Join-Path $resolvedDir 'data\logs\service.log')" -ForegroundColor Gray
  }
}
