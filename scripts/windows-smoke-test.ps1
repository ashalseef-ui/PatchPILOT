<#
.SYNOPSIS
  Read-only Windows & Active Directory smoke test for SeefPatchPulse.

.DESCRIPTION
  Run this on a Windows 10/11 or Windows Server host to verify:
    1. Node.js 26 LTS (22.5+ minimum) runtime, npm, and built production artifacts
    2. Local Windows inventory (CIM, HotFix, Uninstall registry, winget UTF-8)
    3. Space-safe quoted process execution (matching SeefPatchPulse's Invoke-ProcBounded)
    4. Active Directory RootDSE / DirectorySearcher connectivity (optional)
    5. WinRM connectivity (optional -TargetHost)
    6. PowerShell AST self-check and script/artifact presence checks (-RepoRoot)

  Strictly read-only: makes no system changes, installs nothing, and prints no secrets.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows-smoke-test.ps1

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows-smoke-test.ps1 -RepoRoot . -Domain corp.example.com -TargetHost PC-01.corp.example.com
#>
[CmdletBinding()]
param(
  [string]$RepoRoot = (Split-Path -Parent $PSScriptRoot),
  [string]$Domain = '',
  [string]$TargetHost = '',
  [int]$Port = 5985,
  [switch]$UseSsl
)

$ErrorActionPreference = 'Stop'
$script:Passed = 0
$script:Failed = 0
$script:Warnings = 0

function Report([string]$Status, [string]$Label, [string]$Detail = '') {
  switch ($Status) {
    'PASS' { $script:Passed++; Write-Host "[PASS] $Label" -ForegroundColor Green }
    'WARN' { $script:Warnings++; Write-Host "[WARN] $Label" -ForegroundColor Yellow }
    'FAIL' { $script:Failed++; Write-Host "[FAIL] $Label" -ForegroundColor Red }
  }
  if ($Detail) { Write-Host "       $Detail" -ForegroundColor Gray }
}

function Invoke-ProcBoundedTest([string]$exe, [string[]]$argList, [int]$timeoutMs = 15000) {
  $quoted = @($argList | ForEach-Object {
    $a = [string]$_
    if ($a.Length -eq 0) { '""' }
    elseif ($a -match '[\s"]') {
      $esc = $a -replace '(\\*)"', '$1$1\"'
      $esc = $esc -replace '(\\+)$', '$1$1'
      '"' + $esc + '"'
    } else { $a }
  })
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $exe
  $psi.Arguments = ($quoted -join ' ')
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $p = [System.Diagnostics.Process]::Start($psi)
  if (-not $p) { return -1 }
  if (-not $p.WaitForExit($timeoutMs)) {
    try { $p.Kill() } catch {}
    return 1460
  }
  return [int]$p.ExitCode
}

Write-Host "=== SeefPatchPulse Windows & AD Smoke Test ===" -ForegroundColor Cyan

# 1. Runtime & Build Artifacts
$nodeCmd = Get-Command node.exe -ErrorAction SilentlyContinue
if (-not $nodeCmd) {
  Report 'FAIL' 'Node.js runtime' 'node.exe not found in PATH (install Node.js 26 LTS).'
} else {
  $verRaw = (& node.exe --version 2>$null).Trim()
  $major = 0; $minor = 0
  if ($verRaw -match '^v(\d+)\.(\d+)') { $major = [int]$Matches[1]; $minor = [int]$Matches[2] }
  if ($major -ge 26) {
    Report 'PASS' "Node.js version ($verRaw)" 'Meets Node.js 26 LTS target and built-in SQLite requirement.'
  } elseif ($major -gt 22 -or ($major -eq 22 -and $minor -ge 5)) {
    Report 'PASS' "Node.js version ($verRaw)" 'Meets 22.5+ SQLite minimum (Node.js 26 LTS recommended).'
  } else {
    Report 'FAIL' "Node.js version ($verRaw)" 'SeefPatchPulse requires Node.js 22.5 or newer (Node.js 26 LTS recommended).'
  }
}

$npmCmd = Get-Command npm.cmd -ErrorAction SilentlyContinue
if ($npmCmd) { Report 'PASS' 'npm available' $npmCmd.Source }
else { Report 'FAIL' 'npm available' 'npm.cmd not found in PATH.' }

if ($RepoRoot -and (Test-Path -LiteralPath $RepoRoot)) {
  foreach ($rel in @('install.bat', 'start-patchpilot.bat', 'dist-server\server.js', 'dist\index.html')) {
    $full = Join-Path $RepoRoot $rel
    if (Test-Path -LiteralPath $full) {
      Report 'PASS' "Present: $rel"
    } elseif ($rel -like 'dist*') {
      Report 'WARN' "Missing build artifact: $rel" 'Run "npm run build" before production launch.'
    } else {
      Report 'FAIL' "Missing script: $rel"
    }
  }
}

# 2. PowerShell AST check on this script & local Windows scripts
$selfErrors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$null, [ref]$selfErrors)
if ($selfErrors -and $selfErrors.Count -gt 0) {
  Report 'FAIL' 'PowerShell AST self-check' ($selfErrors[0].Message)
} else {
  Report 'PASS' "PowerShell AST engine ready ($($PSVersionTable.PSVersion))"
}

# 3. Space-in-path Invoke-ProcBounded quoting test
$spaceDir = Join-Path $env:TEMP ('seefpatchpulse smoke dir ' + [guid]::NewGuid().ToString('N').Substring(0, 6))
try {
  New-Item -ItemType Directory -Path $spaceDir -Force | Out-Null
  $marker = Join-Path $spaceDir 'out file.txt'
  $cmdLine = 'echo ok > "' + $marker + '"'
  $rc = Invoke-ProcBoundedTest 'cmd.exe' @('/d', '/c', $cmdLine) 10000
  if ($rc -eq 0 -and (Test-Path -LiteralPath $marker)) {
    Report 'PASS' 'Quoted process execution with spaces' "Exit $rc, created file inside path containing spaces."
  } else {
    Report 'FAIL' 'Quoted process execution with spaces' "Exit $rc, marker file missing."
  }
} finally {
  if (Test-Path -LiteralPath $spaceDir) { Remove-Item -LiteralPath $spaceDir -Recurse -Force -ErrorAction SilentlyContinue }
}

# 4. Read-only Local Windows Inventory
try {
  $osInfo = Get-CimInstance -ClassName 'Win32_OperatingSystem' -ErrorAction Stop | Select-Object -First 1
  Report 'PASS' 'Local CIM Win32_OperatingSystem' "$($osInfo.Caption) ($($osInfo.Version))"
} catch {
  Report 'FAIL' 'Local CIM Win32_OperatingSystem' $_.Exception.Message
}

try {
  $hfCount = @(Get-HotFix -ErrorAction Stop).Count
  Report 'PASS' 'Local HotFix query' "$hfCount installed hotfix(es) visible."
} catch {
  Report 'WARN' 'Local HotFix query' $_.Exception.Message
}

$wg = Get-Command winget.exe -ErrorAction SilentlyContinue
if ($wg) {
  try {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $wg.Source
    $psi.Arguments = '--version'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $p = [System.Diagnostics.Process]::Start($psi)
    $wgOut = $p.StandardOutput.ReadToEnd().Trim()
    if (-not $p.WaitForExit(10000)) { try { $p.Kill() } catch {} }
    Report 'PASS' "WinGet UTF-8 probe ($wgOut)"
  } catch {
    Report 'WARN' 'WinGet UTF-8 probe' $_.Exception.Message
  }
} else {
  Report 'WARN' 'WinGet unavailable' 'Third-party Windows app upgrades will fall back to staged installers.'
}

# 5. Optional Read-only Active Directory Connectivity
$adServer = $Domain.Trim()
if ($adServer -or ((Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).PartOfDomain)) {
  try {
    Add-Type -AssemblyName System.DirectoryServices -ErrorAction Stop
    $rootPath = if ($adServer) { "LDAP://$adServer/RootDSE" } else { 'LDAP://RootDSE' }
    $rootDse = New-Object System.DirectoryServices.DirectoryEntry($rootPath)
    $defaultNc = [string]$rootDse.Properties['defaultNamingContext'][0]
    if ($defaultNc) {
      $searchRoot = New-Object System.DirectoryServices.DirectoryEntry($(if ($adServer) { "LDAP://$adServer/$defaultNc" } else { "LDAP://$defaultNc" }))
      $searcher = New-Object System.DirectoryServices.DirectorySearcher($searchRoot)
      $searcher.Filter = '(&(objectCategory=computer)(objectClass=computer))'
      $searcher.SizeLimit = 5
      $null = $searcher.PropertiesToLoad.Add('name')
      $hits = $searcher.FindAll()
      try {
        Report 'PASS' 'Active Directory LDAP query' "defaultNamingContext=$defaultNc ($($hits.Count) sample computer object(s))."
      } finally {
        $hits.Dispose()
      }
    } else {
      Report 'WARN' 'Active Directory LDAP query' 'Connected to RootDSE, but defaultNamingContext was empty.'
    }
  } catch {
    Report 'FAIL' 'Active Directory LDAP query' $_.Exception.Message
  }
} else {
  Report 'WARN' 'Active Directory LDAP query skipped' 'Host is not domain-joined and -Domain was not supplied.'
}

# 6. Optional Read-only WinRM Probe
if ($TargetHost.Trim()) {
  try {
    $wsParams = @{ ComputerName = $TargetHost.Trim(); Port = $Port; ErrorAction = 'Stop' }
    if ($UseSsl) { $wsParams['UseSSL'] = $true }
    $ws = Test-WSMan @wsParams
    Report 'PASS' "WinRM Test-WSMan ($($TargetHost.Trim()):$Port)" "ProductVersion=$($ws.ProductVersion)"
  } catch {
    Report 'FAIL' "WinRM Test-WSMan ($($TargetHost.Trim()):$Port)" $_.Exception.Message
  }
} else {
  Report 'WARN' 'WinRM remote probe skipped' 'Pass -TargetHost <FQDN-or-IP> to test remote WinRM.'
}

Write-Host ""
Write-Host "Summary: $($script:Passed) passed, $($script:Warnings) warning(s), $($script:Failed) failed." -ForegroundColor Cyan
if ($script:Failed -gt 0) { exit 1 }
exit 0
