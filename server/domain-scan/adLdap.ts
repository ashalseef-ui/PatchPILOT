import { spawn } from 'node:child_process';
import os from 'node:os';
import type { DomainContextInfo } from '../../shared/types/index.ts';
import {
  cleanStr,
  ensureArray,
  parseJsonSafe,
  runPowerShellPlain,
  safeExecFile,
} from '../inventory/helpers.ts';
import { parseLdifComputerEntries, type RawAdComputer } from './adParser.ts';
import { suggestLocalCidrs } from './ipv4.ts';

const DOMAIN_REGEX =
  /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

export interface EphemeralAdAuth {
  username?: string;
  password?: string;
  domain?: string;
  port?: number;
  useTls?: boolean;
  credentialRefId?: string;
  credentialName?: string;
  onAuthOutcome?: (outcome: { verified: boolean; detail: string }) => void;
}

function escapePsSingleQuoted(value: string): string {
  return value.replace(/[\u2018\u2019\u201A\u201B]/g, "'").replace(/'/g, "''");
}

function isLdapAuthFailure(message: string | null | undefined): boolean {
  const m = (message || '').trim();
  if (!m) return false;
  return /invalid credentials|logon failure|access is denied|unauthorized|bad user|incorrect password|wrong password|data 52e|data 525|data 530|data 531|data 532|data 533|data 701|data 773|data 775|0x80070005|0x8007052e|0x8009030e|0x80090311|\bldap\s*49\b|\(49\)/i.test(
    m
  );
}

export async function detectLocalDomainContext(): Promise<DomainContextInfo> {
  const platform = os.platform();
  const hostname = os.hostname();
  const suggestedCidrs = suggestLocalCidrs();
  let domainOrWorkgroup = process.env.USERDNSDOMAIN || process.env.USERDOMAIN || 'WORKGROUP';
  let isDomainJoined = false;
  let adAvailable = false;

  if (platform === 'win32') {
    const psScript = `
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.DirectoryServices -ErrorAction SilentlyContinue
$cs = Get-CimInstance Win32_ComputerSystem
if (-not $cs) { $cs = Get-WmiObject Win32_ComputerSystem }
$adDomain = $null
$adReady = $false
try {
  $domObj = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
  if ($domObj -and $domObj.Name) {
    $adDomain = [string]$domObj.Name
    $adReady = $true
  }
} catch {}
if (-not $adDomain) {
  try {
    $rootDse = New-Object System.DirectoryServices.DirectoryEntry("LDAP://RootDSE")
    $nc = [string]$rootDse.Properties["defaultNamingContext"][0]
    if ($nc) {
      $adDomain = ($nc -split ',' | Where-Object { $_ -like 'DC=*' } | ForEach-Object { $_.Substring(3) }) -join '.'
      $adReady = $true
    }
  } catch {}
}
[PSCustomObject]@{
  domain = if ($cs) { [string]$cs.Domain } else { $null }
  workgroup = if ($cs) { [string]$cs.Workgroup } else { $null }
  partOfDomain = if ($cs) { [bool]$cs.PartOfDomain } else { $false }
  adDomain = $adDomain
  adReady = [bool]$adReady
  userDnsDomain = $env:USERDNSDOMAIN
} | ConvertTo-Json -Compress
`.trim();
    let res = await runPowerShellPlain('powershell.exe', psScript, 12000);
    if (!parseJsonSafe(res.stdout)) {
      const pwshRes = await runPowerShellPlain('pwsh.exe', psScript, 12000);
      if (parseJsonSafe(pwshRes.stdout)) res = pwshRes;
    }
    const parsed = parseJsonSafe<{
      domain?: string;
      workgroup?: string;
      partOfDomain?: boolean;
      adDomain?: string;
      adReady?: boolean;
      userDnsDomain?: string;
    }>(res.stdout);
    if (parsed) {
      isDomainJoined = Boolean(parsed.partOfDomain || parsed.adReady);
      adAvailable = Boolean(parsed.adReady || parsed.partOfDomain);
      domainOrWorkgroup =
        cleanStr(parsed.adDomain) ||
        cleanStr(parsed.userDnsDomain) ||
        cleanStr(parsed.domain) ||
        cleanStr(parsed.workgroup) ||
        domainOrWorkgroup;
    } else if (process.env.USERDNSDOMAIN) {
      isDomainJoined = true;
      adAvailable = true;
      domainOrWorkgroup = process.env.USERDNSDOMAIN;
    } else {
      const nl = await safeExecFile('nltest.exe', ['/dsgetdc:'], 5000);
      const dcMatch =
        nl.stdout.match(/Dom Name:\s*(\S+)/i) || nl.stdout.match(/DC:\s*\\\\\S+\.(\S+)/i);
      if (nl.ok && dcMatch?.[1]) {
        isDomainJoined = true;
        adAvailable = true;
        domainOrWorkgroup = dcMatch[1];
      }
    }
  } else {
    const res = await safeExecFile('hostname', ['-d'], 2500);
    const dnsDomain = cleanStr(res.stdout);
    if (res.ok && dnsDomain && dnsDomain !== '(none)') {
      domainOrWorkgroup = dnsDomain;
    } else if (process.env.USERDNSDOMAIN) {
      domainOrWorkgroup = process.env.USERDNSDOMAIN;
    } else {
      domainOrWorkgroup = 'Local Network (Not AD-Joined)';
    }
  }

  return {
    platform,
    hostname,
    domainOrWorkgroup,
    isDomainJoined,
    adAvailable,
    suggestedCidrs,
    detectedAt: new Date().toISOString(),
  };
}

function runLdapSearchWithStdin(
  args: string[],
  password: string,
  timeoutMs = 15_000
): Promise<{ ok: boolean; stdout: string; stderr: string; enoent?: boolean }> {
  return new Promise((resolve) => {
    let settled = false;
    let stdout = '';
    let stderr = '';
    const MAX_BYTES = 16 * 1024 * 1024;
    const finish = (res: { ok: boolean; stdout: string; stderr: string; enoent?: boolean }) => {
      if (settled) return;
      settled = true;
      resolve(res);
    };

    let child;
    try {
      child = spawn('ldapsearch', args, {
        shell: false,
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      finish({ ok: false, stdout: '', stderr: String(err), enoent: code === 'ENOENT' });
      return;
    }

    const timer = setTimeout(() => {
      child.kill('SIGTERM');
      finish({ ok: false, stdout, stderr: stderr || 'ldapsearch timed out.' });
    }, timeoutMs);

    child.stdout?.on('data', (chunk: Buffer) => {
      if (stdout.length < MAX_BYTES) stdout += chunk.toString('utf8');
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderr.length < 65536) stderr += chunk.toString('utf8');
    });
    child.on('error', (err: NodeJS.ErrnoException) => {
      clearTimeout(timer);
      finish({ ok: false, stdout, stderr: err.message, enoent: err.code === 'ENOENT' });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      finish({ ok: code === 0, stdout, stderr });
    });

    try {
      child.stdin?.end(password);
    } catch {
      // ignore closed stdin
    }
  });
}

export async function queryActiveDirectoryComputers(
  domain: string | undefined,
  ouFilter: string | undefined,
  maxHosts: number, // 0 = unlimited (entire AD domain)
  includeDisabled: boolean,
  ephemeralAuth?: EphemeralAdAuth
): Promise<{ computers: RawAdComputer[]; domainName: string | null; warnings: string[] }> {
  const warnings: string[] = [];

  const effectiveDomainInput = cleanStr(domain) || cleanStr(ephemeralAuth?.domain) || undefined;
  let safeDomain = '';
  if (effectiveDomainInput) {
    if (!DOMAIN_REGEX.test(effectiveDomainInput)) {
      throw new Error('Invalid domain name. Use a DNS domain such as corp.example.com.');
    }
    safeDomain = effectiveDomainInput;
  }

  let safeOu = '';
  if (ouFilter && ouFilter.trim()) {
    const o = ouFilter.trim();
    if (/[\0\r\n]/.test(o)) {
      throw new Error('OU filter cannot contain control characters or line breaks.');
    }
    safeOu = o;
  }

  const ldapFilter = includeDisabled
    ? '(&(objectCategory=computer)(objectClass=computer))'
    : '(&(objectCategory=computer)(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))';

  const ldapPort =
    typeof ephemeralAuth?.port === 'number' &&
    Number.isInteger(ephemeralAuth.port) &&
    ephemeralAuth.port >= 1 &&
    ephemeralAuth.port <= 65535
      ? ephemeralAuth.port
      : 0;
  const useTls = Boolean(ephemeralAuth?.useTls || ldapPort === 636);

  if (os.platform() !== 'win32') {
    const hasBindCreds = Boolean(ephemeralAuth?.username?.trim() && ephemeralAuth?.password);
    if (hasBindCreds && safeDomain) {
      const rawBindUser = ephemeralAuth!.username!.trim();
      if (/[\0\r\n]/.test(rawBindUser) || rawBindUser.startsWith('-')) {
        ephemeralAuth?.onAuthOutcome?.({
          verified: false,
          detail: 'Rejected invalid LDAP bind username format.',
        });
        throw new Error('Invalid LDAP bind username format.');
      }
      const bindUser = !/[\\@=]/.test(rawBindUser)
        ? ephemeralAuth?.domain && !ephemeralAuth.domain.includes('.')
          ? `${ephemeralAuth.domain.trim()}\\${rawBindUser}`
          : `${rawBindUser}@${safeDomain}`
        : rawBindUser;
      const defaultNc = safeDomain
        .split('.')
        .filter(Boolean)
        .map((dc) => `DC=${dc}`)
        .join(',');
      const baseDn =
        safeOu && safeOu.toUpperCase().includes('DC=')
          ? safeOu
          : safeOu
            ? `${safeOu},${defaultNc}`
            : defaultNc;
      const scheme = useTls ? 'ldaps' : 'ldap';
      const effPort = ldapPort || (useTls ? 636 : 389);
      const uri = `${scheme}://${safeDomain}:${effPort}`;
      const args = [
        '-x',
        '-LLL',
        '-o',
        'nettimeout=8',
        '-H',
        uri,
        '-D',
        bindUser,
        '-y',
        '/dev/stdin',
        '-b',
        baseDn,
      ];
      if (maxHosts > 0) {
        args.push('-z', String(Math.floor(maxHosts)));
      }
      args.push(
        ldapFilter,
        'name',
        'dNSHostName',
        'operatingSystem',
        'operatingSystemVersion',
        'operatingSystemServicePack',
        'distinguishedName',
        'lastLogonTimestamp',
        'whenChanged',
        'description',
        'location',
        'department',
        'company',
        'managedBy',
        'memberOf',
        'userAccountControl'
      );

      const ldapRes = await runLdapSearchWithStdin(args, ephemeralAuth!.password!, 25_000);
      if (ldapRes.ok) {
        const computers = parseLdifComputerEntries(ldapRes.stdout, maxHosts);
        ephemeralAuth?.onAuthOutcome?.({
          verified: true,
          detail: `AD LDAP bind succeeded against ${safeDomain}:${effPort} (${computers.length} computer object(s))`,
        });
        if (computers.length === 0) {
          warnings.push(
            `LDAP query succeeded against ${safeDomain}:${effPort}, but returned 0 computer objects${safeOu ? ` under "${safeOu}"` : ''}.`
          );
        }
        return { computers, domainName: safeDomain, warnings };
      }

      if (ldapRes.enoent) {
        const credNote = ephemeralAuth?.credentialName
          ? `Vaulted credential "${ephemeralAuth.credentialName}" decrypted successfully, but `
          : '';
        warnings.push(
          `${credNote}Active Directory LDAP queries from ${os.platform()} require either the OpenLDAP "ldapsearch" CLI utility or running SeefPatchPulse / an on-prem Windows connector on a domain-joined Windows host.`
        );
        return { computers: [], domainName: safeDomain || null, warnings };
      }

      const cleanErr = (ldapRes.stderr || 'LDAP bind failed').replace(/[\r\n]+/g, ' ').trim().slice(0, 220);
      if (isLdapAuthFailure(cleanErr)) {
        ephemeralAuth?.onAuthOutcome?.({
          verified: false,
          detail: `AD LDAP bind failed (${safeDomain}:${effPort}): ${cleanErr}`,
        });
      }
      warnings.push(`AD LDAP query failed for ${safeDomain}:${effPort}: ${cleanErr}`);
      return { computers: [], domainName: safeDomain || null, warnings };
    }

    warnings.push(
      'Active Directory LDAP discovery requires running SeefPatchPulse on a domain-joined Windows host (or providing a vaulted AD / LDAP Bind credential with OpenLDAP ldapsearch installed). Use the CIDR Scan tab to probe reachable IPv4 addresses.'
    );
    return { computers: [], domainName: safeDomain || null, warnings };
  }

  // SizeLimit = 0 in System.DirectoryServices.DirectorySearcher means NO cap (returns all paged results).
  const sizeLimit = maxHosts > 0 ? Math.floor(maxHosts) : 0;

  const stdinCredsPayload =
    ephemeralAuth?.username && ephemeralAuth?.password
      ? JSON.stringify({
          username: ephemeralAuth.username,
          password: ephemeralAuth.password,
        })
      : JSON.stringify({});

  const psScript = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.DirectoryServices -ErrorAction SilentlyContinue
$domainInput = '${escapePsSingleQuoted(safeDomain)}'
$ouInput = '${escapePsSingleQuoted(safeOu)}'
$limit = ${sizeLimit}
$ldapFilter = '${escapePsSingleQuoted(ldapFilter)}'
$ldapPort = ${ldapPort}
$useTls = ${useTls ? '$true' : '$false'}
$bindUser = $null
$bindPass = $null
try {
  $stdinLine = [Console]::In.ReadLine()
  if (-not [string]::IsNullOrWhiteSpace($stdinLine)) {
    $credJson = $stdinLine | ConvertFrom-Json
    $bindUser = [string]$credJson.username
    $bindPass = [string]$credJson.password
  }
} catch {}
$hasCreds = (-not [string]::IsNullOrWhiteSpace($bindUser)) -and (-not [string]::IsNullOrEmpty($bindPass))

function Format-LdapPath([string]$server, [string]$suffix) {
  $authority = $server
  if ($authority -and $ldapPort -gt 0) {
    $authority = "$($authority):$($ldapPort)"
  }
  if ($authority) {
    return "LDAP://$authority/$suffix"
  }
  return "LDAP://$suffix"
}

function New-AdEntry([string]$path) {
  if ($hasCreds) {
    $authFlags = [System.DirectoryServices.AuthenticationTypes]::Secure
    if ($useTls) {
      $authFlags = $authFlags -bor [System.DirectoryServices.AuthenticationTypes]::SecureSocketsLayer
    }
    return New-Object System.DirectoryServices.DirectoryEntry($path, $bindUser, $bindPass, $authFlags)
  }
  if ($useTls) {
    return New-Object System.DirectoryServices.DirectoryEntry($path, $null, $null, [System.DirectoryServices.AuthenticationTypes]::SecureSocketsLayer)
  }
  return New-Object System.DirectoryServices.DirectoryEntry($path)
}

$resolvedDomain = $domainInput
$items = New-Object System.Collections.Generic.List[object]
$lastError = $null

try {
  $targetServer = $domainInput
  if (-not $targetServer) {
    try {
      $domObj = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
      if ($domObj -and $domObj.Name) { $resolvedDomain = [string]$domObj.Name }
    } catch {}
  }

  $rootDsePath = Format-LdapPath $targetServer "RootDSE"
  $rootDse = $null
  $defaultNc = $null
  try {
    $rootDse = New-AdEntry $rootDsePath
    $defaultNc = [string]$rootDse.Properties["defaultNamingContext"][0]
  } catch {
    $lastError = $_.Exception.Message
    if (-not $targetServer) {
      try {
        $domObj = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
        $dc = $domObj.FindDomainController()
        if ($dc -and $dc.Name) {
          $targetServer = [string]$dc.Name
          $resolvedDomain = [string]$domObj.Name
          $rootDse = New-AdEntry (Format-LdapPath $targetServer "RootDSE")
          $defaultNc = [string]$rootDse.Properties["defaultNamingContext"][0]
          $lastError = $null
        }
      } catch {
        $lastError = $_.Exception.Message
      }
    }
  }

  if (-not $defaultNc -and $targetServer -and $targetServer.Contains('.')) {
    $defaultNc = ($targetServer.Split('.') | Where-Object { $_ } | ForEach-Object { "DC=$_" }) -join ','
  }
  if (-not $defaultNc) {
    if ($lastError) { throw $lastError }
    throw "Unable to resolve Active Directory defaultNamingContext. Confirm this host is domain-joined or specify a Custom domain."
  }
  if (-not $resolvedDomain) {
    $resolvedDomain = ($defaultNc -split ',' | Where-Object { $_ -like 'DC=*' } | ForEach-Object { $_.Substring(3) }) -join '.'
  }

  $baseDn = if ($ouInput -and $ouInput.ToUpper().Contains("DC=")) { $ouInput } elseif ($ouInput) { "$ouInput,$defaultNc" } else { $defaultNc }
  $searchPath = Format-LdapPath $targetServer $baseDn
  $searchRoot = New-AdEntry $searchPath

  $searcher = New-Object System.DirectoryServices.DirectorySearcher($searchRoot)
  $searcher.Filter = $ldapFilter
  $searcher.PageSize = 1000
  $searcher.SizeLimit = $limit
  $searcher.SearchScope = [System.DirectoryServices.SearchScope]::Subtree
  foreach ($prop in @("name","dNSHostName","operatingSystem","operatingSystemVersion","operatingSystemServicePack","distinguishedName","lastLogonTimestamp","whenChanged","description","location","department","company","managedBy","memberOf","userAccountControl")) {
    $null = $searcher.PropertiesToLoad.Add($prop)
  }

  $results = $searcher.FindAll()
  try {
    foreach ($res in $results) {
      $p = $res.Properties
      $lastLogonIso = $null
      if ($p["lastlogontimestamp"] -and $p["lastlogontimestamp"].Count -gt 0) {
        try {
          $ft = [int64]$p["lastlogontimestamp"][0]
          if ($ft -gt 0) { $lastLogonIso = [DateTime]::FromFileTimeUtc($ft).ToString("yyyy-MM-dd") }
        } catch {}
      }
      $uac = 0
      if ($p["useraccountcontrol"] -and $p["useraccountcontrol"].Count -gt 0) {
        try { $uac = [int]$p["useraccountcontrol"][0] } catch {}
      }
      $memList = @()
      if ($p["memberof"] -and $p["memberof"].Count -gt 0) {
        foreach ($m in $p["memberof"]) {
          if ($m) { $memList += [string]$m }
        }
      }
      $items.Add([PSCustomObject]@{
        name = if ($p["name"] -and $p["name"].Count -gt 0) { [string]$p["name"][0] } else { $null }
        dnsHostName = if ($p["dnshostname"] -and $p["dnshostname"].Count -gt 0) { [string]$p["dnshostname"][0] } else { $null }
        operatingSystem = if ($p["operatingsystem"] -and $p["operatingsystem"].Count -gt 0) { [string]$p["operatingsystem"][0] } else { $null }
        operatingSystemVersion = if ($p["operatingsystemversion"] -and $p["operatingsystemversion"].Count -gt 0) { [string]$p["operatingsystemversion"][0] } else { $null }
        operatingSystemServicePack = if ($p["operatingsystemservicepack"] -and $p["operatingsystemservicepack"].Count -gt 0) { [string]$p["operatingsystemservicepack"][0] } else { $null }
        distinguishedName = if ($p["distinguishedname"] -and $p["distinguishedname"].Count -gt 0) { [string]$p["distinguishedname"][0] } else { $null }
        lastLogonTimestamp = $lastLogonIso
        whenChanged = $(if ($p["whenchanged"] -and $p["whenchanged"].Count -gt 0) { try { ([DateTime]$p["whenchanged"][0]).ToString("yyyy-MM-dd") } catch { $null } } else { $null })
        description = if ($p["description"] -and $p["description"].Count -gt 0) { [string]$p["description"][0] } else { $null }
        location = if ($p["location"] -and $p["location"].Count -gt 0) { [string]$p["location"][0] } else { $null }
        department = if ($p["department"] -and $p["department"].Count -gt 0) { [string]$p["department"][0] } else { $null }
        company = if ($p["company"] -and $p["company"].Count -gt 0) { [string]$p["company"][0] } else { $null }
        managedBy = if ($p["managedby"] -and $p["managedby"].Count -gt 0) { [string]$p["managedby"][0] } else { $null }
        memberOf = $memList
        disabled = [bool](($uac -band 2) -ne 0)
      })
    }
  } finally {
    $results.Dispose()
  }

  [PSCustomObject]@{
    domain = $resolvedDomain
    computers = $items.ToArray()
    error = $null
  } | ConvertTo-Json -Depth 4 -Compress
} catch {
  $ldapErr = $_.Exception.Message
  # Fallback to RSAT Get-ADComputer if installed
  try {
    if (Get-Command Get-ADComputer -ErrorAction SilentlyContinue) {
      $adParams = @{
        Filter = if ('${includeDisabled ? '1' : '0'}' -eq '1') { '*' } else { 'Enabled -eq $true' }
        Properties = @('DNSHostName','OperatingSystem','OperatingSystemVersion','OperatingSystemServicePack','DistinguishedName','LastLogonDate','WhenChanged','Description','Location','Department','Company','ManagedBy','MemberOf','Enabled')
      }
      if ($domainInput) { $adParams['Server'] = $domainInput }
      if ($ouInput) { $adParams['SearchBase'] = $ouInput }
      if ($hasCreds) {
        $sec = ConvertTo-SecureString -String $bindPass -AsPlainText -Force
        $adParams['Credential'] = New-Object System.Management.Automation.PSCredential($bindUser, $sec)
      }
      $adComps = @(Get-ADComputer @adParams)
      if ($limit -gt 0) { $adComps = @($adComps | Select-Object -First $limit) }
      foreach ($c in $adComps) {
        $items.Add([PSCustomObject]@{
          name = [string]$c.Name
          dnsHostName = [string]$c.DNSHostName
          operatingSystem = [string]$c.OperatingSystem
          operatingSystemVersion = [string]$c.OperatingSystemVersion
          operatingSystemServicePack = [string]$c.OperatingSystemServicePack
          distinguishedName = [string]$c.DistinguishedName
          lastLogonTimestamp = if ($c.LastLogonDate) { $c.LastLogonDate.ToString('yyyy-MM-dd') } else { $null }
          whenChanged = if ($c.WhenChanged) { $c.WhenChanged.ToString('yyyy-MM-dd') } else { $null }
          description = [string]$c.Description
          location = [string]$c.Location
          department = [string]$c.Department
          company = [string]$c.Company
          managedBy = [string]$c.ManagedBy
          memberOf = @($c.MemberOf | ForEach-Object { [string]$_ })
          disabled = (-not [bool]$c.Enabled)
        })
      }
      [PSCustomObject]@{
        domain = $resolvedDomain
        computers = $items.ToArray()
        error = $null
      } | ConvertTo-Json -Depth 4 -Compress
    } else {
      throw $ldapErr
    }
  } catch {
    [PSCustomObject]@{
      domain = $resolvedDomain
      computers = @()
      error = $ldapErr
    } | ConvertTo-Json -Depth 3 -Compress
  }
}
`.trim();

  let res = await runPowerShellPlain('powershell.exe', psScript, 120_000, 64 * 1024 * 1024, undefined, stdinCredsPayload);
  let parsed = parseJsonSafe<{
    domain?: string;
    computers?: RawAdComputer[] | RawAdComputer;
    error?: string | null;
  }>(res.stdout);

  if (!parsed) {
    const pwshRes = await runPowerShellPlain('pwsh.exe', psScript, 120_000, 64 * 1024 * 1024, undefined, stdinCredsPayload);
    const pwshParsed = parseJsonSafe<{
      domain?: string;
      computers?: RawAdComputer[] | RawAdComputer;
      error?: string | null;
    }>(pwshRes.stdout);
    if (pwshParsed) {
      res = pwshRes;
      parsed = pwshParsed;
    }
  }

  if (!parsed) {
    const detail = res.stderr.trim() || res.errorMessage || '';
    const msg = detail
      ? `Active Directory query failed: ${detail}`
      : 'Active Directory query returned no structured output. Confirm the host can reach a domain controller on LDAP port 389/636 and that PowerShell is available.';
    warnings.push(msg);
    if ((ephemeralAuth?.credentialRefId || ephemeralAuth?.username) && isLdapAuthFailure(msg)) {
      ephemeralAuth?.onAuthOutcome?.({ verified: false, detail: msg.slice(0, 220) });
    }
    return { computers: [], domainName: safeDomain || null, warnings };
  }

  if (parsed.error) {
    warnings.push(`AD query error: ${parsed.error}`);
    if ((ephemeralAuth?.credentialRefId || ephemeralAuth?.username) && isLdapAuthFailure(parsed.error)) {
      ephemeralAuth?.onAuthOutcome?.({
        verified: false,
        detail: `AD query error (${cleanStr(parsed.domain) || safeDomain || 'AD'}): ${parsed.error}`.slice(0, 220),
      });
    }
  }

  const computers = ensureArray(parsed.computers);
  const effectiveResolvedDomain = cleanStr(parsed.domain) || safeDomain || null;
  if (!parsed.error) {
    if (ephemeralAuth?.credentialRefId || ephemeralAuth?.username) {
      ephemeralAuth?.onAuthOutcome?.({
        verified: true,
        detail: `AD bind succeeded against ${effectiveResolvedDomain || 'AD'} (${computers.length} computer object(s))`,
      });
    }
    if (computers.length === 0) {
      warnings.push(
        `LDAP query succeeded against ${effectiveResolvedDomain || 'AD'}, but returned 0 computer objects${safeOu ? ` under "${safeOu}"` : ''}. Verify the OU/Base DN filter and that this account has Read permission on Computers.`
      );
    }
  }

  return {
    computers,
    domainName: effectiveResolvedDomain,
    warnings,
  };
}
