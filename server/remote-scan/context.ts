import { spawn } from 'node:child_process';
import net from 'node:net';
import {
  getProtocolDefinition,
  hasRequiredSecretsForProtocol,
  type VaultedSecretPayload,
} from '../../shared/credentials.ts';
import type {
  Asset,
  AssetHardwareDetails,
  CredentialRef,
  PatchPilotDatabase,
} from '../../shared/types/index.ts';
import type { DiscoveryResult } from '../adapters/types.ts';
import type { CollectedSoftwareItem } from '../inventory/helpers.ts';
import { getVaultSecret } from '../security/vault.ts';

export interface VaultedCredentialContext {
  cred: CredentialRef;
  secrets: VaultedSecretPayload;
  hasSecret: boolean;
}

export interface RemoteScanOutcome {
  result: DiscoveryResult;
  credentialUsed: boolean;
  credentialRefId?: string;
  credentialName?: string;
  credentialVerified?: boolean;
  credentialDetail?: string;
  collectedOsVersion?: string;
  collectedHostname?: string;
  collectedManufacturer?: string;
  collectedModel?: string;
  collectedSerial?: string;
  collectedPrimaryMac?: string;
  collectedHardware?: AssetHardwareDetails;
  collectedSoftware?: CollectedSoftwareItem[];
}

const SAFE_HOST_RE = /^[a-zA-Z0-9.\-:\[\]]{1,253}$/;
const SAFE_SSH_USER_RE = /^[a-zA-Z0-9._-]{1,128}$/;

export function isSafeRemoteHost(rawHost: string): boolean {
  const clean = rawHost.trim().toLowerCase();
  if (!clean || clean.startsWith('-') || clean.length > 253) return false;
  if (/[\0\s/\\;|&$`'"<>]/.test(clean)) return false;
  if (!SAFE_HOST_RE.test(clean)) return false;

  let stripped = clean;
  if (clean.startsWith('[')) {
    const end = clean.indexOf(']');
    stripped = end > 1 ? clean.slice(1, end) : clean.replace(/^\[|\]$/g, '');
  } else if (net.isIP(clean) !== 6) {
    const colonIdx = clean.indexOf(':');
    if (colonIdx > 0 && /^\d{1,5}$/.test(clean.slice(colonIdx + 1))) {
      stripped = clean.slice(0, colonIdx);
    }
  }
  stripped = stripped.replace(/\.+$/, '');

  if (
    !stripped ||
    stripped === '169.254.169.254' ||
    stripped === '169.254.170.2' ||
    stripped === '169.254.169.253' ||
    stripped === '100.100.100.200' ||
    stripped === 'metadata.google.internal' ||
    stripped === 'metadata.goog' ||
    stripped === 'metadata.aws.internal' ||
    stripped === 'metadata' ||
    stripped === 'fd00:ec2::254' ||
    stripped.startsWith('fd00:0ec2:') ||
    stripped.startsWith('fd00:ec2:') ||
    /^169\.254\.\d+\.\d+$/.test(stripped) ||
    (stripped.startsWith('::ffff:') &&
      (/^169\.254\./.test(stripped.slice(7)) || /^a9fe:/i.test(stripped.slice(7))))
  ) {
    return false;
  }
  return true;
}

export function isSafeRemoteUsername(rawUser: string, allowDomainSyntax = false): boolean {
  const clean = rawUser.trim();
  if (!clean || clean.length > 160 || clean.startsWith('-')) return false;
  if (/[\0\r\n]/.test(clean)) return false;
  if (allowDomainSyntax) {
    return !/[\s;|&`'"<>]/.test(clean);
  }
  return SAFE_SSH_USER_RE.test(clean);
}

export function buildEphemeralDomainCredentialContext(
  domainUsername: unknown,
  domainPassword: unknown
): { ctx: VaultedCredentialContext | null; error: string | null } {
  const rawDomainUser = typeof domainUsername === 'string' ? domainUsername.trim() : '';
  const rawDomainPass = typeof domainPassword === 'string' ? domainPassword : '';
  if (!rawDomainUser && !rawDomainPass) {
    return { ctx: null, error: null };
  }
  if (!rawDomainUser || !rawDomainPass) {
    return {
      ctx: null,
      error: 'Provide both a domain username and password (or leave both blank).',
    };
  }
  if (!isSafeRemoteUsername(rawDomainUser, true)) {
    return {
      ctx: null,
      error: 'Invalid domain username format. Use DOMAIN\\user or user@domain.local.',
    };
  }
  return {
    ctx: {
      cred: {
        id: 'ephemeral-domain',
        name: 'Inline Domain Login',
        protocol: 'Domain User / Password',
        category: 'Windows / AD',
        authType: 'Password',
        username: rawDomainUser,
        port: 5985,
        scope: 'Ephemeral session',
        rotatedAt: new Date().toISOString(),
        vaultKeyId: 'ephemeral-memory',
      },
      secrets: { password: rawDomainPass },
      hasSecret: true,
    },
    error: null,
  };
}

export function parseEndpointUrlSafe(rawUrl: string): URL | null {
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (!isSafeRemoteHost(parsed.hostname)) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function parseStoredVaultSecretPayload(
  rawSecret: string | null | undefined
): VaultedSecretPayload {
  if (!rawSecret) return {};
  const trimmed = rawSecret.trim();
  if (!trimmed) return {};
  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed) as VaultedSecretPayload;
      if (parsed && typeof parsed === 'object') {
        return parsed;
      }
    } catch {
      // fallback to raw string below
    }
  }
  return { rawSecret: trimmed };
}

export function resolveVaultedCredentialContext(
  db: PatchPilotDatabase,
  tenantId: string,
  credentialRefId: string | null | undefined
): VaultedCredentialContext | null {
  const cred =
    (credentialRefId ? db.credentialRefs.find((c) => c.id === credentialRefId) : null) ||
    (!credentialRefId ? db.credentialRefs[0] : null);
  if (!cred) return null;
  const raw = getVaultSecret(cred.vaultKeyId, tenantId);
  const secrets = parseStoredVaultSecretPayload(raw);
  const reqCheck = hasRequiredSecretsForProtocol(cred.protocol, secrets, cred.snmpConfig);
  return {
    cred,
    secrets,
    hasSecret: reqCheck.ok,
  };
}

export function applyCredentialVerificationStatus(
  cred: CredentialRef,
  verified: boolean,
  detail: string
): void {
  cred.lastVerifiedAt = new Date().toISOString();
  cred.lastVerifiedStatus = verified ? 'Verified' : 'Failed';
  cred.lastVerifiedDetail = detail.slice(0, 220);
}

export function extractPrimaryTargetHost(
  asset: Asset,
  preferHostname = false
): { host: string; explicitPort?: number; fallbackIp?: string } {
  const firstIp = (asset.ipAddresses?.[0] || '').trim();
  const hostName = (asset.hostname || '').trim();
  const raw = preferHostname && hostName ? hostName : firstIp || hostName;
  const fallbackRaw =
    preferHostname && hostName && firstIp && firstIp.toLowerCase() !== hostName.toLowerCase()
      ? firstIp
      : undefined;
  const match = raw.match(/^([^:\[\]]+):(\d{1,5})$/);
  const fallbackIp = fallbackRaw
    ? fallbackRaw.replace(/^([^:\[\]]+):(\d{1,5})$/, '$1')
    : undefined;
  if (match) {
    const p = Number(match[2]);
    if (p >= 1 && p <= 65535) return { host: match[1], explicitPort: p, fallbackIp };
  }
  return { host: raw, fallbackIp };
}

interface WinRmConnectionConfig {
  host: string;
  fallbackIp: string;
  port: number;
  username: string;
  password: string;
  authMode: 'Kerberos' | 'Negotiate' | 'Default';
  useSsl: boolean;
}

export function buildWinRmConnectionConfig(params: {
  host: string;
  explicitPort?: number;
  fallbackIp?: string;
  ctx: VaultedCredentialContext | null;
}): WinRmConnectionConfig {
  const { host, explicitPort, fallbackIp, ctx } = params;
  const cred = ctx?.cred ?? null;
  const secrets = ctx?.secrets;
  const rawUsername = cred?.username?.trim() || '';
  const username =
    rawUsername && cred?.domain?.trim() && !/[\\@]/.test(rawUsername)
      ? cred.domain.includes('.')
        ? `${rawUsername}@${cred.domain.trim()}`
        : `${cred.domain.trim()}\\${rawUsername}`
      : rawUsername;
  const password = secrets?.password || secrets?.rawSecret || '';
  const def = cred ? getProtocolDefinition(cred.protocol) : null;
  const rawExplicitPort =
    explicitPort === 445 &&
    (!cred ||
      cred.protocol === 'Domain User / Password' ||
      cred.protocol === 'WinRM / Kerberos' ||
      cred.protocol === 'WinRM / NTLM' ||
      cred.protocol === 'AD / LDAP Bind')
      ? cred?.useTls
        ? 5986
        : 5985
      : explicitPort;
  const port =
    rawExplicitPort ??
    (cred?.protocol === 'Domain User / Password' && cred.port === 445
      ? cred.useTls
        ? 5986
        : 5985
      : cred?.port) ??
    (cred?.useTls && def?.tlsPort ? def.tlsPort : def?.defaultPort === 445 ? 5985 : def?.defaultPort) ??
    5985;
  const authMode: WinRmConnectionConfig['authMode'] = !cred
    ? 'Default'
    : cred.protocol === 'WinRM / Kerberos'
      ? 'Kerberos'
      : cred.protocol === 'WinRM / NTLM'
        ? 'Negotiate'
        : 'Default';
  const useSsl = Boolean(cred?.useTls || port === 5986);
  const safeFallbackIp =
    fallbackIp && isSafeRemoteHost(fallbackIp) && fallbackIp.toLowerCase() !== host.toLowerCase()
      ? fallbackIp
      : '';
  return { host, fallbackIp: safeFallbackIp, port, username, password, authMode, useSsl };
}

export const WINRM_PS_CONFIG_PRELUDE = String.raw`
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::InputEncoding=[System.Text.Encoding]::UTF8
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8
$cfg=([Console]::In.ReadLine()|ConvertFrom-Json)
$targets=@([string]$cfg.host)
if($cfg.fallbackIp -and [string]$cfg.fallbackIp -ne [string]$cfg.host){$targets+=[string]$cfg.fallbackIp}
$tPort=[int]$cfg.port
$u=[string]$cfg.username
$p=[string]$cfg.password
$auth=if($cfg.authMode){[string]$cfg.authMode}else{'Default'}
$ssl=[bool]$cfg.useSsl
$cred=$null
if(-not [string]::IsNullOrWhiteSpace($u) -and -not [string]::IsNullOrEmpty($p)){
  $sec=ConvertTo-SecureString -String $p -AsPlainText -Force
  $cred=New-Object System.Management.Automation.PSCredential($u,$sec)
}
`;

export function buildWinRmShortErrPs(maxLen = 200): string {
  return String.raw`function Short-Err($m){
  if(-not $m){return 'unknown error'}
  $x=([string]$m -replace '[\r\n]+',' ' -replace '\s*For more information, see the about_Remote_Troubleshooting.*$','' -replace '\s*Verify that the service on the destination is running.*$','' -replace '\s*Consult the logs and documentation.*$','').Trim()
  if($x.Length -gt ${maxLen}){return $x.Substring(0,${maxLen})}
  return $x
}
`;
}

export function buildWinRmTlsOptionsPs(operationTimeoutMs = 180000, openTimeoutMs = 10000): string {
  return String.raw`$winrmSessOpt=New-PSSessionOption -OpenTimeout ${openTimeoutMs} -OperationTimeout ${operationTimeoutMs} -CancelTimeout 5000
$winrmSessOptTlsFallback=New-PSSessionOption -OpenTimeout ${openTimeoutMs} -OperationTimeout ${operationTimeoutMs} -CancelTimeout 5000 -SkipCACheck -SkipCNCheck -SkipRevocationCheck
$winrmCertErrRx='certificate|SSL|\bCA\b|\bCN\b|revocation|0x80090325|0x800b0109|0x800b010f'
`;
}

export function spawnWithEnv(
  cmd: string,
  args: string[],
  envOverrides: Record<string, string | undefined>,
  timeoutMs = 15_000,
  stdinInput?: string
): Promise<{ code: number | null; stdout: string; stderr: string; enoent?: boolean; timedOut?: boolean }> {
  return new Promise((resolve) => {
    let settled = false;
    let stdout = '';
    let stderr = '';
    const MAX_BYTES = 4 * 1024 * 1024;
    const finish = (res: {
      code: number | null;
      stdout: string;
      stderr: string;
      enoent?: boolean;
      timedOut?: boolean;
    }) => {
      if (settled) return;
      settled = true;
      resolve(res);
    };

    let child;
    try {
      child = spawn(cmd, args, {
        shell: false,
        windowsHide: true,
        env: { ...process.env, ...envOverrides },
        stdio: ['pipe', 'pipe', 'pipe'],
      });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      finish({ code: null, stdout: '', stderr: String(err), enoent: code === 'ENOENT' });
      return;
    }

    const timer = setTimeout(() => {
      child.kill('SIGTERM');
      finish({ code: null, stdout, stderr: stderr || 'Command timed out', timedOut: true });
    }, timeoutMs);

    child.stdout?.on('data', (chunk: Buffer) => {
      if (stdout.length < MAX_BYTES) stdout += chunk.toString('utf8');
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderr.length < 65_536) stderr += chunk.toString('utf8');
    });
    child.on('error', (err: NodeJS.ErrnoException) => {
      clearTimeout(timer);
      finish({ code: null, stdout, stderr: err.message, enoent: err.code === 'ENOENT' });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      finish({ code, stdout, stderr });
    });

    if (stdinInput !== undefined) {
      try {
        child.stdin?.end(stdinInput);
      } catch {
        // ignore closed stdin
      }
    } else {
      try {
        child.stdin?.end();
      } catch {
        // ignore
      }
    }
  });
}

const WINDOWS_DOMAIN_AUTH_UNAVAILABLE_RE =
  /0x80090311|0x8009030e|domain isn't available|no authenticating authority|no credentials are available/i;
const WINDOWS_ACCESS_DENIED_RE =
  /access is denied|unauthorized|logon failure|incorrect password|bad user|invalid credentials|0x80070005|0x8007052e/i;

export function isWindowsAuthFailureError(rawError: string | null | undefined): boolean {
  const raw = (rawError || '').trim();
  if (!raw) return false;
  return (
    WINDOWS_DOMAIN_AUTH_UNAVAILABLE_RE.test(raw) ||
    WINDOWS_ACCESS_DENIED_RE.test(raw) ||
    /^(Access was denied|Windows could not verify this login)/i.test(raw)
  );
}

export function formatFriendlyWindowsScanError(
  rawError: string | null | undefined,
  options: {
    host: string;
    hasCredentials: boolean;
    reachable?: boolean;
    port?: number;
    purpose?: 'inventory' | 'updates' | 'deploy' | 'verify' | 'uninstall';
  }
): string {
  const { host, hasCredentials, reachable = false, port, purpose = 'inventory' } = options;
  const raw = (rawError || '').trim();
  const action =
    purpose === 'updates'
      ? 'check live updates on'
      : purpose === 'deploy'
        ? 'deploy updates to'
        : purpose === 'verify'
          ? 'verify updates on'
          : purpose === 'uninstall'
            ? 'uninstall patches on'
            : 'scan';

  if (
    /^(Login credentials are (required|missing)|Access was denied on|Access was denied while checking|Could not connect to (remote management|WinRM HTTPS)|Windows rejected direct IP|TLS certificate validation failed|Timed out waiting|Unable to (scan|check live updates on|deploy updates to|verify updates on|uninstall patches on))/i.test(
      raw
    )
  ) {
    return raw;
  }

  const isDomainAuthUnavailable = WINDOWS_DOMAIN_AUTH_UNAVAILABLE_RE.test(raw);
  const isAccessDenied = WINDOWS_ACCESS_DENIED_RE.test(raw);
  const isTlsCertError =
    /certificate|self-signed|self signed|unknown certificate authority|cn name|revocation|0x80090325|0x800b0109|0x800b010f/i.test(
      raw
    );
  const isUnreachableService =
    /cannot connect to the destination|winrm service|ws-management|connection.*refused|actively refused|winrm quickconfig|rpc server is unavailable|0x800706ba/i.test(
      raw
    );
  const isTrustedHostsOrIp =
    /trustedhosts|kerberos authentication cannot be used|default authentication may be used with an ip|allow implicit credentials/i.test(
      raw
    );
  const isTimeout = /timed out|timeout/i.test(raw);

  if (isDomainAuthUnavailable) {
    if (!hasCredentials) {
      return `Login credentials are required to ${action} ${host}. Enter a Domain User (DOMAIN\\user) and Password above and run the scan again.`;
    }
    return `Windows could not verify this login against the domain for ${host}. Check that: (1) this server can reach the domain controller, (2) the username uses DOMAIN\\user format (matching the target domain), (3) the password is correct, and (4) the account is a local administrator on ${host}. If scanning from a non-domain PC, add the target hostname to WinRM TrustedHosts.`;
  }

  if (isAccessDenied) {
    if (!hasCredentials) {
      return `Login credentials are required to ${action} ${host}. Enter a Domain User and Password above (with local administrator access on this device) and run the scan again.`;
    }
    return `Access was denied ${purpose === 'updates' ? `while checking live updates on ${host}` : `on ${host}`} using the provided login. Check the Domain User and Password and confirm the account has local administrator access on this device.`;
  }

  if (isTlsCertError) {
    return `TLS certificate validation failed for ${host}${port ? `:${port}` : ''}. Install a trusted WinRM HTTPS certificate on ${host}, or switch the credential to port 5985 (HTTP).`;
  }

  if (isTrustedHostsOrIp && !hasCredentials) {
    return `Login credentials are required to ${action} ${host}. Enter a Domain User and Password above and scan again using the device's domain hostname.`;
  }

  if (isTrustedHostsOrIp && hasCredentials) {
    return `Windows rejected direct IP/NTLM authentication for ${host}. Scan using the device's full domain hostname (FQDN) or add it to WinRM TrustedHosts on this server.`;
  }

  if (isUnreachableService) {
    if (port === 5986) {
      return `Could not connect to WinRM HTTPS port 5986 on ${host}. Run "winrm quickconfig -transport:https" on ${host}, or change the credential port to 5985 (HTTP).`;
    }
    if (!hasCredentials) {
      return `Login credentials are missing and remote management (WinRM/DCOM) on ${host} could not be reached. Enter a Domain User and Password above and make sure WinRM or WMI/DCOM is enabled on the device.`;
    }
    return `Could not connect to remote management (WinRM/WMI) on ${host}. Ensure the WinRM service is running ("winrm quickconfig") or that WMI/DCOM firewall rules allow access from this server.`;
  }

  if (isTimeout) {
    return `Timed out waiting for a response from ${host}. Confirm the device is powered on and not blocking WinRM/WMI ports.`;
  }

  if (!hasCredentials) {
    return `${reachable ? `${host} is reachable on the network, but ` : ''}Login credentials are required to ${action} ${host}. Enter a Domain User and Password above and run the scan again.`;
  }

  const firstReason = raw.split('|')[0]?.trim();
  return firstReason
    ? `Unable to ${action} ${host}: ${firstReason.slice(0, 220)}`
    : `Unable to ${action} ${host}. Verify the login credentials and that WinRM or WMI/DCOM is enabled on the device.`;
}
