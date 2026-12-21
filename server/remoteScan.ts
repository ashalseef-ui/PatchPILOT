import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import {
  getProtocolDefinition,
  hasRequiredSecretsForProtocol,
  type VaultedSecretPayload,
} from '../shared/credentials.ts';
import type {
  Asset,
  AssetHardwareDetails,
  AssetPendingUpdate,
  CredentialRef,
  PatchPilotDatabase,
  PendingUpdateCategory,
  SoftwareSourceCategory,
} from '../shared/types.ts';
import {
  extractKbId,
  getProtectedPackageReason,
  isSafeUninstallPackageName,
} from '../shared/uninstall.ts';
import { type DiscoveryResult, probeSnmpV3Udp, probeTcpPort } from './adapters.ts';
import {
  type CollectedSoftwareItem,
  cleanStr,
  dedupeSoftware,
  parseJsonSafe,
  runPowerShellPlain,
} from './inventory/helpers.ts';
import {
  type RawWinHwPayload,
  type RawWinSwItem,
  buildRemoteWindowsAssetHardware,
  normalizeWindowsSoftwareItems,
} from './inventory/windows.ts';
import { getVaultSecret } from './vault.ts';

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
  // Block cloud metadata addresses
  const stripped = clean.replace(/^\[|\]$/g, '').split(':')[0];
  if (
    stripped === '169.254.169.254' ||
    stripped === 'metadata.google.internal' ||
    stripped === 'metadata' ||
    stripped === 'fd00:ec2::254'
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

function parseEndpointUrlSafe(rawUrl: string): URL | null {
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (!isSafeRemoteHost(parsed.hostname)) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function parseStoredVaultSecretPayload(rawSecret: string | null | undefined): VaultedSecretPayload {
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
  if (!credentialRefId) return null;
  const cred = db.credentialRefs.find((c) => c.id === credentialRefId);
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

function extractPrimaryTargetHost(
  asset: Asset,
  preferHostname = false
): { host: string; explicitPort?: number; fallbackIp?: string } {
  const firstIp = (asset.ipAddresses?.[0] || '').trim();
  const hostName = (asset.hostname || '').trim();
  const raw = preferHostname && hostName ? hostName : firstIp || hostName;
  const fallbackRaw = preferHostname && hostName && firstIp && firstIp.toLowerCase() !== hostName.toLowerCase()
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

function spawnWithEnv(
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

export function parseSshInventoryOutput(stdout: string, _nowIso?: string): {
  osOrFirmwareVersion?: string;
  software: CollectedSoftwareItem[];
} {
  const lines = stdout.split(/\r?\n/);
  let prettyName = '';
  let macProd = '';
  let macVer = '';
  let macBuild = '';
  let unameStr = '';
  let mode: 'none' | 'apt' | 'rpm' | 'snap' | 'flatpak' | 'macapp' | 'brew' = 'none';
  const rawPkgs: CollectedSoftwareItem[] = [];

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line === '===PKG:APT===') {
      mode = 'apt';
      continue;
    }
    if (line === '===PKG:RPM===') {
      mode = 'rpm';
      continue;
    }
    if (line === '===PKG:SNAP===') {
      mode = 'snap';
      continue;
    }
    if (line === '===PKG:FLATPAK===') {
      mode = 'flatpak';
      continue;
    }
    if (line === '===PKG:MACAPP===') {
      mode = 'macapp';
      continue;
    }
    if (line === '===PKG:BREW===') {
      mode = 'brew';
      continue;
    }
    if (mode === 'none') {
      if (line.startsWith('PRETTY_NAME=')) {
        prettyName = line.slice('PRETTY_NAME='.length).replace(/^["']|["']$/g, '').trim();
      } else if (line.startsWith('MAC_PRODUCT=')) {
        macProd = line.slice('MAC_PRODUCT='.length).trim();
      } else if (line.startsWith('MAC_VERSION=')) {
        macVer = line.slice('MAC_VERSION='.length).trim();
      } else if (line.startsWith('MAC_BUILD=')) {
        macBuild = line.slice('MAC_BUILD='.length).trim();
      } else if (!line.includes('=') && !unameStr) {
        unameStr = line;
      }
      continue;
    }

    if (mode === 'brew') {
      const spaceParts = line.split(/\s+/);
      const name = spaceParts[0]?.trim();
      const version = spaceParts.slice(1).join(', ').trim() || 'Unknown';
      if (name) {
        rawPkgs.push({
          name: name.slice(0, 120),
          version: version.slice(0, 80),
          vendor: 'Homebrew',
          source: 'SSH brew list',
          sourceCategory: 'Package Manager',
        });
      }
      continue;
    }

    if (mode === 'snap') {
      const cols = line.split(/\s+/);
      if (cols[0]?.toLowerCase() === 'name') continue;
      const name = cols[0]?.trim();
      const version = cols[1]?.trim();
      const vendor = cols[4] && cols[4] !== '-' ? cols[4].replace(/\*+$/, '').trim() : 'Snapcraft';
      if (name && version) {
        rawPkgs.push({
          name: name.slice(0, 120),
          version: version.slice(0, 80),
          vendor: vendor.slice(0, 120),
          source: 'SSH snap list',
          sourceCategory: 'Package Manager',
        });
      }
      continue;
    }

    const parts = line.split('\t');
    const name = parts[0]?.trim();
    const version = parts[1]?.trim() || '0';
    if (mode === 'flatpak') {
      if (!name || name.toLowerCase() === 'application') continue;
      rawPkgs.push({
        name: name.slice(0, 120),
        version: version.slice(0, 80),
        vendor: (parts[2]?.trim() || 'Flathub / Flatpak').slice(0, 120),
        source: 'SSH flatpak list',
        sourceCategory: 'Package Manager',
      });
      continue;
    }
    if (mode === 'macapp') {
      if (name && version) {
        rawPkgs.push({
          name: name.replace(/\.app$/, '').slice(0, 120),
          version: version.slice(0, 80),
          vendor: (parts[2]?.trim() || 'macOS Application').slice(0, 120),
          installPath: parts[3]?.trim() || undefined,
          source: 'SSH /Applications Info.plist',
          sourceCategory: 'On-Device',
        });
      }
      continue;
    }

    const arch = parts[2]?.trim() || undefined;
    const vendor = parts[3]?.trim() || (mode === 'apt' ? 'Debian/Ubuntu' : 'RPM Vendor');
    if (name && version) {
      rawPkgs.push({
        name: name.slice(0, 120),
        version: version.slice(0, 80),
        vendor: vendor.slice(0, 120),
        source: mode === 'apt' ? 'SSH dpkg-query' : 'SSH rpm',
        sourceCategory: 'Package Manager',
        architecture: arch,
      });
    }
  }

  const macOsName =
    macProd && macVer
      ? `${macProd} ${macVer}${macBuild ? ` (${macBuild})` : ''}`
      : macProd || '';
  const osOrFirmwareVersion = prettyName || macOsName || unameStr || undefined;
  return {
    osOrFirmwareVersion,
    software: dedupeSoftware(rawPkgs).slice(0, 600),
  };
}

async function runSshInventoryScan(
  host: string,
  port: number,
  ctx: VaultedCredentialContext
): Promise<RemoteScanOutcome> {
  const now = new Date().toISOString();
  const { cred, secrets } = ctx;
  const username = cred.username?.trim() || '';
  if (!isSafeRemoteUsername(username, false)) {
    const msg = `SSH credential "${cred.name}" has an invalid or missing POSIX username.`;
    return {
      result: { reachable: false, adapterName: 'Credentialed SSH Scan', error: msg, timestamp: now },
      credentialUsed: true,
      credentialRefId: cred.id,
      credentialName: cred.name,
      credentialVerified: false,
      credentialDetail: msg,
    };
  }

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-ssh-'));
  try {
    try {
      fs.chmodSync(tempDir, 0o700);
    } catch {
      // ignore on win32
    }

    const args: string[] = [
      '-l',
      username,
      '-p',
      String(port),
      '-o',
      'StrictHostKeyChecking=accept-new',
      '-o',
      'ConnectTimeout=6',
      '-o',
      'NumberOfPasswordPrompts=1',
      '-o',
      'UserKnownHostsFile=/dev/null',
    ];
    const envOverrides: Record<string, string | undefined> = {};

    const keyPem = secrets.privateKeyPem?.trim() || '';
    const loginPass = secrets.password || secrets.rawSecret || '';
    const keyPassphrase = secrets.passphrase || '';

    if (cred.protocol === 'SSH Password' || (!keyPem && loginPass)) {
      if (!loginPass) {
        const msg = `SSH password missing in vault for "${cred.name}".`;
        return {
          result: { reachable: false, adapterName: 'Credentialed SSH Scan', error: msg, timestamp: now },
          credentialUsed: true,
          credentialRefId: cred.id,
          credentialName: cred.name,
          credentialVerified: false,
          credentialDetail: msg,
        };
      }
      const askPassPath = path.join(tempDir, os.platform() === 'win32' ? 'askpass.cmd' : 'askpass.sh');
      if (os.platform() === 'win32') {
        fs.writeFileSync(askPassPath, '@echo off\r\necho %PP_SSH_SECRET%\r\n', { mode: 0o700 });
      } else {
        fs.writeFileSync(askPassPath, '#!/bin/sh\nprintf "%s\\n" "$PP_SSH_SECRET"\n', { mode: 0o700 });
      }
      args.push('-o', 'PubkeyAuthentication=no', '-o', 'PreferredAuthentications=password,keyboard-interactive');
      envOverrides.DISPLAY = 'patchpilot:0';
      envOverrides.SSH_ASKPASS = askPassPath;
      envOverrides.SSH_ASKPASS_REQUIRE = 'force';
      envOverrides.PP_SSH_SECRET = loginPass;
    } else if (keyPem) {
      const keyPath = path.join(tempDir, 'id_key');
      const formattedKey = keyPem.endsWith('\n') ? keyPem : `${keyPem}\n`;
      fs.writeFileSync(keyPath, formattedKey, { mode: 0o600 });
      args.push('-i', keyPath, '-o', 'IdentitiesOnly=yes');
      if (keyPassphrase) {
        const askPassPath = path.join(tempDir, os.platform() === 'win32' ? 'askpass.cmd' : 'askpass.sh');
        if (os.platform() === 'win32') {
          fs.writeFileSync(askPassPath, '@echo off\r\necho %PP_SSH_SECRET%\r\n', { mode: 0o700 });
        } else {
          fs.writeFileSync(askPassPath, '#!/bin/sh\nprintf "%s\\n" "$PP_SSH_SECRET"\n', { mode: 0o700 });
        }
        envOverrides.DISPLAY = 'patchpilot:0';
        envOverrides.SSH_ASKPASS = askPassPath;
        envOverrides.SSH_ASKPASS_REQUIRE = 'force';
        envOverrides.PP_SSH_SECRET = keyPassphrase;
      } else {
        args.push('-o', 'BatchMode=yes');
      }
    } else {
      const msg = `SSH credential "${cred.name}" has neither private key nor password in vault.`;
      return {
        result: { reachable: false, adapterName: 'Credentialed SSH Scan', error: msg, timestamp: now },
        credentialUsed: true,
        credentialRefId: cred.id,
        credentialName: cred.name,
        credentialVerified: false,
        credentialDetail: msg,
      };
    }

    const remoteScript =
      'uname -srm; ' +
      'if [ "$(uname -s)" = "Darwin" ]; then ' +
      'echo "MAC_PRODUCT=$(sw_vers -productName 2>/dev/null)"; ' +
      'echo "MAC_VERSION=$(sw_vers -productVersion 2>/dev/null)"; ' +
      'echo "MAC_BUILD=$(sw_vers -buildVersion 2>/dev/null)"; ' +
      'echo "===PKG:MACAPP==="; ' +
      'for app in /Applications/*.app /Applications/Utilities/*.app; do ' +
      '[ -f "$app/Contents/Info.plist" ] || continue; ' +
      'ver=$(defaults read "$app/Contents/Info.plist" CFBundleShortVersionString 2>/dev/null); ' +
      'bid=$(defaults read "$app/Contents/Info.plist" CFBundleIdentifier 2>/dev/null); ' +
      'if [ -n "$ver" ]; then printf "%s\\t%s\\t%s\\t%s\\n" "$(basename "$app")" "$ver" "${bid:-macOS Application}" "$app"; fi; ' +
      'done | head -n 250; ' +
      'if command -v brew >/dev/null 2>&1; then echo "===PKG:BREW==="; brew list --versions 2>/dev/null | head -n 250; fi; ' +
      'else ' +
      'grep -E "^PRETTY_NAME=" /etc/os-release 2>/dev/null; ' +
      'if command -v dpkg-query >/dev/null 2>&1; then echo "===PKG:APT==="; dpkg-query -W -f="${Package}\\t${Version}\\t${Architecture}\\t${Maintainer}\\n" 2>/dev/null | head -n 400; ' +
      'elif command -v rpm >/dev/null 2>&1; then echo "===PKG:RPM==="; rpm -qa --queryformat "%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{VENDOR}\\n" 2>/dev/null | head -n 400; fi; ' +
      'if command -v snap >/dev/null 2>&1; then echo "===PKG:SNAP==="; snap list --color=never 2>/dev/null | head -n 150; fi; ' +
      'if command -v flatpak >/dev/null 2>&1; then echo "===PKG:FLATPAK==="; flatpak list --app --columns=application,version,origin 2>/dev/null | head -n 150; fi; ' +
      'fi';

    args.push('--', host, remoteScript);

    const execRes = await spawnWithEnv('ssh', args, envOverrides, 15_000);
    if (execRes.enoent) {
      const tcp = await probeTcpPort(host, port, 2500);
      return {
        result: {
          reachable: tcp.reachable,
          adapterName: 'Credentialed SSH Scan (TCP fallback)',
          error: tcp.reachable ? undefined : tcp.error,
          timestamp: now,
        },
        credentialUsed: true,
        credentialRefId: cred.id,
        credentialName: cred.name,
        credentialVerified: tcp.reachable ? true : undefined,
        credentialDetail: tcp.reachable
          ? `TCP/${port} reachable; OpenSSH binary unavailable on control plane`
          : tcp.error,
      };
    }

    if (execRes.code === 0) {
      const parsed = parseSshInventoryOutput(execRes.stdout, now);
      return {
        result: {
          reachable: true,
          adapterName: `SSH (${cred.protocol})`,
          osOrFirmwareVersion: parsed.osOrFirmwareVersion,
          timestamp: now,
        },
        credentialUsed: true,
        credentialRefId: cred.id,
        credentialName: cred.name,
        credentialVerified: true,
        credentialDetail: `SSH authenticated as ${username} (${parsed.software.length} package(s) collected)`,
        collectedOsVersion: parsed.osOrFirmwareVersion,
        collectedSoftware: parsed.software,
      };
    }

    const stderrClean = execRes.stderr.replace(/[\r\n]+/g, ' ').trim().slice(0, 200);
    const isAuthFailure = /permission denied|authentication failed|incorrect passphrase|too many authentication failures|publickey/i.test(
      stderrClean
    );
    return {
      result: {
        reachable: false,
        adapterName: `SSH (${cred.protocol})`,
        error: isAuthFailure
          ? `SSH authentication rejected for ${username}@${host}:${port}: ${stderrClean}`
          : `SSH connection failed to ${host}:${port}: ${stderrClean || 'connection failed'}`,
        timestamp: now,
      },
      credentialUsed: true,
      credentialRefId: cred.id,
      credentialName: cred.name,
      credentialVerified: isAuthFailure ? false : undefined,
      credentialDetail: stderrClean || 'SSH connection failed',
    };
  } finally {
    try {
      fs.rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // best effort cleanup
    }
  }
}

function performHttpRequest(options: {
  url: URL;
  method: 'GET' | 'POST';
  headers: Record<string, string>;
  body?: string;
  cert?: string;
  key?: string;
  passphrase?: string;
  timeoutMs?: number;
}): Promise<{ statusCode: number; body: string }> {
  return new Promise((resolve, reject) => {
    const isHttps = options.url.protocol === 'https:';
    const lib = isHttps ? https : http;
    const reqOpts: https.RequestOptions = {
      protocol: options.url.protocol,
      hostname: options.url.hostname,
      port: options.url.port ? Number(options.url.port) : isHttps ? 443 : 80,
      path: `${options.url.pathname}${options.url.search}`,
      method: options.method,
      headers: options.headers,
      timeout: options.timeoutMs ?? 6000,
    };
    if (isHttps && options.cert && options.key) {
      reqOpts.cert = options.cert;
      reqOpts.key = options.key;
      if (options.passphrase) reqOpts.passphrase = options.passphrase;
      reqOpts.rejectUnauthorized = true;
    }

    const req = lib.request(reqOpts, (res) => {
      let data = '';
      res.on('data', (chunk: Buffer) => {
        if (data.length < 256 * 1024) data += chunk.toString('utf8');
      });
      res.on('end', () => {
        resolve({ statusCode: res.statusCode ?? 0, body: data });
      });
    });

    req.on('timeout', () => {
      req.destroy(new Error(`HTTPS/HTTP probe timed out after ${options.timeoutMs ?? 6000}ms`));
    });
    req.on('error', (err) => reject(err));
    if (options.body) req.write(options.body);
    req.end();
  });
}

async function runHttpApiOrBmcScan(
  host: string,
  port: number,
  ctx: VaultedCredentialContext
): Promise<RemoteScanOutcome> {
  const now = new Date().toISOString();
  const { cred, secrets } = ctx;
  const scheme = cred.useTls === false ? 'http' : 'https';
  const defaultPath = '/';

  const explicitUrl = cred.endpointUrl ? parseEndpointUrlSafe(cred.endpointUrl) : null;
  if (cred.endpointUrl && !explicitUrl) {
    const msg = `Credential "${cred.name}" has a disallowed or invalid endpoint URL.`;
    return {
      result: { reachable: false, adapterName: cred.protocol, error: msg, timestamp: now },
      credentialUsed: true,
      credentialRefId: cred.id,
      credentialName: cred.name,
      credentialVerified: false,
      credentialDetail: msg,
    };
  }

  const targetUrl =
    explicitUrl ??
    new URL(`${scheme}://${net.isIPv6(host) ? `[${host}]` : host}:${port}${defaultPath}`);

  if (!isSafeRemoteHost(targetUrl.hostname)) {
    const msg = `Blocked scan against restricted endpoint host ${targetUrl.hostname}.`;
    return {
      result: { reachable: false, adapterName: cred.protocol, error: msg, timestamp: now },
      credentialUsed: true,
      credentialRefId: cred.id,
      credentialName: cred.name,
      credentialVerified: false,
      credentialDetail: msg,
    };
  }

  const headers: Record<string, string> = {
    Accept: 'application/json',
    'User-Agent': 'PatchPilot-Discovery/1.0',
  };
  const token = secrets.apiToken || secrets.rawSecret || '';
  if (cred.username?.toLowerCase().includes('x-api-key')) {
    headers['X-API-Key'] = token;
  } else {
    headers.Authorization = `Bearer ${token}`;
  }

  try {
    const response = await performHttpRequest({
      url: targetUrl,
      method: 'GET',
      headers,
      timeoutMs: 6000,
    });

    if (response.statusCode >= 200 && response.statusCode < 300) {
      const jsonBody = parseJsonSafe<Record<string, unknown>>(response.body);
      const firmwareHint =
        (typeof jsonBody?.BiosVersion === 'string' &&
          (jsonBody.BiosVersion.toUpperCase().startsWith('BIOS')
            ? jsonBody.BiosVersion
            : `BIOS ${jsonBody.BiosVersion}`)) ||
        (typeof jsonBody?.FirmwareVersion === 'string' &&
          (jsonBody.FirmwareVersion.toUpperCase().startsWith('FW')
            ? jsonBody.FirmwareVersion
            : `FW ${jsonBody.FirmwareVersion}`)) ||
        (typeof jsonBody?.version === 'string' && jsonBody.version) ||
        undefined;

      return {
        result: {
          reachable: true,
          adapterName: `${cred.protocol}`,
          osOrFirmwareVersion: firmwareHint,
          timestamp: now,
        },
        credentialUsed: true,
        credentialRefId: cred.id,
        credentialName: cred.name,
        credentialVerified: true,
        credentialDetail: `HTTP ${response.statusCode} verified at ${targetUrl.origin}${targetUrl.pathname}`,
        collectedOsVersion: firmwareHint,
      };
    }

    const isAuthError = response.statusCode === 401 || response.statusCode === 403;
    const detail = isAuthError
      ? `Authentication rejected (HTTP ${response.statusCode}) at ${targetUrl.origin}${targetUrl.pathname}`
      : `Endpoint ${targetUrl.origin}${targetUrl.pathname} returned HTTP ${response.statusCode}`;

    return {
      result: {
        reachable: !isAuthError && response.statusCode < 500,
        adapterName: cred.protocol,
        error: isAuthError || response.statusCode >= 500 ? detail : undefined,
        timestamp: now,
      },
      credentialUsed: true,
      credentialRefId: cred.id,
      credentialName: cred.name,
      credentialVerified: !isAuthError && response.statusCode < 500,
      credentialDetail: detail,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'HTTPS request failed';
    return {
      result: {
        reachable: false,
        adapterName: cred.protocol,
        error: `${cred.protocol} probe error for ${targetUrl.origin}: ${msg}`,
        timestamp: now,
      },
      credentialUsed: true,
      credentialRefId: cred.id,
      credentialName: cred.name,
      credentialVerified: false,
      credentialDetail: msg.slice(0, 200),
    };
  }
}

function encodeBerLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let rem = len;
  while (rem > 0) {
    bytes.unshift(rem & 0xff);
    rem >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function berWrap(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), encodeBerLength(content.length), content]);
}

export function buildSnmpV2cSysDescrPacket(community: string, requestId = 0x1042): Buffer {
  // OID 1.3.6.1.2.1.1.1.0 (sysDescr.0) = 2b 06 01 02 01 01 01 00
  const sysDescrOid = berWrap(0x06, Buffer.from([0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00]));
  const nullVal = Buffer.from([0x05, 0x00]);
  const varBind = berWrap(0x30, Buffer.concat([sysDescrOid, nullVal]));
  const varBindList = berWrap(0x30, varBind);
  const reqIdBuf = berWrap(
    0x02,
    Buffer.from([(requestId >> 24) & 0xff, (requestId >> 16) & 0xff, (requestId >> 8) & 0xff, requestId & 0xff])
  );
  const errZero = berWrap(0x02, Buffer.from([0x00]));
  const getRequestPdu = berWrap(0xa0, Buffer.concat([reqIdBuf, errZero, errZero, varBindList]));
  const versionV2c = berWrap(0x02, Buffer.from([0x01]));
  const commOctet = berWrap(0x04, Buffer.from(community, 'utf8'));
  return berWrap(0x30, Buffer.concat([versionV2c, commOctet, getRequestPdu]));
}

export function parseSnmpV2cSysDescrResponse(buf: Buffer): { ok: boolean; sysDescr?: string } {
  if (!buf || buf.length < 12 || buf[0] !== 0x30) return { ok: false };
  // Locate GetResponse PDU (0xa2)
  const pduIdx = buf.indexOf(0xa2);
  if (pduIdx === -1 || pduIdx + 4 >= buf.length) return { ok: false };
  // Find error-status integer (0x02 0x01 <val>) after request-id integer
  let cursor = pduIdx + 2;
  if (buf[pduIdx + 1] & 0x80) cursor += buf[pduIdx + 1] & 0x7f;
  // Skip request-id TLV
  if (buf[cursor] !== 0x02) return { ok: false };
  cursor += 2 + buf[cursor + 1];
  // error-status
  if (buf[cursor] !== 0x02 || buf[cursor + 1] < 1) return { ok: false };
  const errStatus = buf[cursor + 2];
  if (errStatus !== 0) return { ok: false };
  // Locate sysDescr OID bytes and read following OctetString (0x04)
  const oidNeedle = Buffer.from([0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00]);
  const oidPos = buf.indexOf(oidNeedle, cursor);
  if (oidPos === -1) return { ok: true };
  const valPos = oidPos + oidNeedle.length;
  if (valPos + 2 < buf.length && buf[valPos] === 0x04) {
    let len = buf[valPos + 1];
    let textStart = valPos + 2;
    if (len & 0x80) {
      const octets = len & 0x7f;
      len = 0;
      for (let i = 0; i < octets && textStart + i < buf.length; i++) {
        len = (len << 8) | buf[textStart + i];
      }
      textStart += octets;
    }
    const text = buf
      .subarray(textStart, Math.min(buf.length, textStart + len))
      .toString('utf8')
      .replace(/[\0\r\n]+/g, ' ')
      .trim();
    return { ok: true, sysDescr: text ? text.slice(0, 160) : undefined };
  }
  return { ok: true };
}

function sendUdpPacket(host: string, port: number, packet: Buffer, timeoutMs = 2500): Promise<Buffer> {
  const cleanHost = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  const family = net.isIPv6(cleanHost) ? 'udp6' : 'udp4';
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket(family);
    let settled = false;
    const finish = (err?: Error, data?: Buffer) => {
      if (settled) return;
      settled = true;
      try {
        socket.close();
      } catch {
        // ignore
      }
      if (err) reject(err);
      else if (data) resolve(data);
    };
    const timer = setTimeout(() => {
      finish(new Error(`UDP/${port} timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    socket.once('message', (msg) => {
      clearTimeout(timer);
      finish(undefined, msg);
    });
    socket.once('error', (err) => {
      clearTimeout(timer);
      finish(err);
    });
    socket.connect(port, cleanHost, () => {
      socket.send(packet, (sendErr) => {
        if (sendErr) {
          clearTimeout(timer);
          finish(sendErr);
        }
      });
    });
  });
}

async function runSnmpInventoryScan(
  host: string,
  port: number,
  ctx: VaultedCredentialContext
): Promise<RemoteScanOutcome> {
  const now = new Date().toISOString();
  const { cred, secrets } = ctx;

  // SNMPv3: try ephemeral SNMPCONFPATH with snmpget if installed (no secrets on argv!), else UDP USM probe
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-snmp-'));
  try {
    try {
      fs.chmodSync(tmpDir, 0o700);
    } catch {
      // ignore on win32
    }
    const snmpCfg = cred.snmpConfig;
    const secLevel = snmpCfg?.securityLevel || 'authPriv';
    const authProto = snmpCfg?.authProtocol === 'SHA-512'
      ? 'SHA-512'
      : snmpCfg?.authProtocol === 'SHA-256'
        ? 'SHA-256'
        : snmpCfg?.authProtocol === 'MD5'
          ? 'MD5'
          : 'SHA';
    const privProto = snmpCfg?.privProtocol === 'AES-256' || snmpCfg?.privProtocol === 'AES-128'
      ? 'AES'
      : snmpCfg?.privProtocol === 'DES'
        ? 'DES'
        : 'AES';

    const confLines = [
      'defVersion 3',
      `defSecurityLevel ${secLevel}`,
      ...(cred.username?.trim() ? [`defSecurityName ${cred.username.trim()}`] : []),
      ...(secLevel !== 'noAuthNoPriv' && secrets.authPassphrase
        ? [`defAuthType ${authProto}`, `defAuthPassphrase ${secrets.authPassphrase}`]
        : []),
      ...(secLevel === 'authPriv' && secrets.privPassphrase
        ? [`defPrivType ${privProto}`, `defPrivPassphrase ${secrets.privPassphrase}`]
        : []),
      ...(snmpCfg?.contextName ? [`defContext ${snmpCfg.contextName}`] : []),
    ];
    fs.writeFileSync(path.join(tmpDir, 'snmp.conf'), `${confLines.join('\n')}\n`, { mode: 0o600 });

    const execRes = await spawnWithEnv(
      'snmpget',
      ['-Oqv', '-t', '2', '-r', '1', `udp:${host}:${port}`, '1.3.6.1.2.1.1.1.0'],
      { SNMPCONFPATH: tmpDir },
      6000
    );

    if (!execRes.enoent) {
      if (execRes.code === 0) {
        const sysDescr = execRes.stdout.replace(/[\0\r\n]+/g, ' ').trim().slice(0, 160) || undefined;
        return {
          result: {
            reachable: true,
            adapterName: 'Credentialed SNMPv3 Scan',
            osOrFirmwareVersion: sysDescr,
            timestamp: now,
          },
          credentialUsed: true,
          credentialRefId: cred.id,
          credentialName: cred.name,
          credentialVerified: true,
          credentialDetail: sysDescr
            ? `SNMPv3 USM authenticated (${sysDescr.slice(0, 80)})`
            : `SNMPv3 USM authenticated on UDP/${port}`,
          collectedOsVersion: sysDescr,
        };
      }
      const errClean = execRes.stderr.replace(/[\r\n]+/g, ' ').trim().slice(0, 200);
      const authFailed = /authentication failure|decryption error|unknown user name|wrong digest/i.test(errClean);
      return {
        result: {
          reachable: false,
          adapterName: 'Credentialed SNMPv3 Scan',
          error: errClean || `SNMPv3 query failed on UDP/${port}`,
          timestamp: now,
        },
        credentialUsed: true,
        credentialRefId: cred.id,
        credentialName: cred.name,
        credentialVerified: authFailed ? false : undefined,
        credentialDetail: errClean || `SNMPv3 query failed on UDP/${port}`,
      };
    }

    // Fallback: built-in Node UDP USM discovery probe
    const udp = await probeSnmpV3Udp(host, port, 2500);
    return {
      result: {
        reachable: udp.reachable,
        adapterName: 'SNMPv3 USM Discovery',
        error: udp.reachable ? undefined : udp.error,
        timestamp: now,
      },
      credentialUsed: true,
      credentialRefId: cred.id,
      credentialName: cred.name,
      credentialVerified: udp.reachable,
      credentialDetail: udp.reachable
        ? `SNMPv3 USM engine responded on UDP/${port} (${udp.latencyMs}ms; vault payload verified)`
        : udp.error || `UDP/${port} unreachable`,
    };
  } finally {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
}

function probeTlsHandshake(host: string, port: number, timeoutMs = 3000): Promise<{ ok: boolean; error?: string }> {
  const cleanHost = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  return new Promise((resolve) => {
    let settled = false;
    const sock = tls.connect({
      host: cleanHost,
      port,
      servername: net.isIP(cleanHost) ? undefined : cleanHost,
      rejectUnauthorized: false,
      timeout: timeoutMs,
    });
    const finish = (ok: boolean, error?: string) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      resolve({ ok, error });
    };
    sock.once('secureConnect', () => finish(true));
    sock.once('timeout', () => finish(false, `TLS/${port} handshake timed out after ${timeoutMs}ms`));
    sock.once('error', (err) => finish(false, `TLS/${port} ${err.message}`));
  });
}

export interface RawRemoteWindowsPayload {
  ok?: boolean;
  transport?: string | null;
  os?: string | null;
  hostname?: string | null;
  hardware?: RawWinHwPayload | null;
  software?: RawWinSwItem[];
  error?: string | null;
}

export function normalizeRemoteWindowsCollectorPayload(
  parsed: RawRemoteWindowsPayload,
  nowIso: string,
  sourceLabel: string
): {
  osOrFirmwareVersion?: string;
  hostname?: string;
  manufacturer?: string;
  model?: string;
  serialNumber?: string;
  primaryMac?: string;
  hardware?: AssetHardwareDetails;
  software: CollectedSoftwareItem[];
} {
  const software = normalizeWindowsSoftwareItems(parsed.software || [], sourceLabel);
  if (parsed.hardware && typeof parsed.hardware === 'object') {
    const built = buildRemoteWindowsAssetHardware(parsed.hardware, nowIso, sourceLabel);
    return {
      osOrFirmwareVersion: built.osOrFirmwareVersion || cleanStr(parsed.os) || undefined,
      hostname: cleanStr(parsed.hostname) || undefined,
      manufacturer: built.manufacturer || undefined,
      model: built.model || undefined,
      serialNumber: built.serialNumber || undefined,
      primaryMac: built.primaryMac || undefined,
      hardware: built.hardware,
      software,
    };
  }
  return {
    osOrFirmwareVersion: cleanStr(parsed.os) || undefined,
    hostname: cleanStr(parsed.hostname) || undefined,
    software,
  };
}

export function isWindowsAssetForAgentlessScan(asset: Asset): boolean {
  return (
    asset.assetType === 'Windows Desktop' ||
    asset.assetType === 'Windows Laptop' ||
    asset.assetType === 'Windows Server' ||
    asset.assetType === 'Virtual Machine' ||
    asset.connectionMethod === 'AD / WinRM' ||
    asset.connectionMethod === 'WMI / CIM'
  );
}

async function runWinRmOrWmiScan(
  host: string,
  port: number,
  ctx: VaultedCredentialContext | null,
  fallbackIp?: string
): Promise<RemoteScanOutcome> {
  const now = new Date().toISOString();
  const cred = ctx?.cred ?? null;
  const secrets = ctx?.secrets;
  const rawUsername = cred?.username?.trim() || '';
  const username =
    rawUsername && cred?.domain?.trim() && !/[\\@]/.test(rawUsername)
      ? cred.domain.includes('.')
        ? `${rawUsername}@${cred.domain.trim()}`
        : `${cred.domain.trim()}\\${rawUsername}`
      : rawUsername;

  if (
    os.platform() === 'win32' &&
    !(cred?.protocol === 'Domain User / Password' && port === 445)
  ) {
    const pass = secrets?.password || secrets?.rawSecret || '';
    const authMode = !cred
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
    const stdinPayload = JSON.stringify({
      host,
      fallbackIp: safeFallbackIp,
      port,
      username,
      password: pass,
      authMode,
      useSsl,
    });

    // Keep script compact (< 11 KB) so it stays far under Windows CreateProcessW 32KB argv limit
    // with zero temp files, zero -EncodedCommand, and zero -ExecutionPolicy Bypass.
    const psScript = `
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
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
function Collect-Win($s,$targetName){
  $ErrorActionPreference='SilentlyContinue'
  function Q($c,$f){
    try{
      if($s){if($f){return @(Get-CimInstance -CimSession $s -ClassName $c -Filter $f -ErrorAction Stop)};return @(Get-CimInstance -CimSession $s -ClassName $c -ErrorAction Stop)}
      if($f){return @(Get-CimInstance -ClassName $c -Filter $f -ErrorAction Stop)};return @(Get-CimInstance -ClassName $c -ErrorAction Stop)
    }catch{
      if(-not $s){try{if($f){return @(Get-WmiObject -Class $c -Filter $f -ErrorAction Stop)};return @(Get-WmiObject -Class $c -ErrorAction Stop)}catch{}}
      return @()
    }
  }
  $os=Q 'Win32_OperatingSystem' $null|Select-Object -First 1
  if(-not $os){return $null}
  $cs=Q 'Win32_ComputerSystem' $null|Select-Object -First 1
  $csp=Q 'Win32_ComputerSystemProduct' $null|Select-Object -First 1
  $enc=Q 'Win32_SystemEnclosure' $null|Select-Object -First 1
  $bios=Q 'Win32_BIOS' $null|Select-Object -First 1
  $bb=Q 'Win32_BaseBoard' $null|Select-Object -First 1
  $cpus=Q 'Win32_Processor' $null
  $mem=Q 'Win32_PhysicalMemory' $null
  $bat=Q 'Win32_Battery' $null|Select-Object -First 1
  $cv=if(-not $s){Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' -ErrorAction SilentlyContinue}else{$null}
  $pd=@(Q 'Win32_DiskDrive' $null|ForEach-Object{[PSCustomObject]@{model=[string]$_.Model;mediaType=[string]$_.MediaType;busType=[string]$_.InterfaceType;sizeGb=[math]::Round([double]$_.Size/1GB,2);serialNumber=[string]$_.SerialNumber;healthStatus=[string]$_.Status;firmwareVersion=[string]$_.FirmwareRevision}})
  $ld=@(Q 'Win32_LogicalDisk' 'DriveType=3'|Where-Object{$_.Size -and [double]$_.Size -gt 0}|ForEach-Object{$t=[math]::Round([double]$_.Size/1GB,2);$fr=[math]::Round([double]$_.FreeSpace/1GB,2);$us=[math]::Round([math]::Max(0,$t-$fr),2);[PSCustomObject]@{device=[string]$_.DeviceID;mount=[string]$_.DeviceID;label=[string]$_.VolumeName;filesystem=[string]$_.FileSystem;totalGb=$t;usedGb=$us;freeGb=$fr;usedPercent=if($t -gt 0){[math]::Round(($us/$t)*100,1)}else{0}}})
  $gpus=@(Q 'Win32_VideoController' $null|ForEach-Object{[PSCustomObject]@{name=[string]$_.Name;vendor=[string]$_.AdapterCompatibility;vramMb=if($_.AdapterRAM -and [double]$_.AdapterRAM -gt 0){[math]::Round([double]$_.AdapterRAM/1MB,0)}else{$null};driverVersion=[string]$_.DriverVersion;driverDate=[string]$_.DriverDate}})
  $mems=@($mem|ForEach-Object{[PSCustomObject]@{slot=[string]$(if($_.DeviceLocator){$_.DeviceLocator}else{$_.BankLabel});capacityGb=[math]::Round([double]$_.Capacity/1GB,2);speedMhz=if($_.ConfiguredClockSpeed){[int]$_.ConfiguredClockSpeed}elseif($_.Speed){[int]$_.Speed}else{$null};smbiosMemoryType=if($_.SMBIOSMemoryType){[int]$_.SMBIOSMemoryType}else{$null};manufacturer=[string]$_.Manufacturer;partNumber=[string]$_.PartNumber;serialNumber=[string]$_.SerialNumber}})
  $nics=@(Q 'Win32_NetworkAdapterConfiguration' 'IPEnabled=TRUE'|ForEach-Object{$ip=@($_.IPAddress|Where-Object{$_ -and $_ -notmatch ':'})|Select-Object -First 1;$gw=if($_.DefaultIPGateway){[string]($_.DefaultIPGateway|Select-Object -First 1)}else{$null};$dns=if($_.DNSServerSearchOrder){@($_.DNSServerSearchOrder|Where-Object{$_}|Select-Object -First 4)}else{@()};[PSCustomObject]@{name=[string]$_.Description;description=[string]$_.Description;ip=[string]$ip;mac=[string]$_.MACAddress;status='Up';gateway=$gw;dnsServers=$dns}})
  $drvs=@();$sd=@{}
  foreach($d in (Q 'Win32_PnPSignedDriver' 'DeviceName IS NOT NULL')){
    $dn=[string]$d.DeviceName;$dv=[string]$d.DriverVersion
    if(-not $dn -or (-not $dv -and -not $d.DriverProviderName)){continue}
    $dk="$($dn.ToLower())|$dv";if($sd.ContainsKey($dk)){continue};$sd[$dk]=$true
    $hw=if($d.HardWareID -is [array]){[string]($d.HardWareID|Select-Object -First 1)}else{[string]$d.HardWareID}
    $drvs+=[PSCustomObject]@{deviceName=$dn;deviceClass=[string]$d.DeviceClass;provider=[string]$d.DriverProviderName;driverVersion=$dv;driverDate=[string]$d.DriverDate;signer=[string]$d.Signer;infName=[string]$d.InfName;hardwareId=$hw}
    if($drvs.Count -ge 250){break}
  }
  $c1=$cpus|Select-Object -First 1
  $tc=($cpus|Measure-Object -Property NumberOfCores -Sum).Sum
  $tt=($cpus|Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum
  $bn=if($os.BuildNumber){[string]$os.BuildNumber}elseif($cv){[string]$cv.CurrentBuildNumber}else{$null}
  $ubr=if($cv -and $null -ne $cv.UBR){[string]$cv.UBR}else{$null}
  $fb=if($bn -and $ubr){"$bn.$ubr"}else{$bn}
  $cc=if($enc -and $enc.ChassisTypes){[int]($enc.ChassisTypes|Select-Object -First 1)}else{$null}
  $bo=if($bat){[PSCustomObject]@{chargePercent=if($null -ne $bat.EstimatedChargeRemaining){[int]$bat.EstimatedChargeRemaining}else{$null};statusCode=if($null -ne $bat.BatteryStatus){[int]$bat.BatteryStatus}else{$null};designCapacityMwh=if($bat.DesignCapacity){[int]$bat.DesignCapacity}else{$null}}}else{$null}
  $sw=New-Object System.Collections.Generic.List[object]
  if(-not $s){
    foreach($rp in @('HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*')){
      Get-ItemProperty -Path $rp -ErrorAction SilentlyContinue|Where-Object{$_.DisplayName}|Select-Object -First 400|ForEach-Object{
        $sz=if($_.EstimatedSize -and [double]$_.EstimatedSize -gt 0){[math]::Round([double]$_.EstimatedSize/1024,2)}else{$null}
        $sw.Add([PSCustomObject]@{name=[string]$_.DisplayName;version=[string]$_.DisplayVersion;vendor=[string]$_.Publisher;installPath=[string]$_.InstallLocation;sizeMb=$sz;source='Remote Registry';sourceCategory='Registry'})
      }
    }
  }else{
    $regOk=$false
    try{
      $rk=[Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine',[string]$(if($targetName){$targetName}else{$s.ComputerName}))
      foreach($sp in @('SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall','SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall')){
        $sk=$rk.OpenSubKey($sp);if(-not $sk){continue}
        foreach($n in ($sk.GetSubKeyNames()|Select-Object -First 400)){
          $item=$sk.OpenSubKey($n);if(-not $item){continue}
          $dn=[string]$item.GetValue('DisplayName');if($dn){
            $sw.Add([PSCustomObject]@{name=$dn;version=[string]$item.GetValue('DisplayVersion');vendor=[string]$item.GetValue('Publisher');source='Remote Registry';sourceCategory='Registry'})
            $regOk=$true
          }
          $item.Close()
        }
        $sk.Close()
      }
      $rk.Close()
    }catch{}
    if(-not $regOk){
      foreach($sp in @('SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall','SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall')){
        try{
          $en=Invoke-CimMethod -CimSession $s -Namespace 'root\\default' -ClassName 'StdRegProv' -MethodName 'EnumKey' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$sp} -ErrorAction Stop
          foreach($n in ($en.sNames|Select-Object -First 180)){
            $kp="$sp\\$n"
            $dr=Invoke-CimMethod -CimSession $s -Namespace 'root\\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='DisplayName'} -ErrorAction SilentlyContinue
            if(-not $dr.sValue){continue}
            $vr=Invoke-CimMethod -CimSession $s -Namespace 'root\\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='DisplayVersion'} -ErrorAction SilentlyContinue
            $pr=Invoke-CimMethod -CimSession $s -Namespace 'root\\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='Publisher'} -ErrorAction SilentlyContinue
            $sw.Add([PSCustomObject]@{name=[string]$dr.sValue;version=[string]$vr.sValue;vendor=[string]$pr.sValue;source='CIM StdRegProv';sourceCategory='Registry'})
          }
        }catch{}
      }
    }
  }
  foreach($q in (Q 'Win32_QuickFixEngineering' $null|Where-Object{$_.HotFixID}|Select-Object -First 300)){
    $sw.Add([PSCustomObject]@{name=('Windows Hotfix '+[string]$q.HotFixID);version=[string]$q.HotFixID;vendor='Microsoft Corporation';source='Win32_QuickFixEngineering';sourceCategory='On-Device'})
  }
  $hw=[PSCustomObject]@{
    systemManufacturer=[string]$cs.Manufacturer;systemModel=[string]$cs.Model;systemFamily=[string]$cs.SystemSKUNumber;domainOrWorkgroup=[string]$cs.Domain;
    hypervisorPresent=[bool]$cs.HypervisorPresent;chassisCode=$cc;productVendor=[string]$csp.Vendor;productName=[string]$csp.Name;productSerial=[string]$csp.IdentifyingNumber;
    systemUuid=[string]$csp.UUID;biosVendor=[string]$bios.Manufacturer;biosVersion=[string]$bios.SMBIOSBIOSVersion;biosReleaseDate=[string]$bios.ReleaseDate;biosSerial=[string]$bios.SerialNumber;
    boardManufacturer=[string]$bb.Manufacturer;boardProduct=[string]$bb.Product;boardSerial=[string]$bb.SerialNumber;
    cpuModel=[string]$c1.Name;cpuManufacturer=[string]$c1.Manufacturer;cpuSocket=[string]$c1.SocketDesignation;
    cpuCores=if($tc){[int]$tc}else{$null};cpuThreads=if($tt){[int]$tt}else{$null};cpuSpeedMhz=if($c1.CurrentClockSpeed){[int]$c1.CurrentClockSpeed}else{$null};cpuMaxClockMhz=if($c1.MaxClockSpeed){[int]$c1.MaxClockSpeed}else{$null};
    ramTotalMb=if($cs -and $cs.TotalPhysicalMemory){[math]::Round([double]$cs.TotalPhysicalMemory/1MB,0)}else{$null};
    ramTotalGb=if($cs -and $cs.TotalPhysicalMemory){[math]::Round([double]$cs.TotalPhysicalMemory/1GB,2)}else{$null};
    ramAvailableGb=if($os.FreePhysicalMemory){[math]::Round([double]$os.FreePhysicalMemory/1MB,2)}else{$null};
    ramModules=$mems;physicalDisks=$pd;disks=$ld;gpus=$gpus;drivers=$drvs;battery=$bo;networkInfo=$nics;
    osName=[string]$(if($os.Caption){$os.Caption}elseif($cv){$cv.ProductName}else{'Windows'});
    osVersion=[string]$(if($os.Version){$os.Version}elseif($cv){$cv.CurrentVersion}else{''});
    osBuild=$fb;osDisplayVersion=[string]$(if($cv -and $cv.DisplayVersion){$cv.DisplayVersion}elseif($cv){$cv.ReleaseId}else{''});
    osInstallDate=[string]$os.InstallDate;osArchitecture=[string]$os.OSArchitecture
  }
  [PSCustomObject]@{os="$($os.Caption) ($($os.Version))";hostname=[string]$cs.Name;hardware=$hw;software=$sw.ToArray()}
}
function Short-Err($m){
  if(-not $m){return 'unknown error'}
  $x=([string]$m -replace '[\\r\\n]+',' ' -replace '\\s*For more information, see the about_Remote_Troubleshooting.*$','' -replace '\\s*Verify that the service on the destination is running.*$','' -replace '\\s*Consult the logs and documentation.*$','').Trim()
  if($x.Length -gt 180){return $x.Substring(0,180)}
  return $x
}
$errs=@()
foreach($t in $targets){
  $wsManDown=$false
  $authList=if($auth -eq 'Default' -and -not $cred){@('Kerberos','Default')}elseif($auth -eq 'Default'){@('Default','Negotiate')}else{@($auth)}
  foreach($am in $authList){
    try{
      $ia=@{ComputerName=$t;Port=$tPort;Authentication=$am;ScriptBlock=(Get-Command Collect-Win).ScriptBlock}
      if($cred){$ia['Credential']=$cred}
      if($ssl){$ia['UseSSL']=$true}
      $r=Invoke-Command @ia
      if($r -and $r.hardware){
        [PSCustomObject]@{ok=$true;transport='WinRM';os=[string]$r.os;hostname=[string]$r.hostname;hardware=$r.hardware;software=$r.software;error=$null}|ConvertTo-Json -Depth 6 -Compress
        exit 0
      }
      $errs+="WinRM/$am($t): empty result"
    }catch{
      $sm=Short-Err $_.Exception.Message
      $errs+="WinRM/$am($t): $sm"
      if($sm -match 'cannot connect to the destination|WinRM service|connection.*refused|timed out'){
        $wsManDown=$true
        break
      }
    }
  }
  $protos=if($wsManDown){@('Dcom')}else{@('WSMan','Dcom')}
  foreach($proto in $protos){
    $cim=$null
    try{
      $ca=@{ComputerName=$t;ErrorAction='Stop'}
      if($cred){$ca['Credential']=$cred}
      if($proto -eq 'Dcom'){$ca['SessionOption']=(New-CimSessionOption -Protocol Dcom)}
      $cim=New-CimSession @ca
      $r=Collect-Win $cim $t
      if($r -and $r.hardware){
        $tr=if($proto -eq 'Dcom'){'WMI / CIM (DCOM)'}else{'CIM / WSMan'}
        [PSCustomObject]@{ok=$true;transport=$tr;os=[string]$r.os;hostname=[string]$r.hostname;hardware=$r.hardware;software=$r.software;error=$null}|ConvertTo-Json -Depth 6 -Compress
        exit 0
      }
      $errs+="CIM/$proto($t): no Win32_OperatingSystem data"
    }catch{$errs+="CIM/$proto($t): $(Short-Err $_.Exception.Message)"}finally{if($cim){try{Remove-CimSession -CimSession $cim -ErrorAction SilentlyContinue}catch{}}}
  }
}
[PSCustomObject]@{ok=$false;transport=$null;os=$null;hostname=$null;hardware=$null;software=@();error=($errs -join ' | ')}|ConvertTo-Json -Depth 3 -Compress
`.trim();

    let psRes = await runPowerShellPlain('powershell.exe', psScript, 90_000, 24 * 1024 * 1024, undefined, stdinPayload);
    let parsed = parseJsonSafe<RawRemoteWindowsPayload>(psRes.stdout);

    if (!parsed) {
      psRes = await runPowerShellPlain('pwsh.exe', psScript, 90_000, 24 * 1024 * 1024, undefined, stdinPayload);
      parsed = parseJsonSafe<RawRemoteWindowsPayload>(psRes.stdout);
    }

    if (parsed?.ok) {
      const transportLabel = parsed.transport || (cred ? cred.protocol : 'Windows Integrated Auth (WinRM/CIM)');
      const normalized = normalizeRemoteWindowsCollectorPayload(parsed, now, transportLabel);
      const drvCount = normalized.hardware?.drivers?.length ?? 0;
      const kbCount = normalized.software.filter((s) => s.source === 'Win32_QuickFixEngineering').length;
      return {
        result: {
          reachable: true,
          adapterName: cred ? `Credentialed ${transportLabel}` : transportLabel,
          osOrFirmwareVersion: normalized.osOrFirmwareVersion,
          timestamp: now,
        },
        credentialUsed: Boolean(cred),
        credentialRefId: cred?.id,
        credentialName: cred?.name,
        credentialVerified: cred ? true : undefined,
        credentialDetail: `${transportLabel} authenticated on ${host} (${normalized.software.length} apps/KBs, ${kbCount} KBs, ${drvCount} drivers)`,
        collectedOsVersion: normalized.osOrFirmwareVersion,
        collectedHostname: normalized.hostname,
        collectedManufacturer: normalized.manufacturer,
        collectedModel: normalized.model,
        collectedSerial: normalized.serialNumber,
        collectedPrimaryMac: normalized.primaryMac,
        collectedHardware: normalized.hardware,
        collectedSoftware: normalized.software,
      };
    }

    const errMsg =
      parsed?.error ||
      psRes.stderr.trim() ||
      psRes.errorMessage ||
      'Windows remote WinRM/CIM execution failed';
    const friendlyErr = formatFriendlyWindowsScanError(errMsg, {
      host,
      hasCredentials: Boolean(cred),
      purpose: 'inventory',
    });
    return {
      result: {
        reachable: false,
        adapterName: cred ? `Credentialed ${cred.protocol}` : 'Windows WinRM / CIM',
        error: friendlyErr,
        timestamp: now,
      },
      credentialUsed: Boolean(cred),
      credentialRefId: cred?.id,
      credentialName: cred?.name,
      credentialVerified: cred ? false : undefined,
      credentialDetail: friendlyErr.slice(0, 240),
    };
  }

  if (!cred) {
    return {
      result: {
        reachable: false,
        adapterName: 'Windows WinRM / CIM',
        error: 'Remote WinRM/CIM scan without endpoint agent requires running PatchPilot on a domain-joined Windows host or assigning an On-Prem Connector.',
        timestamp: now,
      },
      credentialUsed: false,
    };
  }

  // Cross-platform control-plane fallback: TCP/TLS transport probe + vault credential readiness check
  const tcp = await probeTcpPort(host, port, 2500);
  if (!tcp.reachable) {
    return {
      result: {
        reachable: false,
        adapterName: `${cred.protocol} Probe`,
        error: tcp.error,
        timestamp: now,
      },
      credentialUsed: true,
      credentialRefId: cred.id,
      credentialName: cred.name,
      credentialVerified: false,
      credentialDetail: tcp.error || `TCP/${port} unreachable`,
    };
  }

  if (cred.useTls || port === 5986) {
    const tlsRes = await probeTlsHandshake(host, port, 3000);
    if (!tlsRes.ok) {
      return {
        result: {
          reachable: false,
          adapterName: `${cred.protocol} TLS Probe`,
          error: tlsRes.error,
          timestamp: now,
        },
        credentialUsed: true,
        credentialRefId: cred.id,
        credentialName: cred.name,
        credentialVerified: false,
        credentialDetail: tlsRes.error || `TLS/${port} failed`,
      };
    }
  }

  return {
    result: {
      reachable: true,
      adapterName: `${cred.protocol} (Transport Verified)`,
      timestamp: now,
    },
    credentialUsed: true,
    credentialRefId: cred.id,
    credentialName: cred.name,
    credentialVerified: true,
    credentialDetail: `${cred.useTls || port === 5986 ? 'TLS' : 'TCP'}/${port} reachable (${tcp.latencyMs}ms); vaulted ${cred.protocol} ready for Windows connector`,
  };
}

export async function discoverRemoteAssetWithCredential(
  asset: Asset,
  ctx: VaultedCredentialContext | null,
  fallbackDiscover: (asset: Asset) => Promise<DiscoveryResult>
): Promise<RemoteScanOutcome> {
  const now = new Date().toISOString();
  const isWinCred =
    ctx?.cred.protocol === 'Domain User / Password' ||
    ctx?.cred.protocol === 'WinRM / Kerberos' ||
    ctx?.cred.protocol === 'WinRM / NTLM' ||
    ctx?.cred.protocol === 'AD / LDAP Bind';
  const preferHostname = isWinCred || isWindowsAssetForAgentlessScan(asset);
  const { host, explicitPort, fallbackIp } = extractPrimaryTargetHost(asset, preferHostname);

  if (!isSafeRemoteHost(host)) {
    const msg = `Blocked scan against invalid or restricted target address "${host}".`;
    return {
      result: {
        reachable: false,
        adapterName: ctx ? ctx.cred.protocol : 'NetworkProbeAdapter',
        error: msg,
        timestamp: now,
      },
      credentialUsed: Boolean(ctx),
      credentialRefId: ctx?.cred.id,
      credentialName: ctx?.cred.name,
      credentialVerified: ctx ? false : undefined,
      credentialDetail: msg,
    };
  }

  // Uncredentialed asset on domain-joined Windows -> try Integrated Windows Auth WinRM/CIM first
  if (!ctx) {
    if (os.platform() === 'win32' && isWindowsAssetForAgentlessScan(asset)) {
      const winOutcome = await runWinRmOrWmiScan(host, explicitPort ?? 5985, null, fallbackIp);
      if (winOutcome.result.reachable) {
        return winOutcome;
      }
      const tcpRes = await fallbackDiscover(asset);
      return {
        result: {
          ...tcpRes,
          adapterName: tcpRes.reachable ? 'TCP Reachable (Login / Access Required)' : tcpRes.adapterName,
          error: tcpRes.reachable
            ? formatFriendlyWindowsScanError(winOutcome.result.error, {
                host,
                hasCredentials: false,
                reachable: true,
                purpose: 'inventory',
              })
            : winOutcome.result.error || tcpRes.error,
        },
        credentialUsed: false,
      };
    }
    const res = await fallbackDiscover(asset);
    return {
      result: res,
      credentialUsed: false,
    };
  }

  const { cred, hasSecret } = ctx;
  const def = getProtocolDefinition(cred.protocol);
  const port = explicitPort ?? cred.port ?? (cred.useTls && def.tlsPort ? def.tlsPort : def.defaultPort);

  if (!hasSecret) {
    const msg = `Bound vaulted credential "${cred.name}" (${cred.protocol}) is missing required secret material.`;
    return {
      result: {
        reachable: false,
        adapterName: cred.protocol,
        error: msg,
        timestamp: now,
      },
      credentialUsed: true,
      credentialRefId: cred.id,
      credentialName: cred.name,
      credentialVerified: false,
      credentialDetail: msg,
    };
  }

  switch (cred.protocol) {
    case 'SSH Ed25519':
    case 'SSH Password':
      return runSshInventoryScan(host, port, ctx);

    case 'Vendor API Token':
      return runHttpApiOrBmcScan(host, port, ctx);

    case 'SNMPv3':
      return runSnmpInventoryScan(host, port, ctx);

    case 'Domain User / Password':
    case 'WinRM / Kerberos':
    case 'WinRM / NTLM':
    case 'AD / LDAP Bind':
      return runWinRmOrWmiScan(host, port, ctx, fallbackIp);

    default: {
      const res = await fallbackDiscover(asset);
      return { result: res, credentialUsed: false };
    }
  }
}

export interface RemoteWindowsUninstallOutcome {
  attempted: boolean;
  success: boolean;
  verifiedRemoved: boolean;
  rebootRequired?: boolean;
  adapterName: string;
  commandExecuted: string;
  error?: string;
}

interface RawRemoteUninstallPayload {
  ok?: boolean;
  transport?: string;
  commandExecuted?: string;
  verifiedRemoved?: boolean;
  rebootRequired?: boolean;
  error?: string | null;
}

/**
 * Executes an agentless remote Windows software or KB uninstall directly from a Windows host
 * using WinRM (falling back to CIM/WSMan and CIM/DCOM Win32_Process.Create when WinRM 5985 is closed).
 * Credentials are passed exclusively via stdin JSON with shell:false and never persisted or logged.
 */
export async function runRemoteWindowsUninstall(
  asset: Asset,
  packageName: string,
  ctx: VaultedCredentialContext | null,
  _sourceCategory?: SoftwareSourceCategory
): Promise<RemoteWindowsUninstallOutcome> {
  const cleanName = packageName.trim();
  if (!isSafeUninstallPackageName(cleanName)) {
    return {
      attempted: true,
      success: false,
      verifiedRemoved: false,
      adapterName: 'Remote Windows Uninstall',
      commandExecuted: 'Rejected before execution',
      error: `Package name "${packageName}" failed strict safety validation.`,
    };
  }
  const protectedReason = getProtectedPackageReason(cleanName);
  if (protectedReason) {
    return {
      attempted: true,
      success: false,
      verifiedRemoved: false,
      adapterName: 'Remote Windows Uninstall',
      commandExecuted: 'Blocked by core OS package safeguard',
      error: protectedReason,
    };
  }

  if (os.platform() !== 'win32') {
    return {
      attempted: false,
      success: false,
      verifiedRemoved: false,
      adapterName: 'Remote Windows Uninstall',
      commandExecuted: 'Skipped (non-Windows control plane)',
      error:
        'Direct remote Windows uninstall requires running PatchPilot on a domain-joined Windows host or an Online On-Premises Connector.',
    };
  }

  const { host, explicitPort, fallbackIp } = extractPrimaryTargetHost(asset, true);
  if (!isSafeRemoteHost(host)) {
    return {
      attempted: true,
      success: false,
      verifiedRemoved: false,
      adapterName: 'Remote Windows Uninstall',
      commandExecuted: 'Blocked invalid target host',
      error: `Blocked uninstall against invalid or restricted target address "${host}".`,
    };
  }

  const cred = ctx?.cred ?? null;
  const secrets = ctx?.secrets;
  const rawUsername = cred?.username?.trim() || '';
  const username =
    rawUsername && cred?.domain?.trim() && !/[\\@]/.test(rawUsername)
      ? cred.domain.includes('.')
        ? `${rawUsername}@${cred.domain.trim()}`
        : `${cred.domain.trim()}\\${rawUsername}`
      : rawUsername;
  const pass = secrets?.password || secrets?.rawSecret || '';
  const def = cred ? getProtocolDefinition(cred.protocol) : null;
  const port =
    explicitPort ??
    (cred?.protocol === 'Domain User / Password' && cred.port === 445 ? 5985 : cred?.port) ??
    (cred?.useTls && def?.tlsPort ? def.tlsPort : def?.defaultPort === 445 ? 5985 : def?.defaultPort) ??
    5985;
  const authMode = !cred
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
  const kbId = extractKbId(cleanName) || '';

  const stdinPayload = JSON.stringify({
    host,
    fallbackIp: safeFallbackIp,
    port,
    username,
    password: pass,
    authMode,
    useSsl,
    packageName: cleanName,
    kbId,
  });

  const psScript = buildRemoteUninstallPowerShellScript();

  let psRes = await runPowerShellPlain('powershell.exe', psScript, 180_000, 4 * 1024 * 1024, undefined, stdinPayload);
  let parsed = parseJsonSafe<RawRemoteUninstallPayload>(psRes.stdout);

  if (!parsed) {
    psRes = await runPowerShellPlain('pwsh.exe', psScript, 180_000, 4 * 1024 * 1024, undefined, stdinPayload);
    parsed = parseJsonSafe<RawRemoteUninstallPayload>(psRes.stdout);
  }

  if (parsed?.ok && parsed.verifiedRemoved) {
    return {
      attempted: true,
      success: true,
      verifiedRemoved: true,
      rebootRequired: Boolean(parsed.rebootRequired),
      adapterName: parsed.transport ? `Remote ${parsed.transport}` : 'Remote Windows Uninstall',
      commandExecuted: parsed.commandExecuted || cleanName,
    };
  }

  const errMsg =
    parsed?.error ||
    psRes.stderr?.trim() ||
    `Remote uninstall failed on ${host} (no WinRM/CIM/DCOM response).`;
  return {
    attempted: true,
    success: false,
    verifiedRemoved: false,
    rebootRequired: Boolean(parsed?.rebootRequired),
    adapterName: parsed?.transport ? `Remote ${parsed.transport}` : 'Remote Windows Uninstall',
    commandExecuted: parsed?.commandExecuted || 'WinRM/CIM remote uninstall',
    error: errMsg.slice(0, 900),
  };
}

/**
 * Built with String.raw so PowerShell regex tokens (\d, \s, \., \{, \}) are preserved verbatim
 * and never stripped by JS template-literal escaping.
 */
export function buildRemoteUninstallPowerShellScript(): string {
  return String.raw`
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8
$cfg=([Console]::In.ReadLine()|ConvertFrom-Json)
$targets=@([string]$cfg.host)
if($cfg.fallbackIp -and [string]$cfg.fallbackIp -ne [string]$cfg.host){$targets+=[string]$cfg.fallbackIp}
$tPort=[int]$cfg.port
$u=[string]$cfg.username
$p=[string]$cfg.password
$auth=if($cfg.authMode){[string]$cfg.authMode}else{'Default'}
$ssl=[bool]$cfg.useSsl
$pkg=[string]$cfg.packageName
$kb=[string]$cfg.kbId
$cred=$null
if(-not [string]::IsNullOrWhiteSpace($u) -and -not [string]::IsNullOrEmpty($p)){
  $sec=ConvertTo-SecureString -String $p -AsPlainText -Force
  $cred=New-Object System.Management.Automation.PSCredential($u,$sec)
}
function Short-Err($m){
  if(-not $m){return 'unknown error'}
  $x=([string]$m -replace '[\r\n]+',' ' -replace '\s*For more information, see the about_Remote_Troubleshooting.*$','' -replace '\s*Verify that the service on the destination is running.*$','' -replace '\s*Consult the logs and documentation.*$','').Trim()
  if($x.Length -gt 200){return $x.Substring(0,200)}
  return $x
}
function Split-Cmd($raw){
  $s=([string]$raw).Trim()
  if(-not $s){return $null}
  if($s.StartsWith('"')){
    $end=$s.IndexOf('"',1)
    if($end -gt 1){return @{exe=$s.Substring(1,$end-1).Trim();args=$s.Substring($end+1).Trim()}}
  }
  if($s -match '(?i)^(.+?\.exe)\s*(.*)$'){return @{exe=$Matches[1].Trim();args=$Matches[2].Trim()}}
  return @{exe=$s;args=''}
}
function Build-SilentCmd($entry){
  $q=[string]$entry.quiet
  $u=[string]$entry.uninst
  $wi=[int]$entry.wi
  $combo="$q $u"
  if($u -match '(?i)oarpmany\.exe["'']?\s+\/removereleaseinpatch\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?'){
    $prod=$Matches[1];$pat=$Matches[2]
    return @{exe='msiexec.exe';args="/package $prod /uninstall $pat /qn /norestart";line="msiexec.exe /package $prod /uninstall $pat /qn /norestart";isOfficePatch=$true;patchGuid=$pat;prodGuid=$prod}
  }
  $mp=if($combo -match '(?i)\/(?:package|i)\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?'){$Matches[1]}else{$null}
  $mx=if($combo -match '(?i)\/(?:uninstall|x)\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?'){$Matches[1]}else{$null}
  if($mp -and $mx -and ($mp.ToLowerInvariant() -ne $mx.ToLowerInvariant()) -and ($combo -match '(?i)msiexec')){
    return @{exe='msiexec.exe';args="/package $mp /uninstall $mx /qn /norestart";line="msiexec.exe /package $mp /uninstall $mx /qn /norestart";isOfficePatch=($mp -match '(?i)^\{901[456]|^\{911[456]');patchGuid=$mx;prodGuid=$mp}
  }
  if($combo -match '(\{[0-9a-fA-F-]{36}\})' -and ($wi -eq 1 -or $combo -match '(?i)msiexec')){
    $g=$Matches[1]
    return @{exe='msiexec.exe';args="/x $g /qn /norestart";line="msiexec.exe /x $g /qn /norestart";isOfficePatch=$false;patchGuid=$null;prodGuid=$g}
  }
  if($q){
    $sp=Split-Cmd $q
    if($sp){
      $ln=if($sp.args){'"'+$sp.exe+'" '+$sp.args}else{'"'+$sp.exe+'"'}
      return @{exe=$sp.exe;args=$sp.args;line=$ln;isOfficePatch=$false;patchGuid=$null;prodGuid=$null}
    }
  }
  if($u){
    $sp=Split-Cmd $u
    if($sp){
      $a=$sp.args
      $base=([System.IO.Path]::GetFileName($sp.exe)).ToLowerInvariant()
      $noBlind=$base -match '^(oarpmany|msiexec|wusa|dism|rundll32|cmd|powershell|pwsh|cscript|wscript)\.exe$'
      if(-not $noBlind -and $a -notmatch '(?i)(/quiet|/qn|/silent|/verysilent|\s/s(\s|$)|\s-s(\s|$)|^/s(\s|$)|^-s(\s|$))'){
        if($base -match '^unins\d*\.exe$'){$a=($a+' /VERYSILENT /SUPPRESSMSGBOXES /NORESTART').Trim()}
        else{$a=($a+' /S').Trim()}
      }
      $ln=if($a){'"'+$sp.exe+'" '+$a}else{'"'+$sp.exe+'"'}
      return @{exe=$sp.exe;args=$a;line=$ln;isOfficePatch=($base -eq 'oarpmany.exe');patchGuid=$null;prodGuid=$null}
    }
  }
  return $null
}
function Match-DisplayName($dn,$name,$kbId){
  if(-not $dn){return $false}
  $d=([string]$dn).Trim().ToLowerInvariant()
  $t=([string]$name).Trim().ToLowerInvariant()
  if($d -eq $t){return $true}
  if($kbId -and ($t -eq $kbId.ToLowerInvariant() -or $t -eq ('windows hotfix '+$kbId.ToLowerInvariant()))){
    if($d -match ('(?i)\b'+[regex]::Escape($kbId)+'\b')){return $true}
  }
  return $false
}
function WinRm-Uninstall($name,$kbId){
  $ErrorActionPreference='Stop'
  function Split-C($raw){
    $s=([string]$raw).Trim();if(-not $s){return $null}
    if($s.StartsWith('"')){$e=$s.IndexOf('"',1);if($e -gt 1){return @{exe=$s.Substring(1,$e-1).Trim();args=$s.Substring($e+1).Trim()}}}
    if($s -match '(?i)^(.+?\.exe)\s*(.*)$'){return @{exe=$Matches[1].Trim();args=$Matches[2].Trim()}}
    return @{exe=$s;args=''}
  }
  function Is-Match($dn,$nm,$k){
    if(-not $dn){return $false}
    $d=([string]$dn).Trim().ToLowerInvariant();$t=([string]$nm).Trim().ToLowerInvariant()
    if($d -eq $t){return $true}
    if($k -and ($t -eq $k.ToLowerInvariant() -or $t -eq ('windows hotfix '+$k.ToLowerInvariant()))){
      if($d -match ('(?i)\b'+[regex]::Escape($k)+'\b')){return $true}
    }
    return $false
  }
  # 1. Check OS hotfix (Win32_QuickFixEngineering) first when KB is present
  if($kbId -match '^KB(\d{5,8})$'){
    $dig=$Matches[1]
    $osKb=Get-HotFix -Id $kbId -ErrorAction SilentlyContinue
    if($osKb){
      $pr=Start-Process -FilePath 'wusa.exe' -ArgumentList @('/uninstall',"/kb:$dig",'/quiet','/norestart') -Wait -PassThru
      $code=[int]$pr.ExitCode
      Start-Sleep -Seconds 2
      $still=Get-HotFix -Id $kbId -ErrorAction SilentlyContinue
      if(-not $still){return [PSCustomObject]@{ok=$true;verifiedRemoved=$true;rebootRequired=($code -eq 3010);commandExecuted="wusa.exe /uninstall /kb:$dig /quiet /norestart";error=$null}}
      # Fallback for cumulative updates via DISM
      try{
        $pkgHit=Get-WindowsPackage -Online -ErrorAction SilentlyContinue|Where-Object{$_.PackageName -match ('(?i)'+[regex]::Escape($kbId)) -and $_.PackageState -eq 'Installed'}|Select-Object -First 1
        if($pkgHit){
          $dp=Start-Process -FilePath 'dism.exe' -ArgumentList @('/online','/remove-package',"/packagename:$($pkgHit.PackageName)",'/quiet','/norestart') -Wait -PassThru
          $dcode=[int]$dp.ExitCode
          $still2=Get-HotFix -Id $kbId -ErrorAction SilentlyContinue
          if(-not $still2){return [PSCustomObject]@{ok=$true;verifiedRemoved=$true;rebootRequired=($dcode -eq 3010);commandExecuted="dism.exe /online /remove-package /packagename:$($pkgHit.PackageName) /quiet /norestart";error=$null}}
          return [PSCustomObject]@{ok=$false;verifiedRemoved=$false;rebootRequired=($dcode -eq 3010);commandExecuted="dism.exe /online /remove-package /packagename:$($pkgHit.PackageName) /quiet /norestart";error="wusa.exe exited $code and dism.exe exited $dcode; $kbId is still present (reboot may be required or update is permanent)."}
        }
      }catch{}
      return [PSCustomObject]@{ok=$false;verifiedRemoved=$false;rebootRequired=($code -eq 3010);commandExecuted="wusa.exe /uninstall /kb:$dig /quiet /norestart";error="wusa.exe exited with code $code and $kbId is still present (reboot may be required or update is not removable)."}
    }
  }
  # 2. Check Uninstall registry keys (Apps, Office MSP patches, .NET/VS/SQL updates)
  $roots=@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
  $hit=$null
  foreach($r in $roots){
    foreach($it in (Get-ItemProperty -Path $r -ErrorAction SilentlyContinue)){
      if(Is-Match $it.DisplayName $name $kbId){$hit=$it;break}
    }
    if($hit){break}
  }
  if(-not $hit){return [PSCustomObject]@{ok=$false;verifiedRemoved=$false;rebootRequired=$false;commandExecuted='Registry lookup';error="Package or patch '$name' was not found in HotFix list or Uninstall registry keys."}}
  $q=[string]$hit.QuietUninstallString;$u=[string]$hit.UninstallString;$wi=if($hit.WindowsInstaller){[int]$hit.WindowsInstaller}else{0}
  $combo="$q $u";$exe='';$argStr='';$line='';$isOfficePatch=$false
  if($u -match '(?i)oarpmany\.exe["'']?\s+\/removereleaseinpatch\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?'){
    $prod=$Matches[1];$pat=$Matches[2];$exe='msiexec.exe';$argStr="/package $prod /uninstall $pat /qn /norestart";$line="msiexec.exe $argStr";$isOfficePatch=$true
  }else{
    $mp=if($combo -match '(?i)\/(?:package|i)\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?'){$Matches[1]}else{$null}
    $mx=if($combo -match '(?i)\/(?:uninstall|x)\s+["'']?(\{[0-9a-fA-F-]{36}\})["'']?'){$Matches[1]}else{$null}
    if($mp -and $mx -and ($mp.ToLowerInvariant() -ne $mx.ToLowerInvariant()) -and ($combo -match '(?i)msiexec')){
      $exe='msiexec.exe';$argStr="/package $mp /uninstall $mx /qn /norestart";$line="msiexec.exe $argStr";$isOfficePatch=($mp -match '(?i)^\{901[456]|^\{911[456]')
    }elseif($combo -match '(\{[0-9a-fA-F-]{36}\})' -and ($wi -eq 1 -or $combo -match '(?i)msiexec')){
      $g=$Matches[1];$exe='msiexec.exe';$argStr="/x $g /qn /norestart";$line="msiexec.exe $argStr"
    }elseif($q){
      $sp=Split-C $q;if($sp){$exe=$sp.exe;$argStr=$sp.args;$line=if($argStr){"$exe $argStr"}else{$exe}}
    }elseif($u){
      $sp=Split-C $u;if($sp){
        $exe=$sp.exe;$argStr=$sp.args;$base=([System.IO.Path]::GetFileName($exe)).ToLowerInvariant()
        $noBlind=$base -match '^(oarpmany|msiexec|wusa|dism|rundll32|cmd|powershell|pwsh|cscript|wscript)\.exe$'
        if(-not $noBlind -and $argStr -notmatch '(?i)(/quiet|/qn|/silent|/verysilent|\s/s(\s|$)|\s-s(\s|$)|^/s(\s|$)|^-s(\s|$))'){
          if($base -match '^unins\d*\.exe$'){$argStr=($argStr+' /VERYSILENT /SUPPRESSMSGBOXES /NORESTART').Trim()}
          else{$argStr=($argStr+' /S').Trim()}
        }
        $line=if($argStr){"$exe $argStr"}else{$exe};$isOfficePatch=($base -eq 'oarpmany.exe')
      }
    }
  }
  if(-not $exe){return [PSCustomObject]@{ok=$false;verifiedRemoved=$false;rebootRequired=$false;commandExecuted='Registry lookup';error="No uninstall command found for '$name'."}}
  $spArgs=@{FilePath=$exe;Wait=$true;PassThru=$true}
  if($argStr){$spArgs['ArgumentList']=$argStr}
  $proc=Start-Process @spArgs
  $code=[int]$proc.ExitCode
  Start-Sleep -Seconds 3
  $still=$false
  foreach($r in $roots){
    foreach($it in (Get-ItemProperty -Path $r -ErrorAction SilentlyContinue)){
      if(Is-Match $it.DisplayName $name $kbId){$still=$true;break}
    }
    if($still){break}
  }
  if($still){
    $hint=''
    if($isOfficePatch){
      $offProcs=@(Get-Process -Name OUTLOOK,WINWORD,EXCEL,POWERPNT,ONENOTE,MSACCESS -ErrorAction SilentlyContinue|Select-Object -ExpandProperty Name -Unique)
      if($offProcs.Count -gt 0){$hint=" Running Office app(s) detected: $($offProcs -join ', '). Close them and retry."}
    }elseif($code -eq 1618){$hint=' Another MSI installation is already in progress.'}
    elseif($code -eq 1603){$hint=' Windows Installer returned 1603 (app in use, reboot pending, or patch locked).'}
    return [PSCustomObject]@{ok=$false;verifiedRemoved=$false;rebootRequired=($code -eq 3010);commandExecuted=$line;error="Uninstall exited with code $code, but '$name' is still registered.$hint"}
  }
  return [PSCustomObject]@{ok=$true;verifiedRemoved=$true;rebootRequired=($code -eq 3010);commandExecuted=$line;error=$null}
}
function Find-RemoteApp($cim,$targetName,$name,$kbId){
  $subPaths=@('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
  if(-not $cred){
    try{
      $rk=[Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine',$targetName)
      try{
        foreach($sp in $subPaths){
          $uk=$rk.OpenSubKey($sp)
          if(-not $uk){continue}
          try{
            foreach($sn in $uk.GetSubKeyNames()){
              $sk=$uk.OpenSubKey($sn)
              if(-not $sk){continue}
              try{
                $dn=[string]$sk.GetValue('DisplayName','')
                if(Match-DisplayName $dn $name $kbId){
                  return [PSCustomObject]@{name=$dn;uninst=[string]$sk.GetValue('UninstallString','');quiet=[string]$sk.GetValue('QuietUninstallString','');wi=if($sk.GetValue('WindowsInstaller',$null)){[int]$sk.GetValue('WindowsInstaller',0)}else{0}}
                }
              }finally{$sk.Close()}
            }
          }finally{$uk.Close()}
        }
      }finally{$rk.Close()}
      return $null
    }catch{}
  }
  foreach($sp in $subPaths){
    try{
      $en=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'EnumKey' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$sp} -ErrorAction Stop
      foreach($sn in $en.sNames){
        $kp="$sp\$sn"
        $dr=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='DisplayName'} -ErrorAction SilentlyContinue
        if(Match-DisplayName $dr.sValue $name $kbId){
          $ur=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='UninstallString'} -ErrorAction SilentlyContinue
          $qr=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='QuietUninstallString'} -ErrorAction SilentlyContinue
          $wr=Invoke-CimMethod -CimSession $cim -Namespace 'root\default' -ClassName 'StdRegProv' -MethodName 'GetDWORDValue' -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$kp;sValueName='WindowsInstaller'} -ErrorAction SilentlyContinue
          return [PSCustomObject]@{name=[string]$dr.sValue;uninst=[string]$ur.sValue;quiet=[string]$qr.sValue;wi=if($wr.uValue){[int]$wr.uValue}else{0}}
        }
      }
    }catch{}
  }
  return $null
}
$errs=@()
foreach($t in $targets){
  $wsManDown=$false
  $authList=if($auth -eq 'Default' -and -not $cred){@('Kerberos','Default')}elseif($auth -eq 'Default'){@('Default','Negotiate')}else{@($auth)}
  foreach($am in $authList){
    try{
      $ia=@{ComputerName=$t;Port=$tPort;Authentication=$am;ScriptBlock=(Get-Command WinRm-Uninstall).ScriptBlock;ArgumentList=@($pkg,$kb)}
      if($cred){$ia['Credential']=$cred}
      if($ssl){$ia['UseSSL']=$true}
      $r=Invoke-Command @ia
      if($r){
        [PSCustomObject]@{ok=[bool]$r.ok;transport='WinRM';commandExecuted=[string]$r.commandExecuted;verifiedRemoved=[bool]$r.verifiedRemoved;rebootRequired=[bool]$r.rebootRequired;error=$r.error}|ConvertTo-Json -Compress
        exit 0
      }
      $errs+="WinRM/$am($t): empty result"
    }catch{
      $sm=Short-Err $_.Exception.Message
      $errs+="WinRM/$am($t): $sm"
      if($sm -match 'cannot connect to the destination|WinRM service|connection.*refused|timed out'){
        $wsManDown=$true
        break
      }
    }
  }
  $protos=if($wsManDown){@('Dcom')}else{@('WSMan','Dcom')}
  foreach($proto in $protos){
    $cim=$null
    try{
      $ca=@{ComputerName=$t;ErrorAction='Stop'}
      if($cred){$ca['Credential']=$cred}
      if($proto -eq 'Dcom'){$ca['SessionOption']=(New-CimSessionOption -Protocol Dcom)}
      $cim=New-CimSession @ca
      $isOsKb=$false
      $cmdLine=$null
      $isOfficePatch=$false
      $patchGuid=$null
      if($kb -match '^KB(\d{5,8})$'){
        $dig=$Matches[1]
        $hitKb=Get-CimInstance -CimSession $cim -ClassName 'Win32_QuickFixEngineering' -Filter "HotFixID='$kb'" -ErrorAction SilentlyContinue
        if($hitKb){
          $isOsKb=$true
          $cmdLine="wusa.exe /uninstall /kb:$dig /quiet /norestart"
        }
      }
      if(-not $cmdLine){
        $entry=Find-RemoteApp $cim $t $pkg $kb
        if(-not $entry){
          [PSCustomObject]@{ok=$false;transport="CIM ($proto)";commandExecuted='Remote lookup';verifiedRemoved=$false;rebootRequired=$false;error="Package or patch '$pkg' was not found in HotFix list or Uninstall registry keys on $t."}|ConvertTo-Json -Compress
          exit 0
        }
        $bc=Build-SilentCmd $entry
        if(-not $bc){
          [PSCustomObject]@{ok=$false;transport="CIM ($proto)";commandExecuted='Remote registry lookup';verifiedRemoved=$false;rebootRequired=$false;error="No uninstall command found for '$pkg' on $t."}|ConvertTo-Json -Compress
          exit 0
        }
        $cmdLine=$bc.line
        $isOfficePatch=[bool]$bc.isOfficePatch
        $patchGuid=$bc.patchGuid
      }
      $cr=Invoke-CimMethod -CimSession $cim -ClassName 'Win32_Process' -MethodName 'Create' -Arguments @{CommandLine=$cmdLine} -ErrorAction Stop
      if([uint32]$cr.ReturnValue -ne 0){
        [PSCustomObject]@{ok=$false;transport="CIM ($proto)";commandExecuted=$cmdLine;verifiedRemoved=$false;rebootRequired=$false;error="Win32_Process.Create failed on $t with ReturnValue $($cr.ReturnValue)."}|ConvertTo-Json -Compress
        exit 0
      }
      $rpid=[uint32]$cr.ProcessId
      for($i=0;$i -lt 75;$i++){
        Start-Sleep -Seconds 2
        $alive=Get-CimInstance -CimSession $cim -ClassName 'Win32_Process' -Filter "ProcessId=$rpid" -ErrorAction SilentlyContinue
        if(-not $alive){
          if($patchGuid){
            $msiChild=Get-CimInstance -CimSession $cim -ClassName 'Win32_Process' -Filter "Name='msiexec.exe'" -ErrorAction SilentlyContinue|Where-Object{$_.CommandLine -and $_.CommandLine -match [regex]::Escape($patchGuid)}
            if(-not $msiChild){break}
          }else{break}
        }
      }
      Start-Sleep -Seconds 3
      if($isOsKb){
        $stillKb=Get-CimInstance -CimSession $cim -ClassName 'Win32_QuickFixEngineering' -Filter "HotFixID='$kb'" -ErrorAction SilentlyContinue
        if($stillKb){
          [PSCustomObject]@{ok=$false;transport="CIM ($proto)";commandExecuted=$cmdLine;verifiedRemoved=$false;rebootRequired=$false;error="Uninstall launched on $t ($cmdLine), but $kb is still listed in Win32_QuickFixEngineering (reboot may be required or update is permanent)."}|ConvertTo-Json -Compress
          exit 0
        }
      }else{
        $stillApp=Find-RemoteApp $cim $t $pkg $kb
        if($stillApp){
          $hint=''
          if($isOfficePatch){
            $offRunning=@(Get-CimInstance -CimSession $cim -ClassName 'Win32_Process' -Filter "Name='OUTLOOK.EXE' OR Name='WINWORD.EXE' OR Name='EXCEL.EXE' OR Name='POWERPNT.EXE' OR Name='ONENOTE.EXE' OR Name='MSACCESS.EXE'" -ErrorAction SilentlyContinue|Select-Object -ExpandProperty Name -Unique)
            if($offRunning.Count -gt 0){$hint=" Close running Office app(s) on $t ($($offRunning -join ', ')) and retry."}
          }
          [PSCustomObject]@{ok=$false;transport="CIM ($proto)";commandExecuted=$cmdLine;verifiedRemoved=$false;rebootRequired=$false;error="Uninstall launched on $t ($cmdLine), but '$pkg' is still registered.$hint"}|ConvertTo-Json -Compress
          exit 0
        }
      }
      $tr=if($proto -eq 'Dcom'){'WMI / CIM (DCOM)'}else{'CIM / WSMan'}
      [PSCustomObject]@{ok=$true;transport=$tr;commandExecuted=$cmdLine;verifiedRemoved=$true;rebootRequired=$false;error=$null}|ConvertTo-Json -Compress
      exit 0
    }catch{$errs+="CIM/$proto($t): $(Short-Err $_.Exception.Message)"}finally{if($cim){try{Remove-CimSession -CimSession $cim -ErrorAction SilentlyContinue}catch{}}}
  }
}
[PSCustomObject]@{ok=$false;transport=$null;commandExecuted='WinRM/CIM remote uninstall';verifiedRemoved=$false;rebootRequired=$false;error=($errs -join ' | ')}|ConvertTo-Json -Compress
`.trim();
}

export interface RawWuaUpdateItem {
  title?: string | null;
  updateId?: string | null;
  type?: number | null;
  kbIds?: string[] | null;
  severity?: string | null;
  categories?: string[] | null;
  rebootRequired?: boolean | null;
  driverVerDate?: string | null;
  driverClass?: string | null;
  driverModel?: string | null;
}

interface RawPendingUpdatesPayload {
  ok?: boolean;
  transport?: string | null;
  wua?: RawWuaUpdateItem[] | null;
  wuaError?: string | null;
  wingetText?: string | null;
  wingetError?: string | null;
  error?: string | null;
}

export function normalizeRawWindowsPendingUpdates(
  rawItems: RawWuaUpdateItem[] | null | undefined
): AssetPendingUpdate[] {
  if (!Array.isArray(rawItems) || rawItems.length === 0) return [];
  const out: AssetPendingUpdate[] = [];
  const seen = new Set<string>();

  for (const item of rawItems) {
    const title = cleanStr(item?.title);
    if (!title) continue;
    const categories = Array.isArray(item.categories)
      ? item.categories.map((c) => cleanStr(c)).filter(Boolean)
      : [];
    const catJoined = categories.join(' ');
    const kbCandidate =
      (Array.isArray(item.kbIds)
        ? item.kbIds
            .map((k) => (cleanStr(k) || '').replace(/^KB/i, ''))
            .find((k) => /^\d{5,8}$/.test(k))
        : undefined) || '';
    const kbId = kbCandidate ? `KB${kbCandidate}` : extractKbId(title) || null;

    let category: PendingUpdateCategory = 'OS Patch';
    if (/\b(bios|uefi|firmware)\b/i.test(`${catJoined} ${title}`)) {
      category = 'Firmware';
    } else if (
      item.type === 2 ||
      /\bdriver(s)?\b/i.test(catJoined) ||
      Boolean(cleanStr(item.driverClass) || cleanStr(item.driverModel))
    ) {
      category = 'Driver';
    }

    const updateId = cleanStr(item.updateId);
    const id = updateId
      ? `wua-${updateId.toLowerCase()}`
      : `wua-${title.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 64)}-${(kbId || '').toLowerCase()}`;
    const dedupeKey = `${category}|${kbId || ''}|${title.toLowerCase()}`;
    if (seen.has(id) || seen.has(dedupeKey)) continue;
    seen.add(id);
    seen.add(dedupeKey);

    const severity = cleanStr(item.severity) || null;
    const availableVersion =
      category === 'Driver' ? cleanStr(item.driverVerDate) || null : null;

    out.push({
      id,
      category,
      title,
      currentVersion: null,
      availableVersion,
      kbId,
      severity,
      source: 'Windows Update',
      rebootRequired: Boolean(item.rebootRequired),
    });
  }

  return out;
}

export function parseWinGetUpgradeOutput(stdout: string | null | undefined): AssetPendingUpdate[] {
  if (!stdout || typeof stdout !== 'string') return [];

  // Normalize CRLF and strip carriage-return spinner overwrites per line
  const lines = stdout
    .replace(/\r\n/g, '\n')
    .split('\n')
    .map((raw) => {
      const segs = raw.split('\r');
      return segs[segs.length - 1] ?? '';
    })
    .map((l) => l.replace(/\s+$/, ''));

  const joinedLower = lines.join('\n').toLowerCase();
  if (
    joinedLower.includes('no installed package found matching input criteria') ||
    joinedLower.includes('no applicable update found')
  ) {
    return [];
  }

  let headerIdx = -1;
  let idCol = -1;
  let verCol = -1;
  let availCol = -1;
  let srcCol = -1;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/\bName\s+Id\s+Version\s+Available\b/i.test(line)) {
      headerIdx = i;
      idCol = line.indexOf('Id');
      verCol = line.indexOf('Version');
      availCol = line.indexOf('Available');
      srcCol = line.indexOf('Source');
      break;
    }
  }

  if (headerIdx < 0) return [];

  let dataStart = headerIdx + 1;
  if (dataStart < lines.length && /^-{5,}$/.test(lines[dataStart].trim())) {
    dataStart++;
  }

  const out: AssetPendingUpdate[] = [];
  const seen = new Set<string>();

  for (let i = dataStart; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (
      /^\d+\s+upgrades?\s+available\b/i.test(trimmed) ||
      /^\d+\s+package\(s\)\s+have\s+version\s+numbers/i.test(trimmed) ||
      /^the following packages have an upgrade available/i.test(trimmed) ||
      /^no installed package found/i.test(trimmed) ||
      /^to view all/i.test(trimmed) ||
      /^[-\\|/]+$/.test(trimmed)
    ) {
      if (/^\d+\s+upgrades?\s+available\b/i.test(trimmed)) break;
      continue;
    }

    let name = '';
    let pkgId = '';
    let currentVersion = '';
    let availableVersion = '';

    if (idCol > 0 && verCol > idCol && availCol > verCol && line.length >= availCol) {
      name = line.slice(0, idCol).trim();
      pkgId = line.slice(idCol, verCol).trim();
      currentVersion = line.slice(verCol, availCol).trim();
      availableVersion =
        srcCol > availCol ? line.slice(availCol, srcCol).trim() : line.slice(availCol).trim();
    } else {
      const cols = trimmed.split(/\s{2,}/);
      if (cols.length >= 4) {
        name = cols[0].trim();
        pkgId = cols[1].trim();
        currentVersion = cols[2].trim();
        availableVersion = cols[3].trim();
      }
    }

    // Strip any stray ellipsis truncation marker if winget shortened a column
    name = name.replace(/…$/, '').trim();
    pkgId = pkgId.replace(/…$/, '').trim();
    currentVersion = currentVersion.replace(/…$/, '').trim();
    availableVersion = availableVersion.replace(/…$/, '').trim();

    if (!name || !pkgId || !availableVersion || /^unknown$/i.test(availableVersion)) continue;
    if (/^(name|id)$/i.test(pkgId) || pkgId.includes(' ')) continue;

    const id = `winget-${pkgId.toLowerCase().replace(/[^a-z0-9._-]+/g, '-')}`;
    if (seen.has(id)) continue;
    seen.add(id);

    out.push({
      id,
      category: 'Software',
      title: name,
      currentVersion: currentVersion && !/^unknown$/i.test(currentVersion) ? currentVersion : null,
      availableVersion,
      kbId: null,
      severity: null,
      source: 'WinGet',
      rebootRequired: false,
    });
  }

  return out;
}

export function buildPendingUpdatesPowerShellScript(): string {
  return String.raw`
$ErrorActionPreference='Stop'
$in=[Console]::In.ReadToEnd()|ConvertFrom-Json
function Short-Err($m){if(-not $m){return 'unknown'};$s=($m -replace '[\r\n\s]+',' ').Trim();if($s.Length -gt 240){return $s.Substring(0,240)};return $s}
function Get-LocalPending{
  $wua=@()
  $wuaErr=$null
  try{
    $ses=New-Object -ComObject Microsoft.Update.Session
    $srch=$ses.CreateUpdateSearcher()
    $res=$srch.Search('IsInstalled=0 and IsHidden=0')
    foreach($u in $res.Updates){
      $kbs=@(foreach($k in $u.KBArticleIDs){[string]$k})
      $cats=@(foreach($c in $u.Categories){[string]$c.Name})
      $dDate=$null;$dClass=$null;$dModel=$null
      if($u.Type -eq 2){
        try{if($u.DriverVerDate){$dDate=$u.DriverVerDate.ToString('yyyy-MM-dd')}}catch{}
        try{$dClass=[string]$u.DriverClass}catch{}
        try{$dModel=[string]$u.DriverModel}catch{}
      }
      $uid=$null
      try{$uid=[string]$u.Identity.UpdateID}catch{}
      $wua+=[PSCustomObject]@{
        title=[string]$u.Title
        updateId=$uid
        type=[int]$u.Type
        kbIds=$kbs
        severity=[string]$u.MsrcSeverity
        categories=$cats
        rebootRequired=[bool]$u.RebootRequired
        driverVerDate=$dDate
        driverClass=$dClass
        driverModel=$dModel
      }
    }
  }catch{$wuaErr=Short-Err $_.Exception.Message}
  $wgText=$null
  $wgErr=$null
  try{
    $wgCmd=Get-Command 'winget.exe' -ErrorAction SilentlyContinue
    if(-not $wgCmd){
      $cands=@(Get-ChildItem 'C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe' -ErrorAction SilentlyContinue|Sort-Object LastWriteTime -Descending|Select-Object -First 1)
      if($cands.Count -gt 0){$wgCmd=$cands[0].FullName}
    }else{$wgCmd=$wgCmd.Source}
    if($wgCmd){
      $psi=New-Object System.Diagnostics.ProcessStartInfo
      $psi.FileName=$wgCmd
      $psi.Arguments='upgrade --accept-source-agreements --disable-interactivity'
      $psi.UseShellExecute=$false
      $psi.RedirectStandardOutput=$true
      $psi.RedirectStandardError=$true
      $psi.CreateNoWindow=$true
      $p=[System.Diagnostics.Process]::Start($psi)
      $soTask=$p.StandardOutput.ReadToEndAsync()
      $seTask=$p.StandardError.ReadToEndAsync()
      $null=$p.WaitForExit(35000)
      if(-not $p.HasExited){try{$p.Kill()}catch{};$wgErr='winget timed out'}else{$wgText=$soTask.GetAwaiter().GetResult()}
    }
  }catch{$wgErr=Short-Err $_.Exception.Message}
  return [PSCustomObject]@{wua=$wua;wuaError=$wuaErr;wingetText=$wgText;wingetError=$wgErr}
}
if($in.local){
  $r=Get-LocalPending
  [PSCustomObject]@{ok=$true;transport='Local Host';wua=$r.wua;wuaError=$r.wuaError;wingetText=$r.wingetText;wingetError=$r.wingetError;error=$null}|ConvertTo-Json -Depth 6 -Compress
  exit 0
}
$targets=@([string]$in.host)
if($in.fallbackIp -and [string]$in.fallbackIp -ne [string]$in.host){$targets+=[string]$in.fallbackIp}
$tPort=[int]$in.port
$ssl=[bool]$in.useSsl
$cred=$null
if($in.username -and $in.password){
  $sec=ConvertTo-SecureString ([string]$in.password) -AsPlainText -Force
  $cred=New-Object System.Management.Automation.PSCredential([string]$in.username,$sec)
}
$errs=@()
foreach($t in $targets){
  $isIp=$t -match '^(\d{1,3}\.){3}\d{1,3}$'
  $authList=if($isIp){@('Negotiate','Default')}elseif([string]$in.authMode -eq 'Kerberos'){@('Kerberos','Default')}elseif([string]$in.authMode -eq 'Negotiate'){@('Negotiate','Default')}else{@('Kerberos','Negotiate','Default')}
  $wsManDown=$false
  foreach($am in $authList){
    if($am -eq 'Kerberos' -and $isIp){continue}
    try{
      $ia=@{ComputerName=$t;Port=$tPort;Authentication=$am;ScriptBlock=(Get-Command Get-LocalPending).ScriptBlock}
      if($cred){$ia['Credential']=$cred}
      if($ssl){$ia['UseSSL']=$true}
      $r=Invoke-Command @ia
      if($r){
        [PSCustomObject]@{ok=$true;transport='WinRM';wua=$r.wua;wuaError=$r.wuaError;wingetText=$r.wingetText;wingetError=$r.wingetError;error=$null}|ConvertTo-Json -Depth 6 -Compress
        exit 0
      }
      $errs+="WinRM/$am($t): empty result"
    }catch{
      $sm=Short-Err $_.Exception.Message
      $errs+="WinRM/$am($t): $sm"
      if($sm -match 'cannot connect to the destination|WinRM service|connection.*refused|timed out'){
        $wsManDown=$true
        break
      }
    }
  }
  try{
    $typ=[type]::GetTypeFromProgID('Microsoft.Update.Session',$t)
    if($typ){
      $ses=[activator]::CreateInstance($typ)
      $srch=$ses.CreateUpdateSearcher()
      $res=$srch.Search('IsInstalled=0 and IsHidden=0')
      $wua=@()
      foreach($u in $res.Updates){
        $kbs=@(foreach($k in $u.KBArticleIDs){[string]$k})
        $cats=@(foreach($c in $u.Categories){[string]$c.Name})
        $dDate=$null;$dClass=$null;$dModel=$null
        if($u.Type -eq 2){
          try{if($u.DriverVerDate){$dDate=$u.DriverVerDate.ToString('yyyy-MM-dd')}}catch{}
          try{$dClass=[string]$u.DriverClass}catch{}
          try{$dModel=[string]$u.DriverModel}catch{}
        }
        $uid=$null
        try{$uid=[string]$u.Identity.UpdateID}catch{}
        $wua+=[PSCustomObject]@{
          title=[string]$u.Title
          updateId=$uid
          type=[int]$u.Type
          kbIds=$kbs
          severity=[string]$u.MsrcSeverity
          categories=$cats
          rebootRequired=[bool]$u.RebootRequired
          driverVerDate=$dDate
          driverClass=$dClass
          driverModel=$dModel
        }
      }
      [PSCustomObject]@{ok=$true;transport='DCOM';wua=$wua;wuaError=$null;wingetText=$null;wingetError='WinGet check requires WinRM';error=$null}|ConvertTo-Json -Depth 6 -Compress
      exit 0
    }
  }catch{$errs+="DCOM($t): $(Short-Err $_.Exception.Message)"}
}
[PSCustomObject]@{ok=$false;transport=$null;wua=@();wuaError=$null;wingetText=$null;wingetError=$null;error=($errs -join ' | ')}|ConvertTo-Json -Depth 4 -Compress
`.trim();
}

export async function runWindowsPendingUpdatesScan(
  asset: Asset,
  ctx: VaultedCredentialContext | null,
  isLocal = false
): Promise<{ items: AssetPendingUpdate[]; scannedAt: string; note: string | null }> {
  const scannedAt = new Date().toISOString();
  if (os.platform() !== 'win32') {
    return { items: [], scannedAt, note: null };
  }
  if (!isLocal && !isWindowsAssetForAgentlessScan(asset)) {
    return { items: [], scannedAt, note: null };
  }

  let stdinPayload: string;
  if (isLocal) {
    stdinPayload = JSON.stringify({
      local: true,
      host: 'localhost',
      fallbackIp: '',
      port: 5985,
      username: '',
      password: '',
      authMode: 'Default',
      useSsl: false,
    });
  } else {
    const { host, explicitPort, fallbackIp } = extractPrimaryTargetHost(asset, true);
    if (!isSafeRemoteHost(host)) {
      return { items: [], scannedAt, note: `Skipped live update check for invalid host "${host}".` };
    }
    const cred = ctx?.cred ?? null;
    const secrets = ctx?.secrets;
    const rawUsername = cred?.username?.trim() || '';
    const username =
      rawUsername && cred?.domain?.trim() && !/[\\@]/.test(rawUsername)
        ? cred.domain.includes('.')
          ? `${rawUsername}@${cred.domain.trim()}`
          : `${cred.domain.trim()}\\${rawUsername}`
        : rawUsername;
    const pass = secrets?.password || secrets?.rawSecret || '';
    const def = cred ? getProtocolDefinition(cred.protocol) : null;
    const port =
      explicitPort ??
      (cred?.protocol === 'Domain User / Password' && cred.port === 445 ? 5985 : cred?.port) ??
      (cred?.useTls && def?.tlsPort ? def.tlsPort : def?.defaultPort === 445 ? 5985 : def?.defaultPort) ??
      5985;
    const authMode = !cred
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

    stdinPayload = JSON.stringify({
      local: false,
      host,
      fallbackIp: safeFallbackIp,
      port,
      username,
      password: pass,
      authMode,
      useSsl,
    });
  }

  const psScript = buildPendingUpdatesPowerShellScript();
  let psRes = await runPowerShellPlain('powershell.exe', psScript, 90_000, 4 * 1024 * 1024, undefined, stdinPayload);
  let parsed = parseJsonSafe<RawPendingUpdatesPayload>(psRes.stdout);
  if (!parsed) {
    psRes = await runPowerShellPlain('pwsh.exe', psScript, 90_000, 4 * 1024 * 1024, undefined, stdinPayload);
    parsed = parseJsonSafe<RawPendingUpdatesPayload>(psRes.stdout);
  }

  if (!parsed) {
    return {
      items: [],
      scannedAt,
      note:
        psRes.stderr?.trim().slice(0, 220) ||
        'Live Windows Update / WinGet check returned no response.',
    };
  }

  if (!parsed.ok) {
    const targetHost = isLocal ? 'localhost' : extractPrimaryTargetHost(asset, true).host;
    return {
      items: [],
      scannedAt,
      note: formatFriendlyWindowsScanError(parsed.error, {
        host: targetHost,
        hasCredentials: Boolean(ctx?.hasSecret),
        purpose: 'updates',
      }),
    };
  }

  const wuaItems = normalizeRawWindowsPendingUpdates(parsed.wua);
  const wgItems = parseWinGetUpgradeOutput(parsed.wingetText);
  const targetHost = isLocal ? 'localhost' : extractPrimaryTargetHost(asset, true).host;
  const notes: string[] = [];
  if (parsed.wuaError) {
    notes.push(
      /access is denied|unauthorized|0x80070005/i.test(parsed.wuaError)
        ? ctx?.hasSecret
          ? `Windows Update access denied on ${targetHost}.`
          : `Windows Update check needs login credentials for ${targetHost}.`
        : `Windows Update: ${parsed.wuaError}`
    );
  }
  if (parsed.wingetError) notes.push(`WinGet: ${parsed.wingetError}`);

  return {
    items: [...wuaItems, ...wgItems],
    scannedAt,
    note: notes.length > 0 ? notes.join(' · ') : null,
  };
}

export function formatFriendlyWindowsScanError(
  rawError: string | null | undefined,
  options: {
    host: string;
    hasCredentials: boolean;
    reachable?: boolean;
    purpose?: 'inventory' | 'updates';
  }
): string {
  const { host, hasCredentials, reachable = false, purpose = 'inventory' } = options;
  const raw = (rawError || '').trim();
  const action = purpose === 'updates' ? 'check live updates on' : 'scan';

  // If already formatted as a friendly message, return as-is so we never double-wrap
  if (/^(Login credentials are (required|missing)|Access was denied on|Access was denied while checking|Could not connect to remote management|Windows rejected direct IP|Timed out waiting)/i.test(raw)) {
    return raw;
  }

  const isDomainAuthUnavailable =
    /0x80090311|0x8009030e|domain isn't available|no authenticating authority|no credentials are available/i.test(
      raw
    );
  const isAccessDenied =
    /access is denied|unauthorized|logon failure|incorrect password|bad user|invalid credentials|0x80070005|0x8007052e/i.test(
      raw
    );
  const isUnreachableService =
    /cannot connect to the destination|winrm service|ws-management|connection.*refused|winrm quickconfig|rpc server is unavailable/i.test(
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

  if (isTrustedHostsOrIp && !hasCredentials) {
    return `Login credentials are required to ${action} ${host}. Enter a Domain User and Password above and scan again using the device's domain hostname.`;
  }

  if (isTrustedHostsOrIp && hasCredentials) {
    return `Windows rejected direct IP/NTLM authentication for ${host}. Scan using the device's full domain hostname (FQDN) or add it to WinRM TrustedHosts on this server.`;
  }

  if (isUnreachableService) {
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



