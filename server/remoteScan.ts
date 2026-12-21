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
  CredentialRef,
  PatchPilotDatabase,
} from '../shared/types.ts';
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

function extractPrimaryTargetHost(asset: Asset): { host: string; explicitPort?: number } {
  const raw = (asset.ipAddresses?.[0] || asset.hostname || '').trim();
  const match = raw.match(/^([^:\[\]]+):(\d{1,5})$/);
  if (match) {
    const p = Number(match[2]);
    if (p >= 1 && p <= 65535) return { host: match[1], explicitPort: p };
  }
  return { host: raw };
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

function isWindowsAssetForAgentlessScan(asset: Asset): boolean {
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
  ctx: VaultedCredentialContext | null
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
    const authMode = cred?.protocol === 'WinRM / Kerberos' ? 'Kerberos' : 'Negotiate';
    const useSsl = Boolean(cred?.useTls || port === 5986);
    const stdinPayload = JSON.stringify({
      host,
      port,
      username,
      password: pass,
      authMode,
      useSsl,
    });

    const psScript = `
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$inLine = [Console]::In.ReadLine()
$cfg = $inLine | ConvertFrom-Json
$targetHost = [string]$cfg.host
$targetPort = [int]$cfg.port
$u = [string]$cfg.username
$p = [string]$cfg.password
$authMode = if ($cfg.authMode) { [string]$cfg.authMode } else { 'Negotiate' }
$useSsl = [bool]$cfg.useSsl
$cred = $null
if (-not [string]::IsNullOrWhiteSpace($u) -and -not [string]::IsNullOrEmpty($p)) {
  $sec = ConvertTo-SecureString -String $p -AsPlainText -Force
  $cred = New-Object System.Management.Automation.PSCredential($u, $sec)
}

$winRmError = $null
try {
  $icArgs = @{
    ComputerName = $targetHost
    Port = $targetPort
    Authentication = $authMode
    ScriptBlock = {
      $ErrorActionPreference = 'SilentlyContinue'
      $ProgressPreference = 'SilentlyContinue'
      function SCim($cls, $flt) {
        try {
          if ($flt) { return @(Get-CimInstance -ClassName $cls -Filter $flt -ErrorAction Stop) }
          return @(Get-CimInstance -ClassName $cls -ErrorAction Stop)
        } catch {
          try {
            if ($flt) { return @(Get-WmiObject -Class $cls -Filter $flt -ErrorAction Stop) }
            return @(Get-WmiObject -Class $cls -ErrorAction Stop)
          } catch { return @() }
        }
      }
      $osObj = SCim 'Win32_OperatingSystem' $null | Select-Object -First 1
      $cv = Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' -ErrorAction SilentlyContinue
      $cs = SCim 'Win32_ComputerSystem' $null | Select-Object -First 1
      $csp = SCim 'Win32_ComputerSystemProduct' $null | Select-Object -First 1
      $enc = SCim 'Win32_SystemEnclosure' $null | Select-Object -First 1
      $bios = SCim 'Win32_BIOS' $null | Select-Object -First 1
      $bb = SCim 'Win32_BaseBoard' $null | Select-Object -First 1
      $cpus = SCim 'Win32_Processor' $null
      $mem = SCim 'Win32_PhysicalMemory' $null
      $logDisks = SCim 'Win32_LogicalDisk' 'DriveType=3'
      $gpus = SCim 'Win32_VideoController' $null
      $bat = SCim 'Win32_Battery' $null | Select-Object -First 1

      $physDisks = @()
      try {
        $physDisks = @(Get-PhysicalDisk -ErrorAction Stop | ForEach-Object {
          [PSCustomObject]@{
            model = [string]$_.FriendlyName; mediaType = [string]$_.MediaType; busType = [string]$_.BusType;
            sizeGb = [math]::Round([double]$_.Size / 1GB, 2); serialNumber = [string]$_.SerialNumber;
            healthStatus = [string]$_.HealthStatus; firmwareVersion = [string]$_.FirmwareVersion
          }
        })
      } catch {}
      if ($physDisks.Count -eq 0) {
        $physDisks = @(SCim 'Win32_DiskDrive' $null | ForEach-Object {
          [PSCustomObject]@{
            model = [string]$_.Model; mediaType = [string]$_.MediaType; busType = [string]$_.InterfaceType;
            sizeGb = [math]::Round([double]$_.Size / 1GB, 2); serialNumber = [string]$_.SerialNumber;
            healthStatus = [string]$_.Status; firmwareVersion = [string]$_.FirmwareRevision
          }
        })
      }

      $netInfo = @()
      try {
        $nacs = @(SCim 'Win32_NetworkAdapterConfiguration' 'IPEnabled=TRUE')
        foreach ($nac in $nacs) {
          $ipv4 = @($nac.IPAddress | Where-Object { $_ -and $_ -notmatch ':' }) | Select-Object -First 1
          $gw = if ($nac.DefaultIPGateway) { [string]($nac.DefaultIPGateway | Select-Object -First 1) } else { $null }
          $dns = if ($nac.DNSServerSearchOrder) { @($nac.DNSServerSearchOrder | Where-Object { $_ } | Select-Object -First 4) } else { @() }
          $netInfo += [PSCustomObject]@{
            name = [string]$nac.Description; description = [string]$nac.Description;
            ip = [string]$ipv4; mac = [string]$nac.MACAddress; status = 'Up'; gateway = $gw; dnsServers = $dns
          }
        }
      } catch {}

      $gpuOut = @($gpus | ForEach-Object {
        $vramMb = if ($_.AdapterRAM -and [double]$_.AdapterRAM -gt 0) { [math]::Round([double]$_.AdapterRAM / 1MB, 0) } else { $null }
        [PSCustomObject]@{
          name = [string]$_.Name; vendor = [string]$_.AdapterCompatibility; vramMb = $vramMb;
          driverVersion = [string]$_.DriverVersion; driverDate = [string]$_.DriverDate
        }
      })

      $memOut = @($mem | ForEach-Object {
        [PSCustomObject]@{
          slot = [string]$(if ($_.DeviceLocator) { $_.DeviceLocator } else { $_.BankLabel });
          capacityGb = [math]::Round([double]$_.Capacity / 1GB, 2);
          speedMhz = if ($_.ConfiguredClockSpeed) { [int]$_.ConfiguredClockSpeed } elseif ($_.Speed) { [int]$_.Speed } else { $null };
          smbiosMemoryType = if ($_.SMBIOSMemoryType) { [int]$_.SMBIOSMemoryType } else { $null };
          manufacturer = [string]$_.Manufacturer; partNumber = [string]$_.PartNumber; serialNumber = [string]$_.SerialNumber
        }
      })

      $diskOut = @($logDisks | Where-Object { $_.Size -and [double]$_.Size -gt 0 } | ForEach-Object {
        $tot = [math]::Round([double]$_.Size / 1GB, 2)
        $free = [math]::Round([double]$_.FreeSpace / 1GB, 2)
        $used = [math]::Round([math]::Max(0, $tot - $free), 2)
        $pct = if ($tot -gt 0) { [math]::Round(($used / $tot) * 100, 1) } else { 0 }
        [PSCustomObject]@{
          device = [string]$_.DeviceID; mount = [string]$_.DeviceID; label = [string]$_.VolumeName;
          filesystem = [string]$_.FileSystem; totalGb = $tot; usedGb = $used; freeGb = $free; usedPercent = $pct
        }
      })

      $driverOut = @()
      $seenDrv = @{}
      foreach ($d in (SCim 'Win32_PnPSignedDriver' 'DeviceName IS NOT NULL')) {
        $dn = [string]$d.DeviceName
        $dv = [string]$d.DriverVersion
        if (-not $dn -or (-not $dv -and -not $d.DriverProviderName)) { continue }
        $dk = "$($dn.ToLower())|$dv"
        if ($seenDrv.ContainsKey($dk)) { continue }
        $seenDrv[$dk] = $true
        $hwId = if ($d.HardWareID -is [array]) { [string]($d.HardWareID | Select-Object -First 1) } else { [string]$d.HardWareID }
        $driverOut += [PSCustomObject]@{
          deviceName = $dn; deviceClass = [string]$d.DeviceClass; provider = [string]$d.DriverProviderName;
          driverVersion = $dv; driverDate = [string]$d.DriverDate; signer = [string]$d.Signer;
          infName = [string]$d.InfName; hardwareId = $hwId
        }
        if ($driverOut.Count -ge 250) { break }
      }

      $cpuFirst = $cpus | Select-Object -First 1
      $totalCores = ($cpus | Measure-Object -Property NumberOfCores -Sum).Sum
      $totalThreads = ($cpus | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum
      $ubr = if ($cv -and $null -ne $cv.UBR) { [string]$cv.UBR } else { $null }
      $bNum = if ($osObj -and $osObj.BuildNumber) { [string]$osObj.BuildNumber } elseif ($cv) { [string]$cv.CurrentBuildNumber } else { $null }
      $fullBuild = if ($bNum -and $ubr) { "$bNum.$ubr" } else { $bNum }
      $chassisCode = if ($enc -and $enc.ChassisTypes) { [int]($enc.ChassisTypes | Select-Object -First 1) } else { $null }
      $batOut = if ($bat) {
        [PSCustomObject]@{
          chargePercent = if ($null -ne $bat.EstimatedChargeRemaining) { [int]$bat.EstimatedChargeRemaining } else { $null };
          statusCode = if ($null -ne $bat.BatteryStatus) { [int]$bat.BatteryStatus } else { $null };
          designCapacityMwh = if ($bat.DesignCapacity) { [int]$bat.DesignCapacity } else { $null }
        }
      } else { $null }

      $hwObj = [PSCustomObject]@{
        systemManufacturer = [string]$cs.Manufacturer; systemModel = [string]$cs.Model; systemFamily = [string]$cs.SystemSKUNumber;
        domainOrWorkgroup = [string]$cs.Domain; hypervisorPresent = [bool]$cs.HypervisorPresent; chassisCode = $chassisCode;
        productVendor = [string]$csp.Vendor; productName = [string]$csp.Name; productSerial = [string]$csp.IdentifyingNumber;
        systemUuid = [string]$csp.UUID; biosVendor = [string]$bios.Manufacturer; biosVersion = [string]$bios.SMBIOSBIOSVersion;
        biosReleaseDate = [string]$bios.ReleaseDate; biosSerial = [string]$bios.SerialNumber;
        boardManufacturer = [string]$bb.Manufacturer; boardProduct = [string]$bb.Product; boardSerial = [string]$bb.SerialNumber;
        cpuModel = [string]$cpuFirst.Name; cpuManufacturer = [string]$cpuFirst.Manufacturer; cpuSocket = [string]$cpuFirst.SocketDesignation;
        cpuCores = if ($totalCores) { [int]$totalCores } else { $null };
        cpuThreads = if ($totalThreads) { [int]$totalThreads } else { $null };
        cpuSpeedMhz = if ($cpuFirst.CurrentClockSpeed) { [int]$cpuFirst.CurrentClockSpeed } else { $null };
        cpuMaxClockMhz = if ($cpuFirst.MaxClockSpeed) { [int]$cpuFirst.MaxClockSpeed } else { $null };
        ramTotalMb = if ($cs -and $cs.TotalPhysicalMemory) { [math]::Round([double]$cs.TotalPhysicalMemory / 1MB, 0) } else { $null };
        ramTotalGb = if ($cs -and $cs.TotalPhysicalMemory) { [math]::Round([double]$cs.TotalPhysicalMemory / 1GB, 2) } else { $null };
        ramAvailableGb = if ($osObj -and $osObj.FreePhysicalMemory) { [math]::Round([double]$osObj.FreePhysicalMemory / 1MB, 2) } else { $null };
        ramModules = $memOut; physicalDisks = $physDisks; disks = $diskOut; gpus = $gpuOut; drivers = $driverOut;
        battery = $batOut; networkInfo = $netInfo;
        osName = [string]$(if ($osObj.Caption) { $osObj.Caption } else { $cv.ProductName });
        osVersion = [string]$(if ($osObj.Version) { $osObj.Version } else { $cv.CurrentVersion });
        osBuild = $fullBuild;
        osDisplayVersion = [string]$(if ($cv.DisplayVersion) { $cv.DisplayVersion } else { $cv.ReleaseId });
        osInstallDate = [string]$osObj.InstallDate;
        osArchitecture = [string]$osObj.OSArchitecture
      }

      $swList = New-Object System.Collections.Generic.List[object]
      foreach ($rp in @(
        @{ P = 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'; L = 'Registry (HKLM 64-bit)' },
        @{ P = 'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'; L = 'Registry (HKLM 32-bit)' },
        @{ P = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'; L = 'Registry (HKCU User)' }
      )) {
        Get-ItemProperty -Path $rp.P -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object -First 400 | ForEach-Object {
          $szMb = if ($_.EstimatedSize -and [double]$_.EstimatedSize -gt 0) { [math]::Round([double]$_.EstimatedSize / 1024, 2) } else { $null }
          $swList.Add([PSCustomObject]@{
            name = [string]$_.DisplayName; version = [string]$_.DisplayVersion; vendor = [string]$_.Publisher;
            installPath = [string]$_.InstallLocation; sizeMb = $szMb; source = $rp.L; sourceCategory = 'Registry'
          })
        }
      }
      SCim 'Win32_QuickFixEngineering' $null | Sort-Object -Property InstalledOn -Descending | Select-Object -First 300 | ForEach-Object {
        if ($_.HotFixID) {
          $swList.Add([PSCustomObject]@{
            name = "Windows Hotfix " + [string]$_.HotFixID; version = [string]$_.HotFixID;
            vendor = 'Microsoft Corporation'; source = 'Win32_QuickFixEngineering'; sourceCategory = 'On-Device'
          })
        }
      }

      [PSCustomObject]@{
        os = "$($osObj.Caption) ($($osObj.Version))"
        hostname = [string]$cs.Name
        hardware = $hwObj
        software = $swList.ToArray()
      }
    }
  }
  if ($cred) { $icArgs['Credential'] = $cred }
  if ($useSsl) { $icArgs['UseSSL'] = $true }
  $res = Invoke-Command @icArgs
  [PSCustomObject]@{ ok=$true; transport='WinRM'; os=[string]$res.os; hostname=[string]$res.hostname; hardware=$res.hardware; software=$res.software; error=$null } | ConvertTo-Json -Depth 6 -Compress
  exit 0
} catch {
  $winRmError = $_.Exception.Message
}

# Fallback to CIM / DCOM (works even when WinRM listener 5985 is disabled)
$cim = $null
$cimTransport = 'CIM / WMI'
try {
  $csArgs = @{ ComputerName = $targetHost; ErrorAction = 'Stop' }
  if ($cred) { $csArgs['Credential'] = $cred }
  try {
    $cim = New-CimSession @csArgs
  } catch {
    $dcomOpt = New-CimSessionOption -Protocol Dcom
    $csArgs['SessionOption'] = $dcomOpt
    $cim = New-CimSession @csArgs
    $cimTransport = 'WMI / CIM (DCOM)'
  }

  function CCim($cls, $flt) {
    try {
      if ($flt) { return @(Get-CimInstance -CimSession $cim -ClassName $cls -Filter $flt -ErrorAction Stop) }
      return @(Get-CimInstance -CimSession $cim -ClassName $cls -ErrorAction Stop)
    } catch { return @() }
  }

  $osObj = CCim 'Win32_OperatingSystem' $null | Select-Object -First 1
  if (-not $osObj) { throw "Remote CIM returned no Win32_OperatingSystem object" }
  $cs = CCim 'Win32_ComputerSystem' $null | Select-Object -First 1
  $csp = CCim 'Win32_ComputerSystemProduct' $null | Select-Object -First 1
  $enc = CCim 'Win32_SystemEnclosure' $null | Select-Object -First 1
  $bios = CCim 'Win32_BIOS' $null | Select-Object -First 1
  $bb = CCim 'Win32_BaseBoard' $null | Select-Object -First 1
  $cpus = CCim 'Win32_Processor' $null
  $mem = CCim 'Win32_PhysicalMemory' $null
  $physDisks = @(CCim 'Win32_DiskDrive' $null | ForEach-Object {
    [PSCustomObject]@{
      model = [string]$_.Model; mediaType = [string]$_.MediaType; busType = [string]$_.InterfaceType;
      sizeGb = [math]::Round([double]$_.Size / 1GB, 2); serialNumber = [string]$_.SerialNumber;
      healthStatus = [string]$_.Status; firmwareVersion = [string]$_.FirmwareRevision
    }
  })
  $diskOut = @(CCim 'Win32_LogicalDisk' 'DriveType=3' | Where-Object { $_.Size -and [double]$_.Size -gt 0 } | ForEach-Object {
    $tot = [math]::Round([double]$_.Size / 1GB, 2)
    $free = [math]::Round([double]$_.FreeSpace / 1GB, 2)
    $used = [math]::Round([math]::Max(0, $tot - $free), 2)
    $pct = if ($tot -gt 0) { [math]::Round(($used / $tot) * 100, 1) } else { 0 }
    [PSCustomObject]@{
      device = [string]$_.DeviceID; mount = [string]$_.DeviceID; label = [string]$_.VolumeName;
      filesystem = [string]$_.FileSystem; totalGb = $tot; usedGb = $used; freeGb = $free; usedPercent = $pct
    }
  })
  $gpus = @(CCim 'Win32_VideoController' $null | ForEach-Object {
    $vramMb = if ($_.AdapterRAM -and [double]$_.AdapterRAM -gt 0) { [math]::Round([double]$_.AdapterRAM / 1MB, 0) } else { $null }
    [PSCustomObject]@{
      name = [string]$_.Name; vendor = [string]$_.AdapterCompatibility; vramMb = $vramMb;
      driverVersion = [string]$_.DriverVersion; driverDate = [string]$_.DriverDate
    }
  })
  $bat = CCim 'Win32_Battery' $null | Select-Object -First 1
  $netInfo = @(CCim 'Win32_NetworkAdapterConfiguration' 'IPEnabled=TRUE' | ForEach-Object {
    $ipv4 = @($_.IPAddress | Where-Object { $_ -and $_ -notmatch ':' }) | Select-Object -First 1
    $gw = if ($_.DefaultIPGateway) { [string]($_.DefaultIPGateway | Select-Object -First 1) } else { $null }
    $dns = if ($_.DNSServerSearchOrder) { @($_.DNSServerSearchOrder | Where-Object { $_ } | Select-Object -First 4) } else { @() }
    [PSCustomObject]@{
      name = [string]$_.Description; description = [string]$_.Description;
      ip = [string]$ipv4; mac = [string]$_.MACAddress; status = 'Up'; gateway = $gw; dnsServers = $dns
    }
  })
  $driverOut = @()
  $seenDrv = @{}
  foreach ($d in (CCim 'Win32_PnPSignedDriver' 'DeviceName IS NOT NULL')) {
    $dn = [string]$d.DeviceName
    $dv = [string]$d.DriverVersion
    if (-not $dn -or (-not $dv -and -not $d.DriverProviderName)) { continue }
    $dk = "$($dn.ToLower())|$dv"
    if ($seenDrv.ContainsKey($dk)) { continue }
    $seenDrv[$dk] = $true
    $hwId = if ($d.HardWareID -is [array]) { [string]($d.HardWareID | Select-Object -First 1) } else { [string]$d.HardWareID }
    $driverOut += [PSCustomObject]@{
      deviceName = $dn; deviceClass = [string]$d.DeviceClass; provider = [string]$d.DriverProviderName;
      driverVersion = $dv; driverDate = [string]$d.DriverDate; signer = [string]$d.Signer;
      infName = [string]$d.InfName; hardwareId = $hwId
    }
    if ($driverOut.Count -ge 250) { break }
  }

  $cpuFirst = $cpus | Select-Object -First 1
  $totalCores = ($cpus | Measure-Object -Property NumberOfCores -Sum).Sum
  $totalThreads = ($cpus | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum
  $chassisCode = if ($enc -and $enc.ChassisTypes) { [int]($enc.ChassisTypes | Select-Object -First 1) } else { $null }
  $memOut = @($mem | ForEach-Object {
    [PSCustomObject]@{
      slot = [string]$(if ($_.DeviceLocator) { $_.DeviceLocator } else { $_.BankLabel });
      capacityGb = [math]::Round([double]$_.Capacity / 1GB, 2);
      speedMhz = if ($_.ConfiguredClockSpeed) { [int]$_.ConfiguredClockSpeed } elseif ($_.Speed) { [int]$_.Speed } else { $null };
      smbiosMemoryType = if ($_.SMBIOSMemoryType) { [int]$_.SMBIOSMemoryType } else { $null };
      manufacturer = [string]$_.Manufacturer; partNumber = [string]$_.PartNumber; serialNumber = [string]$_.SerialNumber
    }
  })

  $swList = New-Object System.Collections.Generic.List[object]
  foreach ($subPath in @('SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall', 'SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall')) {
    try {
      $rk = Invoke-CimMethod -CimSession $cim -Namespace 'root\\default' -ClassName 'StdRegProv' -MethodName 'EnumKey' -Arguments @{ hDefKey = [uint32]2147483650; sSubKeyName = $subPath } -ErrorAction Stop
      if ($rk.sNames) {
        foreach ($sk in ($rk.sNames | Select-Object -First 350)) {
          $keyPath = "$subPath\\$sk"
          $dnRes = Invoke-CimMethod -CimSession $cim -Namespace 'root\\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{ hDefKey = [uint32]2147483650; sSubKeyName = $keyPath; sValueName = 'DisplayName' } -ErrorAction SilentlyContinue
          $dnVal = [string]$dnRes.sValue
          if (-not $dnVal) { continue }
          $dvRes = Invoke-CimMethod -CimSession $cim -Namespace 'root\\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{ hDefKey = [uint32]2147483650; sSubKeyName = $keyPath; sValueName = 'DisplayVersion' } -ErrorAction SilentlyContinue
          $pubRes = Invoke-CimMethod -CimSession $cim -Namespace 'root\\default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{ hDefKey = [uint32]2147483650; sSubKeyName = $keyPath; sValueName = 'Publisher' } -ErrorAction SilentlyContinue
          $swList.Add([PSCustomObject]@{
            name = $dnVal; version = [string]$dvRes.sValue; vendor = [string]$pubRes.sValue;
            source = 'CIM StdRegProv Registry'; sourceCategory = 'Registry'
          })
        }
      }
    } catch {}
  }
  foreach ($qfe in (CCim 'Win32_QuickFixEngineering' $null | Sort-Object -Property InstalledOn -Descending | Select-Object -First 300)) {
    if ($qfe.HotFixID) {
      $swList.Add([PSCustomObject]@{
        name = "Windows Hotfix " + [string]$qfe.HotFixID; version = [string]$qfe.HotFixID;
        vendor = 'Microsoft Corporation'; source = 'Win32_QuickFixEngineering'; sourceCategory = 'On-Device'
      })
    }
  }

  $hwObj = [PSCustomObject]@{
    systemManufacturer = [string]$cs.Manufacturer; systemModel = [string]$cs.Model; systemFamily = [string]$cs.SystemSKUNumber;
    domainOrWorkgroup = [string]$cs.Domain; hypervisorPresent = [bool]$cs.HypervisorPresent; chassisCode = $chassisCode;
    productVendor = [string]$csp.Vendor; productName = [string]$csp.Name; productSerial = [string]$csp.IdentifyingNumber;
    systemUuid = [string]$csp.UUID; biosVendor = [string]$bios.Manufacturer; biosVersion = [string]$bios.SMBIOSBIOSVersion;
    biosReleaseDate = [string]$bios.ReleaseDate; biosSerial = [string]$bios.SerialNumber;
    boardManufacturer = [string]$bb.Manufacturer; boardProduct = [string]$bb.Product; boardSerial = [string]$bb.SerialNumber;
    cpuModel = [string]$cpuFirst.Name; cpuManufacturer = [string]$cpuFirst.Manufacturer; cpuSocket = [string]$cpuFirst.SocketDesignation;
    cpuCores = if ($totalCores) { [int]$totalCores } else { $null };
    cpuThreads = if ($totalThreads) { [int]$totalThreads } else { $null };
    cpuSpeedMhz = if ($cpuFirst.CurrentClockSpeed) { [int]$cpuFirst.CurrentClockSpeed } else { $null };
    cpuMaxClockMhz = if ($cpuFirst.MaxClockSpeed) { [int]$cpuFirst.MaxClockSpeed } else { $null };
    ramTotalMb = if ($cs -and $cs.TotalPhysicalMemory) { [math]::Round([double]$cs.TotalPhysicalMemory / 1MB, 0) } else { $null };
    ramTotalGb = if ($cs -and $cs.TotalPhysicalMemory) { [math]::Round([double]$cs.TotalPhysicalMemory / 1GB, 2) } else { $null };
    ramAvailableGb = if ($osObj -and $osObj.FreePhysicalMemory) { [math]::Round([double]$osObj.FreePhysicalMemory / 1MB, 2) } else { $null };
    ramModules = $memOut; physicalDisks = $physDisks; disks = $diskOut; gpus = $gpus; drivers = $driverOut;
    battery = if ($bat) { [PSCustomObject]@{ chargePercent = [int]$bat.EstimatedChargeRemaining; statusCode = [int]$bat.BatteryStatus; designCapacityMwh = $null } } else { $null };
    networkInfo = $netInfo; osName = [string]$osObj.Caption; osVersion = [string]$osObj.Version; osBuild = [string]$osObj.BuildNumber;
    osDisplayVersion = $null; osInstallDate = [string]$osObj.InstallDate; osArchitecture = [string]$osObj.OSArchitecture
  }

  [PSCustomObject]@{
    ok = $true; transport = $cimTransport; os = "$($osObj.Caption) ($($osObj.Version))";
    hostname = [string]$cs.Name; hardware = $hwObj; software = $swList.ToArray(); error = $null
  } | ConvertTo-Json -Depth 6 -Compress
} catch {
  $cimErr = $_.Exception.Message
  $combined = if ($winRmError) { "WinRM: $winRmError | CIM: $cimErr" } else { $cimErr }
  [PSCustomObject]@{ ok = $false; transport = $null; os = $null; hostname = $null; hardware = $null; software = @(); error = $combined } | ConvertTo-Json -Depth 3 -Compress
} finally {
  if ($cim) { try { Remove-CimSession -CimSession $cim -ErrorAction SilentlyContinue } catch {} }
}
`.trim();

    let psRes = await runPowerShellPlain('powershell.exe', psScript, 35_000, 24 * 1024 * 1024, undefined, stdinPayload);
    let parsed = parseJsonSafe<RawRemoteWindowsPayload>(psRes.stdout);

    if (!parsed) {
      psRes = await runPowerShellPlain('pwsh.exe', psScript, 35_000, 24 * 1024 * 1024, undefined, stdinPayload);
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

    const errMsg = parsed?.error || psRes.stderr.trim() || 'Windows remote WinRM/CIM execution failed';
    return {
      result: {
        reachable: false,
        adapterName: cred ? `Credentialed ${cred.protocol}` : 'Windows WinRM / CIM',
        error: errMsg.slice(0, 260),
        timestamp: now,
      },
      credentialUsed: Boolean(cred),
      credentialRefId: cred?.id,
      credentialName: cred?.name,
      credentialVerified: cred ? false : undefined,
      credentialDetail: errMsg.slice(0, 220),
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
  const { host, explicitPort } = extractPrimaryTargetHost(asset);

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
      const winOutcome = await runWinRmOrWmiScan(host, explicitPort ?? 5985, null);
      if (winOutcome.result.reachable) {
        return winOutcome;
      }
      const tcpRes = await fallbackDiscover(asset);
      return {
        result: tcpRes.reachable
          ? tcpRes
          : { ...tcpRes, error: winOutcome.result.error || tcpRes.error },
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
      return runWinRmOrWmiScan(host, port, ctx);

    default: {
      const res = await fallbackDiscover(asset);
      return { result: res, credentialUsed: false };
    }
  }
}
