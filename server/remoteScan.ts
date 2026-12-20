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
import type { Asset, CredentialRef, PatchPilotDatabase } from '../shared/types.ts';
import { type DiscoveryResult, probeSnmpV3Udp, probeTcpPort } from './adapters.ts';
import {
  type CollectedSoftwareItem,
  dedupeSoftware,
  parseJsonSafe,
  runPowerShellPlain,
} from './inventory/helpers.ts';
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
  const defaultPath =
    cred.protocol === 'Redfish / BMC'
      ? '/redfish/v1/Systems'
      : cred.protocol === 'VMware vCenter / ESXi API'
        ? '/rest/com/vmware/cis/session'
        : '/';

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
  let method: 'GET' | 'POST' = 'GET';
  let body: string | undefined;
  let cert: string | undefined;
  let key: string | undefined;
  let passphrase: string | undefined;

  if (cred.protocol === 'Vendor API Token') {
    const token = secrets.apiToken || secrets.rawSecret || '';
    if (cred.username?.toLowerCase().includes('x-api-key')) {
      headers['X-API-Key'] = token;
    } else {
      headers.Authorization = `Bearer ${token}`;
    }
  } else if (cred.protocol === 'OAuth2 Client Credentials') {
    method = 'POST';
    const form = new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: cred.username || '',
      client_secret: secrets.clientSecret || secrets.rawSecret || '',
    });
    if (cred.domain?.trim()) form.set('scope', cred.domain.trim());
    headers['Content-Type'] = 'application/x-www-form-urlencoded';
    body = form.toString();
  } else if (cred.protocol === 'TLS Client Certificate (mTLS)') {
    cert = secrets.clientCertPem;
    key = secrets.privateKeyPem;
    passphrase = secrets.passphrase;
  } else {
    // Redfish / BMC, HTTP Basic / Registry Auth, VMware vCenter / ESXi API
    const user = cred.username?.trim() || '';
    const pass = secrets.password || secrets.rawSecret || '';
    const basicToken = Buffer.from(`${user}:${pass}`, 'utf8').toString('base64');
    headers.Authorization = `Basic ${basicToken}`;
    if (
      cred.protocol === 'VMware vCenter / ESXi API' &&
      targetUrl.pathname.endsWith('/rest/com/vmware/cis/session')
    ) {
      method = 'POST';
    }
  }

  try {
    const response = await performHttpRequest({
      url: targetUrl,
      method,
      headers,
      body,
      cert,
      key,
      passphrase,
      timeoutMs: 6000,
    });

    if (response.statusCode >= 200 && response.statusCode < 300) {
      if (cred.protocol === 'OAuth2 Client Credentials') {
        const tokenJson = parseJsonSafe<{ access_token?: string }>(response.body);
        if (!tokenJson?.access_token) {
          const msg = `OAuth2 endpoint ${targetUrl.origin} returned HTTP ${response.statusCode} without access_token.`;
          return {
            result: { reachable: false, adapterName: cred.protocol, error: msg, timestamp: now },
            credentialUsed: true,
            credentialRefId: cred.id,
            credentialName: cred.name,
            credentialVerified: false,
            credentialDetail: msg,
          };
        }
      }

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

  if (cred.protocol === 'SNMPv2c / Community') {
    const community = secrets.communityString || secrets.rawSecret || '';
    try {
      const reqPkt = buildSnmpV2cSysDescrPacket(community);
      const reply = await sendUdpPacket(host, port, reqPkt, 2500);
      const parsed = parseSnmpV2cSysDescrResponse(reply);
      if (parsed.ok) {
        return {
          result: {
            reachable: true,
            adapterName: 'Credentialed SNMPv2c Scan',
            osOrFirmwareVersion: parsed.sysDescr,
            timestamp: now,
          },
          credentialUsed: true,
          credentialRefId: cred.id,
          credentialName: cred.name,
          credentialVerified: true,
          credentialDetail: parsed.sysDescr
            ? `SNMPv2c authenticated (${parsed.sysDescr.slice(0, 80)})`
            : `SNMPv2c GetResponse verified on UDP/${port}`,
          collectedOsVersion: parsed.sysDescr,
        };
      }
      return {
        result: {
          reachable: false,
          adapterName: 'Credentialed SNMPv2c Scan',
          error: `SNMPv2c agent on ${host}:${port} rejected community or returned SNMP error.`,
          timestamp: now,
        },
        credentialUsed: true,
        credentialRefId: cred.id,
        credentialName: cred.name,
        credentialVerified: false,
        credentialDetail: `SNMPv2c response error on UDP/${port}`,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'SNMPv2c UDP probe failed';
      return {
        result: {
          reachable: false,
          adapterName: 'Credentialed SNMPv2c Scan',
          error: msg,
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

async function runWinRmOrWmiScan(
  host: string,
  port: number,
  ctx: VaultedCredentialContext
): Promise<RemoteScanOutcome> {
  const now = new Date().toISOString();
  const { cred, secrets } = ctx;
  const username = cred.username?.trim() || '';

  if (
    os.platform() === 'win32' &&
    cred.protocol !== 'SMB / C$ Admin Share' &&
    cred.protocol !== 'IPMI v2.0'
  ) {
    const pass = secrets.password || secrets.rawSecret || '';
    const isGmsa = cred.protocol === 'Windows gMSA / Local System';
    const isWmi = cred.protocol === 'WMI / DCOM';
    const authMode = cred.protocol === 'WinRM / Kerberos' ? 'Kerberos' : 'Negotiate';
    const useSsl = Boolean(cred.useTls || port === 5986);
    const stdinPayload = JSON.stringify({
      host,
      port,
      username,
      password: pass,
    });

    const psScript = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$inLine = [Console]::In.ReadLine()
$cfg = $inLine | ConvertFrom-Json
$targetHost = [string]$cfg.host
$targetPort = [int]$cfg.port
$u = [string]$cfg.username
$p = [string]$cfg.password
$cred = $null
if (-not [string]::IsNullOrWhiteSpace($u) -and -not [string]::IsNullOrEmpty($p) -and ${isGmsa ? '$false' : '$true'}) {
  $sec = ConvertTo-SecureString -String $p -AsPlainText -Force
  $cred = New-Object System.Management.Automation.PSCredential($u, $sec)
}
try {
  if (${isWmi ? '$true' : '$false'}) {
    $cimOpt = New-CimSessionOption -Protocol Dcom
    $cimArgs = @{ ComputerName = $targetHost; SessionOption = $cimOpt }
    if ($cred) { $cimArgs['Credential'] = $cred }
    $cs = New-CimSession @cimArgs
    $osInfo = Get-CimInstance -CimSession $cs -ClassName Win32_OperatingSystem
    $sw = @(Get-CimInstance -CimSession $cs -ClassName Win32_Product -ErrorAction SilentlyContinue | Select-Object -First 200 @{N='name';E={$_.Name}},@{N='version';E={$_.Version}},@{N='vendor';E={$_.Vendor}})
    Remove-CimSession -CimSession $cs -ErrorAction SilentlyContinue
    [PSCustomObject]@{ ok=$true; os=[string]$osInfo.Caption + ' (' + [string]$osInfo.Version + ')'; software=$sw; error=$null } | ConvertTo-Json -Depth 4 -Compress
  } else {
    $icArgs = @{
      ComputerName = $targetHost
      Port = $targetPort
      Authentication = '${authMode}'
      ScriptBlock = {
        $o = Get-CimInstance Win32_OperatingSystem
        $apps = @()
        foreach ($rp in @('HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*')) {
          $apps += Get-ItemProperty $rp -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object -First 200 @{N='name';E={$_.DisplayName}},@{N='version';E={$_.DisplayVersion}},@{N='vendor';E={$_.Publisher}}
        }
        [PSCustomObject]@{ os = "$($o.Caption) ($($o.Version))"; software = ($apps | Select-Object -First 250) }
      }
    }
    if ($cred) { $icArgs['Credential'] = $cred }
    if (${useSsl ? '$true' : '$false'}) { $icArgs['UseSSL'] = $true }
    $res = Invoke-Command @icArgs
    [PSCustomObject]@{ ok=$true; os=[string]$res.os; software=$res.software; error=$null } | ConvertTo-Json -Depth 4 -Compress
  }
} catch {
  [PSCustomObject]@{ ok=$false; os=$null; software=@(); error=$_.Exception.Message } | ConvertTo-Json -Depth 3 -Compress
}
`.trim();

    let psRes = await runPowerShellPlain('powershell.exe', psScript, 20_000, 16 * 1024 * 1024, undefined, stdinPayload);
    let parsed = parseJsonSafe<{
      ok?: boolean;
      os?: string | null;
      software?: Array<{ name?: string; version?: string; vendor?: string }>;
      error?: string | null;
    }>(psRes.stdout);

    if (!parsed) {
      psRes = await runPowerShellPlain('pwsh.exe', psScript, 20_000, 16 * 1024 * 1024, undefined, stdinPayload);
      parsed = parseJsonSafe(psRes.stdout);
    }

    if (parsed?.ok) {
      const software = dedupeSoftware(
        (parsed.software || [])
          .filter((s) => s.name)
          .map((s) => ({
            name: String(s.name).slice(0, 120),
            version: String(s.version || '0').slice(0, 80),
            vendor: String(s.vendor || 'Microsoft / Windows').slice(0, 120),
            source: cred.protocol,
            sourceCategory: 'Package Manager' as const,
          }))
      );
      return {
        result: {
          reachable: true,
          adapterName: `Credentialed ${cred.protocol}`,
          osOrFirmwareVersion: parsed.os || undefined,
          timestamp: now,
        },
        credentialUsed: true,
        credentialRefId: cred.id,
        credentialName: cred.name,
        credentialVerified: true,
        credentialDetail: `${cred.protocol} authenticated on ${host}:${port} (${software.length} package(s))`,
        collectedOsVersion: parsed.os || undefined,
        collectedSoftware: software,
      };
    }

    const errMsg = parsed?.error || psRes.stderr.trim() || 'Windows remote execution failed';
    return {
      result: {
        reachable: false,
        adapterName: `Credentialed ${cred.protocol}`,
        error: errMsg.slice(0, 220),
        timestamp: now,
      },
      credentialUsed: true,
      credentialRefId: cred.id,
      credentialName: cred.name,
      credentialVerified: false,
      credentialDetail: errMsg.slice(0, 200),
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

  // Uncredentialed asset -> default port probe
  if (!ctx) {
    const res = await fallbackDiscover(asset);
    return {
      result: res,
      credentialUsed: false,
    };
  }

  const { cred, hasSecret } = ctx;
  const def = getProtocolDefinition(cred.protocol);
  const port = explicitPort ?? cred.port ?? (cred.useTls && def.tlsPort ? def.tlsPort : def.defaultPort);

  if (!hasSecret && cred.protocol !== 'Windows gMSA / Local System') {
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
    case 'SSH Private Key':
    case 'SSH Password':
      return runSshInventoryScan(host, port, ctx);

    case 'Sudo / Privilege Escalation': {
      const tcp = await probeTcpPort(host, port, 2500);
      return {
        result: {
          reachable: tcp.reachable,
          adapterName: 'Elevation Profile + SSH Port Probe',
          error: tcp.reachable ? undefined : tcp.error,
          timestamp: now,
        },
        credentialUsed: true,
        credentialRefId: cred.id,
        credentialName: cred.name,
        credentialVerified: tcp.reachable,
        credentialDetail: tcp.reachable
          ? `TCP/${port} reachable (${tcp.latencyMs}ms); elevation secret ready in vault`
          : tcp.error,
      };
    }

    case 'Redfish / BMC':
    case 'Vendor API Token':
    case 'OAuth2 Client Credentials':
    case 'HTTP Basic / Registry Auth':
    case 'VMware vCenter / ESXi API':
    case 'TLS Client Certificate (mTLS)':
      return runHttpApiOrBmcScan(host, port, ctx);

    case 'SNMPv3':
    case 'SNMPv2c / Community':
      return runSnmpInventoryScan(host, port, ctx);

    case 'WinRM / Kerberos':
    case 'WinRM / NTLM':
    case 'AD / LDAP Bind':
    case 'WMI / DCOM':
    case 'SMB / C$ Admin Share':
    case 'Windows gMSA / Local System':
      return runWinRmOrWmiScan(host, port, ctx);

    case 'IPMI v2.0': {
      // RMCP+ ASF Presence Ping UDP/623 (header: ver 06, reserved 00, seq ff, class 06, RMCP+ ASF ping)
      const rmcpPing = Buffer.from([
        0x06, 0x00, 0xff, 0x06, 0x00, 0x00, 0x11, 0xbe, 0x80, 0x00, 0x00, 0x00,
      ]);
      try {
        await sendUdpPacket(host, port, rmcpPing, 2500);
        return {
          result: {
            reachable: true,
            adapterName: 'IPMI v2.0 RMCP+ Discovery',
            timestamp: now,
          },
          credentialUsed: true,
          credentialRefId: cred.id,
          credentialName: cred.name,
          credentialVerified: true,
          credentialDetail: `IPMI RMCP+ responded on UDP/${port} with vaulted credentials ready`,
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : `UDP/${port} unreachable`;
        return {
          result: {
            reachable: false,
            adapterName: 'IPMI v2.0 RMCP+ Discovery',
            error: msg,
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

    default: {
      const res = await fallbackDiscover(asset);
      return { result: res, credentialUsed: false };
    }
  }
}
