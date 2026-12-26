import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { probeTcpPort } from '../adapters/probes.ts';
import { type CollectedSoftwareItem, dedupeSoftware, parseJsonSafe } from '../inventory/helpers.ts';
export {
  buildSnmpV2cSysDescrPacket,
  parseSnmpV2cSysDescrResponse,
  probeTlsHandshake,
  runSnmpInventoryScan,
} from './snmpProbe.ts';
import {
  isSafeRemoteHost,
  isSafeRemoteUsername,
  parseEndpointUrlSafe,
  spawnWithEnv,
  type RemoteScanOutcome,
  type VaultedCredentialContext,
} from './context.ts';

function failOutcome(
  adapterName: string,
  error: string,
  cred: VaultedCredentialContext['cred'],
  timestamp: string,
  verified: boolean | undefined = false,
  detail = error
): RemoteScanOutcome {
  return {
    result: { reachable: false, adapterName, error, timestamp },
    credentialUsed: true,
    credentialRefId: cred.id,
    credentialName: cred.name,
    credentialVerified: verified,
    credentialDetail: detail,
  };
}

function writeAskPassScript(
  tempDir: string,
  secret: string,
  envOverrides: Record<string, string | undefined>
): void {
  const isWin = os.platform() === 'win32';
  const askPassPath = path.join(tempDir, isWin ? 'askpass.cmd' : 'askpass.sh');
  const script = isWin
    ? '@echo off\r\npowershell.exe -NoProfile -NonInteractive -Command "[Console]::WriteLine($env:PP_SSH_SECRET)"\r\n'
    : '#!/bin/sh\nprintf "%s\\n" "$PP_SSH_SECRET"\n';
  fs.writeFileSync(askPassPath, script, { mode: 0o700 });
  Object.assign(envOverrides, {
    DISPLAY: 'seefpatchpulse:0',
    SSH_ASKPASS: askPassPath,
    SSH_ASKPASS_REQUIRE: 'force',
    PP_SSH_SECRET: secret,
  });
}

export function parseSshInventoryOutput(stdout: string, _nowIso?: string): {
  osOrFirmwareVersion?: string;
  software: CollectedSoftwareItem[];
} {
  const lines = stdout.split(/\r?\n/);
  let prettyName = '';
  let osName = '';
  let osVersionId = '';
  let macProd = '';
  let macVer = '';
  let macBuild = '';
  let ppUname = '';
  let kernelUnameLine = '';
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
      if (line.startsWith('PP_UNAME=')) {
        ppUname = line.slice('PP_UNAME='.length).trim();
      } else if (line.startsWith('PRETTY_NAME=')) {
        prettyName = line.slice('PRETTY_NAME='.length).replace(/^["']|["']$/g, '').trim();
      } else if (line.startsWith('NAME=')) {
        osName = line.slice('NAME='.length).replace(/^["']|["']$/g, '').trim();
      } else if (line.startsWith('VERSION_ID=')) {
        osVersionId = line.slice('VERSION_ID='.length).replace(/^["']|["']$/g, '').trim();
      } else if (line.startsWith('MAC_PRODUCT=')) {
        macProd = line.slice('MAC_PRODUCT='.length).trim();
      } else if (line.startsWith('MAC_VERSION=')) {
        macVer = line.slice('MAC_VERSION='.length).trim();
      } else if (line.startsWith('MAC_BUILD=')) {
        macBuild = line.slice('MAC_BUILD='.length).trim();
      } else if (
        !line.includes('=') &&
        !kernelUnameLine &&
        /^(Linux|Darwin|FreeBSD|OpenBSD|NetBSD|SunOS|AIX)\b/i.test(line)
      ) {
        kernelUnameLine = line;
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
    const rawVendor = parts[3]?.trim();
    const vendor =
      rawVendor && rawVendor !== '(none)'
        ? rawVendor
        : mode === 'apt'
          ? 'Debian/Ubuntu'
          : 'RPM Vendor';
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

  const constructedLinuxOs = osName
    ? osVersionId && !osName.includes(osVersionId)
      ? `${osName} ${osVersionId}`
      : osName
    : '';
  const macOsName =
    macProd && macVer
      ? `${macProd} ${macVer}${macBuild ? ` (${macBuild})` : ''}`
      : macProd || '';
  const osOrFirmwareVersion =
    prettyName || constructedLinuxOs || macOsName || ppUname || kernelUnameLine || undefined;
  return {
    osOrFirmwareVersion,
    software: dedupeSoftware(rawPkgs).slice(0, 600),
  };
}

export async function runSshInventoryScan(
  host: string,
  port: number,
  ctx: VaultedCredentialContext
): Promise<RemoteScanOutcome> {
  const now = new Date().toISOString();
  const { cred, secrets } = ctx;
  const username = cred.username?.trim() || '';
  if (!isSafeRemoteUsername(username, false)) {
    return failOutcome('Credentialed SSH Scan', `SSH credential "${cred.name}" has an invalid or missing POSIX username.`, cred, now);
  }

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-ssh-'));
  try {
    try {
      fs.chmodSync(tempDir, 0o700);
    } catch {
      // ignore on win32
    }

    const knownHostsTarget = os.platform() === 'win32' ? 'NUL' : '/dev/null';
    const args: string[] = [
      '-l', username, '-p', String(port),
      '-o', 'StrictHostKeyChecking=accept-new', '-o', 'ConnectTimeout=6',
      '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=2',
      '-o', 'NumberOfPasswordPrompts=1', '-o', `UserKnownHostsFile=${knownHostsTarget}`,
    ];
    const envOverrides: Record<string, string | undefined> = {};

    const keyPem = secrets.privateKeyPem?.trim() || '';
    const loginPass = secrets.password || secrets.rawSecret || '';
    const keyPassphrase = secrets.passphrase || '';

    if (cred.protocol === 'SSH Password' || (!keyPem && loginPass)) {
      if (!loginPass) {
        return failOutcome('Credentialed SSH Scan', `SSH password missing in vault for "${cred.name}".`, cred, now);
      }
      writeAskPassScript(tempDir, loginPass, envOverrides);
      args.push('-o', 'PubkeyAuthentication=no', '-o', 'PreferredAuthentications=password,keyboard-interactive');
    } else if (keyPem) {
      const keyPath = path.join(tempDir, 'id_key');
      fs.writeFileSync(keyPath, keyPem.endsWith('\n') ? keyPem : `${keyPem}\n`, { mode: 0o600 });
      args.push('-i', keyPath, '-o', 'IdentitiesOnly=yes');
      if (keyPassphrase) writeAskPassScript(tempDir, keyPassphrase, envOverrides);
      else args.push('-o', 'BatchMode=yes');
    } else {
      return failOutcome('Credentialed SSH Scan', `SSH credential "${cred.name}" has neither private key nor password in vault.`, cred, now);
    }

    const remoteScript =
      'echo "PP_UNAME=$(uname -srm)"; ' +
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
      'grep -E "^(PRETTY_NAME|NAME|VERSION_ID)=" /etc/os-release 2>/dev/null; ' +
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
    const isAuthFailure = /permission denied|authentication failed|incorrect passphrase|too many authentication failures|publickey/i.test(stderrClean);
    const errMsg = isAuthFailure
      ? `SSH authentication rejected for ${username}@${host}:${port}: ${stderrClean}`
      : `SSH connection failed to ${host}:${port}: ${stderrClean || 'connection failed'}`;
    return failOutcome(`SSH (${cred.protocol})`, errMsg, cred, now, isAuthFailure ? false : undefined, stderrClean || 'SSH connection failed');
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

export async function runHttpApiOrBmcScan(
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
    return failOutcome(cred.protocol, `Credential "${cred.name}" has a disallowed or invalid endpoint URL.`, cred, now);
  }

  const targetUrl =
    explicitUrl ??
    new URL(`${scheme}://${net.isIPv6(host) ? `[${host}]` : host}:${port}${defaultPath}`);

  if (!isSafeRemoteHost(targetUrl.hostname)) {
    return failOutcome(cred.protocol, `Blocked scan against restricted endpoint host ${targetUrl.hostname}.`, cred, now);
  }

  const headers: Record<string, string> = {
    Accept: 'application/json',
    'User-Agent': 'SeefPatchPulse-Discovery/1.0',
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
      credentialVerified: isAuthError ? false : response.statusCode < 400 ? true : undefined,
      credentialDetail: detail,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'HTTPS request failed';
    return failOutcome(cred.protocol, `${cred.protocol} probe error for ${targetUrl.origin}: ${msg}`, cred, now, undefined, msg.slice(0, 200));
  }
}


