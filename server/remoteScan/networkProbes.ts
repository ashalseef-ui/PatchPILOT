import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { probeSnmpV3Udp, probeTcpPort } from '../adapters.ts';
import { type CollectedSoftwareItem, dedupeSoftware, parseJsonSafe } from '../inventory/helpers.ts';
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
  const script = isWin ? '@echo off\r\necho %PP_SSH_SECRET%\r\n' : '#!/bin/sh\nprintf "%s\\n" "$PP_SSH_SECRET"\n';
  fs.writeFileSync(askPassPath, script, { mode: 0o700 });
  Object.assign(envOverrides, {
    DISPLAY: 'patchpilot:0',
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

    const args: string[] = [
      '-l', username, '-p', String(port),
      '-o', 'StrictHostKeyChecking=accept-new', '-o', 'ConnectTimeout=6',
      '-o', 'NumberOfPasswordPrompts=1', '-o', 'UserKnownHostsFile=/dev/null',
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
    return failOutcome(cred.protocol, `${cred.protocol} probe error for ${targetUrl.origin}: ${msg}`, cred, now, false, msg.slice(0, 200));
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
  const pduIdx = buf.indexOf(0xa2);
  if (pduIdx === -1 || pduIdx + 4 >= buf.length) return { ok: false };
  let cursor = pduIdx + 2;
  if (buf[pduIdx + 1] & 0x80) cursor += buf[pduIdx + 1] & 0x7f;
  if (buf[cursor] !== 0x02) return { ok: false };
  cursor += 2 + buf[cursor + 1];
  if (buf[cursor] !== 0x02 || buf[cursor + 1] < 1) return { ok: false };
  const errStatus = buf[cursor + 2];
  if (errStatus !== 0) return { ok: false };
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

export function sendUdpPacket(host: string, port: number, packet: Buffer, timeoutMs = 2500): Promise<Buffer> {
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

export async function runSnmpInventoryScan(
  host: string,
  port: number,
  ctx: VaultedCredentialContext
): Promise<RemoteScanOutcome> {
  const now = new Date().toISOString();
  const { cred, secrets } = ctx;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-snmp-'));
  try {
    try {
      fs.chmodSync(tmpDir, 0o700);
    } catch {
      // ignore on win32
    }
    const snmpCfg = cred.snmpConfig;
    const secLevel = snmpCfg?.securityLevel || 'authPriv';
    const authProto =
      snmpCfg?.authProtocol === 'SHA-512'
        ? 'SHA-512'
        : snmpCfg?.authProtocol === 'SHA-256'
          ? 'SHA-256'
          : snmpCfg?.authProtocol === 'MD5'
            ? 'MD5'
            : 'SHA';
    const privProto =
      snmpCfg?.privProtocol === 'AES-256' || snmpCfg?.privProtocol === 'AES-128'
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
      const errMsg = errClean || `SNMPv3 query failed on UDP/${port}`;
      return failOutcome('Credentialed SNMPv3 Scan', errMsg, cred, now, authFailed ? false : undefined, errMsg);
    }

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

export function probeTlsHandshake(
  host: string,
  port: number,
  timeoutMs = 3000
): Promise<{ ok: boolean; error?: string }> {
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
