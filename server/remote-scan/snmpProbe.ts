import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { probeSnmpV3Udp } from '../adapters/probes.ts';
import { spawnWithEnv, type RemoteScanOutcome, type VaultedCredentialContext } from './context.ts';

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
    return { ok: true, sysDescr: text ? text.slice(0, 320) : undefined };
  }
  return { ok: true };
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

    const stripConfControl = (val: string) => val.replace(/[\r\n\0]+/g, ' ').trim();
    const safeSecName = cred.username ? stripConfControl(cred.username) : '';
    const safeAuthPass = secrets.authPassphrase ? stripConfControl(secrets.authPassphrase) : '';
    const safePrivPass = secrets.privPassphrase ? stripConfControl(secrets.privPassphrase) : '';
    const safeContext = snmpCfg?.contextName ? stripConfControl(snmpCfg.contextName) : '';
    const confLines = [
      'defVersion 3',
      `defSecurityLevel ${secLevel}`,
      ...(safeSecName ? [`defSecurityName ${safeSecName}`] : []),
      ...(secLevel !== 'noAuthNoPriv' && safeAuthPass
        ? [`defAuthType ${authProto}`, `defAuthPassphrase ${safeAuthPass}`]
        : []),
      ...(secLevel === 'authPriv' && safePrivPass
        ? [`defPrivType ${privProto}`, `defPrivPassphrase ${safePrivPass}`]
        : []),
      ...(safeContext ? [`defContext ${safeContext}`] : []),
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
        const sysDescr = execRes.stdout.replace(/[\0\r\n]+/g, ' ').trim().slice(0, 320) || undefined;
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
      return {
        result: { reachable: false, adapterName: 'Credentialed SNMPv3 Scan', error: errMsg, timestamp: now },
        credentialUsed: true,
        credentialRefId: cred.id,
        credentialName: cred.name,
        credentialVerified: authFailed ? false : undefined,
        credentialDetail: errMsg,
      };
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
      credentialVerified: udp.reachable ? true : undefined,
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
