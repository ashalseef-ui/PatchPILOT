import dgram from 'node:dgram';
import net from 'node:net';

const SNMPV3_DISCOVERY_PDU = Buffer.from([
  0x30, 0x3a, 0x02, 0x01, 0x03, 0x30, 0x0f, 0x02, 0x02, 0x4a, 0x69, 0x02, 0x03, 0x00, 0xff, 0xe3,
  0x04, 0x01, 0x04, 0x02, 0x01, 0x03, 0x04, 0x10, 0x30, 0x0e, 0x04, 0x00, 0x02, 0x01, 0x00, 0x02,
  0x01, 0x00, 0x04, 0x00, 0x04, 0x00, 0x04, 0x00, 0x30, 0x12, 0x04, 0x00, 0x04, 0x00, 0xa0, 0x0c,
  0x02, 0x02, 0x4a, 0x69, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x00,
]);

export async function probeSnmpV3Udp(
  host: string,
  port = 161,
  timeoutMs = 2500
): Promise<{ reachable: boolean; latencyMs: number; transport: 'UDP'; error?: string }> {
  const start = Date.now();
  const cleanHost = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  const family: 'udp4' | 'udp6' = net.isIPv6(cleanHost) ? 'udp6' : 'udp4';
  return new Promise((resolve) => {
    const socket = dgram.createSocket(family);
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const finish = (reachable: boolean, error?: string) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      try { socket.close(); } catch { /* ignore */ }
      resolve({ reachable, latencyMs: Date.now() - start, transport: 'UDP', error });
    };
    timer = setTimeout(() => finish(false, `UDP/${port} SNMPv3 discovery timed out after ${timeoutMs}ms`), timeoutMs);
    socket.once('message', (msg) => finish(msg.length > 0 && msg[0] === 0x30, msg.length > 0 && msg[0] === 0x30 ? undefined : `UDP/${port} unexpected non-SNMP response`));
    socket.once('error', (err: NodeJS.ErrnoException) => finish(false, `UDP/${port} ${err.code || 'ERROR'}: ${err.message}`));
    try {
      socket.connect(port, cleanHost, () => {
        socket.send(SNMPV3_DISCOVERY_PDU, (sendErr) => {
          if (sendErr) finish(false, `UDP/${port} ${(sendErr as NodeJS.ErrnoException).code || 'SEND_ERROR'}: ${sendErr.message}`);
        });
      });
    } catch (err) {
      finish(false, `UDP/${port} ${err instanceof Error ? err.message : 'socket error'}`);
    }
  });
}

export async function probeTcpPort(
  host: string,
  port: number,
  timeoutMs = 2500,
  signal?: AbortSignal
): Promise<{ reachable: boolean; latencyMs: number; transport: 'TCP'; error?: string }> {
  const start = Date.now();
  if (signal?.aborted) {
    return { reachable: false, latencyMs: 0, transport: 'TCP', error: 'Probe aborted' };
  }
  const cleanHost = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  return new Promise((resolve) => {
    let socket: net.Socket | null = null;
    let settled = false;
    const onAbort = () => finish(false, 'Probe aborted');
    const finish = (reachable: boolean, error?: string) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', onAbort);
      if (socket) {
        socket.removeAllListeners();
        socket.destroy();
      }
      resolve({ reachable, latencyMs: Date.now() - start, transport: 'TCP', error });
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    try {
      socket = net.createConnection({ host: cleanHost, port });
    } catch (err) {
      finish(false, `TCP/${port} ${err instanceof Error ? err.message : 'ERROR'}`);
      return;
    }
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false, `TCP/${port} connection timed out after ${timeoutMs}ms`));
    socket.once('error', (err: NodeJS.ErrnoException) => finish(false, `TCP/${port} ${err.code || 'ERROR'}: ${err.message}`));
  });
}
