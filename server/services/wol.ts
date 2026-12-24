import dgram from 'node:dgram';

export interface WolResult {
  mac: string;
  success: boolean;
  error?: string;
}

export function sendWakeOnLanPacket(macAddress: string, broadcastIp = '255.255.255.255', port = 9): Promise<WolResult> {
  return new Promise((resolve) => {
    const cleanMac = macAddress.trim().replace(/[-:]/g, '');
    if (cleanMac.length !== 12 || !/^[0-9a-fA-F]{12}$/.test(cleanMac)) {
      resolve({ mac: macAddress, success: false, error: `Invalid MAC address format: "${macAddress}"` });
      return;
    }

    const macBytes = Buffer.alloc(6);
    for (let i = 0; i < 6; i++) {
      macBytes[i] = parseInt(cleanMac.substr(i * 2, 2), 16);
    }

    // Magic packet: 6 bytes of 0xFF followed by 16 repetitions of MAC address (6 * 16 = 96 bytes) = 102 bytes total
    const packet = Buffer.alloc(102);
    for (let i = 0; i < 6; i++) {
      packet[i] = 0xff;
    }
    for (let i = 0; i < 16; i++) {
      macBytes.copy(packet, 6 + i * 6);
    }

    const socket = dgram.createSocket('udp4');
    socket.bind(() => {
      socket.setBroadcast(true);
      socket.send(packet, 0, packet.length, port, broadcastIp, (err) => {
        socket.close();
        if (err) {
          resolve({ mac: macAddress, success: false, error: err.message });
        } else {
          resolve({ mac: macAddress, success: true });
        }
      });
    });

    socket.on('error', (err) => {
      try {
        socket.close();
      } catch {}
      resolve({ mac: macAddress, success: false, error: err.message });
    });
  });
}
