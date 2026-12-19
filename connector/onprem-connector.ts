/**
 * PatchPilot Manual Read-Only Connector Scanner
 *
 * Performs a single, strictly READ-ONLY hardware + OS + software scan
 * (reading BOTH OS/registry package records AND on-device runtimes/binaries),
 * uploads the snapshot over outbound HTTPS, and exits.
 * No background scheduling or automatic polling runs unless you invoke it.
 *
 * Usage:
 *   PATCHPILOT_URL="http://localhost:3000" \
 *   PATCHPILOT_CONNECTOR_ID="<connector-id>" \
 *   PATCHPILOT_CONNECTOR_TOKEN="<short-lived-token>" \
 *   npx tsx connector/onprem-connector.ts
 */

import os from 'node:os';
import { collectLocalHostInventory } from '../server/inventory.ts';

const CONTROL_PLANE_URL = (process.env.PATCHPILOT_URL || 'http://localhost:3000').replace(/\/$/, '');
const CONNECTOR_ID = process.env.PATCHPILOT_CONNECTOR_ID || 'conn-local';
const CONNECTOR_TOKEN = process.env.PATCHPILOT_CONNECTOR_TOKEN || '';

async function apiRequest<T>(reqPath: string, method = 'GET', body?: unknown): Promise<T> {
  if (!CONNECTOR_TOKEN) {
    throw new Error('PATCHPILOT_CONNECTOR_TOKEN environment variable is required');
  }
  const res = await fetch(`${CONTROL_PLANE_URL}${reqPath}`, {
    method,
    headers: {
      'Content-Type': 'application/json',
      'X-Connector-Token': CONNECTOR_TOKEN,
      'X-Connector-Id': CONNECTOR_ID,
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`Control plane ${method} ${reqPath} failed (${res.status}): ${text}`);
  }
  return (await res.json()) as T;
}

async function runManualReadOnlyScan(): Promise<void> {
  const inv = await collectLocalHostInventory();
  const platform = os.platform();

  const hostTelemetry = {
    hostname: inv.hostname,
    ipAddresses: inv.primaryIps,
    macAddress: inv.primaryMac,
    serialNumber: inv.serialNumber,
    assetType: platform === 'win32' ? ('Windows Desktop' as const) : ('Linux Server' as const),
    manufacturer: inv.manufacturer,
    model: inv.model,
    osOrFirmwareVersion: inv.osOrFirmwareVersion,
    hardware: inv.hardware,
    packages: inv.software,
  };

  await apiRequest('/api/connector/heartbeat', 'POST', {
    connectorId: CONNECTOR_ID,
    version: '3.0.0-readonly',
    capabilities: ['Manual Read-Only Scan', 'Hardware Inventory', 'Registry + On-Device Software'],
    timestamp: new Date().toISOString(),
    hostTelemetry,
  });

  console.log(
    `Manual read-only scan uploaded for ${inv.hostname}: ${inv.software.length} software entries (${inv.hardware.ramTotalGb} GB RAM, ${inv.hardware.cpuCores} CPU threads).`
  );
}

runManualReadOnlyScan().catch((err) => {
  console.error('Manual read-only scan failed:', err instanceof Error ? err.message : err);
  process.exit(1);
});
