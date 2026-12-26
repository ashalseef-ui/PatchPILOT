/**
 * SeefPatchPulse On-Premises Connector Runner
 *
 * Performs a hardware + OS + software inventory scan (registry + on-device),
 * uploads the snapshot over outbound HTTPS, and executes any authorized queued
 * Uninstall or Discovery jobs assigned to this connector.
 *
 * Runs a single pass by default (or continuous polling with --watch).
 *
 * Usage:
 *   PATCHPILOT_URL="http://localhost:3000" \
 *   PATCHPILOT_CONNECTOR_ID="<connector-id>" \
 *   PATCHPILOT_CONNECTOR_TOKEN="<short-lived-token>" \
 *   PATCHPILOT_CONNECTOR_SIGNING_KEY="<payload-signing-key>" \
 *   npx tsx connector/onprem-connector.ts
 */

import crypto from 'node:crypto';
import type { SoftwareSourceCategory } from '../shared/types/index.ts';
import { collectLocalHostInventory } from '../server/inventory/index.ts';
import { executeLocalOsUninstall } from '../server/engine/localUninstallExecutor.ts';

const cliArgs = Object.fromEntries(
  process.argv.slice(2).map((a) => {
    const idx = a.indexOf('=');
    return idx > 0
      ? [a.slice(0, idx).replace(/^--/, ''), a.slice(idx + 1)]
      : [a.replace(/^--/, ''), 'true'];
  })
);

const CONTROL_PLANE_URL = (
  cliArgs.url ||
  process.env.PATCHPILOT_URL ||
  'http://localhost:3000'
).replace(/\/$/, '');
const ALLOW_INSECURE_HTTP =
  cliArgs['allow-insecure-http'] === 'true' ||
  process.env.PATCHPILOT_ALLOW_INSECURE_HTTP === 'true';
const CONNECTOR_ID = cliArgs.id || process.env.PATCHPILOT_CONNECTOR_ID || 'conn-local';
const CONNECTOR_TOKEN = cliArgs.token || process.env.PATCHPILOT_CONNECTOR_TOKEN || '';
const CONNECTOR_SIGNING_KEY =
  cliArgs['signing-key'] || process.env.PATCHPILOT_CONNECTOR_SIGNING_KEY || '';
const WATCH_MODE = cliArgs.watch === 'true';
const WATCH_INTERVAL_MS = Math.max(
  5000,
  (Number(cliArgs.interval) || 30) * 1000
);

function assertSafeControlPlaneUrl(rawUrl: string): void {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid PATCHPILOT_URL: ${rawUrl}`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported PATCHPILOT_URL protocol: ${parsed.protocol}`);
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1';
  if (parsed.protocol === 'http:' && !isLoopback && !ALLOW_INSECURE_HTTP) {
    throw new Error(
      'Refusing plaintext HTTP to a non-loopback control plane. Use https:// (or pass --allow-insecure-http=true / PATCHPILOT_ALLOW_INSECURE_HTTP=true for isolated lab use).'
    );
  }
}

assertSafeControlPlaneUrl(CONTROL_PLANE_URL);

interface QueuedConnectorJob {
  id: string;
  jobType: 'Discovery' | 'Deployment' | 'Verification' | 'Backup' | 'Rollback' | 'Uninstall';
  state: string;
  targetAssetIds?: string[];
  uninstallPayload?: {
    uninstallJobId: string;
    packageName: string;
    sourceCategory: SoftwareSourceCategory;
  };
  rollbackPayload?: {
    deploymentId: string;
    updateId: string;
    externalId: string;
    packageName: string;
    kbId?: string | null;
    previousVersion?: string | null;
    sourceCategory?: SoftwareSourceCategory;
    preBackupId?: string | null;
    preBackupChecksumSha256?: string | null;
    reason?: string;
  } | null;
}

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
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) {
    const text = await res.text();
    const hint =
      res.status === 401
        ? ' Token may be expired, rotated, or revoked—update PATCHPILOT_CONNECTOR_TOKEN and PATCHPILOT_CONNECTOR_SIGNING_KEY.'
        : '';
    throw new Error(`Control plane ${method} ${reqPath} failed (${res.status}): ${text}${hint}`);
  }
  return (await res.json()) as T;
}

function signJobResult(
  jobId: string,
  status: 'Completed' | 'Failed',
  completedAt: string,
  summary: string
): string {
  const canonical = JSON.stringify({
    jobId,
    connectorId: CONNECTOR_ID,
    status,
    completedAt,
    summary,
  });
  return crypto
    .createHmac('sha256', CONNECTOR_SIGNING_KEY)
    .update(canonical)
    .digest('hex');
}

async function uploadHeartbeat(): Promise<Awaited<ReturnType<typeof collectLocalHostInventory>>> {
  const inv = await collectLocalHostInventory();
  const capabilities = [
    'Manual Inventory Scan',
    'Full Hardware Inventory',
    'Registry + On-Device Software',
  ];
  if (CONNECTOR_SIGNING_KEY) {
    capabilities.push('Uninstall', 'Rollback');
  }

  await apiRequest('/api/connector/heartbeat', 'POST', {
    connectorId: CONNECTOR_ID,
    version: '1.0.0',
    capabilities,
    timestamp: new Date().toISOString(),
    hostTelemetry: {
      hostname: inv.hostname,
      ipAddresses: inv.primaryIps,
      macAddress: inv.primaryMac,
      serialNumber: inv.serialNumber,
      assetType: inv.suggestedAssetType,
      manufacturer: inv.manufacturer,
      model: inv.model,
      osOrFirmwareVersion: inv.osOrFirmwareVersion,
      hardware: inv.hardware,
      packages: inv.software,
    },
  });

  console.log(
    `Inventory scan uploaded for ${inv.hostname}: ${inv.software.length} software entries (${inv.hardware.ramTotalGb} GB RAM, ${inv.hardware.cpuCores} CPU threads).`
  );
  return inv;
}

async function processQueuedJobs(hostname: string): Promise<void> {
  const { jobs } = await apiRequest<{ jobs: QueuedConnectorJob[] }>('/api/connector/jobs', 'GET');
  if (!Array.isArray(jobs) || jobs.length === 0) return;

  if (!CONNECTOR_SIGNING_KEY) {
    console.warn(
      `${jobs.length} queued job(s) waiting for connector ${CONNECTOR_ID}, but PATCHPILOT_CONNECTOR_SIGNING_KEY is not set; skipping execution.`
    );
    return;
  }

  let anyUninstalled = false;
  for (const job of jobs) {
    const completedAt = new Date().toISOString();
    if (job.jobType === 'Uninstall' && job.uninstallPayload?.packageName) {
      const pkg = job.uninstallPayload.packageName;
      const cat = job.uninstallPayload.sourceCategory;
      console.log(`Executing queued Uninstall job ${job.id} for "${pkg}" on ${hostname}...`);
      const res = await executeLocalOsUninstall(hostname, pkg, cat);
      const status: 'Completed' | 'Failed' =
        res.success && res.verifiedRemoved ? 'Completed' : 'Failed';
      const summary =
        status === 'Completed'
          ? `${res.commandExecuted}: removed "${pkg}" and verified absence on ${hostname}.`
          : res.error || `Failed to uninstall "${pkg}" on ${hostname}.`;
      const signature = signJobResult(job.id, status, completedAt, summary);
      await apiRequest(`/api/connector/jobs/${encodeURIComponent(job.id)}/result`, 'POST', {
        status,
        completedAt,
        summary,
        signature,
      });
      console.log(`Job ${job.id} -> ${status}: ${summary}`);
      if (status === 'Completed') anyUninstalled = true;
    } else if (job.jobType === 'Rollback' && job.rollbackPayload?.packageName) {
      const pkg = job.rollbackPayload.packageName;
      const cat = job.rollbackPayload.sourceCategory;
      console.log(`Executing queued Rollback job ${job.id} for "${pkg}" (${job.rollbackPayload.externalId}) on ${hostname}...`);
      const res = await executeLocalOsUninstall(hostname, pkg, cat);
      const status: 'Completed' | 'Failed' =
        res.success && res.verifiedRemoved ? 'Completed' : 'Failed';
      const rebootSuffix = res.rebootRequired ? ' (reboot required to finalize removal)' : '';
      const summary =
        status === 'Completed'
          ? `${res.commandExecuted}: reverted "${pkg}" and verified absence on ${hostname}${rebootSuffix}.`
          : res.error || `Failed to roll back "${pkg}" on ${hostname}.`;
      const signature = signJobResult(job.id, status, completedAt, summary);
      await apiRequest(`/api/connector/jobs/${encodeURIComponent(job.id)}/result`, 'POST', {
        status,
        completedAt,
        summary,
        signature,
      });
      console.log(`Rollback job ${job.id} -> ${status}: ${summary}`);
      if (status === 'Completed') anyUninstalled = true;
    } else if (job.jobType === 'Discovery') {
      await uploadHeartbeat();
      const summary = `Refreshed live OS & software inventory from ${hostname}.`;
      const signature = signJobResult(job.id, 'Completed', completedAt, summary);
      await apiRequest(`/api/connector/jobs/${encodeURIComponent(job.id)}/result`, 'POST', {
        status: 'Completed',
        completedAt,
        summary,
        signature,
      });
      console.log(`Job ${job.id} -> Completed: ${summary}`);
    }
  }

  if (anyUninstalled) {
    await uploadHeartbeat();
  }
}

async function runPass(): Promise<void> {
  const inv = await uploadHeartbeat();
  await processQueuedJobs(inv.hostname);
}

async function main(): Promise<void> {
  await runPass();
  if (WATCH_MODE) {
    let passInFlight = false;
    console.log(`Watching for queued connector jobs every ${Math.round(WATCH_INTERVAL_MS / 1000)}s...`);
    setInterval(() => {
      if (passInFlight) return;
      passInFlight = true;
      runPass()
        .catch((err) => {
          console.error('Connector watch pass failed:', err instanceof Error ? err.message : err);
        })
        .finally(() => {
          passInFlight = false;
        });
    }, WATCH_INTERVAL_MS);
  }
}

main().catch((err) => {
  console.error('Connector runner failed:', err instanceof Error ? err.message : err);
  process.exit(1);
});
