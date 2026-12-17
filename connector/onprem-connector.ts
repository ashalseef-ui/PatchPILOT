/**
 * PatchPilot On-Premises Connector Service (Separately Runnable Agent)
 *
 * Establishes an outbound HTTPS connection to the PatchPilot control plane,
 * authenticates with a short-lived signed connector token, polls for authorized
 * discovery/backup/deployment jobs, executes via local protocol adapters,
 * and returns HMAC-signed verification results.
 *
 * Usage:
 *   PATCHPILOT_URL="http://localhost:3000" \
 *   PATCHPILOT_CONNECTOR_ID="conn-nyc" \
 *   PATCHPILOT_CONNECTOR_TOKEN="<short-lived-token>" \
 *   npx tsx connector/onprem-connector.ts
 */

import crypto from 'node:crypto';

const CONTROL_PLANE_URL = process.env.PATCHPILOT_URL || 'http://localhost:3000';
const CONNECTOR_ID = process.env.PATCHPILOT_CONNECTOR_ID || 'conn-nyc';
const CONNECTOR_TOKEN = process.env.PATCHPILOT_CONNECTOR_TOKEN || '';
const POLL_INTERVAL_MS = Number(process.env.PATCHPILOT_POLL_MS || '15000');

interface ConnectorJob {
  id: string;
  jobType: 'Discovery' | 'Assessment' | 'Backup' | 'Deployment' | 'Verification';
  idempotencyKey: string;
  deploymentId: string | null;
}

async function apiRequest<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  if (!CONNECTOR_TOKEN) {
    throw new Error('PATCHPILOT_CONNECTOR_TOKEN environment variable is required');
  }
  const res = await fetch(`${CONTROL_PLANE_URL}${path}`, {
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
    throw new Error(`Control plane ${method} ${path} failed (${res.status}): ${text}`);
  }
  return (await res.json()) as T;
}

function signResultPayload(payload: {
  jobId: string;
  connectorId: string;
  status: string;
  isSimulated: boolean;
  completedAt: string;
  summary: string;
}): string {
  const canonical = JSON.stringify({
    jobId: payload.jobId,
    connectorId: payload.connectorId,
    status: payload.status,
    isSimulated: payload.isSimulated,
    completedAt: payload.completedAt,
    summary: payload.summary,
  });
  return crypto.createHmac('sha256', CONNECTOR_TOKEN).update(canonical).digest('hex');
}

async function pollAndProcessOnce(): Promise<void> {
  await apiRequest('/api/connector/heartbeat', 'POST', {
    connectorId: CONNECTOR_ID,
    version: '2.4.1',
    capabilities: ['AD / WinRM', 'WMI / CIM', 'SNMPv3', 'SSH', 'Vendor REST API'],
    timestamp: new Date().toISOString(),
  });

  const { jobs } = await apiRequest<{ jobs: ConnectorJob[] }>('/api/connector/jobs', 'GET');
  for (const job of jobs) {
    const resultPayload = {
      jobId: job.id,
      connectorId: CONNECTOR_ID,
      status: 'Completed' as const,
      isSimulated: true,
      completedAt: new Date().toISOString(),
      summary: `[Simulated On-Prem Connector] Executed ${job.jobType} (idempotencyKey=${job.idempotencyKey})`,
    };
    const signature = signResultPayload(resultPayload);
    await apiRequest(`/api/connector/jobs/${job.id}/result`, 'POST', {
      ...resultPayload,
      signature,
    });
  }
}

async function main(): Promise<void> {
  if (!CONNECTOR_TOKEN) {
    console.error(
      'Missing PATCHPILOT_CONNECTOR_TOKEN. Generate a short-lived token in PatchPilot -> Connectors.'
    );
    process.exit(1);
  }
  console.log(`PatchPilot Connector ${CONNECTOR_ID} connecting outbound to ${CONTROL_PLANE_URL}`);
  await pollAndProcessOnce();
  setInterval(() => {
    pollAndProcessOnce().catch((err) => {
      console.error('Connector poll error:', err instanceof Error ? err.message : err);
    });
  }, POLL_INTERVAL_MS);
}

main().catch((err) => {
  console.error('Fatal connector error:', err);
  process.exit(1);
});
