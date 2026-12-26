# SeefPatchPulse On-Premises Connector Interface

The SeefPatchPulse on-premises connector runs inside private network segments where cloud servers cannot reach devices directly. It maintains an **outbound-only TLS connection** to the SeefPatchPulse control plane.

## Security Model
- **Zero inbound firewall ports**: Connector initiates all requests outbound.
- **Short-lived bearer tokens (`ppc_...`)**: Issued by Administrators via `POST /api/connectors` or `POST /api/connectors/:id/rotate-token` and revoked instantly upon rotation or revocation.
- **Dedicated payload HMAC key (`payloadSigningKey`)**: Registration and token rotation return a separate `payloadSigningKey` derived from the connector secret, tenant, and token version so payload integrity signatures do not reuse the `X-Connector-Token` transport secret.
- **Replay window enforcement**: Submitted job results must include a `completedAt` timestamp within 24 hours past / 5 minutes future and cannot finalize an already completed, failed, or cancelled job.
- **Credential isolation**: Device credentials remain in encrypted server-side vault entries or local connector memory and never appear in browser state, logs, or CSV exports.

## Protocol Endpoints
1. `GET /api/connector/agent.mjs` — Downloads the standalone host inventory & optional job-executor agent script (`seefpatchpulse-agent.mjs`).
2. `POST /api/connector/heartbeat` — Reports connector health, version, capabilities, and optional `hostTelemetry` payload (requires `X-Connector-Token`).
3. `GET /api/connector/jobs` — Retrieves authorized `Queued` jobs scoped to the connector (requires `X-Connector-Token`).
4. `POST /api/connector/jobs/:jobId/result` — Submits job execution summaries (`summary` non-empty `<= 2000` chars) signed with 64-char hex HMAC-SHA256 using `payloadSigningKey` over canonical JSON:
   ```json
   {"jobId":"...","connectorId":"...","status":"Completed|Failed","completedAt":"<ISO-8601>","summary":"..."}
   ```
5. `GET /api/patch-repo/files/:filename` — Downloads verified staged patch artifacts using `X-Connector-Token` (returns `X-Patch-Sha256` and `X-Content-Type-Options: nosniff`).

## Running Locally
One-shot inventory + queued job execution:
```bash
PATCHPILOT_URL="http://localhost:3000" \
PATCHPILOT_CONNECTOR_ID="conn-nyc" \
PATCHPILOT_CONNECTOR_TOKEN="<token-from-ui>" \
PATCHPILOT_CONNECTOR_SIGNING_KEY="<payload-signing-key-from-ui>" \
npx tsx connector/onprem-connector.ts
```

Continuous polling mode (`--watch --interval=30`):
```bash
npx tsx connector/onprem-connector.ts --watch --interval=30
```
