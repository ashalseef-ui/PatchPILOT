# PatchPilot On-Premises Connector Interface

The PatchPilot on-premises connector runs inside private network segments where cloud servers cannot reach devices directly. It maintains an **outbound-only TLS 1.3 connection** to the PatchPilot control plane.

## Security Model
- **Zero inbound firewall ports**: Connector initiates all HTTPS requests outbound.
- **Short-lived signed tokens**: Tokens (`ppc_...`) are issued by Administrators via `POST /api/connectors/:id/rotate-token` and expire per governance TTL (default 60 minutes).
- **Credential isolation**: Device credentials (Kerberos/WinRM, SNMPv3, SSH keys, Storage API tokens) stay on the connector or encrypted server-side vault references and never appear in browser state, logs, or CSV exports.
- **Idempotent job execution**: Every job carries an `idempotencyKey` and signed result checksum.

## Protocol Endpoints
1. `POST /api/connector/heartbeat` — Reports connector health, version, and supported protocol adapters (`AD / WinRM`, `SNMPv3`, `SSH`, `Vendor REST API`).
2. `GET /api/connector/jobs` — Retrieves authorized queued jobs scoped to the connector's site.
3. `POST /api/connector/jobs/:jobId/result` — Submits signed verification/discovery/execution payloads back to the control plane.

## Running Locally
```bash
PATCHPILOT_URL="http://localhost:3000" \
PATCHPILOT_CONNECTOR_ID="conn-nyc" \
PATCHPILOT_CONNECTOR_TOKEN="<token-from-ui>" \
npx tsx connector/onprem-connector.ts
```
