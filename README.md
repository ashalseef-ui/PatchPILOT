# PatchPilot

Enterprise patch governance, read-only asset inventory, vulnerability compliance reporting, and staged software/firmware rollout control plane.

> **AI & Contributor Note:** Read [`AGENTS.md`](./AGENTS.md) before making changes — every feature must remain user-friendly, plain-language, Windows-focused where specified, and consistent with the existing workflow rules.

## Core Capabilities

- **Read-Only-First Asset Inventory**: Cross-platform host hardware, OS, and installed runtime/package collection (`server/inventory/`) alongside Active Directory and CIDR/TCP-port network discovery (`server/domainScan.ts`).
- **Threat-Intelligence Feed Synchronization**: Correlates live CISA KEV, Microsoft MSRC, FIRST EPSS, and NVD CVSS advisories (`server/feeds.ts`) against detected packages and firmware versions (`server/adapters.ts`).
- **Governance & Phased Rollouts**: Staged ring promotions, maintenance windows, dual-approver gates, configuration backups, and rollback tracking (`server/engine/`).
- **Central Staged Patch Repository**: Per-workspace artifact staging, remote verified HTTPS fetch, and SHA-256 integrity verification (`server/patchRepo.ts`).
- **Multi-Tenant Control Plane & Outbound Connectors**: Portable single-file SQLite database (`server/sqliteDb.ts`, `server/sqliteSchema.ts`, `data/patchpilot.sqlite`) with automatic one-time migration from legacy JSON shards, AES-256-GCM secret vault (`server/vault.ts`), and outbound-only connector protocol (`connector/onprem-connector.ts`).

## Security Architecture

- **Optional Authentication Gate**: The console currently bypasses login (`authDisabled: true`) to open straight to the dashboard. Set `PATCHPILOT_REQUIRE_AUTH=true` to enforce session authentication and first-run administrator setup (`POST /api/auth/bootstrap`).
- **Encrypted Credential Vault & Key Separation**: Secrets are encrypted at rest with AES-256-GCM (`vault-store.json`), password hashes use per-user `scrypt` salts, and connector result payloads use a derived HMAC signing key distinct from the bearer transport token.
- **SSRF & DNS-Rebinding Protection**: Outbound HTTPS fetches for OIDC discovery, alert webhooks, and remote patch downloads pin resolved public DNS addresses at socket connect time and block redirects and private/loopback/metadata IP ranges.
- **Tenant & Path Confinement**: Non-default tenants are strictly partitioned by `tenant_id` inside SQLite and isolated under dedicated repository directories, blocking symlinks, internal data folders, and cross-tenant paths.

## Quick Start

1. Install dependencies:
   ```bash
   npm install
   ```
2. Copy environment defaults as needed:
   ```bash
   cp .env.example .env
   ```
3. Run the development server (port 3000):
   ```bash
   npm run dev
   ```
4. Build and run in production:
   ```bash
   npm run build
   NODE_ENV=production npm start
   ```

## Environment Variables

See `.env.example` for all supported configuration variables. By default, data is stored in a single portable SQLite file at `data/patchpilot.sqlite` (override with `PATCHPILOT_SQLITE_FILE`; existing JSON shards are migrated automatically once and kept untouched as backups). In production, configure strong random values for `PATCHPILOT_SESSION_SECRET`, `PATCHPILOT_CONNECTOR_SECRET`, and `PATCHPILOT_VAULT_KEY`, and optionally store generated key bundles outside the data directory via `PATCHPILOT_KEYS_FILE`.

## Verification & Testing

- Run the full unit and HTTP security integration test suite:
  ```bash
  npm test
  ```
- Type-check the TypeScript codebase:
  ```bash
  npm run lint
  ```
- See [`connector/README.md`](./connector/README.md) for On-Premises Connector registration, derived HMAC result signing, and standalone scanner usage.
