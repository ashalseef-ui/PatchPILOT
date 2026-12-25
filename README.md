# PatchPilot v1.0.0

Enterprise patch governance, asset inventory, vulnerability compliance reporting, and staged software/firmware rollout control plane. Credentials are requested **on demand only when making device changes** (install, uninstall, patch deployment, or rollback).

> **AI & Contributor Note:** Read [`AGENTS.md`](./AGENTS.md) before making changes — every feature must remain user-friendly, plain-language, Windows-focused where specified, and consistent with the existing workflow rules. **Mandatory:** always update `LAST_CODE_UPDATED_ISO` in `shared/buildInfo.ts` to the current UTC ISO timestamp after any code change; the Startup Setup Wizard formats `LAST_CODE_UPDATED` in the viewer's local timezone as `DD-Mmm-yy / hh:mm am/pm` right next to `v1.0.0`.

## Core Capabilities

- **Asset Inventory, Hardware & Warranty Lifecycle & Selected-Only Scanning (No Login Prompts)**: Cross-platform host hardware, driver, firmware, hotfix, and installed software collection (`server/inventory/`, `server/remoteScan/`) alongside Active Directory LDAP/ADSI and CIDR/TCP-port network discovery (`server/domainScan.ts`, `server/domainScan/`) and a dedicated **Hardware & Warranty** lifecycle tracker (`shared/hardwareLifecycle.ts`, `src/components/assets/HardwareLifecycleTab.tsx`) scoring purchase/warranty expiry, OS EoL, BIOS age, and SMART disk health. Importing discovered hosts enrolls assets and marks unreachable/failed logins without automatic post-import scans, and all endpoint scans require explicit device selection.
- **Windows Server 2008 R2+ & Modern Endpoint Support**: PowerShell probes combine `Get-CimInstance` with automatic `Get-WmiObject` fallback, guarded `Get-AppxPackage` enumeration, Windows Update COM/hotfix queries, and WinRM/MSI remote execution (`server/inventory/windowsScripts.ts`, `server/remoteScan/windowsUninstall.ts`).
- **Threat-Intelligence Feed Synchronization & Dark-Room NOC Wallboard**: Correlates pull-only CISA KEV, Microsoft MSRC CVRF, FIRST EPSS, and NIST NVD CVSS advisories (`server/feeds/`, `shared/updateSources/`) against detected applications, hotfixes, drivers, and firmware versions (`server/adapters/`), plus a full-screen dark-slate **NOC Wallboard** display mode (`NocWallboardView.tsx`) with live clock, configurable auto-refresh (`30s`/`60s`/`Off`), site compliance, and hardware/warranty alerts.
- **Pre-Deploy Impact Estimator, Pre-Patch Safeguards & Post-Patch Reboot Orchestration**: Calculates fleet transfer size, reboot waves, duration, low-disk/prereq warnings, and approval tier prior to scheduling (`shared/patchImpact.ts`), supports Windows System Restore checkpoints (`Checkpoint-Computer`) and 1-reboot BitLocker suspension before OS/driver/firmware updates (`server/engine/preInstallChecks.ts`), and orchestrates `Staggered`, `Immediate`, or `VerifyOnly` post-patch reboots (`server/engine/rebootOrchestration.ts`) alongside maintenance windows, dual-approver controls, and rollback tracking (`server/engine/`, `server/routes/deployments.ts`).
- **Central Staged Patch Repository**: Per-workspace artifact staging, strict allowlisted HTTPS Microsoft Update Catalog / vendor binary downloads (`server/patchRepo/windowsDownloader.ts`), and SHA-256 verification (`server/patchRepo.ts`).
- **Multi-Tenant Control Plane, Encrypted Backups & Outbound Connectors**: Portable single-file normalized relational SQLite database (`server/storage/sqliteDb.ts`, `server/storage/sqliteSchema.ts`, `server/storage/sqliteTenantCodec.ts`, `server/storage/sqliteCollectionsCodec.ts`, `server/storage/codecs/`, `data/patchpilot.sqlite`) storing all runtime application data across 71 typed relational tables and 42 indexes (including 6 composite tenant indexes) with foreign keys and zero JSON blob columns—including encrypted Credential Vault entries (`vault_entries`) and automatic migration from legacy v1 blob databases—plus passphrase-encrypted `.ppbackup` disaster recovery snapshots excluding patch binaries (`server/services/backupService.ts`), AES-256-GCM secret vault (`server/security/vault.ts`), and outbound-only connector agent (`connector/onprem-connector.ts`).

## Modular Architecture

```text
├── shared/                Cross-tier build stamp (`buildInfo.ts`), types, risk/compliance/lifecycle/impact math, install sequence, update source registry
│   ├── types/             Domain contracts (auth, assets, updates, operations)
│   └── updateSources/     Microsoft endpoint allowlists, feed URLs, hostname matchers
├── server/                Express API, execution engine, SQLite storage, remote Windows/POSIX scanners (thin barrels at root)
│   ├── adapters/          Local host probes, version matching, network reachability
│   ├── domainScan/        IPv4 CIDR math, AD/LDAP discovery, TCP port scanner, auto-discovery scheduler & group rules
│   ├── engine/            Tenant context, pre-install restore-point/safety checks, modularized deployments (`deployments/`), post-patch reboot orchestration, rollback (`rollback/`), uninstalls, reporting
│   ├── feeds/             External threat feed sync, host telemetry scoring, fixed-version resolution & vulnerability assessor
│   ├── inventory/         OS-specific hardware/software PowerShell/POSIX collectors & batch inventory scanner
│   ├── patchRepo/         Tenant-confined path validation, repository manifest/scanning, Windows patch downloader & collector
│   ├── remoteScan/        WinRM/SSH/SNMP inventory, pending update & uninstall runners
│   ├── routes/            REST API routers (admin, assets, credentials, modular deployments, updates, etc.)
│   ├── security/          Auth/RBAC middleware, AES-256-GCM credential vault & key rotation, SSRF-hardened HTTPS/OIDC validator
│   ├── services/          Live activity tracker, modular `.ppbackup` engine (`backup/`), webhook alerts, Excel workbook exporter, standalone agent script builder
│   └── storage/           Central SQLite store, schema & migrations (incl. `vault_entries` & composite tenant indexes), collection codecs (`codecs/`), live database factory
```
├── src/                   React + Tailwind CSS frontend
│   ├── hooks/             Shared React hooks (`useDialogA11y`, `usePatchDownloadProgress`)
│   ├── theme/             16 visual design presets, 6 architectural design styles, layout shells, density/radius & preview tokens (`themeConfig.ts`, `conceptThemes.ts`, `ThemeContext.tsx`)
│   ├── utils/             API actions, live activity polling/progress, dashboard analytics, Excel/PDF exports, asset grouping
│   └── components/        Organized cleanly by domain:
│       ├── assets/        Fleet table, hardware/warranty lifecycle tab, bulk actions, scan-scope picker, CSV import, MSI/software tabs
│       ├── auth/          Authentication gate
│       ├── credentials/   8-protocol vault table, drawers, on-demand action modal
│       ├── dashboard/     Executive header, KPIs, charts, remediation queue, live activity, NOC wallboard mode
│       ├── deployments/   Deployment readiness panel, jobs table, schedule modal
│       ├── domain/        AD / CIDR network scanner UI & controller hook (max 64 parallel workers)
│       ├── drawers/       Device, update, and deployment slide-over drawers + tabs
│       ├── guide/         Interactive workflow tutorial & setup flowchart diagram
│       ├── layout/        Console sidebar, top command header, theme quick switcher & floating dock
│       ├── modals/        Global search (`Ctrl/Cmd+K`), download confirmation, alerts drawer, exclusion modal
│       ├── reports/       Compliance/audit exports & filter panels
│       ├── settings/      Appearance, governance policy, alerting, connectors & SSO settings
│       ├── ui/            Charts, badges, modal shell, tabs, error boundary
│       ├── updates/       Missing & priority queues, install sequence, patch storage, sources, compliance
│       └── wizard/        4-step startup setup wizard (progress card & validation helpers)
├── connector/             Outbound-only on-premises relay & standalone scanner
├── scripts/               Windows verification smoke-test helper (`windows-smoke-test.ps1`)
└── tests/                 10 domain test files (10 suites, 75 tests) covering discovery, hardware lifecycle, risk, credentials, deployments/reboots, patch repo, SQLite vault/backups, uninstall/rollback, audit regressions, and API security
```

## Security Architecture

- **Production Authentication & Secret Enforcement**: In `NODE_ENV=production`, session authentication is **always** enforced (`isAuthBypassed()` returns `false` unconditionally), and `PATCHPILOT_SESSION_SECRET`, `PATCHPILOT_CONNECTOR_SECRET`, and `PATCHPILOT_VAULT_KEY` (`>= 32` characters) must be configured via environment variables unless `PATCHPILOT_ALLOW_DISK_KEYS=true` is explicitly enabled for single-node disk-key persistence. In non-production dev/test mode, the console opens directly to the dashboard unless `PATCHPILOT_REQUIRE_AUTH=true`.
- **Dual-Control & Governance Enforcement**: Critical Production rollouts require two independent approvals when multiple active approvers exist, outside-window overrides validate explicit justification, and `requireCentralRepoOnly` / firmware backup / prerequisite gates block unverified rollouts server-side.
- **Encrypted Credential Vault, Key Separation & Atomic Rotation**: Secrets are encrypted at rest with AES-256-GCM inside SQLite `vault_entries` (`server/security/vault.ts`; legacy `vault-store.json` migrates once and is archived), master encryption keys remain stored separately (`data/.patchpilot-keys.json` enforced with `0600` POSIX permissions or env vars), Administrators on the primary workspace can rotate keys atomically with pre-rotation backups via `POST /api/admin/vault/rotate-key`, password hashes use per-user `scrypt` salts, MSI/uninstall credentials are stripped/masked from logs and audit records, and connector results require a dedicated derived HMAC key separate from the bearer transport token.
- **SSRF, Path & Command Hardening**: Outbound HTTPS fetches (OIDC discovery, alert webhooks, Microsoft Catalog downloads) pin resolved public DNS addresses and block redirects and private/loopback/metadata IPs. Uploaded `.msi` filenames are sanitized via basename + `os.tmpdir()` containment checks, and remote/local scripts receive user values exclusively via environment variables (`PATCHPILOT_CHECK_PATTERN`, `extraEnv`).
- **HTTP Headers, Rate Limits & Resource Guardrails**: Disables `x-powered-by`, sends iframe-safe headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, and conditional HTTPS `Strict-Transport-Security`), enforces a 300 req/min per-IP `/api` rate limiter (excluding connector heartbeats), scopes upload body parsers (`40mb` patch stage, `150mb` JSON / `100 MB` MSI cap, max 2 concurrent uploads returning `429`), caps CIDR/AD scans at `64` parallel workers, applies abortable `Retry-After` backoff and inter-request pacing on EPSS/NVD feed calls, and supports non-mutating `{ dryRun: true }` pre-flight checks on `POST /api/deployments/:id/execute`.
- **Tenant Confinement**: Non-default tenants are isolated by `tenant_id` in SQLite (`data/patchpilot.sqlite`) and confined to per-tenant patch repository directories.

## Quick Start

1. Install dependencies (on Windows, `install.bat` auto-elevates safely and downloads/SHA-256 verifies the latest Node.js 26 LTS installer; keep installs aligned with `bun.lock` / Bun or your chosen single package manager):
   ```bash
   bun install   # or npm install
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
   NODE_ENV=production PATCHPILOT_REQUIRE_AUTH=true npm start
   ```

## Environment Variables

See `.env.example` for supported configuration variables. All runtime application data—including encrypted Credential Vault entries (`vault_entries`)—persists in `data/patchpilot.sqlite` (override path with `PATCHPILOT_SQLITE_FILE`; legacy JSON shards and `vault-store.json` migrate automatically once on first startup and are archived). Optional `PATCHPILOT_BACKUP_DIR` and `PATCHPILOT_BACKUP_PASSPHRASE` configure automated encrypted `.ppbackup` mirroring and passphrase defaults, and `PATCHPILOT_TRUST_PROXY` configures Express proxy trust when deployed behind a reverse proxy. In production, configure strong random (`>= 32` character) values for `PATCHPILOT_SESSION_SECRET`, `PATCHPILOT_CONNECTOR_SECRET`, and `PATCHPILOT_VAULT_KEY` (or explicitly opt into `PATCHPILOT_ALLOW_DISK_KEYS=true` for single-node hosts storing generated key bundles via `PATCHPILOT_KEYS_FILE`).

## Verification & Testing

- Run all 10 domain test files (10 suites, 75 unit, theme, SQLite vault/rotation, backup/restore, real-payload, and HTTP security integration tests):
  ```bash
  npm test
  ```
- Type-check the full TypeScript codebase:
  ```bash
  npm run lint
  ```
- Build the production frontend bundle:
  ```bash
  npm run build
  ```
- See [`connector/README.md`](./connector/README.md) for On-Premises Connector registration, derived HMAC result signing, and standalone agent usage.
