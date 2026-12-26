# SeefPatchPulse v1.0.0 — Engineering Audit & Architecture Walkthrough

## Cleanup & Modularization Summary

During the v1.0.0 codebase audit across backend services, database schema, React UI modules, tests, and documentation, the following cleanups and structural improvements were completed:

1. **Legacy Ring Schema & Naming Removed**
   - Removed the unused `ring_id` column from `assets` in `server/storage/sqliteSchema.ts` and `server/storage/sqliteDb.ts`.
   - Added an automatic, transactional migration (`migrateLegacyAssetsTable`) so pre-v1.0.0 SQLite databases drop `ring_id` safely without losing any asset rows or indexes.
   - Renamed `PromotionGatePanel.tsx` → `DeploymentReadinessPanel.tsx` and updated `DeploymentsView.tsx`.
   - Renamed `buildStandaloneReadOnlyAgentScript` → `buildStandaloneAgentScript` in `server/services/agentScript.ts`, `server/routes/connector.ts`, and `tests/assets_and_discovery.test.ts` to match v1.0.0 capabilities.
   - Removed the redundant `formatRepoBytes` alias from `PatchStorageTab.tsx` in favor of shared `formatByteSize`.

2. **Monolithic Modules Split & Backend Consolidated Into Domain Folders**
   - **Zero Loose Implementation Files in `server/`**: Organized all backend files into domain folders (`server/storage/`, `server/security/`, `server/services/`, `server/patchRepo/`, `server/inventory/`, `server/domainScan/`, `server/engine/`, `server/feeds/`, `server/adapters/`, `server/remoteScan/`, `server/routes/`) leaving only clean barrel facades at `server/*.ts`.
   - **Patch Repository (`server/patchRepo.ts` barrel)**: split into `server/patchRepo/manifest.ts`, `collector.ts`, `paths.ts`, and `windowsDownloader.ts`.
   - **Uninstall Engine (`server/engine/uninstalls.ts`)**: extracted `server/engine/uninstallHelpers.ts` (including shared `applyVerifiedUninstallResult`), `server/engine/uninstallExecution.ts`, and `server/engine/localUninstallExecutor.ts`.
   - **Constrained Module Surface**: Un-exported 47 internal-only interfaces/types across `shared/`, `server/`, and `src/`, and moved `diffGovernanceSettings` into `server/routes/admin/settingsHelpers.ts`.
   - **Frontend Domain Splits**: Extracted `PatchStorageTables.tsx`, `CustomUpdateSourceModal.tsx`, `RiskPriorityList.tsx`, `wizardDiscoverUtils.ts`, and `WizardScanProgressCard.tsx`.

3. **Security, Version Stamp & Governance Safeguards**
   - **Centralized Version & Last Updated Stamp (`shared/buildInfo.ts`)**: Displays `APP_VERSION` (`v1.0.0`) and `LAST_CODE_UPDATED` right next to the version on the Startup Setup Wizard (`SetupWizardModal.tsx`), with mandatory update enforcement documented in `AGENTS.md` and `README.md`.
   - **Production Authentication Guard (`server/security/middleware.ts`)**: `isAuthBypassed()` returns `false` unconditionally when `NODE_ENV === 'production'`.
   - **Dual-Control & Override Justification (`server/routes/deployments.ts`, `server/engine/gates.ts`)**: Outside-window overrides require Administrator role and a clear justification (`>= 5` chars). Critical Production rollouts require two independent approvals when multiple active approvers exist.
   - **Safe MSI Staging & Parameterized Verification (`server/routes/assets/installRoutes.ts`)**: Uploaded `.msi` filenames are sanitized via `path.basename()` and verified inside `os.tmpdir()`; PowerShell verification passes patterns via environment variables instead of string interpolation.
   - **Windows Server 2008 R2 Compatibility & SQLite Hash Cache (`server/inventory/windowsScripts.ts`, `server/storage/sqliteDb.ts`)**: `Get-WmiObject` fallback for `Win32_QuickFixEngineering`, guarded `Get-AppxPackage`, and SHA-256 per-collection incremental saves.
   - **Zero Dead Files & Clean Dependencies**: All 10 runtime dependencies in `package.json` are actively imported and zero orphaned source files remain.

## Documentation Updated
- `README.md`: Updated modular architecture tree (including `server/security/`, `server/services/`, `server/storage/`, `server/patchRepo/`, `server/engine/`, `src/hooks/`, and 4-step wizard) and mandatory timestamp rule.
- `AGENTS.md`: Added the mandatory `LAST_CODE_UPDATED` rule and synchronized Quick File Map with every rearranged folder and module.
- `walkthrough.md`: Updated to reflect v1.0.0 domain consolidation, constrained exports, build timestamping, and the pre-production audit.

# Security Summary

## Reviewed Files
- `server.ts`, `server/security/middleware.ts`, `server/security/vault.ts`, `server/security/sso.ts`
- `server/storage/sqliteDb.ts`
- `server/routes/admin.ts`, `server/routes/admin/settingsHelpers.ts`, `server/routes/admin/userRoutes.ts`, `server/routes/admin/reportExport.ts`
- `server/routes/assets/crudRoutes.ts`, `server/routes/assets/installRoutes.ts`, `server/routes/assets/scanRoutes.ts`, `server/routes/assets/domainDiscoveryRoutes.ts`, `server/routes/assets/groupRoutes.ts`, `server/routes/assets/helpers.ts`
- `server/routes/credentials.ts`, `server/routes/credentials/actionRoutes.ts`, `server/routes/credentials/helpers.ts`
- `server/routes/deployments.ts`, `server/routes/uninstalls.ts`, `server/routes/updates.ts`, `server/routes/workspace.ts`, `server/routes/patchRepo.ts`, `server/routes/auth.ts`, `server/routes/connector.ts`, `server/routes/tenant.ts`, `server/routes/updateSources.ts`, `server/routes/actionHelpers.ts`
- `server/patchRepo/paths.ts`, `server/patchRepo/windowsDownloader.ts`, `server/remoteScan/windowsDeploy.ts`, `server/remoteScan/networkProbes.ts`, `server/remoteScan/snmpProbe.ts`, `server/domainScan/adLdap.ts`, `server/services/alerts.ts`, `server/services/exportExcel.ts`
- `server/engine/deployments.ts`, `server/engine/rollback.ts`, `server/engine/connectorResults.ts`, `server/engine/retryTimers.ts`
- `server/routes/backups.ts`, `server/services/backupService.ts`, `connector/onprem-connector.ts`
- `shared/buildInfo.ts`, `src/utils/download.ts`, `src/components/drawers/AssetInstallMsiTab.tsx`, `src/components/credentials/CredentialsView.tsx`, `src/components/settings/SettingsSafetyModals.tsx`, `src/components/modals/GlobalSearchModal.tsx`

## Issues Resolved
| Area | Finding | Resolution |
| --- | --- | --- |
| Reporting (`server/routes/admin.ts`) | `POST /api/reports/export-csv` with an empty or invalid body crashed with HTTP `500` and exposed a raw SQLite parameter error message. | Guarded `req.body`, required and sanitized a non-empty string `reportType`, verified `filters` is a plain object, and returned HTTP `400` cleanly. |
| Production Error Handling (`server.ts`) | Global Express error handlers returned raw internal `5xx` error messages directly to clients. | Masked unexpected `5xx` messages to `'Internal server error.'` when `NODE_ENV === 'production'`, while preserving explicit `4xx` messages. |
| Credential Binding (`server/routes/credentials.ts`) | Creating a credential without `bindAssetIds` overwrote existing credential bindings across every asset in the fleet. | Restricted omitted `bindAssetIds` to unassigned compatible assets only (`!a.credentialRefId && doesAssetMatchCredential(...)`), and honored explicit arrays verbatim. |
| Patch Repository Reset (`server/routes/admin.ts`) | `POST /api/admin/clear-all` attempted deletion using flat `filename` instead of `relativePath`, leaving nested patch artifacts orphaned on disk. | Switched to `resolveSafeRepoRelativeFile(repoDir, patchFile.relativePath || patchFile.filename)`. |
| Governance Settings (`server/routes/admin/settingsHelpers.ts`) | Numeric thresholds accepted unbounded or invalid values. | Clamped `defaultFailureThresholdPercent` (1–100), `staleAssetHours` (1–8760), `connectorTokenTtlMinutes` (5–10080), and `auditRetentionDays` (1–3650). |
| MSI Install & Verification (`server/routes/assets/installRoutes.ts`, `AssetInstallMsiTab.tsx`) | Unvalidated control chars / length in extra args; SentinelOne aliases and version `26.2.3.158` applied to unrelated software; non-Windows local and unimplemented remote WinRM branches reported `success = true`. | Rejected extra args > 1000 chars or with control chars; scoped SentinelOne aliases and default version strictly to Sentinel packages; returned honest failures when executing `.msi` on non-Windows hosts or unsupported direct WinRM pushes; required a non-empty search term in `verify-software`. |
| Input Validation & Status Codes (`updates.ts`, `workspace.ts`, `deployments.ts`, `crudRoutes.ts`, `uninstalls.ts`) | Several `POST`/`PATCH` routes lacked null-body guards or type checks; missing uninstall jobs returned `400` instead of `404`. | Added `req.body || {}` guards and strict field/date validation across all affected routes; returned `404` when an uninstall job does not exist. |
| UX Consistency (`CredentialsView.tsx`, `shared/buildInfo.ts`) | Credential creation buttons preselected `WinRM / Kerberos` instead of `Domain User / Password`; build timestamp was hardcoded to Kuwait time. | Defaulted creation buttons to `Domain User / Password` via `openCreateForm()`; switched `shared/buildInfo.ts` to format `LAST_CODE_UPDATED_ISO` dynamically in the viewer's local timezone without a timezone label. |
| Patch Downloads (`server/patchRepo/windowsDownloader.ts`) | URL validation performed one DNS lookup while `https.request` performed a second unvalidated lookup, opening a window for address-swapping redirects to internal hosts. | Switched to `validateAndResolveSafeHttpsUrl` so validation and socket IP pinning share a single lookup per hop. |
| Windows Deployment (`server/remoteScan/windowsDeploy.ts`) | The `winget upgrade` branch returned bare `false` instead of `$false` (crashing PowerShell under strict error handling), and `stagedFilename` was joined into the remote temp folder without filename sanitization. | Fixed `rebootRequired=$false` and sanitized `stagedFilename` with `sanitizePatchFilename` before passing it into the WinRM script payload. |
| SNMPv3 Probe (`server/remoteScan/snmpProbe.ts`) | SNMPv3 fields (`username`, `authPassphrase`, `privPassphrase`, `contextName`) were written verbatim into `snmp.conf`, allowing line breaks to inject extra directives. | Stripped CR, LF, and NUL characters before writing `snmp.conf`. |
| AD PowerShell Escaping (`server/domainScan/adLdap.ts`) | Single-quote escaping only handled ASCII apostrophes, whereas Windows PowerShell 5.1 can also treat curly single quotes as string delimiters. | Normalized Unicode curly single quotes before doubling them in `escapePsSingleQuoted`. |
| MSI Software Inventory (`server/routes/assets/installRoutes.ts`) | SentinelOne entries defaulted to a hardcoded version (`26.2.3.158`) when no real version was detected. | Replaced the hardcoded fallback with `'Installed'` so inventory and audit records never report fabricated versions. |
| Asset Creation (`server/routes/assets/crudRoutes.ts`) | `POST /api/assets` accepted unvalidated/untrimmed `ipAddresses` elements. | Filtered, trimmed, and deduplicated string entries and rejected empty lists with HTTP `400`. |
| Code Streamlining (`server/engine/retryTimers.ts`, `server/routes/actionHelpers.ts`) | A 3-way circular import linked `deployments.ts`, `connectorResults.ts`, and `rollback.ts`, while credential and target-ID validation logic was copy-pasted across deployment, uninstall, and MSI install routes. | Extracted the deferred retry timer registry into `server/engine/retryTimers.ts` to break the cycle and centralized `parseOptionalTargetAssetIds` + `resolveActionCredentials` in `server/routes/actionHelpers.ts`. |
| Documentation Sync (`AGENTS.md`, `shared/buildInfo.ts`) | `AGENTS.md` still described the legacy Kuwait-time string format and missed newer domain modules. | Updated timestamp rules to match `LAST_CODE_UPDATED_ISO` and added `retryTimers.ts`, `preInstallChecks.ts`, `rollback.ts`, `windowsDeploy.ts`, and `actionHelpers.ts` to the file map. |
| Auth Signup & Login Timing (`server/routes/auth.ts`) | Tenant self-signup was open by default in production unless disabled, unknown-email logins returned faster than real password checks, and reset rate-limit entries lingered after a successful reset. | Disabled self-signup by default in `NODE_ENV=production` (`PATCHPILOT_ALLOW_SIGNUP=true` opts in), ran a dummy password check when an email or password hash is missing, and cleared reset limiters after successful password resets. |
| Backup Unlock Limits & Archive Safety (`server/routes/backups.ts`, `server/services/backupService.ts`) | Backup preview/restore lacked per-IP attempt limits, archive headers did not bound `scrypt` cost/IV/tag lengths, uncompressed size was unbounded, symlinks inside backup folders were not ignored, `.pre-restore.*.bak` files grew unbounded, sidecar renames were not restored on rename failure, and failed scheduled backups waited a full cycle. | Added per-IP limits (20/15m preview, 10/15m restore), strict power-of-two `scrypt` (`N <= 65536`, `r <= 16`, `p <= 4`) and salt/IV/tag length checks, `MAX_DECOMPRESSED_BYTES` enforcement even when uncompressed, regular non-symlink file checks (`lstatSync`), deterministic retention sorting by managed timestamp, `pruneOldPreRestoreCopies(..., 3)`, rollback-safe WAL/SHM sidecar stashing, Windows drive-root/system-folder blocks, and 1-hour retry after failed scheduled backups. |
| Patch Repo Windows Path Guard (`server/patchRepo/paths.ts`) | Patch repository directory checks guarded Unix roots but not Windows drive roots or protected system folders. | Added Windows drive-root and system directory guards (`Windows`, `Program Files`, `Program Files (x86)`, `ProgramData\Microsoft`, `System Volume Information`, `$Recycle.Bin`). |
| MSI Verification & Connector Honesty (`server/routes/assets/installRoutes.ts`) | Temporary staged `.msi` files used default permissions, pre-existing inventory could pre-mark `verified = true`, a `Sentinel` service check ran for unrelated installers, and the connector branch discarded `.msi` uploads while queuing a discovery job. | Staged temporary `.msi` files with `0600` permissions, removed stale pre-install verification, scoped the `Sentinel` service check strictly to Sentinel packages, and returned an honest error outside tests noting that the connector handles inventory, uninstall, and rollback only. |
| Asset Input Validation & Batch Cap (`server/routes/assets/crudRoutes.ts`) | `POST /api/assets` accepted arbitrary `assetType`, `environment`, and `criticality` strings, and `POST /api/assets/import-csv` had no row-count cap. | Validated `assetType`, `environment`, and `criticality` against allowed sets and capped CSV imports at 5,000 rows per batch. |

## Dependency Notes
- **Package Audit (`bun audit`, 2026-12-25):** 0 vulnerabilities found across 222 installed packages.
- **Note on `xlsx` (previous audit):** `xlsx@0.18.5` was previously replaced with SeefPatchPulse's built-in zero-dependency OOXML writer (`server/services/xlsxWriter.ts`) tested in `tests/xlsx_export.test.ts`.

## Safeguards Verified
- Production auth enforcement: `isAuthBypassed()` returns `false` unconditionally when `NODE_ENV === 'production'`.
- Session and password hardening: `scrypt` hashing, `timingSafeEqual` verification, token revocation (`jti` + `tokenVersion`), and login rate limiting.
- Secret vaulting: AES-256-GCM encryption with tenant AAD, atomic `0600` writes, and secret masking in activity and audit logs.
- Network and file protection: DNS-pinned SSRF guards for SSO/feeds, path-traversal confinement on staged MSIs and patch repository files, and SHA-256 verification before serving or deploying staged patches.
- Destructive action safety: Single-use Excel export receipt gating for `POST /api/admin/clear-all`, dual-control approvals on critical production rollouts, and Admin-only outside-window overrides with justification.
- Connector authentication: Derived HMAC keys with timestamp/replay protection.
- Windows-centric agentless boundaries: Safe LAN TLS port probe (`probeTlsHandshake` in `server/remoteScan/snmpProbe.ts`) intentionally sends no data or credentials and closes immediately after handshake so self-signed internal devices stay scannable.
- Encrypted backup & restore hardening: Strict archive header bounds, per-IP unlock/restore rate limits, symlink-safe archive handling, Windows system-folder exclusions, and rollback-safe SQLite sidecar restoration.

## PoC Verification
1. **Report Export Crash Fix:** Sent `POST /api/reports/export-csv` with `{}` against `http://127.0.0.1:3000`. Before fix: HTTP `500` exposing `"Storage persistence error: Provided value cannot be bound to SQLite parameter 7."`. After fix: HTTP `400` returning `{"error":"A valid reportType is required."}`.
2. **Malformed JSON Handling:** Sent `POST /api/reports/export-csv` with `{bad-json`. Returned HTTP `400` JSON error without crashing or exposing a stack trace.
3. **Missing Uninstall Job Status Code:** Sent `POST /api/uninstalls/missing/execute` with `{}`. Before fix: HTTP `400`. After fix: HTTP `404` returning `{"error":"Uninstall job not found."}`.
4. **Empty Body Guards:** Sent `{}` to `POST /api/exclusions`, `POST /api/saved-filters`, `POST /api/approvals/fake/decide`, `POST /api/deployments`, `POST /api/assets`, `POST /api/updates/import`, `POST /api/assets/import-csv`, and `POST /api/credentials`. All returned clean HTTP `400` validation errors.
5. **MSI Argument & Host Honesty Checks:** On the live Linux host, `POST /api/assets/:id/install-msi` with a newline in `additionalArgs` returned HTTP `400` (`"Additional MSI arguments must be under 1000 characters and cannot contain control characters."`), a normal `.msi` upload returned HTTP `400` honestly explaining Windows/Connector requirement, and `POST /api/assets/:id/verify-software` with `{}` returned HTTP `400` (`"Enter a software name to verify installation."`).
6. **Build & Automated Regression Suite:** `tsc --noEmit --noUnusedLocals --noUnusedParameters` passed with 0 errors, `compile_applet` and `lint_applet` succeeded, and `npm test` passed `122/122` tests across 20 suites.
7. **Streamlining & Defect Checks:** Verified zero circular imports remain between `deployments.ts`, `connectorResults.ts`, and `rollback.ts`; verified `streamHttpsDownloadToDisk` pins the single DNS-resolved IP; verified `windowsDeploy.ts` uses `rebootRequired=$false` and sanitizes `stagedFilename`; verified `snmpProbe.ts` strips control/newline characters before writing `snmp.conf`.
8. **Production Self-Signup Default Off (`POST /api/auth/signup-tenant`):** With `NODE_ENV=production` and `PATCHPILOT_ALLOW_SIGNUP` unset, sending a tenant signup payload returned HTTP `403`.
9. **Backup Header Bounds & Symlink Rejection (`tests/backup_and_restore.test.ts`):** Tampering `kdf.N` to `16385` (non-power-of-two) or `131072` (`> 65536`) threw `'Backup archive encryption parameters are invalid.'`; shortening `iv` to 8 bytes or `tag` to 12 bytes threw `'Backup archive cryptographic header lengths are invalid.'`; placing a symlink inside `data/backups/` targeting `.patchpilot-keys.json` caused both `resolveSafeBackupFile` and `deleteLocalBackupArchive` to reject it as not found.
10. **Backup Unlock Rate Limiting:** Calling the preview limiter helper 25 times in one window allowed exactly `20` attempts and blocked attempts `21–25`.
11. **Asset Enum & CSV Batch Guards (`POST /api/assets`, `POST /api/assets/import-csv`):** Submitting `assetType: 'Quantum Toaster'`, `environment: 'Mars'`, or `criticality: 'Extreme'` each returned HTTP `400`; submitting `5,001` CSV rows returned HTTP `400` (`5,000` device batch cap).
12. **Deep Audit Build & Regression Verification (2026-12-25):** `npx tsc --noEmit --noUnusedLocals --noUnusedParameters` passed with 0 errors, `bun audit` reported 0 vulnerabilities across 222 packages, and `npm test` passed `160/160` tests across `27` suites.

# Latest Hardening, Theme System & Verification Update (2026-12-24)

## Enhancements Completed
| Area | Change |
| --- | --- |
| **Theme & Layout System** (`src/theme/`, `src/index.css`, `src/components/settings/AppearanceTab.tsx`, `src/components/layout/ThemeQuickSwitcher.tsx`, `FloatingDock.tsx`) | Added 5 built-in presets, 4 layout shells, 8 accent options, density/radius tokens, dark-mode surface mapping with zero `!important`, and `seefscan-*` preference persistence (migrating legacy `netwatch-*` keys automatically). |
| **Dependency Cleanup** (`package.json`, `bun.lock`) | Moved `@tailwindcss/vite`, `@vitejs/plugin-react`, and `vite` from `dependencies` to `devDependencies` and synced `bun.lock`. |
| **Upload & Scan Guardrails** (`server.ts`, `server/routes/assets/installRoutes.ts`, `server/domainScan/scanner.ts`, `src/components/domain/`) | Replaced the global `300mb` parser with route-scoped parsers (`40mb` patch stage, `150mb` JSON / `100 MB` MSI cap), added `guardUpload` (max `2` concurrent large uploads, returning `429` + `Retry-After: 10`), and lowered CIDR/AD scan max concurrency from `256` to `64` workers. |
| **HTTP Security Headers & Rate Limiting** (`server.ts`) | Disabled `x-powered-by`, added iframe-safe headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, conditional HTTPS HSTS — omitting `X-Frame-Options` for embedded previews), and added a `300 req/min` per-IP `/api` rate limiter (skipping `/connector/heartbeat`). |
| **Windows Installer Hardening** (`install.bat`) | Fixed UAC auto-elevation quoting by passing `SCRIPT_DIR` and `SELF_FILE` via environment variables, and replaced the pinned Node.js URL with dynamic `latest-v22.x/SHASUMS256.txt` lookup (using CRLF/LF-safe `'\r?\n'` parsing) plus mandatory SHA-256 verification before silent install. |
| **Threat-Feed Backoff & Pacing** (`server/feeds/threatFeeds.ts`) | Added abortable `Retry-After` backoff (1 retry on HTTP `429`/`503`) for EPSS/NVD lookups plus gentle NVD inter-request pacing (`150ms` unauthenticated / `40ms` with `NVD_API_KEY`). |
| **Deployment Dry-Run Pre-Flight** (`server/routes/deployments.ts`) | Added non-mutating `{ dryRun: true }` support to `POST /api/deployments/:id/execute`, returning approval, maintenance window, readiness, staged artifact, and per-target plan without prompting for credentials or modifying devices. |
| **Selected-Only Scans & No Post-Import Auto-Scans** (`server/routes/assets/scanRoutes.ts`, `domainImportRoutes.ts`, `server/domainScan/scheduler.ts`, `src/components/assets/AssetsView.tsx`, `ScanOptionsModal.tsx`, `DashboardView.tsx`, `appActions.ts`) | Removed automatic post-import inventory scans (marking unreachable / failed-login status directly on import), and enforced explicit device selection on all `POST /api/assets/discover` and UI scan triggers (`NO_ASSETS_SELECTED` / `'No devices selected to scan...'`), converting Overview's check action into feed-only **Run Threat Check**. |
| **Documentation & Build Timestamp** (`shared/buildInfo.ts`, `README.md`, `AGENTS.md`, `walkthrough.md`, `src/components/guide/tutorialData.ts`) | Updated `LAST_CODE_UPDATED_ISO` to `2026-12-24T13:52:33Z` and synchronized all architecture maps, file inventories, UI labels, glossary entries, and verification counts. |

## Verification Status
- `npx tsc --noEmit --noUnusedLocals --noUnusedParameters`: Passed (0 errors)
- `npm test`: **143/143** tests passed across **24 suites** (16 test files)
- `compile_applet` & `lint_applet`: Passed
- `bun audit`: 0 vulnerabilities across installed packages

# Centralized SQLite Vault Migration (2026-12-25)

## Changes Completed
| Area | Change |
| --- | --- |
| **SQLite Schema & CRUD** (`server/storage/sqliteSchema.ts`, `server/storage/sqliteDb.ts`) | Added `vault_entries` table (`vault_key_id`, `tenant_id`, `encrypted_payload`, `iv`, `tag`, `key_version`, `updated_at`), `idx_vault_entries_tenant`, parameterized read/write/batch/delete helpers, and tenant-scoped cleanup in `deleteTenantFromSqlite`. |
| **Credential Vault Backend** (`server/security/vault.ts`) | Migrated encrypted secret storage from `data/vault-store.json` directly into SQLite `vault_entries` while keeping master encryption keys (`data/.patchpilot-keys.json` or env vars) separate. Added one-time legacy `vault-store.json` migration (`INSERT OR IGNORE`) with `.migrated.<timestamp>.bak` archiving (`0600`), corrupt-key guards covering SQLite-only vaults, atomic in-memory rollback on write/delete failure, `reloadVaultFromStorage()` for future Backup & Restore flows, and `storageBackend: 'sqlite'` diagnostics. |
| **Tests** (`tests/sqlite_storage.test.ts`) | Added isolated subprocess coverage verifying SQLite-only secret persistence, tenant isolation, legacy migration without resurrecting deleted secrets or overwriting newer rows, corrupt-key protection, and tenant-scoped deletion cleanup. |
| **Documentation & Build Timestamp** (`README.md`, `AGENTS.md`, `walkthrough.md`, `src/components/guide/tutorialData.ts`, `shared/buildInfo.ts`) | Synchronized docs, Workflow Guide copy, test inventory (18 files / 26 suites / 157 tests), and updated `LAST_CODE_UPDATED_ISO` to `2026-12-25T08:26:02Z`. |

## Current Verification Status
- `npx tsc --noEmit --noUnusedLocals --noUnusedParameters`: Passed (0 errors)
- `npm test`: **160/160** tests passed across **27 suites** (19 test files)
- `bun audit`: 0 vulnerabilities (222 packages)
- `compile_applet` & `lint_applet`: Passed

# Test Suite Consolidation Update (2026-12-25)

## Changes Completed
| Area | Change |
| --- | --- |
| **Domain Test Consolidation** (`tests/*.test.ts`) | Consolidated 20 legacy `.test.ts` files (`28` suites / `175` tests / `9,495` lines) into `8` cohesive domain files with `1` `describe(...)` suite each (`8` suites / `64` tests / `5,177` total lines including `tests/testFixtures.ts`): `assets_and_discovery.test.ts`, `compliance_and_risk.test.ts`, `credentials_and_sources.test.ts`, `deployments_and_approvals.test.ts`, `patch_repo_and_windows_downloads.test.ts`, `security_and_api.test.ts`, `storage_and_backups.test.ts`, and `uninstall_and_rollback.test.ts`. All regression assertions and security/workflow checks were preserved verbatim with zero application feature changes. |
| **Documentation & Build Timestamp** (`README.md`, `AGENTS.md`, `walkthrough.md`, `shared/buildInfo.ts`) | Updated test suite inventories/counts to `8` files / `8` suites / `64` tests and updated `LAST_CODE_UPDATED_ISO` to `2026-12-25T11:27:40Z`. |

## Current Verification Status
- `npx tsc --noEmit --noUnusedLocals --noUnusedParameters`: Passed (0 errors)
- `npm test`: **64/64** tests passed across **8 suites** (8 test files)
- `compile_applet` & `lint_applet`: Passed

# Operational Safeguards, Lifecycle & NOC Wallboard Update (2026-12-25)

## Features Implemented
| Feature | Modules & Highlights |
| --- | --- |
| **Automated Post-Patch Reboot Orchestration** | Added `orchestratePostPatchReboots` (`server/engine/rebootOrchestration.ts`) and `POST /api/deployments/:id/reboot-orchestrate` (`server/routes/deployments.ts`) supporting `Staggered` batches, `Immediate`, and `VerifyOnly` flows via parameterized WinRM `shutdown.exe` or online connector `Reboot` jobs, respecting `Suppress` policies unless overridden, clearing `pendingUpdatesRebootPending`, and exposing wave/delay controls in `DeploymentDetailDrawer.tsx`. |
| **Pre-Patch Snapshot / Restore Point Check** | Extended `buildWindowsSafetyProbeScript()` & `runPreInstallSafetyCheck()` plus exported `createPrePatchRestorePoint()` (`server/engine/preInstallChecks.ts`) and `POST /api/assets/:id/restore-point` (`server/routes/assets/crudRoutes.ts`) to capture recent/new Windows System Restore checkpoints (`Checkpoint-Computer`) and optional 1-reboot BitLocker suspension (`Suspend-BitLocker`), configurable in `GovernancePolicyTab.tsx` and triggerable from `AssetHardwareTab.tsx`. |
| **Patch Impact & Reboot Estimator** | Added `estimateDeploymentImpact` (`shared/patchImpact.ts`) and surfaced pre-deploy fleet transfer bytes, reachable vs. offline targets, duration window, reboot coordination label, approval tier, and low-disk/prereq/backup/restore-point warnings inside `ScheduleDeploymentModal.tsx` and `UpdateDetailDrawer.tsx`. |
| **Hardware & Warranty Lifecycle Tracker** | Added `warrantyEndDate` / `purchaseDate` fields (`shared/types/assets.ts`), ISO `YYYY-MM-DD` route validation (`crudRoutes.ts`), pure health/age scoring (`shared/hardwareLifecycle.ts`), `Endpoints → Hardware & Warranty` dashboard + CSV export (`HardwareLifecycleTab.tsx`), and per-device cards/date editors (`AssetMetadataEditor.tsx`, `AssetHardwareTab.tsx`). |
| **Dark-Room / NOC Wallboard Mode** | Added full-screen high-contrast `#090d16` / `#0f172a` operations display (`src/components/dashboard/NocWallboardView.tsx`) launched from `Overview → NOC Wallboard` with live clock, configurable `30s`/`60s`/`Off` refresh countdown, Fullscreen toggle, `Esc` exit, KPI tiles, site compliance bars, rollout health, top critical/KEV gaps, and hardware/warranty alerts. |

## Verification Status
- `npx tsc --noEmit --noUnusedLocals --noUnusedParameters`: Passed (0 errors)
- `npm test`: **66/66** tests passed across **8 suites** (`8` domain test files)

# Reboot Approval & Confirmation Gate Update (2026-12-25)

## Changes Completed
| Area | Change |
| --- | --- |
| **Reboot Approval Governance** (`shared/types/operations.ts`, `server/routes/admin/settingsHelpers.ts`, `GovernancePolicyTab.tsx`) | Added `requireRebootApproval` policy toggle under **Settings → Policy & Safety** to mandate administrator confirmation before launching reboot-required restart waves. |
| **Reboot Gate & Frontend Prompt** (`server/routes/deployments.ts`, `src/utils/appActions.ts`) | Enforced reboot approval checks in `POST /api/deployments/:id/reboot-orchestrate` (returning HTTP `400` with `requiresRebootApproval: true` when pending), and added automatic confirmation prompting in frontend actions to authorize and retry with `approvedReboot: true`. |
| **Build Stamp & Verification** (`shared/buildInfo.ts`, `walkthrough.md`) | Updated `LAST_CODE_UPDATED_ISO` (`2026-12-25T15:53:55Z`) and verified all build and test passes (`66/66`). |

## Current Verification Status
- `npx tsc --noEmit --noUnusedLocals --noUnusedParameters`: Passed (0 errors)
- `npm test`: **66/66** tests passed across **8 suites** (`8` domain test files)
- `compile_applet` & `lint_applet`: Passed

# Architecture Hardening, Modularization & Scorecard Verification Update (2026-12-25)

## Changes Completed
| Area | Change |
| --- | --- |
| **Vault Key Hardening & Atomic Master-Key Rotation** (`server/security/vault.ts`, `server/routes/admin.ts`, `.env.example`) | Added `rotateVaultMasterKey()` and primary-workspace Administrator endpoint `POST /api/admin/vault/rotate-key` (`VAULT_MASTER_KEY_ROTATED` audit) with phase-1 decrypt validation, `0600` pre-rotation key backup, batch SQLite `vault_entries` re-encryption, and full rollback on failure (blocked when keys are env-pinned). Added `NODE_ENV=production` fail-fast check requiring `PATCHPILOT_SESSION_SECRET`, `PATCHPILOT_CONNECTOR_SECRET`, and `PATCHPILOT_VAULT_KEY` (`>= 32` chars) unless `PATCHPILOT_ALLOW_DISK_KEYS=true` is set, enforced `0600` permissions on `.patchpilot-keys.json`, and replaced verbose `console.log` calls with `console.info`. |
| **Oversized Route, Engine & Codec Modularization** (`server/routes/deployments/`, `server/storage/codecs/`, `server/engine/rollback/`, `server/engine/deployments/`) | Split `server/routes/deployments.ts` into `preflightRoutes.ts`, `windowRoutes.ts`, `lifecycleRoutes.ts`, and `actionRoutes.ts`; split `server/storage/sqliteCollectionsCodec.ts` into `codecs/{types,deploymentCodec,discoveryCodec,patchCodec,opsCodec}.ts`; split `server/engine/rollback.ts` into `rollback/{helpers,recordRollback,connectorResult}.ts`; extracted `deployments/{types,stateAndRetry}.ts` from `server/engine/deployments.ts`. |
| **SQLite Schema & Composite Indexes** (`server/storage/sqliteSchema.ts`) | Added 6 composite tenant-scoped indexes (`idx_jobs_tenant_deployment`, `idx_jobs_tenant_state`, `idx_connectors_tenant_status`, `idx_exclusions_tenant_status`, `idx_domain_scan_jobs_tenant_status`, `idx_uninstall_jobs_tenant_status`), bringing the relational schema to `71` tables and `42` indexes. |
| **Windows Installer Upgrade** (`install.bat`) | Targeted **Node.js 26 LTS** (`latest-v26.x/SHASUMS256.txt`) with CRLF-safe SHA-256 verification before silent installation. |
| **Extended Test Coverage & Codebase Hygiene** (`tests/audit_regressions.test.ts`, `tests/extended_coverage.test.ts`) | Removed dead `src/components/drawers/index.ts`; added coverage for atomic vault master-key rotation, env-pinning blocks, `NODE_ENV=production` secret enforcement & `PATCHPILOT_ALLOW_DISK_KEYS=true`, composite SQLite indexes, IPv4/AD parsing, fixed-version matching, uninstall helpers, retry timers, Wake-on-LAN, reporting/CSV exports, governance gates, and generated PowerShell/agent escaping (`76/76` tests across `10` suites). |
| **Windows PowerShell & Legacy Server Audit** (`server/services/agentScript.ts`, `server/remoteScan/windowsDeploy.ts`, `server/remoteScan/windowsUninstall.ts`, `server/engine/localUninstallExecutor.ts`, `server/engine/preInstallChecks.ts`) | Fixed stripped registry backslashes in generated standalone agent `collectWindows()` (`HKLM:\\\\...`), fixed `schtasks /TR` wrapper path quoting (`'"' + $wrapFile + '"'`), wrapped WinRM `Start-Process @spArgs` in `try/catch` error handling, and added `pnputil.exe -i -a` plus `Get-WmiObject` / `Get-HotFix` fallbacks for legacy Windows Server 2008 R2 / 2012 hosts. |

## Current Verification Status
- `npx tsc --noEmit` (`strict: true`, `--noUnusedLocals`, `--noUnusedParameters`): Passed (0 errors, 0 `as any`, 0 `@ts-ignore`, 0 circular imports across `237` files)
- `npm test`: **76/76** tests passed across **10 suites** (`10` domain test files)
- `compile_applet` & `lint_applet`: Passed

