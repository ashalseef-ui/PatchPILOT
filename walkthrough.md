# PatchPilot v1.0.0 — Engineering Audit & Architecture Walkthrough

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

## Dependency Notes
- **`xlsx@0.18.5` (Needs Follow-Up / Mitigated by Usage):** The dependency audit flags two high-severity advisories against SheetJS `0.18.5` (the latest version published on npm). In PatchPilot, `xlsx` is used **only to generate outbound Excel backups** in `server/services/exportExcel.ts` (it never parses uploaded spreadsheets), and all exported cells are neutralized against spreadsheet formula injection. Migrating backup exports to an actively maintained Excel writer (such as `exceljs`) can be scheduled as a dedicated follow-up if zero audit advisories are required.

## Safeguards Verified
- Production auth enforcement: `isAuthBypassed()` returns `false` unconditionally when `NODE_ENV === 'production'`.
- Session and password hardening: `scrypt` hashing, `timingSafeEqual` verification, token revocation (`jti` + `tokenVersion`), and login rate limiting.
- Secret vaulting: AES-256-GCM encryption with tenant AAD, atomic `0600` writes, and secret masking in activity and audit logs.
- Network and file protection: DNS-pinned SSRF guards for SSO/feeds, path-traversal confinement on staged MSIs and patch repository files, and SHA-256 verification before serving or deploying staged patches.
- Destructive action safety: Single-use Excel export receipt gating for `POST /api/admin/clear-all`, dual-control approvals on critical production rollouts, and Admin-only outside-window overrides with justification.
- Connector authentication: Derived HMAC keys with timestamp/replay protection.

## PoC Verification
1. **Report Export Crash Fix:** Sent `POST /api/reports/export-csv` with `{}` against `http://127.0.0.1:3000`. Before fix: HTTP `500` exposing `"Storage persistence error: Provided value cannot be bound to SQLite parameter 7."`. After fix: HTTP `400` returning `{"error":"A valid reportType is required."}`.
2. **Malformed JSON Handling:** Sent `POST /api/reports/export-csv` with `{bad-json`. Returned HTTP `400` JSON error without crashing or exposing a stack trace.
3. **Missing Uninstall Job Status Code:** Sent `POST /api/uninstalls/missing/execute` with `{}`. Before fix: HTTP `400`. After fix: HTTP `404` returning `{"error":"Uninstall job not found."}`.
4. **Empty Body Guards:** Sent `{}` to `POST /api/exclusions`, `POST /api/saved-filters`, `POST /api/approvals/fake/decide`, `POST /api/deployments`, `POST /api/assets`, `POST /api/updates/import`, `POST /api/assets/import-csv`, and `POST /api/credentials`. All returned clean HTTP `400` validation errors.
5. **MSI Argument & Host Honesty Checks:** On the live Linux host, `POST /api/assets/:id/install-msi` with a newline in `additionalArgs` returned HTTP `400` (`"Additional MSI arguments must be under 1000 characters and cannot contain control characters."`), a normal `.msi` upload returned HTTP `400` honestly explaining Windows/Connector requirement, and `POST /api/assets/:id/verify-software` with `{}` returned HTTP `400` (`"Enter a software name to verify installation."`).
6. **Build & Automated Regression Suite:** `tsc --noEmit --noUnusedLocals --noUnusedParameters` passed with 0 errors, `compile_applet` and `lint_applet` succeeded, and `npm test` passed `122/122` tests across 20 suites.
7. **Streamlining & Defect Checks:** Verified zero circular imports remain between `deployments.ts`, `connectorResults.ts`, and `rollback.ts`; verified `streamHttpsDownloadToDisk` pins the single DNS-resolved IP; verified `windowsDeploy.ts` uses `rebootRequired=$false` and sanitizes `stagedFilename`; verified `snmpProbe.ts` strips control/newline characters before writing `snmp.conf`.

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

# End-to-End Flowchart Alignment & Workflow Safeguards Update (2026-12-24)

## Enhancements Completed
| Area | Change |
| --- | --- |
| **Credentials Pending Flow** (`shared/types/auth.ts`, `server/routes/tenant.ts`, `server/routes/credentials.ts`, `src/api.ts`, `src/components/wizard/SetupWizardModal.tsx`, `src/App.tsx`) | Skipping Setup Wizard Step 2 persists `credentialsPending: true`, shows the `CREDENTIALS_REQUIRED` banner with an **Add Credential** button, keeps scans blocked, clears the flag on credential save, and returns automatically to the user's previous scan view. |
| **Empty Workspace Discovery CTA** (`src/components/dashboard/DashboardView.tsx`) | When `assets.length === 0`, Overview renders an empty-state prompt with a **Discover assets** button leading directly to Setup Wizard Step 3 / discovery. |
| **Separated Failure Types** (`shared/types/auth.ts`, `shared/types/updates.ts`, `server/engine/deployments.ts`, `server/engine/reporting.ts`, `src/components/ui/StatusBadge.tsx`, `DeploymentsJobsTable.tsx`, `DeploymentDetailDrawer.tsx`, `src/utils/appActions.ts`) | Separated **Auth Failed** (login limit reached), **Safety Failed** (pre-check retry limit / non-deferrable disk blocker), **Exec Failed** (install, rollback, or verification failure), and **Failed: Wake timeout** across target records, summaries, alerts, toast messages, and badges. Never auto-retries after **Auth Failed** or **Safety Failed**, and restricts **Retry** and **Rollback** strictly to **Exec Failed** outcomes. |
| **Exclusion Re-Check & Expiry** (`server/engine/exclusions.ts`, `server/engine/deployments.ts`, `shared/risk.ts`) | Approved, unexpired exclusions are skipped in Risk & Sequence and re-checked immediately before execution; skipped targets are recorded as `Skipped (Excluded)` with `DEPLOYMENT_TARGET_SKIPPED_EXCLUDED` audit entries, while expired exclusions automatically revert to `Pending`. |
| **Updated 4-Page Flowchart PDF** (`public/assets/PatchPilot-v1.0.0-Flowchart-Updated.pdf`) | Regenerated and visually inspected all 4 pages with orthogonal connectors and zero overlapping elements. |
| **Documentation & Build Timestamp** (`shared/buildInfo.ts`, `README.md`, `AGENTS.md`, `walkthrough.md`, `src/components/guide/tutorialData.ts`, `src/components/guide/WorkflowFlowchartDiagram.tsx`) | Updated `LAST_CODE_UPDATED_ISO` to `2026-12-24T20:44:53Z` and synchronized all workflow guides, SVG flowchart notes, file maps, and verification counts. |

## Verification Status
- `compile_applet` & `lint_applet` (`tsc --noEmit`): Passed (0 errors)
- `npm test`: **170/170** tests passed across **27 suites** (19 test files, including `tests/workflow_fixes.test.ts`)
