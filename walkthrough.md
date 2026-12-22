# PatchPilot Engineering Audit & Hardening Walkthrough

# Security Summary

During a full-codebase audit across authentication, rollout governance, remote execution, Windows compatibility, database persistence, and module cleanliness, five concrete issues were identified and resolved:

1. **Production Login Bypass Guard (`/server/middleware.ts`)**
   - **What happened**: `isAuthBypassed()` returned `true` whenever `PATCHPILOT_REQUIRE_AUTH !== 'true'`, regardless of environment. If a server ran with `NODE_ENV=production` without remembering to set `PATCHPILOT_REQUIRE_AUTH=true`, requests fell through into an automatic Administrator context (`usr-admin`).
   - **How we fixed it**: `isAuthBypassed()` now checks `if (process.env.NODE_ENV === 'production') return false;` before inspecting `PATCHPILOT_REQUIRE_AUTH`, guaranteeing production deployments always require verified session tokens while preserving zero-friction local dashboard access in dev/test builds.

2. **Rollout Governance & Dual-Control Enforcement (`/server/routes/deployments.ts`)**
   - **What happened**: `POST /api/deployments` calculated `requiredApprovals` and `dualControlNote` for Critical Production rollouts and prior-ring failures, but previously ignored `dualControlNote`, defaulted missing override explanations to `'Administrator full-authority outside-window override'`, and unconditionally created an `'Approved'` approval record (`requiredApprovals: 1`) plus `'Queued'` deployment.
   - **How we fixed it**: Outside-window overrides now reject empty or trivial justifications (`overrideReason.trim().length < 5`), and when two or more active Administrator/Approver users exist, Critical Production rollouts or prior-ring overrides start in `Paused` state paired with a `Pending` two-approver `ApprovalRequest` until independent second sign-off completes.

3. **MSI Staging Path Sanitization, Command Parameterization & Removal of Hostname Simulation Bypass (`/server/routes/assets/installRoutes.ts`)**
   - **What happened**: Uploaded `.msi` installers checked the target hostname against `'CSV-'` to simulate execution outside tests, passed the registry search regex through PowerShell string interpolation, and joined staged filenames without explicit temporary-directory containment checks.
   - **How we fixed it**: Filenames are strictly stripped via `path.basename()`, sanitized to safe characters, and verified to resolve inside `os.tmpdir()`. Registry verification passes the pattern via `extraEnv.PATCHPILOT_CHECK_PATTERN` instead of script interpolation, and simulation outside `NODE_ENV === 'test'` is removed so real endpoints require WinRM credentials or an Online On-Premises Connector.

4. **Windows Server 2008 R2 / PowerShell 2.0 Inventory Compatibility (`/server/inventory/windowsScripts.ts`)**
   - **What happened**: `WINDOWS_SOFTWARE_SCRIPT` called `Get-CimInstance Win32_QuickFixEngineering` and `Get-AppxPackage` directly without fallback or error isolation, causing hotfix enumeration to fail silently on Windows Server 2008 R2 systems lacking PowerShell CIM cmdlets or Store/Appx modules.
   - **How we fixed it**: Wrapped `Get-AppxPackage` in `try/catch` and added automatic `Get-WmiObject Win32_QuickFixEngineering` fallback whenever `Get-CimInstance` is unavailable.

5. **SQLite Incremental Collection Hashing for 500+ Endpoints (`/server/sqliteDb.ts`)**
   - **What happened**: Every `persistDatabase()` call deleted and re-inserted every tenant table (`assets`, `installed_software`, `asset_updates`, `audit_log`, etc.), amplifying disk writes linearly even when only settings, alerts, or a single deployment changed.
   - **How we fixed it**: Added per-tenant SHA-256 collection digests (`sqliteCollectionHashes`, reset when opening/switching databases and committed strictly after transaction completion) so unchanged collections are skipped during SQLite transactions while preserving atomic saves.

---

## PoC Verification

### Finding 1: Unauthenticated Production Access Guard (`/server/middleware.ts`)
- **Affected code**: `server/middleware.ts` lines 166–170 (`isAuthBypassed`).
- **Verification**:
  1. When `NODE_ENV='production'` and `PATCHPILOT_REQUIRE_AUTH` is unset or `'false'`, `isAuthBypassed()` returns `false`.
  2. Subsequent authenticated routes reach `requireAuth` (`server/middleware.ts` lines 199–235), which requires a signed session cookie/bearer token and returns `HTTP 401` (`Authentication required.`) when absent.
- **Automated test**: Verified in `tests/security_and_api.test.ts` lines 768–781 (`disables auth bypass in NODE_ENV=production`).

### Finding 2: Critical Rollout Dual-Control & Override Justification (`/server/routes/deployments.ts`)
- **Affected code**: `server/routes/deployments.ts` lines 333–345, 455–520, and `POST /api/deployments`.
- **Verification**:
  1. Sending `POST /api/deployments` with `{ outsideWindowOverride: true, overrideReason: 'no' }` returns `HTTP 400` (`Provide a clear justification (at least 5 characters)...`).
  2. When Tenant A has two active Administrators (`usr-second-admin` added), sending `POST /api/deployments` for a Critical Production asset/KEV update returns `HTTP 201` with `deployment.status === 'Paused'` and `approval: { requiredApprovals: 2, status: 'Pending' }`.
- **Automated test**: Verified in `tests/security_and_api.test.ts` lines 768–876.

### Finding 3: MSI Path Traversal & Verification Safety (`/server/routes/assets/installRoutes.ts`)
- **Affected code**: `server/routes/assets/installRoutes.ts` lines 62–69, 116–124, and 197–214.
- **Verification**:
  1. Sending `POST /api/assets/:id/install-msi` with `filename: '../../../etc/cron.d/AgentInstall.msi'` sanitizes `cleanName` to `AgentInstall.msi`, verifies `targetPath.startsWith(resolvedTmpDir + path.sep)`, and produces `commandExecuted` containing `"AgentInstall.msi"` with zero `..` segments.
  2. Windows host verification script reads `$env:PATCHPILOT_CHECK_PATTERN` supplied via `extraEnv` (line 213) with no script string interpolation.
- **Automated test**: Verified in `tests/security_and_api.test.ts` lines 791–804.

### Finding 4: Windows Server 2008 R2 Fallback & SQLite Hash Cache
- **Affected code**: `server/inventory/windowsScripts.ts` lines 261–291 (`WINDOWS_SOFTWARE_SCRIPT`); `server/sqliteDb.ts` lines 28–32, 68, and 572–574 (`sqliteCollectionHashes`).
- **Verification**:
  - `WINDOWS_SOFTWARE_SCRIPT` wraps `Get-AppxPackage` in `try/catch` (lines 261–273) and falls back to `Get-WmiObject Win32_QuickFixEngineering` when `Get-CimInstance` throws (lines 276–282).
  - `tests/sqlite_storage.test.ts` lines 214–223 mutates only `updates` after saving a full tenant database, calls `saveTenantToSqlite()` + `checkpointSqlite()`, and verifies via fresh `loadTenantFromSqlite()` that both newly added updates and previously saved unchanged collections (`assets`) remain intact on disk.
