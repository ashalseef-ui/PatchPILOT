# PatchPilot v1.0.0 — Engineering Audit & Architecture Walkthrough

## Cleanup & Modularization Summary

During the v1.0.0 codebase audit across backend services, database schema, React UI modules, tests, and documentation, the following cleanups and structural improvements were completed:

1. **Legacy Ring Schema & Naming Removed**
   - Removed the unused `ring_id` column from `assets` in `server/sqliteSchema.ts` and `server/sqliteDb.ts`.
   - Added an automatic, transactional migration (`migrateLegacyAssetsTable`) so pre-v1.0.0 SQLite databases drop `ring_id` safely without losing any asset rows or indexes.
   - Renamed `PromotionGatePanel.tsx` → `DeploymentReadinessPanel.tsx` and updated `DeploymentsView.tsx`.
   - Renamed `buildStandaloneReadOnlyAgentScript` → `buildStandaloneAgentScript` in `server/connectorAgent.ts`, `server/routes/connector.ts`, and `tests/assets_and_discovery.test.ts` to match v1.0.0 capabilities.
   - Removed the redundant `formatRepoBytes` alias from `PatchStorageTab.tsx` in favor of shared `formatByteSize`.

2. **Monolithic Modules Split Cleanly**
   - **Patch Repository (`server/patchRepo.ts`, 701 → 36 lines)**: split into `server/patchRepo/manifest.ts` (scanning, manifest generation, staging records, deletion, lookups) and `server/patchRepo/collector.ts` (buffer staging, verified HTTPS fetch, automated Windows collection), alongside `server/patchRepo/paths.ts`.
   - **Uninstall Engine (`server/engine/uninstalls.ts`, 750 → ~250 lines)**: extracted `server/engine/uninstallHelpers.ts` (including shared `applyVerifiedUninstallResult` to remove duplicate local/remote success handling) and `server/engine/uninstallExecution.ts`.
   - **Patch Storage UI (`src/components/updates/PatchStorageTab.tsx`)**: extracted `RequiredPatchesManifestTable` and `StagedFilesTable` into `src/components/updates/PatchStorageTables.tsx`.
   - **Update Sources UI (`src/components/updates/UpdateSourcesTab.tsx`)**: extracted `CustomUpdateSourceModal.tsx`.
   - **Risk Priority UI (`src/components/updates/RiskPriorityTab.tsx`)**: extracted desktop table and mobile cards into `RiskPriorityList.tsx`.
   - **Startup Wizard Discovery (`src/components/wizard/WizardDiscoverStep.tsx`)**: extracted target validation helpers into `wizardDiscoverUtils.ts` and the live progress card into `WizardScanProgressCard.tsx`.

3. **Security & Governance Safeguards Verified**
   - **Production Authentication Guard (`server/middleware.ts`)**: `isAuthBypassed()` returns `false` unconditionally when `NODE_ENV === 'production'`.
   - **Dual-Control & Override Justification (`server/routes/deployments.ts`, `server/engine/gates.ts`)**: Outside-window overrides require Administrator role and a clear justification (`>= 5` chars). Critical Production rollouts require two independent approvals when multiple active approvers exist.
   - **Safe MSI Staging & Parameterized Verification (`server/routes/assets/installRoutes.ts`)**: Uploaded `.msi` filenames are sanitized via `path.basename()` and verified inside `os.tmpdir()`; PowerShell verification passes patterns via environment variables instead of string interpolation.
   - **Windows Server 2008 R2 Compatibility & SQLite Hash Cache (`server/inventory/windowsScripts.ts`, `server/sqliteDb.ts`)**: `Get-WmiObject` fallback for `Win32_QuickFixEngineering`, guarded `Get-AppxPackage`, and SHA-256 per-collection incremental saves.
   - **Zero Dead Files & Clean Dependencies**: All 10 runtime dependencies in `package.json` are actively imported and zero orphaned source files remain.

## Documentation Updated
- `README.md`: Updated modular architecture tree (including `server/patchRepo/`, `server/engine/`, `src/hooks/`, and 4-step wizard).
- `AGENTS.md`: Synchronized Quick File Map with every new and renamed module.
- `walkthrough.md`: Scrubbed outdated prior-ring and legacy notes to reflect v1.0.0.
