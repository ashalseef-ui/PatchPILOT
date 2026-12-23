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
- `walkthrough.md`: Updated to reflect v1.0.0 domain consolidation, constrained exports, and build timestamping.
