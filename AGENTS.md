# SeefPatchPulse v1.0.0 — AI & Contributor Guide

Read and follow this checklist strictly in order for every task: **complete Steps 1 & 2 before writing or modifying any code**, and **complete Step 3 after coding is finished** (before final verification).

## AI Agent Rules & Checklist

### Before Any Coding (Required First)

#### 1. Pre-Coding Gate
- [ ] **Scope:** Confirm MVP goal and out-of-scope limits in `PRD.md`.
- [ ] **Multi-Tenancy:** Enforce `organization_id` isolation on all tenant queries.
- [ ] **Billing:** Verify tier gates and webhook states before touching payments.
- [ ] **Baseline:** Confirm auth, DB, and build pass before adding features.

#### 2. Codebase Hygiene
- [ ] **3x Solution Check:** Evaluate at least 3 approaches before coding; pick the cleanest, simplest one.
- [ ] **Confined & Minimal:** Touch only required files; write minimal, precise, modern code.
- [ ] **No God-Files:** Keep files small, modular, and single-responsibility—never monolithic (split into a domain subfolder behind `index.ts` past ~500–600 lines).
- [ ] **No Duplicates:** Search and reuse existing helpers/components before creating new ones (e.g., `assertNotProtectedSystemPath` in `server/patch-repo/paths.ts`).
- [ ] **No Dead Leftovers:** Delete unused imports, commented code, and orphaned files immediately.
- [ ] **Clear Execution:** Follow exact folder paths and strict types without guessing.

### After Completion (Mandatory Final Step)

#### 3. Post-Update Recheck, Docs Sync & Timestamp
- [ ] **Update Documents Always:** Sync every affected doc (`AGENTS.md` file map, `README.md`, `docs/walkthrough.md`, `src/components/guide/tutorialData.ts`, and `src/components/guide/WorkflowFlowchartDiagram.tsx`) whenever files, routes, labels, or workflows change.
- [ ] **Mandatory Post-Update Recheck:** After any code change (including follow-up fixes), recheck every item in Steps 1–3, confirm no stale references or dead code remain, and verify build/lint/tests before replying.
- [ ] **Update Timestamp After Completion:** As your very last code edit after all changes and doc edits are complete (before final verification), update `LAST_CODE_UPDATED_ISO` in `shared/buildInfo.ts` to the current UTC ISO timestamp (`date -u '+%Y-%m-%dT%H:%M:%SZ'`).
- [ ] **Wizard Timestamp Display:** Render only the current local timestamp on the wizard screen (e.g., `Dec 26, 2026, 3:58 PM`) inside `src/components/wizard/SetupWizardModal.tsx`. Never include the word `"updated"` or extra label text.

---

## 4. Product & UX Rules (Do Not Break)
- **Plain-English UX First:** Use clear labels, helpful empty states with actions, inline validation, and friendly error hints via `shared/errorHints.ts`. Tuck technical IDs (`CISA KEV`, `SLA`) into tooltips. Sync **Workflow Guide** (`src/components/guide/TutorialView.tsx`) and **Setup Flowchart** (`src/components/guide/WorkflowFlowchartDiagram.tsx`) whenever workflows change.
- **On-Demand Credentials Only:** Do not re-add Read-Only Mode locks or permanent login bars. Browsing, scanning, and AD/CIDR discovery work without login prompts. Open `ActionCredentialModal.tsx` only for changes (install, uninstall, deploy, rollback), offering optional Vault save + bind.
- **Credential Vault & Persistence:** New/updated credentials reflect immediately on matching devices with IP/host + port testing and one-click binding. Call `persistDatabase()` after every verified install, uninstall, deployment, rollback, deletion, or credential binding.
- **Windows-Focused Patching & Install Sequence:** `collectRequiredPatchesToRepo` targets Windows KBs, drivers, firmware, and Windows installers (skipping Linux `apt-get`), using Microsoft Update Catalog allowlisted HTTPS downloads, `winget download`, or verified vendor URLs. Missing updates follow safe phased order via `shared/installSequence.ts` (Servicing Stack → BIOS/Firmware → Drivers → OS/Cumulative → Third-Party Apps) with `All Missing`, `Urgent`, `Important`, and `Risky Fix` filters.
- **Progressive Disclosure & Quick Actions:** Keep defaults scannable—Overview (slim checklist when incomplete, banner, 4 KPIs, queue; charts/matrix toggled, zero-count secondary tabs hidden, **Run Threat Check**, **By Update / By Device**); Endpoints (`Scan` selected-only, `Add Asset`, `More`; 5-tab drawer with `Install MSI` inside `Software`; filters limited to Group, Sub-Group, Subnet, and Site); Patches (`Missing & Priority`, `Compliance & Catalog`, `Installed Patches`, `Storage & Sources`); Deployments (readiness toggle, pre-action summary, **Retry failed only**); Credentials (`Domain User / Password` only in UI & Wizard); Settings (Policy & Safety, Appearance, Credentials, Backup & Restore; thresholds tucked under advanced toggle); `LiveActivityStrip` (raw commands tucked under `Show technical log`); `Ctrl+K` / `Cmd+K` global search (`GlobalSearchModal.tsx`).
- **Zero Telemetry:** Keep external calls pull-only (threat feeds, allowlisted downloads) or explicitly admin-configured (alert webhooks, SSO).

---

## 5. Quality, Security & Verification
- **Strict TypeScript & Tests:** Run `npm run lint` (`strict: true`, `noUnusedLocals`, `noUnusedParameters`) and `npm test`. Zero circular imports, `as any`, `@ts-ignore`, or duplicated helpers.
- **Safe UI & Errors:** Never expose internal error stacks, secrets, or `window.alert` / `window.open` dialogs.
- **Keep Hardening Intact:** Preserve `NODE_ENV=production` auth, required production secrets (`PATCHPILOT_SESSION_SECRET`, `PATCHPILOT_CONNECTOR_SECRET`, `PATCHPILOT_VAULT_KEY`, or `PATCHPILOT_ALLOW_DISK_KEYS=true`), multi-approver gates, scoped upload limits (`40mb` patch stage, `150mb` JSON / `100 MB` MSI cap, max 2 concurrent uploads), `64`-worker scan ceiling, `300 req/min` API rate limiter, and threat-feed `Retry-After` backoff.

---

## 6. Architecture & File Map (Read Before Searching)
Conventions: `kebab-case` directories, `PascalCase.tsx` components, `camelCase.ts` modules/hooks, `<dir>/index.ts` barrels for multi-file modules, and `kebab-case.test.ts` test files. Layer order: `shared/` → `server/` → `src/` → `tests/`.

### `shared/` — Contracts & Pure Helpers
- `shared/buildInfo.ts` — `APP_VERSION` (`v1.0.0`) & `LAST_CODE_UPDATED` stamp
- `shared/types/` — `index.ts` → `auth.ts`, `assets.ts`, `updates.ts`, `operations.ts`
- `shared/update-sources/` — `index.ts` → `types.ts`, `catalog.ts`, `matching.ts`
- `shared/compliance.ts`, `shared/risk.ts`, `shared/installSequence.ts`, `shared/maintenance.ts`, `shared/credentials.ts`, `shared/uninstall.ts`, `shared/patchImpact.ts`, `shared/hardwareLifecycle.ts`, `shared/patchRepoUtils.ts`, `shared/scanScopes.ts`, `shared/utils.ts`, `shared/errorHints.ts`, `shared/workflowLimits.ts`

### `server/` — Entry, Services, Engine & Routes
- **Entry:** `server.ts`
- **Security (`server/security/`):** `middleware.ts`, `vault.ts`, `sso.ts`
- **Storage (`server/storage/`):** `index.ts`, `store.ts`, `types.ts`, `seed.ts`, `sqlite/` (`db.ts`, `schema.ts`, `tenantCodec.ts`, `collectionsCodec.ts`, `legacyMigrate.ts`, `codecs/` → `types.ts`, `deploymentCodec.ts`, `discoveryCodec.ts`, `opsCodec.ts`, `patchCodec.ts`)
- **Services (`server/services/`):** `alerts.ts`, `exportExcel.ts`, `xlsxWriter.ts`, `agentScript.ts`, `wol.ts`, `backup/` (`index.ts`, `config.ts`, `crypto.ts`, `archives.ts`, `operations.ts`)
- **Engine (`server/engine/`):** `index.ts`, `context.ts`, `crashRecovery.ts`, `gates.ts`, `exclusions.ts`, `deployments/` (`index.ts`, `types.ts`, `stateAndRetry.ts`), `retryTimers.ts`, `preInstallChecks.ts`, `rebootOrchestration.ts`, `rollback/` (`index.ts`, `helpers.ts`, `recordRollback.ts`, `connectorResult.ts`), `connectorResults.ts`, `deploymentHelpers.ts`, `uninstalls.ts`, `uninstallHelpers.ts`, `uninstallExecution.ts`, `localUninstallExecutor.ts`, `reporting.ts`
- **Adapters & Feeds:** `server/adapters/` (`index.ts`, `types.ts`, `versions.ts`, `probes.ts`, `localHost.ts`, `networkProbe.ts`), `server/feeds/` (`index.ts`, `telemetry.ts`, `threatFeeds.ts`, `fixedVersions.ts`, `assessor.ts`)
- **Patch Repo (`server/patch-repo/`):** `index.ts`, `paths.ts`, `manifest.ts`, `collector.ts`, `resumableDownload.ts`, `windowsDownloader.ts`
- **Discovery & Scanning:** `server/domain-scan/` (`index.ts`, `ipv4.ts`, `adParser.ts`, `adLdap.ts`, `scanner.ts`, `scheduler.ts`, `groupRules.ts`), `server/remote-scan/` (`index.ts`, `context.ts`, `networkProbes.ts`, `snmpProbe.ts`, `windowsInventory.ts`, `windowsDeploy.ts`, `windowsUninstall.ts`, `windowsPending.ts`), `server/inventory/` (`index.ts`, `helpers.ts`, `localHost.ts`, `windows.ts`, `windowsScripts.ts`, `posix.ts`, `batchScan.ts`)
- **Routes (`server/routes/`):** `actionHelpers.ts`, `assets/` (`index.ts`, `helpers.ts`, `scanRoutes.ts`, `domainDiscoveryRoutes.ts`, `domainImportRoutes.ts`, `crudRoutes.ts`, `groupRoutes.ts`, `installRoutes.ts`), `admin/` (`index.ts`, `reportExport.ts`, `settingsHelpers.ts`, `userRoutes.ts`), `credentials/` (`index.ts`, `helpers.ts`, `actionRoutes.ts`), `deployments/` (`index.ts`, `preflightRoutes.ts`, `windowRoutes.ts`, `lifecycleRoutes.ts`, `actionRoutes.ts`), plus `auth.ts`, `backups.ts`, `tenant.ts`, `workspace.ts`, `updates.ts`, `updateSources.ts`, `patchRepo.ts`, `uninstalls.ts`, `connector.ts`

### `src/` — Client, Theme & Domain Components
- **Core:** `src/api.ts`, `src/types/nav.ts`, `src/index.css`, `src/App.tsx`, `src/theme/` (`themeConfig.ts`, `conceptThemes.ts`, `themeTypes.ts`, `ThemeContext.tsx`), `src/hooks/` (`useDialogA11y.ts`, `usePatchDownloadProgress.ts`), `src/utils/` (`activityProgress.ts`, `activityStore.ts`, `appActions.ts`, `patchCollect.ts`, `download.ts`, `dashboardAnalytics.ts`, `dashboardAnalyticsHelpers.ts`, `dashboardNetworkOps.ts`, `assetManagement.ts`, `assetGrouping.ts`)
- **Shell & Shared UI:** `layout/` (`ConsoleSidebar.tsx`, `ConsoleHeader.tsx`, `ThemeQuickSwitcher.tsx`, `FloatingDock.tsx`), `modals/` (`AlertsDrawer.tsx`, `ConfirmDownloadModal.tsx`, `ExcludeAssetModal.tsx`, `GlobalSearchModal.tsx`), `auth/` (`AuthGate.tsx`), `ui/` (`StatusBadge.tsx`, `ErrorBoundary.tsx`, `ModalShell.tsx`, `SectionTabs.tsx`)
- **Domain Views (`src/components/<domain>/`):**
  - `dashboard/`: `DashboardView.tsx`, `DashboardCommandHeader.tsx`, `DashboardKpiStrip.tsx`, `DashboardAnalyticsBand.tsx`, `DashboardCharts.tsx`, `DashboardRemediationBand.tsx`, `DashboardPostureMatrix.tsx`, `MissingUpdatesBanner.tsx`, `LiveActivityStrip.tsx`, `layouts/` (`FleetMapLayout.tsx`, `SplitInspectorLayout.tsx`, `SwissEditorialLayout.tsx`, `LayoutVisuals.tsx`, `layoutMetrics.ts`)
  - `assets/`: `AssetsView.tsx`, `AssetsTable.tsx`, `RegisterAssetModal.tsx`, `ImportCsvModal.tsx`, `ManageGroupsModal.tsx`, `AssetAutoGroupModal.tsx`, `AssetBulkBar.tsx`, `ScanOptionsModal.tsx`, `SoftwareCatalogTab.tsx`, `InstalledPatchesTab.tsx`
  - `updates/`: `UpdatesView.tsx`, `AdvisoryCatalogTab.tsx`, `PatchStorageTab.tsx`, `PatchStorageTables.tsx`, `StagePatchModal.tsx`, `ImportUpdateModal.tsx`, `InstallSequenceTab.tsx`, `RiskPriorityTab.tsx`, `RiskPriorityList.tsx`, `PatchDownloadProgressBar.tsx`, `UpdateSourcesTab.tsx`, `CustomUpdateSourceModal.tsx`, `ComplianceView.tsx`
  - `drawers/`: `AssetDetailDrawer.tsx`, `UpdateDetailDrawer.tsx`, `DeploymentDetailDrawer.tsx`, `asset/` (`AssetDetailTabs.tsx`, `AssetDrawerTabsContent.tsx`, `AssetDriversTab.tsx`, `AssetHardwareTab.tsx`, `AssetInstalledPatchesTab.tsx`, `AssetInstallMsiTab.tsx`, `AssetMetadataEditor.tsx`)
  - `discovery/`: `DomainScanView.tsx`, `useDomainScanController.ts`, `DomainScanConfigPanel.tsx`, `domainScanUtils.ts`, `DomainScanResultsTable.tsx`
  - `credentials/`: `CredentialsView.tsx`, `ActionCredentialModal.tsx`, `CredentialsVaultTable.tsx`, `CredentialFormDrawer.tsx`, `CredentialActionModals.tsx`
  - `deployments/`: `DeploymentsView.tsx`, `DeploymentReadinessPanel.tsx`, `DeploymentsJobsTable.tsx`, `ScheduleDeploymentModal.tsx`
  - `reports/`: `ReportsView.tsx`, `AuditLogView.tsx`, `reportUtils.ts`, `ReportsFilterPanel.tsx`, `ReportsTables.tsx`
  - `settings/`: `SettingsView.tsx`, `AppearanceTab.tsx`, `BackupRestoreTab.tsx`, `RestoreBackupModal.tsx`, `GovernancePolicyTab.tsx`, `SettingsSafetyModals.tsx`
  - `wizard/`: `SetupWizardModal.tsx`, `wizardStepsMeta.ts`, `WizardCredentialsStep.tsx`, `WizardDiscoverStep.tsx`, `WizardScanProgressCard.tsx`, `wizardDiscoverUtils.ts`
  - `guide/`: `TutorialView.tsx`, `tutorialData.ts`, `WorkflowFlowchartDiagram.tsx`

### `tests/` & `docs/`
- Fixtures (do not name `*.test.ts`): `tests/helpers/testFixtures.ts`
- Test suites (`kebab-case.test.ts`): `assets-and-discovery.test.ts`, `audit-regressions.test.ts`, `compliance-and-risk.test.ts`, `crash-failsafe-recovery.test.ts`, `credentials-and-sources.test.ts`, `deployments-and-approvals.test.ts`, `extended-coverage.test.ts`, `patch-repo-and-windows-downloads.test.ts`, `security-and-api.test.ts`, `storage-and-backups.test.ts`, `uninstall-and-rollback.test.ts`, `logging-and-auditing.test.ts`
- Extended docs: `docs/walkthrough.md`
