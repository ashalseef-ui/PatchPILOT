# PatchPilot v1.0.0 — AI & Contributor Operating Notes

**IMPORTANT:** All AI assistants and contributors MUST read and follow these rules before planning or executing any code changes in this repository.

> **MANDATORY RULE — Update Last Code Timestamp After Every Change:**
> Whenever you modify, add, or remove ANY code in this repository, you **MUST** update `LAST_CODE_UPDATED_ISO` in `shared/buildInfo.ts` to the current UTC ISO timestamp (`date -u '+%Y-%m-%dT%H:%M:%SZ'`) as your final code edit before running verification. The Startup Setup Wizard (`src/components/wizard/SetupWizardModal.tsx`) reads `APP_VERSION` and `LAST_CODE_UPDATED` from `shared/buildInfo.ts`, formatting the timestamp in the viewer's local timezone as `DD-Mmm-yy / hh:mm am/pm` right next to `v1.0.0`. Do **not** skip this step.

> **MANDATORY RULE — Keep Code Clean, Precise & Confined (No Bloat, No Monoliths, No God Modules):**
> Every change MUST stay surgical, minimal, and strictly scoped to the task. Do not add speculative abstractions, duplicate existing helpers, leave dead exports/code, or grow single files into monolithic "god modules." Reuse shared helpers (e.g., `assertNotProtectedSystemPath` in `server/patchRepo/paths.ts`), keep each module focused on one clear domain responsibility (split into a domain subfolder behind a thin barrel facade once a file starts growing past ~500–600 lines), and leave unrelated working code untouched.

## 1. User-Friendly First (Core Rule)
- **Make every feature intuitive for non-engineers:** Use clear, plain-language labels, helpful empty states, inline validation, and step-by-step workflows rather than raw technical codes or cryptic system errors.
- **Avoid clutter and unnecessary steps:** Keep common actions (scanning, checking missing updates, downloading Windows patches, deploying) one click away, and guide first-time users through the Startup Setup Wizard (`src/components/wizard/SetupWizardModal.tsx`).
- **Keep explanations & documentation synchronized:** Whenever you change setup, scanning, credentials, or deployment workflows, update the interactive **Workflow Guide** (`src/components/guide/TutorialView.tsx`) and **Setup Flowchart** (`src/components/guide/WorkflowFlowchartDiagram.tsx`) so the user's reference stays accurate.

## 2. Established Product & UX Decisions (Do Not Break)
- **On-Demand Credentials Only (No Read-Only Mode Locks):** As of **v1.0.0**, global Read-Only Mode locks are removed. Do NOT re-add Read-Only Mode switches or permanent login bars to device or drawer views. Browsing, scanning, and AD/CIDR discovery must work without login prompts. Credentials popup (`src/components/credentials/ActionCredentialModal.tsx`) **only** when executing changes (install software, uninstall software/patch, execute deployment, or rollback).
- **Credential Vault Auto-Reflection:** Saving a credential in the Startup Wizard or Settings must reflect immediately on matching devices and allow testing against an IP/PC name + port as well as one-click binding. Admin one-time logins in the popup should offer the optional "Save to Credential Vault & bind to target" checkbox.
- **Persist Verified Changes to Disk:** Any verified install, uninstall, deployment execution, rollback, deletion, or credential binding must call `persistDatabase()` so changes survive restarts.
- **Windows-Focused Patch Collection:** Automatic repository collection (`collectRequiredPatchesToRepo`) targets **Windows KBs, drivers, firmware, and third-party Windows installers** (skipping Linux `apt-get` downloads). Use Microsoft Update Catalog allowlisted HTTPS downloads for KBs/drivers, `winget download` on Windows hosts, and saved verified vendor HTTPS URLs for firmware/vendor installers.
- **Proper Install Sequence & Urgency Modes:** Missing updates in **Patches → Missing & Priority → Install Sequence** (`shared/installSequence.ts`) follow safe phased ordering (**Servicing Stack & Prerequisites → BIOS & Firmware → Hardware Drivers → Windows OS & Cumulative Updates → Third-Party Apps**) with reboot checkpoints and quick filters for **All Missing**, **Urgent**, **Important**, and **Risky Fix**.
- **Focused Layout & Progressive Disclosure:** Keep default views clean and scannable while preserving every capability behind clean toggles or menus:
  - **Overview** defaults to the slim Setup Checklist bar (when incomplete), Action Banner, 4 essential KPIs, and Remediation Queue, with charts and the endpoint matrix collapsed under a toggle.
  - **Endpoints** toolbar shows `Scan` (selected endpoints only — alerts when none are selected), `Add Asset`, and a `More` menu; secondary filters and bulk fields live behind expandable toggles; the device drawer uses 5 tabs (`Overview`, `Hardware & Drivers`, `Software` with `Install MSI` inside, `Installed Patches`, `Updates`).
  - **Patches** consolidates tabs cleanly (`Missing & Priority`, `Compliance & Catalog`, `Installed Patches`, `Storage & Sources`) with segmented switchers inside; repository path shows only on `Storage & Sources`, and policy checkboxes hide under `Advanced repository options`.
  - **Deployments** collapses the Deployment Readiness Check behind a toggle; **Settings → Policy & Safety** hides numeric thresholds, automation schedules, and SLA targets behind `Advanced policy, automation & SLA thresholds`; **Credentials** uses a compact summary strip and a `View Supported Protocols` toggle; **LiveActivityStrip** hides raw shell commands behind `Show technical log`.
- **Plain-English UX & Quick Actions:** Keep labels jargon-free (technical IDs like `CISA KEV` / `SLA` live in tooltips), include clickable action buttons in empty states, hide zero-count secondary Overview queue tabs automatically (while keeping the active tab visible), provide `Ctrl+K` / `Cmd+K` global search (`src/components/modals/GlobalSearchModal.tsx`), one-click **Run Threat Check** and **By Update / By Device** toggle on Overview, plain-English pre-action summaries (`Before you continue` / `Summary before queuing`) plus **Retry failed only** on failed/partial deployments, friendly error hints via `shared/errorHints.ts`, and highlight **Domain User / Password (Recommended for Windows)** as the default new credential (tucking the other 7 protocols under `More connection types (7)`).
- **Privacy & Zero Telemetry:** Do not add analytics, tracking, or outbound data sharing. External calls must remain pull-only (threat feeds, allowlisted Microsoft/vendor patch downloads) or explicitly admin-configured (alert webhooks, SSO).

## 3. Quality & Verification Before Finishing
- **MANDATORY:** Update `LAST_CODE_UPDATED_ISO` in `shared/buildInfo.ts` to the current UTC ISO timestamp (`date -u '+%Y-%m-%dT%H:%M:%SZ'`) after every code change so the Startup Setup Wizard always shows when the codebase was last updated.
- Keep code clean, confined, modular, TypeScript-strict (`npm run lint` with `strict: true`, `noUnusedLocals`, `noUnusedParameters`), zero circular imports, zero `as any` / `@ts-ignore`, zero duplicated helpers, and passing all tests (`npm test`).
- Never expose internal error stacks, secrets, or `window.alert` / `window.open` dialogs in the UI.
- Keep `NODE_ENV=production` authentication, explicit production secret enforcement (`PATCHPILOT_SESSION_SECRET`, `PATCHPILOT_CONNECTOR_SECRET`, `PATCHPILOT_VAULT_KEY`, or single-node `PATCHPILOT_ALLOW_DISK_KEYS=true`), multi-approver governance gates, scoped upload limits (`40mb` patch stage, `150mb` JSON / `100 MB` MSI cap, max 2 concurrent uploads), `64`-worker CIDR/AD scan ceiling, API rate limiter (`300 req/min`), and threat-feed `Retry-After` backoff intact.

## 4. Code Sequence & Quick File Map (Read Before Searching)
Always follow the layered code sequence (`shared/` → `server/` → `src/` → `tests/`). Jump directly to the file below instead of scanning the codebase:

### 4.1 `shared/` — Cross-Tier Domain Contracts & Pure Helpers
- `shared/buildInfo.ts` — Centralized `APP_VERSION` (`v1.0.0`) & **mandatory** `LAST_CODE_UPDATED` build stamp shown on Setup Wizard
- `shared/types.ts` (barrel) → `shared/types/auth.ts`, `assets.ts`, `updates.ts`, `operations.ts` — Core entities & domain contracts
- `shared/updateSources.ts` (barrel) → `shared/updateSources/types.ts`, `catalog.ts`, `matching.ts` — Allowlisted Microsoft/threat-feed endpoints & strict host matchers
- `shared/compliance.ts` — Pure compliance percentages & check-in freshness checks
- `shared/risk.ts` — Vulnerability risk scoring (KEV, ransomware, EPSS, blast radius, SLA countdowns)
- `shared/installSequence.ts` — Phased Windows install sequence & urgency modes (`All Missing`, `Urgent`, `Important`, `Risky Fix`)
- `shared/maintenance.ts` — Timezone-aware maintenance window & blackout date checks
- `shared/credentials.ts` — 8-protocol credential catalog, secret validation, rotation health, asset matching
- `shared/uninstall.ts` — Protected-package guards, Win/Linux uninstall commands, fleet patch/app aggregation
- `shared/patchImpact.ts` — Pre-deploy transfer, reboot wave, disk, prereq, backup/restore-point & duration estimator (`estimateDeploymentImpact`)
- `shared/hardwareLifecycle.ts` — Warranty, BIOS age, OS EoL & SMART disk health scoring (`assessAssetHardwareLifecycle`, `summarizeFleetHardwareLifecycle`)
- `shared/patchRepoUtils.ts` — Staged patch lookup and file-size formatting
- `shared/scanScopes.ts` — Selective endpoint scan scope definitions & labels (`all`, `reachability`, `hardware`, `software`, `pending_updates`, `compliance`)
- `shared/utils.ts` — Pure cross-tier IPv4 validation/conversion, CSV escaping, and safe error-message extraction
- `shared/errorHints.ts` — Plain-English error translator (`translateErrorMessage`, `formatFriendlyError`) for UI notifications, failed rollout targets, and credential tests
- `shared/workflowLimits.ts` — Shared workflow bounds, upload ceilings, and pagination/concurrency constants

### 4.2 `server/` — Core Services, Engine, Scanners & Route Handlers
All loose backend modules live inside domain folders; `server/*.ts` contains only thin domain barrels:
- **App Entry**: `server.ts`
- **Security (`server/security/`)**: `middleware.ts`, `vault.ts` (AES-256-GCM vault backed by SQLite `vault_entries`, atomic key rotation, separate keys), `sso.ts`
- **Storage (`server/storage.ts` barrel)**: `server/storage/store.ts`, `types.ts`, `sqliteSchema.ts` (incl. `vault_entries` & composite tenant indexes), `sqliteDb.ts`, `sqliteTenantCodec.ts`, `sqliteCollectionsCodec.ts` (barrel) → `server/storage/codecs/` (`types.ts`, `deploymentCodec.ts`, `discoveryCodec.ts`, `opsCodec.ts`, `patchCodec.ts`), `sqliteLegacyMigrate.ts`, `seed.ts`
- **Shared Services (`server/services/`)**: `activityTracker.ts`, `backupService.ts` (thin barrel) → `server/services/backup/` (`backupConfig.ts`, `backupCrypto.ts`, `backupArchives.ts`, `backupOperations.ts`), `alerts.ts`, `exportExcel.ts`, `xlsxWriter.ts`, `agentScript.ts`, `wol.ts`
- **Engine (`server/engine.ts` barrel)**: `server/engine/context.ts`, `gates.ts`, `exclusions.ts`, `deployments.ts` (composer) → `server/engine/deployments/` (`types.ts`, `stateAndRetry.ts`), `retryTimers.ts`, `preInstallChecks.ts`, `rebootOrchestration.ts`, `rollback.ts` (composer) → `server/engine/rollback/` (`helpers.ts`, `recordRollback.ts`, `connectorResult.ts`), `connectorResults.ts`, `deploymentHelpers.ts`, `uninstalls.ts`, `uninstallHelpers.ts`, `uninstallExecution.ts`, `localUninstallExecutor.ts`, `reporting.ts`
- **Adapters & Threat Feeds**:
  - `server/adapters.ts` (barrel) → `server/adapters/types.ts`, `versions.ts`, `probes.ts`, `localHost.ts`, `networkProbe.ts`
  - `server/feeds.ts` (barrel) → `server/feeds/telemetry.ts`, `threatFeeds.ts`, `fixedVersions.ts`, `assessor.ts`
- **Patch Repository & Windows Downloads (`server/patchRepo.ts` barrel)**: `server/patchRepo/paths.ts` (incl. shared `assertNotProtectedSystemPath`), `manifest.ts`, `collector.ts`, `windowsDownloader.ts`
- **Discovery & Remote Scanning**:
  - `server/domainScan.ts` (barrel) → `server/domainScan/ipv4.ts`, `adParser.ts`, `adLdap.ts`, `scanner.ts`, `scheduler.ts`, `groupRules.ts`
  - `server/remoteScan.ts` (barrel) → `server/remoteScan/context.ts`, `networkProbes.ts`, `snmpProbe.ts`, `windowsInventory.ts`, `windowsDeploy.ts`, `windowsUninstall.ts`, `windowsPending.ts`
  - `server/inventory/` (`index.ts`, `helpers.ts`, `localHost.ts`, `windows.ts`, `windowsScripts.ts`, `posix.ts`, `batchScan.ts`)
- **HTTP Routes (`server/routes/`)**:
  - Shared route helpers: `server/routes/actionHelpers.ts`
  - `server/routes/assets.ts` (composer) → `server/routes/assets/helpers.ts`, `scanRoutes.ts`, `domainDiscoveryRoutes.ts`, `domainImportRoutes.ts`, `crudRoutes.ts`, `groupRoutes.ts`, `installRoutes.ts`
  - `server/routes/admin.ts` (composer) → `server/routes/admin/reportExport.ts`, `settingsHelpers.ts` (incl. `diffGovernanceSettings`), `userRoutes.ts`
  - `server/routes/credentials.ts` (composer) → `server/routes/credentials/helpers.ts`, `actionRoutes.ts`
  - `server/routes/deployments.ts` (composer) → `server/routes/deployments/preflightRoutes.ts`, `windowRoutes.ts`, `lifecycleRoutes.ts`, `actionRoutes.ts`
  - `server/routes/auth.ts`, `backups.ts`, `tenant.ts`, `workspace.ts`, `updates.ts`, `updateSources.ts`, `patchRepo.ts`, `uninstalls.ts`, `connector.ts`

### 4.3 `src/` — Frontend Client, Utilities & Modular Domain Folders
- **API, Types, Theme, Hooks & Utils**: `src/api.ts`, `src/types/nav.ts`, `src/theme/themeConfig.ts`, `src/theme/conceptThemes.ts`, `src/theme/themeTypes.ts`, `src/theme/ThemeContext.tsx`, `src/index.css` (Tailwind v4 + semantic surface/design-style tokens), `src/hooks/useDialogA11y.ts`, `src/hooks/usePatchDownloadProgress.ts`, `src/utils/activityProgress.ts`, `src/utils/activityStore.ts`, `src/utils/appActions.ts`, `src/utils/download.ts`, `src/utils/dashboardAnalytics.ts` (`dashboardAnalyticsHelpers.ts`), `src/utils/dashboardNetworkOps.ts`, `src/utils/assetManagement.ts`, `src/utils/assetGrouping.ts`
- **App Shell & Modals**:
  - `src/App.tsx` (orchestrator)
  - `src/components/layout/`: `ConsoleSidebar.tsx`, `ConsoleHeader.tsx`, `ThemeQuickSwitcher.tsx`, `FloatingDock.tsx`
  - `src/components/layouts/`: `ActionDeckLayout.tsx`, `BentoHubLayout.tsx`, `FleetMapLayout.tsx`, `SplitInspectorLayout.tsx`, `SwissEditorialLayout.tsx`, `LayoutVisuals.tsx`, `layoutMetrics.ts`
  - `src/components/modals/`: `AlertsDrawer.tsx`, `ConfirmDownloadModal.tsx`, `ExcludeAssetModal.tsx`, `GlobalSearchModal.tsx`
  - `src/components/auth/`: `AuthGate.tsx`
  - `src/components/ui/`: `StatusBadge.tsx`, `ErrorBoundary.tsx`, `DashboardCharts.tsx`, `ModalShell.tsx`, `SectionTabs.tsx`
- **Domain Component Modules (`src/components/<domain>/`)**:
  - `src/components/dashboard/`: `DashboardView.tsx`, `DashboardCommandHeader.tsx`, `DashboardKpiStrip.tsx`, `DashboardAnalyticsBand.tsx`, `DashboardRemediationBand.tsx`, `DashboardPostureMatrix.tsx`, `MissingUpdatesBanner.tsx`, `LiveActivityStrip.tsx`, `NocWallboardView.tsx`
  - `src/components/assets/`: `AssetsView.tsx`, `AssetsTable.tsx`, `HardwareLifecycleTab.tsx`, `RegisterAssetModal.tsx`, `ImportCsvModal.tsx`, `ManageGroupsModal.tsx`, `AssetAutoGroupModal.tsx`, `AssetBulkBar.tsx`, `ScanOptionsModal.tsx`, `SoftwareCatalogTab.tsx`, `InstalledPatchesTab.tsx`
  - `src/components/updates/`: `UpdatesView.tsx`, `AdvisoryCatalogTab.tsx`, `PatchStorageTab.tsx`, `PatchStorageTables.tsx`, `StagePatchModal.tsx`, `ImportUpdateModal.tsx`, `InstallSequenceTab.tsx`, `RiskPriorityTab.tsx`, `RiskPriorityList.tsx`, `PatchDownloadProgressBar.tsx`, `UpdateSourcesTab.tsx`, `CustomUpdateSourceModal.tsx`, `ComplianceView.tsx`
  - `src/components/drawers/`: `AssetDetailDrawer.tsx`, `AssetDrawerTabsContent.tsx`, `AssetInstallMsiTab.tsx`, `UpdateDetailDrawer.tsx`, `DeploymentDetailDrawer.tsx`, `AssetDetailTabs.tsx`, `AssetHardwareTab.tsx`, `AssetDriversTab.tsx`, `AssetMetadataEditor.tsx`, `AssetInstalledPatchesTab.tsx`
  - `src/components/domain/`: `DomainScanView.tsx`, `useDomainScanController.ts`, `DomainScanConfigPanel.tsx`, `domainScanUtils.ts`, `DomainScanResultsTable.tsx`
  - `src/components/credentials/`: `CredentialsView.tsx`, `ActionCredentialModal.tsx`, `CredentialsVaultTable.tsx`, `ProtocolsMatrixTable.tsx`, `CredentialFormDrawer.tsx`, `CredentialActionModals.tsx`
  - `src/components/deployments/`: `DeploymentsView.tsx`, `DeploymentReadinessPanel.tsx`, `DeploymentsJobsTable.tsx`, `ScheduleDeploymentModal.tsx`
  - `src/components/reports/`: `ReportsView.tsx`, `AuditLogView.tsx`, `reportUtils.ts`, `ReportsFilterPanel.tsx`, `ReportsTables.tsx`
  - `src/components/settings/`: `SettingsView.tsx`, `AppearanceTab.tsx`, `BackupRestoreTab.tsx`, `RestoreBackupModal.tsx`, `ConnectorsView.tsx`, `GovernancePolicyTab.tsx`, `AlertingTab.tsx`, `SettingsSafetyModals.tsx`
  - `src/components/wizard/`: `SetupWizardModal.tsx`, `wizardStepsMeta.ts`, `WizardCredentialsStep.tsx`, `WizardDiscoverStep.tsx`, `WizardScanProgressCard.tsx`, `wizardDiscoverUtils.ts`
  - `src/components/guide/`: `TutorialView.tsx`, `tutorialData.ts`, `WorkflowFlowchartDiagram.tsx`

### 4.4 `tests/` — Modular Unit & Integration Suites (`npm test`)
- Shared fixture helper (do **not** name `*.test.ts`): `tests/testFixtures.ts`
- Test suites (10 files / 10 suites / 75 tests): `tests/assets_and_discovery.test.ts`, `tests/audit_regressions.test.ts`, `tests/compliance_and_risk.test.ts`, `tests/credentials_and_sources.test.ts`, `tests/deployments_and_approvals.test.ts`, `tests/extended_coverage.test.ts`, `tests/patch_repo_and_windows_downloads.test.ts`, `tests/security_and_api.test.ts`, `tests/storage_and_backups.test.ts`, `tests/uninstall_and_rollback.test.ts`
