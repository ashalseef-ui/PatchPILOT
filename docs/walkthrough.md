# Security Summary

**Reviewed Files**: 285
**Issues Resolved**: 10 (plus 2 external production prerequisites marked Needs Follow-Up)

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Metadata SSRF across Asset, Credential & Backup Probes | `server/routes/credentials/actionRoutes.ts` | 191 | `POST /api/credentials/:id/test` skipped host checks on `body.assetId`; `POST /api/assets` and `import-csv` accepted cloud metadata hosts; `NetworkProbeAdapter.captureBackup()` fetched `http://${host}/` with redirects enabled. | High | Fixed | Extracted `isMetadataTargetHost()` and `isDisallowedProbeHost()` in `server/routes/credentials/helpers.ts`, enforced both on `assetId` probes and asset ingestion (`server/routes/assets/crudRoutes.ts`), and blocked unsafe targets with `redirect: 'error'` in `server/adapters/networkProbe.ts`. |
| IPv6 SSRF Parser Bypass in OIDC & Remote Probes | `server/security/sso.ts` | 20 | Prefix-only IPv6 filters missed `::ffff:7f00:1`, `::169.254.169.254`, `::`, `100::/64`, and `2001:db8::/32`, discovered OIDC endpoints lacked HTTPS/host syntax checks, and `server/remote-scan/context.ts` split bare IPv6 hosts on the first colon. | High | Fixed | Replaced prefix matching with full RFC 4291 hextet parsing (`parseIpv6ToWords`), added `assertSafeOidcEndpointSyntax` on discovered OIDC URLs, and fixed bracket/colon handling in `server/remote-scan/context.ts`. |
| Connector Plaintext HTTP to Remote Control Planes | `connector/onprem-connector.ts` | 50 | The on-prem connector accepted unencrypted `http://` URLs targeting non-loopback control planes without opt-in. | High | Fixed | Added `assertSafeControlPlaneUrl()` refusing non-loopback `http://` unless `--allow-insecure-http=true` or `PATCHPILOT_ALLOW_INSECURE_HTTP=true` is explicitly configured. |
| Prototype Pollution in Saved Workspace Filters | `server/routes/workspace.ts` | 163 | `POST /api/saved-filters` and `PATCH /api/saved-filters/:id` stored arbitrary keys inside `criteria` without filtering dangerous prototype properties or bounding key counts. | High | Fixed | Added `sanitizeSavedFilterCriteria()` dropping `__proto__`, `constructor`, and `prototype`, requiring string values, capping entries at 25, and defining safe properties via `Object.defineProperty`. |
| Quarantine Deletion Broken Route & Shadowing | `server/routes/patchRepo.ts` | 626 | `src/api.ts` called `DELETE /api/quarantine/:id` instead of `/api/patch-repo/quarantine/:id`, and the router mounted `DELETE /quarantine/:id` below parameterized `DELETE /:id`. | Medium | Fixed | Updated `deleteQuarantinedPatch()` in `src/api.ts` to call `/api/patch-repo/quarantine/:id` and moved `router.delete('/quarantine/:id', ...)` ahead of `router.delete('/:id', ...)`. |
| Password Spray Gap & Unbounded Rate-Limiter Maps | `server/routes/auth.ts` | 235 | Login throttling keyed only on `(ip, email)` so an attacker could spray one password across accounts from a single IP, while `loginAttempts` (`server/security/middleware.ts`) and `apiHits` (`server.ts`) maps had no cap. | Medium | Fixed | Added a per-IP login spray limit (`login-ip:${clientIp}`, 50/15m) and FIFO eviction caps (`MAX_RATE_LIMIT_ENTRIES = 5000`, `MAX_API_RATE_LIMIT_ENTRIES = 5000`). |
| Update Import Enum & Numeric Bounds | `server/routes/updates.ts` | 192 | `POST /api/updates/import` accepted arbitrary `updateType` / `severity` strings and unbounded or negative `cvssScore` / `downloadSizeMb` numbers. | Medium | Fixed | Added `VALID_UPDATE_TYPES` and `VALID_SEVERITIES` whitelist checks alongside finite numeric validation (`0 <= cvssScore <= 10`, `downloadSizeMb >= 0`). |
| Unhandled `URIError` in Resumable Downloads | `server/patch-repo/resumableDownload.ts` | 79 | `resolveValidatedFilename()` invoked `decodeURIComponent()` without error handling, allowing malformed `%ZZ` sequences in upstream headers/URLs to crash the request handler. | Medium | Fixed | Wrapped `decodeURIComponent()` in `try/catch`, falling back cleanly to the raw sanitized filename when malformed encoding appears. |
| Windows Service Wrapper Quote, Port & Fallback Gaps | `scripts/windows-service.ps1` | 141 | Quoted `.env` secrets failed length validation, custom `-ServiceName` wasn't passed into the compiled C# service, `.env` `PORT` was ignored, and the Scheduled Task fallback omitted `NODE_ENV=production` and `PATCHPILOT_ALLOW_DISK_KEYS=true`. | Medium | Fixed | Added `UnquoteEnvValue()`, passed `-ServiceName` to `ControlPlaneService`, honored `.env` `PORT` when `-Port` isn't overridden, and generated `dist-service\start-task.cmd` with required production environment vars. |
| Strict TypeScript Unused Symbols Blocking Builds | `server/logging-audit/auditMiddleware.ts` | 1 | Unused imports (`NextFunction`, `Response`, `appendAudit`) and unused `onProtocolChange` props broke `tsc --noEmit --noUnusedLocals --noUnusedParameters`. | Low | Fixed | Removed unused imports in `auditMiddleware.ts` and `workspace.ts` and removed the dead `onProtocolChange` prop from `CredentialFormDrawer.tsx` and `CredentialsView.tsx`. |
| Reverse-Proxy HTTPS Termination & Proxy Trust | `server.ts` | 1 | Node serves plain HTTP on TCP 3000; remote admin browsers require HTTPS transport and strict proxy IP forwarding headers. | High | Needs Follow-Up | Terminate TLS in IIS ARR, Caddy, or Nginx on the server host, block off-box HTTP 3000, and configure `PATCHPILOT_TRUST_PROXY=1`. |
| Production Environment Secrets & WinRM HTTPS Certificates | `.env.example` | 1 | Single-node service setups can opt into disk keys (`PATCHPILOT_ALLOW_DISK_KEYS=true`), whereas hardened multi-admin servers should pin external secrets and trusted WinRM certs. | Medium | Needs Follow-Up | Provision 32+ character random `PATCHPILOT_SESSION_SECRET`, `PATCHPILOT_CONNECTOR_SECRET`, and `PATCHPILOT_VAULT_KEY` env vars and deploy trusted WinRM HTTPS (`5986`) certificates on managed Windows hosts. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| Production Authentication Gate | `server/security/middleware.ts` | `isAuthBypassed()` returns `false` unconditionally when `NODE_ENV === 'production'`, enforcing signed session tokens (`jti` + `tokenVersion`), `scrypt` password hashes, and timing-safe checks. |
| Encrypted Credential Vault & Rotation | `server/security/vault.ts` | Encrypts device credentials at rest with AES-256-GCM + tenant AAD inside SQLite `vault_entries`, keeps key material in env vars or `0600` `.patchpilot-keys.json`, and supports atomic key rotation (`POST /api/admin/vault/rotate-key`). |
| Strict Path & Upload Confinement | `server/patch-repo/paths.ts` | Confines staged patches and `.part` downloads to each workspace directory using `path.resolve` + Windows drive/system path guards, and checks `.msi` uploads into `os.tmpdir()` at `0600`. |
| Dependency & Packaging Hygiene | `package.json`, `bun.lock` | `bun audit` (2026-12-26) reports 0 vulnerabilities across 222 installed packages; spreadsheet exports use a built-in zero-dependency OOXML generator (`server/services/xlsxWriter.ts`). |
| Dual-Control & Destructive Action Gates | `server/engine/gates.ts`, `server/routes/admin/` | Critical Production rollouts require two independent approvals, outside-window overrides demand justification, and `POST /api/admin/clear-all` enforces a single-use backup/export receipt. |
| Crash Failsafes & WAL-Safe Auto-Snapshots | `server/engine/crashRecovery.ts`, `server/storage/sqlite/db.ts` | Checkpoints SQLite per target/download, reconciles stale `Running` jobs safely on startup, resumes `Range` downloads with full SHA-256 verification, and snapshots SQLite before destructive batch runs. |

## PoC Verification

### Metadata SSRF Across Asset, Credential & Backup Probes

#### Summary
| Field | Value |
|---|---|
| Issue Type | Server-Side Request Forgery to Cloud Metadata Endpoints |
| Impact | High |
| Affected File | `server/routes/credentials/actionRoutes.ts:191`, `server/adapters/networkProbe.ts:106`, `server/routes/assets/crudRoutes.ts:130` |
| Test Scenario | `POST /api/assets` with `hostname: '169.254.169.254'`; `POST /api/assets/import-csv` with `ipAddresses: 'fd00:ec2::254'`; `POST /api/credentials/:id/test` targeting an `assetId` mapped to `169.254.169.254`; direct `NetworkProbeAdapter.captureBackup()` targeting `http://169.254.169.254/` |

#### How It Was Fixed
Added `isMetadataTargetHost()` and `isDisallowedProbeHost()` in `server/routes/credentials/helpers.ts`, enforced both across credential `assetId` probes and asset registration/CSV ingestion, and guarded `NetworkProbeAdapter.captureBackup()` with `isSafeRemoteHost()` plus `redirect: 'error'`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Test payloads enter `POST /api/assets`, `POST /api/assets/import-csv`, `POST /api/credentials/:id/test`, or `NetworkProbeAdapter.captureBackup()`. | Input enters handler |
| 2 | Reaches `isMetadataTargetHost` / `isDisallowedProbeHost` (`server/routes/credentials/helpers.ts:124-150`) or `isSafeRemoteHost` (`server/adapters/networkProbe.ts:106`). | Metadata / link-local IP rejected before any storage write or TCP/HTTP socket |
| 3 | HTTP routes return `400`; adapter returns explicit blocked error (`tests/security-and-api.test.ts` test #23). | **Handled Safely** |

#### Conclusion
**Fix Verified** - Cloud metadata hosts (`169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`, `metadata*`) cannot be enrolled as probe IPs or contacted from credential tests or network backup probes.

---

### IPv6 SSRF Parser Bypass in OIDC & Remote Probes

#### Summary
| Field | Value |
|---|---|
| Issue Type | SSRF Filter Bypass via Alternate IPv6 Formats |
| Impact | High |
| Affected File | `server/security/sso.ts:20`, `server/remote-scan/context.ts:44` |
| Test Scenario | `assertSafeExternalHttpsUrl('https://[::ffff:7f00:1]/')`, `assertSafeExternalHttpsUrl('https://[::169.254.169.254]/latest')`, `assertSafeExternalHttpsUrl('https://[100::1]/')`, and `isSafeRemoteHost('fd00:ec2::254')` |

#### How It Was Fixed
Implemented full 8-word RFC 4291 parsing (`parseIpv6ToWords` and `wordsToIpv4`) to classify compressed, IPv4-compatible, IPv4-mapped hex/dotted, unspecified, discard, NAT64, Teredo, documentation, 6to4, ULA, and link-local ranges, added `assertSafeOidcEndpointSyntax`, and stopped `extractRemoteHost` from truncating bare IPv6 strings at the first `:`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Alternate IPv6 URLs arrive at `assertSafeExternalHttpsUrl` (`server/security/sso.ts`) or `isSafeRemoteHost` (`server/remote-scan/context.ts:44`). | Host string extracted intact |
| 2 | `parseIpv6ToWords` expands `::` compression and mixed IPv4 tails into eight 16-bit words (`server/security/sso.ts:20-88`). | Mapped/reserved CIDR ranges detected |
| 3 | Validation throws blocked internal/metadata error before DNS resolution or HTTP fetch (`tests/security-and-api.test.ts` test #23). | **Handled Safely** |

#### Conclusion
**Fix Verified** - Hex-mapped, zero-compressed, and bare IPv6 internal/metadata literals are accurately parsed and rejected before outbound connections occur.

---

### Connector Plaintext HTTP Control-Plane Rejection

#### Summary
| Field | Value |
|---|---|
| Issue Type | Cleartext Sensitive Token & Job Payload Exposure |
| Impact | High |
| Affected File | `connector/onprem-connector.ts:50` |
| Test Scenario | Invoked `npx tsx connector/onprem-connector.ts --url=http://10.0.0.5:3000` without `--allow-insecure-http=true` |

#### How It Was Fixed
Added `assertSafeControlPlaneUrl()` at startup in `connector/onprem-connector.ts` rejecting non-loopback `http://` URLs unless explicitly overridden for lab debugging.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | CLI reads `--url=http://10.0.0.5:3000` into `CONTROL_PLANE_URL`. | URL parsed at boot |
| 2 | `assertSafeControlPlaneUrl(CONTROL_PLANE_URL)` inspects protocol and hostname (`connector/onprem-connector.ts:50-69`). | Non-loopback `http:` triggers immediate fail-closed error |
| 3 | Process exits before sending `PATCHPILOT_CONNECTOR_SECRET` over plaintext TCP. | **Handled Safely** |

#### Conclusion
**Fix Verified** - Non-loopback plaintext connector communication is blocked by default unless explicitly opted in.

---

### Prototype Pollution in Saved Workspace Filters

#### Summary
| Field | Value |
|---|---|
| Issue Type | Prototype Pollution via Unfiltered JSON Object Keys |
| Impact | High |
| Affected File | `server/routes/workspace.ts:163` |
| Test Scenario | `POST /api/saved-filters` with JSON body `{"name":"Inject","view":"assets","criteria":{"__proto__":{"polluted":"yes"},"constructor":"bad","env":"Prod"}}` |

#### How It Was Fixed
Added `sanitizeSavedFilterCriteria()` (`server/routes/workspace.ts:163-179`) rejecting unsafe prototype keys (`__proto__`, `constructor`, `prototype`), coercing only plain string entries (max 25 keys), and populating a fresh null-prototype-safe object via `Object.defineProperty`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Request with `__proto__` and `constructor` keys enters `POST /api/saved-filters`. | Payload reaches route handler |
| 2 | `sanitizeSavedFilterCriteria(criteria)` filters disallowed keys and non-string values (`server/routes/workspace.ts:201`). | Dangerous keys stripped; `env: 'Prod'` retained |
| 3 | Response returns `201` with clean `criteria: { env: 'Prod' }` and `({}).polluted === undefined` (`tests/security-and-api.test.ts` test #23). | **Handled Safely** |

#### Conclusion
**Fix Verified** - Saved workspace filters ignore prototype-polluting keys and cannot poison `Object.prototype`.

---

### Quarantine Deletion Route & Ordering Fix

#### Summary
| Field | Value |
|---|---|
| Issue Type | Broken Authorization/Action Route & Express Parameter Shadowing |
| Impact | Medium |
| Affected File | `server/routes/patchRepo.ts:626`, `src/api.ts:459` |
| Test Scenario | Admin clicks delete on a quarantined patch (`DELETE /api/patch-repo/quarantine/:id`) |

#### How It Was Fixed
Aligned `deleteQuarantinedPatch()` in `src/api.ts:459` to `/api/patch-repo/quarantine/:id` and registered `router.delete('/quarantine/:id', ...)` before `router.delete('/:id', ...)` in `server/routes/patchRepo.ts:626`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Client sends `DELETE /api/patch-repo/quarantine/<id>`. | Request matches explicit `/quarantine/:id` handler |
| 2 | Route verifies admin permission and confines removal to workspace quarantine storage (`server/routes/patchRepo.ts:626`). | Removes file & record cleanly instead of hitting `/:id` 404 |
| 3 | Returns HTTP `200` with `{ ok: true }` (`tests/security-and-api.test.ts` test #23). | **Handled Safely** |

#### Conclusion
**Fix Verified** - Quarantine deletions route directly to the dedicated quarantine cleanup endpoint without 404 shadowing.

---

### Per-IP Login Spray Limiting & Bounded Rate-Limiter Caches

#### Summary
| Field | Value |
|---|---|
| Issue Type | Credential Stuffing / Password Spray & Memory Growth |
| Impact | Medium |
| Affected File | `server/routes/auth.ts:235`, `server/security/middleware.ts:91`, `server.ts:69` |
| Test Scenario | Sending 51 failed `POST /api/auth/login` attempts with distinct email addresses from one IP address within 15 minutes |

#### How It Was Fixed
Added a per-IP rate bucket (`login-ip:${clientIp}`, max 50 attempts per 15 minutes) in `server/routes/auth.ts:235` alongside bounded FIFO eviction (`5000` max keys) on `loginAttempts` and `apiHits`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Requests `1..51` arrive at `POST /api/auth/login` with rotating `email` values from the same IP. | Requests enter login handler |
| 2 | `checkAuthRateLimit('login-ip:' + clientIp, 50, 900000)` counts across all target emails (`server/routes/auth.ts:235`). | Attempt 51 exceeds IP threshold |
| 3 | Returns HTTP `429` throttling the spray attack (`tests/security-and-api.test.ts` test #23). | **Handled Safely** |

#### Conclusion
**Fix Verified** - Rotating target emails no longer bypasses login throttling, and rate-limiter memory maps stay bounded.

---

### Update Import Enum & Numeric Validation

#### Summary
| Field | Value |
|---|---|
| Issue Type | Missing Schema Enum & Numeric Bounds Validation |
| Impact | Medium |
| Affected File | `server/routes/updates.ts:192` |
| Test Scenario | `POST /api/updates/import` submitting `updateType: 'BogusType'`, `severity: 'Apocalyptic'`, or negative `downloadSizeMb: -5` |

#### How It Was Fixed
Enforced `VALID_UPDATE_TYPES`, `VALID_SEVERITIES`, finite CVSS bounds (`0–10`), and non-negative finite `downloadSizeMb` checks in `server/routes/updates.ts:192`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Unvalidated metadata payload enters `POST /api/updates/import`. | Request parsed by route |
| 2 | Guard checks `VALID_UPDATE_TYPES.includes(...)` and numeric bounds (`server/routes/updates.ts:192`). | Rejects invalid enum or negative size |
| 3 | Returns HTTP `400` without inserting corrupt catalog rows (`tests/security-and-api.test.ts` test #23). | **Handled Safely** |

#### Conclusion
**Fix Verified** - Imported update records must match supported update types, severities, and valid numeric ranges.

---

### Unhandled `URIError` Guard in Resumable Patch Downloads

#### Summary
| Field | Value |
|---|---|
| Issue Type | Unhandled Exception on Malformed Upstream Filenames |
| Impact | Medium |
| Affected File | `server/patch-repo/resumableDownload.ts:79` |
| Test Scenario | Calling filename resolution with malformed percent-encoding (`patch%ZZfile.msu`) |

#### How It Was Fixed
Wrapped `decodeURIComponent()` in a `try/catch` inside `resolveValidatedFilename()` (`server/patch-repo/resumableDownload.ts:79`) so malformed encodings fall back safely before basename sanitization.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Raw filename containing `%ZZ` enters `resolveValidatedFilename`. | Attempts percent-decoding |
| 2 | `try/catch` catches `URIError` and retains raw string for `sanitizePatchFilename`. | Path separators/special characters sanitized |
| 3 | Returns clean safe filename without crashing download worker. | **Handled Safely** |

#### Conclusion
**Fix Verified** - Malformed percent-encoded upstream filenames cannot throw unhandled `URIError` exceptions during downloads.

---

### Windows Service Script Quotes, Port & Fallback Hardening

#### Summary
| Field | Value |
|---|---|
| Issue Type | Production Service Boot & Config Parsing Defect |
| Impact | Medium |
| Affected File | `scripts/windows-service.ps1:141` |
| Test Scenario | Provisioning `SeefPatchPulse` with quoted `.env` secrets (`"secret..."`), custom `-ServiceName`, custom `.env` `PORT`, or Scheduled Task fallback |

#### How It Was Fixed
Added `UnquoteEnvValue()`, passed `-ServiceName` to compiled `ControlPlaneService`, respected `.env` `PORT` unless `-Port` was explicitly passed, and emitted `dist-service\start-task.cmd` setting `NODE_ENV=production`, `PORT`, and `PATCHPILOT_ALLOW_DISK_KEYS=true`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Service binary reads `.env` at startup or registers Scheduled Task fallback. | Env lines loaded |
| 2 | `UnquoteEnvValue()` strips matching single/double quotes (`scripts/windows-service.ps1:141`). | Secret length checks validate unquoted length accurately |
| 3 | Service binds the configured `PORT` with production auth active. | **Handled Safely** |

#### Conclusion
**Fix Verified** - Windows Service installs parse quoted secrets and custom ports reliably across both `sc.exe` and Scheduled Task modes.

---

### Strict TypeScript Unused Symbol Cleanup

#### Summary
| Field | Value |
|---|---|
| Issue Type | Strict Compiler Build Failure |
| Impact | Low |
| Affected File | `server/logging-audit/auditMiddleware.ts:1`, `server/routes/workspace.ts:1`, `src/components/credentials/CredentialFormDrawer.tsx:1` |
| Test Scenario | Executing `npx tsc --noEmit --noUnusedLocals --noUnusedParameters` |

#### How It Was Fixed
Removed unused `NextFunction`, `Response`, and `appendAudit` imports and stripped the dead `onProtocolChange` prop from `CredentialFormDrawer.tsx` and `CredentialsView.tsx`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Strict TypeScript compiler scans all server and client files. | Checks unused locals/parameters |
| 2 | All files match active symbol usage across strict tsconfig rules. | Zero compiler warnings/errors |
| 3 | `tsc --noEmit --noUnusedLocals --noUnusedParameters` exits `0`. | **Handled Safely** |

#### Conclusion
**Fix Verified** - Full repository passes strict TypeScript type-checking cleanly.

---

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
   - **Zero Dead Files & Clean Dependencies**: All runtime dependencies in `package.json` are actively imported and zero orphaned source files remain.

## Prior Pre-Production Hardening History (2026-12-24 – 2026-12-25)
- **Previous Audit Resolving Reporting, Error Masking, Vault & Backup Archive Guards:** Fixed `POST /api/reports/export-csv` `500` crash, production `5xx` error masking, credential binding overwrites, recursive patch repo resets, governance threshold bounds, MSI args/host honesty checks, SNMPv3 control-char sanitization, AD PowerShell curly-quote escaping, circular engine imports (`retryTimers.ts`), backup `scrypt`/symlink/rate-limit hardening, and Windows drive-root guards (`76/76` → `160/160` tests pre-consolidation, consolidated cleanly into domain suites).

# Latest Hardening, Theme System & Verification Update (2026-12-24)

## Enhancements Completed
| Area | Change |
| --- | --- |
| **Theme & Layout System** (`src/theme/`, `src/index.css`, `src/components/settings/AppearanceTab.tsx`, `src/components/layout/ThemeQuickSwitcher.tsx`, `FloatingDock.tsx`) | Added built-in presets, layout shells, accent options, density/radius tokens, dark-mode surface mapping with zero `!important`, and `seefscan-*` preference persistence (migrating legacy `netwatch-*` keys automatically). |
| **Dependency Cleanup** (`package.json`, `bun.lock`) | Moved `@tailwindcss/vite`, `@vitejs/plugin-react`, and `vite` from `dependencies` to `devDependencies` and synced `bun.lock`. |
| **Upload & Scan Guardrails** (`server.ts`, `server/routes/assets/installRoutes.ts`, `server/domainScan/scanner.ts`, `src/components/domain/`) | Replaced the global `300mb` parser with route-scoped parsers (`40mb` patch stage, `150mb` JSON / `100 MB` MSI cap), added `guardUpload` (max `2` concurrent large uploads, returning `429` + `Retry-After: 10`), and lowered CIDR/AD scan max concurrency from `256` to `64` workers. |
| **HTTP Security Headers & Rate Limiting** (`server.ts`) | Disabled `x-powered-by`, added iframe-safe headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, conditional HTTPS HSTS — omitting `X-Frame-Options` for embedded previews), and added a `300 req/min` per-IP `/api` rate limiter (skipping `/connector/heartbeat`). |
| **Windows Installer Hardening** (`install.bat`) | Fixed UAC auto-elevation quoting by passing `SCRIPT_DIR` and `SELF_FILE` via environment variables, and replaced the pinned Node.js URL with dynamic `SHASUMS256.txt` lookup (using CRLF/LF-safe `'\r?\n'` parsing) plus mandatory SHA-256 verification before silent install. |
| **Threat-Feed Backoff & Pacing** (`server/feeds/threatFeeds.ts`) | Added abortable `Retry-After` backoff (1 retry on HTTP `429`/`503`) for EPSS/NVD lookups plus gentle NVD inter-request pacing (`150ms` unauthenticated / `40ms` with `NVD_API_KEY`). |
| **Deployment Dry-Run Pre-Flight** (`server/routes/deployments.ts`) | Added non-mutating `{ dryRun: true }` support to `POST /api/deployments/:id/execute`, returning approval, maintenance window, readiness, staged artifact, and per-target plan without prompting for credentials or modifying devices. |
| **Selected-Only Scans & No Post-Import Auto-Scans** (`server/routes/assets/scanRoutes.ts`, `domainImportRoutes.ts`, `server/domainScan/scheduler.ts`, `src/components/assets/AssetsView.tsx`, `ScanOptionsModal.tsx`, `DashboardView.tsx`, `appActions.ts`) | Removed automatic post-import inventory scans (marking unreachable / failed-login status directly on import), and enforced explicit device selection on all `POST /api/assets/discover` and UI scan triggers (`NO_ASSETS_SELECTED` / `'No devices selected to scan...'`), converting Overview's check action into feed-only **Run Threat Check**. |

# Centralized SQLite Vault Migration (2026-12-25)

## Changes Completed
| Area | Change |
| --- | --- |
| **SQLite Schema & CRUD** (`server/storage/sqliteSchema.ts`, `server/storage/sqliteDb.ts`) | Added `vault_entries` table (`vault_key_id`, `tenant_id`, `encrypted_payload`, `iv`, `tag`, `key_version`, `updated_at`), `idx_vault_entries_tenant`, parameterized read/write/batch/delete helpers, and tenant-scoped cleanup in `deleteTenantFromSqlite`. |
| **Credential Vault Backend** (`server/security/vault.ts`) | Migrated encrypted secret storage from `data/vault-store.json` directly into SQLite `vault_entries` while keeping master encryption keys (`data/.patchpilot-keys.json` or env vars) separate. Added one-time legacy `vault-store.json` migration (`INSERT OR IGNORE`) with `.migrated.<timestamp>.bak` archiving (`0600`), corrupt-key guards covering SQLite-only vaults, atomic in-memory rollback on write/delete failure, `reloadVaultFromStorage()` for Backup & Restore flows, and `storageBackend: 'sqlite'` diagnostics. |

# Operational Safeguards, Lifecycle & NOC Wallboard Update (2026-12-25)

## Features Implemented
| Feature | Modules & Highlights |
| --- | --- |
| **Automated Post-Patch Reboot Orchestration** | Added `orchestratePostPatchReboots` (`server/engine/rebootOrchestration.ts`) and `POST /api/deployments/:id/reboot-orchestrate` (`server/routes/deployments/`) supporting `Staggered` batches, `Immediate`, and `VerifyOnly` flows via parameterized WinRM `shutdown.exe` or online connector `Reboot` jobs, respecting `Suppress` policies unless overridden, clearing `pendingUpdatesRebootPending`, and exposing wave/delay controls in `DeploymentDetailDrawer.tsx`. |
| **Pre-Patch Snapshot / Restore Point Check** | Extended `buildWindowsSafetyProbeScript()` & `runPreInstallSafetyCheck()` plus exported `createPrePatchRestorePoint()` (`server/engine/preInstallChecks.ts`) and `POST /api/assets/:id/restore-point` (`server/routes/assets/crudRoutes.ts`) to capture recent/new Windows System Restore checkpoints (`Checkpoint-Computer`) and optional 1-reboot BitLocker suspension (`Suspend-BitLocker`), configurable in `GovernancePolicyTab.tsx` and triggerable from `AssetHardwareTab.tsx`. |
| **Patch Impact & Reboot Estimator** | Added `estimateDeploymentImpact` (`shared/patchImpact.ts`) and surfaced pre-deploy fleet transfer bytes, reachable vs. offline targets, duration window, reboot coordination label, approval tier, and low-disk/prereq/backup/restore-point warnings inside `ScheduleDeploymentModal.tsx` and `UpdateDetailDrawer.tsx`. |
| **Hardware & Warranty Lifecycle Tracker** | Added `warrantyEndDate` / `purchaseDate` fields (`shared/types/assets.ts`), ISO `YYYY-MM-DD` route validation (`crudRoutes.ts`), pure health/age scoring (`shared/hardwareLifecycle.ts`), `Endpoints → Hardware & Warranty` dashboard + CSV export (`HardwareLifecycleTab.tsx`), and per-device cards/date editors (`AssetMetadataEditor.tsx`, `AssetHardwareTab.tsx`). |
| **Dark-Room / NOC Wallboard Mode** | Added full-screen high-contrast `#090d16` / `#0f172a` operations display (`src/components/dashboard/NocWallboardView.tsx`) launched from `Overview → NOC Wallboard` with live clock, configurable `30s`/`60s`/`Off` refresh countdown, Fullscreen toggle, `Esc` exit, KPI tiles, site compliance bars, rollout health, top critical/KEV gaps, and hardware/warranty alerts. |

# Reboot Approval & Confirmation Gate Update (2026-12-25)

## Changes Completed
| Area | Change |
| --- | --- |
| **Reboot Approval Governance** (`shared/types/operations.ts`, `server/routes/admin/settingsHelpers.ts`, `GovernancePolicyTab.tsx`) | Added `requireRebootApproval` policy toggle under **Settings → Policy & Safety** to mandate administrator confirmation before launching reboot-required restart waves. |
| **Reboot Gate & Frontend Prompt** (`server/routes/deployments/`, `src/utils/appActions.ts`) | Enforced reboot approval checks in `POST /api/deployments/:id/reboot-orchestrate` (returning HTTP `400` with `requiresRebootApproval: true` when pending), and added automatic confirmation prompting in frontend actions to authorize and retry with `approvedReboot: true`. |

# Architecture Hardening, Modularization & Scorecard Verification Update (2026-12-25)

## Changes Completed
| Area | Change |
| --- | --- |
| **Vault Key Hardening & Atomic Master-Key Rotation** (`server/security/vault.ts`, `server/routes/admin/`, `.env.example`) | Added `rotateVaultMasterKey()` and primary-workspace Administrator endpoint `POST /api/admin/vault/rotate-key` (`VAULT_MASTER_KEY_ROTATED` audit) with phase-1 decrypt validation, `0600` pre-rotation key backup, batch SQLite `vault_entries` re-encryption, and full rollback on failure (blocked when keys are env-pinned). Added `NODE_ENV=production` fail-fast check requiring `PATCHPILOT_SESSION_SECRET`, `PATCHPILOT_CONNECTOR_SECRET`, and `PATCHPILOT_VAULT_KEY` (`>= 32` chars) unless `PATCHPILOT_ALLOW_DISK_KEYS=true` is set, enforced `0600` permissions on `.patchpilot-keys.json`, and replaced verbose `console.log` calls with `console.info`. |
| **Oversized Route, Engine & Codec Modularization** (`server/routes/deployments/`, `server/storage/sqlite/codecs/`, `server/engine/rollback/`, `server/engine/deployments/`) | Split monolithic route, SQLite codec, rollback, and deployment modules cleanly behind domain barrels. |
| **SQLite Schema & Composite Indexes** (`server/storage/sqlite/schema.ts`) | Added composite tenant-scoped indexes (`idx_jobs_tenant_deployment`, `idx_jobs_tenant_state`, `idx_connectors_tenant_status`, `idx_exclusions_tenant_status`, `idx_domain_scan_jobs_tenant_status`, `idx_uninstall_jobs_tenant_status`). |
| **Windows Installer Upgrade** (`install.bat`) | Targeted **Node.js 26 LTS** (`latest-v26.x/SHASUMS256.txt`) with CRLF-safe SHA-256 verification before silent installation. |
| **Windows PowerShell & Legacy Server Audit** (`server/services/agentScript.ts`, `server/remote-scan/windowsDeploy.ts`, `server/remote-scan/windowsUninstall.ts`, `server/engine/localUninstallExecutor.ts`, `server/engine/preInstallChecks.ts`) | Fixed stripped registry backslashes in generated standalone agent `collectWindows()`, fixed `schtasks /TR` wrapper path quoting, wrapped WinRM `Start-Process @spArgs` in `try/catch` error handling, and added `pnputil.exe -i -a` plus `Get-WmiObject` / `Get-HotFix` fallbacks for legacy Windows Server 2008 R2 / 2012 hosts. |

# Crash Recovery, Service & Final Pre-Production Verification (2026-12-26)

## Failsafe Mechanisms Implemented
| Failsafe | Modules & Highlights |
| --- | --- |
| **1. Per-Target & Per-Download Checkpointing** | Added `checkpointDatabaseBestEffort()` (`server/engine/context.ts`) and per-target checkpoints across `runDeploymentExecution()` (`server/engine/deployments/`), `executeRollbackJob()` (`server/engine/rollback/`), `executeUninstallJob()` (`server/engine/uninstallExecution.ts`), and `collectRequiredPatchesToRepo()` (`server/patch-repo/collector.ts`, `server/routes/patchRepo.ts`). Preserves completed devices and downloaded installers in SQLite immediately rather than losing mid-batch progress on sudden crash. |
| **2. Automatic Startup Crash Reconciliation** | Added `reconcileInterruptedWorkOnStartup()` & `reconcileTenantInterruptedWork()` (`server/engine/crashRecovery.ts`, invoked during `createServer()` in `server.ts`) to inspect all tenants on boot: preserves `'Succeeded'` targets, transitions unfinished local/direct deployments, rollbacks, and uninstall jobs from stale `'Running'` to resumable `'Paused'` / `'Queued'` states, cancels interrupted domain scans cleanly, and leaves active remote connector jobs intact. |
| **3. Persistent Deferred Retry Re-Arming** | Added `rearmDeferredRetriesForTenant()` (`server/engine/crashRecovery.ts`) so persisted `Deferred` schedules (`deferredRetryScheduledAt`) are re-armed after restarts using vaulted credentials, while marking deployments that used expired one-time inline credentials (`requiresCredentialReentry`) as blocked for manual resume rather than retrying silently without secrets. |
| **4. Resumable Downloads & Orphan `.part` Cleanup** | Extracted `server/patch-repo/resumableDownload.ts` (`streamHttpsDownloadResumable`, `cleanupOrphanedPartFiles`) with deterministic `.download-<hash16>.part` + `.part.meta.json` sidecars, HTTP `Range` + `If-Range` resumption, bounded invalid partial retry fallback, clean `WriteStream` flushing on socket drops, full-file SHA-256 verification from byte 0 before final rename, startup purge (`maxAgeMs = 0`), and `15m` sweep during `scanLocalPatchRepository()`. |
| **5. Emergency WAL Checkpoint & Rotating Pre-Change Auto-Snapshots** | Added `createAutoSqliteSnapshot()` / `createAutoPreChangeSnapshot()` (`server/storage/sqlite/db.ts`, `server/storage/store.ts`, `server/engine/context.ts`) to capture throttled WAL-safe `.sqlite` snapshots in `data/backups/auto/` (capped at 5 rolling copies) before deployments, rollbacks, and uninstalls, plus guarded `uncaughtException` / `SIGINT` / `SIGTERM` SQLite WAL checkpoints in `server.ts`. |
| **6. Clear Start, Progress & Finish Activity Visibility** | Extended `ActivityKind` (`'recovery'`, `'restore-point'`, `'backup'`) and `ActivityTask` metadata (`stoppedByUser`, `targetView`) in `shared/types/operations.ts` and `server/logging-audit/activityTracker.ts`; added immediate start polling (`triggerActivityStartPoll` in `src/utils/activityStore.ts`), `getActivityOutcomeLabel` / `getActivityTargetNav` (`src/utils/activityProgress.ts`), startup recovery banner emission in `server/engine/crashRecovery.ts`, and upgraded `LiveActivityStrip.tsx` with indeterminate/determinate progress bars, 5s finish hold, explicit outcome labels, and one-click view actions. |
| **7. Native Windows Service Installer & Manager** | Added `scripts/windows-service.ps1` (compiles zero-dependency `.NET` `ServiceBase` wrapper into `dist-service/SeefPatchPulseService.exe`, configures `sc.exe` auto-start + crash restart recovery + rotating `data/logs/service.log` + firewall rule + `schtasks` fallback), integrated automatic service registration into `install.bat` (with `--service`/`--no-service` options), and added `service-control.bat`. |

## Final Pre-Production Verification Status (2026-12-26)
- `npx tsc --noEmit --noUnusedLocals --noUnusedParameters`: Passed (0 errors)
- `npm test`: **91/91** tests passed across **12 suites** (`12` domain test files, including `tests/crash-failsafe-recovery.test.ts` and `tests/security-and-api.test.ts` test #23)
- `bun audit`: 0 vulnerabilities across 222 installed packages
- `compile_applet` & `lint_applet`: Passed
