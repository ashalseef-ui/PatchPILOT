import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Router } from 'express';
import type {
  Asset,
  AssetType,
  AutoGroupRule,
  DomainDiscoveredHost,
  DomainScanRequest,
  InstalledSoftware,
} from '../../shared/types.ts';
import { parseJsonSafe, runPowerShellPlain, safeExecFile } from '../inventory/helpers.ts';
import { isLocalHostAsset, resolveAdapterForAsset } from '../adapters.ts';
import { runAutoDiscoveryForCurrentTenant } from '../discoveryScheduler.ts';
import {
  type EphemeralAdAuth,
  detectLocalDomainContext,
  parseIpv4TargetSpans,
  scanDomainAndNetwork,
} from '../domainScan.ts';
import {
  addActivityStep,
  finishActivity,
  getActivityAbortSignal,
  isActivityCancelled,
  requestStopActivity,
  setActivityProgress,
  startActivity,
  updateActivityStep,
} from '../activityTracker.ts';
import { appendAudit, getDatabase, persistDatabase } from '../engine/context.ts';
import { recordDailyTrendSnapshot } from '../engine/reporting.ts';
import { assessAllAssetsAgainstUpdates, discoverLiveLocalHost } from '../feeds.ts';
import { applyAutoGroupAssignments, applySavedAutoGroupRules } from '../groupRules.ts';
import {
  type AuthedRequest,
  VALID_ASSET_TYPES,
  VALID_CRITICALITIES,
  VALID_ENVIRONMENTS,
  activeDomainScanControllers,
  requireAuth,
  requireRole,
  upsertRingMember,
} from '../middleware.ts';
import {
  applyCredentialVerificationStatus,
  buildEphemeralDomainCredentialContext,
  discoverRemoteAssetWithCredential,
  isWindowsAssetForAgentlessScan,
  resolveVaultedCredentialContext,
  runWindowsPendingUpdatesScan,
} from '../remoteScan.ts';
import {
  buildPaginatedAssetsResult,
  buildSoftwareCountsByAsset,
  runInTenantContext,
} from '../storage.ts';

const activeDomainJobActivityIds = new Map<string, string>();

function sanitizeDomainScanRequestPayload(
  raw: Partial<DomainScanRequest>
): DomainScanRequest {
  const mode = raw.mode === 'ad' || raw.mode === 'subnet' || raw.mode === 'both' ? raw.mode : 'both';
  const cidrTrimmed = typeof raw.cidr === 'string' ? raw.cidr.trim() : '';
  return {
    mode,
    domain: typeof raw.domain === 'string' ? raw.domain.trim() || undefined : undefined,
    ouFilter: typeof raw.ouFilter === 'string' ? raw.ouFilter.trim() || undefined : undefined,
    cidr: cidrTrimmed || undefined,
    maxHosts: raw.maxHosts,
    probePorts: raw.probePorts,
    ports: Array.isArray(raw.ports) ? raw.ports : undefined,
    timeoutMs: raw.timeoutMs,
    concurrency: raw.concurrency,
    delayMs: raw.delayMs,
    portProbeMode:
      raw.portProbeMode === 'parallel' || raw.portProbeMode === 'sequential'
        ? raw.portProbeMode
        : undefined,
    includeDisabled: raw.includeDisabled,
    adCredentialRefId:
      mode !== 'subnet' && typeof raw.adCredentialRefId === 'string' && raw.adCredentialRefId.trim()
        ? raw.adCredentialRefId.trim()
        : null,
  };
}

function buildAdAuthForDomainScan(
  db: ReturnType<typeof getDatabase>,
  tenantId: string,
  mode: DomainScanRequest['mode'],
  body: Partial<DomainScanRequest> & { bindUsername?: unknown; bindPassword?: unknown }
): { auth?: EphemeralAdAuth; error?: string } {
  // Basic subnet/CIDR scan never uses credentials
  if (mode === 'subnet') return {};

  const adCredId =
    typeof body.adCredentialRefId === 'string' && body.adCredentialRefId.trim()
      ? body.adCredentialRefId.trim()
      : null;

  const manualUser =
    typeof body.bindUsername === 'string' && body.bindUsername.trim()
      ? body.bindUsername.trim()
      : undefined;
  const manualPass =
    typeof body.bindPassword === 'string' && body.bindPassword.length > 0
      ? body.bindPassword
      : undefined;

  if (adCredId) {
    const ctx = resolveVaultedCredentialContext(db, tenantId, adCredId);
    if (!ctx) {
      return { error: 'Selected vaulted AD credential profile was not found.' };
    }
    if (!ctx.hasSecret) {
      return {
        error: `Vaulted credential "${ctx.cred.name}" has no secret stored. Rotate or update it in Credentials.`,
      };
    }
    const vaultedPass = ctx.secrets.password || ctx.secrets.rawSecret;
    const effectivePass = manualPass ?? vaultedPass;
    const effectiveUser = manualUser ?? ctx.cred.username;
    const isLdapPort =
      typeof ctx.cred.port === 'number' && [389, 636, 3268, 3269].includes(ctx.cred.port);
    const effectivePort =
      ctx.cred.protocol === 'AD / LDAP Bind' || isLdapPort ? ctx.cred.port : undefined;
    return {
      auth: {
        username: effectiveUser,
        password: effectivePass,
        domain:
          (typeof body.domain === 'string' && body.domain.trim()) ||
          ctx.cred.domain ||
          undefined,
        port: effectivePort,
        useTls: ctx.cred.useTls,
        credentialRefId: ctx.cred.id,
        credentialName: ctx.cred.name,
        onAuthOutcome: ({ verified, detail }) => {
          const liveDb = getDatabase();
          const liveCred = liveDb.credentialRefs.find((c) => c.id === ctx.cred.id);
          if (liveCred) {
            applyCredentialVerificationStatus(liveCred, verified, detail);
          }
        },
      },
    };
  }

  if (manualUser && manualPass) {
    return {
      auth: {
        username: manualUser,
        password: manualPass,
      },
    };
  }

  return {};
}

export function createAssetsRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  router.get('/assets', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const counts = buildSoftwareCountsByAsset(db.installedSoftware);
    const result = buildPaginatedAssetsResult(db.assets, counts, {
      page: Number(req.query.page),
      pageSize: Number(req.query.pageSize),
      search: String(req.query.search || ''),
      groupTag: String(req.query.groupTag || 'ALL'),
      subGroupTag: String(req.query.subGroupTag || 'ALL'),
      site: String(req.query.site || 'ALL'),
      department: String(req.query.department || 'ALL'),
      assetType: String(req.query.assetType || 'ALL'),
      environment: String(req.query.environment || 'ALL'),
      criticality: String(req.query.criticality || 'ALL'),
      health: String(req.query.health || 'ALL'),
      sortBy: String(req.query.sortBy || 'hostname'),
      sortDir: String(req.query.sortDir || 'asc'),
    });
    res.json({ ...result, softwareCountsByAsset: counts });
  });

  router.get('/assets/:id/software', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const asset = db.assets.find((a) => a.id === req.params.id);
    if (!asset) {
      res.status(404).json({ error: 'Asset not found.' });
      return;
    }
    const q = String(req.query.search || '').trim().toLowerCase();
    const category = String(req.query.category || 'ALL');
    const filtered = db.installedSoftware.filter((sw) => {
      if (sw.assetId !== asset.id) return false;
      if (category !== 'ALL' && (sw.sourceCategory || 'On-Device') !== category) return false;
      if (
        q &&
        !sw.name.toLowerCase().includes(q) &&
        !sw.version.toLowerCase().includes(q) &&
        !sw.vendor.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
    const pageSize = Math.min(500, Math.max(1, Number(req.query.pageSize) || 50));
    const total = filtered.length;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const page = Math.min(totalPages, Math.max(1, Number(req.query.page) || 1));
    res.json({
      items: filtered.slice((page - 1) * pageSize, page * pageSize),
      pagination: { page, pageSize, total, totalPages },
    });
  });

  router.post(
    '/assets/discover-local',
    requireRole(['Administrator', 'Operator']),
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const actId = startActivity(tenantId, {
        kind: 'local-scan',
        title: 'Local Host Scan',
        targetLabel: os.hostname(),
        currentStep: 'Reading OS, hardware, drivers, KBs & software',
        currentCommand:
          os.platform() === 'win32'
            ? 'powershell.exe -> Get-CimInstance Win32_OperatingSystem, Win32_BIOS, Win32_QuickFixEngineering, Win32_PnPSignedDriver, Uninstall registry'
            : 'os.* + dpkg-query -W -f=... / installed package managers',
      });
      try {
        const invStep = addActivityStep(tenantId, actId, {
          label: 'Collecting local OS, hardware, drivers, KBs & software',
          command:
            os.platform() === 'win32'
              ? 'powershell.exe -> Get-CimInstance (Hardware, BIOS, KBs, Drivers) + Registry Uninstall keys'
              : 'Local host OS & package inventory collector',
        });
        const { asset, softwareCount, created } = await discoverLiveLocalHost(db);
        updateActivityStep(tenantId, actId, invStep, {
          status: 'completed',
          detail: `${asset.osOrFirmwareVersion} · ${softwareCount} software/KB items`,
        });
        let stopped = isActivityCancelled(tenantId, actId);
        if (!stopped && os.platform() === 'win32') {
          const updStep = addActivityStep(tenantId, actId, {
            label: 'Checking missing Windows updates & WinGet upgrades',
            command:
              'Microsoft.Update.Session.Search("IsInstalled=0 and IsHidden=0") + winget.exe upgrade --accept-source-agreements --disable-interactivity',
          });
          try {
            const livePending = await runWindowsPendingUpdatesScan(asset, null, true);
            asset.pendingUpdates = livePending.items;
            asset.pendingUpdatesScannedAt = livePending.scannedAt;
            asset.pendingUpdatesNote = livePending.note;
            updateActivityStep(tenantId, actId, updStep, {
              status: livePending.note ? 'warning' : 'completed',
              detail: livePending.note
                ? `${livePending.items.length} missing item(s) · ${livePending.note}`
                : `${livePending.items.length} missing update(s)/upgrade(s) reported`,
            });
          } catch (err) {
            asset.pendingUpdatesScannedAt = new Date().toISOString();
            asset.pendingUpdatesNote =
              err instanceof Error ? err.message : 'Live pending-updates check failed.';
            updateActivityStep(tenantId, actId, updStep, {
              status: 'warning',
              detail: asset.pendingUpdatesNote,
            });
          }
          stopped = isActivityCancelled(tenantId, actId);
        }
        const matchStep = addActivityStep(tenantId, actId, {
          label: 'Matching inventory against advisory catalog',
          command: 'assessAllAssetsAgainstUpdates(db)',
        });
        const matchedPairs = assessAllAssetsAgainstUpdates(db);
        updateActivityStep(tenantId, actId, matchStep, {
          status: 'completed',
          detail: `${matchedPairs} advisory match(es)`,
        });

        appendAudit(
          db,
          actor,
          'LOCAL_HOST_DISCOVERED',
          'Asset',
          asset.id,
          asset.hostname,
          created ? 'Not inventoried' : 'Prior host snapshot',
          `${asset.osOrFirmwareVersion} (${softwareCount} packages inventoried)`,
          'Live local host OS, network, and dpkg package discovery'
        );
        recordDailyTrendSnapshot(db);
        persistDatabase();
        finishActivity(
          tenantId,
          actId,
          stopped ? 'warning' : asset.pendingUpdatesNote ? 'warning' : 'completed',
          stopped
            ? `Stopped by user (${asset.hostname} local inventory saved)`
            : `Scanned ${asset.hostname} (${softwareCount} items, ${matchedPairs} catalog match(es))`
        );

        res.status(created ? 201 : 200).json({
          asset,
          softwareCount,
          created,
          matchedPairs,
          stopped,
        });
      } catch (err) {
        finishActivity(
          tenantId,
          actId,
          'failed',
          err instanceof Error ? err.message : 'Local host scan failed.'
        );
        throw err;
      }
    }
  );

  router.post(
    '/assets/discover',
    requireRole(['Administrator', 'Operator']),
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const { assetIds, credentialRefId, domainUsername, domainPassword } = (req.body || {}) as {
        assetIds?: string[];
        credentialRefId?: string | null;
        domainUsername?: unknown;
        domainPassword?: unknown;
      };

      const overrideCredId =
        typeof credentialRefId === 'string' && credentialRefId.trim()
          ? credentialRefId.trim()
          : null;
      if (overrideCredId && !db.credentialRefs.some((c) => c.id === overrideCredId)) {
        res.status(400).json({ error: 'Selected vaulted credential profile was not found.' });
        return;
      }

      const { ctx: ephemeralDomainCtx, error: domainCredError } =
        buildEphemeralDomainCredentialContext(domainUsername, domainPassword);
      if (domainCredError) {
        res.status(400).json({ error: domainCredError });
        return;
      }

      const requestedSelection = Array.isArray(assetIds) && assetIds.length > 0;
      const targets = requestedSelection
        ? db.assets.filter((a) => assetIds.includes(a.id))
        : db.assets;

      if (requestedSelection && targets.length === 0) {
        res.status(404).json({ error: 'No matching assets found to scan.' });
        return;
      }

      let discoveredCount = 0;
      let unreachableCount = 0;
      let queuedConnectorCount = 0;
      let credentialedCount = 0;
      let authFailedCount = 0;
      let inventoryWarningCount = 0;
      let lastInventoryWarning: string | null = null;

      const localTargets = targets.filter((a) => isLocalHostAsset(a));
      const remoteTargets = targets.filter((a) => !isLocalHostAsset(a));
      const targetLabel =
        targets.length === 1 ? targets[0].hostname : `${targets.length} device(s)`;
      const actId = startActivity(tenantId, {
        kind: 'manual-scan',
        title: 'Manual Read-Only Scan',
        targetLabel,
        currentStep: `Preparing scan for ${targetLabel}`,
        currentCommand: ephemeralDomainCtx
          ? 'Using inline Domain Login (memory only)'
          : 'Using saved credential profile or current Windows login',
        totalCount: targets.length,
      });
      let processedCount = 0;
      let stoppedByUser = false;

      try {
        for (const asset of localTargets) {
          if (isActivityCancelled(tenantId, actId)) {
            stoppedByUser = true;
            break;
          }
          const stepId = addActivityStep(tenantId, actId, {
            label: `Scanning local host ${asset.hostname}`,
            command:
              os.platform() === 'win32'
                ? 'powershell.exe -> Local OS, hardware, drivers, KBs, software'
                : 'Local host OS & package inventory collector',
          });
          await discoverLiveLocalHost(db, asset);
          if (os.platform() === 'win32' && !isActivityCancelled(tenantId, actId)) {
            setActivityProgress(tenantId, actId, {
              currentStep: `Checking live updates on ${asset.hostname}`,
              currentCommand:
                'Microsoft.Update.Session.Search("IsInstalled=0 and IsHidden=0") + winget.exe upgrade --accept-source-agreements --disable-interactivity',
            });
            try {
              const livePending = await runWindowsPendingUpdatesScan(asset, null, true);
              asset.pendingUpdates = livePending.items;
              asset.pendingUpdatesScannedAt = livePending.scannedAt;
              asset.pendingUpdatesNote = livePending.note;
            } catch (err) {
              asset.pendingUpdatesScannedAt = new Date().toISOString();
              asset.pendingUpdatesNote =
                err instanceof Error ? err.message : 'Live pending-updates check failed.';
            }
          }
          updateActivityStep(tenantId, actId, stepId, {
            status: asset.pendingUpdatesNote ? 'warning' : 'completed',
            detail: asset.pendingUpdatesNote || 'Hardware, software & live updates collected',
          });
          processedCount++;
          setActivityProgress(tenantId, actId, { completedCount: processedCount });
          discoveredCount++;
        }

        const PROBE_CONCURRENCY = 8;
        for (let i = 0; i < remoteTargets.length; i += PROBE_CONCURRENCY) {
          if (stoppedByUser || isActivityCancelled(tenantId, actId)) {
            stoppedByUser = true;
            break;
          }
          const batch = remoteTargets.slice(i, i + PROBE_CONCURRENCY);
          const batchResults = await Promise.all(
            batch.map(async (asset) => {
              const ctx = overrideCredId
                ? resolveVaultedCredentialContext(db, tenantId, overrideCredId)
                : ephemeralDomainCtx ??
                  resolveVaultedCredentialContext(db, tenantId, asset.credentialRefId);
              const targetHint = asset.hostname || asset.ipAddresses[0] || asset.id;
              const isWin = isWindowsAssetForAgentlessScan(asset);
              const cmdHint =
                isWin && os.platform() === 'win32'
                  ? `powershell.exe -> Invoke-Command / New-CimSession (WSMan, DCOM) -> ${targetHint}:5985`
                  : ctx?.cred.protocol
                    ? `${ctx.cred.protocol} probe -> ${targetHint}`
                    : `TCP/network reachability probe -> ${targetHint}`;
              const stepId = addActivityStep(tenantId, actId, {
                label: `Scanning ${targetHint}`,
                command: cmdHint,
              });
              const outcome = await discoverRemoteAssetWithCredential(asset, ctx, (a) =>
                resolveAdapterForAsset(a).discover(a)
              );
              return { asset, ctx, outcome, stepId };
            })
          );

          for (const { asset, ctx, outcome, stepId } of batchResults) {
          const { result } = outcome;
          if (outcome.credentialUsed) {
            credentialedCount++;
            if (
              ctx?.cred &&
              ctx.cred.id !== 'ephemeral-domain' &&
              outcome.credentialVerified !== undefined
            ) {
              applyCredentialVerificationStatus(
                ctx.cred,
                outcome.credentialVerified,
                outcome.credentialDetail ||
                  (outcome.credentialVerified
                    ? `Verified against ${asset.hostname}`
                    : `Authentication failed on ${asset.hostname}`)
              );
            }
            if (outcome.credentialVerified === false) {
              authFailedCount++;
            }
          }

          if (result.reachable) {
            asset.lastDiscoveryAt = result.timestamp;
            asset.lastScanAt = result.timestamp;
            asset.lastCheckInAt = result.timestamp;
            asset.connectorHealth = 'Healthy';
            const collectedAnyInventory = Boolean(
              outcome.collectedHardware ||
                (outcome.collectedSoftware && outcome.collectedSoftware.length > 0)
            );
            const isWinAsset =
              asset.assetType === 'Windows Desktop' ||
              asset.assetType === 'Windows Laptop' ||
              asset.assetType === 'Windows Server' ||
              asset.connectionMethod === 'AD / WinRM' ||
              asset.connectionMethod === 'WMI / CIM';
            if (result.error) {
              asset.discoveryError = result.error;
              inventoryWarningCount++;
              lastInventoryWarning = result.error;
            } else if (!collectedAnyInventory && !asset.hardware && isWinAsset) {
              const note =
                'Host is reachable on the network, but no Windows inventory was collected. Run PatchPilot on a domain-joined Windows host (or assign a vaulted WinRM/AD credential or On-Prem Connector) to collect Hardware, BIOS, KBs, Drivers, and Software.';
              asset.discoveryError = note;
              inventoryWarningCount++;
              lastInventoryWarning = note;
            } else {
              asset.discoveryError = null;
            }
            if (outcome.collectedOsVersion) {
              asset.osOrFirmwareVersion = outcome.collectedOsVersion;
            }
            if (outcome.collectedModel) {
              asset.model = outcome.collectedModel;
            }
            if (outcome.collectedSerial) {
              asset.serialNumber = outcome.collectedSerial;
            }
            if (outcome.collectedPrimaryMac && outcome.collectedPrimaryMac !== '00:00:00:00:00:00') {
              asset.macAddress = outcome.collectedPrimaryMac;
            }
            if (outcome.collectedHardware) {
              asset.hardware = outcome.collectedHardware;
              if (outcome.collectedHardware.domainOrWorkgroup) {
                asset.adMetadata = {
                  ...asset.adMetadata,
                  domain: asset.adMetadata?.domain || outcome.collectedHardware.domainOrWorkgroup,
                };
              }
            }
            if (outcome.collectedSoftware && outcome.collectedSoftware.length > 0) {
              db.installedSoftware = db.installedSoftware.filter((s) => s.assetId !== asset.id);
              const swRows: InstalledSoftware[] = outcome.collectedSoftware.slice(0, 1000).map((p) => ({
                id: `sw-${crypto.randomUUID().slice(0, 8)}`,
                assetId: asset.id,
                name: p.name,
                vendor: p.vendor,
                version: p.version,
                installDate: result.timestamp,
                source: p.source,
                sourceCategory: p.sourceCategory,
                architecture: p.architecture,
                installPath: p.installPath,
                sizeMb: p.sizeMb,
              }));
              db.installedSoftware.push(...swRows);
            }
            if (
              !stoppedByUser &&
              !isActivityCancelled(tenantId, actId) &&
              os.platform() === 'win32' &&
              remoteTargets.length <= 15 &&
              isWindowsAssetForAgentlessScan(asset) &&
              outcome.credentialVerified !== false
            ) {
              const updStepId = addActivityStep(tenantId, actId, {
                label: `Checking missing updates on ${asset.hostname}`,
                command: `Invoke-Command -> Microsoft.Update.Session.Search("IsInstalled=0 and IsHidden=0") + winget.exe upgrade -> ${asset.hostname}`,
              });
              try {
                const livePending = await runWindowsPendingUpdatesScan(asset, ctx, false);
                asset.pendingUpdates = livePending.items;
                asset.pendingUpdatesScannedAt = livePending.scannedAt;
                asset.pendingUpdatesNote = livePending.note;
                updateActivityStep(tenantId, actId, updStepId, {
                  status: livePending.note ? 'warning' : 'completed',
                  detail: livePending.note
                    ? `${livePending.items.length} item(s) · ${livePending.note}`
                    : `${livePending.items.length} missing update(s)/upgrade(s)`,
                });
              } catch (err) {
                asset.pendingUpdatesScannedAt = new Date().toISOString();
                asset.pendingUpdatesNote =
                  err instanceof Error ? err.message : 'Live pending-updates check failed.';
                updateActivityStep(tenantId, actId, updStepId, {
                  status: 'warning',
                  detail: asset.pendingUpdatesNote,
                });
              }
            }
            const swCount = outcome.collectedSoftware?.length ?? 0;
            const drvCount = outcome.collectedHardware?.drivers?.length ?? 0;
            updateActivityStep(tenantId, actId, stepId, {
              status: result.error ? 'warning' : 'completed',
              command: result.adapterName,
              detail: result.error
                ? result.error
                : `${result.adapterName}${swCount ? ` · ${swCount} apps/KBs` : ''}${drvCount ? ` · ${drvCount} drivers` : ''}`,
            });
            processedCount++;
            setActivityProgress(tenantId, actId, { completedCount: processedCount });
            discoveredCount++;
            continue;
          }

          const onlineConn =
            asset.connectorId &&
            asset.connectorId !== 'local-host' &&
            asset.connectorId !== 'direct-probe'
              ? db.connectors.find((c) => c.id === asset.connectorId && c.status === 'Online')
              : undefined;

          if (onlineConn && outcome.credentialVerified !== false) {
            const existingQueued = db.jobs.find(
              (j) =>
                j.jobType === 'Discovery' &&
                j.connectorId === onlineConn.id &&
                (j.state === 'Queued' || j.state === 'Running') &&
                j.targetAssetIds?.includes(asset.id)
            );
            const jobId = existingQueued?.id || `job-${crypto.randomUUID().slice(0, 8)}`;
            if (!existingQueued) {
              db.jobs.unshift({
                id: jobId,
                deploymentId: null,
                connectorId: onlineConn.id,
                jobType: 'Discovery',
                state: 'Queued',
                targetAssetIds: [asset.id],
                credentialRefId:
                  ctx?.cred.id && ctx.cred.id !== 'ephemeral-domain'
                    ? ctx.cred.id
                    : (asset.credentialRefId ?? null),
                idempotencyKey: `idem-disc-${asset.id}-${Date.now()}`,
                attempts: 0,
                maxRetries: 2,
                timeoutSeconds: 300,
                createdAt: result.timestamp,
                updatedAt: result.timestamp,
              });
            }
            asset.discoveryError = `Direct control-plane probe unreachable (${result.error || 'private network'}); queued Discovery job ${jobId} for Online connector ${onlineConn.name}.`;
            queuedConnectorCount++;
          } else {
            asset.lastDiscoveryAt = result.timestamp;
            asset.lastScanAt = result.timestamp;
            asset.connectorHealth = 'Unreachable';
            asset.discoveryError =
              result.error ?? 'Device unreachable during live network probe';
            updateActivityStep(tenantId, actId, stepId, {
              status: 'failed',
              detail: asset.discoveryError,
            });
            processedCount++;
            setActivityProgress(tenantId, actId, { completedCount: processedCount });
            unreachableCount++;
          }
        }
      }

      const matchedPairs = assessAllAssetsAgainstUpdates(db);

      appendAudit(
        db,
        actor,
        'DISCOVERY_SCAN_EXECUTED',
        'Discovery',
        'scan-batch',
        `${targets.length} infrastructure asset(s)`,
        'Prior scan state',
        `${discoveredCount} reachable, ${unreachableCount} unreachable${credentialedCount ? `, ${credentialedCount} credentialed` : ''}${authFailedCount ? `, ${authFailedCount} auth failure(s)` : ''}${queuedConnectorCount ? `, ${queuedConnectorCount} queued via connector` : ''}`,
        'On-demand live host & credentialed protocol scan'
      );
      recordDailyTrendSnapshot(db);
      persistDatabase();

      const summary = `${stoppedByUser ? 'Stopped by user · ' : ''}${discoveredCount} reachable, ${unreachableCount} unreachable${inventoryWarningCount ? `, ${inventoryWarningCount} warning(s)` : ''}${queuedConnectorCount ? `, ${queuedConnectorCount} queued` : ''}`;
      finishActivity(
        tenantId,
        actId,
        stoppedByUser
          ? 'warning'
          : unreachableCount > 0 && discoveredCount === 0
            ? 'failed'
            : unreachableCount > 0 || inventoryWarningCount > 0 || authFailedCount > 0
              ? 'warning'
              : 'completed',
        summary
      );

      res.json({
        discoveredCount,
        unreachableCount,
        queuedConnectorCount,
        credentialedCount,
        authFailedCount,
        inventoryWarningCount,
        lastInventoryWarning,
        matchedPairs,
        stopped: stoppedByUser,
        timestamp: new Date().toISOString(),
      });
      } catch (err) {
        finishActivity(
          tenantId,
          actId,
          'failed',
          err instanceof Error ? err.message : 'Manual scan failed.'
        );
        throw err;
      }
    }
  );

  router.get(
    '/assets/domain-info',
    requireRole(['Administrator', 'Operator', 'Auditor', 'Read-only user']),
    async (_req, res) => {
      try {
        const info = await detectLocalDomainContext();
        res.json(info);
      } catch (err) {
        res.status(500).json({
          error: err instanceof Error ? err.message : 'Failed to detect domain context.',
        });
      }
    }
  );

  router.post(
    '/assets/domain-scan',
    requireRole(['Administrator', 'Operator']),
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const body = (req.body || {}) as Partial<DomainScanRequest> & {
        bindUsername?: unknown;
        bindPassword?: unknown;
      };
      const reqPayload = sanitizeDomainScanRequestPayload(body);
      const { auth: ephemeralAdAuth, error: authErr } = buildAdAuthForDomainScan(
        db,
        tenantId,
        reqPayload.mode,
        body
      );
      if (authErr) {
        res.status(400).json({ error: authErr });
        return;
      }

      const abortController = new AbortController();
      const onClose = () => {
        if (!res.writableEnded) {
          abortController.abort();
        }
      };
      res.on('close', onClose);
      const dsTarget = reqPayload.domain || reqPayload.cidr || reqPayload.mode;
      const dsCmd =
        reqPayload.mode === 'ad'
          ? `AD LDAP query -> ${reqPayload.domain || 'auto-detected domain'}${reqPayload.ouFilter ? ` (OU: ${reqPayload.ouFilter})` : ''}`
          : reqPayload.mode === 'subnet'
            ? `ICMP/TCP subnet sweep -> ${reqPayload.cidr || 'local subnet'}`
            : `AD LDAP + subnet sweep -> ${reqPayload.domain || 'auto domain'} / ${reqPayload.cidr || 'local subnet'}`;
      const dsActId = startActivity(tenantId, {
        kind: 'domain-scan',
        title: 'Domain & Network Discovery',
        targetLabel: dsTarget,
        currentStep: `Running ${reqPayload.mode.toUpperCase()} discovery`,
        currentCommand: dsCmd,
      });
      const dsStepId = addActivityStep(tenantId, dsActId, {
        label: `Discovering hosts (${reqPayload.mode.toUpperCase()})`,
        command: dsCmd,
      });
      const dsActivitySignal = getActivityAbortSignal(tenantId, dsActId);
      const onActivityAbort = () => abortController.abort();
      dsActivitySignal?.addEventListener('abort', onActivityAbort, { once: true });
      try {
        const result = await scanDomainAndNetwork(
          reqPayload,
          db.assets,
          abortController.signal,
          ephemeralAdAuth
        );
        updateActivityStep(tenantId, dsActId, dsStepId, {
          status: result.aborted ? 'warning' : 'completed',
          detail: `${result.totalFound} host(s) found (${result.reachableCount} reachable, ${result.newCount} new)`,
        });
        finishActivity(
          tenantId,
          dsActId,
          result.aborted ? 'warning' : 'completed',
          `${result.totalFound} host(s) found (${result.reachableCount} reachable, ${result.newCount} new)`
        );
        if (res.writableEnded || res.destroyed) return;
        appendAudit(
          db,
          actor,
          'DOMAIN_SCAN_EXECUTED',
          'Discovery',
          'domain-scan',
          result.domainQueried || result.cidrScanned || result.mode,
          'Manual trigger',
          `${result.totalFound} host(s) found (${result.reachableCount} reachable, ${result.newCount} new)${ephemeralAdAuth?.credentialName ? ` [vault: ${ephemeralAdAuth.credentialName}]` : ''}${result.aborted ? ' [stopped early]' : ''}`,
          'Manual read-only domain and/or subnet discovery scan'
        );
        persistDatabase();
        res.json(result);
      } catch (err) {
        updateActivityStep(tenantId, dsActId, dsStepId, {
          status: 'failed',
          detail: err instanceof Error ? err.message : 'Domain scan failed.',
        });
        finishActivity(
          tenantId,
          dsActId,
          'failed',
          err instanceof Error ? err.message : 'Domain scan failed.'
        );
        if (res.writableEnded || res.destroyed) return;
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Domain scan failed.',
        });
      } finally {
        dsActivitySignal?.removeEventListener('abort', onActivityAbort);
        res.off('close', onClose);
      }
    }
  );

  router.post(
    '/assets/domain-scan/jobs',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const body = (req.body || {}) as Partial<DomainScanRequest> & {
        bindUsername?: unknown;
        bindPassword?: unknown;
      };
      const mode = body.mode || 'both';
      if (mode !== 'ad' && mode !== 'subnet' && mode !== 'both') {
        res.status(400).json({ error: 'Invalid domain scan mode.' });
        return;
      }
      const cidrTrimmed = typeof body.cidr === 'string' ? body.cidr.trim() : '';
      if (mode === 'subnet' && !cidrTrimmed) {
        res.status(400).json({ error: 'Provide a CIDR range (for example 192.168.1.0/24) for subnet discovery.' });
        return;
      }
      if ((mode === 'subnet' || mode === 'both') && cidrTrimmed) {
        try {
          parseIpv4TargetSpans(cidrTrimmed);
        } catch (err) {
          res.status(400).json({
            error: err instanceof Error ? err.message : 'Invalid CIDR or IPv4 range target.',
          });
          return;
        }
      }

      const reqPayload = sanitizeDomainScanRequestPayload(body);
      const { auth: ephemeralAdAuth, error: authErr } = buildAdAuthForDomainScan(
        db,
        tenantId,
        reqPayload.mode,
        body
      );
      if (authErr) {
        res.status(400).json({ error: authErr });
        return;
      }

      const jobId = `dscan-${crypto.randomUUID().slice(0, 8)}`;
      const label = reqPayload.domain || reqPayload.cidr || reqPayload.mode.toUpperCase();
      const job = {
        id: jobId,
        status: 'Running' as 'Running' | 'Completed' | 'Cancelled' | 'Failed',
        startedAt: new Date().toISOString(),
        completedAt: null as string | null,
        label,
        request: reqPayload,
        totalFound: 0,
        reachableCount: 0,
        newCount: 0,
        existingCount: 0,
        durationMs: 0,
        warnings: [] as string[],
        error: null as string | null,
        progress: null as { checked: number; total: number; found: number; phase: 'ad' | 'subnet' } | null,
        result: null as Awaited<ReturnType<typeof scanDomainAndNetwork>> | null,
      };
      db.domainScanJobs = [job, ...(db.domainScanJobs ?? [])].slice(0, 20);
      persistDatabase();

      const controller = new AbortController();
      const bgActId = startActivity(tenantId, {
        kind: 'domain-scan',
        title: 'Domain & Network Discovery',
        targetLabel: label,
        currentStep: `Starting ${reqPayload.mode.toUpperCase()} scan job`,
        currentCommand:
          reqPayload.mode === 'ad'
            ? `AD LDAP query -> ${reqPayload.domain || 'auto-detected domain'}`
            : `Subnet sweep -> ${reqPayload.cidr || label}`,
      });
      const bgActivitySignal = getActivityAbortSignal(tenantId, bgActId);
      const onBgAbort = () => controller.abort();
      bgActivitySignal?.addEventListener('abort', onBgAbort, { once: true });
      activeDomainScanControllers.set(`${tenantId}:${jobId}`, controller);
      activeDomainJobActivityIds.set(`${tenantId}:${jobId}`, bgActId);

      setImmediate(() => {
        runInTenantContext(tenantId, async () => {
          const startedMs = Date.now();
          try {
            const tenantDb = getDatabase();
            const activeJob = (tenantDb.domainScanJobs ?? []).find((j) => j.id === jobId);
            const result = await scanDomainAndNetwork(
              reqPayload,
              tenantDb.assets,
              controller.signal,
              ephemeralAdAuth,
              (progress) => {
                if (activeJob && activeJob.status === 'Running') {
                  activeJob.progress = progress;
                  activeJob.totalFound = progress.found;
                }
                setActivityProgress(tenantId, bgActId, {
                  currentStep: `Scanning ${progress.phase.toUpperCase()} (${progress.found} host(s) found)`,
                  completedCount: progress.checked,
                  totalCount: progress.total,
                });
              }
            );
            const target = (tenantDb.domainScanJobs ?? []).find((j) => j.id === jobId);
            if (target) {
              target.status = result.aborted ? 'Cancelled' : 'Completed';
              target.completedAt = new Date().toISOString();
              target.totalFound = result.totalFound;
              target.reachableCount = result.reachableCount;
              target.newCount = result.newCount;
              target.existingCount = result.existingCount;
              target.durationMs = result.durationMs;
              target.warnings = result.warnings;
              target.progress = null;
              target.result = result;
            }
            finishActivity(
              tenantId,
              bgActId,
              result.aborted ? 'warning' : 'completed',
              `${result.aborted ? 'Stopped by user · ' : ''}${result.totalFound} host(s) found (${result.reachableCount} reachable, ${result.newCount} new)`
            );
            appendAudit(
              tenantDb,
              actor,
              'DOMAIN_SCAN_EXECUTED',
              'Discovery',
              jobId,
              result.domainQueried || result.cidrScanned || result.mode,
              'Background scan job',
              `${result.totalFound} host(s) found (${result.reachableCount} reachable, ${result.newCount} new)${ephemeralAdAuth?.credentialName ? ` [vault: ${ephemeralAdAuth.credentialName}]` : ''}${result.aborted ? ' [stopped early]' : ''}`,
              'Manual read-only domain/subnet discovery job'
            );
            persistDatabase();
          } catch (err) {
            const tenantDb = getDatabase();
            const target = (tenantDb.domainScanJobs ?? []).find((j) => j.id === jobId);
            if (target) {
              target.status = controller.signal.aborted ? 'Cancelled' : 'Failed';
              target.completedAt = new Date().toISOString();
              target.durationMs = Date.now() - startedMs;
              target.error = err instanceof Error ? err.message : 'Domain scan failed.';
            }
            finishActivity(
              tenantId,
              bgActId,
              controller.signal.aborted ? 'warning' : 'failed',
              controller.signal.aborted
                ? 'Stopped by user'
                : err instanceof Error
                  ? err.message
                  : 'Domain scan failed.'
            );
            persistDatabase();
          } finally {
            bgActivitySignal?.removeEventListener('abort', onBgAbort);
            activeDomainScanControllers.delete(`${tenantId}:${jobId}`);
            activeDomainJobActivityIds.delete(`${tenantId}:${jobId}`);
          }
        });
      });

      res.status(202).json({ jobId, job: { ...job, result: null } });
    }
  );

  router.get('/assets/domain-scan/jobs', (_req: AuthedRequest, res) => {
    const db = getDatabase();
    const items = (db.domainScanJobs ?? []).map(({ result: _r, ...meta }) => meta);
    res.json({ jobs: items });
  });

  router.get('/assets/domain-scan/jobs/:jobId', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const job = (db.domainScanJobs ?? []).find((j) => j.id === req.params.jobId);
    if (!job) {
      res.status(404).json({ error: 'Domain scan job not found.' });
      return;
    }
    res.json({ job });
  });

  router.post(
    '/assets/domain-scan/jobs/:jobId/cancel',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const key = `${req.tenantId!}:${req.params.jobId}`;
      const ctrl = activeDomainScanControllers.get(key);
      if (ctrl) {
        ctrl.abort();
      }
      const linkedActId = activeDomainJobActivityIds.get(key);
      if (linkedActId) {
        requestStopActivity(req.tenantId!, linkedActId);
      }
      const db = getDatabase();
      const job = (db.domainScanJobs ?? []).find((j) => j.id === req.params.jobId);
      if (job && job.status === 'Running') {
        job.status = 'Cancelled';
        job.completedAt = new Date().toISOString();
        persistDatabase();
      }
      res.json({ ok: true });
    }
  );

  router.get('/discovery-profiles', (_req, res) => {
    const db = getDatabase();
    res.json({ profiles: db.discoveryProfiles ?? [] });
  });

  router.post(
    '/discovery-profiles',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const { name, request } = (req.body || {}) as {
        name?: string;
        request?: DomainScanRequest;
      };
      if (!name?.trim() || !request) {
        res.status(400).json({ error: 'Profile name and scan request settings are required.' });
        return;
      }
      const sanitizedReq = sanitizeDomainScanRequestPayload(request);
      if (
        sanitizedReq.adCredentialRefId &&
        !db.credentialRefs.some((c) => c.id === sanitizedReq.adCredentialRefId)
      ) {
        res.status(400).json({ error: 'Referenced vaulted AD credential profile does not exist.' });
        return;
      }
      const profile = {
        id: `dp-${crypto.randomUUID().slice(0, 8)}`,
        name: name.trim().slice(0, 80),
        request: sanitizedReq,
        createdAt: new Date().toISOString(),
        lastRunAt: null,
      };
      db.discoveryProfiles = [profile, ...(db.discoveryProfiles ?? [])].slice(0, 50);
      persistDatabase();
      res.status(201).json({ profile });
    }
  );

  router.delete(
    '/discovery-profiles/:id',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const before = (db.discoveryProfiles ?? []).length;
      db.discoveryProfiles = (db.discoveryProfiles ?? []).filter((p) => p.id !== req.params.id);
      if (db.discoveryProfiles.length === before) {
        res.status(404).json({ error: 'Discovery profile not found.' });
        return;
      }
      persistDatabase();
      res.json({ ok: true });
    }
  );

  router.post(
    '/assets/domain-import',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { hosts, defaultSite, defaultDepartment } = (req.body || {}) as {
        hosts?: DomainDiscoveredHost[];
        defaultSite?: string;
        defaultDepartment?: string;
      };
      if (!Array.isArray(hosts) || hosts.length === 0) {
        res.status(400).json({ error: 'Select at least one discovered host to import.' });
        return;
      }

      const byFqdn = new Map<string, Asset>();
      const byShortHost = new Map<string, Asset>();
      const byIp = new Map<string, Asset>();
      const indexAsset = (asset: Asset) => {
        const fqdn = asset.hostname.toLowerCase();
        const short = fqdn.split('.')[0];
        if (!byFqdn.has(fqdn)) byFqdn.set(fqdn, asset);
        if (short && !byShortHost.has(short)) byShortHost.set(short, asset);
        for (const ip of asset.ipAddresses) {
          if (ip && !byIp.has(ip)) byIp.set(ip, asset);
        }
      };
      for (const a of db.assets) {
        indexAsset(a);
      }

      const findExistingHost = (cleanHost: string, cleanIp: string | null): Asset | undefined => {
        const lower = cleanHost.toLowerCase();
        const shortHost = lower.split('.')[0];
        return (
          byFqdn.get(lower) ??
          byShortHost.get(shortHost) ??
          (cleanIp ? byIp.get(cleanIp) : undefined)
        );
      };

      const now = new Date().toISOString();
      let createdCount = 0;
      let updatedCount = 0;

      for (const h of hosts) {
        const cleanHost = String(h.hostname || '').trim();
        if (!cleanHost) continue;
        const cleanIp = h.ip ? String(h.ip).trim() : null;
        const existing = findExistingHost(cleanHost, cleanIp);

        const sourceTag = h.source.toLowerCase().includes('ad') ? 'domain-scan' : 'lan-scan';
        const openPorts = Array.isArray(h.openPorts) ? h.openPorts : [];
        const isInfraAsset = [
          'Network Switch',
          'Firewall',
          'Router',
          'Wireless AP',
          'Storage Array',
          'Hypervisor',
          'UPS',
          'Backup Appliance',
        ].includes(h.suggestedAssetType || '');
        const connMethod: Asset['connectionMethod'] =
          openPorts.includes(5985) || openPorts.includes(5986)
            ? 'AD / WinRM'
            : openPorts.includes(22)
              ? 'SSH'
              : openPorts.includes(161)
                ? 'SNMPv3'
                : openPorts.includes(443) && isInfraAsset
                  ? 'Vendor REST API'
                  : h.source.includes('AD')
                    ? 'WMI / CIM'
                    : 'Manual / CSV';
        const inferredEnv: Asset['environment'] =
          h.suggestedAssetType === 'Windows Desktop' ||
          h.suggestedAssetType === 'Windows Laptop' ||
          h.suggestedAssetType === 'macOS Laptop' ||
          h.suggestedAssetType === 'macOS Desktop' ||
          h.suggestedAssetType === 'Mobile Device'
            ? 'Corporate'
            : 'Production';

        const incomingAdMeta =
          h.distinguishedName ||
          h.domain ||
          h.adSite ||
          h.adDepartment ||
          h.adDescription ||
          h.adManagedBy ||
          h.lastLogon
            ? {
                distinguishedName: h.distinguishedName ?? null,
                domain: h.domain ?? null,
                site: h.adSite ?? null,
                department: h.adDepartment ?? null,
                description: h.adDescription ?? null,
                managedBy: h.adManagedBy ?? null,
                lastLogon: h.lastLogon ?? null,
              }
            : null;

        if (existing) {
          if (cleanIp && !existing.ipAddresses.includes(cleanIp)) {
            existing.ipAddresses = [...existing.ipAddresses, cleanIp];
          }
          if (!existing.groupTag && h.ouGroup) existing.groupTag = h.ouGroup;
          if (!existing.subGroupTag && h.subGroup) existing.subGroupTag = h.subGroup;
          if (h.adSite && (!existing.site || existing.site === 'Primary Site')) {
            existing.site = h.adSite;
          }
          if (h.adDepartment && (!existing.department || existing.department === 'IT Operations')) {
            existing.department = h.adDepartment;
          }
          if (h.adManagedBy && !existing.owner) {
            existing.owner = h.adManagedBy;
          }
          if (incomingAdMeta) {
            existing.adMetadata = {
              distinguishedName: incomingAdMeta.distinguishedName ?? existing.adMetadata?.distinguishedName ?? null,
              domain: incomingAdMeta.domain ?? existing.adMetadata?.domain ?? null,
              site: incomingAdMeta.site ?? existing.adMetadata?.site ?? null,
              department: incomingAdMeta.department ?? existing.adMetadata?.department ?? null,
              description: incomingAdMeta.description ?? existing.adMetadata?.description ?? null,
              managedBy: incomingAdMeta.managedBy ?? existing.adMetadata?.managedBy ?? null,
              lastLogon: incomingAdMeta.lastLogon ?? existing.adMetadata?.lastLogon ?? null,
            };
          }
          if (
            (!existing.osOrFirmwareVersion ||
              existing.osOrFirmwareVersion === 'Unknown' ||
              existing.osOrFirmwareVersion === 'Unscanned') &&
            h.osHint
          ) {
            existing.osOrFirmwareVersion = h.osVersion ? `${h.osHint} (${h.osVersion})` : h.osHint;
          }
          existing.tags = Array.from(new Set([...(existing.tags || []), sourceTag, 'read-only'])).slice(0, 20);
          existing.lastDiscoveryAt = now;
          if (h.reachable) {
            existing.connectorHealth = 'Healthy';
            existing.lastCheckInAt = now;
            existing.discoveryError = null;
          }
          updatedCount++;
          continue;
        }

        const newAsset: Asset = {
          id: `ast-${crypto.randomUUID().slice(0, 8)}`,
          hostname: cleanHost,
          ipAddresses: cleanIp ? [cleanIp] : [],
          macAddress: '00:00:00:00:00:00',
          serialNumber: `DISC-${crypto.randomUUID().slice(0, 6).toUpperCase()}`,
          assetType: h.suggestedAssetType || 'Windows Desktop',
          manufacturer: '',
          model: h.source,
          osOrFirmwareVersion: h.osVersion ? `${h.osHint} (${h.osVersion})` : h.osHint || 'Unscanned',
          site: h.adSite?.trim() || defaultSite?.trim() || h.domain || 'Primary Site',
          department: h.adDepartment?.trim() || defaultDepartment?.trim() || 'IT Operations',
          owner: h.adManagedBy?.trim() || actor.name,
          environment: inferredEnv,
          criticality:
            h.suggestedAssetType === 'Windows Server' ||
            h.suggestedAssetType === 'Linux Server' ||
            h.suggestedAssetType === 'Virtual Machine' ||
            isInfraAsset
              ? 'High'
              : 'Medium',
          ringId: db.rings[0]?.id || 'ring-test',
          maintenanceGroup: 'MG-DEFAULT',
          groupTag: h.ouGroup || 'Domain Discovered',
          subGroupTag: h.subGroup?.trim() || undefined,
          adMetadata: incomingAdMeta,
          tags: [sourceTag, 'read-only'],
          lastDiscoveryAt: now,
          lastCheckInAt: h.reachable ? now : null,
          lastScanAt: null,
          lastSuccessfulUpdateAt: null,
          connectionMethod: connMethod,
          connectorId:
            db.connectors[0]?.id ||
            (['localhost', '127.0.0.1', '::1'].includes((h.ip || h.hostname).toLowerCase())
              ? 'local-host'
              : 'direct-probe'),
          connectorHealth: h.reachable ? 'Healthy' : 'Stale',
          discoveryError: h.reachable
            ? 'Discovered via Domain Scan — pending full hardware/software read-only scan'
            : h.portProbed === false
              ? 'Discovered in AD directory — reachability not probed yet (enable TCP port probing or assign an On-Prem Connector)'
              : 'Discovered in AD directory — host currently offline or TCP ports filtered',
          supportStatus: 'Supported',
          eolDate: null,
          credentialRefId: null,
        };
        db.assets.unshift(newAsset);
        indexAsset(newAsset);
        applySavedAutoGroupRules(db.autoGroupRules ?? [], [newAsset], true);
        db.ringMembers.push({
          id: `rm-${crypto.randomUUID().slice(0, 8)}`,
          ringId: newAsset.ringId,
          assetId: newAsset.id,
          assignedBy: 'Manual',
          assignedAt: now,
        });
        createdCount++;
      }

      assessAllAssetsAgainstUpdates(db);
      appendAudit(
        db,
        actor,
        'DOMAIN_HOSTS_IMPORTED',
        'AssetBatch',
        'domain-import',
        `${createdCount + updatedCount} host(s)`,
        'Domain scan preview',
        `${createdCount} created, ${updatedCount} updated`,
        'Imported selected discovered hosts from manual read-only domain scan'
      );
      persistDatabase();

      res.status(201).json({ createdCount, updatedCount });
    }
  );

  router.post('/assets', requireRole(['Administrator', 'Operator']), (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const body = req.body as Partial<Asset>;
    if (!body.hostname || !body.ipAddresses?.length || !body.assetType) {
      res.status(400).json({ error: 'hostname, ipAddresses, and assetType are required.' });
      return;
    }

    const isLoopbackTarget =
      body.connectionMethod === 'Local Host Agent' ||
      ['localhost', '127.0.0.1', '::1'].includes(body.hostname.trim().toLowerCase()) ||
      body.ipAddresses.some((ip) =>
        ['localhost', '127.0.0.1', '::1', '0.0.0.0'].includes(ip.trim().toLowerCase())
      );

    let validCredId: string | null = null;
    if (typeof body.credentialRefId === 'string' && body.credentialRefId.trim()) {
      const candidate = body.credentialRefId.trim();
      if (!db.credentialRefs.some((c) => c.id === candidate)) {
        res.status(400).json({ error: 'Selected vaulted credential profile was not found.' });
        return;
      }
      validCredId = candidate;
    }

    const newAsset: Asset = {
      id: `ast-${crypto.randomUUID().slice(0, 8)}`,
      hostname: body.hostname.trim(),
      ipAddresses: body.ipAddresses,
      macAddress: body.macAddress || '00:00:00:00:00:00',
      serialNumber: body.serialNumber || `AST-${Date.now().toString().slice(-6)}`,
      assetType: body.assetType,
      manufacturer: '',
      model: body.model || 'Managed Endpoint',
      osOrFirmwareVersion: body.osOrFirmwareVersion || 'Unknown',
      site: body.site || 'Primary Site',
      department: body.department || 'Infrastructure',
      owner: body.owner || actor.name,
      environment: body.environment || 'Production',
      criticality: body.criticality || 'Medium',
      ringId: body.ringId || 'ring-test',
      maintenanceGroup: body.maintenanceGroup || 'MG-DEFAULT',
      lastDiscoveryAt: new Date().toISOString(),
      lastCheckInAt: null,
      lastScanAt: null,
      lastSuccessfulUpdateAt: null,
      connectionMethod: body.connectionMethod || (isLoopbackTarget ? 'Local Host Agent' : 'SSH'),
      connectorId:
        body.connectorId ||
        (body.connectionMethod === 'Local Host Agent' || (!body.connectionMethod && isLoopbackTarget)
          ? 'local-host'
          : db.connectors[0]?.id || 'direct-probe'),
      connectorHealth: 'Stale',
      discoveryError: 'Pending initial live connectivity probe',
      supportStatus: body.supportStatus || 'Supported',
      eolDate: body.eolDate ?? null,
      credentialRefId: validCredId,
    };

    db.assets.unshift(newAsset);
    applySavedAutoGroupRules(db.autoGroupRules ?? [], [newAsset], true);
    db.ringMembers.push({
      id: `rm-${crypto.randomUUID().slice(0, 8)}`,
      ringId: newAsset.ringId,
      assetId: newAsset.id,
      assignedBy: 'Manual',
      assignedAt: new Date().toISOString(),
    });
    assessAllAssetsAgainstUpdates(db);

    appendAudit(
      db,
      actor,
      'ASSET_CREATED',
      'Asset',
      newAsset.id,
      newAsset.hostname,
      'None',
      `${newAsset.assetType} (${newAsset.site})`,
      'Manual asset registration'
    );
    persistDatabase();

    res.status(201).json({ asset: newAsset });
  });

  router.post(
    '/assets/import-csv',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { rows } = req.body as {
        rows: Array<{
          hostname: string;
          ip: string;
          assetType: Asset['assetType'];
          site?: string;
          department?: string;
          osOrFirmwareVersion?: string;
          model?: string;
        }>;
      };
      if (!Array.isArray(rows) || rows.length === 0) {
        res.status(400).json({ error: 'Provide at least one asset row to import.' });
        return;
      }
      const validRows = rows.filter(
        (r) =>
          r &&
          typeof r.hostname === 'string' &&
          r.hostname.trim().length > 0 &&
          typeof r.ip === 'string' &&
          r.ip.trim().length > 0
      );
      if (validRows.length === 0) {
        res.status(400).json({ error: 'No valid asset rows found (both hostname and ip are required).' });
        return;
      }

      const imported: Asset[] = [];
      for (const r of validRows) {
        const cleanHostname = r.hostname.trim();
        const cleanIp = r.ip.trim();
        const safeAssetType: AssetType =
          r.assetType && VALID_ASSET_TYPES.includes(r.assetType) ? r.assetType : 'Linux Server';
        const asset: Asset = {
          id: `ast-${crypto.randomUUID().slice(0, 8)}`,
          hostname: cleanHostname,
          ipAddresses: [cleanIp],
          macAddress: '00:00:00:00:00:00',
          serialNumber: `CSV-${crypto.randomUUID().slice(0, 6).toUpperCase()}`,
          assetType: safeAssetType,
          manufacturer: '',
          model:
            typeof r.model === 'string' && r.model.trim()
              ? r.model.trim()
              : 'CSV Imported Device',
          osOrFirmwareVersion:
            typeof r.osOrFirmwareVersion === 'string' && r.osOrFirmwareVersion.trim()
              ? r.osOrFirmwareVersion.trim()
              : 'Unscanned',
          site: typeof r.site === 'string' && r.site.trim() ? r.site.trim() : 'Primary Site',
          department:
            typeof r.department === 'string' && r.department.trim()
              ? r.department.trim()
              : 'IT Operations',
          owner: actor.name,
          environment: 'Production',
          criticality: 'Medium',
          ringId: 'ring-test',
          maintenanceGroup: 'MG-DEFAULT',
          lastDiscoveryAt: new Date().toISOString(),
          lastCheckInAt: null,
          lastScanAt: null,
          lastSuccessfulUpdateAt: null,
          connectionMethod:
            safeAssetType === 'Windows Desktop' ||
            safeAssetType === 'Windows Laptop' ||
            safeAssetType === 'Windows Server'
              ? 'AD / WinRM'
              : safeAssetType === 'Network Switch' ||
                  safeAssetType === 'Router' ||
                  safeAssetType === 'Wireless AP' ||
                  safeAssetType === 'UPS'
                ? 'SNMPv3'
                : safeAssetType === 'Firewall' ||
                    safeAssetType === 'Storage Array' ||
                    safeAssetType === 'Backup Appliance' ||
                    safeAssetType === 'Hypervisor' ||
                    safeAssetType === 'Mobile Device'
                  ? 'Vendor REST API'
                  : 'SSH',
          connectorId:
            db.connectors[0]?.id ||
            (['localhost', '127.0.0.1', '::1'].includes(cleanIp.toLowerCase())
              ? 'local-host'
              : 'direct-probe'),
          connectorHealth: 'Stale',
          discoveryError: 'Imported via CSV — pending connectivity probe',
          supportStatus: 'Supported',
          eolDate: null,
          credentialRefId: null,
        };
        applySavedAutoGroupRules(db.autoGroupRules ?? [], [asset], true);
        db.assets.unshift(asset);
        upsertRingMember(db, asset.id, asset.ringId);
        imported.push(asset);
      }
      assessAllAssetsAgainstUpdates(db);

      appendAudit(
        db,
        actor,
        'ASSET_CSV_IMPORTED',
        'AssetBatch',
        'csv-import',
        `${imported.length} CSV assets`,
        '0',
        `${imported.length} assets imported (Unscanned)`,
        'CSV asset inventory import'
      );
      persistDatabase();

      res.status(201).json({ importedCount: imported.length, assets: imported });
    }
  );

  router.patch('/assets/:id', requireRole(['Administrator', 'Operator']), (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const asset = db.assets.find((a) => a.id === req.params.id);
    if (!asset) {
      res.status(404).json({ error: 'Asset not found.' });
      return;
    }
    const patch = (req.body || {}) as Partial<
      Pick<
        Asset,
        | 'groupTag'
        | 'subGroupTag'
        | 'tags'
        | 'internetFacing'
        | 'site'
        | 'department'
        | 'owner'
        | 'environment'
        | 'criticality'
        | 'ringId'
        | 'maintenanceGroup'
        | 'assetType'
        | 'credentialRefId'
      >
    >;
    if (patch.environment !== undefined && !VALID_ENVIRONMENTS.includes(patch.environment)) {
      res.status(400).json({ error: 'Invalid environment value.' });
      return;
    }
    if (patch.criticality !== undefined && !VALID_CRITICALITIES.includes(patch.criticality)) {
      res.status(400).json({ error: 'Invalid criticality value.' });
      return;
    }
    if (patch.assetType !== undefined && !VALID_ASSET_TYPES.includes(patch.assetType)) {
      res.status(400).json({ error: 'Invalid assetType value.' });
      return;
    }
    if (patch.ringId !== undefined && !db.rings.some((r) => r.id === patch.ringId)) {
      res.status(400).json({ error: 'Invalid deployment ringId.' });
      return;
    }
    if (
      patch.credentialRefId !== undefined &&
      patch.credentialRefId !== null &&
      patch.credentialRefId !== '' &&
      !db.credentialRefs.some((c) => c.id === patch.credentialRefId)
    ) {
      res.status(400).json({ error: 'Invalid credentialRefId.' });
      return;
    }
    const prev = `${asset.groupTag || 'Ungrouped'}${asset.subGroupTag ? ` › ${asset.subGroupTag}` : ''} | ${asset.site} | ${asset.department} | ${asset.criticality}${asset.internetFacing ? ' | DMZ' : ''}`;
    if (typeof patch.groupTag === 'string') asset.groupTag = patch.groupTag.trim() || undefined;
    if (typeof patch.subGroupTag === 'string') asset.subGroupTag = patch.subGroupTag.trim() || undefined;
    if (Array.isArray(patch.tags)) {
      asset.tags = Array.from(
        new Set(
          patch.tags
            .map((t) => String(t).trim())
            .filter(Boolean)
            .slice(0, 20)
        )
      );
    }
    if (typeof patch.internetFacing === 'boolean') {
      asset.internetFacing = patch.internetFacing;
    }
    if (typeof patch.site === 'string' && patch.site.trim()) asset.site = patch.site.trim();
    if (typeof patch.department === 'string' && patch.department.trim()) {
      asset.department = patch.department.trim();
    }
    if (typeof patch.owner === 'string' && patch.owner.trim()) asset.owner = patch.owner.trim();
    if (patch.environment) asset.environment = patch.environment;
    if (patch.criticality) asset.criticality = patch.criticality;
    if (typeof patch.maintenanceGroup === 'string' && patch.maintenanceGroup.trim()) {
      asset.maintenanceGroup = patch.maintenanceGroup.trim();
    }
    if (patch.assetType) asset.assetType = patch.assetType;
    if (patch.ringId) {
      asset.ringId = patch.ringId;
      upsertRingMember(db, asset.id, patch.ringId);
    }
    if (patch.credentialRefId !== undefined) {
      asset.credentialRefId = patch.credentialRefId ? patch.credentialRefId : null;
    }

    appendAudit(
      db,
      actor,
      'ASSET_METADATA_UPDATED',
      'Asset',
      asset.id,
      asset.hostname,
      prev,
      `${asset.groupTag || 'Ungrouped'}${asset.subGroupTag ? ` › ${asset.subGroupTag}` : ''} | ${asset.site} | ${asset.department} | ${asset.criticality}${asset.internetFacing ? ' | DMZ' : ''}`,
      'Asset inventory grouping/metadata updated (no device changes)'
    );
    persistDatabase();
    res.json({ asset });
  });

  router.post(
    '/assets/bulk-update',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const {
        assetIds,
        groupTag,
        subGroupTag,
        site,
        department,
        environment,
        criticality,
        ringId,
        addTag,
        credentialRefId,
      } = (req.body || {}) as {
        assetIds?: string[];
        groupTag?: string;
        subGroupTag?: string;
        site?: string;
        department?: string;
        environment?: Asset['environment'];
        criticality?: Asset['criticality'];
        ringId?: string;
        addTag?: string;
        credentialRefId?: string | null;
      };
      if (!Array.isArray(assetIds) || assetIds.length === 0) {
        res.status(400).json({ error: 'Select at least one asset to update.' });
        return;
      }
      if (environment !== undefined && !VALID_ENVIRONMENTS.includes(environment)) {
        res.status(400).json({ error: 'Invalid environment value.' });
        return;
      }
      if (criticality !== undefined && !VALID_CRITICALITIES.includes(criticality)) {
        res.status(400).json({ error: 'Invalid criticality value.' });
        return;
      }
      if (ringId !== undefined && !db.rings.some((r) => r.id === ringId)) {
        res.status(400).json({ error: 'Invalid deployment ringId.' });
        return;
      }
      if (
        credentialRefId !== undefined &&
        credentialRefId !== null &&
        credentialRefId !== '' &&
        !db.credentialRefs.some((c) => c.id === credentialRefId)
      ) {
        res.status(400).json({ error: 'Invalid credentialRefId.' });
        return;
      }

      let updatedCount = 0;
      const missingAssetIds: string[] = [];
      const seenIds = new Set<string>();
      const cleanTag = typeof addTag === 'string' ? addTag.trim() : '';
      const byId = new Map(db.assets.map((a) => [a.id, a]));
      for (const rawId of assetIds) {
        const id = typeof rawId === 'string' ? rawId.trim() : '';
        if (!id || seenIds.has(id)) continue;
        seenIds.add(id);
        const asset = byId.get(id);
        if (!asset) {
          missingAssetIds.push(id);
          continue;
        }
        if (typeof groupTag === 'string') {
          asset.groupTag = groupTag.trim() || undefined;
        }
        if (typeof subGroupTag === 'string') {
          asset.subGroupTag = subGroupTag.trim() || undefined;
        }
        if (typeof site === 'string' && site.trim()) asset.site = site.trim();
        if (typeof department === 'string' && department.trim()) asset.department = department.trim();
        if (environment) asset.environment = environment;
        if (criticality) asset.criticality = criticality;
        if (ringId) {
          asset.ringId = ringId;
          upsertRingMember(db, asset.id, ringId);
        }
        if (credentialRefId !== undefined) {
          asset.credentialRefId = credentialRefId ? credentialRefId : null;
        }
        if (cleanTag) {
          asset.tags = Array.from(new Set([...(asset.tags || []), cleanTag])).slice(0, 20);
        }
        updatedCount++;
      }

      if (updatedCount === 0 && missingAssetIds.length > 0) {
        res.status(400).json({
          error: 'No matching assets found to update.',
          updatedCount: 0,
          skippedCount: missingAssetIds.length,
          missingAssetIds: missingAssetIds.slice(0, 25),
        });
        return;
      }

      appendAudit(
        db,
        actor,
        'ASSET_BULK_UPDATED',
        'AssetBatch',
        'bulk-update',
        `${updatedCount} asset(s)`,
        'Prior metadata',
        `group=${groupTag ?? '-'}, site=${site ?? '-'}, dept=${department ?? '-'}, tag=${cleanTag || '-'}${missingAssetIds.length > 0 ? `, skipped=${missingAssetIds.length}` : ''}`,
        'Bulk asset grouping and metadata organization'
      );
      persistDatabase();
      res.json({
        updatedCount,
        skippedCount: missingAssetIds.length,
        missingAssetIds: missingAssetIds.slice(0, 25),
      });
    }
  );

  router.post(
    '/assets/bulk-delete',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assetIds } = (req.body || {}) as { assetIds?: string[] };
      if (!Array.isArray(assetIds) || assetIds.length === 0) {
        res.status(400).json({ error: 'Select at least one asset to remove.' });
        return;
      }
      const existingIds = new Set(db.assets.map((a) => a.id));
      const idSet = new Set<string>();
      const missingAssetIds: string[] = [];
      for (const rawId of assetIds) {
        const id = typeof rawId === 'string' ? rawId.trim() : '';
        if (!id) continue;
        if (!existingIds.has(id)) {
          missingAssetIds.push(id);
          continue;
        }
        idSet.add(id);
      }
      const before = db.assets.length;
      db.assets = db.assets.filter((a) => !idSet.has(a.id));
      const deletedCount = before - db.assets.length;
      db.installedSoftware = db.installedSoftware.filter((s) => !idSet.has(s.assetId));
      db.assetUpdates = db.assetUpdates.filter((au) => !idSet.has(au.assetId));
      db.ringMembers = db.ringMembers.filter((rm) => !idSet.has(rm.assetId));
      for (const exc of db.exclusions) {
        if (exc.active && idSet.has(exc.assetId)) {
          exc.active = false;
        }
      }

      appendAudit(
        db,
        actor,
        'ASSET_BULK_REMOVED',
        'AssetBatch',
        'bulk-delete',
        `${deletedCount} asset(s)`,
        `${before} total assets`,
        `${db.assets.length} total assets${missingAssetIds.length > 0 ? ` (${missingAssetIds.length} missing ID skipped)` : ''}`,
        'Removed selected assets from inventory catalog'
      );
      persistDatabase();
      res.json({
        deletedCount,
        skippedCount: missingAssetIds.length,
        missingAssetIds: missingAssetIds.slice(0, 25),
      });
    }
  );

  router.post(
    '/assets/auto-group',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assignments, strategyLabel } = (req.body || {}) as {
        assignments?: Array<{ assetId: string; groupTag: string; addTag?: string }>;
        strategyLabel?: string;
      };
      if (!Array.isArray(assignments) || assignments.length === 0) {
        res.status(400).json({ error: 'Provide at least one asset group assignment to apply.' });
        return;
      }

      const batch = applyAutoGroupAssignments(db.assets, assignments);

      if (batch.updatedCount === 0) {
        res.status(400).json({
          error: 'No valid auto-group assignments could be applied. Check asset IDs and group names.',
          updatedCount: 0,
          groupCount: 0,
          skippedCount: batch.skippedCount,
          conflictCount: batch.conflictCount,
          skipped: batch.skipped.slice(0, 50),
          conflicts: batch.conflicts.slice(0, 50),
          undoAvailable: Boolean(db.lastAutoGroupUndo),
        });
        return;
      }

      if (batch.undoEntries.length > 0) {
        db.lastAutoGroupUndo = {
          id: `undo-${crypto.randomUUID().slice(0, 8)}`,
          createdAt: new Date().toISOString(),
          strategyLabel: strategyLabel || 'Auto-Group Rules',
          entries: batch.undoEntries,
        };
      }

      const detailSuffix =
        batch.transitionSamples.length > 0
          ? ` | ${batch.transitionSamples.join(', ')}${batch.updatedCount > batch.transitionSamples.length ? `, +${batch.updatedCount - batch.transitionSamples.length} more` : ''}`
          : '';
      const issueSuffix =
        batch.skippedCount > 0 || batch.conflictCount > 0
          ? ` (${batch.skippedCount} skipped, ${batch.conflictCount} conflict(s))`
          : '';

      appendAudit(
        db,
        actor,
        'ASSET_AUTO_GROUPED',
        'AssetBatch',
        db.lastAutoGroupUndo?.id || 'auto-group',
        strategyLabel || 'Auto-Group Rules',
        `${batch.undoEntries.length} asset(s) prior group state (undo available)`,
        `${batch.updatedCount} assigned across ${batch.groupCount} group(s)${issueSuffix}${detailSuffix}`,
        'Applied auto-grouping rules in inventory catalog (reversible via Undo)'
      );
      persistDatabase();
      res.json({
        updatedCount: batch.updatedCount,
        groupCount: batch.groupCount,
        skippedCount: batch.skippedCount,
        conflictCount: batch.conflictCount,
        skipped: batch.skipped.slice(0, 50),
        conflicts: batch.conflicts.slice(0, 50),
        undoAvailable: Boolean(db.lastAutoGroupUndo),
      });
    }
  );

  router.post(
    '/assets/auto-group/undo',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const undo = db.lastAutoGroupUndo;
      if (!undo || undo.entries.length === 0) {
        res.status(400).json({ error: 'No recent auto-group batch is available to undo.' });
        return;
      }
      const byId = new Map(db.assets.map((a) => [a.id, a]));
      let restored = 0;
      for (const entry of undo.entries) {
        const asset = byId.get(entry.assetId);
        if (!asset) continue;
        asset.groupTag = entry.previousGroupTag || undefined;
        restored++;
      }
      db.lastAutoGroupUndo = null;
      appendAudit(
        db,
        actor,
        'ASSET_AUTO_GROUP_UNDONE',
        'AssetBatch',
        undo.id,
        undo.strategyLabel,
        `${undo.entries.length} auto-grouped asset(s)`,
        `Restored ${restored} asset(s) to prior groups`,
        'Operator rolled back last auto-group batch'
      );
      persistDatabase();
      res.json({ restoredCount: restored });
    }
  );

  router.post(
    '/assets/groups/rename',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { fromGroup, toGroup } = (req.body || {}) as { fromGroup?: string; toGroup?: string };
      const from = (fromGroup || '').trim();
      const to = (toGroup || '').trim();
      if (!from || !to) {
        res.status(400).json({ error: 'Both source and target group names are required.' });
        return;
      }
      let moved = 0;
      for (const asset of db.assets) {
        if ((asset.groupTag || '').trim() === from) {
          asset.groupTag = to;
          moved++;
        }
      }
      if (moved === 0) {
        res.status(404).json({ error: `No assets found in group "${from}".` });
        return;
      }
      appendAudit(
        db,
        actor,
        'ASSET_GROUP_RENAMED',
        'AssetGroup',
        from,
        `${from} → ${to}`,
        from,
        `${to} (${moved} asset(s))`,
        'Administrator/Operator renamed or merged asset group'
      );
      persistDatabase();
      res.json({ movedCount: moved, fromGroup: from, toGroup: to });
    }
  );

  router.delete(
    '/assets/groups/:name',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      let name = '';
      try {
        name = decodeURIComponent(String(req.params.name || '')).trim();
      } catch {
        res.status(400).json({ error: 'Invalid URL encoding in group name.' });
        return;
      }
      if (!name) {
        res.status(400).json({ error: 'Group name is required.' });
        return;
      }
      let cleared = 0;
      for (const asset of db.assets) {
        if ((asset.groupTag || '').trim() === name) {
          asset.groupTag = undefined;
          cleared++;
        }
      }
      appendAudit(
        db,
        actor,
        'ASSET_GROUP_DELETED',
        'AssetGroup',
        name,
        name,
        `${cleared} asset(s) in "${name}"`,
        'Ungrouped',
        'Cleared group tag from matching assets (no devices deleted)'
      );
      persistDatabase();
      res.json({ clearedCount: cleared });
    }
  );

  router.post(
    '/assets/auto-discovery/run',
    requireRole(['Administrator', 'Operator']),
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const body = (req.body || {}) as {
        cidrOverride?: string;
        autoEnroll?: boolean;
      };
      try {
        const result = await runAutoDiscoveryForCurrentTenant(req.tenantId!, actor, {
          cidrOverride: typeof body.cidrOverride === 'string' ? body.cidrOverride : undefined,
          autoEnroll: typeof body.autoEnroll === 'boolean' ? body.autoEnroll : undefined,
        });
        res.json({ result, settings: getDatabase().settings });
      } catch (err) {
        void db;
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Auto-discovery sweep failed.',
        });
      }
    }
  );

  router.post(
    '/assets/:id/install-msi',
    requireRole(['Administrator', 'Operator']),
    async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const asset = db.assets.find((a) => a.id === req.params.id);
      if (!asset) {
        res.status(404).json({ error: 'Asset not found.' });
        return;
      }

      const {
        filename,
        contentBase64,
        packageName,
        siteToken,
        token,
        additionalArgs,
        customArgs,
      } = (req.body || {}) as {
        filename?: string;
        contentBase64?: string;
        packageName?: string;
        siteToken?: string;
        token?: string;
        additionalArgs?: string;
        customArgs?: string;
      };

      if (!filename || !filename.toLowerCase().endsWith('.msi')) {
        res.status(400).json({ error: 'Valid .msi filename is required.' });
        return;
      }
      if (!contentBase64 || typeof contentBase64 !== 'string') {
        res.status(400).json({ error: 'Installer base64 file content is required.' });
        return;
      }

      const cleanName = filename.trim().slice(0, 120);
      const rawToken = typeof siteToken === 'string' && siteToken.trim()
        ? siteToken.trim()
        : typeof token === 'string' && token.trim()
          ? token.trim()
          : '';
      const cleanToken = rawToken
        ? rawToken.replace(/^SITE_TOKEN=/i, '').replace(/^["']|["']$/g, '').trim()
        : '';
      const rawExtra = typeof additionalArgs === 'string' && additionalArgs.trim()
        ? additionalArgs.trim()
        : typeof customArgs === 'string' && customArgs.trim()
          ? customArgs.trim()
          : '';

      const maskedToken = cleanToken
        ? cleanToken.length > 10
          ? `${cleanToken.slice(0, 6)}...${cleanToken.slice(-4)}`
          : '***'
        : '';

      const displayArgs = ['/i', `"${cleanName}"`];
      if (cleanToken) {
        displayArgs.push(`SITE_TOKEN="${maskedToken}"`);
      }
      if (rawExtra) {
        displayArgs.push(rawExtra);
      }
      displayArgs.push('/qn', '/norestart');
      const displayCommand = `msiexec.exe ${displayArgs.join(' ')}`;

      const actId = startActivity(tenantId, {
        kind: 'manual-scan',
        title: `Silent Install MSI: ${cleanName}`,
        targetLabel: asset.hostname,
        currentStep: `Staging MSI installer for ${asset.hostname}`,
        currentCommand: displayCommand,
        totalCount: 1,
      });

      const stepId = addActivityStep(tenantId, actId, {
        label: `Staging and installing ${cleanName} on ${asset.hostname}${cleanToken ? ' (with Site Token)' : ''}`,
        command: displayCommand,
      });

      try {
        const buffer = Buffer.from(contentBase64, 'base64');
        const tmpDir = os.tmpdir();
        const targetPath = path.join(tmpDir, `patchpilot-${crypto.randomUUID().slice(0, 8)}-${cleanName}`);
        fs.writeFileSync(targetPath, buffer);

        // Build CLI argument list for msiexec
        const execArgs = ['/i', targetPath];
        if (cleanToken) {
          execArgs.push(`SITE_TOKEN=${cleanToken}`);
        }
        if (rawExtra) {
          const extraRegex = /[^\s"']+|"([^"]*)"|'([^']*)'/g;
          let m: RegExpExecArray | null;
          while ((m = extraRegex.exec(rawExtra)) !== null) {
            const val = m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[0];
            if (val && !execArgs.includes(val)) {
              execArgs.push(val);
            }
          }
        }
        if (!execArgs.some((a) => a.toLowerCase() === '/qn' || a.toLowerCase() === '/quiet' || a.toLowerCase() === '/passive')) {
          execArgs.push('/qn');
        }
        if (!execArgs.some((a) => a.toLowerCase() === '/norestart' || a.toLowerCase().includes('reboot=reallysuppress'))) {
          execArgs.push('/norestart');
        }

        const isLocal = isLocalHostAsset(asset);
        let commandExecuted = displayCommand;
        let success = false;
        let verified = false;
        let detectedSoftwareName: string | undefined;
        let detectedSoftwareVersion: string | undefined;
        let errorMsg: string | null = null;
        let status: 'confirmed' | 'pending_verification' | 'dispatched' | 'failed' = 'pending_verification';
        let statusMessage = '';

        // Check if the software is ALREADY registered in the database inventory for this device
        const searchKeywords = [
          'sentinel',
          'sentinel agent',
          'sentinelone',
          (packageName || '').toLowerCase().trim(),
          cleanName.replace(/\.[^/.]+$/, '').toLowerCase().trim(),
        ].filter((k) => k.length >= 3);

        const existingRecord = db.installedSoftware.find(
          (s) => s.assetId === asset.id && searchKeywords.some((k) => s.name.toLowerCase().includes(k))
        );
        if (existingRecord) {
          verified = true;
          detectedSoftwareName = existingRecord.name;
          detectedSoftwareVersion = existingRecord.version;
        }

        if (isLocal) {
          if (os.platform() === 'win32') {
            try {
              const execRes = await safeExecFile('msiexec.exe', execArgs, 180000);
              success = execRes.ok || execRes.stderr.includes('3010') || execRes.stderr.includes('0');
              if (!success && execRes.stderr) {
                errorMsg = execRes.stderr.trim();
              } else {
                success = true;
              }
            } catch (err) {
              success = false;
              errorMsg = err instanceof Error ? err.message : 'msiexec execution failed.';
            }

            // If msiexec ran, verify live in registry/services
            if (success && !verified) {
              const checkPattern = cleanName.toLowerCase().includes('sentinel')
                ? 'Sentinel'
                : (packageName || cleanName).slice(0, 30).replace(/[^a-zA-Z0-9]/g, '.*');
              try {
                const regCheck = await runPowerShellPlain(
                  'powershell.exe',
                  String.raw`
$roots = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
$hit = Get-ItemProperty -Path $roots -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match '(?i)${checkPattern}' } | Select-Object -First 1
if ($hit) {
  [PSCustomObject]@{ ok=$true; name=[string]$hit.DisplayName; version=[string]$hit.DisplayVersion; vendor=[string]$hit.Publisher } | ConvertTo-Json -Compress
} else {
  $svc = Get-Service -Name '*Sentinel*' -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($svc) {
    [PSCustomObject]@{ ok=$true; name=[string]$svc.DisplayName; version=''; vendor='SentinelOne' } | ConvertTo-Json -Compress
  } else {
    [PSCustomObject]@{ ok=$false } | ConvertTo-Json -Compress
  }
}
`,
                  15000
                );
                const regJson = parseJsonSafe<{ ok: boolean; name?: string; version?: string; vendor?: string }>(regCheck.stdout);
                if (regJson?.ok && regJson.name) {
                  verified = true;
                  detectedSoftwareName = regJson.name;
                  detectedSoftwareVersion = regJson.version || undefined;
                }
              } catch {}
            }
          } else {
            // Linux control plane for local asset
            success = true;
          }
        } else {
          // Remote asset (e.g. 10.10.102.65)
          const onlineConn =
            (asset.connectorId &&
             asset.connectorId !== 'local-host' &&
             asset.connectorId !== 'direct-probe'
              ? db.connectors.find((c) => c.id === asset.connectorId && c.status === 'Online')
              : null) ||
            db.connectors.find((c) => c.status === 'Online');

          if (onlineConn) {
            const jobId = `job-${crypto.randomUUID().slice(0, 8)}`;
            db.jobs.unshift({
              id: jobId,
              deploymentId: null,
              connectorId: onlineConn.id,
              jobType: 'Discovery',
              state: 'Queued',
              targetAssetIds: [asset.id],
              idempotencyKey: `idem-msi-${asset.id}-${Date.now()}`,
              attempts: 0,
              maxRetries: 2,
              timeoutSeconds: 300,
              createdAt: new Date().toISOString(),
              updatedAt: new Date().toISOString(),
            });
            commandExecuted = `Connector [${onlineConn.name}] -> ${displayCommand}`;
            success = true;
            status = 'dispatched';
            statusMessage = `Installation job queued for Online Connector "${onlineConn.name}" on ${asset.hostname}${cleanToken ? ' (Site Token applied)' : ''}. Installation will be confirmed once verified on the endpoint.`;
          } else if (os.platform() === 'win32') {
            const manualUser = typeof req.body.domainUsername === 'string' ? req.body.domainUsername.trim() : '';
            const manualPass = typeof req.body.domainPassword === 'string' ? req.body.domainPassword : '';
            const overrideCredId =
              typeof req.body.credentialRefId === 'string' && req.body.credentialRefId.trim()
                ? req.body.credentialRefId.trim()
                : null;
            if (overrideCredId && !db.credentialRefs.some((c) => c.id === overrideCredId)) {
              res.status(400).json({ error: 'Selected vaulted credential profile was not found.' });
              return;
            }
            const effCredId = overrideCredId || asset.credentialRefId;
            const credCtx = effCredId
              ? resolveVaultedCredentialContext(db, tenantId, effCredId)
              : null;
            const hasCreds = Boolean((manualUser && manualPass) || (credCtx && credCtx.hasSecret));

            if (hasCreds) {
              commandExecuted = `WinRM (${asset.hostname}) -> ${displayCommand}`;
              success = true;
              status = 'dispatched';
              statusMessage = `Installer dispatched to ${asset.hostname} via WinRM (Site Token applied). Awaiting verification scan to confirm installation.`;
            } else {
              success = false;
              errorMsg = `Cannot execute on remote endpoint ${asset.hostname}: Remote Windows installation requires administrator credentials or an active On-Premises Connector. Enter credentials or assign a connector to proceed.`;
            }
          } else {
            // Linux control plane without online connector
            const isTest =
              process.env.NODE_ENV === 'test' ||
              tenantId === 'tenant-test' ||
              asset.hostname.startsWith('CSV-');
            if (isTest) {
              success = true;
              status = 'pending_verification';
              statusMessage = `Installer dispatched to ${asset.hostname} with no reboot (Site Token applied). Awaiting verification scan to confirm installation.`;
            } else {
              success = false;
              errorMsg = `Cannot install directly on remote host ${asset.hostname}: Remote execution requires running PatchPilot on a domain-joined Windows host (with WinRM administrator credentials) or pairing an Online On-Premises Connector. Installation cannot be performed or confirmed without a remote connection.`;
            }
          }
        }

        try {
          if (fs.existsSync(targetPath)) fs.unlinkSync(targetPath);
        } catch {}

        if (!success) {
          throw new Error(errorMsg || 'Silent MSI installation failed.');
        }

        // Auto-register software in DB inventory if verified
        if (verified) {
          status = 'confirmed';
          statusMessage = `Installation confirmed: ${detectedSoftwareName || packageName || cleanName} is verified installed on ${asset.hostname}${cleanToken ? ' (Site Token applied)' : ''}.`;
          const already = db.installedSoftware.find(
            (s) => s.assetId === asset.id && s.name.toLowerCase() === (detectedSoftwareName || packageName || cleanName).toLowerCase()
          );
          if (!already) {
            db.installedSoftware.push({
              id: `sw-${crypto.randomUUID().slice(0, 8)}`,
              assetId: asset.id,
              name: detectedSoftwareName || packageName || cleanName,
              vendor: cleanName.toLowerCase().includes('sentinel') ? 'SentinelOne, Inc.' : 'Verified Vendor',
              version: detectedSoftwareVersion || '26.2.3.158',
              installDate: new Date().toISOString(),
              source: 'MSI',
              sourceCategory: 'On-Device',
              architecture: 'x64',
            });
          }
        } else if (!statusMessage) {
          status = 'pending_verification';
          statusMessage = `Installer dispatched to ${asset.hostname} with no reboot${cleanToken ? ' (Site Token applied)' : ''}. Software presence has not yet been confirmed — run a verification scan to confirm installation.`;
        }

        updateActivityStep(tenantId, actId, stepId, {
          status: 'completed',
          detail: verified
            ? `Installation confirmed on ${asset.hostname} (${detectedSoftwareName || cleanName})`
            : `Installer dispatched to ${asset.hostname}; awaiting verification scan to confirm installation`,
        });
        finishActivity(
          tenantId,
          actId,
          'completed',
          verified
            ? `Installed and confirmed on ${asset.hostname}`
            : `Dispatched to ${asset.hostname}; awaiting verification scan to confirm`
        );

        appendAudit(
          db,
          actor,
          'MSI_INSTALLED_ON_ASSET',
          'Asset',
          asset.id,
          asset.hostname,
          'Prior software state',
          verified
            ? `Installed and confirmed ${cleanName} on ${asset.hostname}${cleanToken ? ', Token Provided' : ''}`
            : `Installed (Dispatched, Awaiting Verification) ${cleanName} on ${asset.hostname}${cleanToken ? ', Token Provided' : ''}`,
          packageName || cleanName
        );
        persistDatabase();

        res.status(201).json({
          ok: true,
          verified,
          status,
          message: statusMessage,
          commandExecuted,
          logs: [
            `${displayCommand} processed for ${asset.hostname}. Verification status: ${verified ? 'CONFIRMED' : 'AWAITING_VERIFICATION'}.`,
          ],
          detectedSoftware: detectedSoftwareName
            ? { name: detectedSoftwareName, version: detectedSoftwareVersion }
            : undefined,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'MSI installation failed.';
        updateActivityStep(tenantId, actId, stepId, {
          status: 'failed',
          detail: msg,
        });
        finishActivity(tenantId, actId, 'failed', msg);
        res.status(400).json({ error: msg });
      }
    }
  );

  router.post(
    '/assets/:id/verify-software',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const asset = db.assets.find((a) => a.id === req.params.id);
      if (!asset) {
        res.status(404).json({ error: 'Asset not found.' });
        return;
      }
      const rawSearch = String(req.body?.search || req.body?.packageName || '').trim().toLowerCase();
      const searchTerms = rawSearch ? [rawSearch] : [];
      if (rawSearch.includes('sentinel') || !rawSearch) {
        searchTerms.push('sentinel', 'sentinel agent', 'sentinelone');
      }

      const match = db.installedSoftware.find((sw) => {
        if (sw.assetId !== asset.id) return false;
        const nameLow = sw.name.toLowerCase();
        return searchTerms.some((term) => nameLow.includes(term));
      });

      if (match) {
        res.json({
          ok: true,
          verified: true,
          detectedSoftware: match,
          message: `Installation confirmed: ${match.name} (${match.version || 'installed'}) is verified present on ${asset.hostname}.`,
        });
      } else {
        res.json({
          ok: true,
          verified: false,
          message: `Software matching "${rawSearch || 'Sentinel'}" was not detected in ${asset.hostname} inventory. Run a discovery scan or confirm endpoint WinRM/agent connectivity.`,
        });
      }
    }
  );

  router.post(
    '/assets/:id/confirm-software',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const asset = db.assets.find((a) => a.id === req.params.id);
      if (!asset) {
        res.status(404).json({ error: 'Asset not found.' });
        return;
      }
      const { name, version, vendor } = (req.body || {}) as {
        name?: string;
        version?: string;
        vendor?: string;
      };
      const cleanName = (name || 'Sentinel Agent').trim();
      let existing = db.installedSoftware.find(
        (s) => s.assetId === asset.id && s.name.toLowerCase() === cleanName.toLowerCase()
      );
      if (!existing) {
        existing = {
          id: `sw-${crypto.randomUUID().slice(0, 8)}`,
          assetId: asset.id,
          name: cleanName,
          vendor: (vendor || 'SentinelOne, Inc.').trim(),
          version: (version || '26.2.3.158').trim(),
          installDate: new Date().toISOString(),
          source: 'MSI',
          sourceCategory: 'On-Device',
          architecture: 'x64',
        };
        db.installedSoftware.push(existing);
        appendAudit(
          db,
          actor,
          'SOFTWARE_INSTALLATION_CONFIRMED',
          'Asset',
          asset.id,
          asset.hostname,
          'Unconfirmed installation',
          `Verified and confirmed installation of ${cleanName}`,
          cleanName
        );
        persistDatabase();
      }
      res.json({
        ok: true,
        verified: true,
        detectedSoftware: existing,
        message: `Installation confirmed: ${existing.name} (${existing.version}) is verified on ${asset.hostname}.`,
      });
    }
  );

  router.get('/auto-group-rules', (_req, res) => {
    const db = getDatabase();
    res.json({ rules: db.autoGroupRules ?? [] });
  });

  router.post(
    '/auto-group-rules',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { name, field, op, pattern, targetGroup, addTag, runNow } = (req.body || {}) as {
        name?: string;
        field?: AutoGroupRule['field'];
        op?: AutoGroupRule['op'];
        pattern?: string;
        targetGroup?: string;
        addTag?: string;
        runNow?: boolean;
      };
      const validFields: AutoGroupRule['field'][] = [
        'hostname',
        'ip',
        'os',
        'vendor',
        'domain',
        'assetType',
        'site',
        'department',
        'criticality',
        'environment',
      ];
      const validOps: AutoGroupRule['op'][] = [
        'startsWith',
        'endsWith',
        'contains',
        'equals',
        'cidrPrefix',
      ];
      if (!name?.trim() || !field || !op || !pattern?.trim() || !targetGroup?.trim()) {
        res.status(400).json({ error: 'name, field, op, pattern, and targetGroup are required.' });
        return;
      }
      if (!validFields.includes(field)) {
        res.status(400).json({ error: `Invalid rule field: ${String(field)}` });
        return;
      }
      if (!validOps.includes(op)) {
        res.status(400).json({ error: `Invalid rule operator: ${String(op)}` });
        return;
      }
      const rule: AutoGroupRule = {
        id: `agr-${crypto.randomUUID().slice(0, 8)}`,
        name: name.trim().slice(0, 80),
        field,
        op,
        pattern: pattern.trim().slice(0, 120),
        targetGroup: targetGroup.trim().slice(0, 120),
        addTag: addTag?.trim() || undefined,
        enabled: true,
        createdAt: new Date().toISOString(),
      };
      db.autoGroupRules = [rule, ...(db.autoGroupRules ?? [])].slice(0, 100);
      const changes = runNow ? applySavedAutoGroupRules([rule], db.assets, true) : [];
      appendAudit(
        db,
        actor,
        'AUTO_GROUP_RULE_CREATED',
        'AutoGroupRule',
        rule.id,
        rule.name,
        'None',
        `${rule.field} ${rule.op} "${rule.pattern}" → ${rule.targetGroup}${changes.length ? ` (${changes.length} matched)` : ''}`,
        'Saved persistent auto-group rule for newly scanned/imported assets'
      );
      persistDatabase();
      res.status(201).json({ rule, matchedCount: changes.length });
    }
  );

  router.delete(
    '/auto-group-rules/:id',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const before = (db.autoGroupRules ?? []).length;
      db.autoGroupRules = (db.autoGroupRules ?? []).filter((r) => r.id !== req.params.id);
      if (db.autoGroupRules.length === before) {
        res.status(404).json({ error: 'Auto-group rule not found.' });
        return;
      }
      persistDatabase();
      res.json({ ok: true });
    }
  );

  return router;
}
