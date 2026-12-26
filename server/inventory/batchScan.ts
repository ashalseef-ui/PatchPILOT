import os from 'node:os';
import crypto from 'node:crypto';
import type { Asset, InstalledSoftware, PatchPilotDatabase, ScanScope, UserAccount } from '../../shared/types/index.ts';
import { isLocalHostAsset, resolveAdapterForAsset } from '../adapters/index.ts';
import {
  addActivityStep,
  finishActivity,
  getActivityAbortSignal,
  isActivityCancelled,
  setActivityProgress,
  startActivity,
  updateActivityStep,
} from '../services/activityTracker.ts';
import { appendAudit, persistDatabase } from '../engine/context.ts';
import { recordDailyTrendSnapshot } from '../engine/reporting.ts';
import { assessAllAssetsAgainstUpdates, discoverLiveLocalHost } from '../feeds/index.ts';
import {
  applyCredentialVerificationStatus,
  discoverRemoteAssetWithCredential,
  formatFriendlyWindowsScanError,
  isWindowsAssetForAgentlessScan,
  resolveVaultedCredentialContext,
  type VaultedCredentialContext,
} from '../remote-scan/index.ts';
import { appendRemotePcLog } from '../patch-repo/index.ts';
import { scanLivePendingUpdatesForAsset } from '../routes/assets/helpers.ts';

interface InventoryScanBatchOptions {
  db: PatchPilotDatabase;
  tenantId: string;
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>;
  targets: Asset[];
  overrideCredId?: string | null;
  ephemeralDomainCtx?: VaultedCredentialContext | null;
  activityId?: string;
  ownActivity?: boolean;
  activityTitle?: string;
  auditAction?: string;
  auditReason?: string;
  signal?: AbortSignal;
  concurrency?: number;
  scanScope?: ScanScope;
}

interface InventoryScanBatchResult {
  discoveredCount: number;
  unreachableCount: number;
  queuedConnectorCount: number;
  credentialedCount: number;
  authFailedCount: number;
  inventoryWarningCount: number;
  lastInventoryWarning: string | null;
  lastError: string | null;
  softwareItemsCollected: number;
  matchedPairs: number;
  stopped: boolean;
  timestamp: string;
}

const MAX_SOFTWARE_PER_ASSET = 2500;

export async function runInventoryScanForTargets(
  opts: InventoryScanBatchOptions
): Promise<InventoryScanBatchResult> {
  const {
    db,
    tenantId,
    actor,
    targets,
    overrideCredId = null,
    ephemeralDomainCtx = null,
    ownActivity = !opts.activityId,
    activityTitle = 'Full Hardware & Software Inventory Scan',
    auditAction = 'DISCOVERY_SCAN_EXECUTED',
    auditReason = 'On-demand live host & credentialed protocol scan',
    concurrency = 8,
  } = opts;

  let discoveredCount = 0;
  let unreachableCount = 0;
  let queuedConnectorCount = 0;
  let credentialedCount = 0;
  let authFailedCount = 0;
  let inventoryWarningCount = 0;
  let lastInventoryWarning: string | null = null;
  let lastError: string | null = null;
  let softwareItemsCollected = 0;
  let stoppedByUser = false;

  if (opts.scanScope === 'compliance') {
    const matchedPairs = assessAllAssetsAgainstUpdates(db);
    recordDailyTrendSnapshot(db);
    persistDatabase();
    appendAudit(
      db,
      actor,
      'FLEET_COMPLIANCE_EVALUATED',
      'Asset',
      'fleet',
      'Fleet Threat Feed & Catalog Compliance',
      'Prior catalog state',
      `Evaluated ${targets.length} asset(s) against catalog: ${matchedPairs} update match(es) refreshed.`,
      opts.auditReason || 'Threat Feed & Catalog Compliance Scan'
    );
    if (ownActivity) {
      const compActId = startActivity(tenantId, {
        kind: 'manual-scan',
        title: activityTitle,
        targetLabel: targets.length === 1 ? targets[0].hostname : `${targets.length} device(s)`,
        currentStep: 'Re-evaluated fleet against catalog',
        currentCommand: 'Local threat-feed & catalog compliance matching',
        totalCount: 1,
      });
      setActivityProgress(tenantId, compActId, { completedCount: 1 });
      finishActivity(
        tenantId,
        compActId,
        'completed',
        `Evaluated ${targets.length} asset(s) · ${matchedPairs} update match(es)`
      );
    }
    return {
      discoveredCount: targets.length,
      unreachableCount: 0,
      queuedConnectorCount: 0,
      credentialedCount: 0,
      authFailedCount: 0,
      inventoryWarningCount: 0,
      lastInventoryWarning: null,
      lastError: null,
      softwareItemsCollected: 0,
      matchedPairs,
      stopped: false,
      timestamp: new Date().toISOString(),
    };
  }

  if (targets.length === 0) {
    return {
      discoveredCount: 0,
      unreachableCount: 0,
      queuedConnectorCount: 0,
      credentialedCount: 0,
      authFailedCount: 0,
      inventoryWarningCount: 0,
      lastInventoryWarning: null,
      lastError: null,
      softwareItemsCollected: 0,
      matchedPairs: assessAllAssetsAgainstUpdates(db),
      stopped: false,
      timestamp: new Date().toISOString(),
    };
  }

  const localTargets = targets.filter((a) => isLocalHostAsset(a));
  const remoteTargets = targets.filter((a) => !isLocalHostAsset(a));
  const targetLabel =
    targets.length === 1 ? targets[0].hostname : `${targets.length} device(s)`;

  const actId =
    opts.activityId ??
    startActivity(tenantId, {
      kind: 'manual-scan',
      title: activityTitle,
      targetLabel,
      currentStep: `Preparing scan for ${targetLabel}`,
      currentCommand: ephemeralDomainCtx
        ? 'Using inline Domain Login (memory only)'
        : 'Using saved credential profile or current Windows login',
      totalCount: targets.length,
    });

  const activitySignal = getActivityAbortSignal(tenantId, actId);
  const externalSignal = opts.signal;
  const combinedController = new AbortController();
  const abortCombined = () => {
    if (!combinedController.signal.aborted) combinedController.abort();
  };
  if (activitySignal?.aborted || externalSignal?.aborted) abortCombined();
  activitySignal?.addEventListener('abort', abortCombined, { once: true });
  externalSignal?.addEventListener('abort', abortCombined, { once: true });
  const scanSignal = combinedController.signal;

  let processedCount = 0;
  const isReachabilityOnly = opts.scanScope === 'reachability';
  const isPendingOnly = opts.scanScope === 'pending_updates';
  const isHardwareOnly = opts.scanScope === 'hardware';
  const isSoftwareOnly = opts.scanScope === 'software';

  try {
    for (const asset of localTargets) {
      if (scanSignal.aborted || isActivityCancelled(tenantId, actId)) {
        stoppedByUser = true;
        break;
      }
      const stepId = addActivityStep(tenantId, actId, {
        label: `Scanning local host ${asset.hostname}`,
        command: isReachabilityOnly
          ? 'Local host loopback reachability probe'
          : isPendingOnly
            ? 'Microsoft.Update.Session.Search + winget.exe upgrade'
            : os.platform() === 'win32'
              ? 'powershell.exe -> Local OS, hardware, drivers, KBs, software'
              : 'Local host OS & package inventory collector',
      });

      if (isReachabilityOnly) {
        asset.lastScanAt = new Date().toISOString();
        asset.lastCheckInAt = asset.lastScanAt;
        asset.connectorHealth = 'Healthy';
        asset.discoveryError = null;
        updateActivityStep(tenantId, actId, stepId, {
          status: 'completed',
          command: 'Local loopback',
          detail: 'Host online and responding',
        });
        processedCount++;
        if (ownActivity) {
          setActivityProgress(tenantId, actId, { completedCount: processedCount });
        }
        discoveredCount++;
        continue;
      }

      if (!isPendingOnly) {
        await discoverLiveLocalHost(db, asset);
        softwareItemsCollected += db.installedSoftware.filter((s) => s.assetId === asset.id).length;
      }

      if ((!opts.scanScope || opts.scanScope === 'all' || isPendingOnly) && os.platform() === 'win32' && !scanSignal.aborted && !isActivityCancelled(tenantId, actId)) {
        setActivityProgress(tenantId, actId, {
          currentStep: `Checking live updates on ${asset.hostname}`,
          currentCommand:
            'Microsoft.Update.Session.Search("IsInstalled=0 and IsHidden=0") + winget.exe upgrade --accept-source-agreements --disable-interactivity',
        });
        await scanLivePendingUpdatesForAsset(asset, null, true, undefined, scanSignal);
      }
      updateActivityStep(tenantId, actId, stepId, {
        status: asset.pendingUpdatesNote ? 'warning' : 'completed',
        detail: asset.pendingUpdatesNote || (
          isPendingOnly
            ? 'Pending Windows updates checked'
            : isHardwareOnly
              ? 'Local hardware & drivers collected'
              : isSoftwareOnly
                ? 'Local software & KBs collected'
                : 'Hardware, software & live updates collected'
        ),
      });
      processedCount++;
      if (ownActivity) {
        setActivityProgress(tenantId, actId, { completedCount: processedCount });
      }
      discoveredCount++;
    }

    const batchSize = Math.max(1, Math.min(concurrency, 16));
    for (let i = 0; i < remoteTargets.length; i += batchSize) {
      if (stoppedByUser || scanSignal.aborted || isActivityCancelled(tenantId, actId)) {
        stoppedByUser = true;
        break;
      }
      const batch = remoteTargets.slice(i, i + batchSize);
      const batchResults = await Promise.all(
        batch.map(async (asset) => {
          const targetHint = asset.hostname || asset.ipAddresses[0] || asset.id;
          if (isReachabilityOnly) {
            const stepId = addActivityStep(tenantId, actId, {
              label: `Probing reachability for ${targetHint}`,
              command: `TCP / ICMP network reachability probe -> ${targetHint}`,
            });
            const probeRes = await resolveAdapterForAsset(asset).discover(asset);
            return {
              asset,
              ctx: null,
              outcome: {
                result: probeRes,
                credentialUsed: false,
              },
              stepId,
            };
          }
          const ctx = overrideCredId
            ? resolveVaultedCredentialContext(db, tenantId, overrideCredId)
            : ephemeralDomainCtx ??
              resolveVaultedCredentialContext(db, tenantId, asset.credentialRefId);
          if (isPendingOnly) {
            const stepId = addActivityStep(tenantId, actId, {
              label: `Probing ${targetHint} for pending updates`,
              command: `TCP reachability probe -> ${targetHint} (followed by WUA / WinGet scan)`,
            });
            const probeRes = await resolveAdapterForAsset(asset).discover(asset);
            return {
              asset,
              ctx,
              outcome: {
                result: probeRes,
                credentialUsed: Boolean(ctx),
              },
              stepId,
            };
          }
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
          const outcome = await discoverRemoteAssetWithCredential(
            asset,
            ctx,
            (a) => resolveAdapterForAsset(a).discover(a),
            scanSignal
          );
          return { asset, ctx, outcome, stepId };
        })
      );

      for (const { asset, ctx, outcome, stepId } of batchResults) {
        const { result } = outcome;
        if (isReachabilityOnly) {
          asset.lastDiscoveryAt = result.timestamp;
          asset.lastScanAt = result.timestamp;
          if (result.reachable) {
            asset.lastCheckInAt = result.timestamp;
            asset.connectorHealth = 'Healthy';
            asset.discoveryError = null;
            discoveredCount++;
          } else {
            asset.connectorHealth = 'Unreachable';
            asset.discoveryError = result.error || 'Host unreachable during network probe';
            lastError = asset.discoveryError;
            unreachableCount++;
          }
          updateActivityStep(tenantId, actId, stepId, {
            status: result.reachable ? 'completed' : 'warning',
            command: result.adapterName,
            detail: result.reachable ? 'Online and responding' : (result.error || 'Host unreachable'),
          });
          processedCount++;
          if (ownActivity) {
            setActivityProgress(tenantId, actId, { completedCount: processedCount });
          }
          continue;
        }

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
          const isWinAsset = isWindowsAssetForAgentlessScan(asset);

          if (result.error) {
            asset.discoveryError = result.error;
            inventoryWarningCount++;
            lastInventoryWarning = result.error;
          } else if (!collectedAnyInventory && !asset.hardware && isWinAsset) {
            const targetHost = asset.hostname || asset.ipAddresses[0] || asset.id;
            const honestMsg =
              os.platform() !== 'win32'
                ? `${targetHost} is reachable on the network, but full Windows hardware/software inventory requires running SeefPatchPulse on a Windows host or pairing an online Windows On-Premises Connector.`
                : formatFriendlyWindowsScanError(null, {
                    host: targetHost,
                    hasCredentials: Boolean(ctx?.hasSecret),
                    reachable: true,
                    purpose: 'inventory',
                  });
            asset.discoveryError = honestMsg;
            inventoryWarningCount++;
            lastInventoryWarning = honestMsg;
          } else {
            asset.discoveryError = null;
          }

          if (outcome.collectedOsVersion) asset.osOrFirmwareVersion = outcome.collectedOsVersion;
          if (outcome.collectedModel) asset.model = outcome.collectedModel;
          if (outcome.collectedSerial) asset.serialNumber = outcome.collectedSerial;
          if (outcome.collectedPrimaryMac && outcome.collectedPrimaryMac !== '00:00:00:00:00:00') {
            asset.macAddress = outcome.collectedPrimaryMac;
          }
          if (!isSoftwareOnly && !isPendingOnly && outcome.collectedHardware) {
            asset.hardware = outcome.collectedHardware;
            if (outcome.collectedHardware.domainOrWorkgroup) {
              asset.adMetadata = {
                ...asset.adMetadata,
                domain: asset.adMetadata?.domain || outcome.collectedHardware.domainOrWorkgroup,
              };
            }
          }
          if (!isHardwareOnly && !isPendingOnly && outcome.collectedSoftware && outcome.collectedSoftware.length > 0) {
            db.installedSoftware = db.installedSoftware.filter((s) => s.assetId !== asset.id);
            const swRows: InstalledSoftware[] = outcome.collectedSoftware
              .slice(0, MAX_SOFTWARE_PER_ASSET)
              .map((p) => ({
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
            softwareItemsCollected += swRows.length;
          }

          const swCount = isHardwareOnly || isPendingOnly ? 0 : (outcome.collectedSoftware?.length ?? 0);
          const drvCount = isSoftwareOnly || isPendingOnly ? 0 : (outcome.collectedHardware?.drivers?.length ?? 0);
          updateActivityStep(tenantId, actId, stepId, {
            status:
              result.error || (!isPendingOnly && !collectedAnyInventory && !asset.hardware && isWinAsset)
                ? 'warning'
                : 'completed',
            command: result.adapterName,
            detail: asset.discoveryError
              ? asset.discoveryError
              : isPendingOnly
                ? `${result.adapterName} · ready for pending updates check`
                : `${result.adapterName}${swCount ? ` · ${swCount} apps/KBs` : ''}${drvCount ? ` · ${drvCount} drivers` : ''}`,
          });
          appendRemotePcLog({
            db,
            tenantId,
            asset,
            category: 'scan',
            status: asset.discoveryError ? 'WARN' : 'INFO',
            transport: result.adapterName,
            summary: asset.discoveryError
              ? `Scan reachable with warning (${result.adapterName})`
              : isPendingOnly
                ? `${result.adapterName} reachable; ready for pending updates check`
                : `${result.adapterName}${swCount ? ` · ${swCount} apps/KBs` : ''}${drvCount ? ` · ${drvCount} drivers` : ''}`,
            details: outcome.credentialDetail ? [outcome.credentialDetail] : undefined,
            error: asset.discoveryError || null,
            timestamp: result.timestamp,
          });
          processedCount++;
          if (ownActivity) {
            setActivityProgress(tenantId, actId, { completedCount: processedCount });
          }
          discoveredCount++;
          continue;
        }

        const onlineConn =
          asset.connectorId &&
          asset.connectorId !== 'local-host' &&
          asset.connectorId !== 'direct-probe'
            ? db.connectors.find((c) => c.id === asset.connectorId && c.status === 'Online')
            : undefined;

        if (onlineConn && outcome.credentialVerified !== false && !scanSignal.aborted) {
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
          processedCount++;
          if (ownActivity) {
            setActivityProgress(tenantId, actId, { completedCount: processedCount });
          }
        } else {
          asset.lastDiscoveryAt = result.timestamp;
          asset.lastScanAt = result.timestamp;
          asset.connectorHealth = 'Unreachable';
          asset.discoveryError =
            result.error ?? 'Device unreachable during live network probe';
          lastError = asset.discoveryError;
          updateActivityStep(tenantId, actId, stepId, {
            status: scanSignal.aborted ? 'warning' : 'failed',
            detail: asset.discoveryError,
          });
          appendRemotePcLog({
            db,
            tenantId,
            asset,
            category: 'scan',
            status: scanSignal.aborted ? 'WARN' : 'ERROR',
            transport: result.adapterName,
            summary: scanSignal.aborted
              ? 'Scan stopped by user'
              : outcome.credentialVerified === false
                ? 'Authentication failed during remote scan'
                : 'Device unreachable during remote scan',
            details: outcome.credentialDetail ? [outcome.credentialDetail] : undefined,
            error: asset.discoveryError,
            timestamp: result.timestamp,
          });
          processedCount++;
          if (ownActivity) {
            setActivityProgress(tenantId, actId, { completedCount: processedCount });
          }
          unreachableCount++;
        }
      }

      // Live pending Windows Update / WinGet checks in bounded concurrent batches (for all or pending_updates scopes)
      if (
        (!opts.scanScope || opts.scanScope === 'all' || opts.scanScope === 'pending_updates') &&
        !stoppedByUser &&
        !scanSignal.aborted &&
        !isActivityCancelled(tenantId, actId) &&
        os.platform() === 'win32'
      ) {
        const pendingCandidates = batchResults.filter(
          ({ asset, outcome }) =>
            outcome.result.reachable &&
            isWindowsAssetForAgentlessScan(asset) &&
            outcome.credentialVerified !== false
        );
        const PENDING_CONCURRENCY = 4;
        for (let p = 0; p < pendingCandidates.length; p += PENDING_CONCURRENCY) {
          if (stoppedByUser || scanSignal.aborted || isActivityCancelled(tenantId, actId)) {
            stoppedByUser = true;
            break;
          }
          const slice = pendingCandidates.slice(p, p + PENDING_CONCURRENCY);
          await Promise.all(
            slice.map(({ asset, ctx }) =>
              scanLivePendingUpdatesForAsset(
                asset,
                ctx,
                false,
                {
                  tenantId,
                  actId,
                  label: `Checking missing updates on ${asset.hostname}`,
                  command: `Invoke-Command -> Microsoft.Update.Session.Search("IsInstalled=0 and IsHidden=0") + winget.exe upgrade -> ${asset.hostname}`,
                },
                scanSignal
              )
            )
          );
        }
      }
    }

    const matchedPairs =
      isReachabilityOnly ? db.assetUpdates.length : assessAllAssetsAgainstUpdates(db);

    appendAudit(
      db,
      actor,
      auditAction,
      'Discovery',
      'scan-batch',
      `${targets.length} infrastructure asset(s)`,
      'Prior scan state',
      `${discoveredCount} reachable, ${unreachableCount} unreachable${softwareItemsCollected ? `, ${softwareItemsCollected} software/KB items` : ''}${credentialedCount ? `, ${credentialedCount} credentialed` : ''}${authFailedCount ? `, ${authFailedCount} auth failure(s)` : ''}${queuedConnectorCount ? `, ${queuedConnectorCount} queued via connector` : ''}`,
      auditReason
    );
    recordDailyTrendSnapshot(db);
    persistDatabase();

    const summaryReason = lastError || lastInventoryWarning;
    const summary = `${stoppedByUser ? 'Stopped by user · ' : ''}${discoveredCount} reachable, ${unreachableCount} unreachable${authFailedCount ? `, ${authFailedCount} auth failure(s)` : ''}${inventoryWarningCount ? `, ${inventoryWarningCount} warning(s)` : ''}${queuedConnectorCount ? `, ${queuedConnectorCount} queued` : ''}${summaryReason ? ` — ${summaryReason.slice(0, 140)}` : ''}`;
    if (ownActivity) {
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
    }

    return {
      discoveredCount,
      unreachableCount,
      queuedConnectorCount,
      credentialedCount,
      authFailedCount,
      inventoryWarningCount,
      lastInventoryWarning,
      lastError,
      softwareItemsCollected,
      matchedPairs,
      stopped: stoppedByUser,
      timestamp: new Date().toISOString(),
    };
  } catch (err) {
    if (ownActivity) {
      finishActivity(
        tenantId,
        actId,
        'failed',
        err instanceof Error ? err.message : 'Manual scan failed.'
      );
    }
    throw err;
  } finally {
    activitySignal?.removeEventListener('abort', abortCombined);
    externalSignal?.removeEventListener('abort', abortCombined);
  }
}
