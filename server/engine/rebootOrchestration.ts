import crypto from 'node:crypto';
import os from 'node:os';
import type {
  Asset,
  Deployment,
  PatchPilotDatabase,
  RebootOrchestrationSummary,
  RebootOrchestrationTargetResult,
  UpdateItem,
  UserAccount,
} from '../../shared/types/index.ts';
import { isLocalHostAsset, resolveAdapterForAsset } from '../adapters/index.ts';
import { parseJsonSafe, runPowerShellWithFallback } from '../inventory/helpers.ts';
import {
  type VaultedCredentialContext,
  isWindowsAssetForAgentlessScan,
  verifyRemoteWindowsUpdate,
} from '../remote-scan/index.ts';
import {
  buildWinRmConnectionConfig,
  buildWinRmShortErrPs,
  buildWinRmTlsOptionsPs,
  extractPrimaryTargetHost,
  isSafeRemoteHost,
  WINRM_PS_CONFIG_PRELUDE,
} from '../remote-scan/context.ts';
import { getCurrentTenantId } from '../storage/index.ts';
import { appendAudit, persistDatabase } from './context.ts';
import {
  applyTargetVerifiedSuccess,
  pushJobEvent,
  resolveConnectorForTargets,
  resolveWindowsDeployCredentialContext,
} from './deploymentHelpers.ts';

export interface RebootOrchestrationOptions {
  strategy?: 'Staggered' | 'Immediate' | 'VerifyOnly';
  delaySeconds?: number;
  batchSize?: number;
  overrideSuppress?: boolean;
  targetAssetIds?: string[];
  skipPersist?: boolean;
  tenantId?: string;
  ephemeralDomainCtx?: VaultedCredentialContext | null;
  overrideCredentialRefId?: string | null;
  rebootExecutor?: (params: {
    asset: Asset;
    delaySeconds: number;
    isLocal: boolean;
    credCtx: VaultedCredentialContext | null;
  }) => Promise<{ issued: boolean; mode: RebootOrchestrationTargetResult['mode']; detail: string; error?: string }>;
  verifyExecutor?: (params: {
    asset: Asset;
    update: UpdateItem;
    isLocal: boolean;
    credCtx: VaultedCredentialContext | null;
  }) => Promise<{ verified: boolean; detectedVersion: string; evidence: string; error?: string }>;
}

function buildWindowsRebootScript(): string {
  return `${WINRM_PS_CONFIG_PRELUDE}
$rebootBlock = {
  param([int]$delaySec)
  $safeDelay = [Math]::Max(5, [Math]::Min(300, $delaySec))
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = 'shutdown.exe'
  $psi.Arguments = ('/r /t ' + $safeDelay + ' /d p:2:17 /c "SeefPatchPulse scheduled post-patch restart"')
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $p = [System.Diagnostics.Process]::Start($psi)
  if ($p) { $p.WaitForExit(5000) | Out-Null }
  $exitCode = if ($p) { $p.ExitCode } else { 1 }
  return @{
    ok = ($exitCode -eq 0)
    exitCode = $exitCode
    detail = if ($exitCode -eq 0) { ('Scheduled Windows reboot in ' + $safeDelay + 's') } else { ('shutdown.exe exited with code ' + $exitCode) }
  }
}

$delaySec = [int]$cfg.delaySeconds
try {
  if ([bool]$cfg.local) {
    $res = & $rebootBlock $delaySec
    $res | ConvertTo-Json -Compress -Depth 3
    exit 0
  }
  ${buildWinRmShortErrPs(200)}
  ${buildWinRmTlsOptionsPs(15000, 8000)}
  $lastErr = $null
  foreach ($tgt in $targets) {
    $isIp = $tgt -match '^(\\d{1,3}\\.){3}\\d{1,3}$'
    $authList = if ($isIp) { @('Negotiate', 'Default') } elseif ($auth -eq 'Kerberos') { @('Kerberos', 'Default') } elseif ($auth -eq 'Negotiate') { @('Negotiate', 'Default') } else { @('Kerberos', 'Negotiate', 'Default') }
    foreach ($am in $authList) {
      if ($am -eq 'Kerberos' -and $isIp) { continue }
      try {
        $icm = @{
          ComputerName = $tgt
          Port = $tPort
          Authentication = $am
          SessionOption = $winrmSessOpt
          ScriptBlock = $rebootBlock
          ArgumentList = @($delaySec)
          ErrorAction = 'Stop'
        }
        if ($ssl) { $icm.UseSSL = $true }
        if ($cred) { $icm.Credential = $cred }
        $res = $null
        try {
          $res = Invoke-Command @icm
        } catch {
          $sm0 = Short-Err $_.Exception.Message
          if ($ssl -and ($sm0 -match $winrmCertErrRx)) {
            $icm.SessionOption = $winrmSessOptTlsFallback
            $res = Invoke-Command @icm
          } else { throw }
        }
        $res | ConvertTo-Json -Compress -Depth 3
        exit 0
      } catch {
        $lastErr = Short-Err $_.Exception.Message
        if ($lastErr -match 'cannot connect to the destination|WinRM service|connection.*refused|timed out') { break }
      }
    }
  }
  @{ ok = $false; exitCode = 1; detail = $lastErr } | ConvertTo-Json -Compress -Depth 3
} catch {
  @{ ok = $false; exitCode = 1; detail = $_.Exception.Message } | ConvertTo-Json -Compress -Depth 3
}`;
}

async function triggerAssetReboot(
  asset: Asset,
  delaySeconds: number,
  isLocal: boolean,
  credCtx: VaultedCredentialContext | null
): Promise<{ issued: boolean; mode: RebootOrchestrationTargetResult['mode']; detail: string; error?: string }> {
  if (os.platform() === 'win32' && (isLocal || isWindowsAssetForAgentlessScan(asset))) {
    const { host, explicitPort, fallbackIp } = isLocal
      ? { host: 'localhost', explicitPort: 5985, fallbackIp: undefined }
      : extractPrimaryTargetHost(asset, true);
    if (!isLocal && !isSafeRemoteHost(host)) {
      return {
        issued: false,
        mode: 'failed',
        detail: 'Unsafe or missing host address for WinRM reboot.',
        error: 'Unsafe or missing host address.',
      };
    }
    const winRmCfg = isLocal
      ? {
          host: 'localhost',
          fallbackIp: '',
          port: 5985,
          username: '',
          password: '',
          authMode: 'Default' as const,
          useSsl: false,
        }
      : buildWinRmConnectionConfig({ host, explicitPort, fallbackIp, ctx: credCtx });
    const stdinPayload = JSON.stringify({
      local: isLocal,
      delaySeconds,
      ...winRmCfg,
    });
    const psRes = await runPowerShellWithFallback(buildWindowsRebootScript(), {
      timeoutMs: 25_000,
      maxBuffer: 256 * 1024,
      stdinPayload,
    });
    const parsed = parseJsonSafe<{ ok?: boolean; detail?: string }>(psRes.stdout);
    if (parsed?.ok) {
      return {
        issued: true,
        mode: isLocal ? 'live-local' : 'live-remote-winrm',
        detail: parsed.detail || `Reboot scheduled in ${delaySeconds}s.`,
      };
    }
    return {
      issued: false,
      mode: 'failed',
      detail: parsed?.detail || psRes.stderr || 'Remote Windows reboot command failed.',
      error: parsed?.detail || psRes.stderr || 'Remote Windows reboot command failed.',
    };
  }

  return {
    issued: false,
    mode: 'failed',
    detail: 'Live reboot trigger requires Windows WinRM/local host or an online On-Premises Connector.',
    error: 'No live reboot transport available for this endpoint.',
  };
}

export async function orchestratePostPatchReboots(
  db: PatchPilotDatabase,
  deploymentId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  options: RebootOrchestrationOptions = {}
): Promise<{ deployment: Deployment; summary: RebootOrchestrationSummary }> {
  const deployment = db.deployments.find((d) => d.id === deploymentId);
  if (!deployment) throw new Error('Deployment not found.');
  const update = db.updates.find((u) => u.id === deployment.updateId);
  if (!update) throw new Error('Update not found.');

  const allTargets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  const selectedIds =
    options.targetAssetIds && options.targetAssetIds.length > 0
      ? new Set(options.targetAssetIds.map((id) => id.trim()).filter(Boolean))
      : null;

  const rebootTargets = allTargets.filter(
    (t) => t.status === 'Reboot Required' && (!selectedIds || selectedIds.has(t.assetId))
  );
  if (rebootTargets.length === 0) {
    throw new Error('No deployment targets are currently awaiting reboot.');
  }

  const strategy: RebootOrchestrationSummary['strategy'] = options.strategy || 'Staggered';
  const delaySeconds = Math.max(5, Math.min(300, Math.round(options.delaySeconds ?? 30)));
  const mw = deployment.maintenanceWindowId
    ? db.maintenanceWindows.find((m) => m.id === deployment.maintenanceWindowId) || null
    : null;
  const batchSize =
    strategy === 'Immediate'
      ? rebootTargets.length
      : Math.max(1, Math.min(25, Math.round(options.batchSize ?? mw?.maxConcurrentJobs ?? 2)));

  const suppressedByPolicy =
    strategy !== 'VerifyOnly' &&
    !options.overrideSuppress &&
    (mw?.rebootCoordination === 'Suppress' || db.settings.postPatchRebootMode === 'Suppress');

  const effectiveTenantId = options.tenantId || getCurrentTenantId();
  const assetById = new Map(db.assets.map((a) => [a.id, a]));
  const assetUpdateByKey = new Map(db.assetUpdates.map((au) => [`${au.assetId}|${au.updateId}`, au]));
  const primaryConnectorId = resolveConnectorForTargets(db, rebootTargets, assetById);
  const priorJobs = db.jobs.filter((j) => j.deploymentId === deployment.id && j.jobType === 'Reboot').length;
  const jobId = `job-reb-${crypto.randomUUID().slice(0, 8)}`;
  const nowIso = new Date().toISOString();

  db.jobs.unshift({
    id: jobId,
    deploymentId: deployment.id,
    connectorId: primaryConnectorId,
    jobType: 'Reboot',
    state: suppressedByPolicy ? 'Paused' : 'Running',
    idempotencyKey: `idem-reboot-${deployment.id}-r${priorJobs + 1}`,
    attempts: priorJobs + 1,
    maxRetries: 2,
    timeoutSeconds: 300,
    targetAssetIds: rebootTargets.map((t) => t.assetId),
    createdAt: nowIso,
    updatedAt: nowIso,
  });

  const targetResults: RebootOrchestrationTargetResult[] = [];

  if (suppressedByPolicy) {
    for (const target of rebootTargets) {
      const asset = assetById.get(target.assetId);
      targetResults.push({
        assetId: target.assetId,
        hostname: asset?.hostname || target.assetId,
        status: 'Suppressed',
        mode: 'suppressed',
        rebootIssued: false,
        verifiedInstalled: false,
        detail: 'Reboot suppressed by active Maintenance Window / Governance reboot policy.',
        error: null,
        completedAt: nowIso,
      });
    }
    pushJobEvent(
      db,
      jobId,
      deployment.id,
      null,
      'WARN',
      `Post-patch reboot orchestration suppressed for ${rebootTargets.length} host(s) per maintenance window policy.`
    );
  } else {
    const waves: typeof rebootTargets[] = [];
    for (let i = 0; i < rebootTargets.length; i += batchSize) {
      waves.push(rebootTargets.slice(i, i + batchSize));
    }

    for (let waveIndex = 0; waveIndex < waves.length; waveIndex++) {
      const wave = waves[waveIndex];
      const waveOutcomes = await Promise.all(
        wave.map(async (target): Promise<RebootOrchestrationTargetResult> => {
          const asset = assetById.get(target.assetId);
          if (!asset) {
            return {
              assetId: target.assetId,
              hostname: target.assetId,
              wave: waveIndex + 1,
              status: 'Failed',
              mode: 'failed',
              rebootIssued: false,
              verifiedInstalled: false,
              detail: null,
              error: 'Asset record no longer exists.',
              completedAt: new Date().toISOString(),
            };
          }

          const isLocal = isLocalHostAsset(asset);
          const credCtx = isLocal
            ? null
            : resolveWindowsDeployCredentialContext(db, effectiveTenantId, asset, options);
          const au = assetUpdateByKey.get(`${asset.id}|${update.id}`);

          if (strategy === 'VerifyOnly') {
            const verify = options.verifyExecutor
              ? await options.verifyExecutor({ asset, update, isLocal, credCtx })
              : os.platform() === 'win32' && (isLocal || isWindowsAssetForAgentlessScan(asset))
                ? await verifyRemoteWindowsUpdate(asset, update, credCtx, { isLocal })
                : await resolveAdapterForAsset(asset).verify(asset, update);

            if (verify.verified) {
              applyTargetVerifiedSuccess(db, target, asset, update, au, verify.detectedVersion, verify.evidence);
              asset.pendingUpdatesRebootPending = false;
              pushJobEvent(
                db,
                jobId,
                deployment.id,
                asset.id,
                'INFO',
                `Verified post-reboot compliance on ${asset.hostname}. ${verify.evidence}`
              );
              return {
                assetId: asset.id,
                hostname: asset.hostname,
                wave: waveIndex + 1,
                status: 'Rebooted & Verified',
                mode: 'verify-only',
                rebootIssued: false,
                verifiedInstalled: true,
                detail: verify.evidence,
                error: null,
                completedAt: new Date().toISOString(),
              };
            }
            target.status = 'Failed';
            target.lastError = verify.error || 'Post-reboot verification failed.';
            if (au) {
              au.status = 'Failed';
              au.evidence = verify.evidence;
              au.updatedAt = new Date().toISOString();
            }
            pushJobEvent(
              db,
              jobId,
              deployment.id,
              asset.id,
              'ERROR',
              `Post-reboot verification failed on ${asset.hostname}: ${verify.error || verify.evidence}`
            );
            return {
              assetId: asset.id,
              hostname: asset.hostname,
              wave: waveIndex + 1,
              status: 'Verification Failed',
              mode: 'verify-only',
              rebootIssued: false,
              verifiedInstalled: false,
              detail: verify.evidence,
              error: verify.error || 'Post-reboot verification failed.',
              completedAt: new Date().toISOString(),
            };
          }

          // Connector queue path if online connector manages non-local host and no test override
          const onlineConnector = db.connectors.find(
            (c) => c.id === asset.connectorId && c.status === 'Online'
          );
          if (!options.rebootExecutor && !isLocal && onlineConnector) {
            pushJobEvent(
              db,
              jobId,
              deployment.id,
              asset.id,
              'INFO',
              `Queued controlled ${strategy} reboot (delay ${delaySeconds}s, wave ${waveIndex + 1}) via connector ${onlineConnector.name}.`
            );
            return {
              assetId: asset.id,
              hostname: asset.hostname,
              wave: waveIndex + 1,
              status: 'Queued',
              mode: 'connector-queued',
              rebootIssued: false,
              verifiedInstalled: false,
              detail: `Queued wave ${waveIndex + 1} reboot via ${onlineConnector.name}`,
              error: null,
              completedAt: null,
            };
          }

          // Live WinRM/local/custom reboot execution
          const waveDelaySeconds =
            strategy === 'Staggered' ? Math.min(300, delaySeconds + waveIndex * 15) : delaySeconds;
          const rebootRes = options.rebootExecutor
            ? await options.rebootExecutor({
                asset,
                delaySeconds: waveDelaySeconds,
                isLocal,
                credCtx,
              })
            : await triggerAssetReboot(asset, waveDelaySeconds, isLocal, credCtx);

          if (!rebootRes.issued) {
            pushJobEvent(
              db,
              jobId,
              deployment.id,
              asset.id,
              'ERROR',
              `Failed to trigger reboot on ${asset.hostname}: ${rebootRes.error || rebootRes.detail}`
            );
            return {
              assetId: asset.id,
              hostname: asset.hostname,
              wave: waveIndex + 1,
              status: 'Failed',
              mode: rebootRes.mode,
              rebootIssued: false,
              verifiedInstalled: false,
              detail: rebootRes.detail,
              error: rebootRes.error || rebootRes.detail,
              completedAt: new Date().toISOString(),
            };
          }

          // If a verifyExecutor is provided (or reboot already finished synchronously), attempt verification;
          // otherwise mark as Reboot Triggered awaiting host check-in + VerifyOnly pass.
          if (options.verifyExecutor) {
            const verify = await options.verifyExecutor({ asset, update, isLocal, credCtx });
            if (verify.verified) {
              applyTargetVerifiedSuccess(db, target, asset, update, au, verify.detectedVersion, verify.evidence);
              asset.pendingUpdatesRebootPending = false;
              pushJobEvent(
                db,
                jobId,
                deployment.id,
                asset.id,
                'INFO',
                `Wave ${waveIndex + 1} rebooted & verified ${asset.hostname}: ${verify.evidence}`
              );
              return {
                assetId: asset.id,
                hostname: asset.hostname,
                wave: waveIndex + 1,
                status: 'Rebooted & Verified',
                mode: rebootRes.mode,
                rebootIssued: true,
                verifiedInstalled: true,
                detail: `${rebootRes.detail} · ${verify.evidence}`,
                error: null,
                completedAt: new Date().toISOString(),
              };
            }
          }

          target.lastError = `Reboot issued (${rebootRes.detail}); verify after host comes back online.`;
          pushJobEvent(
            db,
            jobId,
            deployment.id,
            asset.id,
            'INFO',
            `Wave ${waveIndex + 1}: ${rebootRes.detail} on ${asset.hostname}`
          );
          return {
            assetId: asset.id,
            hostname: asset.hostname,
            wave: waveIndex + 1,
            status: 'Reboot Triggered',
            mode: rebootRes.mode,
            rebootIssued: true,
            verifiedInstalled: false,
            detail: rebootRes.detail,
            error: null,
            completedAt: new Date().toISOString(),
          };
        })
      );
      targetResults.push(...waveOutcomes);
    }
  }

  const doneAt = new Date().toISOString();
  const rebootedAndVerifiedCount = targetResults.filter((t) => t.status === 'Rebooted & Verified').length;
  const triggeredCount = targetResults.filter(
    (t) => t.status === 'Reboot Triggered' || t.status === 'Queued'
  ).length;
  const suppressedCount = targetResults.filter((t) => t.status === 'Suppressed').length;
  const failedCount = targetResults.filter(
    (t) => t.status === 'Failed' || t.status === 'Verification Failed'
  ).length;

  const overallStatus: RebootOrchestrationSummary['overallStatus'] =
    suppressedCount === targetResults.length
      ? 'Suppressed'
      : failedCount === targetResults.length
        ? 'Failed'
        : triggeredCount > 0
          ? 'Awaiting Reboot'
          : failedCount > 0 || suppressedCount > 0
            ? 'Partially Completed'
            : 'Completed';

  const summary: RebootOrchestrationSummary = {
    jobId,
    strategy,
    batchSize,
    delaySeconds,
    initiatedByUserId: actor.id,
    initiatedByName: actor.name,
    initiatedAt: nowIso,
    completedAt: triggeredCount > 0 ? null : doneAt,
    overallStatus,
    rebootedAndVerifiedCount,
    triggeredCount,
    suppressedCount,
    failedCount,
    targets: targetResults,
  };

  deployment.rebootOrchestration = summary;
  deployment.successCount = allTargets.filter((t) => t.status === 'Succeeded').length;
  deployment.failureCount = allTargets.filter((t) => t.status === 'Failed').length;

  const remainingReboot = allTargets.filter((t) => t.status === 'Reboot Required').length;
  if (remainingReboot === 0 && deployment.failureCount === 0 && !allTargets.some((t) => t.status === 'Paused' || t.status === 'Skipped')) {
    deployment.status = 'Completed';
    deployment.completedAt = doneAt;
    deployment.pausedReason = null;
  } else if (remainingReboot > 0 && triggeredCount > 0) {
    deployment.status = 'Paused';
    deployment.pausedReason = `Reboot triggered for ${triggeredCount} target(s); click Verify Already Rebooted once endpoints check back in.`;
  } else if (suppressedByPolicy) {
    deployment.status = 'Paused';
    deployment.pausedReason = 'Reboots suppressed by maintenance window / governance policy; override when safe to restart.';
  } else if (deployment.failureCount > 0) {
    deployment.status = 'Partially Completed';
    deployment.completedAt = doneAt;
  }

  const job = db.jobs.find((j) => j.id === jobId);
  if (job) {
    job.state = remainingReboot === 0 ? 'Completed' : suppressedByPolicy ? 'Paused' : triggeredCount > 0 ? 'Running' : 'Completed';
    job.updatedAt = doneAt;
  }

  appendAudit(
    db,
    actor,
    'DEPLOYMENT_REBOOT_ORCHESTRATED',
    'Deployment',
    deployment.id,
    deployment.name,
    'Reboot Required',
    `${overallStatus} (${strategy})`,
    `Verified=${rebootedAndVerifiedCount}, Triggered=${triggeredCount}, Suppressed=${suppressedCount}, Failed=${failedCount}`
  );

  if (!options.skipPersist) persistDatabase();
  return { deployment, summary };
}
