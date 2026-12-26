import type { ActionCredentialChoice, ActionCredentialPromptRequest } from '../components/credentials/ActionCredentialModal.tsx';
import { formatFriendlyError } from '../../shared/errorHints.ts';
import type { ScanScope } from '../../shared/types/index.ts';
import type { FleetInstalledPatchGroup, UninstallBatchOutcome } from '../../shared/uninstall.ts';
import { api, type WorkspacePayload } from '../api.ts';
import { downloadBlob } from './download.ts';

type NotifyFn = (message: string, isError?: boolean) => void;

export function buildAppHandlers(ctx: {
  workspace: WorkspacePayload;
  selectedAssetId: string | null;
  setSelectedAssetId: (id: string | null) => void;
  setSelectedUpdateId: (id: string | null) => void;
  setSelectedDeploymentId: (id: string | null) => void;
  setSchedulePreselectedUpdateId: (id: string | null) => void;
  setExcludeTarget: (v: { assetId: string; updateId: string } | null) => void;
  setPolicyConfirmed: (v: boolean) => void;
  setChecklistDismissed: (v: boolean) => void;
  navigateToUpdatesView: () => void;
  refreshWorkspace: () => Promise<void>;
  notify: NotifyFn;
  promptForActionCredentials: (req: ActionCredentialPromptRequest) => Promise<ActionCredentialChoice | null>;
  credentialsReadyRef?: { current: boolean };
}) {
  const { workspace, refreshWorkspace, notify, promptForActionCredentials, credentialsReadyRef } = ctx;

  const hasUsableCredentials = (): boolean =>
    Boolean(
      credentialsReadyRef?.current ||
      (workspace.credentialRefs ?? []).some((c) => c.secretPresent !== false)
    );

  const ensureCredentialsConfigured = async (
    actionTitle = 'Add credentials to continue',
    targetLabel = 'Credential Vault',
    opts?: { allowOneTime?: boolean }
  ): Promise<boolean> => {
    if (hasUsableCredentials()) return true;
    const choice = await promptForActionCredentials({
      actionLabel: 'Credentials Required',
      title: actionTitle,
      targetLabel,
      detail: opts?.allowOneTime
        ? 'No credentials are saved yet. Enter a login below to continue — saving it to the vault unlocks future scans and tasks automatically.'
        : 'No credentials are saved yet. Add a login below to save to your encrypted Credential Vault before continuing.',
      allowDefaultSession: false,
      defaultSaveToVault: true,
      requireSaveToVault: !opts?.allowOneTime,
      confirmLabel: opts?.allowOneTime ? 'Continue' : 'Save & Continue',
      tone: 'primary',
    });
    if (!choice) return false;
    const resolved = await resolveActionCredPayload(choice);
    if (resolved.credentialRefId) {
      if (credentialsReadyRef) credentialsReadyRef.current = true;
      return true;
    }
    if (opts?.allowOneTime && resolved.domainUsername && resolved.domainPassword) {
      return true;
    }
    notify(
      'Unable to save credentials to the vault. Sign in as an Administrator or add them in Settings → Credentials.',
      true
    );
    return false;
  };

  const runAction = async (fn: () => Promise<void>, fallbackError: string, rethrow = false) => {
    try {
      await fn();
    } catch (err) {
      notify(formatFriendlyError(err instanceof Error ? err.message : fallbackError, fallbackError), true);
      if (rethrow) throw err;
    }
  };

  const runAndRefresh = (fn: () => Promise<{ msg: string; err?: boolean }>, fallbackError: string, rethrow = false) =>
    runAction(async () => {
      const { msg, err } = await fn();
      await refreshWorkspace();
      notify(msg, err);
    }, fallbackError, rethrow);

  const resolveActionCredPayload = async (
    choice: ActionCredentialChoice,
    bindAssetIds: string[] = []
  ): Promise<{ credentialRefId?: string; domainUsername?: string; domainPassword?: string }> => {
    if (choice.mode === 'vault') return { credentialRefId: choice.credentialRefId };
    if (choice.mode !== 'ephemeral') return {};

    if (choice.saveToVault) {
      const rawUser = choice.username.trim();
      let domain: string | undefined;
      let username = rawUser;
      if (rawUser.includes('\\')) {
        const [d, ...rest] = rawUser.split('\\');
        if (d && rest.length > 0) {
          domain = d;
          username = rest.join('\\');
        }
      }
      try {
        const created = await api.createCredentialRef({
          name: choice.vaultLabel?.trim() || `${username} (${domain || 'Remote'})`,
          protocol: 'Domain User / Password',
          username,
          domain,
          scope: 'Assigned Fleet Assets',
          rotationIntervalDays: 90,
          secrets: { password: choice.password },
          ...(bindAssetIds.length > 0 ? { bindAssetIds } : {}),
        });
        if (credentialsReadyRef) credentialsReadyRef.current = true;
        await refreshWorkspace();
        notify(
          bindAssetIds.length > 0
            ? `Saved "${created.credentialRef.name}" to vault and bound ${bindAssetIds.length} endpoint(s).`
            : `Saved "${created.credentialRef.name}" to vault.`
        );
        return { credentialRefId: created.credentialRef.id };
      } catch (err) {
        notify(
          err instanceof Error
            ? `Could not save credential to vault (${err.message}); continuing with one-time login.`
            : 'Could not save credential to vault; continuing with one-time login.',
          true
        );
      }
    }
    return { domainUsername: choice.username, domainPassword: choice.password };
  };

  const describeUninstallJobOutcome = (job: { packageName: string; status: string; targets: Array<{ error: string | null }> }) => {
    const firstErr = job.targets.find((t) => t.error)?.error;
    if (job.status === 'Completed') return { message: `Uninstalled "${job.packageName}" and verified removal.`, isError: false };
    if (job.status === 'Pending Approval') return { message: `Uninstall request for "${job.packageName}" submitted for Administrator approval.`, isError: false };
    if (job.status === 'Running') return { message: `Queued uninstall of "${job.packageName}" to On-Premises Connector — will execute on next agent check-in.`, isError: false };
    if (job.status === 'Failed' || job.status === 'Partially Completed') {
      return {
        message: firstErr ? `Uninstall "${job.packageName}" ${job.status.toLowerCase()}: ${firstErr}` : `Uninstall job for "${job.packageName}" finished as ${job.status}.`,
        isError: job.status === 'Failed',
      };
    }
    return { message: `Uninstall job for "${job.packageName}" is ${job.status}.`, isError: false };
  };

  const triggerImmediateActivityPoll = () => {
    void import('./activityStore.ts').then((m) => m.triggerActivityStartPoll());
  };

  const runUninstallBatch = async (opts: {
    kind: 'patch' | 'software';
    title: string;
    items: Array<{ packageName: string; targetAssetIds: string[]; sourceCategory?: 'Registry' | 'Package Manager' | 'On-Device' | 'Runtime' }>;
    targetAssetIds: string[];
    reason: string;
  }): Promise<UninstallBatchOutcome> => {
    try {
      const uniqueAssetIds = Array.from(new Set(opts.targetAssetIds));
      const singleAsset = uniqueAssetIds.length === 1 ? workspace.assets.find((a) => a.id === uniqueAssetIds[0]) : undefined;
      const needsFirstCred = !hasUsableCredentials();
      const choice = await promptForActionCredentials({
        actionLabel: opts.kind === 'patch' ? 'Uninstall Patch' : 'Uninstall Software',
        title: opts.title,
        targetLabel: singleAsset?.hostname || (uniqueAssetIds.length === 1 ? uniqueAssetIds[0] : `${uniqueAssetIds.length} endpoint(s)`),
        detail: needsFirstCred
          ? 'No credentials are saved yet. Enter a login below to continue — saving it to the vault unlocks future scans and tasks automatically.'
          : undefined,
        summaryLines: [
          `Removes ${opts.items.length} ${opts.kind === 'patch' ? 'update(s)' : 'app(s)'} from ${uniqueAssetIds.length} device${uniqueAssetIds.length === 1 ? '' : 's'}`,
          'A restart may be needed to finish removal',
          'Action is recorded in the audit log',
        ],
        preferredCredentialRefId: singleAsset?.credentialRefId || null,
        allowDefaultSession: false,
        defaultSaveToVault: needsFirstCred,
        confirmLabel: 'Authorize & Uninstall',
        tone: 'danger',
      });
      if (!choice) return { completedCount: 0, runningCount: 0, pendingApprovalCount: 0, failedCount: 0, firstError: null, failedPackageNames: [], cancelled: true };

      const credsPayload = await resolveActionCredPayload(choice, uniqueAssetIds);
      let completedCount = 0;
      let runningCount = 0;
      let pendingApprovalCount = 0;
      let failedCount = 0;
      let firstError: string | null = null;
      const failedPackageNames: string[] = [];
      let lastJob: Awaited<ReturnType<typeof api.createUninstallJob>>['uninstallJob'] | null = null;

      const pollUninstallUntilSettled = async (
        initialJob: Awaited<ReturnType<typeof api.createUninstallJob>>['uninstallJob'],
        inProgress?: boolean
      ) => {
        let current = initialJob;
        if (!inProgress || current.status !== 'Running') return current;
        let transientFailures = 0;
        for (let attempt = 0; attempt < 180; attempt++) {
          await new Promise((r) => setTimeout(r, 1500));
          try {
            const polled = await api.getUninstallJob(current.id);
            transientFailures = 0;
            current = polled.uninstallJob;
            if (current.status !== 'Running') break;
          } catch (pollErr) {
            transientFailures++;
            if (transientFailures >= 4) throw pollErr;
          }
        }
        return current;
      };

      for (const item of opts.items) {
        triggerImmediateActivityPoll();
        const res = await api.createUninstallJob({
          packageName: item.packageName,
          targetAssetIds: item.targetAssetIds,
          sourceCategory: item.sourceCategory,
          reason: opts.reason,
          executeNow: true,
          asyncExecution: true,
          ...credsPayload,
        });
        lastJob = await pollUninstallUntilSettled(res.uninstallJob, res.inProgress);
        const jobErr = lastJob.targets.find((t) => t.error)?.error ?? null;
        if (!firstError && jobErr) firstError = formatFriendlyError(jobErr, jobErr);
        if (lastJob.status === 'Completed') completedCount++;
        else if (lastJob.status === 'Running') runningCount++;
        else if (lastJob.status === 'Pending Approval') pendingApprovalCount++;
        else if (lastJob.status === 'Failed' || lastJob.status === 'Partially Completed') {
          failedCount++;
          failedPackageNames.push(item.packageName);
        }
      }

      void import('./activityStore.ts').then((m) => m.refreshActivitySnapshot());
      await refreshWorkspace();
      if (opts.items.length === 1 && lastJob) {
        const outcome = describeUninstallJobOutcome(lastJob);
        notify(outcome.isError ? formatFriendlyError(outcome.message, outcome.message) : outcome.message, outcome.isError);
      } else {
        const noun = opts.kind === 'patch' ? 'patch uninstall job(s)' : 'uninstall job(s)';
        notify(
          `Processed ${opts.items.length} ${noun}: ${completedCount} removed, ${runningCount} queued to connector, ${pendingApprovalCount} pending approval, ${failedCount} failed.${firstError ? ` (${firstError})` : ''}`,
          failedCount > 0 && completedCount === 0 && runningCount === 0 && pendingApprovalCount === 0
        );
      }
      return { completedCount, runningCount, pendingApprovalCount, failedCount, firstError, failedPackageNames };
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : opts.kind === 'patch' ? 'Patch uninstall failed' : 'Uninstall failed';
      notify(formatFriendlyError(rawMsg, opts.kind === 'patch' ? 'Patch uninstall failed' : 'Uninstall failed'), true);
      throw err;
    }
  };

  const handleUninstallPatches = (patches: FleetInstalledPatchGroup[], reason: string, targetAssetIdsOverride?: string[]) =>
    runUninstallBatch({
      kind: 'patch',
      title: patches.length === 1 ? `Remove ${patches[0].kbId || patches[0].name}` : `Remove ${patches.length} installed patches`,
      items: patches.map((p) => ({ packageName: p.uninstallPackageName, targetAssetIds: targetAssetIdsOverride || p.assetIds, sourceCategory: p.sourceCategory })),
      targetAssetIds: targetAssetIdsOverride || patches.flatMap((p) => p.assetIds),
      reason,
    });

  const authorizeDeploymentAction = async (
    deploymentId: string,
    action: 'execute' | 'rollback',
    rollbackMeta?: { targetAssetIds?: string[]; recordOnly?: boolean }
  ): Promise<{ credentialRefId?: string; domainUsername?: string; domainPassword?: string } | null> => {
    const dep = workspace.deployments.find((d) => d.id === deploymentId);
    const allDepTargets = workspace.deploymentTargets.filter((t) => t.deploymentId === deploymentId);
    const depTargets =
      action === 'rollback' && rollbackMeta?.targetAssetIds?.length
        ? allDepTargets.filter((t) => rollbackMeta.targetAssetIds!.includes(t.assetId))
        : allDepTargets;
    const depAssetIds = depTargets.map((t) => t.assetId);
    const failedCount = depTargets.filter(
      (t) =>
        t.status === 'Failed' &&
        (!t.failureType || t.failureType === 'Exec Failed') &&
        t.attempts < 3
    ).length;
    const singleAsset = depAssetIds.length === 1 ? workspace.assets.find((a) => a.id === depAssetIds[0]) : undefined;
    const isRollback = action === 'rollback';
    const isRecordOnly = isRollback && Boolean(rollbackMeta?.recordOnly);
    const isRetry =
      !isRollback &&
      (dep?.status === 'Failed' || dep?.status === 'Partially Completed' || dep?.status === 'Paused') &&
      failedCount > 0;
    const needsFirstCred = !isRecordOnly && !hasUsableCredentials();
    const choice = await promptForActionCredentials({
      actionLabel: isRollback
        ? isRecordOnly
          ? 'Record Rollback Only'
          : 'Rollback Deployment'
        : isRetry
          ? 'Retry Failed Targets'
          : 'Execute Update Deployment',
      title: dep ? (isRollback ? `Rollback ${dep.name}` : isRetry ? `Retry ${dep.name}` : dep.name) : `${isRollback ? 'Rollback' : 'Deployment'} ${deploymentId}`,
      targetLabel: depAssetIds.length === 1 ? singleAsset?.hostname || '1 device' : `${isRetry ? failedCount : depAssetIds.length} device(s)`,
      detail: needsFirstCred
        ? 'No credentials are saved yet. Enter a login below to continue — saving it to the vault unlocks future scans and tasks automatically.'
        : undefined,
      allowDefaultSession: isRecordOnly ? undefined : !needsFirstCred,
      defaultSaveToVault: needsFirstCred,
      summaryLines: isRollback
        ? isRecordOnly
          ? [
              `Records rollback across ${depAssetIds.length} device${depAssetIds.length === 1 ? '' : 's'} in SeefPatchPulse only`,
              'Does not run uninstall commands on target devices',
              'Clears verified compliance status and writes audit log',
            ]
          : [
              `Reverts the update on ${depAssetIds.length} device${depAssetIds.length === 1 ? '' : 's'} and verifies removal`,
              'Uses local/WinRM execution or queues an On-Premises Connector Rollback job',
              'Cancels pending rollout jobs and attaches verified pre-change backups',
            ]
        : isRetry
          ? [
              `Re-runs only the ${failedCount} failed device${failedCount === 1 ? '' : 's'}`,
              'Already succeeded devices are skipped',
              'A restart may be needed after installation',
            ]
          : [
              `Installs update on ${depAssetIds.length} device${depAssetIds.length === 1 ? '' : 's'}`,
              'Verifies completion automatically after install',
              'A restart may be required to finish',
            ],
      preferredCredentialRefId: singleAsset?.credentialRefId || null,
      confirmLabel: isRollback
        ? isRecordOnly
          ? 'Confirm Record-Only Rollback'
          : 'Authorize & Rollback'
        : isRetry
          ? 'Retry Failed Only'
          : 'Authorize & Run',
      tone: isRollback ? 'danger' : 'primary',
    });
    if (!choice) {
      if (!isRollback) {
        void api.cancelDeploymentConfirm(deploymentId).catch(() => {});
      }
      return null;
    }
    if (isRecordOnly) return {};
    return await resolveActionCredPayload(choice, depAssetIds);
  };

  const handleExecuteDeployment = async (
    deploymentId: string,
    options?: { targetAssetIds?: string[] }
  ) => {
    const credsPayload = await authorizeDeploymentAction(deploymentId, 'execute');
    if (!credsPayload) {
      notify('Deployment cancelled — your selected targets were kept.', false);
      return;
    }
    await runAndRefresh(async () => {
      triggerImmediateActivityPoll();
      const res = await api.executeDeployment(deploymentId, {
        ...credsPayload,
        ...(options?.targetAssetIds?.length ? { targetAssetIds: options.targetAssetIds } : {}),
      });
      void import('./activityStore.ts').then((m) => m.refreshActivitySnapshot());
      const sum = res.executionSummary ?? res.deployment.executionSummary;
      const details: string[] = [
        `${res.deployment.successCount} ok`,
        `${res.deployment.failureCount} failed`,
      ];
      if (sum?.authFailedCount) details.push(`${sum.authFailedCount} Auth Failed`);
      if (sum?.safetyFailedCount) details.push(`${sum.safetyFailedCount} Safety Failed`);
      if (sum?.execFailedCount) details.push(`${sum.execFailedCount} Exec Failed`);
      if (sum?.wakeTimeoutCount) details.push(`${sum.wakeTimeoutCount} Failed: Wake timeout`);
      if (sum?.unverifiedCount) details.push(`${sum.unverifiedCount} unverified`);
      if (sum?.notExecutedCount) details.push(`${sum.notExecutedCount} not executed`);
      if (sum?.deferredCount) details.push(`${sum.deferredCount} deferred (auto-retry in 3 min)`);
      if (sum?.retriedCount) details.push(`${sum.retriedCount} auto-retried`);
      if (sum?.skippedExcludedCount) details.push(`${sum.skippedExcludedCount} skipped (excluded)`);
      if (sum?.skippedCount) details.push(`${sum.skippedCount} skipped`);
      if (res.deployment.status === 'Unsaved') {
        return {
          msg: `Changes finished, but saving the result failed (${res.deployment.unsavedError || 'storage error'}). Use "Retry Save" in Deployments — this will not re-run device changes.`,
          err: true,
        };
      }
      return {
        msg: res.pausedDueToThreshold
          ? `Rollout paused automatically: ${res.deployment.pausedReason}`
          : `Rollout status: ${res.deployment.status} (${details.join(', ')})`,
        err: res.pausedDueToThreshold || res.deployment.status === 'Failed',
      };
    }, 'Execution blocked');
  };

  const handleRollbackDeployment = async (
    deploymentId: string,
    reason = 'Rollback initiated from Installed Patches & Updates',
    options?: { targetAssetIds?: string[]; recordOnly?: boolean }
  ) => {
    const credsPayload = await authorizeDeploymentAction(deploymentId, 'rollback', options);
    if (!credsPayload) return;
    await runAndRefresh(async () => {
      triggerImmediateActivityPoll();
      const res = await api.rollbackDeployment(deploymentId, {
        reason,
        ...(options?.targetAssetIds?.length ? { targetAssetIds: options.targetAssetIds } : {}),
        ...(options?.recordOnly ? { recordOnly: true } : {}),
        ...credsPayload,
      });
      void import('./activityStore.ts').then((m) => m.refreshActivitySnapshot());
      const parts: string[] = [];
      if (res.rolledBackCount > 0) parts.push(`${res.rolledBackCount} reverted`);
      if (res.rebootRequiredCount > 0) parts.push(`${res.rebootRequiredCount} awaiting reboot`);
      if (res.queuedCount > 0) parts.push(`${res.queuedCount} queued on connector`);
      if (res.failedCount > 0) parts.push(`${res.failedCount} failed`);
      const modeTag = res.rollbackSummary?.mode === 'record-only'
        ? ' (record-only)'
        : res.rollbackSummary?.mode === 'live'
          ? ' (live verified)'
          : res.rollbackSummary?.mode === 'queued'
            ? ' (awaiting connector check-in)'
            : '';
      return {
        msg: `Rollback ${res.rollbackSummary?.overallStatus?.toLowerCase() || 'completed'}${modeTag}: ${parts.join(', ') || 'targets updated'} (audit logged).`,
        err: res.failedCount > 0 && res.rolledBackCount === 0 && res.queuedCount === 0,
      };
    }, 'Rollback failed');
  };

  const handleDiscoverLocal = async (verb: 'Discovered' | 'Scan complete'): Promise<boolean> => {
    if (!(await ensureCredentialsConfigured('Scan Local Host', 'Local Host'))) return false;
    let wasStopped = false;
    await runAndRefresh(async () => {
      triggerImmediateActivityPoll();
      const res = await api.discoverLocalHost();
      wasStopped = Boolean(res.stopped);
      void import('./activityStore.ts').then((m) => m.refreshActivitySnapshot());
      return {
        msg: res.stopped
          ? `Local host scan stopped early (${res.asset.hostname} local inventory saved).`
          : verb === 'Discovered'
            ? `Discovered local host ${res.asset.hostname} (${res.softwareCount} live packages, ${res.matchedPairs} advisory match(es)).`
            : `Scan complete: ${res.asset.hostname} (${res.softwareCount} software & runtime items collected, ${res.matchedPairs} advisory match(es)).`,
        err: res.stopped,
      };
    }, verb === 'Discovered' ? 'Local host discovery failed' : 'Local host scan failed');
    return !wasStopped;
  };

  const handleSyncFeeds = async () => {
    await runAndRefresh(async () => {
      triggerImmediateActivityPoll();
      const res = await api.syncLiveFeeds();
      void import('./activityStore.ts').then((m) => m.refreshActivitySnapshot());
      if (res.stale) {
        return {
          msg: `Threat feeds temporarily unavailable — using last good snapshot${res.lastGoodFeedSyncAt ? ` (${new Date(res.lastGoodFeedSyncAt).toLocaleString()})` : ''}. ${res.lastFeedSyncError || ''}`.trim(),
          err: true,
        };
      }
      return {
        msg: res.stopped
          ? `Threat feed sync stopped early (+${res.importedCount} updates imported, ${res.matchedPairs} pairs matched).`
          : `Synced CISA KEV (${res.kevFetched}), MSRC (${res.msrcFetched}) & EPSS (${res.epssEnrichedCount} scored): +${res.importedCount} updates, ${res.ransomwareLinkedCount} ransomware-linked, ${res.matchedPairs} pairs matched.`,
        err: res.stopped,
      };
    }, 'Feed sync failed');
  };

  const handleDiscover = async (
    ids?: string[],
    scope: ScanScope = 'all',
    credentialRefId?: string | null
  ): Promise<boolean> => {
    const cleanIds = Array.isArray(ids)
      ? Array.from(new Set(ids.filter((id) => typeof id === 'string' && id.trim().length > 0)))
      : [];
    if (cleanIds.length === 0) {
      notify('No devices selected to scan. Select one or more endpoints first.', true);
      return false;
    }
    const isCredFree = scope === 'reachability' || scope === 'compliance';
    if (!isCredFree) {
      if (!(await ensureCredentialsConfigured('Scan Endpoints', `${cleanIds.length} selected device(s)`))) return false;
    }
    try {
      triggerImmediateActivityPoll();
      const res = await api.discoverAssets(cleanIds, credentialRefId, null, scope);
      void import('./activityStore.ts').then((m) => m.refreshActivitySnapshot());
      await refreshWorkspace();
      const parts = [
        res.credentialedCount ? ` · ${res.credentialedCount} credentialed` : '',
        res.authFailedCount ? `, ${res.authFailedCount} auth failure(s)` : '',
        res.queuedConnectorCount ? `, ${res.queuedConnectorCount} queued via Online connector` : '',
        res.inventoryWarningCount ? `, ${res.inventoryWarningCount} reachable without inventory` : '',
      ].join('');
      const hasWarn = Boolean(
        res.stopped ||
        (res.discoveredCount === 0 && res.unreachableCount > 0 && !res.queuedConnectorCount) ||
        res.authFailedCount ||
        res.inventoryWarningCount
      );
      const scopeLabel =
        scope === 'all'
          ? 'Full scan'
          : scope === 'reachability'
            ? 'Reachability check'
            : scope === 'hardware'
              ? 'Hardware & drivers scan'
              : scope === 'software'
                ? 'Software & KBs scan'
                : scope === 'pending_updates'
                  ? 'Pending updates scan'
                  : 'Compliance check';
      const detailNote = res.lastInventoryWarning || res.lastError || '';
      notify(
        res.stopped
          ? `${scopeLabel} stopped by user: ${res.discoveredCount} reachable, ${res.unreachableCount} unreachable${parts}.`
          : scope === 'compliance'
            ? `Compliance check complete: evaluated ${res.discoveredCount} device(s), ${res.matchedPairs} update match(es) refreshed.`
            : `${scopeLabel} complete: ${res.discoveredCount} reachable, ${res.unreachableCount} unreachable${parts}.${detailNote ? ` ${detailNote.slice(0, 180)}` : ''}`,
        hasWarn
      );
      return !res.stopped;
    } catch (err) {
      void import('./activityStore.ts').then((m) => m.refreshActivitySnapshot());
      notify(err instanceof Error ? err.message : 'Scan failed', true);
      return false;
    }
  };

  const handleRebootOrchestrate = async (
    deploymentId: string,
    options: {
      strategy: 'Staggered' | 'Immediate' | 'VerifyOnly';
      delaySeconds?: number;
      batchSize?: number;
      targetAssetIds?: string[];
      overrideSuppress?: boolean;
    }
  ) => {
    const dep = workspace.deployments.find((d) => d.id === deploymentId);
    const depTargets = workspace.deploymentTargets.filter(
      (t) => t.deploymentId === deploymentId && t.status === 'Reboot Required'
    );
    const targetIds = options.targetAssetIds?.length
      ? options.targetAssetIds
      : depTargets.map((t) => t.assetId);
    const singleAsset =
      targetIds.length === 1 ? workspace.assets.find((a) => a.id === targetIds[0]) : undefined;

    let credsPayload: { credentialRefId?: string; domainUsername?: string; domainPassword?: string } =
      {};
    if (options.strategy !== 'VerifyOnly') {
      const needsFirstCred = !hasUsableCredentials();
      const choice = await promptForActionCredentials({
        actionLabel: 'Post-Patch Reboot Orchestration',
        title: dep ? `Reboot ${dep.name}` : `Reboot ${deploymentId}`,
        targetLabel:
          targetIds.length === 1
            ? singleAsset?.hostname || '1 device'
            : `${Math.max(1, targetIds.length)} device(s)`,
        detail: needsFirstCred
          ? 'Enter a login below to trigger controlled reboots and post-reboot verification.'
          : undefined,
        summaryLines: [
          `Strategy: ${options.strategy === 'Staggered' ? `Staggered waves (batch ${options.batchSize ?? 2})` : 'Immediate controlled reboot'}`,
          `Grace countdown: ${options.delaySeconds ?? 15}s before restart`,
          'Post-reboot status and pending reboot flags are verified and audit logged',
        ],
        preferredCredentialRefId: singleAsset?.credentialRefId || null,
        allowDefaultSession: !needsFirstCred,
        defaultSaveToVault: needsFirstCred,
        confirmLabel: 'Authorize & Orchestrate Reboot',
        tone: 'primary',
      });
      if (!choice) return;
      credsPayload = await resolveActionCredPayload(choice, targetIds);
    }

    try {
      await runAndRefresh(async () => {
        triggerImmediateActivityPoll();
        const res = await api.orchestrateDeploymentReboots(deploymentId, {
          ...options,
          ...credsPayload,
        });
        void import('./activityStore.ts').then((m) => m.refreshActivitySnapshot());
        const s = res.summary;
        return {
          msg:
            options.strategy === 'VerifyOnly'
              ? `Post-reboot check: ${s.rebootedAndVerifiedCount} compliant, ${s.failedCount} still unverified.`
              : `Reboot orchestration (${s.strategy}): ${s.rebootedAndVerifiedCount} verified, ${s.triggeredCount} rebooting, ${s.suppressedCount} suppressed, ${s.failedCount} failed.`,
          err: s.failedCount > 0 && s.rebootedAndVerifiedCount === 0 && s.triggeredCount === 0,
        };
      }, 'Reboot orchestration failed');
    } catch (err: unknown) {
      const errMsg = err instanceof Error ? err.message : String(err);
      if (errMsg.includes('Reboot approval required') || (err as { requiresRebootApproval?: boolean })?.requiresRebootApproval) {
        const approvalChoice = await promptForActionCredentials({
          actionLabel: 'Reboot Approval Required',
          title: dep ? `Approve Reboot: ${dep.name}` : `Approve Reboot: ${deploymentId}`,
          targetLabel:
            targetIds.length === 1
              ? singleAsset?.hostname || '1 device'
              : `${Math.max(1, targetIds.length)} device(s)`,
          detail:
            'This deployment includes updates requiring system restarts. Confirm below to explicitly authorize launching this restart wave (Administrator required if no pre-approved record exists).',
          summaryLines: [
            `Strategy: ${options.strategy === 'Staggered' ? `Staggered waves (batch ${options.batchSize ?? 2})` : 'Immediate controlled reboot'}`,
            `Grace countdown: ${options.delaySeconds ?? 15}s before restart`,
          ],
          preferredCredentialRefId: singleAsset?.credentialRefId || null,
          allowDefaultSession: true,
          defaultSaveToVault: false,
          confirmLabel: 'Approve & Launch Reboot Wave',
          tone: 'danger',
        });
        if (approvalChoice) {
          await runAndRefresh(async () => {
            triggerImmediateActivityPoll();
            const res = await api.orchestrateDeploymentReboots(deploymentId, {
              ...options,
              ...credsPayload,
              approvedReboot: true,
            });
            void import('./activityStore.ts').then((m) => m.refreshActivitySnapshot());
            const s = res.summary;
            return {
              msg: `Reboot orchestration approved & executed (${s.strategy}): ${s.rebootedAndVerifiedCount} verified, ${s.triggeredCount} rebooting.`,
              err: false,
            };
          }, 'Reboot approval orchestration failed');
          return;
        }
      }
      throw err;
    }
  };

  const handleCreateRestorePoint = async (
    assetId: string,
    suspendBitlocker = false
  ) => {
    const target = workspace.assets.find((a) => a.id === assetId);
    const needsFirstCred = !hasUsableCredentials();
    const choice = await promptForActionCredentials({
      actionLabel: 'Pre-Patch Restore Point Check',
      title: `Restore Point & Safety Check`,
      targetLabel: target?.hostname || assetId,
      detail: needsFirstCred
        ? 'Enter Windows admin credentials to inspect System Restore & create a checkpoint.'
        : undefined,
      summaryLines: [
        'Checks free disk, battery AC status, and pending reboot flags',
        'Creates a Windows System Restore checkpoint if none was taken in the last 24h',
        ...(suspendBitlocker
          ? ['Suspends BitLocker protection for 1 reboot cycle']
          : []),
      ],
      preferredCredentialRefId: target?.credentialRefId || null,
      allowDefaultSession: !needsFirstCred,
      defaultSaveToVault: needsFirstCred,
      confirmLabel: 'Authorize & Run Check',
      tone: 'primary',
    });
    if (!choice) return undefined;
    const credsPayload = await resolveActionCredPayload(choice, [assetId]);
    let checkResult: Awaited<ReturnType<typeof api.createAssetRestorePoint>>['safetyCheck'] | undefined;
    await runAndRefresh(async () => {
      triggerImmediateActivityPoll();
      const res = await api.createAssetRestorePoint(assetId, {
        suspendBitlocker,
        ...credsPayload,
      });
      void import('./activityStore.ts').then((m) => m.refreshActivitySnapshot());
      checkResult = res.safetyCheck;
      const statusLabel = res.safetyCheck.restorePointStatus ?? 'Skipped';
      return {
        msg: `Pre-patch check (${target?.hostname ?? assetId}): Restore Point ${statusLabel}${res.safetyCheck.bitlockerSuspended ? ' · BitLocker suspended for 1 reboot' : ''}.`,
        err: !res.safetyCheck.safe,
      };
    }, 'Restore point check failed');
    return checkResult;
  };

  return {
    runAction,
    runAndRefresh,
    resolveActionCredPayload,
    runUninstallBatch,
    handleUninstallPatches,
    authorizeDeploymentAction,
    handleExecuteDeployment,
    handleRollbackDeployment,
    handleRebootOrchestrate,
    handleCreateRestorePoint,
    handleDiscoverLocal,
    handleSyncFeeds,
    handleDiscover,
    ensureCredentialsConfigured,
    handleDiscoverOne: async (
      assetId: string,
      scope: ScanScope = 'all',
      credentialRefId?: string | null
    ) => {
      const isCredFree = scope === 'reachability' || scope === 'compliance';
      if (!isCredFree) {
        if (!(await ensureCredentialsConfigured('Scan Device', assetId))) return;
      }
      await runAndRefresh(async () => {
        triggerImmediateActivityPoll();
        const res = await api.discoverAssets([assetId], credentialRefId, null, scope);
        void import('./activityStore.ts').then((m) => m.refreshActivitySnapshot());
        if (res.stopped) return { msg: 'Device scan stopped by user.', err: true };
        if (scope === 'compliance') {
          return { msg: `Compliance check complete: ${res.matchedPairs} update match(es) refreshed.` };
        }
        if (res.queuedConnectorCount) return { msg: 'Direct probe unreachable; queued Discovery job for the asset’s Online connector.' };
        if (res.authFailedCount) {
          return {
            msg: res.lastInventoryWarning || res.lastError || 'Credentialed scan failed authentication — inspect error details or rotate secret.',
            err: true,
          };
        }
        if (res.inventoryWarningCount) return { msg: res.lastInventoryWarning || 'Host is reachable, but no hardware/software inventory was collected.', err: true };
        return {
          msg: res.discoveredCount > 0
            ? res.credentialedCount ? 'Credentialed scan succeeded.' : scope === 'reachability' ? 'Device is online and reachable.' : 'Manual scan succeeded.'
            : res.lastError || 'Manual scan confirmed asset unreachable.',
          err: res.unreachableCount > 0,
        };
      }, 'Manual scan failed');
    },
    handleClearAll: async () => {
      const { blob, filename, sheets, exportReceipt } = await api.exportAllDataExcel();
      downloadBlob(blob, filename);
      const res = await api.clearAllDatabase('CLEAR ALL', exportReceipt);
      ctx.setSelectedAssetId(null);
      ctx.setSelectedUpdateId(null);
      ctx.setSelectedDeploymentId(null);
      ctx.setPolicyConfirmed(false);
      ctx.setChecklistDismissed(false);
      try {
        localStorage.removeItem(`patchpilot_setup_startup_${workspace.tenant.id}`);
        localStorage.removeItem(`patchpilot_setup_policy_${workspace.tenant.id}`);
        localStorage.removeItem(`patchpilot_setup_checklist_hidden_${workspace.tenant.id}`);
      } catch { /* ignore */ }
      await refreshWorkspace();
      notify(`Exported ${filename} (${sheets} sheets), cleared database, and removed ${res.cleanedPatchFiles} staged patch file(s).`);
    },
  };
}
