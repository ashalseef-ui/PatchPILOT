import type { ActionCredentialChoice, ActionCredentialPromptRequest } from '../components/credentials/ActionCredentialModal.tsx';
import { formatFriendlyError } from '../../shared/errorHints.ts';
import type { FleetInstalledPatchGroup, UninstallBatchOutcome } from '../../shared/uninstall.ts';
import { api, type WorkspacePayload } from '../api.ts';
import { downloadBlob } from './download.ts';

export type NotifyFn = (message: string, isError?: boolean) => void;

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
}) {
  const { workspace, refreshWorkspace, notify, promptForActionCredentials } = ctx;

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
      const choice = await promptForActionCredentials({
        actionLabel: opts.kind === 'patch' ? 'Uninstall Patch' : 'Uninstall Software',
        title: opts.title,
        targetLabel: singleAsset?.hostname || (uniqueAssetIds.length === 1 ? uniqueAssetIds[0] : `${uniqueAssetIds.length} endpoint(s)`),
        summaryLines: [
          `Removes ${opts.items.length} ${opts.kind === 'patch' ? 'update(s)' : 'app(s)'} from ${uniqueAssetIds.length} device${uniqueAssetIds.length === 1 ? '' : 's'}`,
          'A restart may be needed to finish removal',
          'Action is recorded in the audit log',
        ],
        preferredCredentialRefId: singleAsset?.credentialRefId || null,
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

  const authorizeDeploymentAction = async (deploymentId: string, action: 'execute' | 'rollback'): Promise<boolean> => {
    const dep = workspace.deployments.find((d) => d.id === deploymentId);
    const depTargets = workspace.deploymentTargets.filter((t) => t.deploymentId === deploymentId);
    const depAssetIds = depTargets.map((t) => t.assetId);
    const failedCount = depTargets.filter((t) => t.status === 'Failed' && t.attempts < 3).length;
    const singleAsset = depAssetIds.length === 1 ? workspace.assets.find((a) => a.id === depAssetIds[0]) : undefined;
    const isRollback = action === 'rollback';
    const isRetry = !isRollback && (dep?.status === 'Failed' || dep?.status === 'Partially Completed') && failedCount > 0;
    const choice = await promptForActionCredentials({
      actionLabel: isRollback ? 'Rollback Deployment' : isRetry ? 'Retry Failed Targets' : 'Execute Update Deployment',
      title: dep ? (isRollback ? `Rollback ${dep.name}` : isRetry ? `Retry ${dep.name}` : dep.name) : `${isRollback ? 'Rollback' : 'Deployment'} ${deploymentId}`,
      targetLabel: depAssetIds.length === 1 ? singleAsset?.hostname || '1 device' : `${isRetry ? failedCount : depAssetIds.length} device(s)`,
      summaryLines: isRollback
        ? [
            `Reverts this rollout across ${depAssetIds.length} device${depAssetIds.length === 1 ? '' : 's'}`,
            'Cancels any queued jobs and clears verified status',
            'Backup reference is attached when available',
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
      confirmLabel: isRollback ? 'Authorize & Rollback' : isRetry ? 'Retry Failed Only' : 'Authorize & Run',
      tone: isRollback ? 'danger' : 'primary',
    });
    if (!choice) return false;
    if (choice.mode === 'ephemeral' && choice.saveToVault) await resolveActionCredPayload(choice, depAssetIds);
    return true;
  };

  const handleExecuteDeployment = async (deploymentId: string) => {
    if (!(await authorizeDeploymentAction(deploymentId, 'execute'))) return;
    await runAndRefresh(async () => {
      const res = await api.executeDeployment(deploymentId);
      return {
        msg: res.pausedDueToThreshold
          ? `Rollout paused automatically: ${res.deployment.pausedReason}`
          : `Rollout finished with status: ${res.deployment.status} (${res.deployment.successCount} ok, ${res.deployment.failureCount} failed)`,
        err: res.pausedDueToThreshold || res.deployment.status === 'Failed',
      };
    }, 'Execution blocked');
  };

  const handleRollbackDeployment = async (deploymentId: string, reason = 'Rollback initiated from Installed Patches & Updates') => {
    if (!(await authorizeDeploymentAction(deploymentId, 'rollback'))) return;
    await runAndRefresh(async () => {
      const res = await api.rollbackDeployment(deploymentId, reason);
      return { msg: `Rollback recorded across ${res.rolledBackCount} target(s) (audit logged).` };
    }, 'Rollback failed');
  };

  const handleEnableManagedMode = async () => {
    await api.updateSettings({ readOnlyMode: false });
    await refreshWorkspace();
    notify('Managed Mode enabled — patch and software uninstalls are now active.');
  };

  const handleDiscoverLocal = (verb: 'Discovered' | 'Read-only scan complete') =>
    runAndRefresh(async () => {
      const res = await api.discoverLocalHost();
      return {
        msg:
          verb === 'Discovered'
            ? `Discovered local host ${res.asset.hostname} (${res.softwareCount} live packages, ${res.matchedPairs} advisory match(es)).`
            : `Read-only scan complete: ${res.asset.hostname} (${res.softwareCount} software & runtime items collected, ${res.matchedPairs} advisory match(es)).`,
      };
    }, verb === 'Discovered' ? 'Local host discovery failed' : 'Local host scan failed');

  const handleSyncFeeds = () =>
    runAndRefresh(async () => {
      const res = await api.syncLiveFeeds();
      return {
        msg: `Synced CISA KEV (${res.kevFetched}), MSRC (${res.msrcFetched}) & EPSS (${res.epssEnrichedCount} scored): +${res.importedCount} updates, ${res.ransomwareLinkedCount} ransomware-linked, ${res.matchedPairs} pairs matched.`,
      };
    }, 'Feed sync failed');

  const handleDiscover = async (ids?: string[]): Promise<boolean> => {
    try {
      const res = await api.discoverAssets(ids);
      await refreshWorkspace();
      const parts = [
        res.credentialedCount ? ` · ${res.credentialedCount} credentialed` : '',
        res.authFailedCount ? `, ${res.authFailedCount} auth failure(s)` : '',
        res.queuedConnectorCount ? `, ${res.queuedConnectorCount} queued via Online connector` : '',
        res.inventoryWarningCount ? `, ${res.inventoryWarningCount} reachable without inventory` : '',
      ].join('');
      const hasWarn = Boolean(
        (res.discoveredCount === 0 && res.unreachableCount > 0 && !res.queuedConnectorCount) ||
        res.authFailedCount ||
        res.inventoryWarningCount
      );
      notify(
        `Manual read-only scan complete: ${res.discoveredCount} reachable, ${res.unreachableCount} unreachable${parts}.${res.lastInventoryWarning ? ` ${res.lastInventoryWarning.slice(0, 140)}` : ''}`,
        hasWarn
      );
      return true;
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Scan failed', true);
      return false;
    }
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
    handleEnableManagedMode,
    handleDiscoverLocal,
    handleSyncFeeds,
    handleDiscover,
    handleDiscoverOne: (assetId: string) =>
      runAndRefresh(async () => {
        const res = await api.discoverAssets([assetId]);
        if (res.queuedConnectorCount) return { msg: 'Direct probe unreachable; queued Discovery job for the asset’s Online connector.' };
        if (res.authFailedCount) return { msg: 'Credentialed scan failed authentication — inspect error details or rotate secret.', err: true };
        if (res.inventoryWarningCount) return { msg: res.lastInventoryWarning || 'Host is reachable, but no hardware/software inventory was collected.', err: true };
        return {
          msg: res.discoveredCount > 0
            ? res.credentialedCount ? 'Credentialed read-only scan succeeded.' : 'Manual read-only scan succeeded.'
            : 'Manual scan confirmed asset unreachable.',
          err: res.unreachableCount > 0,
        };
      }, 'Manual scan failed'),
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
        localStorage.removeItem(`patchpilot_setup_dismissed_${workspace.tenant.id}`);
        localStorage.removeItem(`patchpilot_setup_policy_${workspace.tenant.id}`);
        localStorage.removeItem(`patchpilot_setup_checklist_hidden_${workspace.tenant.id}`);
      } catch { /* ignore */ }
      await refreshWorkspace();
      notify(`Exported ${filename} (${sheets} sheets), cleared database, and removed ${res.cleanedPatchFiles} staged patch file(s).`);
    },
  };
}
