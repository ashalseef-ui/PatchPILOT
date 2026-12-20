import type {
  ApprovalRequest,
  Asset,
  AssetUpdateStatus,
  Deployment,
  PatchPilotDatabase,
  PromotionGateReport,
  UserAccount,
} from '../../shared/types.ts';
import { validateMaintenanceWindowEligibility } from '../../shared/maintenance.ts';
import { findVerifiedStagedPatchForUpdate } from '../patchRepo.ts';
import { getCurrentTenantId } from '../storage.ts';
import { appendAudit } from './context.ts';

export { validateMaintenanceWindowEligibility };

export function hasRecentVerifiedBackup(db: PatchPilotDatabase, assetId: string): boolean {
  const sevenDaysAgo = Date.now() - 7 * 86400_000;
  return db.configurationBackups.some(
    (b) =>
      b.assetId === assetId &&
      b.status === 'Verified' &&
      new Date(b.createdAt).getTime() >= sevenDaysAgo
  );
}

export function evaluatePromotionGate(
  db: PatchPilotDatabase,
  updateId: string,
  fromRingId: string,
  toRingId: string
): PromotionGateReport {
  const update = db.updates.find((u) => u.id === updateId);
  const toAssets = db.assets.filter((a) => a.ringId === toRingId);
  const fromAssets = db.assets.filter((a) => a.ringId === fromRingId);

  const pendingPrerequisites: string[] = [];
  const unsupportedUpgradePaths: string[] = [];
  const unreachableOrFailedAssets: Array<{ assetId: string; hostname: string; reason: string }> = [];
  const missingBackupAssets: Array<{ assetId: string; hostname: string }> = [];
  const previousRingFailures: Array<{ assetId: string; hostname: string; status: AssetUpdateStatus }> = [];

  let eligibleAssetCount = 0;
  let rebootRequiredCount = 0;

  const updateByExternalId = new Map(db.updates.map((u) => [u.externalId, u]));
  const assetUpdateByKey = new Map(
    db.assetUpdates.map((au) => [`${au.assetId}|${au.updateId}`, au])
  );

  // Check previous ring health (asset-update failures AND failed/rolled-back targets from prior deployments)
  const priorRingDeployments = db.deployments.filter(
    (d) => d.updateId === updateId && d.ringId === fromRingId
  );
  const priorRingDeploymentIds = new Set(priorRingDeployments.map((d) => d.id));
  const failedPriorTargetByAsset = new Map<string, PatchPilotDatabase['deploymentTargets'][number]>();
  for (const t of db.deploymentTargets) {
    if (
      priorRingDeploymentIds.has(t.deploymentId) &&
      (t.status === 'Failed' || t.status === 'Rolled Back') &&
      !failedPriorTargetByAsset.has(t.assetId)
    ) {
      failedPriorTargetByAsset.set(t.assetId, t);
    }
  }

  for (const fa of fromAssets) {
    const au = assetUpdateByKey.get(`${fa.id}|${updateId}`);
    if (
      au &&
      (au.status === 'Failed' || au.status === 'Rolled back' || au.status === 'Verification pending')
    ) {
      previousRingFailures.push({ assetId: fa.id, hostname: fa.hostname, status: au.status });
      continue;
    }
    if (au?.status !== 'Compliant') {
      const failedTarget = failedPriorTargetByAsset.get(fa.id);
      if (failedTarget) {
        previousRingFailures.push({
          assetId: fa.id,
          hostname: fa.hostname,
          status: failedTarget.status === 'Rolled Back' ? 'Rolled back' : 'Failed',
        });
      }
    }
  }

  for (const asset of toAssets) {
    const au = assetUpdateByKey.get(`${asset.id}|${updateId}`);
    if (!au || au.status === 'Not applicable' || au.status === 'Excluded') {
      continue;
    }
    if (au.status === 'Not assessed') {
      unreachableOrFailedAssets.push({
        assetId: asset.id,
        hostname: asset.hostname,
        reason: 'Not assessed — re-scan or specify a numeric target version before promotion',
      });
      continue;
    }

    eligibleAssetCount++;

    if (update?.rebootRequired) {
      rebootRequiredCount++;
    }

    if (asset.connectorHealth === 'Unreachable' || asset.connectorHealth === 'Stale') {
      unreachableOrFailedAssets.push({
        assetId: asset.id,
        hostname: asset.hostname,
        reason: asset.discoveryError || `Asset is ${asset.connectorHealth}`,
      });
    } else if (au.status === 'Failed') {
      unreachableOrFailedAssets.push({
        assetId: asset.id,
        hostname: asset.hostname,
        reason: au.evidence,
      });
    }

    // Check firmware prerequisite / upgrade path
    if (update && update.prerequisites.length > 0) {
      for (const preExtId of update.prerequisites) {
        const preUpdate = updateByExternalId.get(preExtId);
        if (preUpdate) {
          const prePair = assetUpdateByKey.get(`${asset.id}|${preUpdate.id}`);
          if (prePair && prePair.status !== 'Compliant') {
            pendingPrerequisites.push(`${asset.hostname} missing prerequisite ${preExtId}`);
            unsupportedUpgradePaths.push(
              `${asset.hostname} (${asset.osOrFirmwareVersion}) requires intermediate ${preExtId} before ${update.externalId}`
            );
          }
        }
      }
    }

    // Check config backup requirement for network & storage firmware
    if (
      db.settings.requireBackupBeforeFirmware &&
      update?.updateType === 'Firmware' &&
      ['Network Switch', 'Firewall', 'Router', 'Storage Array'].includes(asset.assetType) &&
      !hasRecentVerifiedBackup(db, asset.id)
    ) {
      missingBackupAssets.push({ assetId: asset.id, hostname: asset.hostname });
    }
  }

  const missingStagedRepoArtifact =
    db.settings.requireCentralRepoOnly &&
    update &&
    !findVerifiedStagedPatchForUpdate(db, update.id, getCurrentTenantId())
      ? `Central repo enforcement is enabled, but no SHA-256 verified artifact for ${update.externalId} was found in "${db.settings.localPatchRepoPath}".`
      : null;

  const blocked =
    pendingPrerequisites.length > 0 ||
    unsupportedUpgradePaths.length > 0 ||
    missingBackupAssets.length > 0 ||
    previousRingFailures.length > 0 ||
    Boolean(missingStagedRepoArtifact);

  return {
    updateId,
    fromRingId,
    toRingId,
    targetAssetCount: toAssets.length,
    eligibleAssetCount,
    blocked,
    pendingPrerequisites,
    unsupportedUpgradePaths,
    unreachableOrFailedAssets,
    rebootRequiredCount,
    missingBackupAssets,
    previousRingFailures,
    missingStagedRepoArtifact,
  };
}

export function determineApprovalRequirement(
  db: PatchPilotDatabase,
  updateId: string,
  targetAssets: Asset[]
): { riskLevel: ApprovalRequest['riskLevel']; requiredApprovals: 1 | 2 } {
  const update = db.updates.find((u) => u.id === updateId);
  const hasProdInfra = targetAssets.some(
    (a) =>
      a.environment === 'Production' &&
      ['Network Switch', 'Firewall', 'Router', 'Storage Array'].includes(a.assetType)
  );
  const isCriticalProd =
    targetAssets.some((a) => a.environment === 'Production' && a.criticality === 'Critical') ||
    (update?.severity === 'Critical' && update?.knownExploited);

  if (
    (db.settings.requireSecondApproverForProdInfra && hasProdInfra && update?.updateType === 'Firmware') ||
    (db.settings.requireSecondApproverForCritical && isCriticalProd && update?.severity === 'Critical')
  ) {
    return { riskLevel: 'Critical Production', requiredApprovals: 2 };
  }
  if (update?.severity === 'Critical' || update?.updateType === 'Firmware') {
    return { riskLevel: 'High-Risk', requiredApprovals: 1 };
  }
  return { riskLevel: 'Standard', requiredApprovals: 1 };
}

export function countActiveEligibleApprovers(db: PatchPilotDatabase): number {
  return db.users.filter(
    (u) => u.active && (u.role === 'Administrator' || u.role === 'Approver')
  ).length;
}

export function applyApprovalDecision(
  db: PatchPilotDatabase,
  approval: ApprovalRequest,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  decision: 'Approved' | 'Rejected',
  comment?: string
):
  | {
      ok: true;
      approval: ApprovalRequest;
      deployment: Deployment | undefined;
      dualControlEnforced: boolean;
      soleAdminSignoff: boolean;
    }
  | {
      ok: false;
      statusCode: 400 | 403;
      error: string;
    } {
  if (approval.status !== 'Pending') {
    return { ok: false, statusCode: 400, error: `Approval already finalized as ${approval.status}.` };
  }

  const activeApprovers = db.users.filter(
    (u) => u.active && (u.role === 'Administrator' || u.role === 'Approver')
  );
  const dualControlEnforced = activeApprovers.length >= 2;
  const otherApproverExists = activeApprovers.some((u) => u.id !== approval.requestedByUserId);
  const isAdmin = actor.role === 'Administrator';

  if (
    decision === 'Approved' &&
    approval.requestedByUserId === actor.id &&
    approval.riskLevel !== 'Standard' &&
    ((dualControlEnforced && otherApproverExists) || !isAdmin)
  ) {
    return {
      ok: false,
      statusCode: 403,
      error:
        'Segregation of duties enforced: The requester cannot approve their own high-risk or critical production deployment.',
    };
  }

  if ((dualControlEnforced || !isAdmin) && approval.decisions.some((d) => d.approverUserId === actor.id)) {
    return {
      ok: false,
      statusCode: 400,
      error:
        'You have already recorded a decision on this request. A second independent approver is required.',
    };
  }

  const prevState = `${approval.status} (${approval.decisions.length}/${approval.requiredApprovals})`;
  approval.decisions.push({
    approverUserId: actor.id,
    approverName: actor.name,
    approverRole: actor.role,
    decision,
    comment: comment?.trim() || `${decision} by ${actor.role}`,
    decidedAt: new Date().toISOString(),
  });

  const deployment = db.deployments.find((d) => d.id === approval.deploymentId);
  let soleAdminSignoff = false;

  if (decision === 'Rejected') {
    approval.status = 'Rejected';
    if (deployment) {
      deployment.status = 'Cancelled';
      deployment.pausedReason = `Rejected by ${actor.name}: ${comment || 'No reason provided'}`;
      db.deploymentTargets
        .filter((t) => t.deploymentId === deployment.id)
        .forEach((t) => {
          if (t.status === 'Queued') t.status = 'Cancelled';
        });
    }
  } else {
    const distinctApprovers = new Set(
      approval.decisions.filter((d) => d.decision === 'Approved').map((d) => d.approverUserId)
    );
    const approveCount = distinctApprovers.size;
    soleAdminSignoff =
      !dualControlEnforced && isAdmin && approveCount < approval.requiredApprovals;

    if (approveCount >= approval.requiredApprovals || (!dualControlEnforced && isAdmin)) {
      approval.status = 'Approved';
      if (deployment) {
        deployment.pausedReason = null;
        if (deployment.status === 'Paused') {
          deployment.status = 'Queued';
        }
        const targets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
        for (const t of targets) {
          const au = db.assetUpdates.find(
            (x) => x.assetId === t.assetId && x.updateId === deployment.updateId
          );
          if (au && (au.status === 'Pending' || au.status === 'Scheduled')) {
            au.status = 'Approved';
            au.updatedAt = new Date().toISOString();
          }
        }
      }
    }
  }

  const auditNote = soleAdminSignoff
    ? `${comment?.trim() || 'Approved'} (Sole-administrator authority exercised; fewer than 2 active approvers configured)`
    : comment?.trim() || `${decision} via approval workflow`;

  appendAudit(
    db,
    actor,
    decision === 'Rejected' ? 'APPROVAL_REJECTED' : 'APPROVAL_RECORDED',
    'Approval',
    approval.id,
    deployment?.name || approval.id,
    prevState,
    `${approval.status} (${approval.decisions.length}/${approval.requiredApprovals})`,
    auditNote
  );

  return { ok: true, approval, deployment, dualControlEnforced, soleAdminSignoff };
}
