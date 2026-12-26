import crypto from 'node:crypto';
import type {
  Asset,
  PatchPilotDatabase,
  SoftwareSourceCategory,
  UninstallJob,
  UninstallTargetResult,
  UserAccount,
} from '../../shared/types/index.ts';
import {
  getProtectedPackageReason,
  getUninstallCommandPreview,
  isSafeUninstallPackageName,
} from '../../shared/uninstall.ts';
import { resolveAdapterForAsset } from '../adapters/index.ts';
import { appendAudit } from './context.ts';
import { validateMaintenanceWindowEligibility } from './gates.ts';
import {
  doesSoftwareMatchPackage,
  recomputeUninstallJobSummary,
} from './uninstallHelpers.ts';

export { executeUninstallJob } from './uninstallExecution.ts';
export {
  doesSoftwareMatchPackage,
  markUninstalledUpdatesPending,
  recomputeUninstallJobSummary,
} from './uninstallHelpers.ts';

export function createUninstallJob(
  db: PatchPilotDatabase,
  input: {
    packageName: string;
    targetAssetIds: string[];
    sourceCategory?: SoftwareSourceCategory;
    maintenanceWindowId?: string | null;
    outsideWindowOverride?: boolean;
    overrideReason?: string;
    reason?: string;
  },
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>
): UninstallJob {
  const cleanName = (input.packageName || '').trim();
  if (!isSafeUninstallPackageName(cleanName)) {
    throw new Error(
      'Invalid package name. Only alphanumeric characters, dots, plus, colons, spaces, parentheses, slashes, underscores, and hyphens are allowed.'
    );
  }
  const protectedReason = getProtectedPackageReason(cleanName);
  if (protectedReason) {
    throw new Error(protectedReason);
  }

  const uniqueAssetIds = Array.from(new Set((input.targetAssetIds || []).filter(Boolean)));
  if (uniqueAssetIds.length === 0) {
    throw new Error('Select at least one target asset for uninstallation.');
  }

  const targetAssets = uniqueAssetIds
    .map((id) => db.assets.find((a) => a.id === id))
    .filter((a): a is Asset => Boolean(a));
  if (targetAssets.length === 0) {
    throw new Error('No matching target assets found.');
  }

  const reason = (input.reason || '').trim();
  if (!reason) {
    throw new Error('Provide a justification/change reason before scheduling uninstallation.');
  }

  if (input.maintenanceWindowId) {
    const mw = db.maintenanceWindows.find((m) => m.id === input.maintenanceWindowId);
    if (!mw) {
      throw new Error('Selected maintenance window was not found.');
    }
    const mwCheck = validateMaintenanceWindowEligibility(
      mw,
      Boolean(input.outsideWindowOverride),
      undefined,
      { checkTimeWindow: true }
    );
    if (!mwCheck.valid) {
      throw new Error(mwCheck.reason || 'Maintenance window eligibility check failed.');
    }
  }

  const normalized = cleanName.toLowerCase();
  const matchedSoftwareRows = db.installedSoftware.filter(
    (s) => uniqueAssetIds.includes(s.assetId) && doesSoftwareMatchPackage(s, cleanName)
  );
  const vendor = matchedSoftwareRows[0]?.vendor || 'Unknown';
  const sourceCategory: SoftwareSourceCategory =
    input.sourceCategory || matchedSoftwareRows[0]?.sourceCategory || 'Package Manager';

  const targetsHighImpact =
    targetAssets.some(
      (a) =>
        a.criticality === 'Critical' ||
        (a.environment === 'Production' &&
          [
            'Windows Server',
            'Linux Server',
            'Hypervisor',
            'Firewall',
            'Router',
            'Network Switch',
            'Storage Array',
          ].includes(a.assetType))
    ) || targetAssets.length > 5;

  const activeAdmins = db.users.filter((u) => u.active && u.role === 'Administrator');
  const requiresApproval = targetsHighImpact && db.settings.requireSecondApproverForCritical;
  const requiredApprovals: 1 | 2 = requiresApproval && activeAdmins.length >= 2 ? 2 : 1;

  const now = new Date().toISOString();
  const targets: UninstallTargetResult[] = targetAssets.map((asset) => {
    const installedEntry = matchedSoftwareRows.find((s) => s.assetId === asset.id);
    const adapter = resolveAdapterForAsset(asset);
    return {
      assetId: asset.id,
      hostname: asset.hostname,
      installedVersion: installedEntry?.version || 'Unspecified',
      sourceCategory: installedEntry?.sourceCategory || sourceCategory,
      status: 'Pending',
      adapterUsed: adapter.name,
      commandPreview: getUninstallCommandPreview(
        asset,
        cleanName,
        installedEntry?.sourceCategory || sourceCategory
      ),
      verifiedRemoved: false,
      error: null,
      completedAt: null,
    };
  });

  const job: UninstallJob = {
    id: `uninst-${crypto.randomUUID().slice(0, 8)}`,
    packageName: cleanName,
    normalizedPackageName: normalized,
    vendor,
    sourceCategory,
    targetAssetIds: targetAssets.map((a) => a.id),
    maintenanceWindowId: input.maintenanceWindowId || null,
    outsideWindowOverride: Boolean(input.outsideWindowOverride),
    overrideReason: input.outsideWindowOverride ? (input.overrideReason || '').trim() || null : null,
    reason,
    status: requiresApproval ? 'Pending Approval' : 'Queued',
    requiresApproval,
    requiredApprovals,
    requestedByUserId: actor.id,
    requestedByName: actor.name,
    approvedByUserIds: [],
    approvedByNames: [],
    createdAt: now,
    startedAt: null,
    completedAt: null,
    successCount: 0,
    failureCount: 0,
    skippedCount: 0,
    targets,
  };

  if (!db.uninstallJobs) db.uninstallJobs = [];
  db.uninstallJobs.unshift(job);
  appendAudit(
    db,
    actor,
    'UNINSTALL_JOB_CREATED',
    'SoftwareUninstall',
    job.id,
    `${job.packageName} (${targets.length} host${targets.length === 1 ? '' : 's'})`,
    'Installed',
    job.status,
    reason
  );
  return job;
}

export function approveUninstallJob(
  db: PatchPilotDatabase,
  uninstallJobId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>
): UninstallJob {
  const job = (db.uninstallJobs ?? []).find((j) => j.id === uninstallJobId);
  if (!job) throw new Error('Uninstall job not found.');
  if (job.status !== 'Pending Approval') {
    throw new Error(`Uninstall job is already ${job.status}.`);
  }
  if (job.approvedByUserIds.includes(actor.id)) {
    throw new Error('You have already signed off on this uninstall request.');
  }
  const activeAdmins = db.users.filter((u) => u.active && u.role === 'Administrator');
  const otherAdmins = activeAdmins.filter((u) => u.id !== job.requestedByUserId);
  const hasOtherAdminApproval = job.approvedByUserIds.some((id) => id !== job.requestedByUserId);
  if (
    job.requiredApprovals >= 2 &&
    otherAdmins.length >= 1 &&
    job.requestedByUserId === actor.id &&
    (!hasOtherAdminApproval || otherAdmins.length >= 2)
  ) {
    throw new Error(
      'Segregation of duties: another Administrator must provide approval for high-impact Production/Critical uninstallations.'
    );
  }

  job.approvedByUserIds.push(actor.id);
  job.approvedByNames.push(actor.name);
  if (job.approvedByUserIds.length >= job.requiredApprovals) {
    job.status = 'Queued';
  }
  appendAudit(
    db,
    actor,
    'UNINSTALL_JOB_APPROVED',
    'SoftwareUninstall',
    job.id,
    job.packageName,
    'Pending Approval',
    `${job.status} (${job.approvedByNames.length}/${job.requiredApprovals} approvals)`,
    job.reason
  );
  return job;
}

export function cancelUninstallJob(
  db: PatchPilotDatabase,
  uninstallJobId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>
): UninstallJob {
  const job = (db.uninstallJobs ?? []).find((j) => j.id === uninstallJobId);
  if (!job) throw new Error('Uninstall job not found.');
  if (job.status === 'Completed' || job.status === 'Cancelled') {
    throw new Error(`Uninstall job is already ${job.status}.`);
  }
  const now = new Date().toISOString();
  const prev = job.status;
  job.status = 'Cancelled';
  job.completedAt = now;
  for (const t of job.targets) {
    if (t.status === 'Pending' || t.status === 'Running') {
      t.status = 'Skipped';
      t.error = `Cancelled by ${actor.name}`;
      t.completedAt = now;
    }
  }
  for (const cj of db.jobs) {
    if (
      cj.jobType === 'Uninstall' &&
      cj.uninstallPayload?.uninstallJobId === job.id &&
      (cj.state === 'Queued' || cj.state === 'Running')
    ) {
      cj.state = 'Cancelled';
      cj.updatedAt = now;
    }
  }
  recomputeUninstallJobSummary(job, now);
  job.status = 'Cancelled';
  appendAudit(
    db,
    actor,
    'UNINSTALL_JOB_CANCELLED',
    'SoftwareUninstall',
    job.id,
    job.packageName,
    prev,
    'Cancelled',
    `Cancelled by ${actor.name}`
  );
  return job;
}
