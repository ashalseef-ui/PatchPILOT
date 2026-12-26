import crypto from 'node:crypto';
import type {
  AssetUpdate,
  AssetUpdateStatus,
  Exclusion,
  PatchPilotDatabase,
  UserAccount,
} from '../../shared/types/index.ts';
import { appendAudit } from './context.ts';

export function countActiveEligibleApprovers(db: PatchPilotDatabase): number {
  return db.users.filter(
    (u) => u.active && (u.role === 'Administrator' || u.role === 'Approver')
  ).length;
}

export function sweepExpiredExclusions(
  db: PatchPilotDatabase,
  nowMs = Date.now()
): number {
  let expiredCount = 0;
  const nowIso = new Date(nowMs).toISOString();
  for (const ex of db.exclusions) {
    const isActive = ex.active || ex.status === 'Active';
    if (!isActive) continue;
    const expMs = Date.parse(ex.expiresAt);
    if (!Number.isFinite(expMs) || expMs > nowMs) continue;

    ex.active = false;
    ex.status = 'Expired';
    ex.expiredAt = nowIso;
    expiredCount++;

    const au = db.assetUpdates.find(
      (x) => x.exclusionId === ex.id || (x.assetId === ex.assetId && x.updateId === ex.updateId && x.status === 'Excluded')
    );
    if (au) {
      au.status = 'Pending';
      au.exclusionId = null;
      au.evidence = `Exclusion expired on ${ex.expiresAt.slice(0, 10)}; returned to Pending`;
      au.updatedAt = nowIso;
    }

    appendAudit(
      db,
      { id: 'system-scheduler', name: 'Exclusion Policy Engine', role: 'Administrator' },
      'EXCLUSION_EXPIRED',
      'Exclusion',
      ex.id,
      `${ex.assetId} / ${ex.updateId}`,
      'Active (Excluded)',
      'Expired (Pending)',
      `Exclusion passed expiry date ${ex.expiresAt.slice(0, 10)} and reverted asset update to Pending`
    );
  }
  return expiredCount;
}

export function findActiveApprovedExclusion(
  db: PatchPilotDatabase,
  assetId: string,
  updateId: string,
  nowMs = Date.now()
): Exclusion | null {
  for (const ex of db.exclusions) {
    if (ex.assetId !== assetId || ex.updateId !== updateId) continue;
    const isApprovedActive = ex.active && ex.status === 'Active';
    if (!isApprovedActive) continue;
    const expMs = Date.parse(ex.expiresAt);
    if (!Number.isFinite(expMs) || expMs <= nowMs) continue;
    return ex;
  }
  return null;
}

function applyExclusionToAssetUpdate(
  db: PatchPilotDatabase,
  exclusion: Exclusion,
  assetVersion: string,
  targetVersion: string
): { assetUpdate: AssetUpdate; prevStatus: AssetUpdateStatus } {
  let au = db.assetUpdates.find(
    (x) => x.assetId === exclusion.assetId && x.updateId === exclusion.updateId
  );
  const prevStatus: AssetUpdateStatus = au?.status ?? 'Not assessed';
  const now = new Date().toISOString();
  if (au) {
    au.status = 'Excluded';
    au.exclusionId = exclusion.id;
    au.evidence = `Excluded: ${exclusion.reason} (expires ${exclusion.expiresAt.slice(0, 10)})`;
    au.updatedAt = now;
  } else {
    au = {
      id: `au-${crypto.randomUUID().slice(0, 8)}`,
      assetId: exclusion.assetId,
      updateId: exclusion.updateId,
      status: 'Excluded',
      evidence: `Excluded: ${exclusion.reason} (expires ${exclusion.expiresAt.slice(0, 10)})`,
      detectedVersion: assetVersion,
      targetVersion,
      assessedAt: now,
      updatedAt: now,
      verifiedAt: null,
      exclusionId: exclusion.id,
    };
    db.assetUpdates.push(au);
  }
  return { assetUpdate: au, prevStatus };
}

export function createExclusionRequest(
  db: PatchPilotDatabase,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  params: { assetId: string; updateId: string; reason: string; owner: string; expiresAt: string }
): { exclusion: Exclusion; assetUpdate: AssetUpdate | null; autoApproved: boolean } {
  const asset = db.assets.find((a) => a.id === params.assetId);
  const upd = db.updates.find((u) => u.id === params.updateId);
  if (!asset || !upd) {
    throw new Error('ASSET_OR_UPDATE_NOT_FOUND');
  }

  const now = new Date().toISOString();
  const eligibleApprovers = countActiveEligibleApprovers(db);
  const soleAdminAutoApprove = eligibleApprovers < 2 && actor.role === 'Administrator';
  const excId = `exc-${crypto.randomUUID().slice(0, 8)}`;

  const exclusion: Exclusion = {
    id: excId,
    assetId: params.assetId,
    updateId: params.updateId,
    reason: params.reason.trim(),
    owner: params.owner.trim(),
    approvedBy: soleAdminAutoApprove ? `${actor.name} (${actor.role})` : 'Pending approval',
    createdAt: now,
    expiresAt: params.expiresAt,
    active: soleAdminAutoApprove,
    status: soleAdminAutoApprove ? 'Active' : 'Pending Approval',
    requestedByUserId: actor.id,
    requestedByName: `${actor.name} (${actor.role})`,
    approverUserId: soleAdminAutoApprove ? actor.id : null,
    approvedAt: soleAdminAutoApprove ? now : null,
    soleAdminAutoApproved: soleAdminAutoApprove,
    rejectedReason: null,
    expiredAt: null,
  };
  db.exclusions.unshift(exclusion);

  if (soleAdminAutoApprove) {
    const { assetUpdate, prevStatus } = applyExclusionToAssetUpdate(
      db,
      exclusion,
      asset.osOrFirmwareVersion,
      upd.targetVersion
    );
    appendAudit(
      db,
      actor,
      'EXCLUSION_CREATED',
      'Exclusion',
      excId,
      `${asset.hostname} / ${upd.externalId}`,
      prevStatus,
      `Excluded (sole-admin auto-approved until ${params.expiresAt.slice(0, 10)})`,
      params.reason.trim()
    );
    return { exclusion, assetUpdate, autoApproved: true };
  }

  appendAudit(
    db,
    actor,
    'EXCLUSION_REQUESTED',
    'Exclusion',
    excId,
    `${asset.hostname} / ${upd.externalId}`,
    'Pending',
    `Pending Approval (expires ${params.expiresAt.slice(0, 10)})`,
    params.reason.trim()
  );
  return { exclusion, assetUpdate: null, autoApproved: false };
}

export function approveExclusionRequest(
  db: PatchPilotDatabase,
  exclusionId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>
): { ok: true; exclusion: Exclusion; assetUpdate: AssetUpdate | null } | { ok: false; status: number; error: string } {
  const exc = db.exclusions.find((e) => e.id === exclusionId);
  if (!exc) return { ok: false, status: 404, error: 'Exclusion not found.' };
  if (exc.status !== 'Pending Approval' && exc.active) {
    return { ok: false, status: 400, error: 'Exclusion is already active.' };
  }
  if (exc.status === 'Expired') {
    return { ok: false, status: 400, error: 'Expired exclusions cannot be approved; submit a new request.' };
  }
  if (Date.parse(exc.expiresAt) <= Date.now()) {
    sweepExpiredExclusions(db);
    return { ok: false, status: 400, error: 'Exclusion expiry date has already passed.' };
  }

  const eligibleApprovers = countActiveEligibleApprovers(db);
  if (eligibleApprovers >= 2 && exc.requestedByUserId && exc.requestedByUserId === actor.id) {
    return {
      ok: false,
      status: 403,
      error: 'Dual approval required: the requester cannot approve their own exclusion when multiple approvers exist.',
    };
  }

  const now = new Date().toISOString();
  const asset = db.assets.find((a) => a.id === exc.assetId);
  const upd = db.updates.find((u) => u.id === exc.updateId);
  exc.status = 'Active';
  exc.active = true;
  exc.approverUserId = actor.id;
  exc.approvedBy = `${actor.name} (${actor.role})`;
  exc.approvedAt = now;
  exc.soleAdminAutoApproved = eligibleApprovers < 2 && actor.role === 'Administrator';

  const applied =
    asset && upd
      ? applyExclusionToAssetUpdate(db, exc, asset.osOrFirmwareVersion, upd.targetVersion)
      : null;

  appendAudit(
    db,
    actor,
    'EXCLUSION_APPROVED',
    'Exclusion',
    exc.id,
    `${asset?.hostname || exc.assetId} / ${upd?.externalId || exc.updateId}`,
    applied?.prevStatus ?? 'Pending Approval',
    `Excluded (approved until ${exc.expiresAt.slice(0, 10)})`,
    exc.reason
  );
  return { ok: true, exclusion: exc, assetUpdate: applied?.assetUpdate ?? null };
}

export function rejectExclusionRequest(
  db: PatchPilotDatabase,
  exclusionId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  reason: string
): { ok: true; exclusion: Exclusion } | { ok: false; status: number; error: string } {
  const exc = db.exclusions.find((e) => e.id === exclusionId);
  if (!exc) return { ok: false, status: 404, error: 'Exclusion not found.' };
  exc.active = false;
  exc.status = 'Rejected';
  exc.rejectedReason = reason.trim() || 'Rejected by approver';

  const au = db.assetUpdates.find((x) => x.exclusionId === exc.id);
  if (au) {
    au.status = 'Pending';
    au.exclusionId = null;
    au.evidence = `Exclusion rejected: ${exc.rejectedReason}`;
    au.updatedAt = new Date().toISOString();
  }

  appendAudit(
    db,
    actor,
    'EXCLUSION_REJECTED',
    'Exclusion',
    exc.id,
    `${exc.assetId} / ${exc.updateId}`,
    'Pending Approval',
    'Rejected (Pending)',
    exc.rejectedReason
  );
  return { ok: true, exclusion: exc };
}

export function revokeExclusionRecord(
  db: PatchPilotDatabase,
  exclusionId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>
): { ok: true; exclusion: Exclusion } | { ok: false; status: number; error: string } {
  const exc = db.exclusions.find((e) => e.id === exclusionId);
  if (!exc) return { ok: false, status: 404, error: 'Exclusion not found.' };
  exc.active = false;
  exc.status = 'Expired';
  exc.expiredAt = new Date().toISOString();

  const au = db.assetUpdates.find((x) => x.exclusionId === exc.id);
  if (au) {
    au.status = 'Pending';
    au.exclusionId = null;
    au.evidence = 'Exclusion revoked; re-queued as Pending';
    au.updatedAt = new Date().toISOString();
  }
  appendAudit(
    db,
    actor,
    'EXCLUSION_REVOKED',
    'Exclusion',
    exc.id,
    `${exc.assetId} / ${exc.updateId}`,
    'Excluded',
    'Pending',
    'Exclusion manually revoked'
  );
  return { ok: true, exclusion: exc };
}
