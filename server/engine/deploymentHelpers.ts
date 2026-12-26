import crypto from 'node:crypto';
import type {
  Asset,
  AssetUpdate,
  Deployment,
  DeploymentTarget,
  MaintenanceWindow,
  PatchPilotDatabase,
  UpdateItem,
} from '../../shared/types/index.ts';
import {
  type VaultedCredentialContext,
  resolveVaultedCredentialContext,
} from '../remote-scan/index.ts';

export function resolveWindowsDeployCredentialContext(
  db: PatchPilotDatabase,
  tenantId: string,
  asset: Asset,
  options?: {
    ephemeralDomainCtx?: VaultedCredentialContext | null;
    overrideCredentialRefId?: string | null;
  }
): VaultedCredentialContext | null {
  if (options?.ephemeralDomainCtx) return options.ephemeralDomainCtx;
  if (options?.overrideCredentialRefId) {
    const ctx = resolveVaultedCredentialContext(db, tenantId, options.overrideCredentialRefId);
    if (ctx) return ctx;
  }
  if (asset.credentialRefId) {
    const ctx = resolveVaultedCredentialContext(db, tenantId, asset.credentialRefId);
    if (ctx) return ctx;
  }
  const winFallback = db.credentialRefs.find(
    (c) =>
      c.protocol === 'Domain User / Password' ||
      c.protocol === 'WinRM / Kerberos' ||
      c.protocol === 'WinRM / NTLM'
  );
  return winFallback ? resolveVaultedCredentialContext(db, tenantId, winFallback.id) : null;
}

export function checkAssetDiskPreHealth(
  asset: Asset,
  downloadSizeMb: number
): { ok: true } | { ok: false; reason: string } {
  const disks = asset.hardware?.disks;
  if (!Array.isArray(disks) || disks.length === 0) return { ok: true };

  const candidates = disks.filter((d) => {
    if (!Number.isFinite(d.totalGb) || d.totalGb <= 0) return false;
    const fsLower = (d.filesystem || '').toLowerCase();
    if (fsLower === 'squashfs' || fsLower === 'tmpfs' || fsLower === 'devtmpfs') return false;
    const mount = (d.mount || '').trim();
    if (mount.startsWith('/snap') || mount.startsWith('/boot/efi')) return false;
    return disks.length === 1 || mount === '/' || mount === '/var' || mount === '/tmp' || /^c:/i.test(mount);
  });

  const requiredFreeMb = Math.max(256, (Number(downloadSizeMb) || 0) * 2);
  for (const disk of candidates) {
    const freeMb = Number.isFinite(disk.freeGb) ? disk.freeGb * 1024 : Infinity;
    const usedPct = typeof disk.usedPercent === 'number' ? disk.usedPercent : 0;
    if ((Number.isFinite(usedPct) && usedPct >= 99) || freeMb < requiredFreeMb) {
      return {
        ok: false,
        reason: `Pre-health check failed on ${asset.hostname}: volume "${disk.mount}" has ${disk.freeGb.toFixed(2)} GB free (${usedPct}% used), below ${Math.round(requiredFreeMb)} MB safe headroom.`,
      };
    }
  }
  return { ok: true };
}

export function resolveConnectorForTargets(
  db: PatchPilotDatabase,
  targets: DeploymentTarget[],
  assetById: Map<string, Asset>
): string {
  const counts = new Map<string, number>();
  for (const t of targets) {
    const cid = assetById.get(t.assetId)?.connectorId;
    if (cid) counts.set(cid, (counts.get(cid) ?? 0) + 1);
  }
  let bestId = db.connectors[0]?.id || 'local-host';
  let bestCount = -1;
  for (const [cid, count] of counts.entries()) {
    if (count > bestCount) {
      bestId = cid;
      bestCount = count;
    }
  }
  return bestId;
}

export function orderAndBatchTargets(
  targets: DeploymentTarget[],
  assets: Asset[],
  strategy: MaintenanceWindow['sequencingStrategy'],
  maxConcurrentJobs: number
): DeploymentTarget[][] {
  if (targets.length === 0) return [];
  const assetMap = new Map(assets.map((a) => [a.id, a]));
  const concurrency = Math.max(1, maxConcurrentJobs || 5);
  const bySiteAndHost = (a: DeploymentTarget, b: DeploymentTarget) => {
    const aa = assetMap.get(a.assetId);
    const bb = assetMap.get(b.assetId);
    const siteCmp = (aa?.site ?? '').localeCompare(bb?.site ?? '');
    return siteCmp !== 0 ? siteCmp : (aa?.hostname ?? '').localeCompare(bb?.hostname ?? '');
  };
  const chunk = (list: DeploymentTarget[]) => {
    const out: DeploymentTarget[][] = [];
    for (let i = 0; i < list.length; i += concurrency) out.push(list.slice(i, i + concurrency));
    return out;
  };

  if (strategy === 'Controller-Failover') {
    return [...targets]
      .sort((a, b) => {
        const aa = assetMap.get(a.assetId);
        const bb = assetMap.get(b.assetId);
        const aPri = aa && ['Storage Array', 'Backup Appliance'].includes(aa.assetType) ? 0 : 1;
        const bPri = bb && ['Storage Array', 'Backup Appliance'].includes(bb.assetType) ? 0 : 1;
        return aPri !== bPri ? aPri - bPri : bySiteAndHost(a, b);
      })
      .map((t) => [t]);
  }

  if (strategy === 'Redundant-Pair') {
    const waveA: DeploymentTarget[] = [];
    const waveB: DeploymentTarget[] = [];
    [...targets].sort(bySiteAndHost).forEach((t, idx) => (idx % 2 === 0 ? waveA : waveB).push(t));
    return [...chunk(waveA), ...chunk(waveB)];
  }

  return chunk([...targets].sort(bySiteAndHost));
}

export function pushJobEvent(
  db: PatchPilotDatabase,
  jobId: string,
  deploymentId: string | null,
  assetId: string | null,
  level: 'INFO' | 'WARN' | 'ERROR',
  message: string,
  prefix: 'je' | 'evt' = 'je'
): void {
  db.jobEvents.unshift({
    id: `${prefix}-${crypto.randomUUID().slice(0, 8)}`,
    jobId,
    deploymentId,
    assetId,
    timestamp: new Date().toISOString(),
    level,
    message,
  });
}

export function applyTargetVerifiedSuccess(
  db: PatchPilotDatabase,
  target: DeploymentTarget,
  asset: Asset,
  update: UpdateItem,
  au: AssetUpdate | undefined,
  detectedVersion: string,
  evidence: string
): void {
  const now = new Date().toISOString();
  target.status = 'Succeeded';
  target.progressPercent = 100;
  target.lastError = null;
  target.verifiedByScanAt = now;
  asset.lastScanAt = now;
  asset.lastSuccessfulUpdateAt = now;
  if (update.updateType === 'OS Patch' || update.updateType === 'Firmware') {
    asset.osOrFirmwareVersion = detectedVersion;
  } else if (update.updateType === 'Application Update') {
    const token = update.title.toLowerCase().split(' ')[0];
    const sw = db.installedSoftware.find((s) => s.assetId === asset.id && token && update.title.toLowerCase().includes(s.name.toLowerCase().split(' ')[0]));
    if (sw) sw.version = detectedVersion;
  }
  if (au) {
    au.status = 'Compliant';
    au.evidence = evidence;
    au.detectedVersion = detectedVersion;
    au.verifiedAt = now;
    au.updatedAt = now;
  }
}

export function maybePauseForFailureThreshold(
  db: PatchPilotDatabase,
  deployment: Deployment,
  jobId: string,
  asset: Asset,
  failureCount: number,
  totalTargets: number,
  failureThresholdPct: number,
  alreadyPaused: boolean,
  phaseLabel: string
): boolean {
  const failurePct = Math.round((failureCount / totalTargets) * 100);
  if (failurePct >= failureThresholdPct && !alreadyPaused) {
    deployment.pausedReason = `Automatic pause triggered: ${failureCount}/${totalTargets} targets failed${phaseLabel ? ` ${phaseLabel}` : ''} (${failurePct}% >= ${failureThresholdPct}% threshold) on ${asset.hostname}.`;
    pushJobEvent(db, jobId, deployment.id, asset.id, 'ERROR', deployment.pausedReason);
    return true;
  }
  return alreadyPaused;
}
