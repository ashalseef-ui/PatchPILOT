import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldBan,
  X,
  XCircle,
} from 'lucide-react';
import React, { useState } from 'react';
import type {
  Asset,
  Deployment,
  UpdateItem,
} from '../../shared/types.ts';
import type { WorkspacePayload } from '../api.ts';
import { formatShortDate, SimulatedTag, StatusBadge } from './StatusBadge.tsx';

export function AssetDetailDrawer({
  asset,
  workspace,
  canOperate,
  onClose,
  onDiscoverOne,
  onCaptureBackup,
  onOpenExclude,
  onSelectUpdate,
}: {
  asset: Asset | null;
  workspace: WorkspacePayload;
  canOperate: boolean;
  onClose: () => void;
  onDiscoverOne: (assetId: string) => Promise<void>;
  onCaptureBackup: (assetId: string) => Promise<void>;
  onOpenExclude: (assetId: string, updateId: string) => void;
  onSelectUpdate: (update: UpdateItem) => void;
}) {
  const [busy, setBusy] = useState(false);
  if (!asset) return null;

  const ring = workspace.rings.find((r) => r.id === asset.ringId);
  const connector = workspace.connectors.find((c) => c.id === asset.connectorId);
  const software = workspace.installedSoftware.filter((s) => s.assetId === asset.id);
  const pairs = workspace.assetUpdates.filter((au) => au.assetId === asset.id);
  const backups = workspace.configurationBackups.filter((b) => b.assetId === asset.id);
  const supportsBackup = ['Network Switch', 'Firewall', 'Router', 'Storage Array'].includes(
    asset.assetType
  );

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/35 backdrop-blur-[1px]"
    >
      <div className="w-full sm:max-w-2xl bg-white h-full border-l border-slate-200 flex flex-col shadow-xl">
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-slate-200">
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h2 className="text-lg font-semibold text-slate-900 font-mono truncate">
                {asset.hostname}
              </h2>
              <StatusBadge label={asset.connectorHealth} />
              {asset.isSimulated && <SimulatedTag />}
            </div>
            <p className="text-xs text-slate-500 mt-1">
              {asset.assetType} · {asset.manufacturer} {asset.model} · {asset.site} ·{' '}
              {asset.environment}
            </p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close asset details"
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-6">
          {asset.discoveryError && (
            <div className="rounded-lg border border-red-200 bg-red-50 p-3.5 text-sm text-red-900">
              <div className="flex items-center gap-2 font-semibold">
                <AlertTriangle className="w-4 h-4 text-red-700 shrink-0" />
                <span>Discovery / Reachability Error (Not Counted as Compliant)</span>
              </div>
              <p className="mt-1 text-xs font-mono text-red-800">{asset.discoveryError}</p>
            </div>
          )}

          {canOperate && (
            <div className="flex flex-wrap gap-2">
              <button
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await onDiscoverOne(asset.id);
                  } finally {
                    setBusy(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Run Simulated Scan</span>
              </button>
              {supportsBackup && (
                <button
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await onCaptureBackup(asset.id);
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
                >
                  <Archive className="w-3.5 h-3.5" />
                  <span>Capture Config Backup</span>
                </button>
              )}
            </div>
          )}

          {/* Device Identity & Governance */}
          <section>
            <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-2.5">
              Device Inventory &amp; Governance
            </h3>
            <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-2.5 text-sm border border-slate-200 rounded-lg p-4 bg-slate-50/60">
              <div>
                <dt className="text-xs text-slate-500">IP / MAC Address</dt>
                <dd className="font-mono text-xs text-slate-900 mt-0.5 tabular-nums">
                  {asset.ipAddresses.join(', ')} · {asset.macAddress}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500">Serial Number</dt>
                <dd className="font-mono text-xs text-slate-900 mt-0.5">{asset.serialNumber}</dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500">OS / Firmware Version</dt>
                <dd className="font-mono text-xs text-slate-900 mt-0.5">
                  {asset.osOrFirmwareVersion}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500">Department &amp; Owner</dt>
                <dd className="text-xs text-slate-900 mt-0.5">
                  {asset.department} · {asset.owner}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500">Deployment Ring / Maintenance Group</dt>
                <dd className="text-xs text-slate-900 mt-0.5">
                  {ring?.name ?? asset.ringId} ·{' '}
                  <span className="font-mono">{asset.maintenanceGroup}</span>
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500">Connection &amp; Connector</dt>
                <dd className="text-xs text-slate-900 mt-0.5">
                  {asset.connectionMethod} · {connector?.name ?? asset.connectorId}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500">Last Scan / Successful Update</dt>
                <dd className="text-xs text-slate-900 mt-0.5 tabular-nums">
                  {formatShortDate(asset.lastScanAt)} /{' '}
                  {formatShortDate(asset.lastSuccessfulUpdateAt)}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500">Support &amp; EOL Status</dt>
                <dd className="mt-0.5 flex items-center gap-2">
                  <StatusBadge label={asset.supportStatus} compact />
                  {asset.eolDate && (
                    <span className="text-xs font-mono text-slate-600 tabular-nums">
                      EOL {asset.eolDate}
                    </span>
                  )}
                </dd>
              </div>
            </dl>
          </section>

          {/* Applicable Updates & Compliance Evidence */}
          <section>
            <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-2.5">
              Update Compliance Assessment ({pairs.length})
            </h3>
            {pairs.length === 0 ? (
              <p className="text-xs text-slate-500 border border-slate-200 rounded-lg p-4">
                No update assessments recorded for this asset yet.
              </p>
            ) : (
              <div className="border border-slate-200 rounded-lg divide-y divide-slate-200">
                {pairs.map((au) => {
                  const upd = workspace.updates.find((u) => u.id === au.updateId);
                  if (!upd) return null;
                  return (
                    <div key={au.id} className="p-3 flex flex-col gap-1.5">
                      <div className="flex items-start justify-between gap-2">
                        <button
                          onClick={() => onSelectUpdate(upd)}
                          className="text-left text-xs font-semibold text-blue-700 hover:underline"
                        >
                          <span className="font-mono">{upd.externalId}</span> — {upd.title}
                        </button>
                        <StatusBadge label={au.status} compact />
                      </div>
                      <p className="text-xs text-slate-600">{au.evidence}</p>
                      <div className="flex items-center justify-between text-[11px] text-slate-500 tabular-nums">
                        <span>
                          Detected: <span className="font-mono">{au.detectedVersion ?? 'N/A'}</span>{' '}
                          → Target: <span className="font-mono">{au.targetVersion ?? 'N/A'}</span>
                        </span>
                        {au.status !== 'Excluded' && au.status !== 'Compliant' && canOperate && (
                          <button
                            onClick={() => onOpenExclude(asset.id, upd.id)}
                            className="inline-flex items-center gap-1 text-slate-600 hover:text-slate-900 font-medium"
                          >
                            <ShieldBan className="w-3 h-3" />
                            <span>Exclude</span>
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* Installed Software */}
          {software.length > 0 && (
            <section>
              <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-2.5">
                Installed Applications ({software.length})
              </h3>
              <div className="border border-slate-200 rounded-lg overflow-hidden">
                <table className="w-full text-xs text-left">
                  <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                    <tr>
                      <th className="px-3 py-2 font-medium">Application</th>
                      <th className="px-3 py-2 font-medium">Vendor</th>
                      <th className="px-3 py-2 font-medium">Version</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {software.map((sw) => (
                      <tr key={sw.id}>
                        <td className="px-3 py-2 font-medium text-slate-900">{sw.name}</td>
                        <td className="px-3 py-2 text-slate-600">{sw.vendor}</td>
                        <td className="px-3 py-2 font-mono text-slate-800 tabular-nums">
                          {sw.version}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {/* Configuration Backups */}
          {supportsBackup && (
            <section>
              <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-2.5">
                Configuration Backups ({backups.length})
              </h3>
              {backups.length === 0 ? (
                <div className="border border-amber-200 bg-amber-50 rounded-lg p-3 text-xs text-amber-900">
                  No recent verified configuration backup. Firmware deployment is blocked until a
                  backup is captured.
                </div>
              ) : (
                <div className="border border-slate-200 rounded-lg divide-y divide-slate-200">
                  {backups.map((b) => (
                    <div key={b.id} className="p-3 text-xs space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-medium text-slate-900">{b.id}</span>
                        <div className="flex items-center gap-1.5">
                          <StatusBadge label={b.status} compact />
                          {b.isSimulated && <SimulatedTag />}
                        </div>
                      </div>
                      <p className="text-slate-600">{b.configSummary}</p>
                      <p className="font-mono text-[11px] text-slate-500 truncate tabular-nums">
                        SHA-256: {b.checksumSha256} · {b.sizeKb} KB · {formatShortDate(b.createdAt)}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}
        </div>
      </div>
    </div>
  );
}

export function UpdateDetailDrawer({
  update,
  workspace,
  canOperate,
  onClose,
  onScheduleDeployment,
}: {
  update: UpdateItem | null;
  workspace: WorkspacePayload;
  canOperate: boolean;
  onClose: () => void;
  onScheduleDeployment: (updateId: string) => void;
}) {
  if (!update) return null;
  const pairs = workspace.assetUpdates.filter((au) => au.updateId === update.id);
  const compliantCount = pairs.filter((p) => p.status === 'Compliant').length;
  const excludedCount = pairs.filter((p) => p.status === 'Excluded').length;
  const pendingCount = pairs.filter(
    (p) => p.status !== 'Compliant' && p.status !== 'Excluded' && p.status !== 'Not applicable'
  ).length;

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/35 backdrop-blur-[1px]"
    >
      <div className="w-full sm:max-w-xl bg-white h-full border-l border-slate-200 flex flex-col shadow-xl">
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-slate-200">
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="font-mono text-sm font-semibold text-blue-700">
                {update.externalId}
              </span>
              <StatusBadge label={update.severity} />
              {update.knownExploited && <StatusBadge label="Known Exploited" toneOverride="danger" />}
              {update.isSampleData && <SimulatedTag label="Sample Catalog" />}
            </div>
            <h2 className="text-base font-semibold text-slate-900 mt-1">{update.title}</h2>
          </div>
          <button
            onClick={onClose}
            aria-label="Close update details"
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          {canOperate && (
            <button
              onClick={() => onScheduleDeployment(update.id)}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800"
            >
              <Play className="w-3.5 h-3.5" />
              <span>Schedule Deployment for This Update</span>
            </button>
          )}

          <div className="grid grid-cols-3 gap-3 border border-slate-200 rounded-lg p-3.5 bg-slate-50/70">
            <div>
              <div className="text-xs text-slate-500">Compliant</div>
              <div className="text-lg font-semibold text-emerald-700 tabular-nums">
                {compliantCount}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500">Needs Action</div>
              <div className="text-lg font-semibold text-red-700 tabular-nums">{pendingCount}</div>
            </div>
            <div>
              <div className="text-xs text-slate-500">Excluded</div>
              <div className="text-lg font-semibold text-slate-700 tabular-nums">
                {excludedCount}
              </div>
            </div>
          </div>

          <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs border border-slate-200 rounded-lg p-4">
            <div>
              <dt className="text-slate-500">Vendor / Type</dt>
              <dd className="font-medium text-slate-900 mt-0.5">
                {update.vendor} · {update.updateType}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Bulletin / CVSS</dt>
              <dd className="font-mono text-slate-900 mt-0.5 tabular-nums">
                {update.bulletinId} · CVSS {update.cvssScore.toFixed(1)}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">CVEs</dt>
              <dd className="font-mono text-slate-900 mt-0.5">
                {update.cves.length > 0 ? update.cves.join(', ') : 'None'}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Target Version / Size</dt>
              <dd className="font-mono text-slate-900 mt-0.5 tabular-nums">
                {update.targetVersion} · {update.downloadSizeMb} MB
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Reboot / Service Impact</dt>
              <dd className="text-slate-900 mt-0.5">
                {update.rebootRequired ? 'Reboot Required' : 'No Reboot'} ·{' '}
                {update.serviceDisruption ? 'Service Disruption Possible' : 'Non-disruptive'}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Prerequisites / Intermediate</dt>
              <dd className="font-mono text-slate-900 mt-0.5">
                {update.prerequisites.length > 0 ? update.prerequisites.join(', ') : 'None'}
              </dd>
            </div>
          </dl>

          <div className="border border-slate-200 rounded-lg p-3.5 text-xs">
            <div className="font-semibold text-slate-800 mb-1">
              Upgrade Path &amp; Compatibility Notes
            </div>
            <p className="text-slate-600 leading-relaxed">{update.upgradePathNotes}</p>
          </div>

          <section>
            <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-2">
              Affected Assets ({pairs.length})
            </h3>
            <div className="border border-slate-200 rounded-lg divide-y divide-slate-200 max-h-72 overflow-y-auto">
              {pairs.map((p) => {
                const asset = workspace.assets.find((a) => a.id === p.assetId);
                if (!asset) return null;
                return (
                  <div key={p.id} className="px-3 py-2 flex items-center justify-between gap-2 text-xs">
                    <div className="min-w-0">
                      <div className="font-mono font-medium text-slate-900 truncate">
                        {asset.hostname}
                      </div>
                      <div className="text-slate-500 truncate">
                        {asset.site} · {asset.connectorHealth}
                      </div>
                    </div>
                    <StatusBadge label={p.status} compact />
                  </div>
                );
              })}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}

export function DeploymentDetailDrawer({
  deployment,
  workspace,
  canOperate,
  onClose,
  onExecute,
  onRebootVerify,
  onRollback,
  onCancel,
}: {
  deployment: Deployment | null;
  workspace: WorkspacePayload;
  canOperate: boolean;
  onClose: () => void;
  onExecute: (deploymentId: string, simulateFailureAssetId?: string) => Promise<void>;
  onRebootVerify: (deploymentId: string) => Promise<void>;
  onRollback: (deploymentId: string, reason?: string) => Promise<void>;
  onCancel: (deploymentId: string) => Promise<void>;
}) {
  const [simFailAssetId, setSimFailAssetId] = useState<string>('');
  const [rollbackReason, setRollbackReason] = useState<string>('');
  const [busy, setBusy] = useState(false);

  if (!deployment) return null;
  const update = workspace.updates.find((u) => u.id === deployment.updateId);
  const approval = workspace.approvals.find((a) => a.deploymentId === deployment.id);
  const targets = workspace.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  const events = workspace.jobEvents.filter((e) => e.deploymentId === deployment.id);

  const rebootPendingTargets = targets.filter((t) => t.status === 'Reboot Required');
  const canRollback =
    canOperate &&
    targets.some(
      (t) =>
        t.status === 'Succeeded' ||
        t.status === 'Failed' ||
        t.status === 'Reboot Required' ||
        t.status === 'Paused'
    ) &&
    deployment.status !== 'Cancelled';

  const canRun =
    canOperate &&
    (deployment.status === 'Queued' || deployment.status === 'Paused') &&
    (!approval || approval.status === 'Approved');

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/35 backdrop-blur-[1px]"
    >
      <div className="w-full sm:max-w-2xl bg-white h-full border-l border-slate-200 flex flex-col shadow-xl">
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-slate-200">
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h2 className="text-base font-semibold text-slate-900 truncate">{deployment.name}</h2>
              <StatusBadge label={deployment.status} />
              {deployment.isSimulated && <SimulatedTag label="Simulated Execution" />}
            </div>
            <p className="text-xs text-slate-500 mt-1">
              {update?.externalId} · Requested by {deployment.requestedByName} ·{' '}
              {formatShortDate(deployment.createdAt)}
            </p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close deployment details"
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          {deployment.pausedReason && (
            <div className="rounded-lg border border-amber-200 bg-amber-50 p-3.5 text-xs text-amber-900">
              <div className="font-semibold">Rollout Status Note</div>
              <p className="mt-1">{deployment.pausedReason}</p>
            </div>
          )}

          {approval && (
            <div className="border border-slate-200 rounded-lg p-3.5 text-xs space-y-1">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-800">
                  Approval Gate ({approval.riskLevel})
                </span>
                <StatusBadge label={approval.status} compact />
              </div>
              <p className="text-slate-600">
                Decisions: {approval.decisions.length}/{approval.requiredApprovals} required ·{' '}
                {approval.maintenanceWindowSummary}
              </p>
            </div>
          )}

          {rebootPendingTargets.length > 0 && canOperate && (
            <div className="rounded-lg border border-amber-300 bg-amber-50 p-3.5 text-xs space-y-2.5">
              <div className="font-semibold text-amber-950">
                Controlled Reboot Required ({rebootPendingTargets.length} target(s) staged, NOT yet
                Compliant)
              </div>
              <p className="text-amber-900">
                A reboot prompt alone is not proof of installation. Trigger controlled reboot and
                run the post-reboot verification scan to confirm active version/build.
              </p>
              <button
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await onRebootVerify(deployment.id);
                  } finally {
                    setBusy(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-amber-700 text-white font-medium hover:bg-amber-800 disabled:opacity-50"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Complete Reboot &amp; Run Verification Scan (Simulated)</span>
              </button>
            </div>
          )}

          {canOperate &&
            (deployment.status === 'Queued' || deployment.status === 'Paused') && (
              <div className="border border-slate-200 rounded-lg p-3.5 bg-slate-50 space-y-3">
                <div className="text-xs font-semibold text-slate-800">
                  Execution Controls (Simulated Adapter)
                </div>
                <div className="flex flex-col sm:flex-row gap-2 sm:items-center">
                  <select
                    value={simFailAssetId}
                    onChange={(e) => setSimFailAssetId(e.target.value)}
                    className="flex-1 text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-slate-800"
                  >
                    <option value="">Normal simulated rollout (verify reachable targets)</option>
                    {targets.map((t) => {
                      const a = workspace.assets.find((x) => x.id === t.assetId);
                      return (
                        <option key={t.id} value={t.assetId}>
                          Simulate failure on {a?.hostname ?? t.assetId} (test auto-pause)
                        </option>
                      );
                    })}
                  </select>
                  <button
                    disabled={!canRun || busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        await onExecute(deployment.id, simFailAssetId || undefined);
                      } finally {
                        setBusy(false);
                      }
                    }}
                    className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45 whitespace-nowrap"
                  >
                    <Play className="w-3.5 h-3.5" />
                    <span>
                      {busy
                        ? 'Running...'
                        : canRun
                          ? 'Run Simulated Execution'
                          : approval?.status === 'Rejected'
                            ? 'Approval Rejected'
                            : 'Awaiting Approval'}
                    </span>
                  </button>
                  <button
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        await onCancel(deployment.id);
                      } finally {
                        setBusy(false);
                      }
                    }}
                    className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-red-300 bg-white text-red-700 hover:bg-red-50 disabled:opacity-45 whitespace-nowrap"
                  >
                    <XCircle className="w-3.5 h-3.5" />
                    <span>Cancel Job</span>
                  </button>
                </div>
              </div>
            )}

          {canRollback && (
            <div className="border border-slate-200 rounded-lg p-3.5 space-y-2 text-xs">
              <div className="font-semibold text-slate-800">Rollback Controls</div>
              <p className="text-slate-600">{deployment.rollbackPlan}</p>
              <div className="flex flex-col sm:flex-row gap-2">
                <input
                  value={rollbackReason}
                  onChange={(e) => setRollbackReason(e.target.value)}
                  placeholder="Optional rollback reason..."
                  className="flex-1 rounded-lg border border-slate-300 px-3 py-1.5"
                />
                <button
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await onRollback(deployment.id, rollbackReason || undefined);
                      setRollbackReason('');
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-1.5 rounded-lg border border-red-300 bg-red-50 text-red-800 font-medium hover:bg-red-100 disabled:opacity-50 whitespace-nowrap"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Rollback Deployment (Simulated)</span>
                </button>
              </div>
            </div>
          )}

          <section>
            <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-2">
              Target Devices ({targets.length})
            </h3>
            <div className="border border-slate-200 rounded-lg divide-y divide-slate-200">
              {targets.map((t) => {
                const asset = workspace.assets.find((a) => a.id === t.assetId);
                return (
                  <div key={t.id} className="p-3 text-xs space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="font-mono font-semibold text-slate-900 truncate">
                          {asset?.hostname ?? t.assetId}
                        </span>
                        <span className="text-slate-500">{asset?.site}</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[11px] text-slate-600 tabular-nums">
                          {t.progressPercent}%
                        </span>
                        <StatusBadge label={t.status} compact />
                      </div>
                    </div>
                    {t.lastError && <p className="text-red-700 font-mono text-[11px]">{t.lastError}</p>}
                    {t.verifiedByScanAt && (
                      <p className="text-emerald-700 text-[11px] flex items-center gap-1">
                        <CheckCircle2 className="w-3 h-3" />
                        <span>
                          Verified by post-install scan at {formatShortDate(t.verifiedByScanAt)}
                        </span>
                      </p>
                    )}
                  </div>
                );
              })}
            </div>
          </section>

          <section>
            <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-2">
              Timestamped Job Log ({events.length})
            </h3>
            {events.length === 0 ? (
              <p className="text-xs text-slate-500 border border-slate-200 rounded-lg p-3">
                No execution events recorded yet.
              </p>
            ) : (
              <div className="border border-slate-200 rounded-lg bg-slate-950 text-slate-100 p-3 font-mono text-[11px] space-y-1.5 max-h-60 overflow-y-auto">
                {events.map((ev) => (
                  <div key={ev.id} className="leading-relaxed">
                    <span className="text-slate-400 tabular-nums">
                      [{formatShortDate(ev.timestamp)}]
                    </span>{' '}
                    <span
                      className={
                        ev.level === 'ERROR'
                          ? 'text-red-400'
                          : ev.level === 'WARN'
                            ? 'text-amber-300'
                            : 'text-emerald-300'
                      }
                    >
                      {ev.level}
                    </span>{' '}
                    <span>{ev.message}</span>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
