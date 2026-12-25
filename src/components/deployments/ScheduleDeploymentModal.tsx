import { AlertTriangle, HardDriveDownload, Search } from 'lucide-react';
import { useMemo, useState } from 'react';
import { estimateDeploymentImpact } from '../../../shared/patchImpact.ts';
import { findMatchingStagedPatch, formatByteSize } from '../../../shared/patchRepoUtils.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';
import { usePatchDownloadProgress } from '../../hooks/usePatchDownloadProgress.ts';
import { PatchDownloadProgressBar } from '../updates/PatchDownloadProgressBar.tsx';

export function ScheduleDeploymentModal({
  workspace,
  busy,
  schedUpdateId,
  selectedAssetIds,
  rollbackPlan,
  onUpdateChange,
  onSelectedAssetIdsChange,
  onRollbackPlanChange,
  onDownloadUpdate,
  onClose,
  onSubmit,
}: {
  workspace: WorkspacePayload;
  busy: boolean;
  schedUpdateId: string;
  selectedAssetIds: string[];
  rollbackPlan: string;
  onUpdateChange: (id: string) => void;
  onSelectedAssetIdsChange: (ids: string[]) => void;
  onRollbackPlanChange: (value: string) => void;
  onDownloadUpdate?: (updateId: string) => Promise<void>;
  onClose: () => void;
  onSubmit: () => Promise<void>;
}) {
  void rollbackPlan;
  void onRollbackPlanChange;
  const [downloading, setDownloading] = useState(false);
  const [prechecking, setPrechecking] = useState(false);
  const [targetMode, setTargetMode] = useState<'all' | 'selected'>(
    selectedAssetIds.length > 0 ? 'selected' : 'all'
  );
  const [deviceQuery, setDeviceQuery] = useState('');

  const downloadProgress = usePatchDownloadProgress(downloading && !prechecking);

  const assetUpdateMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const au of workspace.assetUpdates) {
      if (au.updateId === schedUpdateId) {
        map.set(au.assetId, au.status);
      }
    }
    return map;
  }, [workspace.assetUpdates, schedUpdateId]);

  const isEligible = (assetId: string): boolean => {
    const status = assetUpdateMap.get(assetId);
    return Boolean(
      status && status !== 'Not applicable' && status !== 'Excluded' && status !== 'Not assessed'
    );
  };

  const selUpd = workspace.updates.find((u) => u.id === schedUpdateId);
  const staged = findMatchingStagedPatch(
    workspace.stagedPatches,
    selUpd ?? { id: schedUpdateId }
  );

  const eligibleAssets = useMemo(
    () => workspace.assets.filter((a) => isEligible(a.id)),
    [workspace.assets, assetUpdateMap]
  );

  const filteredDevices = useMemo(() => {
    const q = deviceQuery.trim().toLowerCase();
    return workspace.assets
      .filter((a) => {
        if (!q) return true;
        return (
          a.hostname.toLowerCase().includes(q) ||
          a.osOrFirmwareVersion.toLowerCase().includes(q) ||
          a.site.toLowerCase().includes(q) ||
          a.ipAddresses.some((ip) => ip.includes(q))
        );
      })
      .sort((a, b) => Number(isEligible(b.id)) - Number(isEligible(a.id)) || a.hostname.localeCompare(b.hostname));
  }, [workspace.assets, deviceQuery, assetUpdateMap]);

  const effectiveTargetAssets = useMemo(() => {
    if (targetMode === 'all') return eligibleAssets;
    const set = new Set(selectedAssetIds);
    return workspace.assets.filter((a) => set.has(a.id));
  }, [targetMode, eligibleAssets, selectedAssetIds, workspace.assets]);

  const effectiveTargetCount = effectiveTargetAssets.length;

  const impactEstimate = useMemo(() => {
    if (!selUpd || effectiveTargetAssets.length === 0) return null;
    const groupWindow = workspace.maintenanceWindows.find((mw) =>
      effectiveTargetAssets.some((a) => a.maintenanceGroup === mw.assetGroup)
    );
    return estimateDeploymentImpact({
      update: selUpd,
      targetAssets: effectiveTargetAssets,
      stagedPatches: workspace.stagedPatches,
      allUpdates: workspace.updates,
      assetUpdates: workspace.assetUpdates,
      maintenanceWindow: groupWindow ?? null,
      settings: workspace.settings,
    });
  }, [selUpd, effectiveTargetAssets, workspace]);

  const toggleAsset = (id: string) => {
    if (selectedAssetIds.includes(id)) {
      onSelectedAssetIdsChange(selectedAssetIds.filter((x) => x !== id));
    } else {
      onSelectedAssetIdsChange([...selectedAssetIds, id]);
    }
  };

  useDialogA11y(true, onClose, { disabled: busy || downloading });

  return (
    <div
      onClick={(e) => {
        if (!busy && !downloading && e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="schedule-deploy-modal-title"
        className="w-full max-w-lg rounded-lg bg-white border border-slate-200 p-4 space-y-3.5 shadow-xl max-h-[90vh] overflow-y-auto"
      >
        <h3 id="schedule-deploy-modal-title" className="text-base font-semibold text-slate-900">
          Deploy Update
        </h3>
        <div className="space-y-3 text-xs">
          <div>
            <label htmlFor="schedule-deploy-update" className="block font-medium text-slate-700 mb-1">Update</label>
            <select
              id="schedule-deploy-update"
              value={schedUpdateId}
              onChange={(e) => onUpdateChange(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-2.5 py-2"
            >
              {workspace.updates.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.externalId} — {u.title} ({u.severity})
                </option>
              ))}
            </select>
            {schedUpdateId &&
              (staged ? (
                <div className="mt-2 rounded border border-emerald-200 bg-emerald-50 px-3 py-1.5 text-emerald-900 flex items-center justify-between gap-2">
                  <span className="font-medium truncate">
                    Ready: {staged.filename} ({formatByteSize(staged.sizeBytes)})
                  </span>
                </div>
              ) : (
                <div className="mt-2 rounded border border-amber-200 bg-amber-50 overflow-hidden text-amber-950">
                  <div className="px-3 py-1.5 flex flex-wrap items-center justify-between gap-2">
                    <span>Download required before deploying.</span>
                    {onDownloadUpdate && (
                      <button
                        type="button"
                        disabled={downloading || busy}
                        onClick={async () => {
                          setDownloading(true);
                          setPrechecking(true);
                          try {
                            await api.scanPatchRepo();
                            setPrechecking(false);
                            await onDownloadUpdate(schedUpdateId);
                          } finally {
                            setPrechecking(false);
                            setDownloading(false);
                          }
                        }}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-amber-700 text-white hover:bg-amber-800 font-medium disabled:opacity-50 whitespace-nowrap"
                      >
                        <HardDriveDownload className="w-3 h-3" />
                        <span>{downloading ? 'Downloading…' : 'Download Now'}</span>
                      </button>
                    )}
                  </div>
                  {downloading && (
                    <PatchDownloadProgressBar
                      precheckingExisting={prechecking}
                      progress={downloadProgress}
                      className="border-t border-amber-200"
                    />
                  )}
                </div>
              ))}
          </div>

          <div className="space-y-2">
            <div className="block font-medium text-slate-700">Target Devices</div>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => {
                  setTargetMode('all');
                  onSelectedAssetIdsChange([]);
                }}
                className={`rounded-lg border px-3 py-2 text-left transition-colors ${
                  targetMode === 'all'
                    ? 'border-blue-600 bg-blue-50 text-blue-950'
                    : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                <div className="font-semibold">All eligible devices</div>
                <div className="text-[11px] text-slate-500">
                  {eligibleAssets.length} eligible of {workspace.assets.length} total
                </div>
              </button>
              <button
                type="button"
                onClick={() => setTargetMode('selected')}
                className={`rounded-lg border px-3 py-2 text-left transition-colors ${
                  targetMode === 'selected'
                    ? 'border-blue-600 bg-blue-50 text-blue-950'
                    : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                <div className="font-semibold">Pick specific devices</div>
                <div className="text-[11px] text-slate-500">
                  {selectedAssetIds.length} selected
                </div>
              </button>
            </div>

            {targetMode === 'selected' && (
              <div className="rounded-lg border border-slate-200 overflow-hidden">
                <div className="p-2 bg-slate-50 border-b border-slate-200 flex items-center gap-2">
                  <div className="relative flex-1">
                    <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      aria-label="Filter target devices"
                      value={deviceQuery}
                      onChange={(e) => setDeviceQuery(e.target.value)}
                      placeholder="Filter by hostname, IP, OS, or site…"
                      className="w-full pl-7 pr-2 py-1 text-xs rounded border border-slate-300 bg-white"
                    />
                  </div>
                  <button
                    type="button"
                    onClick={() => onSelectedAssetIdsChange(eligibleAssets.map((a) => a.id))}
                    className="text-[11px] font-medium text-blue-700 hover:underline whitespace-nowrap"
                  >
                    Select eligible
                  </button>
                  {selectedAssetIds.length > 0 && (
                    <button
                      type="button"
                      onClick={() => onSelectedAssetIdsChange([])}
                      className="text-[11px] font-medium text-slate-500 hover:underline whitespace-nowrap"
                    >
                      Clear
                    </button>
                  )}
                </div>
                <div className="max-h-44 overflow-y-auto divide-y divide-slate-100">
                  {filteredDevices.length === 0 ? (
                    <div className="p-3 text-center text-slate-500 text-[11px]">
                      No devices match your search.
                    </div>
                  ) : (
                    filteredDevices.map((asset) => {
                      const status = assetUpdateMap.get(asset.id) || 'Not assessed';
                      const checked = selectedAssetIds.includes(asset.id);
                      return (
                        <label
                          key={asset.id}
                          className="flex items-center gap-2.5 px-3 py-2 hover:bg-slate-50 cursor-pointer"
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleAsset(asset.id)}
                            className="rounded border-slate-300 text-blue-700"
                          />
                          <div className="min-w-0 flex-1">
                            <div className="font-medium text-slate-900 truncate">
                              {asset.hostname}
                            </div>
                            <div className="text-[11px] text-slate-500 truncate">
                              {asset.osOrFirmwareVersion} · {asset.site}
                            </div>
                          </div>
                          <span
                            className={`text-[10px] font-medium px-1.5 py-0.5 rounded shrink-0 ${
                              isEligible(asset.id)
                                ? 'bg-blue-50 text-blue-800'
                                : 'bg-slate-100 text-slate-600'
                            }`}
                          >
                            {status}
                          </span>
                        </label>
                      );
                    })
                  )}
                </div>
              </div>
            )}
          </div>

          {schedUpdateId && effectiveTargetCount === 0 && (
            <div className="rounded border border-amber-200 bg-amber-50 px-3 py-2 text-amber-950">
              {workspace.assets.length === 0
                ? 'No devices added yet.'
                : targetMode === 'selected'
                  ? 'Select at least one device.'
                  : `No eligible devices for ${selUpd?.externalId || 'this update'}. Choose specific devices or run a scan first.`}
            </div>
          )}

          {schedUpdateId && effectiveTargetCount > 0 && impactEstimate && (
            <div className="rounded-lg border border-slate-200 bg-slate-50/80 p-3 space-y-2 text-[11px]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-slate-900">
                  Pre-Deploy Impact &amp; Reboot Estimate
                </span>
                <span className="font-mono text-slate-700 tabular-nums">
                  {impactEstimate.riskLevel} · {impactEstimate.requiredApprovals}-approver
                </span>
              </div>
              <div className="grid grid-cols-3 gap-2 tabular-nums">
                <div className="rounded border border-slate-200 bg-white px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-500">Transfer</div>
                  <div className="font-mono font-semibold text-slate-900">
                    {formatByteSize(impactEstimate.totalFleetTransferBytes)}
                  </div>
                </div>
                <div className="rounded border border-slate-200 bg-white px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-500">Est. Window</div>
                  <div className="font-mono font-semibold text-slate-900">
                    {impactEstimate.estimatedMinutesMin}–{impactEstimate.estimatedMinutesMax} min
                  </div>
                </div>
                <div className="rounded border border-slate-200 bg-white px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-500">Reachable</div>
                  <div className="font-mono font-semibold text-slate-900">
                    {impactEstimate.onlineTargets}/{impactEstimate.totalTargets} online
                  </div>
                </div>
              </div>
              <div className="text-slate-700 flex flex-wrap gap-x-3 gap-y-0.5">
                <span>
                  Reboot: <strong className="font-medium">{impactEstimate.rebootCoordinationLabel}</strong>
                </span>
                <span>Auto-rollback ready</span>
              </div>
              {(impactEstimate.lowDiskTargets.length > 0 ||
                impactEstimate.missingPrereqTargets.length > 0 ||
                impactEstimate.backupRequiredCount > 0 ||
                impactEstimate.restorePointRecommendedCount > 0) && (
                <div className="rounded border border-amber-200 bg-amber-50 px-2.5 py-1.5 text-amber-950 space-y-0.5">
                  {impactEstimate.lowDiskTargets.length > 0 && (
                    <div className="flex items-center gap-1.5">
                      <AlertTriangle className="w-3 h-3 text-amber-700 shrink-0" />
                      <span>
                        {impactEstimate.lowDiskTargets.length} device(s) have low free disk space (
                        {impactEstimate.lowDiskTargets.slice(0, 2).map((d) => `${d.hostname}: ${d.freeGb} GB`).join(', ')})
                      </span>
                    </div>
                  )}
                  {impactEstimate.missingPrereqTargets.length > 0 && (
                    <div>
                      Missing prerequisite updates on {impactEstimate.missingPrereqTargets.length} target(s).
                    </div>
                  )}
                  {impactEstimate.backupRequiredCount > 0 && (
                    <div>
                      Requires verified config backup on {impactEstimate.backupRequiredCount} network/storage target(s).
                    </div>
                  )}
                  {impactEstimate.restorePointRecommendedCount > 0 && (
                    <div>
                      Windows System Restore point check advised on {impactEstimate.restorePointRecommendedCount} endpoint(s).
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

        </div>

        <div className="flex justify-end gap-2">
          <button
            type="button"
            disabled={busy || downloading}
            onClick={onClose}
            className="px-3.5 py-2 text-xs rounded-lg border border-slate-300 text-slate-700 disabled:opacity-45"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={busy || downloading || !schedUpdateId || !staged || effectiveTargetCount === 0}
            title={
              !staged
                ? 'Download package to local storage first — Deploy does not patch from online.'
                : effectiveTargetCount === 0
                  ? 'Select at least one target device to continue.'
                  : undefined
            }
            onClick={onSubmit}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45 disabled:cursor-not-allowed"
          >
            {busy ? 'Queuing…' : 'Deploy Update'}
          </button>
        </div>
      </div>
    </div>
  );
}
