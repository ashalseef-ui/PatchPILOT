import {
  AlertTriangle,
  CheckCircle2,
  HardDriveDownload,
  Play,
  RotateCw,
  ShieldAlert,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import {
  buildInstallSequencePlan,
  filterAssetsByScope,
  type EndpointScope,
  type FixSelectionMode,
} from '../../../shared/installSequence.ts';
import {
  findMatchingStagedPatch,
  formatByteSize,
  resolvePatchSizeBytes,
} from '../../../shared/patchRepoUtils.ts';
import type { UpdateItem } from '../../../shared/types/index.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import { usePatchDownloadProgress } from '../../hooks/usePatchDownloadProgress.ts';
import { PatchDownloadProgressBar } from './PatchDownloadProgressBar.tsx';
import { StatusBadge } from '../ui/StatusBadge.tsx';

const MODE_OPTIONS: Array<{ id: FixSelectionMode; label: string }> = [
  { id: 'all', label: 'All Missing' },
  { id: 'urgent', label: 'Urgent' },
  { id: 'important', label: 'Important' },
  { id: 'risky', label: 'Risky Fix' },
];

export function InstallSequenceTab({
  workspace,
  canOperate,
  onSelectUpdate,
  onScheduleDeployment,
  onCollectRequiredPatches,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  onSelectUpdate: (update: UpdateItem) => void;
  onScheduleDeployment?: (updateId: string) => void;
  onCollectRequiredPatches: (updateIds?: string[], categoryLabel?: string) => Promise<void>;
}) {
  const [mode, setMode] = useState<FixSelectionMode>('all');
  const [scope, setScope] = useState<EndpointScope>('all');
  const [includePrerequisites, setIncludePrerequisites] = useState(true);
  const [hideSuperseded, setHideSuperseded] = useState(true);
  const [showOptions, setShowOptions] = useState(false);
  const [downloadingGroup, setDownloadingGroup] = useState<'all' | 'single' | null>(null);
  const [prechecking, setPrechecking] = useState(false);

  const downloadProgress = usePatchDownloadProgress(downloadingGroup !== null && !prechecking);

  const windowsAssets = useMemo(
    () =>
      workspace.assets.filter((a) =>
        `${a.assetType} ${a.osOrFirmwareVersion}`.toLowerCase().includes('windows')
      ),
    [workspace.assets]
  );

  const scopedAttentionHosts = useMemo(
    () =>
      filterAssetsByScope(windowsAssets, scope).filter(
        (a) => a.pendingUpdatesRebootPending || a.pendingUpdatesWuaOk === false
      ),
    [windowsAssets, scope]
  );

  const plan = useMemo(
    () =>
      buildInstallSequencePlan({
        assets: workspace.assets,
        updates: workspace.updates,
        assetUpdates: workspace.assetUpdates,
        stagedPatches: workspace.stagedPatches,
        scope,
        mode,
        includePrerequisites,
        hideSuperseded,
        staleHours: workspace.settings.staleAssetHours || 72,
      }),
    [
      workspace.assets,
      workspace.updates,
      workspace.assetUpdates,
      workspace.stagedPatches,
      workspace.settings.staleAssetHours,
      scope,
      mode,
      includePrerequisites,
      hideSuperseded,
    ]
  );

  const modeCount = (m: FixSelectionMode): number => {
    if (m === 'all') return plan.summary.totalMissingCount;
    if (m === 'urgent') return plan.summary.urgentCount;
    if (m === 'important') return plan.summary.importantCount;
    return plan.summary.riskyCount;
  };

  const sequenceStats = useMemo(() => {
    const missingIds: string[] = [];
    let totalBytes = 0;
    for (const s of plan.steps) {
      const staged = findMatchingStagedPatch(workspace.stagedPatches, s.update);
      const sz = resolvePatchSizeBytes({ stagedFile: staged, catalogUpdate: s.update });
      if (sz > 0) totalBytes += sz;
      if (!s.hasStagedArtifact) missingIds.push(s.update.id);
    }
    return { missingIds, totalBytes };
  }, [plan.steps, workspace.stagedPatches]);

  const runDownload = async (group: 'all' | 'single', ids: string[], label: string) => {
    if (ids.length === 0) return;
    setDownloadingGroup(group);
    setPrechecking(true);
    try {
      const scanRes = await api.scanPatchRepo();
      const remaining = ids.filter((id) => {
        const upd = workspace.updates.find((u) => u.id === id);
        return !findMatchingStagedPatch(scanRes.stagedPatches, upd ?? { id });
      });
      setPrechecking(false);
      await onCollectRequiredPatches(remaining.length > 0 ? remaining : ids, label);
    } finally {
      setPrechecking(false);
      setDownloadingGroup(null);
    }
  };

  return (
    <div className="space-y-3">
      {/* Clean single-row planner bar */}
      <div className="bg-white border border-slate-200 rounded-lg p-3 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div
            className="inline-flex flex-wrap rounded-lg bg-slate-100 p-0.5 text-xs"
            role="group"
            aria-label="Fix urgency selection"
          >
            {MODE_OPTIONS.map((opt) => {
              const active = mode === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setMode(opt.id)}
                  className={`px-3 py-1 rounded-md font-medium whitespace-nowrap transition-colors ${
                    active
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {opt.label} ({modeCount(opt.id)})
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Scope install sequence by endpoint"
              value={scope}
              onChange={(e) => setScope(e.target.value as EndpointScope)}
              className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-slate-800"
            >
              <option value="all">All devices</option>
              <option value="windows_servers">Windows Servers</option>
              <option value="windows_clients">Windows PCs &amp; Laptops</option>
              {windowsAssets.length > 0 && (
                <optgroup label="Specific device">
                  {windowsAssets.map((a) => (
                    <option key={a.id} value={`asset:${a.id}`}>
                      {a.hostname}
                    </option>
                  ))}
                </optgroup>
              )}
            </select>

            <button
              type="button"
              onClick={() => setShowOptions((v) => !v)}
              className="px-2.5 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap"
            >
              {showOptions ? 'Hide options' : 'Options'}
            </button>

            {canOperate && plan.steps.length > 0 && (
              <button
                type="button"
                disabled={downloadingGroup !== null || sequenceStats.missingIds.length === 0}
                onClick={() =>
                  void runDownload('all', sequenceStats.missingIds, 'Install Sequence Patches')
                }
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg whitespace-nowrap ${
                  sequenceStats.missingIds.length === 0
                    ? 'border border-emerald-300 bg-emerald-50 text-emerald-800 cursor-default'
                    : 'bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45'
                }`}
              >
                {sequenceStats.missingIds.length === 0 ? (
                  <CheckCircle2 className="w-3.5 h-3.5" />
                ) : (
                  <HardDriveDownload className="w-3.5 h-3.5" />
                )}
                <span>
                  {downloadingGroup === 'all'
                    ? 'Downloading…'
                    : sequenceStats.missingIds.length === 0
                      ? 'All ready'
                      : `Download Missing (${sequenceStats.missingIds.length})`}
                </span>
              </button>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-500 tabular-nums">
          <span>{plan.summary.selectedStepCount} step{plan.summary.selectedStepCount === 1 ? '' : 's'}</span>
          <span aria-hidden="true">·</span>
          <span>{plan.summary.stagedReadyCount}/{plan.summary.selectedStepCount} downloaded</span>
          {plan.summary.rebootCheckpoints > 0 && (
            <>
              <span aria-hidden="true">·</span>
              <span>{plan.summary.rebootCheckpoints} reboot checkpoint{plan.summary.rebootCheckpoints === 1 ? '' : 's'}</span>
            </>
          )}
          {sequenceStats.totalBytes > 0 && (
            <>
              <span aria-hidden="true">·</span>
              <span className="font-mono">{formatByteSize(sequenceStats.totalBytes)}</span>
            </>
          )}
        </div>

        {showOptions && (
          <div className="flex flex-wrap items-center gap-4 pt-2 border-t border-slate-100 text-xs text-slate-700">
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={includePrerequisites}
                onChange={(e) => setIncludePrerequisites(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Auto-include prerequisites</span>
            </label>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={hideSuperseded}
                onChange={(e) => setHideSuperseded(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Skip superseded updates</span>
            </label>
          </div>
        )}

        {downloadingGroup !== null && (
          <PatchDownloadProgressBar
            precheckingExisting={prechecking}
            progress={downloadProgress}
            className="rounded-md border border-blue-200"
          />
        )}
      </div>

      {scopedAttentionHosts.length > 0 && (
        <div className="rounded-lg border border-amber-200 bg-amber-50/80 px-3.5 py-2 flex items-center gap-2 text-xs text-amber-950">
          <AlertTriangle className="w-3.5 h-3.5 text-amber-700 shrink-0" />
          <span>
            <strong>{scopedAttentionHosts.length} Windows device{scopedAttentionHosts.length === 1 ? ' needs' : 's need'} a restart</strong>{' '}
            ({scopedAttentionHosts.slice(0, 3).map((a) => a.hostname).join(', ')}
            {scopedAttentionHosts.length > 3 ? ` +${scopedAttentionHosts.length - 3}` : ''}).
          </span>
        </div>
      )}

      {plan.phases.length === 0 ? (
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-8 text-center space-y-1.5">
          <ShieldAlert className="w-5 h-5 text-slate-400 mx-auto" />
          <div className="text-sm font-medium text-slate-800">
            No missing updates in this view
          </div>
          <p className="text-xs text-slate-500">
            Switch to All Missing or scan devices to refresh pending updates.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {plan.phases.map((phase) => (
            <div key={phase.meta.key} className="space-y-2">
              <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
                <div className="px-3.5 py-2.5 border-b border-slate-200 bg-slate-50 flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 flex-wrap">
                    <h3 className="text-xs font-semibold text-slate-900">
                      {phase.meta.label}
                    </h3>
                    {phase.hasServerTargets && (
                      <StatusBadge label="Includes servers" toneOverride="warning" compact />
                    )}
                  </div>
                  <span className="text-[11px] text-slate-500 tabular-nums shrink-0">
                    {phase.steps.length} item{phase.steps.length === 1 ? '' : 's'}
                  </span>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left">
                    <thead className="bg-slate-50/60 border-b border-slate-200 text-slate-600">
                      <tr>
                        <th scope="col" className="px-3 py-2 font-medium w-12">#</th>
                        <th scope="col" className="px-3 py-2 font-medium">Update</th>
                        <th scope="col" className="px-3 py-2 font-medium w-28">Affected</th>
                        <th scope="col" className="px-3 py-2 font-medium w-28">Storage</th>
                        <th scope="col" className="px-3 py-2 font-medium text-right w-40">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200">
                      {phase.steps.map((step) => (
                        <tr key={step.update.id} className="hover:bg-slate-50">
                          <td className="px-3 py-2 align-middle font-mono text-slate-500 tabular-nums">
                            {step.stepNumber}
                          </td>
                          <td className="px-3 py-2 align-middle">
                            <button
                              type="button"
                              onClick={() => onSelectUpdate(step.update)}
                              className="text-left group"
                            >
                              <div className="font-medium text-slate-900 group-hover:text-blue-700">
                                {step.update.title}
                              </div>
                              <div className="text-[11px] text-slate-500 mt-0.5">
                                <span className="font-mono text-blue-700">{step.update.externalId}</span>
                                <span aria-hidden="true"> · </span>
                                <span>{step.isUrgent ? 'Urgent' : step.isRisky ? 'Risky' : step.isImportant ? 'Important' : 'Standard'}</span>
                                {step.needsReboot && ' · Reboot'}
                                {step.includedAsPrerequisite && ' · Prerequisite'}
                              </div>
                            </button>
                          </td>
                          <td className="px-3 py-2 align-middle tabular-nums text-slate-700 whitespace-nowrap">
                            {step.affectedAssetCount} device{step.affectedAssetCount === 1 ? '' : 's'}
                          </td>
                          <td className="px-3 py-2 align-middle whitespace-nowrap text-[11px]">
                            {step.hasStagedArtifact ? (
                              <StatusBadge label="Ready" toneOverride="success" compact />
                            ) : (
                              <span className="text-amber-700 font-medium">Missing</span>
                            )}
                          </td>
                          <td className="px-3 py-2 align-middle text-right whitespace-nowrap">
                            <div className="inline-flex items-center justify-end gap-1.5">
                              {!step.hasStagedArtifact && canOperate && (
                                <button
                                  type="button"
                                  disabled={downloadingGroup !== null}
                                  onClick={() =>
                                    void runDownload('single', [step.update.id], step.update.externalId)
                                  }
                                  className="px-2.5 py-1 rounded border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 font-medium disabled:opacity-45"
                                >
                                  Download
                                </button>
                              )}
                              {canOperate && onScheduleDeployment && (
                                <button
                                  type="button"
                                  disabled={!step.hasStagedArtifact}
                                  onClick={() => onScheduleDeployment(step.update.id)}
                                  className={`inline-flex items-center gap-1 px-2.5 py-1 rounded font-medium ${
                                    step.hasStagedArtifact
                                      ? 'bg-blue-700 text-white hover:bg-blue-800'
                                      : 'border border-slate-200 bg-slate-100 text-slate-400 cursor-not-allowed'
                                  }`}
                                >
                                  <Play className="w-3 h-3" />
                                  <span>Deploy</span>
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>

              {phase.rebootCheckpointAfter && (
                <div className="rounded-lg border border-dashed border-amber-300 bg-amber-50/70 px-3.5 py-2 flex items-center gap-2 text-xs text-amber-900">
                  <RotateCw className="w-3.5 h-3.5 text-amber-700 shrink-0" />
                  <span>Restart updated devices before moving to the next group.</span>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
