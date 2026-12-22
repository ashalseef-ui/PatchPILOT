import {
  AlertTriangle,
  CheckCircle2,
  HardDriveDownload,
  ListOrdered,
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
import type { UpdateItem } from '../../../shared/types.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import { usePatchDownloadProgress } from '../../hooks/usePatchDownloadProgress.ts';
import { PatchDownloadProgressBar } from './PatchDownloadProgressBar.tsx';
import { StatusBadge } from '../ui/StatusBadge.tsx';

const MODE_OPTIONS: Array<{
  id: FixSelectionMode;
  label: string;
  description: string;
}> = [
  {
    id: 'all',
    label: 'All Missing',
    description: 'Full phased install sequence across all pending updates',
  },
  {
    id: 'urgent',
    label: 'Urgent',
    description: 'Active exploitation (KEV), ransomware-linked, overdue due dates, or critical risk (80+)',
  },
  {
    id: 'important',
    label: 'Important',
    description: 'Critical/Important severity, High/Critical risk tier, or security advisories',
  },
  {
    id: 'risky',
    label: 'Risky Fix',
    description: 'High-impact changes requiring reboot, service disruption, firmware flash, or prerequisites',
  },
];

export function InstallSequenceTab({
  workspace,
  canOperate,
  isReadOnly = false,
  onEnableManagedMode,
  onSelectUpdate,
  onScheduleDeployment,
  onCollectRequiredPatches,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  isReadOnly?: boolean;
  onEnableManagedMode?: () => Promise<void>;
  onSelectUpdate: (update: UpdateItem) => void;
  onScheduleDeployment?: (updateId: string) => void;
  onCollectRequiredPatches: (updateIds?: string[], categoryLabel?: string) => Promise<void>;
}) {
  const [mode, setMode] = useState<FixSelectionMode>('all');
  const [scope, setScope] = useState<EndpointScope>('all');
  const [includePrerequisites, setIncludePrerequisites] = useState(true);
  const [hideSuperseded, setHideSuperseded] = useState(true);
  const [downloadingGroup, setDownloadingGroup] = useState<'os' | 'drivers' | 'other' | null>(null);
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
    const missingOsIds: string[] = [];
    const missingDriverIds: string[] = [];
    const missingOtherIds: string[] = [];
    let osTotalCount = 0;
    let driverTotalCount = 0;
    let totalBytes = 0;

    for (const s of plan.steps) {
      const staged = findMatchingStagedPatch(workspace.stagedPatches, s.update);
      const sz = resolvePatchSizeBytes({ stagedFile: staged, catalogUpdate: s.update });
      if (sz > 0) totalBytes += sz;
      if (s.update.updateType === 'Driver') {
        driverTotalCount++;
        if (!s.hasStagedArtifact) missingDriverIds.push(s.update.id);
      } else if (s.update.updateType === 'OS Patch') {
        osTotalCount++;
        if (!s.hasStagedArtifact) missingOsIds.push(s.update.id);
      } else if (!s.hasStagedArtifact) {
        missingOtherIds.push(s.update.id);
      }
    }

    return {
      missingOsIds,
      missingDriverIds,
      missingOtherIds,
      osTotalCount,
      driverTotalCount,
      totalBytes,
    };
  }, [plan.steps, workspace.stagedPatches]);

  const runGroupDownload = async (
    group: 'os' | 'drivers' | 'other',
    ids: string[],
    label: string
  ) => {
    if (isReadOnly || ids.length === 0) return;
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

  const activeModeMeta = MODE_OPTIONS.find((m) => m.id === mode)!;

  return (
    <div className="space-y-3">
      {/* Control Toolbar */}
      <div className="bg-white border border-slate-200 rounded-lg p-3.5 space-y-3">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <ListOrdered className="w-4 h-4 text-blue-700" />
              <h2 className="text-sm font-semibold text-slate-900">
                Windows Install Sequence Planner
              </h2>
              {sequenceStats.totalBytes > 0 && (
                <span className="font-mono text-[11px] font-medium text-slate-700 bg-slate-100 border border-slate-200 rounded px-2 py-0.5 tabular-nums">
                  Total Size: {formatByteSize(sequenceStats.totalBytes)}
                </span>
              )}
            </div>
            <p className="text-xs text-slate-500">{activeModeMeta.description}</p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Scope install sequence by endpoint"
              value={scope}
              onChange={(e) => setScope(e.target.value as EndpointScope)}
              className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-slate-800"
            >
              <option value="all">All Devices ({workspace.assets.length})</option>
              <option value="windows_servers">Windows Servers Only</option>
              <option value="windows_clients">Windows PCs &amp; Laptops Only</option>
              {windowsAssets.length > 0 && (
                <optgroup label="Specific Windows Endpoint">
                  {windowsAssets.map((a) => (
                    <option key={a.id} value={`asset:${a.id}`}>
                      {a.hostname} ({a.assetType})
                    </option>
                  ))}
                </optgroup>
              )}
            </select>

            {canOperate && (
              isReadOnly && onEnableManagedMode ? (
                <button
                  type="button"
                  onClick={() => void onEnableManagedMode()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-amber-300 bg-amber-50 text-amber-900 hover:bg-amber-100 whitespace-nowrap"
                >
                  <span>Enable Managed Mode</span>
                </button>
              ) : (
                <>
                  {sequenceStats.osTotalCount > 0 && (
                    <button
                      type="button"
                      disabled={
                        isReadOnly ||
                        downloadingGroup !== null ||
                        sequenceStats.missingOsIds.length === 0
                      }
                      title={
                        isReadOnly
                          ? 'Switch to Managed Mode to download patches.'
                          : sequenceStats.missingOsIds.length === 0
                            ? 'All OS patches in this sequence are already in storage.'
                            : 'Check existing files first, then download missing OS patches.'
                      }
                      onClick={() =>
                        void runGroupDownload('os', sequenceStats.missingOsIds, 'OS Patches')
                      }
                      className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg whitespace-nowrap ${
                        sequenceStats.missingOsIds.length === 0
                          ? 'border border-emerald-300 bg-emerald-50 text-emerald-800 cursor-default'
                          : 'bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45 disabled:cursor-not-allowed'
                      }`}
                    >
                      {sequenceStats.missingOsIds.length === 0 ? (
                        <CheckCircle2 className="w-3.5 h-3.5" />
                      ) : (
                        <HardDriveDownload className="w-3.5 h-3.5" />
                      )}
                      <span>
                        {downloadingGroup === 'os'
                          ? 'Downloading OS…'
                          : sequenceStats.missingOsIds.length === 0
                            ? `OS Downloaded (${sequenceStats.osTotalCount})`
                            : `Download OS Patches (${sequenceStats.missingOsIds.length})`}
                      </span>
                    </button>
                  )}
                  {sequenceStats.driverTotalCount > 0 && (
                    <button
                      type="button"
                      disabled={
                        isReadOnly ||
                        downloadingGroup !== null ||
                        sequenceStats.missingDriverIds.length === 0
                      }
                      title={
                        isReadOnly
                          ? 'Switch to Managed Mode to download drivers.'
                          : sequenceStats.missingDriverIds.length === 0
                            ? 'All drivers in this sequence are already in storage.'
                            : 'Check existing files first, then download missing drivers.'
                      }
                      onClick={() =>
                        void runGroupDownload(
                          'drivers',
                          sequenceStats.missingDriverIds,
                          'Drivers'
                        )
                      }
                      className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg whitespace-nowrap ${
                        sequenceStats.missingDriverIds.length === 0
                          ? 'border border-emerald-300 bg-emerald-50 text-emerald-800 cursor-default'
                          : 'border border-blue-300 bg-blue-50 text-blue-900 hover:bg-blue-100 disabled:opacity-45 disabled:cursor-not-allowed'
                      }`}
                    >
                      {sequenceStats.missingDriverIds.length === 0 ? (
                        <CheckCircle2 className="w-3.5 h-3.5" />
                      ) : (
                        <HardDriveDownload className="w-3.5 h-3.5" />
                      )}
                      <span>
                        {downloadingGroup === 'drivers'
                          ? 'Downloading Drivers…'
                          : sequenceStats.missingDriverIds.length === 0
                            ? `Drivers Downloaded (${sequenceStats.driverTotalCount})`
                            : `Download Drivers (${sequenceStats.missingDriverIds.length})`}
                      </span>
                    </button>
                  )}
                  {sequenceStats.missingOtherIds.length > 0 && (
                    <button
                      type="button"
                      disabled={isReadOnly || downloadingGroup !== null}
                      onClick={() =>
                        void runGroupDownload(
                          'other',
                          sequenceStats.missingOtherIds,
                          'Apps & Firmware'
                        )
                      }
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 disabled:opacity-45 whitespace-nowrap"
                    >
                      <HardDriveDownload className="w-3.5 h-3.5" />
                      <span>
                        {downloadingGroup === 'other'
                          ? 'Downloading…'
                          : `Download Apps/FW (${sequenceStats.missingOtherIds.length})`}
                      </span>
                    </button>
                  )}
                </>
              )
            )}
          </div>
        </div>

        {downloadingGroup !== null && (
          <PatchDownloadProgressBar
            precheckingExisting={prechecking}
            progress={downloadProgress}
            className="rounded-md border border-blue-200"
          />
        )}

        {/* Selection Mode Buttons + Toggles */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2.5 pt-2 border-t border-slate-100">
          <div
            className="inline-flex flex-wrap rounded-lg border border-slate-200 bg-slate-50 p-0.5 gap-0.5"
            role="group"
            aria-label="Fix urgency selection"
          >
            {MODE_OPTIONS.map((opt) => {
              const active = mode === opt.id;
              const accentClass =
                opt.id === 'urgent'
                  ? active
                    ? 'bg-red-700 text-white border-red-700'
                    : 'text-red-800 hover:bg-red-50'
                  : opt.id === 'risky'
                    ? active
                      ? 'bg-amber-600 text-white border-amber-600'
                      : 'text-amber-800 hover:bg-amber-50'
                    : opt.id === 'important'
                      ? active
                        ? 'bg-blue-700 text-white border-blue-700'
                        : 'text-blue-800 hover:bg-blue-50'
                      : active
                        ? 'bg-slate-900 text-white border-slate-900'
                        : 'text-slate-700 hover:bg-white';

              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setMode(opt.id)}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${accentClass}`}
                >
                  <span>{opt.label}</span>
                  <span
                    className={`font-mono text-[10px] px-1.5 py-0.5 rounded ${
                      active ? 'bg-white/20 text-white' : 'bg-white text-slate-600 border border-slate-200'
                    }`}
                  >
                    {modeCount(opt.id)}
                  </span>
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center gap-4 text-xs text-slate-700">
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
        </div>
      </div>

      {/* Summary KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-2.5">
        <div className="rounded-lg border border-slate-200 bg-white px-3.5 py-2.5">
          <div className="text-[11px] font-medium text-slate-500">Steps in Sequence</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-slate-900 mt-0.5">
            {plan.summary.selectedStepCount}
          </div>
          {plan.summary.prerequisiteAddedCount > 0 && (
            <div className="text-[10px] text-blue-700">
              +{plan.summary.prerequisiteAddedCount} prerequisite(s) added
            </div>
          )}
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-3.5 py-2.5">
          <div className="text-[11px] font-medium text-slate-500">Urgent Fixes</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-red-700 mt-0.5">
            {plan.summary.urgentCount}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-3.5 py-2.5">
          <div className="text-[11px] font-medium text-slate-500">Risky Changes</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-amber-700 mt-0.5">
            {plan.summary.riskyCount}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-3.5 py-2.5">
          <div className="text-[11px] font-medium text-slate-500">Reboot Checkpoints</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-slate-900 mt-0.5">
            {plan.summary.rebootCheckpoints}
          </div>
          {plan.summary.serverTargetCount > 0 && (
            <div className="text-[10px] text-amber-700">
              {plan.summary.serverTargetCount} server(s) affected
            </div>
          )}
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-3.5 py-2.5">
          <div className="text-[11px] font-medium text-slate-500">Local Repo Ready</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-emerald-700 mt-0.5">
            {plan.summary.stagedReadyCount}/{plan.summary.selectedStepCount}
          </div>
          {plan.summary.supersededHiddenCount > 0 && (
            <div className="text-[10px] text-slate-500">
              {plan.summary.supersededHiddenCount} superseded hidden
            </div>
          )}
        </div>
      </div>

      {scopedAttentionHosts.length > 0 && (
        <div className="rounded-lg border border-amber-200 bg-amber-50/80 px-3.5 py-2.5 flex items-start gap-2.5 text-xs text-amber-950">
          <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
          <div>
            <span className="font-semibold">
              {scopedAttentionHosts.length} Windows device{scopedAttentionHosts.length === 1 ? ' needs a restart or re-check' : 's need a restart or re-check'}:
            </span>{' '}
            {scopedAttentionHosts
              .slice(0, 4)
              .map((a) => a.hostname)
              .join(', ')}
            {scopedAttentionHosts.length > 4 ? ` +${scopedAttentionHosts.length - 4} more` : ''}.
            Recently uninstalled updates may not show up as missing until the device restarts or Windows Update completes cleanly.
          </div>
        </div>
      )}

      {/* Mode Callout for Risky Fix selection */}
      {mode === 'risky' && plan.steps.length > 0 && (
        <div className="rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-2.5 flex items-start gap-2.5 text-xs text-amber-900">
          <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
          <div>
            <span className="font-semibold">Risky Fix Mode:</span> Showing high-impact updates that
            may trigger reboots, service interruptions, firmware flashes, or multi-step prerequisites.
            Test these in a pilot ring or maintenance window before broad rollout.
          </div>
        </div>
      )}

      {/* Ordered Phases */}
      {plan.phases.length === 0 ? (
        <div className="rounded-lg border border-slate-200 bg-white px-6 py-10 text-center space-y-1.5">
          <ShieldAlert className="w-6 h-6 text-slate-400 mx-auto" />
          <div className="text-sm font-medium text-slate-800">
            No missing updates match &ldquo;{activeModeMeta.label}&rdquo; for this scope
          </div>
          <p className="text-xs text-slate-500">
            Try switching to All Missing, changing the endpoint scope, or running a fresh fleet scan
            and threat feed sync.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {plan.phases.map((phase) => {
            const firstStep = phase.steps[0].stepNumber;
            const lastStep = phase.steps[phase.steps.length - 1].stepNumber;
            const stepRange = firstStep === lastStep ? `Step ${firstStep}` : `Steps ${firstStep}–${lastStep}`;

            return (
              <div key={phase.meta.key} className="space-y-2.5">
                <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
                  <div className="px-4 py-3 border-b border-slate-200 bg-slate-50 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-mono text-[11px] font-semibold px-1.5 py-0.5 rounded bg-slate-900 text-white">
                          {stepRange}
                        </span>
                        <h3 className="text-xs font-semibold text-slate-900">
                          {phase.meta.label}
                        </h3>
                        {phase.hasServerTargets && (
                          <StatusBadge label="Server Targets" toneOverride="warning" compact />
                        )}
                      </div>
                      <p className="text-[11px] text-slate-500 mt-0.5">{phase.meta.rationale}</p>
                    </div>
                    <span className="font-mono text-[11px] text-slate-600 shrink-0">
                      {phase.steps.length} update{phase.steps.length === 1 ? '' : 's'}
                    </span>
                  </div>

                  <div className="overflow-x-auto">
                    <table className="w-full text-xs text-left">
                      <thead className="bg-slate-50/70 border-b border-slate-200 text-slate-600">
                        <tr>
                          <th className="px-3 py-2 font-medium w-14">Order</th>
                          <th className="px-3 py-2 font-medium">Update &amp; Notes</th>
                          <th className="px-3 py-2 font-medium">Fix Class</th>
                          <th className="px-3 py-2 font-medium">Sequence Dependencies</th>
                          <th className="px-3 py-2 font-medium">Affected</th>
                          <th className="px-3 py-2 font-medium">Local Repo</th>
                          <th className="px-3 py-2 font-medium text-right">Action</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200">
                        {phase.steps.map((step) => (
                          <tr key={step.update.id} className="hover:bg-slate-50">
                            <td className="px-3 py-2.5 align-top font-mono font-semibold text-slate-900 tabular-nums">
                              #{step.stepNumber}
                            </td>
                            <td className="px-3 py-2.5 align-top">
                              <button
                                type="button"
                                onClick={() => onSelectUpdate(step.update)}
                                className="text-left group"
                              >
                                <div className="font-mono font-semibold text-blue-700 group-hover:underline">
                                  {step.update.externalId}
                                </div>
                                <div className="text-slate-800">{step.update.title}</div>
                              </button>
                              <div className="text-[11px] text-slate-500 mt-0.5">
                                {step.update.updateType} · {step.update.vendor} · Risk{' '}
                                <span className="font-mono font-medium text-slate-700">
                                  {step.riskScore}/100
                                </span>
                                {step.needsReboot && ' · Reboot required'}
                              </div>
                              {step.includedAsPrerequisite && (
                                <div className="text-[11px] text-blue-700 mt-0.5">
                                  Auto-included as required prerequisite
                                </div>
                              )}
                              {step.supersededByExternalId && (
                                <div className="text-[11px] text-amber-700 mt-0.5">
                                  Superseded by {step.supersededByExternalId}
                                </div>
                              )}
                            </td>
                            <td className="px-3 py-2.5 align-top">
                              <div className="flex flex-wrap gap-1">
                                {step.isUrgent && (
                                  <StatusBadge label="Urgent" toneOverride="danger" compact />
                                )}
                                {!step.isUrgent && step.isImportant && (
                                  <StatusBadge label="Important" toneOverride="info" compact />
                                )}
                                {step.isRisky && (
                                  <StatusBadge label="Risky" toneOverride="warning" compact />
                                )}
                                {!step.isUrgent && !step.isImportant && !step.isRisky && (
                                  <StatusBadge label="Standard" toneOverride="neutral" compact />
                                )}
                              </div>
                              {step.riskyReasons.length > 0 && (
                                <div className="text-[10px] text-slate-500 mt-1">
                                  {step.riskyReasons.slice(0, 2).join(' · ')}
                                </div>
                              )}
                            </td>
                            <td className="px-3 py-2.5 align-top text-[11px] text-slate-600">
                              {step.dependsOn.length === 0 && step.prerequisiteFor.length === 0 ? (
                                <span className="text-slate-400">No blockers</span>
                              ) : (
                                <div className="space-y-0.5">
                                  {step.dependsOn.length > 0 && (
                                    <div>
                                      <span className="font-medium text-slate-700">After:</span>{' '}
                                      <span className="font-mono">{step.dependsOn.join(', ')}</span>
                                    </div>
                                  )}
                                  {step.prerequisiteFor.length > 0 && (
                                    <div>
                                      <span className="font-medium text-blue-700">Before:</span>{' '}
                                      <span className="font-mono">
                                        {step.prerequisiteFor.join(', ')}
                                      </span>
                                    </div>
                                  )}
                                </div>
                              )}
                            </td>
                            <td className="px-3 py-2.5 align-top font-mono tabular-nums text-slate-800">
                              <div>{step.affectedAssetCount} host(s)</div>
                              {step.serverAssetCount > 0 && (
                                <div className="text-[10px] font-sans text-amber-700">
                                  {step.serverAssetCount} server(s)
                                </div>
                              )}
                            </td>
                            <td className="px-3 py-2.5 align-top">
                              {step.hasStagedArtifact ? (
                                <div className="inline-flex items-center gap-1 text-emerald-700 font-medium">
                                  <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                                  <span>Staged</span>
                                </div>
                              ) : (
                                <span className="text-amber-700 font-medium">Missing</span>
                              )}
                              {step.update.downloadSizeMb > 0 && (
                                <div className="font-mono text-[10px] text-slate-500 mt-0.5 tabular-nums">
                                  {formatByteSize(Math.round(step.update.downloadSizeMb * 1024 * 1024))}
                                </div>
                              )}
                            </td>
                            <td className="px-3 py-2.5 align-top text-right">
                              <div className="inline-flex items-center justify-end gap-1.5">
                                {!step.hasStagedArtifact && canOperate && !isReadOnly && (
                                  <button
                                    type="button"
                                    disabled={downloadingGroup !== null}
                                    onClick={() =>
                                      void runGroupDownload(
                                        step.update.updateType === 'Driver'
                                          ? 'drivers'
                                          : step.update.updateType === 'OS Patch'
                                            ? 'os'
                                            : 'other',
                                        [step.update.id],
                                        step.update.externalId
                                      )
                                    }
                                    className="px-2 py-1 rounded border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 font-medium disabled:opacity-45"
                                  >
                                    Download
                                  </button>
                                )}
                                {canOperate && onScheduleDeployment && (
                                  <button
                                    type="button"
                                    disabled={!step.hasStagedArtifact}
                                    title={
                                      step.hasStagedArtifact
                                        ? 'Deploy from local Patch Storage'
                                        : 'Download to local repo first — Deploy does not install from online'
                                    }
                                    onClick={() => onScheduleDeployment(step.update.id)}
                                    className={`inline-flex items-center gap-1 px-2 py-1 rounded font-medium ${
                                      step.hasStagedArtifact
                                        ? 'bg-slate-900 text-white hover:bg-slate-800'
                                        : 'border border-slate-200 bg-slate-100 text-slate-400 cursor-not-allowed'
                                    }`}
                                  >
                                    <Play className="w-3 h-3" />
                                    <span>Patch</span>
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

                {/* Automatic Reboot Checkpoint divider between phases */}
                {phase.rebootCheckpointAfter && (
                  <div className="rounded-lg border border-dashed border-amber-300 bg-amber-50/70 px-3.5 py-2 flex items-center gap-2 text-xs text-amber-900">
                    <RotateCw className="w-3.5 h-3.5 text-amber-700 shrink-0" />
                    <span className="font-semibold">Reboot Checkpoint:</span>
                    <span>
                      Restart updated endpoints and verify they check in healthy before proceeding
                      to the next phase
                      {phase.hasServerTargets ? ' (schedule servers in a maintenance window).' : '.'}
                    </span>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
