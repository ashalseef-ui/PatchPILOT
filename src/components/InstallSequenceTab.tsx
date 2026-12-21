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
  type EndpointScope,
  type FixSelectionMode,
} from '../../shared/installSequence.ts';
import type { UpdateItem } from '../../shared/types.ts';
import type { WorkspacePayload } from '../api.ts';
import { StatusBadge } from './StatusBadge.tsx';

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
  onSelectUpdate,
  onScheduleDeployment,
  onCollectRequiredPatches,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  onSelectUpdate: (update: UpdateItem) => void;
  onScheduleDeployment?: (updateId: string) => void;
  onCollectRequiredPatches: (updateIds?: string[]) => Promise<void>;
}) {
  const [mode, setMode] = useState<FixSelectionMode>('all');
  const [scope, setScope] = useState<EndpointScope>('all');
  const [includePrerequisites, setIncludePrerequisites] = useState(true);
  const [hideSuperseded, setHideSuperseded] = useState(true);
  const [downloadingBatch, setDownloadingBatch] = useState(false);

  const windowsAssets = useMemo(
    () =>
      workspace.assets.filter((a) =>
        `${a.assetType} ${a.osOrFirmwareVersion}`.toLowerCase().includes('windows')
      ),
    [workspace.assets]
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

  const missingArtifactIds = useMemo(
    () => plan.steps.filter((s) => !s.hasStagedArtifact).map((s) => s.update.id),
    [plan.steps]
  );

  const activeModeMeta = MODE_OPTIONS.find((m) => m.id === mode)!;

  return (
    <div className="space-y-3">
      {/* Control Toolbar */}
      <div className="bg-white border border-slate-200 rounded-lg p-3.5 space-y-3">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <ListOrdered className="w-4 h-4 text-blue-700" />
              <h2 className="text-sm font-semibold text-slate-900">
                Windows Install Sequence Planner
              </h2>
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
              <button
                disabled={downloadingBatch || missingArtifactIds.length === 0}
                onClick={async () => {
                  if (missingArtifactIds.length === 0) return;
                  setDownloadingBatch(true);
                  try {
                    await onCollectRequiredPatches(missingArtifactIds);
                  } finally {
                    setDownloadingBatch(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45"
              >
                <HardDriveDownload className="w-3.5 h-3.5" />
                <span>
                  {downloadingBatch
                    ? 'Downloading...'
                    : `Download Missing (${missingArtifactIds.length})`}
                </span>
              </button>
            )}
          </div>
        </div>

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
                            </td>
                            <td className="px-3 py-2.5 align-top text-right">
                              <div className="inline-flex items-center justify-end gap-1.5">
                                {!step.hasStagedArtifact && canOperate && (
                                  <button
                                    type="button"
                                    onClick={() => onCollectRequiredPatches([step.update.id])}
                                    className="px-2 py-1 rounded border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 font-medium"
                                  >
                                    Download
                                  </button>
                                )}
                                {canOperate && onScheduleDeployment && (
                                  <button
                                    type="button"
                                    onClick={() => onScheduleDeployment(step.update.id)}
                                    className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-900 text-white hover:bg-slate-800 font-medium"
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
