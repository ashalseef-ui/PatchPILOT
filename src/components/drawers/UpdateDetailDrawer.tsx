import { Play, X } from 'lucide-react';
import { isPairVerifiedCompliant } from '../../../shared/compliance.ts';
import { estimateDeploymentImpact } from '../../../shared/patchImpact.ts';
import { formatByteSize } from '../../../shared/patchRepoUtils.ts';
import { computeVulnerabilityRiskScore } from '../../../shared/risk.ts';
import type { UpdateItem } from '../../../shared/types/index.ts';
import type { WorkspacePayload } from '../../api.ts';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';
import { StatusBadge } from '../ui/StatusBadge.tsx';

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
  useDialogA11y(Boolean(update), onClose);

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
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="update-drawer-title"
        className="w-full sm:max-w-xl bg-white h-full border-l border-slate-200 flex flex-col shadow-xl"
      >
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-slate-200">
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="font-mono text-sm font-semibold text-blue-700">
                {update.externalId}
              </span>
              <StatusBadge label={update.severity} />
              {update.knownRansomwareCampaign && (
                <StatusBadge label="Ransomware Linked" toneOverride="danger" />
              )}
              {update.knownExploited && <StatusBadge label="Known Exploited" toneOverride="danger" />}
            </div>
            <h2 id="update-drawer-title" className="text-base font-semibold text-slate-900 mt-1">{update.title}</h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close update details"
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-3.5 space-y-3">
          {canOperate && (
            <button
              type="button"
              onClick={() => onScheduleDeployment(update.id)}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800"
            >
              <Play className="w-3.5 h-3.5" />
              <span>Deploy Update</span>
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
            {update.kevDueDate && (
              <div>
                <dt className="text-slate-500">Due Date</dt>
                <dd className="font-mono text-slate-900 mt-0.5 tabular-nums">
                  {update.kevDueDate}
                </dd>
              </div>
            )}
          </dl>

          {(() => {
            const staleHours = workspace.settings.staleAssetHours || 72;
            const exposedPairs = pairs.filter((p) => {
              if (
                p.status === 'Not applicable' ||
                p.status === 'Excluded' ||
                p.status === 'Not assessed'
              ) {
                return false;
              }
              const asset = workspace.assets.find((a) => a.id === p.assetId);
              if (!asset) return false;
              return !isPairVerifiedCompliant(p, asset, staleHours);
            });
            const exposedAssets = exposedPairs
              .map((p) => workspace.assets.find((a) => a.id === p.assetId))
              .filter((a): a is NonNullable<typeof a> => Boolean(a));
            const earliestExposedAtMs = exposedPairs.reduce<number | null>((min, p) => {
              const ms = p.assessedAt ? Date.parse(p.assessedAt) : NaN;
              if (!Number.isFinite(ms)) return min;
              return min === null || ms < min ? ms : min;
            }, null);
            const risk = computeVulnerabilityRiskScore({
              update,
              exposedAssets,
              riskSlaDays: workspace.settings.riskSlaDays,
              earliestExposedAtMs,
            });
            const impact = exposedAssets.length > 0
              ? estimateDeploymentImpact({
                  update,
                  targetAssets: exposedAssets,
                  stagedPatches: workspace.stagedPatches,
                  allUpdates: workspace.updates,
                  assetUpdates: workspace.assetUpdates,
                  settings: workspace.settings,
                })
              : null;
            return (
              <div className="space-y-2">
                <div className="border border-slate-200 rounded-lg px-3.5 py-2.5 text-xs flex items-center justify-between gap-2">
                  <span className="font-medium text-slate-700">
                    Risk score ({risk.tier})
                  </span>
                  <div className="flex items-center gap-2 font-mono tabular-nums">
                    {risk.slaDaysRemaining !== null && (
                      <span
                        className={`text-[11px] ${
                          risk.isSlaBreached ? 'text-red-700 font-semibold' : 'text-slate-500'
                        }`}
                      >
                        {risk.isSlaBreached
                          ? `Overdue ${Math.abs(risk.slaDaysRemaining)}d`
                          : `${risk.slaDaysRemaining}d left`}
                      </span>
                    )}
                    <span className="font-bold text-slate-900">{risk.score}/100</span>
                  </div>
                </div>
                {impact && (
                  <div className="border border-slate-200 rounded-lg px-3.5 py-2.5 text-[11px] bg-slate-50/70 space-y-1">
                    <div className="flex items-center justify-between font-medium text-slate-800">
                      <span>Estimated Rollout Scope ({impact.totalTargets} endpoint{impact.totalTargets === 1 ? '' : 's'})</span>
                      <span className="font-mono tabular-nums">
                        {impact.estimatedMinutesMin}–{impact.estimatedMinutesMax} min · {impact.requiredApprovals}-approver
                      </span>
                    </div>
                    <div className="text-slate-600 tabular-nums flex flex-wrap gap-x-3 gap-y-0.5">
                      <span>Transfer: {formatByteSize(impact.totalFleetTransferBytes)}</span>
                      <span>{impact.rebootCoordinationLabel}</span>
                      {impact.lowDiskTargets.length > 0 && (
                        <span className="text-amber-800 font-medium">
                          {impact.lowDiskTargets.length} low disk warning
                        </span>
                      )}
                    </div>
                  </div>
                )}
              </div>
            );
          })()}

          {update.upgradePathNotes && (
            <div className="border border-slate-200 rounded-lg p-3 text-xs">
              <div className="font-medium text-slate-800 mb-0.5">Compatibility notes</div>
              <p className="text-slate-600 leading-relaxed">{update.upgradePathNotes}</p>
            </div>
          )}

          <section>
            <h3 className="text-xs font-semibold text-slate-700 mb-2">
              Affected devices ({pairs.length})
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
