import { Play, X } from 'lucide-react';
import { isPairVerifiedCompliant } from '../../../shared/compliance.ts';
import { computeVulnerabilityRiskScore } from '../../../shared/risk.ts';
import type { UpdateItem } from '../../../shared/types.ts';
import type { WorkspacePayload } from '../../api.ts';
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
              {update.knownRansomwareCampaign && (
                <StatusBadge label="Ransomware Linked" toneOverride="danger" />
              )}
              {update.knownExploited && <StatusBadge label="Known Exploited" toneOverride="danger" />}
              <span className="inline-flex items-center rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[11px] font-mono text-slate-600">
                {update.source}
              </span>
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

        <div className="flex-1 overflow-y-auto p-3.5 space-y-3">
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
            {typeof update.epssScore === 'number' && (
              <div>
                <dt className="text-slate-500">EPSS Probability / Percentile</dt>
                <dd className="font-mono text-slate-900 mt-0.5 tabular-nums">
                  {(update.epssScore * 100).toFixed(2)}%
                  {typeof update.epssPercentile === 'number'
                    ? ` (${Math.round(update.epssPercentile * 100)}th pct)`
                    : ''}
                </dd>
              </div>
            )}
            {update.kevDueDate && (
              <div>
                <dt className="text-slate-500">CISA Remediation Due Date</dt>
                <dd className="font-mono text-slate-900 mt-0.5 tabular-nums">
                  {update.kevDueDate}
                </dd>
              </div>
            )}
            {update.cwes && update.cwes.length > 0 && (
              <div className="sm:col-span-2">
                <dt className="text-slate-500">Weaknesses (CWEs)</dt>
                <dd className="font-mono text-slate-900 mt-0.5">{update.cwes.join(', ')}</dd>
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
            return (
              <div className="border border-slate-200 rounded-lg p-3.5 text-xs space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-800">
                    Risk Priority Score ({risk.tier})
                  </span>
                  <div className="flex items-center gap-2 font-mono tabular-nums">
                    {risk.slaDaysRemaining !== null && (
                      <span
                        className={`text-[11px] ${
                          risk.isSlaBreached ? 'text-red-700 font-semibold' : 'text-slate-500'
                        }`}
                      >
                        {risk.isSlaBreached
                          ? `SLA Breached ${Math.abs(risk.slaDaysRemaining)}d`
                          : `SLA ${risk.slaDaysRemaining}d/${risk.slaTargetDays}d`}
                      </span>
                    )}
                    <span className="font-bold text-slate-900">{risk.score}/100</span>
                  </div>
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 font-mono text-[11px] text-slate-600 tabular-nums">
                  <div>CVSS Base: +{risk.breakdown.cvssBase}</div>
                  <div>KEV Active: +{risk.breakdown.kevActive}</div>
                  <div>Ransomware: +{risk.breakdown.ransomware}</div>
                  <div>EPSS Prob: +{risk.breakdown.epssProbability}</div>
                  <div>Due Urgency: +{risk.breakdown.kevDueUrgency}</div>
                  <div>Blast Radius: +{risk.breakdown.blastRadius}</div>
                  <div>Internet Exposure: +{risk.breakdown.internetExposure}</div>
                </div>
              </div>
            );
          })()}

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
