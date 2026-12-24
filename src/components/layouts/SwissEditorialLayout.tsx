import { useState } from 'react';
import { ArrowRight, ScanSearch } from 'lucide-react';
import type { Asset } from '../../../shared/types.ts';
import type { NavView } from '../dashboard/DashboardView.tsx';
import { getDeviceStateMeta, type LiveFleetOverviewStats } from './layoutMetrics.ts';
import { LiveBarSparkline } from './LayoutVisuals.tsx';

export function SwissEditorialLayout({
  stats,
  trendPoints,
  canOperate,
  onScanSelected,
  onSelectAsset,
  onNavigate,
}: {
  stats: LiveFleetOverviewStats;
  trendPoints: Array<{ label: string; value: number }>;
  canOperate: boolean;
  onScanSelected: (ids: string[]) => void;
  onSelectAsset: (asset: Asset) => void;
  onNavigate: (view: NavView) => void;
}) {
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const toggleId = (id: string) =>
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));

  const allSelected =
    stats.devices.length > 0 && stats.devices.every((d) => selectedIds.includes(d.asset.id));

  return (
    <div className="space-y-6">
      {/* Split Architectural Hero */}
      <div className="rounded-lg border pp-surface overflow-hidden">
        <div className="grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-[var(--pp-border)]">
          <div className="lg:col-span-4 p-6 space-y-4 flex flex-col justify-between">
            <div>
              <div className="font-display text-6xl font-bold tracking-tight tabular-nums text-[var(--pp-text)] leading-none">
                {stats.compliancePct}%
              </div>
              <div className="text-xs text-[var(--pp-text-muted)] mt-2 tabular-nums">
                Fleet compliant
                {stats.trendDelta !== null
                  ? ` · ${stats.trendDelta >= 0 ? '+' : ''}${stats.trendDelta}% this week`
                  : ''}
              </div>
            </div>
            <LiveBarSparkline points={trendPoints} />
          </div>

          <div className="lg:col-span-8 p-6 flex flex-col justify-between gap-6">
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="font-display text-base font-bold text-[var(--pp-text)]">
                  5-Stage Phased Rollout Pipeline
                </h2>
                <span className="font-mono text-[11px] tabular-nums text-[var(--pp-text-muted)]">
                  {stats.totalAssets} endpoint{stats.totalAssets === 1 ? '' : 's'}
                </span>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                {stats.stages.map((s) => {
                  const barColor =
                    s.tone === 'red'
                      ? '#ef4444'
                      : s.tone === 'amber'
                        ? '#f59e0b'
                        : s.tone === 'accent'
                          ? 'var(--nw-accent)'
                          : '#10b981';
                  return (
                    <button
                      key={s.id}
                      type="button"
                      onClick={() => onNavigate(s.targetView)}
                      className="text-left space-y-2 group"
                    >
                      <div className="font-mono text-xs font-bold text-[var(--pp-text)] group-hover:underline">
                        {s.number}
                      </div>
                      <div className="h-[3px] w-full bg-[var(--pp-border)] overflow-hidden">
                        <div
                          className="h-full transition-all"
                          style={{ width: `${s.pctDone}%`, backgroundColor: barColor }}
                        />
                      </div>
                      <div>
                        <div className="text-xs font-semibold text-[var(--pp-text)]">
                          {s.label}
                        </div>
                        <div className="text-[11px] tabular-nums text-[var(--pp-text-muted)]">
                          {s.detail}
                        </div>
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-end gap-2">
              {canOperate && (
                <button
                  type="button"
                  onClick={() => onScanSelected(selectedIds)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md border border-[var(--pp-border)] bg-[var(--pp-surface)] text-xs font-semibold text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)]"
                >
                  <ScanSearch className="w-3.5 h-3.5" />
                  <span>{selectedIds.length > 0 ? `Scan Selected (${selectedIds.length})` : 'Scan Selected'}</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => onNavigate(stats.nextStage?.targetView ?? 'updates')}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md pp-accent-fill text-xs font-semibold"
              >
                <span>
                  {stats.nextStage ? `Run ${stats.nextStage.label} →` : 'Open Patches'}
                </span>
                {!stats.nextStage && <ArrowRight className="w-3.5 h-3.5" />}
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Hairline Editorial Table */}
      <div className="rounded-lg border pp-surface overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-[var(--pp-border)] text-left text-[11px] font-medium text-[var(--pp-text-muted)]">
                <th className="py-2.5 pl-4 pr-2 w-9">
                  <input
                    type="checkbox"
                    checked={allSelected}
                    onChange={() =>
                      setSelectedIds(allSelected ? [] : stats.devices.map((d) => d.asset.id))
                    }
                    aria-label="Select all devices"
                    className="cursor-pointer"
                  />
                </th>
                <th className="py-2.5 px-3">Device</th>
                <th className="py-2.5 px-3">Top Fix</th>
                <th className="py-2.5 px-3 text-right">Open</th>
                <th className="py-2.5 px-3 text-right">Status</th>
                <th className="py-2.5 pl-3 pr-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--pp-border)]">
              {stats.devices.slice(0, 12).map((d) => {
                const meta = getDeviceStateMeta(d.state);
                const checked = selectedIds.includes(d.asset.id);
                return (
                  <tr
                    key={d.asset.id}
                    className={`transition-colors ${
                      checked ? 'bg-[var(--nw-accent-soft)]' : 'hover:bg-[var(--pp-surface-hover)]'
                    }`}
                  >
                    <td className="py-3 pl-4 pr-2">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleId(d.asset.id)}
                        aria-label={`Select ${d.asset.hostname}`}
                        className="cursor-pointer"
                      />
                    </td>
                    <td className="py-3 px-3 font-medium text-[var(--pp-text)]">
                      {d.asset.hostname}
                    </td>
                    <td className="py-3 px-3 font-mono text-[11px] font-semibold text-[var(--pp-text)]">
                      {d.topKbLabel}
                    </td>
                    <td className="py-3 px-3 text-right font-mono tabular-nums text-[var(--pp-text)]">
                      {d.openCount}
                    </td>
                    <td
                      className="py-3 px-3 text-right font-medium whitespace-nowrap"
                      style={{ color: meta.color }}
                    >
                      {meta.label}
                    </td>
                    <td className="py-3 pl-3 pr-4 text-right whitespace-nowrap space-x-2 text-[var(--pp-text-secondary)]">
                      <button
                        type="button"
                        onClick={() => onSelectAsset(d.asset)}
                        className="hover:underline font-medium"
                      >
                        Inspect
                      </button>
                      <span aria-hidden="true" className="text-[var(--pp-border-strong)]">·</span>
                      <button
                        type="button"
                        onClick={() =>
                          onNavigate(d.loginFailed ? 'credentials' : 'updates')
                        }
                        className="hover:underline font-medium"
                      >
                        {d.loginFailed ? 'Fix login' : 'Patches'}
                      </button>
                    </td>
                  </tr>
                );
              })}
              {stats.devices.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-xs text-[var(--pp-text-muted)]">
                    No endpoints registered yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
