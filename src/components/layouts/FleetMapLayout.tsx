import { useState } from 'react';
import { Check, ExternalLink, KeyRound, ScanSearch, X } from 'lucide-react';
import type { Asset } from '../../../shared/types.ts';
import type { NavView } from '../dashboard/DashboardView.tsx';
import {
  getDeviceStateMeta,
  type LiveFleetOverviewStats,
  type WorkspaceDeviceSummary,
} from './layoutMetrics.ts';

export function FleetMapLayout({
  stats,
  canOperate,
  onScanSelected,
  onSelectAsset,
  onNavigate,
}: {
  stats: LiveFleetOverviewStats;
  canOperate: boolean;
  onScanSelected: (ids: string[]) => void;
  onSelectAsset: (asset: Asset) => void;
  onNavigate: (view: NavView) => void;
}) {
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [focused, setFocused] = useState<WorkspaceDeviceSummary | null>(
    stats.devices[0] ?? null
  );

  const toggleId = (id: string) =>
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));

  const pctComplete =
    stats.totalAssets > 0
      ? Math.round((stats.healthyCount / stats.totalAssets) * 100)
      : 100;

  if (stats.devices.length === 0) {
    return (
      <div className="rounded-xl border pp-surface p-10 text-center space-y-3">
        <div className="font-display text-base font-semibold text-[var(--pp-text)]">
          No site clusters yet
        </div>
        <p className="text-xs text-[var(--pp-text-muted)]">
          Add or discover endpoints to see them grouped by site as interactive status tiles.
        </p>
        <button
          type="button"
          onClick={() => onNavigate('domain-scan')}
          className="px-4 py-2 rounded-lg pp-accent-fill text-xs font-semibold"
        >
          Discover Endpoints
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-3 text-[11px] text-[var(--pp-text-muted)]">
          {[
            { color: '#10b981', label: `Up to date (${stats.healthyCount})` },
            { color: 'var(--nw-accent)', label: `Ready (${stats.readyCount})` },
            { color: '#f59e0b', label: `Reboot (${stats.rebootCount})` },
            { color: '#ef4444', label: `Login failed (${stats.failedLoginCount})` },
          ].map((item) => (
            <span key={item.label} className="inline-flex items-center gap-1.5 tabular-nums">
              <span className="h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: item.color }} />
              <span>{item.label}</span>
            </span>
          ))}
        </div>

        {canOperate && (
          <button
            type="button"
            onClick={() => onScanSelected(selectedIds)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg pp-accent-fill text-xs font-semibold whitespace-nowrap"
          >
            <ScanSearch className="w-3.5 h-3.5" />
            <span>{selectedIds.length > 0 ? `Scan Selected (${selectedIds.length})` : 'Scan Selected'}</span>
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        {/* Site Cluster Tiles */}
        <div className={`${focused ? 'xl:col-span-8' : 'xl:col-span-12'} grid grid-cols-1 md:grid-cols-2 gap-4`}>
          {stats.siteClusters.map((cluster) => (
            <div key={cluster.site} className="rounded-xl border pp-surface p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <h3 className="font-display text-sm font-bold text-[var(--pp-text)]">
                    {cluster.site}
                  </h3>
                  <div className="text-[11px] text-[var(--pp-text-muted)] tabular-nums">
                    {cluster.devices.length} PC{cluster.devices.length === 1 ? '' : 's'} ·{' '}
                    {cluster.healthyCount} healthy
                  </div>
                </div>
                {cluster.attentionCount > 0 && (
                  <span className="text-[11px] font-semibold text-amber-500 tabular-nums">
                    {cluster.attentionCount} attention
                  </span>
                )}
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                {cluster.devices.map((d) => {
                  const meta = getDeviceStateMeta(d.state);
                  const isFocused = focused?.asset.id === d.asset.id;
                  const isChecked = selectedIds.includes(d.asset.id);
                  return (
                    <div
                      key={d.asset.id}
                      onClick={() => setFocused(d)}
                      role="button"
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          setFocused(d);
                        }
                      }}
                      className="relative rounded-lg border p-2.5 cursor-pointer transition-all hover:brightness-110"
                      style={{
                        backgroundColor: meta.bgSoft,
                        borderColor: isFocused ? meta.color : 'var(--pp-border)',
                      }}
                    >
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          toggleId(d.asset.id);
                        }}
                        aria-label={`Select ${d.asset.hostname}`}
                        className="absolute top-1.5 right-1.5 h-4 w-4 rounded border flex items-center justify-center transition-colors"
                        style={{
                          backgroundColor: isChecked ? 'var(--nw-accent)' : 'var(--pp-surface)',
                          borderColor: isChecked ? 'var(--nw-accent)' : 'var(--pp-border-strong)',
                          color: 'var(--nw-accent-fg)',
                        }}
                      >
                        {isChecked && <Check className="w-2.5 h-2.5" />}
                      </button>

                      <div className="text-xs font-semibold text-[var(--pp-text)] truncate pr-5">
                        {d.asset.hostname}
                      </div>
                      <div className="text-[10px] mt-1 font-medium truncate" style={{ color: meta.color }}>
                        {meta.label}
                        {d.openCount > 0 ? ` · ${d.openCount}` : ''}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          ))}
        </div>

        {/* Floating Quick Inspector Card */}
        {focused && (
          <div className="xl:col-span-4 xl:sticky xl:top-16 rounded-xl border border-[var(--nw-accent-border)] pp-surface-glass p-5 space-y-4">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div
                  className="text-[11px] font-semibold"
                  style={{ color: getDeviceStateMeta(focused.state).color }}
                >
                  {getDeviceStateMeta(focused.state).label}
                </div>
                <h3 className="font-display text-lg font-bold text-[var(--pp-text)] truncate">
                  {focused.asset.hostname}
                </h3>
                <div className="text-xs font-mono text-[var(--pp-text-muted)] truncate">
                  {focused.asset.osOrFirmwareVersion}
                </div>
              </div>
              <button
                type="button"
                onClick={() => setFocused(null)}
                aria-label="Close quick inspector"
                className="p-1 rounded-md text-[var(--pp-text-muted)] hover:text-[var(--pp-text)]"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {focused.loginFailed && (
              <div className="rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-xs text-red-950 flex items-start gap-2">
                <KeyRound className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
                <span>{focused.asset.discoveryError || 'Failed login / unreachable.'}</span>
              </div>
            )}

            <div className="grid grid-cols-3 gap-2 text-center">
              <div className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-2">
                <div className="text-[10px] text-[var(--pp-text-muted)]">Open</div>
                <div className="text-sm font-bold tabular-nums text-[var(--pp-text)]">
                  {focused.openCount}
                </div>
              </div>
              <div className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-2">
                <div className="text-[10px] text-[var(--pp-text-muted)]">RAM</div>
                <div className="text-sm font-bold tabular-nums text-[var(--pp-text)]">
                  {focused.ramUsedPct !== null ? `${focused.ramUsedPct}%` : '—'}
                </div>
              </div>
              <div className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-2">
                <div className="text-[10px] text-[var(--pp-text-muted)]">Disk</div>
                <div className="text-sm font-bold tabular-nums text-[var(--pp-text)]">
                  {focused.worstDiskPct !== null ? `${focused.worstDiskPct}%` : '—'}
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {focused.loginFailed ? (
                <button
                  type="button"
                  onClick={() => onNavigate('credentials')}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-red-600 text-white text-xs font-semibold hover:bg-red-700"
                >
                  <KeyRound className="w-3.5 h-3.5" />
                  <span>Fix Login</span>
                </button>
              ) : (
                canOperate && (
                  <button
                    type="button"
                    onClick={() => onScanSelected([focused.asset.id])}
                    className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] text-xs font-semibold text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)]"
                  >
                    <ScanSearch className="w-3.5 h-3.5" />
                    <span>Scan</span>
                  </button>
                )
              )}
              <button
                type="button"
                onClick={() => onSelectAsset(focused.asset)}
                className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg pp-accent-fill text-xs font-semibold"
              >
                <span>Inspect</span>
                <ExternalLink className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Bottom Fleet Completion Meter */}
      <div className="rounded-lg border pp-surface px-4 py-2.5 flex items-center justify-between gap-4 text-xs">
        <div className="flex-1 h-1.5 rounded-full bg-[var(--pp-chart-track)] overflow-hidden">
          <div
            className="h-full rounded-full transition-all"
            style={{ width: `${pctComplete}%`, backgroundColor: 'var(--nw-accent)' }}
          />
        </div>
        <span className="font-mono text-[11px] tabular-nums text-[var(--pp-text-muted)] shrink-0">
          Fleet health: <strong className="text-[var(--pp-text)]">{pctComplete}%</strong>
        </span>
      </div>
    </div>
  );
}
