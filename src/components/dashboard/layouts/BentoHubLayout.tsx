import { useMemo, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  ExternalLink,
  ScanSearch,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import type { Asset, UpdateItem } from '../../../../shared/types/index.ts';
import type { NavView } from '../../../types/nav.ts';
import {
  getDeviceStateMeta,
  type DeviceVisualState,
  type LiveFleetOverviewStats,
} from './layoutMetrics.ts';
import { LiveComplianceRing, LiveHealthSegmentBar, LiveTrendAreaChart } from './LayoutVisuals.tsx';

type FilterKey = 'all' | DeviceVisualState;

export function BentoHubLayout({
  stats,
  trendPoints,
  canOperate,
  onScanSelected,
  onSelectAsset,
  onSelectUpdate,
  onNavigate,
}: {
  stats: LiveFleetOverviewStats;
  trendPoints: Array<{ label: string; value: number; meta?: string }>;
  canOperate: boolean;
  onScanSelected: (ids: string[]) => void;
  onSelectAsset: (asset: Asset) => void;
  onSelectUpdate: (update: UpdateItem) => void;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
}) {
  const [filter, setFilter] = useState<FilterKey>('all');
  const [query, setQuery] = useState('');
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [expandedId, setExpandedId] = useState<string | null>(stats.devices[0]?.asset.id ?? null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return stats.devices.filter((d) => {
      if (filter !== 'all' && d.state !== filter) return false;
      if (!q) return true;
      return (
        d.asset.hostname.toLowerCase().includes(q) ||
        d.asset.osOrFirmwareVersion.toLowerCase().includes(q) ||
        d.asset.site.toLowerCase().includes(q) ||
        d.asset.ipAddresses.some((ip) => ip.includes(q))
      );
    });
  }, [stats.devices, filter, query]);

  const toggleId = (id: string) =>
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));

  const allSelected =
    filtered.length > 0 && filtered.every((d) => selectedIds.includes(d.asset.id));

  return (
    <div className="space-y-4 pb-16">
      {/* Asymmetric Bento Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-5 rounded-xl border pp-surface p-5 flex flex-col justify-between gap-4">
          <div className="flex items-center gap-5">
            <LiveComplianceRing value={stats.compliancePct} size={114} stroke={11} label="Compliant" />
            <div className="min-w-0 space-y-1.5">
              {stats.trendDelta !== null && (
                <div
                  className={`text-xs font-semibold tabular-nums ${
                    stats.trendDelta >= 0 ? 'text-emerald-500' : 'text-red-500'
                  }`}
                >
                  {stats.trendDelta >= 0 ? '+' : ''}
                  {stats.trendDelta}% vs 7 days ago
                </div>
              )}
              <div className="font-display text-lg font-bold leading-snug text-[var(--pp-text)]">
                {stats.totalAssets === 0
                  ? 'No endpoints added yet'
                  : stats.failedLoginCount > 0
                    ? `${stats.failedLoginCount} login issue${stats.failedLoginCount === 1 ? '' : 's'} need attention`
                    : stats.readyCount > 0
                      ? `${stats.readyCount} device${stats.readyCount === 1 ? '' : 's'} ready to patch`
                      : 'All tracked devices up to date'}
              </div>
              <p className="text-xs text-[var(--pp-text-muted)]">
                {stats.totalAssets} endpoint{stats.totalAssets === 1 ? '' : 's'} across{' '}
                {stats.siteClusters.length || 1} site{stats.siteClusters.length === 1 ? '' : 's'}.
              </p>
            </div>
          </div>
          <LiveHealthSegmentBar
            healthy={stats.healthyCount}
            ready={stats.readyCount}
            reboot={stats.rebootCount}
            failed={stats.failedLoginCount}
          />
        </div>

        <div className="lg:col-span-4 rounded-xl border pp-surface p-5 flex flex-col justify-center">
          <LiveTrendAreaChart points={trendPoints} />
        </div>

        <div className="lg:col-span-3 grid grid-cols-3 lg:grid-cols-1 gap-2.5">
          {[
            { key: 'login-failed' as FilterKey, label: 'Login failed', count: stats.failedLoginCount, color: '#ef4444', hint: 'Fix credentials' },
            { key: 'ready' as FilterKey, label: 'Ready to patch', count: stats.readyCount, color: 'var(--nw-accent)', hint: 'Updates waiting' },
            { key: 'reboot' as FilterKey, label: 'Reboot pending', count: stats.rebootCount, color: '#f59e0b', hint: 'Restart to finish' },
          ].map((tile) => {
            const active = filter === tile.key;
            return (
              <button
                key={tile.key}
                type="button"
                onClick={() => setFilter(active ? 'all' : tile.key)}
                className={`rounded-xl border px-3.5 py-2.5 text-left flex items-center justify-between gap-2 transition-all ${
                  active
                    ? 'border-[var(--nw-accent)] bg-[var(--nw-accent-soft)]'
                    : 'pp-surface hover:bg-[var(--pp-surface-hover)]'
                }`}
              >
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-[var(--pp-text)] truncate">{tile.label}</div>
                  <div className="text-[10px] text-[var(--pp-text-muted)] truncate">{tile.hint}</div>
                </div>
                <span
                  className="font-display text-xl font-bold tabular-nums shrink-0"
                  style={{ color: tile.count > 0 ? tile.color : 'var(--pp-text-muted)' }}
                >
                  {tile.count}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Unified Interactive Table */}
      <div className="rounded-xl border pp-surface overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--pp-border)] flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-[var(--pp-surface-muted)] border border-[var(--pp-border-subtle)]">
            {(
              [
                ['all', `All (${stats.totalAssets})`],
                ['login-failed', `Failed (${stats.failedLoginCount})`],
                ['ready', `Ready (${stats.readyCount})`],
                ['reboot', `Reboot (${stats.rebootCount})`],
                ['healthy', `Up to date (${stats.healthyCount})`],
              ] as Array<[FilterKey, string]>
            ).map(([k, label]) => {
              const active = filter === k;
              return (
                <button
                  key={k}
                  type="button"
                  onClick={() => setFilter(k)}
                  className={`px-2.5 py-1 rounded-md text-[11px] font-semibold whitespace-nowrap transition-colors ${
                    active
                      ? 'bg-[var(--pp-surface-elevated)] text-[var(--pp-text)] shadow-sm'
                      : 'text-[var(--pp-text-muted)] hover:text-[var(--pp-text)]'
                  }`}
                >
                  {label}
                </button>
              );
            })}
          </div>

          <div className="flex items-center gap-2">
            <div className="relative flex-1 md:w-60">
              <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--pp-text-muted)]" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search device, OS, site, IP…"
                className="w-full pl-8 pr-3 py-1.5 rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface-muted)] text-xs text-[var(--pp-text)] placeholder:text-[var(--pp-text-subtle)] focus:outline-none"
              />
            </div>
            {canOperate && (
              <button
                type="button"
                onClick={() => onScanSelected(selectedIds)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg pp-accent-fill text-xs font-semibold whitespace-nowrap shrink-0 transition-opacity"
              >
                <ScanSearch className="w-3.5 h-3.5" />
                <span>{selectedIds.length > 0 ? `Scan (${selectedIds.length})` : 'Scan Selected'}</span>
              </button>
            )}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-[var(--pp-border)] text-left text-[11px] font-medium text-[var(--pp-text-muted)]">
                <th className="py-2.5 pl-4 pr-2 w-9">
                  <input
                    type="checkbox"
                    checked={allSelected}
                    onChange={() =>
                      setSelectedIds(allSelected ? [] : filtered.map((d) => d.asset.id))
                    }
                    aria-label="Select all visible devices"
                    className="rounded cursor-pointer"
                  />
                </th>
                <th className="py-2.5 px-3">Device</th>
                <th className="py-2.5 px-3 hidden md:table-cell">OS / Firmware</th>
                <th className="py-2.5 px-3">Pending</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 pl-3 pr-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--pp-border-subtle)]">
              {filtered.map((d) => {
                const isSelected = selectedIds.includes(d.asset.id);
                const isExpanded = expandedId === d.asset.id;
                const meta = getDeviceStateMeta(d.state);
                return (
                  <BentoRow
                    key={d.asset.id}
                    summary={d}
                    isSelected={isSelected}
                    isExpanded={isExpanded}
                    meta={meta}
                    onToggleSelect={() => toggleId(d.asset.id)}
                    onToggleExpand={() => setExpandedId(isExpanded ? null : d.asset.id)}
                    onSelectAsset={onSelectAsset}
                    onSelectUpdate={onSelectUpdate}
                    onNavigate={onNavigate}
                  />
                );
              })}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-10 text-center text-xs text-[var(--pp-text-muted)] space-y-2">
                    <div>
                      {stats.totalAssets === 0
                        ? 'No endpoints registered yet.'
                        : 'No endpoints match this filter.'}
                    </div>
                    {stats.totalAssets === 0 && (
                      <button
                        type="button"
                        onClick={() => onNavigate('domain-scan')}
                        className="px-3 py-1.5 rounded-md pp-accent-fill text-xs font-semibold"
                      >
                        Discover Endpoints
                      </button>
                    )}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Floating Batch Selection Dock */}
      {canOperate && selectedIds.length > 0 && (
        <div className="fixed bottom-5 left-1/2 -translate-x-1/2 z-40 rounded-xl border border-[var(--nw-accent-border)] pp-surface-glass px-4 py-2.5 flex items-center gap-3 no-print">
          <span className="text-xs font-semibold tabular-nums text-[var(--pp-text)] whitespace-nowrap">
            {selectedIds.length} selected
          </span>
          <span className="h-4 w-px bg-[var(--pp-border)]" />
          <button
            type="button"
            onClick={() => onScanSelected(selectedIds)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg pp-accent-fill text-xs font-semibold whitespace-nowrap"
          >
            <ScanSearch className="w-3.5 h-3.5" />
            <span>Scan Selected</span>
          </button>
          <button
            type="button"
            onClick={() => setSelectedIds([])}
            aria-label="Clear selection"
            className="p-1 rounded-md text-[var(--pp-text-muted)] hover:text-[var(--pp-text)]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}
    </div>
  );
}

function BentoRow({
  summary: d,
  isSelected,
  isExpanded,
  meta,
  onToggleSelect,
  onToggleExpand,
  onSelectAsset,
  onSelectUpdate,
  onNavigate,
}: {
  summary: LiveFleetOverviewStats['devices'][number];
  isSelected: boolean;
  isExpanded: boolean;
  meta: ReturnType<typeof getDeviceStateMeta>;
  onToggleSelect: () => void;
  onToggleExpand: () => void;
  onSelectAsset: (asset: Asset) => void;
  onSelectUpdate: (update: UpdateItem) => void;
  onNavigate: (view: NavView) => void;
}) {
  return (
    <>
      <tr
        className={`transition-colors ${
          isSelected
            ? 'bg-[var(--nw-accent-soft)]'
            : isExpanded
              ? 'bg-[var(--pp-surface-muted)]'
              : 'hover:bg-[var(--pp-surface-hover)]'
        }`}
      >
        <td className="py-2.5 pl-4 pr-2">
          <input
            type="checkbox"
            checked={isSelected}
            onChange={onToggleSelect}
            aria-label={`Select ${d.asset.hostname}`}
            className="rounded cursor-pointer"
          />
        </td>
        <td className="py-2.5 px-3">
          <button
            type="button"
            onClick={onToggleExpand}
            className="flex items-center gap-2 text-left group"
          >
            <span className="text-[var(--pp-text-muted)]">
              {isExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
            </span>
            <div>
              <div className="font-semibold text-[var(--pp-text)] group-hover:underline">
                {d.asset.hostname}
              </div>
              <div className="text-[11px] font-mono tabular-nums text-[var(--pp-text-muted)]">
                {d.asset.ipAddresses[0] || d.asset.assetType} · {d.asset.site || 'Default'}
              </div>
            </div>
          </button>
        </td>
        <td className="py-2.5 px-3 hidden md:table-cell text-[var(--pp-text-secondary)]">
          {d.asset.osOrFirmwareVersion || 'Unknown'}
        </td>
        <td className="py-2.5 px-3 tabular-nums font-medium text-[var(--pp-text)]">
          {d.openCount > 0 ? `${d.openCount} open` : '—'}
        </td>
        <td className="py-2.5 px-3">
          <span
            className="inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap"
            style={{ color: meta.color }}
          >
            <span className="h-2 w-2 rounded-full shrink-0" style={{ backgroundColor: meta.color }} />
            {meta.label}
          </span>
        </td>
        <td className="py-2.5 pl-3 pr-4 text-right whitespace-nowrap">
          <button
            type="button"
            onClick={() => onSelectAsset(d.asset)}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[11px] font-medium text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)]"
          >
            <span>Inspect</span>
            <ExternalLink className="w-3 h-3" />
          </button>
        </td>
      </tr>

      {isExpanded && (
        <tr className="bg-[var(--pp-surface-muted)]">
          <td colSpan={6} className="px-6 py-3">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="space-y-2 flex-1 min-w-0">
                {d.loginFailed && (
                  <div className="text-xs text-red-500 flex flex-wrap items-center gap-2">
                    <span>{d.asset.discoveryError || 'Failed login / host unreachable.'}</span>
                    <button
                      type="button"
                      onClick={() => onNavigate('credentials')}
                      className="font-semibold underline"
                    >
                      Open Credentials
                    </button>
                  </div>
                )}
                {d.openUpdates.length > 0 ? (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                    {d.openUpdates.slice(0, 4).map((o) => (
                      <button
                        key={o.update.id}
                        type="button"
                        onClick={() => onSelectUpdate(o.update)}
                        className="flex items-center justify-between gap-2 rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] px-3 py-2 text-left text-[11px] hover:border-[var(--nw-accent-border)] transition-colors"
                      >
                        <div className="min-w-0">
                          <div className="font-semibold text-[var(--pp-text)] truncate">
                            {o.update.externalId} · {o.phase}
                          </div>
                          <div className="text-[var(--pp-text-muted)] truncate">{o.update.title}</div>
                        </div>
                        <span className="font-mono text-[10px] shrink-0 text-[var(--pp-text-muted)]">
                          {o.update.severity}
                        </span>
                      </button>
                    ))}
                  </div>
                ) : (
                  <div className="inline-flex items-center gap-1.5 text-xs text-emerald-500">
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>No tracked advisories waiting on this endpoint.</span>
                  </div>
                )}
              </div>
              <div className="flex sm:flex-col items-end gap-2 text-[11px] tabular-nums text-[var(--pp-text-muted)] shrink-0">
                <div>Last check <strong className="text-[var(--pp-text)]">{d.lastScanLabel}</strong></div>
                {d.ramUsedPct !== null && (
                  <div>RAM <strong className="text-[var(--pp-text)]">{d.ramUsedPct}%</strong></div>
                )}
                {d.worstDiskPct !== null && (
                  <div>Disk <strong className={d.worstDiskPct >= 85 ? 'text-amber-500' : 'text-[var(--pp-text)]'}>{d.worstDiskPct}%</strong></div>
                )}
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}
