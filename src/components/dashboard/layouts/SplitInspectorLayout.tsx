import { useMemo, useState } from 'react';
import {
  Cpu,
  ExternalLink,
  HardDrive,
  KeyRound,
  MemoryStick,
  ScanSearch,
  Search,
  ShieldCheck,
} from 'lucide-react';
import type { Asset, UpdateItem } from '../../../../shared/types/index.ts';
import type { NavView } from '../../../types/nav.ts';
import { getDeviceStateMeta, type LiveFleetOverviewStats } from './layoutMetrics.ts';
import { LiveComplianceRing } from './LayoutVisuals.tsx';

export function SplitInspectorLayout({
  stats,
  canOperate,
  onScanSelected,
  onSelectAsset,
  onSelectUpdate,
  onNavigate,
}: {
  stats: LiveFleetOverviewStats;
  canOperate: boolean;
  onScanSelected: (ids: string[]) => void;
  onSelectAsset: (asset: Asset) => void;
  onSelectUpdate: (update: UpdateItem) => void;
  onNavigate: (view: NavView) => void;
}) {
  const [activeId, setActiveId] = useState<string>(stats.devices[0]?.asset.id || '');
  const [query, setQuery] = useState('');
  const [onlyIssues, setOnlyIssues] = useState(false);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [tab, setTab] = useState<'updates' | 'hardware' | 'activity'>('updates');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return stats.devices.filter((d) => {
      if (onlyIssues && d.state === 'healthy') return false;
      if (!q) return true;
      return (
        d.asset.hostname.toLowerCase().includes(q) ||
        d.asset.site.toLowerCase().includes(q) ||
        d.asset.ipAddresses.some((ip) => ip.includes(q))
      );
    });
  }, [stats.devices, query, onlyIssues]);

  const active =
    stats.devices.find((d) => d.asset.id === activeId) ?? filtered[0] ?? stats.devices[0] ?? null;

  const toggleId = (id: string) =>
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));

  const activeMeta = active ? getDeviceStateMeta(active.state) : null;
  const deviceScore = active
    ? active.compliancePct !== null
      ? Math.round(active.compliancePct)
      : active.state === 'healthy'
        ? 100
        : active.state === 'reboot'
          ? 85
          : active.state === 'login-failed'
            ? 35
            : Math.max(40, 100 - active.openCount * 15)
    : 0;

  if (stats.devices.length === 0) {
    return (
      <div className="rounded-xl border pp-surface p-10 text-center space-y-3">
        <div className="font-display text-base font-semibold text-[var(--pp-text)]">
          Device Inbox is empty
        </div>
        <p className="text-xs text-[var(--pp-text-muted)]">
          Discover or add endpoints to inspect updates, hardware, and login health side by side.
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
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
      {/* Left Queue */}
      <div className="lg:col-span-4 rounded-xl border pp-surface overflow-hidden">
        <div className="p-3 border-b border-[var(--pp-border)] space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="font-display text-xs font-bold text-[var(--pp-text)]">
              Device Inbox
            </span>
            {canOperate && (
              <button
                type="button"
                onClick={() => onScanSelected(selectedIds)}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md pp-accent-fill text-[11px] font-semibold whitespace-nowrap"
              >
                <ScanSearch className="w-3 h-3" />
                <span>{selectedIds.length > 0 ? `Scan (${selectedIds.length})` : 'Scan'}</span>
              </button>
            )}
          </div>
          <div className="relative">
            <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--pp-text-muted)]" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter devices…"
              className="w-full pl-8 pr-3 py-1.5 rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface-muted)] text-xs text-[var(--pp-text)] focus:outline-none"
            />
          </div>
          <div className="flex items-center gap-1 text-[11px]">
            <button
              type="button"
              onClick={() => setOnlyIssues(false)}
              className={`px-2.5 py-1 rounded-md font-semibold transition-colors ${
                !onlyIssues
                  ? 'bg-[var(--nw-accent-soft)] text-[var(--nw-accent-text)]'
                  : 'text-[var(--pp-text-muted)] hover:text-[var(--pp-text)]'
              }`}
            >
              All ({stats.devices.length})
            </button>
            <button
              type="button"
              onClick={() => setOnlyIssues(true)}
              className={`px-2.5 py-1 rounded-md font-semibold transition-colors ${
                onlyIssues
                  ? 'bg-[var(--nw-accent-soft)] text-[var(--nw-accent-text)]'
                  : 'text-[var(--pp-text-muted)] hover:text-[var(--pp-text)]'
              }`}
            >
              Issues ({stats.devices.filter((d) => d.state !== 'healthy').length})
            </button>
          </div>
        </div>

        <div className="max-h-[540px] overflow-y-auto divide-y divide-[var(--pp-border-subtle)]">
          {filtered.map((d) => {
            const isActive = active?.asset.id === d.asset.id;
            const isChecked = selectedIds.includes(d.asset.id);
            const meta = getDeviceStateMeta(d.state);
            return (
              <div
                key={d.asset.id}
                onClick={() => setActiveId(d.asset.id)}
                className={`px-3.5 py-3 flex items-start gap-2.5 cursor-pointer transition-colors ${
                  isActive ? 'bg-[var(--nw-accent-soft)]' : 'hover:bg-[var(--pp-surface-hover)]'
                }`}
              >
                <input
                  type="checkbox"
                  checked={isChecked}
                  onClick={(e) => e.stopPropagation()}
                  onChange={() => toggleId(d.asset.id)}
                  aria-label={`Select ${d.asset.hostname}`}
                  className="mt-0.5 rounded cursor-pointer"
                />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-xs text-[var(--pp-text)] truncate">
                      {d.asset.hostname}
                    </span>
                    <span
                      className="h-2 w-2 rounded-full shrink-0"
                      style={{ backgroundColor: meta.color }}
                    />
                  </div>
                  <div className="text-[11px] text-[var(--pp-text-muted)] truncate mt-0.5">
                    {d.asset.ipAddresses[0] || d.asset.assetType} · {d.asset.site || 'Default'}
                  </div>
                  <div className="flex items-center justify-between mt-1.5 text-[10px]">
                    <span style={{ color: meta.color }} className="font-medium">
                      {meta.label}
                    </span>
                    <span className="tabular-nums text-[var(--pp-text-muted)]">
                      {d.openCount > 0 ? `${d.openCount} open` : d.lastScanLabel}
                    </span>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Right Live Inspector */}
      {active && activeMeta && (
        <div className="lg:col-span-8 rounded-xl border pp-surface overflow-hidden">
          <div className="p-5 border-b border-[var(--pp-border)] flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="flex items-center gap-4 min-w-0">
              <LiveComplianceRing value={deviceScore} size={74} stroke={7} />
              <div className="min-w-0">
                <div className="text-[11px] font-semibold" style={{ color: activeMeta.color }}>
                  {activeMeta.label}
                </div>
                <h3 className="font-display text-xl font-bold text-[var(--pp-text)] truncate">
                  {active.asset.hostname}
                </h3>
                <div className="text-xs font-mono tabular-nums text-[var(--pp-text-muted)] truncate">
                  {active.asset.osOrFirmwareVersion} · {active.asset.ipAddresses[0] || 'No IP'} ·{' '}
                  {active.asset.site || 'Default'}
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              {canOperate && (
                <button
                  type="button"
                  onClick={() => onScanSelected([active.asset.id])}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface-muted)] text-xs font-semibold text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)]"
                >
                  <ScanSearch className="w-3.5 h-3.5" />
                  <span>Scan Device</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => onSelectAsset(active.asset)}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg pp-accent-fill text-xs font-semibold"
              >
                <span>Open Full Drawer</span>
                <ExternalLink className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          {active.loginFailed && (
            <div className="mx-5 mt-4 rounded-xl border border-red-300 bg-red-50 px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs text-red-950">
              <div className="flex items-start gap-2">
                <KeyRound className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold">Login / Reachability Issue</div>
                  <div className="text-[11px] opacity-90 mt-0.5">
                    {active.asset.discoveryError || 'Failed login / host unreachable with assigned credential.'}
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('credentials')}
                className="px-3 py-1.5 rounded-lg bg-red-600 text-white text-xs font-semibold hover:bg-red-700 shrink-0"
              >
                Manage Credentials
              </button>
            </div>
          )}

          <div className="px-5 pt-3 border-b border-[var(--pp-border)] flex items-center gap-5">
            {(
              [
                ['updates', `Updates (${active.openUpdates.length || active.pendingUpdatesCount})`],
                ['hardware', 'Hardware'],
                ['activity', 'Activity'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setTab(id)}
                className={`pb-2.5 text-xs font-semibold border-b-2 transition-colors whitespace-nowrap ${
                  tab === id
                    ? 'border-[var(--nw-accent)] text-[var(--pp-text)]'
                    : 'border-transparent text-[var(--pp-text-muted)] hover:text-[var(--pp-text)]'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="p-5">
            {tab === 'updates' && (
              <div className="space-y-2.5">
                {active.openUpdates.length > 0 ? (
                  active.openUpdates.map((o) => (
                    <button
                      key={o.update.id}
                      type="button"
                      onClick={() => onSelectUpdate(o.update)}
                      className="w-full rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface-muted)] px-4 py-3 flex items-center justify-between gap-3 text-left hover:border-[var(--nw-accent-border)] transition-colors"
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs font-bold text-[var(--pp-text)]">
                            {o.update.externalId}
                          </span>
                          <span className="text-[11px] text-[var(--pp-text-muted)]">
                            · {o.phase} · {o.update.severity}
                          </span>
                        </div>
                        <div className="text-xs text-[var(--pp-text-secondary)] truncate mt-0.5">
                          {o.update.title}
                        </div>
                      </div>
                      <span className="text-[11px] font-medium text-[var(--pp-text-muted)] shrink-0">
                        {o.status}
                      </span>
                    </button>
                  ))
                ) : active.asset.pendingUpdates && active.asset.pendingUpdates.length > 0 ? (
                  active.asset.pendingUpdates.slice(0, 8).map((p) => (
                    <div
                      key={p.id}
                      className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface-muted)] px-4 py-3 flex items-center justify-between gap-3"
                    >
                      <div className="min-w-0">
                        <div className="font-semibold text-xs text-[var(--pp-text)] truncate">
                          {p.kbId ? `${p.kbId} · ` : ''}
                          {p.title}
                        </div>
                        <div className="text-[11px] text-[var(--pp-text-muted)]">
                          {p.category} · {p.source}
                        </div>
                      </div>
                      <span className="text-[11px] font-mono text-[var(--pp-text-muted)] shrink-0">
                        {p.severity || 'Pending'}
                      </span>
                    </div>
                  ))
                ) : (
                  <div className="py-8 text-center text-xs text-emerald-500 flex items-center justify-center gap-2">
                    <ShieldCheck className="w-4 h-4" />
                    <span>No pending updates recorded for this endpoint.</span>
                  </div>
                )}
              </div>
            )}

            {tab === 'hardware' && (
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface-muted)] p-4 space-y-2">
                  <div className="flex items-center justify-between text-xs text-[var(--pp-text-muted)]">
                    <span>Processor</span>
                    <Cpu className="w-4 h-4" style={{ color: 'var(--nw-accent-text)' }} />
                  </div>
                  <div className="text-sm font-bold text-[var(--pp-text)] truncate">
                    {active.asset.hardware?.cpuCores
                      ? `${active.asset.hardware.cpuCores} Cores`
                      : 'Unscanned'}
                  </div>
                  <div className="text-[11px] text-[var(--pp-text-muted)] truncate">
                    {active.asset.hardware?.cpuModel || 'Run a targeted scan to collect CPU details'}
                  </div>
                </div>

                <div className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface-muted)] p-4 space-y-2">
                  <div className="flex items-center justify-between text-xs text-[var(--pp-text-muted)]">
                    <span>Memory</span>
                    <MemoryStick className="w-4 h-4 text-indigo-500" />
                  </div>
                  <div className="text-sm font-bold tabular-nums text-[var(--pp-text)]">
                    {active.asset.hardware?.ramTotalGb
                      ? `${active.asset.hardware.ramTotalGb.toFixed(1)} GB`
                      : 'Unscanned'}
                  </div>
                  {active.ramUsedPct !== null && (
                    <div className="h-1.5 rounded-full bg-[var(--pp-chart-track)] overflow-hidden">
                      <div
                        className="h-full rounded-full bg-indigo-500"
                        style={{ width: `${active.ramUsedPct}%` }}
                      />
                    </div>
                  )}
                </div>

                <div className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface-muted)] p-4 space-y-2">
                  <div className="flex items-center justify-between text-xs text-[var(--pp-text-muted)]">
                    <span>System Disk</span>
                    <HardDrive
                      className={`w-4 h-4 ${
                        (active.worstDiskPct ?? 0) >= 85 ? 'text-amber-500' : 'text-emerald-500'
                      }`}
                    />
                  </div>
                  <div className="text-sm font-bold tabular-nums text-[var(--pp-text)]">
                    {active.worstDiskPct !== null ? `${active.worstDiskPct}% used` : 'Unscanned'}
                  </div>
                  {active.worstDiskPct !== null && (
                    <div className="h-1.5 rounded-full bg-[var(--pp-chart-track)] overflow-hidden">
                      <div
                        className={`h-full rounded-full ${
                          active.worstDiskPct >= 85 ? 'bg-amber-500' : 'bg-emerald-500'
                        }`}
                        style={{ width: `${active.worstDiskPct}%` }}
                      />
                    </div>
                  )}
                </div>
              </div>
            )}

            {tab === 'activity' && (
              <div className="space-y-2 text-xs">
                {[
                  { label: 'Last inventory scan', value: active.asset.lastScanAt ? new Date(active.asset.lastScanAt).toLocaleString() : 'Never scanned' },
                  { label: 'Last check-in', value: active.asset.lastCheckInAt ? new Date(active.asset.lastCheckInAt).toLocaleString() : 'No check-in yet' },
                  { label: 'Last update installed', value: active.asset.lastSuccessfulUpdateAt ? new Date(active.asset.lastSuccessfulUpdateAt).toLocaleString() : 'None recorded' },
                  { label: 'Connection method', value: active.asset.connectionMethod },
                ].map((row) => (
                  <div
                    key={row.label}
                    className="py-2 border-b border-[var(--pp-border-subtle)] last:border-0 flex items-center justify-between gap-3"
                  >
                    <span className="text-[var(--pp-text-muted)]">{row.label}</span>
                    <span className="font-mono text-[11px] text-[var(--pp-text)]">{row.value}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
