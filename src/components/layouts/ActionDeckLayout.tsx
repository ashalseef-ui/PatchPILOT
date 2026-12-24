import { useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  KeyRound,
  PackageCheck,
  RotateCw,
  ScanSearch,
  ShieldCheck,
} from 'lucide-react';
import type { Asset, Deployment } from '../../../shared/types.ts';
import type { NavView } from '../dashboard/DashboardView.tsx';
import { getDeviceStateMeta, type LiveFleetOverviewStats } from './layoutMetrics.ts';
import { LiveBarSparkline, LiveComplianceRing } from './LayoutVisuals.tsx';

export function ActionDeckLayout({
  stats,
  trendPoints,
  canOperate,
  onScanSelected,
  onRetryFailedDeployment,
  onSelectAsset,
  onNavigate,
}: {
  stats: LiveFleetOverviewStats;
  trendPoints: Array<{ label: string; value: number }>;
  canOperate: boolean;
  onScanSelected: (ids: string[]) => void;
  onRetryFailedDeployment?: (dep: Deployment) => void;
  onSelectAsset: (asset: Asset) => void;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
}) {
  const [expandedCard, setExpandedCard] = useState<'logins' | 'updates' | 'reboots' | null>(null);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);

  const loginHosts = stats.devices.filter((d) => d.state === 'login-failed');
  const readyHosts = stats.devices.filter((d) => d.state === 'ready');
  const rebootHosts = stats.devices.filter((d) => d.state === 'reboot');
  const firstFailedDep = stats.failedDeployments[0] ?? null;

  const toggleId = (id: string) =>
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));

  const cards = [
    {
      id: 'logins' as const,
      step: 'Step 01',
      title: 'Fix Failed Logins',
      count: loginHosts.length,
      color: '#ef4444',
      soft: 'rgba(239, 68, 68, 0.12)',
      Icon: KeyRound,
      summary:
        loginHosts.length > 0
          ? `${loginHosts.slice(0, 3).map((h) => h.asset.hostname).join(', ')} couldn’t connect with saved credentials.`
          : 'Every endpoint has working access.',
      cta: 'Open Credentials',
      onAction: () => onNavigate('credentials'),
      hosts: loginHosts,
    },
    {
      id: 'updates' as const,
      step: 'Step 02',
      title: 'Install Missing Updates',
      count: readyHosts.length,
      color: 'var(--nw-accent)',
      soft: 'var(--nw-accent-soft)',
      Icon: PackageCheck,
      summary:
        readyHosts.length > 0
          ? 'Follow safe order: Firmware → Drivers → OS KBs → Apps.'
          : 'No devices waiting for updates.',
      cta: 'Open Install Sequence',
      onAction: () => onNavigate('updates'),
      hosts: readyHosts,
    },
    {
      id: 'reboots' as const,
      step: 'Step 03',
      title: 'Restart & Retry',
      count: rebootHosts.length + stats.failedDeployments.length,
      color: '#f59e0b',
      soft: 'rgba(245, 158, 11, 0.12)',
      Icon: RotateCw,
      summary:
        firstFailedDep
          ? `Rollout "${firstFailedDep.name}" can retry failed targets only.`
          : rebootHosts.length > 0
            ? `${rebootHosts.slice(0, 3).map((h) => h.asset.hostname).join(', ')} need a restart.`
            : 'No pending restarts or failed rollouts.',
      cta: firstFailedDep && onRetryFailedDeployment ? 'Retry Failed Only' : 'Open Deployments',
      onAction: () =>
        firstFailedDep && onRetryFailedDeployment
          ? onRetryFailedDeployment(firstFailedDep)
          : onNavigate('deployments'),
      hosts: rebootHosts,
    },
  ];

  return (
    <div className="max-w-5xl mx-auto space-y-5 pb-6">
      {/* Welcoming Hero Score Card */}
      <div className="rounded-2xl border pp-surface p-6 sm:p-7 flex flex-col sm:flex-row items-center justify-between gap-6">
        <div className="space-y-3 text-center sm:text-left max-w-md">
          <div className="text-xs font-semibold" style={{ color: 'var(--nw-accent-text)' }}>
            Guided Action Deck · {stats.totalAssets} endpoint{stats.totalAssets === 1 ? '' : 's'}
          </div>
          <h2 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-[var(--pp-text)]">
            {stats.compliancePct >= 98 && stats.failedLoginCount === 0
              ? 'Your fleet looks healthy.'
              : '3 simple steps to get up to date.'}
          </h2>
          <LiveBarSparkline points={trendPoints} />
        </div>
        <LiveComplianceRing value={stats.compliancePct} size={136} stroke={12} label="Fleet Score" />
      </div>

      {/* 3 Tactile Priority Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {cards.map((card) => {
          const done = card.count === 0;
          const expanded = expandedCard === card.id;
          return (
            <div
              key={card.id}
              onClick={() => setExpandedCard(expanded ? null : card.id)}
              className="rounded-2xl border pp-surface p-5 flex flex-col justify-between gap-5 cursor-pointer transition-all hover:border-[var(--pp-border-strong)]"
            >
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-semibold text-[var(--pp-text-muted)]">
                    {card.step}
                  </span>
                  <span
                    className="h-9 w-9 rounded-xl flex items-center justify-center"
                    style={{ backgroundColor: done ? 'rgba(16,185,129,0.14)' : card.soft }}
                  >
                    {done ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                    ) : (
                      <card.Icon className="w-4 h-4" style={{ color: card.color }} />
                    )}
                  </span>
                </div>
                <div>
                  <div className="flex items-baseline gap-2">
                    <h3 className="font-display text-base font-bold text-[var(--pp-text)]">
                      {card.title}
                    </h3>
                    <span
                      className="font-display text-lg font-bold tabular-nums"
                      style={{ color: done ? '#10b981' : card.color }}
                    >
                      {card.count}
                    </span>
                  </div>
                  <p className="text-xs mt-1 leading-relaxed text-[var(--pp-text-muted)]">
                    {card.summary}
                  </p>
                </div>

                {expanded && card.hosts.length > 0 && (
                  <div className="pt-2 border-t border-[var(--pp-border-subtle)] space-y-1.5">
                    {card.hosts.slice(0, 5).map((h) => (
                      <button
                        key={h.asset.id}
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectAsset(h.asset);
                        }}
                        className="w-full flex items-center justify-between text-[11px] hover:underline"
                      >
                        <span className="font-medium text-[var(--pp-text)] truncate">
                          {h.asset.hostname}
                        </span>
                        <span className="text-[var(--pp-text-muted)] tabular-nums shrink-0">
                          {h.openCount > 0 ? `${h.openCount} open` : 'Reboot'}
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </div>

              {done ? (
                <div className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-500">
                  <ShieldCheck className="w-4 h-4" />
                  <span>All clear</span>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    card.onAction();
                  }}
                  className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl text-xs font-semibold text-white transition-all hover:brightness-110"
                  style={{ backgroundColor: card.color }}
                >
                  <span>{card.cta}</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          );
        })}
      </div>

      {/* Selected-Only Quick Device Picker */}
      <div className="rounded-xl border pp-surface p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="text-xs font-semibold text-[var(--pp-text)]">
              Quick device picker (selected-only scans)
            </div>
            <div className="text-[11px] text-[var(--pp-text-muted)]">
              Pick one or more devices to scan — unselected PCs are never touched.
            </div>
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

        {stats.devices.length === 0 ? (
          <div className="text-xs text-[var(--pp-text-muted)]">
            No endpoints yet — visit Endpoints to discover devices.
          </div>
        ) : (
          <div className="flex flex-wrap gap-2">
            {stats.devices.slice(0, 18).map((d) => {
              const checked = selectedIds.includes(d.asset.id);
              const meta = getDeviceStateMeta(d.state);
              return (
                <button
                  key={d.asset.id}
                  type="button"
                  onClick={() => toggleId(d.asset.id)}
                  className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border text-xs font-medium transition-colors ${
                    checked
                      ? 'border-[var(--nw-accent)] bg-[var(--nw-accent-soft)] text-[var(--pp-text)]'
                      : 'border-[var(--pp-border)] bg-[var(--pp-surface-muted)] text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)]'
                  }`}
                >
                  <span
                    className="h-2 w-2 rounded-full shrink-0"
                    style={{ backgroundColor: meta.color }}
                  />
                  <span>{d.asset.hostname}</span>
                </button>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
