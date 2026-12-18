import {
  AlertOctagon,
  AlertTriangle,
  ArrowRight,
  CalendarClock,
  CheckSquare,
  DownloadCloud,
  HardDrive,
  ShieldAlert,
  WifiOff,
} from 'lucide-react';
import React, { useState } from 'react';
import type { Asset, Deployment, UpdateItem } from '../../shared/types.ts';
import type { WorkspacePayload } from '../api.ts';
import { formatShortDate, StatusBadge } from './StatusBadge.tsx';

export type NavView =
  | 'dashboard'
  | 'assets'
  | 'updates'
  | 'compliance'
  | 'deployments'
  | 'approvals'
  | 'maintenance'
  | 'reports'
  | 'audit'
  | 'connectors'
  | 'settings';

export function DashboardView({
  workspace,
  canOperate,
  onNavigate,
  onDiscoverLocal,
  onSyncFeeds,
  onSelectAsset,
  onSelectUpdate,
  onSelectDeployment,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
  onDiscoverLocal: () => Promise<void>;
  onSyncFeeds: () => Promise<void>;
  onSelectAsset: (asset: Asset) => void;
  onSelectUpdate: (update: UpdateItem) => void;
  onSelectDeployment: (dep: Deployment) => void;
}) {
  const { summary } = workspace;
  const [busyAction, setBusyAction] = useState<'local' | 'feeds' | null>(null);

  const eolAssets = workspace.assets.filter(
    (a) => a.supportStatus === 'End of Life' || a.supportStatus === 'End of Support Soon'
  );
  const unreachableOrStaleAssets = workspace.assets.filter(
    (a) => a.connectorHealth === 'Unreachable' || a.connectorHealth === 'Stale'
  );

  // Compliance trend SVG geometry
  const trend = summary.trend30Days;
  const width = 620;
  const height = 160;
  const padX = 28;
  const padY = 18;
  const points = trend.map((pt, i) => {
    const x =
      trend.length === 1
        ? width / 2
        : padX + (i / Math.max(1, trend.length - 1)) * (width - padX * 2);
    const y = padY + (1 - pt.compliancePercent / 100) * (height - padY * 2);
    return { x, y, pt };
  });
  const polylinePoints = points.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ');
  const areaPoints =
    points.length > 1
      ? `${points[0].x.toFixed(1)},${height - padY} ${polylinePoints} ${points[
          points.length - 1
        ].x.toFixed(1)},${height - padY}`
      : '';

  const needsBootstrap = workspace.assets.length === 0 || workspace.updates.length === 0;

  return (
    <div className="space-y-6">
      {/* Live Workspace Onboarding when fleet or feeds have not been initialized yet */}
      {needsBootstrap && (
        <section className="rounded-lg border border-blue-200 bg-blue-50/70 p-4 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">
                Initialize Live Infrastructure Telemetry
              </h2>
              <p className="text-xs text-slate-600 mt-0.5">
                Start by discovering this host&apos;s real OS &amp; Debian package inventory, syncing live
                CISA KEV and Microsoft MSRC security feeds, or registering an asset/connector.
              </p>
            </div>
          </div>
          {canOperate && (
            <div className="flex flex-wrap items-center gap-2.5">
              <button
                disabled={busyAction !== null}
                onClick={async () => {
                  setBusyAction('local');
                  try {
                    await onDiscoverLocal();
                  } finally {
                    setBusyAction(null);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <HardDrive className="w-3.5 h-3.5" />
                <span>
                  {busyAction === 'local' ? 'Inspecting Host...' : 'Discover Local Host'}
                </span>
              </button>
              <button
                disabled={busyAction !== null}
                onClick={async () => {
                  setBusyAction('feeds');
                  try {
                    await onSyncFeeds();
                  } finally {
                    setBusyAction(null);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-blue-300 bg-white text-blue-900 hover:bg-blue-50 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <DownloadCloud className="w-3.5 h-3.5" />
                <span>
                  {busyAction === 'feeds'
                    ? 'Syncing Live Feeds...'
                    : 'Sync Live CISA KEV & MSRC Feeds'}
                </span>
              </button>
              <button
                onClick={() => onNavigate('assets')}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 whitespace-nowrap shrink-0"
              >
                <span>Register / Import Assets</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
              <button
                onClick={() => onNavigate('connectors')}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 whitespace-nowrap shrink-0"
              >
                <span>Register Site Connector</span>
              </button>
            </div>
          )}
        </section>
      )}

      {/* Failed / Paused Deployments prominently at the top of the page */}
      {summary.failedDeployments.length > 0 && (
        <section className="rounded-lg border border-red-200 bg-red-50/70 p-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-3">
            <div className="flex items-center gap-2">
              <AlertOctagon className="w-5 h-5 text-red-700 shrink-0" />
              <h2 className="text-sm font-semibold text-red-950">
                Attention Required: Failed &amp; Paused Deployments ({summary.failedDeployments.length})
              </h2>
            </div>
            <button
              onClick={() => onNavigate('deployments')}
              className="text-xs font-medium text-red-800 hover:underline inline-flex items-center gap-1 self-start sm:self-auto"
            >
              <span>Inspect all deployments</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {summary.failedDeployments.map((dep) => (
              <button
                key={dep.id}
                onClick={() => onSelectDeployment(dep)}
                className="text-left rounded-lg border border-red-200 bg-white p-3 hover:border-red-300 transition-colors"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-900 truncate">{dep.name}</span>
                  <StatusBadge label={dep.status} compact />
                </div>
                <p className="text-xs text-slate-600 mt-1 line-clamp-2">
                  {dep.pausedReason || dep.validationSummary}
                </p>
                <div className="text-[11px] text-slate-500 mt-1.5 tabular-nums">
                  Verified: {dep.successCount} · Failed: {dep.failureCount} · Requested by{' '}
                  {dep.requestedByName}
                </div>
              </button>
            ))}
          </div>
        </section>
      )}

      {/* 4-Column Primary KPI Strip */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <button
          onClick={() => onNavigate('compliance')}
          className="text-left rounded-lg border border-slate-200 bg-white p-4 hover:border-blue-300 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Verified Compliance</span>
            <CheckSquare className="w-4 h-4 text-blue-700" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-slate-900 tabular-nums">
              {summary.overallCompliancePercent}%
            </span>
            <span className="text-xs text-slate-500 tabular-nums">
              ({summary.compliantPairs}/{summary.applicableNonExcludedPairs} verified)
            </span>
          </div>
          <div className="mt-2 text-xs text-slate-600 tabular-nums">
            Excludes {summary.excludedPairs} approved exclusions · Unreachable hosts never counted
          </div>
        </button>

        <button
          onClick={() => onNavigate('compliance', { severity: 'Critical', status: 'Pending' })}
          className="text-left rounded-lg border border-slate-200 bg-white p-4 hover:border-blue-300 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Missing Critical &amp; KEV</span>
            <ShieldAlert className="w-4 h-4 text-red-700" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-red-700 tabular-nums">
              {summary.missingCriticalCount}
            </span>
            <span className="text-xs text-slate-600 tabular-nums">
              ({summary.missingKevCount} known-exploited)
            </span>
          </div>
          <div className="mt-2 text-xs text-slate-600">
            Drill down to Critical unpatched asset/update pairs
          </div>
        </button>

        <button
          onClick={() => onNavigate('assets', { health: 'UnreachableOrStale' })}
          className="text-left rounded-lg border border-slate-200 bg-white p-4 hover:border-blue-300 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Unreachable &amp; Stale Assets</span>
            <WifiOff className="w-4 h-4 text-amber-700" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-amber-700 tabular-nums">
              {summary.unreachableAssets + summary.staleAssets}
            </span>
            <span className="text-xs text-slate-500 tabular-nums">
              of {summary.totalAssets} total ({summary.unreachableAssets} unreachable,{' '}
              {summary.staleAssets} stale)
            </span>
          </div>
          <div className="mt-2 text-xs text-slate-600">
            {summary.eolAssets} End-of-Life / Support Ending Soon systems
          </div>
        </button>

        <button
          onClick={() => onNavigate('approvals')}
          className="text-left rounded-lg border border-slate-200 bg-white p-4 hover:border-blue-300 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500">
            <span>Approvals &amp; Windows</span>
            <CalendarClock className="w-4 h-4 text-blue-700" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-slate-900 tabular-nums">
              {summary.pendingApprovalsCount}
            </span>
            <span className="text-xs text-slate-600">pending approvals</span>
          </div>
          <div className="mt-2 text-xs text-slate-600 tabular-nums">
            {summary.upcomingWindowsCount} active maintenance windows ·{' '}
            {summary.activeDeployments.length} active jobs
          </div>
        </button>
      </section>

      {/* Compliance Trend + Compliance by Severity & Site */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-7 rounded-lg border border-slate-200 bg-white p-4">
          <div className="flex items-center justify-between mb-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                Verified Compliance Trend
              </h3>
              <p className="text-xs text-slate-500">
                Records live daily compliance snapshots as assets and updates are assessed
              </p>
            </div>
            <span className="text-xs font-mono text-slate-600 tabular-nums">
              Current: {summary.overallCompliancePercent}%
            </span>
          </div>
          {trend.length === 0 ? (
            <div className="h-44 flex items-center justify-center rounded border border-slate-200 bg-slate-50 text-xs text-slate-500 px-4 text-center">
              No compliance snapshots recorded yet. Discover assets and sync vulnerability feeds to
              begin tracking live compliance history.
            </div>
          ) : (
            <div className="w-full overflow-x-auto">
              <svg
                viewBox={`0 0 ${width} ${height}`}
                className="w-full h-44 min-w-[420px]"
                role="img"
                aria-label="Verified compliance trend chart"
              >
                {[25, 50, 75, 100].map((pct) => {
                  const y = padY + (1 - pct / 100) * (height - padY * 2);
                  return (
                    <g key={pct}>
                      <line
                        x1={padX}
                        y1={y}
                        x2={width - padX}
                        y2={y}
                        stroke="#E2E8F0"
                        strokeDasharray="3 3"
                      />
                      <text
                        x={4}
                        y={y + 3}
                        fontSize="10"
                        fill="#64748B"
                        className="font-mono tabular-nums"
                      >
                        {pct}%
                      </text>
                    </g>
                  );
                })}
                {areaPoints && <polygon points={areaPoints} fill="rgba(29, 78, 216, 0.08)" />}
                {polylinePoints && trend.length > 1 && (
                  <polyline
                    fill="none"
                    stroke="#1D4ED8"
                    strokeWidth="2"
                    points={polylinePoints}
                  />
                )}
                {points.map((p, idx) =>
                  idx % 5 === 0 || idx === points.length - 1 ? (
                    <g key={p.pt.date}>
                      <circle cx={p.x} cy={p.y} r="3.5" fill="#1D4ED8" />
                      <text
                        x={p.x}
                        y={height - 2}
                        textAnchor="middle"
                        fontSize="9"
                        fill="#64748B"
                        className="font-mono"
                      >
                        {p.pt.date.slice(5)}
                      </text>
                    </g>
                  ) : null
                )}
              </svg>
            </div>
          )}
        </div>

        <div className="xl:col-span-5 rounded-lg border border-slate-200 bg-white p-4">
          <h3 className="text-sm font-semibold text-slate-900 mb-3">Compliance by Severity</h3>
          <div className="space-y-3">
            {summary.complianceBySeverity.map((row) => (
              <button
                key={row.label}
                onClick={() => onNavigate('compliance', { severity: row.label })}
                className="w-full text-left group"
              >
                <div className="flex items-center justify-between text-xs mb-1">
                  <span className="font-medium text-slate-800 group-hover:text-blue-700">
                    {row.label}
                  </span>
                  <span className="font-mono text-slate-600 tabular-nums">
                    {row.percent}% · {row.compliant} ok / {row.nonCompliant} gap
                    {row.excluded > 0 ? ` / ${row.excluded} excl` : ''}
                  </span>
                </div>
                <div className="w-full h-2 bg-slate-100 rounded overflow-hidden">
                  <div
                    className={`h-full ${
                      row.label === 'Critical'
                        ? 'bg-red-600'
                        : row.label === 'Important'
                          ? 'bg-amber-500'
                          : 'bg-blue-600'
                    }`}
                    style={{ width: `${row.percent}%` }}
                  />
                </div>
              </button>
            ))}
          </div>

          <div className="mt-5 pt-4 border-t border-slate-200">
            <h4 className="text-xs font-semibold text-slate-700 mb-2">Compliance by Site</h4>
            {summary.complianceBySite.length === 0 ? (
              <div className="text-xs text-slate-500">No assessed site metrics yet.</div>
            ) : (
              <div className="grid grid-cols-2 gap-2">
                {summary.complianceBySite.map((s) => (
                  <button
                    key={s.label}
                    onClick={() => onNavigate('assets', { site: s.label })}
                    className="text-left rounded border border-slate-200 px-2.5 py-2 hover:border-blue-300"
                  >
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-slate-800 truncate">{s.label}</span>
                      <span className="font-mono font-semibold text-slate-900 tabular-nums">
                        {s.percent}%
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-500 tabular-nums">
                      {s.compliant}/{s.total} pairs
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Department, Asset Type, OS Breakdown */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {[
          {
            title: 'Compliance by Asset Type',
            rows: summary.complianceByAssetType,
            filterKey: 'assetType',
          },
          {
            title: 'Compliance by Department',
            rows: summary.complianceByDepartment,
            filterKey: 'department',
          },
          {
            title: 'Compliance by OS / Firmware',
            rows: summary.complianceByOs,
            filterKey: 'search',
          },
        ].map((panel) => (
          <div key={panel.title} className="rounded-lg border border-slate-200 bg-white p-4">
            <h3 className="text-sm font-semibold text-slate-900 mb-3">{panel.title}</h3>
            {panel.rows.length === 0 ? (
              <div className="text-xs text-slate-500">No assessed inventory pairs yet.</div>
            ) : (
              <div className="space-y-2.5">
                {panel.rows.slice(0, 6).map((r) => (
                  <button
                    key={r.label}
                    onClick={() => onNavigate('assets', { [panel.filterKey]: r.label })}
                    className="w-full text-left flex items-center justify-between text-xs hover:text-blue-700"
                  >
                    <span className="truncate pr-2 text-slate-700">{r.label}</span>
                    <span className="font-mono text-slate-900 tabular-nums shrink-0">
                      {r.percent}% ({r.compliant}/{r.total})
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>
        ))}
      </section>

      {/* Oldest Unpatched Critical Vulnerabilities + Unreachable & EOL Systems */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-7 rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900">
              Oldest Unpatched Critical Vulnerabilities
            </h3>
            <button
              onClick={() => onNavigate('compliance', { severity: 'Critical' })}
              className="text-xs text-blue-700 hover:underline font-medium"
            >
              View all in matrix
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th className="px-3 py-2 font-medium">Asset</th>
                  <th className="px-3 py-2 font-medium">Update / KEV</th>
                  <th className="px-3 py-2 font-medium text-right">Age</th>
                  <th className="px-3 py-2 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {summary.oldestUnpatchedCritical.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-6 text-center text-slate-500">
                      No unpatched Critical vulnerabilities currently detected.
                    </td>
                  </tr>
                ) : (
                  summary.oldestUnpatchedCritical.slice(0, 8).map((item) => (
                    <tr key={item.assetUpdateId} className="hover:bg-slate-50">
                      <td className="px-3 py-2">
                        <button
                          onClick={() => {
                            const a = workspace.assets.find((x) => x.id === item.assetId);
                            if (a) onSelectAsset(a);
                          }}
                          className="font-mono font-medium text-blue-700 hover:underline"
                        >
                          {item.hostname}
                        </button>
                        <div className="text-[11px] text-slate-500">{item.site}</div>
                      </td>
                      <td className="px-3 py-2">
                        <button
                          onClick={() => {
                            const u = workspace.updates.find((x) => x.id === item.updateId);
                            if (u) onSelectUpdate(u);
                          }}
                          className="font-mono text-slate-900 hover:underline"
                        >
                          {item.externalId}
                        </button>
                        {item.knownExploited && (
                          <span className="ml-1.5 text-[10px] font-semibold text-red-700">KEV</span>
                        )}
                        <div className="text-[11px] text-slate-500 truncate max-w-[220px]">
                          {item.title}
                        </div>
                      </td>
                      <td className="px-3 py-2 text-right font-mono tabular-nums text-slate-800">
                        {item.ageDays}d
                      </td>
                      <td className="px-3 py-2">
                        <StatusBadge label={item.status} compact />
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="xl:col-span-5 space-y-4">
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900">
                Unreachable &amp; Stale Devices ({unreachableOrStaleAssets.length})
              </h3>
              <button
                onClick={() => onNavigate('assets', { health: 'UnreachableOrStale' })}
                className="text-xs text-blue-700 hover:underline font-medium"
              >
                Filter assets
              </button>
            </div>
            <div className="divide-y divide-slate-200">
              {unreachableOrStaleAssets.length === 0 ? (
                <div className="px-4 py-4 text-xs text-slate-500">
                  No unreachable or stale devices detected.
                </div>
              ) : (
                unreachableOrStaleAssets.map((a) => (
                  <button
                    key={a.id}
                    onClick={() => onSelectAsset(a)}
                    className="w-full text-left px-4 py-2.5 hover:bg-slate-50 flex items-start justify-between gap-2"
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-mono font-semibold text-slate-900">
                        {a.hostname}
                      </div>
                      <div className="text-[11px] text-slate-500 truncate">
                        {a.discoveryError || 'Check-in overdue'}
                      </div>
                    </div>
                    <StatusBadge label={a.connectorHealth} compact />
                  </button>
                ))
              )}
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-1.5">
                <AlertTriangle className="w-4 h-4 text-amber-600" />
                <span>Unsupported &amp; End-of-Life ({eolAssets.length})</span>
              </h3>
              <button
                onClick={() => onNavigate('assets', { support: 'EOL' })}
                className="text-xs text-blue-700 hover:underline font-medium"
              >
                Inventory
              </button>
            </div>
            <div className="divide-y divide-slate-200">
              {eolAssets.length === 0 ? (
                <div className="px-4 py-4 text-xs text-slate-500">
                  No End-of-Life assets flagged.
                </div>
              ) : (
                eolAssets.map((a) => (
                  <button
                    key={a.id}
                    onClick={() => onSelectAsset(a)}
                    className="w-full text-left px-4 py-2.5 hover:bg-slate-50 flex items-center justify-between gap-2"
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-mono font-semibold text-slate-900">
                        {a.hostname}
                      </div>
                      <div className="text-[11px] text-slate-500 truncate">
                        {a.osOrFirmwareVersion} · EOL {a.eolDate}
                      </div>
                    </div>
                    <StatusBadge label={a.supportStatus} compact />
                  </button>
                ))
              )}
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900">
                Upcoming Maintenance Windows
              </h3>
              <button
                onClick={() => onNavigate('maintenance')}
                className="text-xs text-blue-700 hover:underline font-medium"
              >
                Schedule
              </button>
            </div>
            <div className="divide-y divide-slate-200">
              {workspace.maintenanceWindows.length === 0 ? (
                <div className="px-4 py-4 text-xs text-slate-500">
                  No maintenance windows configured yet.
                </div>
              ) : (
                workspace.maintenanceWindows.slice(0, 3).map((mw) => (
                  <button
                    key={mw.id}
                    onClick={() => onNavigate('maintenance')}
                    className="w-full text-left px-4 py-2.5 text-xs flex items-center justify-between gap-2 hover:bg-slate-50"
                  >
                    <div>
                      <div className="font-medium text-slate-900">{mw.name}</div>
                      <div className="text-[11px] text-slate-500">
                        {mw.dayOfWeek} {mw.startTime}–{mw.endTime} ({mw.timezone}) ·{' '}
                        {mw.sequencingStrategy}
                      </div>
                    </div>
                    <span className="font-mono text-[11px] text-slate-600 tabular-nums shrink-0">
                      {formatShortDate(mw.nextRunAt)}
                    </span>
                  </button>
                ))
              )}
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
