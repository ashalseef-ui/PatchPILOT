import {
  AlertTriangle,
  ArrowRight,
  Cpu,
  HardDrive,
  Radar,
  RefreshCw,
  ScanSearch,
  Server,
  ShieldCheck,
} from 'lucide-react';
import React, { useMemo, useState } from 'react';
import type { Asset, Deployment, UpdateItem } from '../../shared/types.ts';
import type { WorkspacePayload } from '../api.ts';
import { formatShortDate, StatusBadge } from './StatusBadge.tsx';
import {
  type AreaPoint,
  type ChartDatum,
  InteractiveAreaChart,
  InteractiveBarChart,
  InteractiveDonutChart,
  RadialGauge,
  SegmentedToggle,
} from './ui/DashboardCharts.tsx';

export type NavView =
  | 'dashboard'
  | 'assets'
  | 'domain-scan'
  | 'updates'
  | 'compliance'
  | 'deployments'
  | 'approvals'
  | 'maintenance'
  | 'reports'
  | 'audit'
  | 'connectors'
  | 'settings';

const PALETTE = ['#1d4ed8', '#0284c7', '#0d9488', '#4f46e5', '#d97706', '#475569', '#059669'];

const SOURCE_COLORS: Record<string, string> = {
  Registry: '#1d4ed8',
  'Package Manager': '#0d9488',
  'On-Device': '#4f46e5',
  Runtime: '#d97706',
};

function formatCapacity(gb: number): string {
  if (gb >= 1024) return `${(gb / 1024).toFixed(2)} TB`;
  return `${Math.round(gb)} GB`;
}

function getShortOs(asset: Asset): string {
  const raw = asset.hardware?.osName || asset.osOrFirmwareVersion || 'Unknown';
  const cleaned = raw.replace(/^Microsoft\s+/i, '').trim();
  return cleaned.length > 28 ? `${cleaned.slice(0, 27)}…` : cleaned;
}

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
  const { summary, assets, installedSoftware, settings } = workspace;
  const readOnlyMode = Boolean(settings.readOnlyMode);

  const [scanningLocal, setScanningLocal] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [breakdownMode, setBreakdownMode] = useState<'group' | 'os' | 'type' | 'site'>('group');
  const [trendMode, setTrendMode] = useState<'storage' | 'memory' | 'compliance'>(
    summary.trend30Days.length > 1 && summary.applicableNonExcludedPairs > 0 ? 'compliance' : 'storage'
  );
  const [highlightTab, setHighlightTab] = useState<'attention' | 'storage' | 'critical'>(
    summary.oldestUnpatchedCritical.length > 0 ? 'critical' : 'attention'
  );

  // Real hardware & software aggregates computed directly from live inventory
  const analytics = useMemo(() => {
    const totalAssets = assets.length;
    const hardwareScannedCount = assets.filter((a) => Boolean(a.hardware)).length;
    const hardwareCoveragePct =
      totalAssets > 0 ? Math.round((hardwareScannedCount / totalAssets) * 100) : null;
    const reachabilityPct =
      totalAssets > 0 ? Math.round((summary.reachableAssets / totalAssets) * 100) : null;

    let totalRamGb = 0;
    let totalCores = 0;
    let totalDiskGb = 0;
    let usedDiskGb = 0;
    let totalLogicalVolumes = 0;
    let totalPhysicalDisks = 0;

    const highDiskVolumes: Array<{
      asset: Asset;
      mount: string;
      label?: string;
      usedPct: number;
      usedGb: number;
      totalGb: number;
    }> = [];

    for (const a of assets) {
      if (!a.hardware) continue;
      totalRamGb += a.hardware.ramTotalGb || 0;
      totalCores += a.hardware.cpuCores || 0;
      totalPhysicalDisks += a.hardware.physicalDisks?.length || 0;
      for (const d of a.hardware.disks || []) {
        if (!d.totalGb || d.totalGb <= 0) continue;
        totalDiskGb += d.totalGb;
        usedDiskGb += d.usedGb || 0;
        totalLogicalVolumes++;
        const usedPct =
          typeof d.usedPercent === 'number'
            ? d.usedPercent
            : Math.round(((d.usedGb || 0) / d.totalGb) * 100);
        if (usedPct >= 75) {
          highDiskVolumes.push({
            asset: a,
            mount: d.mount,
            label: d.label,
            usedPct,
            usedGb: d.usedGb,
            totalGb: d.totalGb,
          });
        }
      }
    }

    highDiskVolumes.sort((a, b) => b.usedPct - a.usedPct);
    const fleetDiskUsedPct =
      totalDiskGb > 0 ? Math.round((usedDiskGb / totalDiskGb) * 100) : null;

    const totalSoftware = installedSoftware.length;
    const verifiedVersionCount = installedSoftware.filter(
      (s) => s.version && !['unknown', 'installed', 'n/a', ''].includes(s.version.toLowerCase().trim())
    ).length;
    const softwareVersionPct =
      totalSoftware > 0 ? Math.round((verifiedVersionCount / totalSoftware) * 100) : null;

    // Software provenance breakdown
    const sourceCounts = new Map<string, number>();
    for (const s of installedSoftware) {
      const cat = s.sourceCategory || 'On-Device';
      sourceCounts.set(cat, (sourceCounts.get(cat) || 0) + 1);
    }
    const softwareSourceData: ChartDatum[] = Array.from(sourceCounts.entries())
      .sort((a, b) => b[1] - a[1])
      .map(([cat, count]) => ({
        key: cat,
        label: cat,
        value: count,
        color: SOURCE_COLORS[cat] || '#64748b',
      }));

    // Fleet breakdown helpers
    const buildCountData = (keyFn: (a: Asset) => string): ChartDatum[] => {
      const counts = new Map<string, number>();
      for (const a of assets) {
        const k = keyFn(a) || 'Unassigned';
        counts.set(k, (counts.get(k) || 0) + 1);
      }
      return Array.from(counts.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, 7)
        .map(([label, value], i) => ({
          key: label,
          label,
          value,
          secondary: totalAssets > 0 ? `${Math.round((value / totalAssets) * 100)}%` : undefined,
          color: PALETTE[i % PALETTE.length],
        }));
    };

    const byGroup = buildCountData((a) => a.groupTag || 'Ungrouped');
    const byOs = buildCountData(getShortOs);
    const byType = buildCountData((a) => a.assetType);
    const bySite = buildCountData((a) => a.site || 'Primary Site');

    // Device capacity bar datasets
    const deviceStorageData: ChartDatum[] = assets
      .filter((a) => a.hardware && a.hardware.disks.length > 0)
      .map((a) => {
        const tot = a.hardware!.disks.reduce((s, d) => s + (d.totalGb || 0), 0);
        const used = a.hardware!.disks.reduce((s, d) => s + (d.usedGb || 0), 0);
        const pct = tot > 0 ? Math.round((used / tot) * 100) : 0;
        return {
          key: a.id,
          label: a.hostname,
          value: pct,
          secondary: `${formatCapacity(used)} / ${formatCapacity(tot)}`,
          color: pct >= 85 ? '#dc2626' : pct >= 70 ? '#d97706' : '#16a34a',
        };
      })
      .sort((a, b) => b.value - a.value)
      .slice(0, 8);

    const deviceMemoryData: ChartDatum[] = assets
      .filter((a) => a.hardware && a.hardware.ramTotalGb > 0)
      .map((a) => ({
        key: a.id,
        label: a.hostname,
        value: Number(a.hardware!.ramTotalGb.toFixed(1)),
        secondary: `${a.hardware!.cpuCores} cores`,
        color: '#0284c7',
      }))
      .sort((a, b) => b.value - a.value)
      .slice(0, 8);

    const attentionAssets = assets.filter(
      (a) => a.connectorHealth !== 'Healthy' || !a.hardware
    );

    const trendPoints: AreaPoint[] = summary.trend30Days.map((p) => ({
      label: p.date.slice(5),
      value: p.compliancePercent,
      meta: `${p.compliantPairs} compliant · ${p.nonCompliantPairs} open`,
    }));

    return {
      hardwareScannedCount,
      hardwareCoveragePct,
      reachabilityPct,
      totalRamGb,
      totalCores,
      totalDiskGb,
      usedDiskGb,
      totalLogicalVolumes,
      totalPhysicalDisks,
      fleetDiskUsedPct,
      highDiskVolumes,
      totalSoftware,
      verifiedVersionCount,
      softwareVersionPct,
      softwareSourceData,
      byGroup,
      byOs,
      byType,
      bySite,
      deviceStorageData,
      deviceMemoryData,
      attentionAssets,
      trendPoints,
    };
  }, [assets, installedSoftware, summary]);

  const activeBreakdownData =
    breakdownMode === 'group'
      ? analytics.byGroup
      : breakdownMode === 'os'
        ? analytics.byOs
        : breakdownMode === 'type'
          ? analytics.byType
          : analytics.bySite;

  const handleLocalScan = async () => {
    setScanningLocal(true);
    try {
      await onDiscoverLocal();
    } finally {
      setScanningLocal(false);
    }
  };

  const handleSync = async () => {
    setSyncing(true);
    try {
      await onSyncFeeds();
    } finally {
      setSyncing(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Compact Header & Manual Action Bar */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-3">
        <div>
          <h2 className="font-display text-lg font-bold text-slate-900">
            Fleet Inventory &amp; Health Overview
          </h2>
          <p className="text-xs text-slate-600 mt-0.5 tabular-nums">
            {summary.totalAssets} managed asset(s) · {analytics.totalSoftware.toLocaleString()} inventoried software &amp; runtime item(s)
            {analytics.totalRamGb > 0 ? ` · ${analytics.totalRamGb.toFixed(0)} GB RAM` : ''}
            {analytics.totalDiskGb > 0 ? ` · ${formatCapacity(analytics.totalDiskGb)} storage` : ''}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {canOperate && (
            <>
              <button
                type="button"
                disabled={scanningLocal}
                onClick={handleLocalScan}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-60 whitespace-nowrap shrink-0"
              >
                <ScanSearch className={`w-3.5 h-3.5 ${scanningLocal ? 'animate-spin' : ''}`} />
                <span>{scanningLocal ? 'Scanning…' : 'Scan Local Host'}</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigate('domain-scan')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-medium hover:bg-slate-50 whitespace-nowrap shrink-0"
              >
                <Radar className="w-3.5 h-3.5 text-blue-700" />
                <span>Domain Scan</span>
              </button>
              <button
                type="button"
                disabled={syncing}
                onClick={handleSync}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 disabled:opacity-60 whitespace-nowrap shrink-0"
              >
                <RefreshCw className={`w-3.5 h-3.5 text-slate-500 ${syncing ? 'animate-spin' : ''}`} />
                <span>{syncing ? 'Syncing…' : 'Sync Feeds'}</span>
              </button>
            </>
          )}
          <button
            type="button"
            onClick={() => onNavigate('assets')}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            <span>Open Assets</span>
            <ArrowRight className="w-3.5 h-3.5 text-slate-400" />
          </button>
        </div>
      </div>

      {/* First-Run Clean Empty State Callout */}
      {assets.length === 0 && (
        <section className="rounded-lg border border-slate-200 bg-white p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="text-sm font-semibold text-slate-900">
              No devices scanned yet — start with a manual read-only scan
            </div>
            <p className="text-xs text-slate-600 max-w-2xl">
              Scan this computer locally to capture exact CPU, DIMM RAM, physical/logical disks, GPUs, BIOS, network interfaces, and installed Registry/On-Device software versions — or run a Domain Scan to discover Active Directory and LAN hosts.
            </p>
          </div>
          {canOperate && (
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                disabled={scanningLocal}
                onClick={handleLocalScan}
                className="px-3.5 py-2 rounded-lg bg-blue-700 text-white text-xs font-semibold hover:bg-blue-800 whitespace-nowrap"
              >
                Scan This Host
              </button>
              <button
                type="button"
                onClick={() => onNavigate('domain-scan')}
                className="px-3.5 py-2 rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-semibold hover:bg-slate-50 whitespace-nowrap"
              >
                Domain Scan
              </button>
            </div>
          )}
        </section>
      )}

      {/* Interactive KPI Gauges Row (4 balanced radial gauges) */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <RadialGauge
          title="Fleet Reachability"
          value={analytics.reachabilityPct}
          unit="%"
          subtitle={
            summary.reachableAssets === summary.totalAssets ? 'All Online' : `${summary.unreachableAssets + summary.staleAssets} attention`
          }
          detailLine={`${summary.reachableAssets} of ${summary.totalAssets} assets responding`}
          onClick={() => onNavigate('assets')}
        />

        {summary.applicableNonExcludedPairs > 0 && !readOnlyMode ? (
          <RadialGauge
            title="Verified Compliance"
            value={summary.overallCompliancePercent}
            unit="%"
            subtitle={
              summary.missingKevCount > 0 ? `${summary.missingKevCount} KEV open` : 'Assessed pairs'
            }
            detailLine={`${summary.compliantPairs}/${summary.applicableNonExcludedPairs} compliant (${summary.excludedPairs} excl.)`}
            onClick={() => onNavigate('compliance')}
          />
        ) : (
          <RadialGauge
            title="Hardware Coverage"
            value={analytics.hardwareCoveragePct}
            unit="%"
            subtitle={
              analytics.hardwareScannedCount === summary.totalAssets ? 'Fully Scanned' : 'Pending detail'
            }
            detailLine={`${analytics.hardwareScannedCount} of ${summary.totalAssets} with hardware specs`}
            tone="blue"
            onClick={() => onNavigate('assets')}
          />
        )}

        <RadialGauge
          title="Software Version Precision"
          value={analytics.softwareVersionPct}
          unit="%"
          subtitle={`${analytics.totalSoftware.toLocaleString()} items`}
          detailLine={`${analytics.verifiedVersionCount.toLocaleString()} exact versions verified`}
          tone="emerald"
          onClick={() => onNavigate('assets')}
        />

        <RadialGauge
          title="Fleet Storage Used"
          value={analytics.fleetDiskUsedPct}
          unit="%"
          subtitle={
            analytics.highDiskVolumes.length > 0
              ? `${analytics.highDiskVolumes.length} vol ≥75%`
              : 'Healthy headroom'
          }
          detailLine={
            analytics.totalDiskGb > 0
              ? `${formatCapacity(analytics.usedDiskGb)} used of ${formatCapacity(analytics.totalDiskGb)}`
              : 'No volumes scanned yet'
          }
          invertTone
          onClick={() => setHighlightTab('storage')}
        />
      </section>

      {/* Secondary Compact Hardware & Risk Metrics Strip */}
      <section className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 flex items-center justify-between gap-3">
          <div>
            <div className="text-[11px] font-medium text-slate-500">Total Memory</div>
            <div className="font-display text-lg font-bold text-slate-900 tabular-nums">
              {analytics.totalRamGb > 0 ? `${analytics.totalRamGb.toFixed(1)} GB` : '—'}
            </div>
          </div>
          <Cpu className="w-5 h-5 text-slate-300 shrink-0" />
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 flex items-center justify-between gap-3">
          <div>
            <div className="text-[11px] font-medium text-slate-500">Compute Cores</div>
            <div className="font-display text-lg font-bold text-slate-900 tabular-nums">
              {analytics.totalCores > 0 ? analytics.totalCores.toLocaleString() : '—'}
            </div>
          </div>
          <Server className="w-5 h-5 text-slate-300 shrink-0" />
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 flex items-center justify-between gap-3">
          <div>
            <div className="text-[11px] font-medium text-slate-500">Disk Drives / Volumes</div>
            <div className="font-display text-lg font-bold text-slate-900 tabular-nums">
              {analytics.totalPhysicalDisks || analytics.totalLogicalVolumes
                ? `${analytics.totalPhysicalDisks} / ${analytics.totalLogicalVolumes}`
                : '—'}
            </div>
          </div>
          <HardDrive className="w-5 h-5 text-slate-300 shrink-0" />
        </div>
        <button
          type="button"
          onClick={() => onNavigate(summary.missingCriticalCount > 0 ? 'compliance' : 'updates')}
          className="rounded-lg border border-slate-200 bg-white px-4 py-3 flex items-center justify-between gap-3 text-left hover:bg-slate-50 transition-colors"
        >
          <div>
            <div className="text-[11px] font-medium text-slate-500">
              {summary.missingCriticalCount > 0 ? 'Open Critical Advisories' : 'Tracked Advisories'}
            </div>
            <div
              className={`font-display text-lg font-bold tabular-nums ${
                summary.missingCriticalCount > 0 ? 'text-red-700' : 'text-slate-900'
              }`}
            >
              {summary.missingCriticalCount > 0
                ? summary.missingCriticalCount
                : workspace.updates.length}
            </div>
          </div>
          {summary.missingCriticalCount > 0 ? (
            <AlertTriangle className="w-5 h-5 text-red-400 shrink-0" />
          ) : (
            <ShieldCheck className="w-5 h-5 text-slate-300 shrink-0" />
          )}
        </button>
      </section>

      {/* Primary Interactive Charts Row */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white p-5 flex flex-col gap-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">Fleet Distribution</h3>
              <p className="text-[11px] text-slate-500">
                Click any bar to filter matching assets in Inventory
              </p>
            </div>
            <SegmentedToggle
              value={breakdownMode}
              onChange={setBreakdownMode}
              options={[
                { value: 'group', label: 'Group' },
                { value: 'os', label: 'OS' },
                { value: 'type', label: 'Type' },
                { value: 'site', label: 'Site' },
              ]}
            />
          </div>

          <InteractiveBarChart
            data={activeBreakdownData}
            emptyMessage="Run a manual local or domain scan to populate fleet distribution."
            onSelect={(d) => {
              if (breakdownMode === 'site') onNavigate('assets', { site: d.label });
              else if (breakdownMode === 'type') onNavigate('assets', { assetType: d.label });
              else if (breakdownMode === 'group') {
                onNavigate('assets', { groupTag: d.label === 'Ungrouped' ? '' : d.label });
              } else onNavigate('assets', { search: d.label.replace(/…$/, '') });
            }}
          />
        </div>

        <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-5 flex flex-col gap-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">Software Discovery Sources</h3>
            <p className="text-[11px] text-slate-500">
              Hover a slice or legend row to inspect source share
            </p>
          </div>
          <InteractiveDonutChart
            data={analytics.softwareSourceData}
            centerLabel="total items"
            emptyMessage="No software items collected yet. Run a manual device scan."
          />
        </div>
      </section>

      {/* Secondary Graphs + Actionable Operational Queue */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white p-5 flex flex-col gap-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                {trendMode === 'storage'
                  ? 'Disk Utilization by Device'
                  : trendMode === 'memory'
                    ? 'Installed Memory by Device'
                    : '30-Day Compliance Trend'}
              </h3>
              <p className="text-[11px] text-slate-500">
                {trendMode === 'compliance'
                  ? 'Historical verified compliance across assessed asset-update pairs'
                  : 'Click a device bar to inspect full hardware details'}
              </p>
            </div>
            <SegmentedToggle
              value={trendMode}
              onChange={setTrendMode}
              options={[
                { value: 'storage', label: 'Storage %' },
                { value: 'memory', label: 'RAM GB' },
                { value: 'compliance', label: 'Compliance' },
              ]}
            />
          </div>

          {trendMode === 'storage' && (
            <InteractiveBarChart
              data={analytics.deviceStorageData}
              valueUnit="%"
              maxValue={100}
              emptyMessage="No logical disk volumes reported yet."
              onSelect={(d) => {
                const asset = assets.find((a) => a.id === d.key);
                if (asset) onSelectAsset(asset);
              }}
            />
          )}

          {trendMode === 'memory' && (
            <InteractiveBarChart
              data={analytics.deviceMemoryData}
              valueUnit=" GB"
              emptyMessage="No memory telemetry reported yet."
              onSelect={(d) => {
                const asset = assets.find((a) => a.id === d.key);
                if (asset) onSelectAsset(asset);
              }}
            />
          )}

          {trendMode === 'compliance' && (
            <InteractiveAreaChart
              points={analytics.trendPoints}
              unit="%"
              color="#1d4ed8"
              emptyMessage="Sync security feeds and run scans to generate compliance history."
            />
          )}
        </div>

        <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-5 flex flex-col gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900">Action Queue</h3>
            <SegmentedToggle
              value={highlightTab}
              onChange={setHighlightTab}
              options={[
                { value: 'attention', label: `Attention (${analytics.attentionAssets.length})` },
                { value: 'storage', label: `Disk ≥75% (${analytics.highDiskVolumes.length})` },
                { value: 'critical', label: `CVEs (${summary.oldestUnpatchedCritical.length})` },
              ]}
            />
          </div>

          {highlightTab === 'attention' && (
            <div className="divide-y divide-slate-100 text-xs max-h-[260px] overflow-y-auto">
              {analytics.attentionAssets.length === 0 ? (
                <div className="py-8 text-center text-slate-500">
                  All tracked devices are reachable with hardware details collected.
                </div>
              ) : (
                analytics.attentionAssets.slice(0, 10).map((a) => (
                  <button
                    key={a.id}
                    type="button"
                    onClick={() => onSelectAsset(a)}
                    className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 -mx-2 px-2 rounded"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900 truncate">{a.hostname}</div>
                      <div className="text-[11px] text-slate-500 truncate">
                        {a.hardware ? a.discoveryError || a.connectorHealth : 'Hardware specs not yet scanned'}
                      </div>
                    </div>
                    <StatusBadge label={a.connectorHealth} compact />
                  </button>
                ))
              )}
            </div>
          )}

          {highlightTab === 'storage' && (
            <div className="divide-y divide-slate-100 text-xs max-h-[260px] overflow-y-auto">
              {analytics.highDiskVolumes.length === 0 ? (
                <div className="py-8 text-center text-slate-500">
                  No scanned disk volumes are at or above 75% utilization.
                </div>
              ) : (
                analytics.highDiskVolumes.slice(0, 10).map((v, i) => (
                  <button
                    key={`${v.asset.id}-${v.mount}-${i}`}
                    type="button"
                    onClick={() => onSelectAsset(v.asset)}
                    className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 -mx-2 px-2 rounded"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900 truncate">
                        {v.asset.hostname} · <span className="font-mono">{v.mount}</span>
                      </div>
                      <div className="text-[11px] text-slate-500 tabular-nums">
                        {formatCapacity(v.usedGb)} / {formatCapacity(v.totalGb)}
                        {v.label ? ` · ${v.label}` : ''}
                      </div>
                    </div>
                    <span
                      className={`font-mono font-semibold tabular-nums shrink-0 ${
                        v.usedPct >= 85 ? 'text-red-700' : 'text-amber-700'
                      }`}
                    >
                      {Math.round(v.usedPct)}%
                    </span>
                  </button>
                ))
              )}
            </div>
          )}

          {highlightTab === 'critical' && (
            <div className="divide-y divide-slate-100 text-xs max-h-[260px] overflow-y-auto">
              {summary.oldestUnpatchedCritical.length === 0 ? (
                <div className="py-8 text-center text-slate-500">
                  No unpatched critical advisories matched against current inventory.
                </div>
              ) : (
                summary.oldestUnpatchedCritical.slice(0, 10).map((item) => (
                  <button
                    key={item.assetUpdateId}
                    type="button"
                    onClick={() => {
                      const upd = workspace.updates.find((u) => u.id === item.updateId);
                      if (upd) onSelectUpdate(upd);
                    }}
                    className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 -mx-2 px-2 rounded"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900 truncate">
                        <span className="font-mono text-red-700">{item.externalId}</span> · {item.hostname}
                      </div>
                      <div className="text-[11px] text-slate-500 truncate">{item.title}</div>
                    </div>
                    <span className="font-mono text-[11px] text-slate-500 tabular-nums shrink-0">
                      {item.ageDays}d
                    </span>
                  </button>
                ))
              )}
            </div>
          )}

          {/* Optional Active / Failed Deployments footer only when not in read-only mode */}
          {!readOnlyMode && summary.failedDeployments.length > 0 && (
            <div className="pt-2 border-t border-slate-100 space-y-1.5">
              <div className="text-[11px] font-semibold text-red-700">Failed Deployments</div>
              {summary.failedDeployments.slice(0, 2).map((dep) => (
                <button
                  key={dep.id}
                  type="button"
                  onClick={() => onSelectDeployment(dep)}
                  className="w-full flex items-center justify-between text-xs text-left hover:underline"
                >
                  <span className="truncate font-medium text-slate-800">{dep.name}</span>
                  <span className="font-mono text-[11px] text-slate-500 shrink-0">
                    {formatShortDate(dep.createdAt)}
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
