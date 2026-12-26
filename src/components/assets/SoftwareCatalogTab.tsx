import {
  ChevronLeft,
  ChevronRight,
  Download,
  Monitor,
  Package,
  Search,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import type { Asset, InstalledSoftware, SoftwareSourceCategory } from '../../../shared/types/index.ts';
import type { WorkspacePayload } from '../../api.ts';
import { downloadCsvRows } from '../../utils/download.ts';
import {
  extractOsFamily,
  extractOsPlatform,
  type OsPlatformBucket,
} from '../../utils/assetManagement.ts';
import { formatShortDate, StatusBadge } from '../ui/StatusBadge.tsx';
import { SegmentedToggle } from '../dashboard/DashboardCharts.tsx';

type CatalogMode = 'platforms' | 'applications' | 'per-machine';

interface AggregatedSoftwareRow {
  key: string;
  name: string;
  vendor: string;
  versions: string[];
  hostIds: string[];
  hostNames: string[];
  platforms: OsPlatformBucket[];
  sourceCategories: SoftwareSourceCategory[];
  latestSeen: string;
}


export function SoftwareCatalogTab({
  workspace,
  onSelectAsset,
}: {
  workspace: WorkspacePayload;
  onSelectAsset: (asset: Asset) => void;
}) {
  const [mode, setMode] = useState<CatalogMode>('platforms');
  const [search, setSearch] = useState('');
  const [platformFilter, setPlatformFilter] = useState<'ALL' | OsPlatformBucket>('ALL');
  const [sourceFilter, setSourceFilter] = useState<'ALL' | SoftwareSourceCategory>('ALL');
  const [assetFilter, setAssetFilter] = useState<string>('ALL');
  const [page, setPage] = useState(1);
  const pageSize = 25;

  const [searchOp, setSearchOp] = useState<'has' | 'missing'>('has');

  const hasActiveFilters =
    search.length > 0 ||
    searchOp !== 'has' ||
    platformFilter !== 'ALL' ||
    assetFilter !== 'ALL' ||
    sourceFilter !== 'ALL';

  const resetAllFilters = () => {
    setSearch('');
    setSearchOp('has');
    setPlatformFilter('ALL');
    setAssetFilter('ALL');
    setSourceFilter('ALL');
    setPage(1);
  };

  const assetById = useMemo(
    () => new Map(workspace.assets.map((a) => [a.id, a])),
    [workspace.assets]
  );

  const softwareCountByAsset = useMemo(() => {
    const map = new Map<string, number>();
    for (const sw of workspace.installedSoftware) {
      map.set(sw.assetId, (map.get(sw.assetId) || 0) + 1);
    }
    return map;
  }, [workspace.installedSoftware]);

  const platformCounts = useMemo(() => {
    const counts: Record<OsPlatformBucket, number> = {
      Windows: 0,
      macOS: 0,
      Linux: 0,
      Virtualization: 0,
      Mobile: 0,
      'Network & Infrastructure': 0,
    };
    for (const asset of workspace.assets) {
      counts[extractOsPlatform(asset)] += 1;
    }
    return counts;
  }, [workspace.assets]);

  const uniqueOsBuilds = useMemo(
    () =>
      new Set(
        workspace.assets
          .map((a) => a.osOrFirmwareVersion.trim())
          .filter((v) => v && v !== 'Unknown' && v !== 'Unscanned')
      ).size,
    [workspace.assets]
  );

  const sortedAssetsForSelect = useMemo(
    () => workspace.assets.slice().sort((a, b) => a.hostname.localeCompare(b.hostname)),
    [workspace.assets]
  );

  const baseAggregatedApps = useMemo<AggregatedSoftwareRow[]>(() => {
    const map = new Map<
      string,
      {
        name: string;
        vendor: string;
        versions: Set<string>;
        hostIds: Set<string>;
        hostNames: Set<string>;
        platforms: Set<OsPlatformBucket>;
        sourceCategories: Set<SoftwareSourceCategory>;
        latestSeen: string;
      }
    >();

    for (const sw of workspace.installedSoftware) {
      const host = assetById.get(sw.assetId);
      const platform: OsPlatformBucket = host ? extractOsPlatform(host) : 'Linux';
      if (platformFilter !== 'ALL' && platform !== platformFilter) continue;
      const cat: SoftwareSourceCategory = sw.sourceCategory || 'On-Device';
      if (sourceFilter !== 'ALL' && cat !== sourceFilter) continue;
      if (assetFilter !== 'ALL' && sw.assetId !== assetFilter) continue;

      const key = `${sw.name.trim().toLowerCase()}||${sw.vendor.trim().toLowerCase()}`;
      let entry = map.get(key);
      if (!entry) {
        entry = {
          name: sw.name,
          vendor: sw.vendor || 'Unknown',
          versions: new Set(),
          hostIds: new Set(),
          hostNames: new Set(),
          platforms: new Set(),
          sourceCategories: new Set(),
          latestSeen: sw.installDate || '',
        };
        map.set(key, entry);
      }
      entry.versions.add(sw.version);
      entry.hostIds.add(sw.assetId);
      if (host) entry.hostNames.add(host.hostname);
      entry.platforms.add(platform);
      entry.sourceCategories.add(cat);
      if (sw.installDate && sw.installDate > entry.latestSeen) {
        entry.latestSeen = sw.installDate;
      }
    }

    return Array.from(map.entries())
      .map(([key, item]) => ({
        key,
        name: item.name,
        vendor: item.vendor,
        versions: Array.from(item.versions).sort(),
        hostIds: Array.from(item.hostIds),
        hostNames: Array.from(item.hostNames).sort(),
        platforms: Array.from(item.platforms).sort(),
        sourceCategories: Array.from(item.sourceCategories).sort(),
        latestSeen: item.latestSeen,
      }))
      .sort((a, b) => b.hostIds.length - a.hostIds.length || a.name.localeCompare(b.name));
  }, [workspace.installedSoftware, assetById, platformFilter, sourceFilter, assetFilter]);

  const aggregatedApps = useMemo<AggregatedSoftwareRow[]>(() => {
    const q = search.trim().toLowerCase();
    if (!q) return baseAggregatedApps;
    return baseAggregatedApps.filter(
      (row) =>
        row.name.toLowerCase().includes(q) ||
        row.vendor.toLowerCase().includes(q) ||
        row.versions.some((v) => v.toLowerCase().includes(q)) ||
        row.hostNames.some((h) => h.toLowerCase().includes(q))
    );
  }, [baseAggregatedApps, search]);

  const filteredPlatformAssets = useMemo(() => {
    const rawSearch = search.trim();
    const isMissing = searchOp === 'missing' || rawSearch.startsWith('!') || rawSearch.toLowerCase().startsWith('not:');
    const q = rawSearch.replace(/^(!|not:\s*)/i, '').trim().toLowerCase();

    const assetIdsWithMatch = new Set<string>();
    if (q) {
      for (const sw of workspace.installedSoftware) {
        if (
          sw.name.toLowerCase().includes(q) ||
          sw.vendor.toLowerCase().includes(q) ||
          sw.version.toLowerCase().includes(q)
        ) {
          assetIdsWithMatch.add(sw.assetId);
        }
      }
    }

    return workspace.assets
      .filter((a) => {
        if (platformFilter !== 'ALL' && extractOsPlatform(a) !== platformFilter) return false;
        if (assetFilter !== 'ALL' && a.id !== assetFilter) return false;
        if (!q) return true;

        const hasMatch = assetIdsWithMatch.has(a.id);
        if (isMissing) {
          return !hasMatch;
        } else {
          return (
            hasMatch ||
            a.hostname.toLowerCase().includes(q) ||
            a.osOrFirmwareVersion.toLowerCase().includes(q) ||
            a.assetType.toLowerCase().includes(q) ||
            a.department.toLowerCase().includes(q) ||
            (a.groupTag || '').toLowerCase().includes(q)
          );
        }
      })
      .sort((a, b) => a.hostname.localeCompare(b.hostname));
  }, [workspace.assets, workspace.installedSoftware, platformFilter, assetFilter, search, searchOp]);

  const filteredPerMachineRows = useMemo<Array<{ sw: InstalledSoftware; host?: Asset; platform: OsPlatformBucket }>>(() => {
    const q = search.trim().toLowerCase();
    const out: Array<{ sw: InstalledSoftware; host?: Asset; platform: OsPlatformBucket }> = [];
    for (const sw of workspace.installedSoftware) {
      const host = assetById.get(sw.assetId);
      const platform = host ? extractOsPlatform(host) : 'Linux';
      if (platformFilter !== 'ALL' && platform !== platformFilter) continue;
      const cat: SoftwareSourceCategory = sw.sourceCategory || 'On-Device';
      if (sourceFilter !== 'ALL' && cat !== sourceFilter) continue;
      if (assetFilter !== 'ALL' && sw.assetId !== assetFilter) continue;
      if (q) {
        const hit =
          sw.name.toLowerCase().includes(q) ||
          sw.vendor.toLowerCase().includes(q) ||
          sw.version.toLowerCase().includes(q) ||
          (sw.source || '').toLowerCase().includes(q) ||
          (host?.hostname || '').toLowerCase().includes(q);
        if (!hit) continue;
      }
      out.push({ sw, host, platform });
    }
    return out.sort((a, b) => a.sw.name.localeCompare(b.sw.name));
  }, [workspace.installedSoftware, assetById, platformFilter, sourceFilter, assetFilter, search]);

  const activeTotalCount =
    mode === 'platforms'
      ? filteredPlatformAssets.length
      : mode === 'applications'
        ? aggregatedApps.length
        : filteredPerMachineRows.length;

  const totalPages = Math.max(1, Math.ceil(activeTotalCount / pageSize));
  const currentPage = Math.min(page, totalPages);
  const startIdx = (currentPage - 1) * pageSize;

  const handleExportCsv = () => {
    let headers: string[] = [];
    let rows: Array<Array<string | number>> = [];

    if (mode === 'platforms') {
      headers = [
        'Hostname',
        'Endpoint Type',
        'OS Platform',
        'OS Family',
        'OS / Firmware Version',
        'Kernel',
        'Architecture',
        'Department',
        'Criticality',
        'Environment',
        'Installed Items',
        'Last Scan',
      ];
      rows = filteredPlatformAssets.map((a) => [
        a.hostname,
        a.assetType,
        extractOsPlatform(a),
        extractOsFamily(a.osOrFirmwareVersion),
        a.osOrFirmwareVersion,
        a.hardware?.kernelVersion || '',
        a.hardware?.architecture || '',
        a.department,
        a.criticality,
        a.environment,
        softwareCountByAsset.get(a.id) || 0,
        a.lastScanAt || 'Never',
      ]);
    } else if (mode === 'applications') {
      headers = ['Software Name', 'Publisher / Vendor', 'OS Platforms', 'Versions Detected', 'Host Count', 'Sample Hosts'];
      rows = aggregatedApps.map((app) => [
        app.name,
        app.vendor,
        app.platforms.join('; '),
        app.versions.join('; '),
        app.hostIds.length,
        app.hostNames.slice(0, 10).join('; '),
      ]);
    } else {
      headers = ['Hostname', 'OS Platform', 'Software Name', 'Vendor', 'Version', 'Category', 'Source', 'Install Path'];
      rows = filteredPerMachineRows.map(({ sw, host, platform }) => [
        host?.hostname || sw.assetId,
        platform,
        sw.name,
        sw.vendor,
        sw.version,
        sw.sourceCategory || 'On-Device',
        sw.source || '',
        sw.installPath || '',
      ]);
    }

    downloadCsvRows(
      headers,
      rows,
      `seefpatchpulse-software-catalog-${mode}-${new Date().toISOString().slice(0, 10)}.csv`
    );
  };

  return (
    <div className="space-y-3">
      {/* Compact Catalog Summary */}
      <div className="flex flex-wrap items-center justify-between gap-3 px-1 text-xs text-slate-600">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
          <span className="tabular-nums">
            <span className="font-semibold text-slate-900">{workspace.assets.length}</span> endpoints
          </span>
          <span aria-hidden="true" className="text-slate-200">·</span>
          <span className="tabular-nums">
            <span className="font-semibold text-slate-900">{uniqueOsBuilds}</span> OS builds
          </span>
          <span aria-hidden="true" className="text-slate-200">·</span>
          <span className="tabular-nums">
            <span className="font-semibold text-slate-900">{aggregatedApps.length}</span> unique applications
          </span>
          <span aria-hidden="true" className="text-slate-200">·</span>
          <span className="tabular-nums">
            <span className="font-semibold text-slate-900">{workspace.installedSoftware.length}</span> software records
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] font-mono tabular-nums text-slate-500">
          <span>Win:{platformCounts.Windows}</span>
          <span>macOS:{platformCounts.macOS}</span>
          <span>Linux:{platformCounts.Linux}</span>
          <span>VM:{platformCounts.Virtualization}</span>
          <span>Mobile:{platformCounts.Mobile}</span>
        </div>
      </div>

      {/* Filter & View Bar */}
      <div className="bg-white border border-slate-200 rounded-lg p-3.5 space-y-3">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <SegmentedToggle
            value={mode}
            onChange={(val) => {
              setMode(val);
              setPage(1);
            }}
            options={[
              { value: 'platforms', label: `OS & Endpoints (${filteredPlatformAssets.length})` },
              { value: 'applications', label: `App Matrix (${aggregatedApps.length})` },
              { value: 'per-machine', label: `Per-Machine (${filteredPerMachineRows.length})` },
            ]}
          />

          <div className="flex flex-wrap items-center gap-2">
            {hasActiveFilters && (
              <button
                type="button"
                onClick={resetAllFilters}
                className="px-3 py-1.5 text-xs font-medium rounded-lg border border-blue-300 bg-blue-50 text-blue-800 hover:bg-blue-100 whitespace-nowrap shrink-0"
              >
                Reset Filters
              </button>
            )}
            <button
              type="button"
              onClick={handleExportCsv}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export CSV</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2">
          <div className="lg:col-span-2 flex items-center gap-1.5">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
              <input
                type="text"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(1);
                }}
                placeholder="Search app or vendor (e.g. Adobe)..."
                className="w-full pl-9 pr-3 py-1.5 text-xs rounded-lg border border-slate-300 bg-white focus:outline-none focus:border-blue-600"
              />
            </div>
            <select
              aria-label="Filter match operator"
              value={searchOp}
              onChange={(e) => {
                setSearchOp(e.target.value as 'has' | 'missing');
                setPage(1);
              }}
              className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium text-slate-700 whitespace-nowrap"
            >
              <option value="has">Has Software</option>
              <option value="missing">Missing (!= Does Not Have)</option>
            </select>
          </div>

          <select
            aria-label="Filter by OS platform"
            value={platformFilter}
            onChange={(e) => {
              setPlatformFilter(e.target.value as 'ALL' | OsPlatformBucket);
              setPage(1);
            }}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
          >
            <option value="ALL">All OS Platforms</option>
            <option value="Windows">Windows</option>
            <option value="macOS">macOS</option>
            <option value="Linux">Linux</option>
            <option value="Virtualization">Virtualization / VMs</option>
            <option value="Mobile">Mobile Devices</option>
            <option value="Network & Infrastructure">Network &amp; Appliances</option>
          </select>

          <select
            aria-label="Filter by host endpoint"
            value={assetFilter}
            onChange={(e) => {
              setAssetFilter(e.target.value);
              setPage(1);
            }}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
          >
            <option value="ALL">All Endpoints ({workspace.assets.length})</option>
            {sortedAssetsForSelect.map((a) => (
              <option key={a.id} value={a.id}>
                {a.hostname}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by software source category"
            value={sourceFilter}
            disabled={mode === 'platforms'}
            onChange={(e) => {
              setSourceFilter(e.target.value as 'ALL' | SoftwareSourceCategory);
              setPage(1);
            }}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 disabled:opacity-50"
          >
            <option value="ALL">All Software Sources</option>
            <option value="On-Device">Third-Party / On-Device</option>
            <option value="Package Manager">Package Manager (dpkg/rpm/brew/snap)</option>
            <option value="Registry">Windows Registry / Store</option>
            <option value="Runtime">Runtimes &amp; Libraries</option>
          </select>
        </div>
      </div>

      {/* Table Area */}
      <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          {mode === 'platforms' && (
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">Endpoint</th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">Endpoint Type</th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">OS Platform</th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">OS / Firmware Version</th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">Kernel / Arch</th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">Dept · Criticality</th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium text-right">Packages</th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">Last Scanned</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredPlatformAssets.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="px-4 py-10 text-center text-slate-500 space-y-2">
                      <Monitor className="w-5 h-5 mx-auto text-slate-300" />
                      <div>No endpoints match your OS platform filter.</div>
                      {hasActiveFilters && (
                        <button
                          type="button"
                          onClick={resetAllFilters}
                          className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                        >
                          Reset Filters
                        </button>
                      )}
                    </td>
                  </tr>
                ) : (
                  filteredPlatformAssets.slice(startIdx, startIdx + pageSize).map((a) => {
                    const count = softwareCountByAsset.get(a.id) || 0;
                    const platform = extractOsPlatform(a);
                    return (
                      <tr key={a.id} className="hover:bg-slate-50">
                        <td className="px-3.5 py-2.5">
                          <button
                            type="button"
                            onClick={() => onSelectAsset(a)}
                            className="font-mono font-semibold text-blue-700 hover:underline text-left"
                          >
                            {a.hostname}
                          </button>
                          <div className="text-[11px] font-mono text-slate-400">
                            {a.ipAddresses[0] || '—'}
                          </div>
                        </td>
                        <td className="px-3.5 py-2.5 text-slate-800 whitespace-nowrap">{a.assetType}</td>
                        <td className="px-3.5 py-2.5 text-slate-700 font-medium whitespace-nowrap">
                          {platform}
                        </td>
                        <td className="px-3.5 py-2.5 font-mono text-slate-900 max-w-xs truncate" title={a.osOrFirmwareVersion}>
                          {a.osOrFirmwareVersion}
                        </td>
                        <td className="px-3.5 py-2.5 font-mono text-slate-500 whitespace-nowrap">
                          {[a.hardware?.kernelVersion, a.hardware?.architecture]
                            .filter(Boolean)
                            .join(' · ') || '—'}
                        </td>
                        <td className="px-3.5 py-2.5 text-slate-700 whitespace-nowrap">
                          <span>{a.department}</span>
                          <span className="text-slate-300 mx-1.5">·</span>
                          <StatusBadge label={a.criticality} compact />
                        </td>
                        <td className="px-3.5 py-2.5 text-right font-mono tabular-nums">
                          {count > 0 ? (
                            <button
                              type="button"
                              onClick={() => {
                                setAssetFilter(a.id);
                                setMode('per-machine');
                                setPage(1);
                              }}
                              className="font-semibold text-blue-700 hover:underline"
                            >
                              {count}
                            </button>
                          ) : (
                            <span className="text-slate-400">0</span>
                          )}
                        </td>
                        <td className="px-3.5 py-2.5 font-mono text-slate-500 tabular-nums whitespace-nowrap">
                          {a.lastScanAt ? formatShortDate(a.lastScanAt) : 'Pending scan'}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          )}

          {mode === 'applications' && (
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">Application / Package</th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">Publisher / Maintainer</th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">OS Platforms</th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">Detected Version(s)</th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">Sources</th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium text-right">Hosts</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {aggregatedApps.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-10 text-center text-slate-500 space-y-2">
                      <Package className="w-5 h-5 mx-auto text-slate-300" />
                      <div>No cataloged applications match the active filter.</div>
                      {hasActiveFilters && (
                        <button
                          type="button"
                          onClick={resetAllFilters}
                          className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                        >
                          Reset Filters
                        </button>
                      )}
                    </td>
                  </tr>
                ) : (
                  aggregatedApps.slice(startIdx, startIdx + pageSize).map((app) => (
                    <tr key={app.key} className="hover:bg-slate-50">
                      <td className="px-3.5 py-2.5 font-semibold text-slate-900">
                        <button
                          type="button"
                          onClick={() => {
                            setSearch(app.name);
                            setMode('per-machine');
                            setPage(1);
                          }}
                          className="text-left hover:text-blue-700 hover:underline"
                        >
                          {app.name}
                        </button>
                      </td>
                      <td className="px-3.5 py-2.5 text-slate-600">{app.vendor}</td>
                      <td className="px-3.5 py-2.5 text-slate-700 whitespace-nowrap">
                        {app.platforms.join(', ')}
                      </td>
                      <td className="px-3.5 py-2.5 font-mono text-slate-800 max-w-xs truncate" title={app.versions.join(', ')}>
                        {app.versions.slice(0, 3).join(', ')}
                        {app.versions.length > 3 ? ` (+${app.versions.length - 3})` : ''}
                      </td>
                      <td className="px-3.5 py-2.5 text-slate-500 whitespace-nowrap">
                        {app.sourceCategories.join(', ')}
                      </td>
                      <td className="px-3.5 py-2.5 text-right font-mono tabular-nums font-semibold text-slate-900">
                        {app.hostIds.length}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          )}

          {mode === 'per-machine' && (
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">Endpoint</th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">Platform</th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">Software / Package</th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">Publisher</th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">Version</th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">Source</th>
                  <th scope="col" className="px-3.5 py-2.5 font-medium">Arch / Size</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredPerMachineRows.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-4 py-10 text-center text-slate-500 space-y-2">
                      <Package className="w-5 h-5 mx-auto text-slate-300" />
                      <div>No installed packages match your search criteria.</div>
                      {hasActiveFilters && (
                        <button
                          type="button"
                          onClick={resetAllFilters}
                          className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                        >
                          Reset Filters
                        </button>
                      )}
                    </td>
                  </tr>
                ) : (
                  filteredPerMachineRows.slice(startIdx, startIdx + pageSize).map(({ sw, host, platform }) => (
                    <tr key={sw.id} className="hover:bg-slate-50">
                      <td className="px-3.5 py-2.5 font-mono">
                        {host ? (
                          <button
                            type="button"
                            onClick={() => onSelectAsset(host)}
                            className="font-semibold text-blue-700 hover:underline text-left"
                          >
                            {host.hostname}
                          </button>
                        ) : (
                          <span className="text-slate-500">{sw.assetId}</span>
                        )}
                      </td>
                      <td className="px-3.5 py-2.5 text-slate-700 whitespace-nowrap">{platform}</td>
                      <td className="px-3.5 py-2.5 font-medium text-slate-900">{sw.name}</td>
                      <td className="px-3.5 py-2.5 text-slate-600">{sw.vendor}</td>
                      <td className="px-3.5 py-2.5 font-mono tabular-nums text-slate-800">{sw.version}</td>
                      <td className="px-3.5 py-2.5 text-slate-500 whitespace-nowrap">
                        {sw.source || sw.sourceCategory || 'On-Device'}
                      </td>
                      <td className="px-3.5 py-2.5 font-mono text-slate-500 tabular-nums whitespace-nowrap">
                        {[sw.architecture, sw.sizeMb ? `${sw.sizeMb} MB` : '']
                          .filter(Boolean)
                          .join(' · ') || '—'}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Pagination */}
      <div className="flex items-center justify-between text-xs text-slate-600 bg-white border border-slate-200 rounded-lg px-4 py-2.5">
        <span className="tabular-nums">
          Showing {activeTotalCount === 0 ? 0 : startIdx + 1}–
          {Math.min(startIdx + pageSize, activeTotalCount)} of {activeTotalCount} row(s)
        </span>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={currentPage <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            className="p-1.5 rounded border border-slate-200 disabled:opacity-40 hover:bg-slate-50"
          >
            <ChevronLeft className="w-4 h-4" />
          </button>
          <span className="px-2 font-mono tabular-nums">
            {currentPage} / {totalPages}
          </span>
          <button
            type="button"
            disabled={currentPage >= totalPages}
            onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            className="p-1.5 rounded border border-slate-200 disabled:opacity-40 hover:bg-slate-50"
          >
            <ChevronRight className="w-4 h-4" />
          </button>
        </div>
      </div>
    </div>
  );
}
