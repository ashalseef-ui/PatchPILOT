import {
  ArrowUpDown,
  Bookmark,
  ChevronLeft,
  ChevronRight,
  Plus,
  RefreshCw,
  Search,
  Server,
  Upload,
} from 'lucide-react';
import React, { useEffect, useMemo, useState } from 'react';
import type { Asset, AssetType, ConnectionMethod } from '../../shared/types.ts';
import type { WorkspacePayload } from '../api.ts';
import { formatShortDate, StatusBadge } from './StatusBadge.tsx';

export function AssetsView({
  workspace,
  canOperate,
  initialFilters,
  onSelectAsset,
  onDiscoverLocal,
  onDiscover,
  onCreateAsset,
  onImportCsv,
  onBulkAssignRing,
  onSaveFilter,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  initialFilters?: Record<string, string>;
  onSelectAsset: (asset: Asset) => void;
  onDiscoverLocal: () => Promise<void>;
  onDiscover: (assetIds?: string[]) => Promise<void>;
  onCreateAsset: (payload: Partial<Asset>) => Promise<void>;
  onImportCsv: (
    rows: Array<{
      hostname: string;
      ip: string;
      assetType: AssetType;
      site?: string;
      department?: string;
      osOrFirmwareVersion?: string;
    }>
  ) => Promise<void>;
  onBulkAssignRing: (assetIds: string[], ringId: string) => Promise<void>;
  onSaveFilter: (view: string, name: string, criteria: Record<string, string>) => Promise<void>;
}) {
  const [search, setSearch] = useState(initialFilters?.search || '');
  const [typeFilter, setTypeFilter] = useState(initialFilters?.assetType || 'ALL');
  const [siteFilter, setSiteFilter] = useState(initialFilters?.site || 'ALL');
  const [departmentFilter, setDepartmentFilter] = useState(initialFilters?.department || 'ALL');
  const [healthFilter, setHealthFilter] = useState(initialFilters?.health || 'ALL');
  const [supportFilter, setSupportFilter] = useState(initialFilters?.support || 'ALL');
  const [sortBy, setSortBy] = useState<'hostname' | 'site' | 'criticality' | 'health'>('hostname');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');
  const [page, setPage] = useState(1);
  const pageSize = 15;

  useEffect(() => {
    if (!initialFilters) return;
    setSearch(initialFilters.search || '');
    setTypeFilter(initialFilters.assetType || 'ALL');
    setSiteFilter(initialFilters.site || 'ALL');
    setDepartmentFilter(initialFilters.department || 'ALL');
    setHealthFilter(initialFilters.health || 'ALL');
    setSupportFilter(initialFilters.support || 'ALL');
    setPage(1);
  }, [initialFilters]);

  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [bulkRingId, setBulkRingId] = useState('ring-pilot');
  const [busy, setBusy] = useState(false);

  const [showAddModal, setShowAddModal] = useState(false);
  const [showCsvModal, setShowCsvModal] = useState(false);

  const [newHostname, setNewHostname] = useState('');
  const [newIp, setNewIp] = useState('');
  const [newType, setNewType] = useState<AssetType>('Linux Server');
  const [newSite, setNewSite] = useState('Primary Site');
  const [newMethod, setNewMethod] = useState<ConnectionMethod>('SSH');
  const [newOs, setNewOs] = useState('');
  const [csvText, setCsvText] = useState('');

  const sites = useMemo(
    () => Array.from(new Set(workspace.assets.map((a) => a.site))).sort(),
    [workspace.assets]
  );
  const departments = useMemo(
    () => Array.from(new Set(workspace.assets.map((a) => a.department))).sort(),
    [workspace.assets]
  );
  const assetTypes = useMemo(
    () => Array.from(new Set(workspace.assets.map((a) => a.assetType))).sort(),
    [workspace.assets]
  );

  const hasActiveFilters =
    Boolean(search.trim()) ||
    typeFilter !== 'ALL' ||
    siteFilter !== 'ALL' ||
    departmentFilter !== 'ALL' ||
    healthFilter !== 'ALL' ||
    supportFilter !== 'ALL';

  const resetAllFilters = () => {
    setSearch('');
    setTypeFilter('ALL');
    setSiteFilter('ALL');
    setDepartmentFilter('ALL');
    setHealthFilter('ALL');
    setSupportFilter('ALL');
    setPage(1);
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return workspace.assets
      .filter((a) => {
        if (
          q &&
          !a.hostname.toLowerCase().includes(q) &&
          !a.ipAddresses.some((ip) => ip.includes(q)) &&
          !a.osOrFirmwareVersion.toLowerCase().includes(q) &&
          !a.department.toLowerCase().includes(q) &&
          !a.serialNumber.toLowerCase().includes(q)
        ) {
          return false;
        }
        if (typeFilter !== 'ALL' && a.assetType !== typeFilter) return false;
        if (siteFilter !== 'ALL' && a.site !== siteFilter) return false;
        if (departmentFilter !== 'ALL' && a.department !== departmentFilter) return false;
        if (healthFilter === 'UnreachableOrStale') {
          if (a.connectorHealth !== 'Unreachable' && a.connectorHealth !== 'Stale') return false;
        } else if (healthFilter !== 'ALL' && a.connectorHealth !== healthFilter) {
          return false;
        }
        if (supportFilter === 'EOL') {
          if (a.supportStatus !== 'End of Life' && a.supportStatus !== 'End of Support Soon') {
            return false;
          }
        } else if (supportFilter === 'Supported' && a.supportStatus !== 'Supported') {
          return false;
        }
        return true;
      })
      .sort((a, b) => {
        const valA =
          sortBy === 'hostname'
            ? a.hostname
            : sortBy === 'site'
              ? a.site
              : sortBy === 'criticality'
                ? a.criticality
                : a.connectorHealth;
        const valB =
          sortBy === 'hostname'
            ? b.hostname
            : sortBy === 'site'
              ? b.site
              : sortBy === 'criticality'
                ? b.criticality
                : b.connectorHealth;
        return sortDir === 'asc' ? valA.localeCompare(valB) : valB.localeCompare(valA);
      });
  }, [
    workspace.assets,
    search,
    typeFilter,
    siteFilter,
    departmentFilter,
    healthFilter,
    supportFilter,
    sortBy,
    sortDir,
  ]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const currentPage = Math.min(page, totalPages);
  const pageItems = filtered.slice((currentPage - 1) * pageSize, currentPage * pageSize);

  const toggleSort = (col: typeof sortBy) => {
    if (sortBy === col) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortBy(col);
      setSortDir('asc');
    }
  };

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const toggleSelectPage = () => {
    const pageIds = pageItems.map((a) => a.id);
    const allSelected = pageIds.every((id) => selectedIds.includes(id));
    if (allSelected) {
      setSelectedIds((prev) => prev.filter((id) => !pageIds.includes(id)));
    } else {
      setSelectedIds((prev) => Array.from(new Set([...prev, ...pageIds])));
    }
  };

  const savedAssetFilters = workspace.savedFilters.filter((f) => f.view === 'assets');

  return (
    <div className="space-y-4">
      {/* Toolbar & Actions */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 bg-white border border-slate-200 rounded-lg p-3.5">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-slate-600">Saved views:</span>
          <button
            onClick={resetAllFilters}
            className="px-2.5 py-1 text-xs rounded border border-slate-200 bg-slate-50 hover:bg-slate-100 text-slate-800"
          >
            All ({workspace.assets.length})
          </button>
          {savedAssetFilters.map((sf) => (
            <button
              key={sf.id}
              onClick={() => {
                setSearch(sf.criteria.search || '');
                setTypeFilter(sf.criteria.assetType || 'ALL');
                setDepartmentFilter(sf.criteria.department || 'ALL');
                setHealthFilter(sf.criteria.health || 'ALL');
                setSupportFilter(sf.criteria.support || 'ALL');
                setSiteFilter(sf.criteria.site || 'ALL');
                setPage(1);
              }}
              className="px-2.5 py-1 text-xs rounded border border-slate-200 bg-white hover:bg-slate-50 text-slate-700"
            >
              {sf.name}
            </button>
          ))}
          {hasActiveFilters && (
            <button
              onClick={resetAllFilters}
              className="px-2.5 py-1 text-xs rounded border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 font-medium"
            >
              Reset Filters
            </button>
          )}
        </div>

        {canOperate && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                try {
                  await onDiscoverLocal();
                } finally {
                  setBusy(false);
                }
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 disabled:opacity-50 whitespace-nowrap"
            >
              <Server className="w-3.5 h-3.5" />
              <span>Discover Local Host</span>
            </button>
            <button
              disabled={busy || workspace.assets.length === 0}
              onClick={async () => {
                setBusy(true);
                try {
                  await onDiscover(undefined);
                } finally {
                  setBusy(false);
                }
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Probe Fleet</span>
            </button>
            <button
              onClick={() => setShowAddModal(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Register Asset</span>
            </button>
            <button
              onClick={() => setShowCsvModal(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 whitespace-nowrap"
            >
              <Upload className="w-3.5 h-3.5" />
              <span>CSV Import</span>
            </button>
          </div>
        )}
      </div>

      {/* Filters */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 bg-white border border-slate-200 rounded-lg p-3.5">
        <div className="lg:col-span-2 relative">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search hostname, IP, serial, OS/firmware..."
            className="w-full pl-9 pr-3 py-1.5 text-xs rounded-lg border border-slate-300 bg-white focus:outline-none focus:border-blue-600"
          />
        </div>
        <select
          aria-label="Filter by asset type"
          value={typeFilter}
          onChange={(e) => {
            setTypeFilter(e.target.value);
            setPage(1);
          }}
          className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
        >
          <option value="ALL">All Asset Types</option>
          {assetTypes.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>
        <select
          aria-label="Filter by site"
          value={siteFilter}
          onChange={(e) => {
            setSiteFilter(e.target.value);
            setPage(1);
          }}
          className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
        >
          <option value="ALL">All Sites</option>
          {sites.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <select
          aria-label="Filter by department"
          value={departmentFilter}
          onChange={(e) => {
            setDepartmentFilter(e.target.value);
            setPage(1);
          }}
          className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
        >
          <option value="ALL">All Departments</option>
          {departments.map((d) => (
            <option key={d} value={d}>
              {d}
            </option>
          ))}
        </select>
        <select
          aria-label="Filter by connector health"
          value={healthFilter}
          onChange={(e) => {
            setHealthFilter(e.target.value);
            setPage(1);
          }}
          className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
        >
          <option value="ALL">All Connector Health</option>
          <option value="Healthy">Healthy</option>
          <option value="UnreachableOrStale">Unreachable &amp; Stale</option>
          <option value="Unreachable">Unreachable Only</option>
          <option value="Stale">Stale Only</option>
        </select>
        <select
          aria-label="Filter by lifecycle support status"
          value={supportFilter}
          onChange={(e) => {
            setSupportFilter(e.target.value);
            setPage(1);
          }}
          className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
        >
          <option value="ALL">All Lifecycle States</option>
          <option value="Supported">Supported Only</option>
          <option value="EOL">EOL / Support Ending Soon</option>
        </select>
        <button
          onClick={() => {
            const label = `${siteFilter === 'ALL' ? 'All Sites' : siteFilter} / ${
              typeFilter === 'ALL' ? 'All Types' : typeFilter
            }`;
            onSaveFilter('assets', label, {
              search,
              assetType: typeFilter,
              site: siteFilter,
              department: departmentFilter,
              health: healthFilter,
              support: supportFilter,
            });
          }}
          className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-slate-50 hover:bg-slate-100 text-slate-700 whitespace-nowrap"
        >
          <Bookmark className="w-3.5 h-3.5" />
          <span>Save Filter</span>
        </button>
      </div>

      {/* Bulk Action Bar */}
      {selectedIds.length > 0 && canOperate && (
        <div className="flex flex-wrap items-center justify-between gap-3 bg-blue-50 border border-blue-200 rounded-lg px-4 py-2.5 text-xs">
          <span className="font-semibold text-blue-900 tabular-nums">
            {selectedIds.length} asset(s) selected
          </span>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={bulkRingId}
              onChange={(e) => setBulkRingId(e.target.value)}
              className="rounded border border-blue-300 bg-white px-2 py-1 text-xs"
            >
              {workspace.rings.map((r) => (
                <option key={r.id} value={r.id}>
                  Ring: {r.name}
                </option>
              ))}
            </select>
            <button
              onClick={async () => {
                await onBulkAssignRing(selectedIds, bulkRingId);
                setSelectedIds([]);
              }}
              className="px-3 py-1 rounded bg-blue-700 text-white font-medium hover:bg-blue-800"
            >
              Assign Ring
            </button>
            <button
              onClick={async () => {
                await onDiscover(selectedIds);
                setSelectedIds([]);
              }}
              className="px-3 py-1 rounded border border-blue-300 bg-white text-blue-900 font-medium hover:bg-blue-100"
            >
              Probe Selected
            </button>
            <button
              onClick={() => setSelectedIds([])}
              className="px-2 py-1 text-slate-600 hover:text-slate-900"
            >
              Clear
            </button>
          </div>
        </div>
      )}

      {/* Desktop Table */}
      <div className="hidden md:block rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th className="px-3 py-2.5 w-9">
                  <input
                    type="checkbox"
                    aria-label="Select page assets"
                    checked={
                      pageItems.length > 0 && pageItems.every((a) => selectedIds.includes(a.id))
                    }
                    onChange={toggleSelectPage}
                  />
                </th>
                <th className="px-3 py-2.5 font-medium">
                  <button
                    onClick={() => toggleSort('hostname')}
                    className="inline-flex items-center gap-1 hover:text-slate-900"
                  >
                    <span>Hostname / IP</span>
                    <ArrowUpDown className="w-3 h-3" />
                  </button>
                </th>
                <th className="px-3 py-2.5 font-medium">Type &amp; Model</th>
                <th className="px-3 py-2.5 font-medium">OS / Firmware</th>
                <th className="px-3 py-2.5 font-medium">
                  <button
                    onClick={() => toggleSort('site')}
                    className="inline-flex items-center gap-1 hover:text-slate-900"
                  >
                    <span>Site · Ring</span>
                    <ArrowUpDown className="w-3 h-3" />
                  </button>
                </th>
                <th className="px-3 py-2.5 font-medium">
                  <button
                    onClick={() => toggleSort('health')}
                    className="inline-flex items-center gap-1 hover:text-slate-900"
                  >
                    <span>Health</span>
                    <ArrowUpDown className="w-3 h-3" />
                  </button>
                </th>
                <th className="px-3 py-2.5 font-medium">Lifecycle</th>
                <th className="px-3 py-2.5 font-medium">Last Scan</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {pageItems.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-slate-500 space-y-2">
                    <div>No assets match your active filters.</div>
                    {hasActiveFilters && (
                      <button
                        onClick={resetAllFilters}
                        className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                      >
                        Reset Filters
                      </button>
                    )}
                  </td>
                </tr>
              ) : (
                pageItems.map((asset) => {
                  const ring = workspace.rings.find((r) => r.id === asset.ringId);
                  return (
                    <tr key={asset.id} className="hover:bg-slate-50">
                      <td className="px-3 py-2.5">
                        <input
                          type="checkbox"
                          checked={selectedIds.includes(asset.id)}
                          onChange={() => toggleSelect(asset.id)}
                          aria-label={`Select ${asset.hostname}`}
                        />
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex items-center gap-1.5">
                          <button
                            onClick={() => onSelectAsset(asset)}
                            className="font-mono font-semibold text-blue-700 hover:underline"
                          >
                            {asset.hostname}
                          </button>
                        </div>
                        <div className="font-mono text-[11px] text-slate-500 tabular-nums">
                          {asset.ipAddresses[0]} · {asset.department}
                        </div>
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="font-medium text-slate-900">{asset.assetType}</div>
                        <div className="text-[11px] text-slate-500">
                          {asset.manufacturer} {asset.model}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-slate-800 max-w-[200px] truncate">
                        {asset.osOrFirmwareVersion}
                      </td>
                      <td className="px-3 py-2.5 text-slate-700">
                        {asset.site} · {ring?.name ?? asset.ringId}
                        <div className="text-[11px] text-slate-500">{asset.criticality}</div>
                      </td>
                      <td className="px-3 py-2.5">
                        <StatusBadge label={asset.connectorHealth} compact />
                        {asset.discoveryError && (
                          <div className="text-[11px] text-red-700 truncate max-w-[180px] mt-0.5">
                            {asset.discoveryError}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2.5">
                        <StatusBadge label={asset.supportStatus} compact />
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-slate-600 tabular-nums whitespace-nowrap">
                        {formatShortDate(asset.lastScanAt)}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Mobile Card Stack */}
      <div className="md:hidden space-y-2.5">
        {pageItems.length === 0 ? (
          <div className="rounded-lg border border-slate-200 bg-white p-6 text-center text-xs text-slate-500 space-y-2">
            <div>No assets match your active filters.</div>
            {hasActiveFilters && (
              <button
                onClick={resetAllFilters}
                className="px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 font-medium"
              >
                Reset Filters
              </button>
            )}
          </div>
        ) : (
          pageItems.map((asset) => {
            const ring = workspace.rings.find((r) => r.id === asset.ringId);
            return (
              <div
                key={asset.id}
                className="rounded-lg border border-slate-200 bg-white p-3.5 space-y-2"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <input
                      type="checkbox"
                      checked={selectedIds.includes(asset.id)}
                      onChange={() => toggleSelect(asset.id)}
                    />
                    <button
                      onClick={() => onSelectAsset(asset)}
                      className="font-mono text-sm font-semibold text-blue-700 truncate"
                    >
                      {asset.hostname}
                    </button>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <StatusBadge label={asset.connectorHealth} compact />
                    {asset.supportStatus !== 'Supported' && (
                      <StatusBadge label={asset.supportStatus} compact />
                    )}
                  </div>
                </div>
                <div className="text-xs text-slate-600">
                  {asset.assetType} · {asset.site} · {ring?.name} ·{' '}
                  <span className="font-mono">{asset.ipAddresses[0]}</span>
                </div>
                <div className="text-xs font-mono text-slate-800 truncate">
                  {asset.osOrFirmwareVersion}
                </div>
                {asset.discoveryError && (
                  <div className="text-[11px] text-red-700 font-mono">{asset.discoveryError}</div>
                )}
              </div>
            );
          })
        )}
      </div>

      {/* Pagination */}
      <div className="flex items-center justify-between text-xs text-slate-600 bg-white border border-slate-200 rounded-lg px-4 py-2.5">
        <span className="tabular-nums">
          Showing {(currentPage - 1) * pageSize + (pageItems.length ? 1 : 0)}–
          {(currentPage - 1) * pageSize + pageItems.length} of {filtered.length} assets
        </span>
        <div className="flex items-center gap-1.5">
          <button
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
            disabled={currentPage >= totalPages}
            onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            className="p-1.5 rounded border border-slate-200 disabled:opacity-40 hover:bg-slate-50"
          >
            <ChevronRight className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Manual Asset Modal */}
      {showAddModal && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) setShowAddModal(false);
          }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-md rounded-lg bg-white border border-slate-200 p-5 space-y-4 shadow-xl">
            <h3 className="text-base font-semibold text-slate-900">Register Infrastructure Asset</h3>
            <p className="text-xs text-slate-500">
              Probing <span className="font-mono">localhost</span> or{' '}
              <span className="font-mono">127.0.0.1</span> inspects the PatchPilot server host
              (use <span className="font-mono">host:port</span> to probe a specific TCP port, or
              install the On-Premises Connector to inventory your own workstation).
            </p>
            <div className="space-y-3 text-xs">
              <div>
                <label className="block font-medium text-slate-700 mb-1">Hostname *</label>
                <input
                  value={newHostname}
                  onChange={(e) => {
                    const val = e.target.value;
                    setNewHostname(val);
                    if (['localhost', '127.0.0.1', '::1'].includes(val.trim().toLowerCase())) {
                      setNewMethod('Local Host Agent');
                    }
                  }}
                  placeholder="e.g. prod-api-01 or localhost"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">IP / DNS Target *</label>
                <input
                  value={newIp}
                  onChange={(e) => {
                    const val = e.target.value;
                    setNewIp(val);
                    if (['localhost', '127.0.0.1', '::1'].includes(val.trim().toLowerCase())) {
                      setNewMethod('Local Host Agent');
                    }
                  }}
                  placeholder="e.g. 192.168.1.50, 127.0.0.1, or api.example.com"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
                />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block font-medium text-slate-700 mb-1">Asset Type</label>
                  <select
                    value={newType}
                    onChange={(e) => setNewType(e.target.value as AssetType)}
                    className="w-full rounded-lg border border-slate-300 px-2.5 py-2"
                  >
                    {[
                      'Linux Server',
                      'Windows Server',
                      'Windows Desktop',
                      'Network Switch',
                      'Firewall',
                      'Router',
                      'Wireless AP',
                      'Storage Array',
                      'Hypervisor',
                      'UPS',
                      'Backup Appliance',
                    ].map((t) => (
                      <option key={t} value={t}>
                        {t}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block font-medium text-slate-700 mb-1">Connection Method</label>
                  <select
                    value={newMethod}
                    onChange={(e) => setNewMethod(e.target.value as ConnectionMethod)}
                    className="w-full rounded-lg border border-slate-300 px-2.5 py-2"
                  >
                    {[
                      'SSH',
                      'Local Host Agent',
                      'Vendor REST API',
                      'AD / WinRM',
                      'WMI / CIM',
                      'SNMPv3',
                      'Manual / CSV',
                    ].map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block font-medium text-slate-700 mb-1">Site</label>
                  <input
                    value={newSite}
                    onChange={(e) => setNewSite(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-2.5 py-2"
                  />
                </div>
                <div>
                  <label className="block font-medium text-slate-700 mb-1">OS / Firmware</label>
                  <input
                    value={newOs}
                    onChange={(e) => setNewOs(e.target.value)}
                    placeholder="e.g. Ubuntu 24.04"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
                  />
                </div>
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setShowAddModal(false)}
                className="px-3.5 py-2 text-xs rounded-lg border border-slate-300 text-slate-700"
              >
                Cancel
              </button>
              <button
                disabled={!newHostname.trim() || !newIp.trim()}
                onClick={async () => {
                  if (!newHostname.trim() || !newIp.trim()) return;
                  await onCreateAsset({
                    hostname: newHostname.trim(),
                    ipAddresses: [newIp.trim()],
                    assetType: newType,
                    connectionMethod: newMethod,
                    site: newSite,
                    osOrFirmwareVersion: newOs || 'Unknown',
                  });
                  setNewHostname('');
                  setNewIp('');
                  setNewOs('');
                  setShowAddModal(false);
                }}
                className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45"
              >
                Save Asset
              </button>
            </div>
          </div>
        </div>
      )}

      {/* CSV Import Modal */}
      {showCsvModal && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) setShowCsvModal(false);
          }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-lg rounded-lg bg-white border border-slate-200 p-5 space-y-4 shadow-xl">
            <h3 className="text-base font-semibold text-slate-900">Import Assets via CSV</h3>
            <p className="text-xs text-slate-600">
              Format: <span className="font-mono">hostname,ip,assetType,site,department,osOrFirmware</span>. Imported assets start as Stale/Unscanned until verified by a connectivity probe.
            </p>
            <textarea
              rows={5}
              value={csvText}
              onChange={(e) => setCsvText(e.target.value)}
              placeholder="srv-app-01,192.168.10.20,Linux Server,Primary Site,Platform,Ubuntu 24.04 LTS"
              className="w-full rounded-lg border border-slate-300 p-3 font-mono text-xs"
            />
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setShowCsvModal(false)}
                className="px-3.5 py-2 text-xs rounded-lg border border-slate-300 text-slate-700"
              >
                Cancel
              </button>
              <button
                disabled={!csvText.trim()}
                onClick={async () => {
                  const rows = csvText
                    .split('\n')
                    .map((l) => l.trim())
                    .filter(Boolean)
                    .map((line) => {
                      const [hostname, ip, assetType, site, department, osOrFirmwareVersion] = line
                        .split(',')
                        .map((s) => s.trim());
                      return {
                        hostname,
                        ip,
                        assetType: (assetType as AssetType) || 'Windows Server',
                        site,
                        department,
                        osOrFirmwareVersion,
                      };
                    });
                  if (rows.length === 0) return;
                  await onImportCsv(rows);
                  setShowCsvModal(false);
                }}
                className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45"
              >
                Import CSV
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
