import {
  Bookmark,
  ChevronDown,
  ChevronsDownUp,
  ChevronsUpDown,
  Download,
  Filter,
  FolderKanban,
  Layers,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Server,
  Sparkles,
  Trash2,
  Undo2,
  Upload,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type { Asset, AssetType, Criticality, EnvironmentType } from '../../shared/types.ts';
import { api, type WorkspacePayload } from '../api.ts';
import {
  buildSoftwareCountMap,
  downloadAssetsCsv,
  extractDomainName,
  extractSubnetCidr,
  filterAssets,
  groupAssets,
  sortAssets,
  type AssetGroupByField,
  type AssetSortField,
} from '../utils/assetManagement.ts';
import { AssetAutoGroupModal } from './AssetAutoGroupModal.tsx';
import { AssetBulkBar } from './AssetBulkBar.tsx';
import { AssetsTable } from './assets/AssetsTable.tsx';
import { ImportCsvModal } from './assets/ImportCsvModal.tsx';
import { ManageGroupsModal } from './assets/ManageGroupsModal.tsx';
import { RegisterAssetModal } from './assets/RegisterAssetModal.tsx';

interface FilterState {
  search: string;
  assetType: string;
  groupTag: string;
  subGroupTag: string;
  subnet: string;
  site: string;
  department: string;
  environment: string;
  criticality: string;
  health: string;
  support: string;
}

const DEFAULT_FILTERS: FilterState = {
  search: '',
  assetType: 'ALL',
  groupTag: 'ALL',
  subGroupTag: 'ALL',
  subnet: 'ALL',
  site: 'ALL',
  department: 'ALL',
  environment: 'ALL',
  criticality: 'ALL',
  health: 'ALL',
  support: 'ALL',
};

const criteriaToFilterState = (c?: Record<string, string>): FilterState => ({
  search: c?.search || '',
  assetType: c?.assetType || 'ALL',
  groupTag: c?.groupTag || 'ALL',
  subGroupTag: c?.subGroupTag || 'ALL',
  subnet: c?.subnet || 'ALL',
  site: c?.site || 'ALL',
  department: c?.department || 'ALL',
  environment: c?.environment || 'ALL',
  criticality: c?.criticality || 'ALL',
  health: c?.health || 'ALL',
  support: c?.support || 'ALL',
});

const SECONDARY_KEYS: Array<keyof FilterState> = [
  'subGroupTag', 'subnet', 'site', 'department', 'environment', 'criticality', 'support',
];

export function AssetsView({
  workspace,
  canOperate,
  initialFilters,
  onSelectAsset,
  onDiscoverLocal,
  onDiscover,
  onCreateAsset,
  onImportCsv,
  onBulkUpdateAssets,
  onBulkDeleteAssets,
  onAutoGroupAssets,
  onSaveFilter,
  onRefreshWorkspace,
  onNotify,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  initialFilters?: Record<string, string>;
  onSelectAsset: (asset: Asset) => void;
  onDiscoverLocal: () => Promise<void>;
  onDiscover: (assetIds?: string[]) => Promise<boolean>;
  onCreateAsset: (payload: Partial<Asset>) => Promise<void>;
  onImportCsv: (rows: Array<{ hostname: string; ip: string; assetType: AssetType; site?: string; department?: string; osOrFirmwareVersion?: string }>) => Promise<void>;
  onBulkUpdateAssets: (payload: {
    assetIds: string[]; groupTag?: string; subGroupTag?: string; site?: string; department?: string;
    environment?: EnvironmentType; criticality?: Criticality; ringId?: string; addTag?: string; credentialRefId?: string | null;
  }) => Promise<void>;
  onBulkDeleteAssets: (assetIds: string[]) => Promise<void>;
  onAutoGroupAssets: (payload: { assignments: Array<{ assetId: string; groupTag: string; addTag?: string }>; strategyLabel: string }) => Promise<void>;
  onSaveFilter: (view: string, name: string, criteria: Record<string, string>) => Promise<void>;
  onRefreshWorkspace?: () => Promise<void>;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [filters, setFilters] = useState<FilterState>(() => criteriaToFilterState(initialFilters));
  const [sortBy, setSortBy] = useState<AssetSortField>('hostname');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');
  const [groupBy, setGroupBy] = useState<AssetGroupByField>('none');
  const [collapsedGroups, setCollapsedGroups] = useState<Set<string>>(new Set());
  const [page, setPage] = useState(1);
  const pageSize = 25;

  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [showAddModal, setShowAddModal] = useState(false);
  const [showCsvModal, setShowCsvModal] = useState(false);
  const [showAutoGroupModal, setShowAutoGroupModal] = useState(false);
  const [showManageGroupsModal, setShowManageGroupsModal] = useState(false);
  const [showMoreFilters, setShowMoreFilters] = useState(false);
  const [editingFilterId, setEditingFilterId] = useState<string | null>(null);
  const [editingFilterName, setEditingFilterName] = useState('');

  const updateFilter = <K extends keyof FilterState>(key: K, value: FilterState[K]) => {
    setFilters((prev) => ({ ...prev, [key]: value }));
    setPage(1);
  };

  useEffect(() => {
    const validIds = new Set(workspace.assets.map((a) => a.id));
    setSelectedIds((prev) => {
      const next = prev.filter((id) => validIds.has(id));
      return next.length === prev.length ? prev : next;
    });
  }, [workspace.assets]);

  useEffect(() => {
    if (!initialFilters) return;
    setFilters(criteriaToFilterState(initialFilters));
    setPage(1);
  }, [initialFilters]);

  const softwareCountMap = useMemo(() => buildSoftwareCountMap(workspace.installedSoftware), [workspace.installedSoftware]);
  const existingGroups = useMemo(() => Array.from(new Set(workspace.assets.map((a) => a.groupTag?.trim()).filter(Boolean) as string[])).sort(), [workspace.assets]);
  const existingSubGroups = useMemo(() => Array.from(new Set(workspace.assets.map((a) => a.subGroupTag?.trim()).filter(Boolean) as string[])).sort(), [workspace.assets]);
  const subnets = useMemo(() => Array.from(new Set(workspace.assets.map((a) => extractSubnetCidr(a, 24)))).sort(), [workspace.assets]);
  const sites = useMemo(() => Array.from(new Set(workspace.assets.map((a) => a.site))).sort(), [workspace.assets]);
  const departments = useMemo(() => Array.from(new Set(workspace.assets.map((a) => a.department))).sort(), [workspace.assets]);
  const assetTypes = useMemo(() => Array.from(new Set(workspace.assets.map((a) => a.assetType))).sort(), [workspace.assets]);

  const summary = useMemo(() => {
    let grouped = 0;
    let attention = 0;
    const subnetSet = new Set<string>();
    const domainSet = new Set<string>();
    for (const a of workspace.assets) {
      if (a.groupTag?.trim()) grouped++;
      if (a.connectorHealth === 'Unreachable' || a.connectorHealth === 'Stale') attention++;
      const s = extractSubnetCidr(a, 24);
      if (s !== 'No IPv4') subnetSet.add(s);
      const d = extractDomainName(a);
      if (d !== 'Standalone / Unknown') domainSet.add(d);
    }
    const total = workspace.assets.length;
    return { total, grouped, ungrouped: total - grouped, groupedPct: total > 0 ? Math.round((grouped / total) * 100) : 0, uniqueSubnets: subnetSet.size, uniqueDomains: domainSet.size, attention };
  }, [workspace.assets]);

  const activeSecondaryCount = SECONDARY_KEYS.filter((k) => filters[k] !== 'ALL').length;
  const hasActiveFilters = Boolean(filters.search.trim()) || (Object.keys(DEFAULT_FILTERS) as Array<keyof FilterState>).some((k) => k !== 'search' && filters[k] !== 'ALL');

  const resetAllFilters = () => {
    setFilters(DEFAULT_FILTERS);
    setPage(1);
  };

  const filtered = useMemo(
    () => filterAssets(workspace.assets, workspace.installedSoftware, filters),
    [workspace.assets, workspace.installedSoftware, filters]
  );

  const sorted = useMemo(() => sortAssets(filtered, sortBy, sortDir, softwareCountMap), [filtered, sortBy, sortDir, softwareCountMap]);
  const totalPages = Math.max(1, Math.ceil(sorted.length / pageSize));
  const currentPage = Math.min(page, totalPages);
  const visibleAssets = groupBy === 'none' ? sorted.slice((currentPage - 1) * pageSize, currentPage * pageSize) : sorted;
  const groupedBuckets = useMemo(() => groupAssets(visibleAssets, groupBy, workspace.rings), [visibleAssets, groupBy, workspace.rings]);

  const toggleSort = (col: AssetSortField) => {
    if (sortBy === col) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    else { setSortBy(col); setSortDir('asc'); }
  };
  const toggleSelect = (id: string) => setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  const toggleSelectMany = (ids: string[]) => {
    const allIn = ids.length > 0 && ids.every((id) => selectedIds.includes(id));
    setSelectedIds((prev) => (allIn ? prev.filter((id) => !ids.includes(id)) : Array.from(new Set([...prev, ...ids]))));
  };
  const toggleGroupCollapse = (key: string) => setCollapsedGroups((prev) => {
    const next = new Set(prev);
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });

  const savedAssetFilters = workspace.savedFilters.filter((f) => f.view === 'assets');
  const allFilteredSelected = sorted.length > 0 && sorted.every((a) => selectedIds.includes(a.id));

  const secondarySelectConfigs: Array<{ key: keyof FilterState; label: string; allLabel: string; extra?: Array<[string, string]>; values: string[]; mono?: boolean }> = [
    { key: 'subGroupTag', label: 'Filter by sub-group', allLabel: 'All Sub-Groups', extra: [['__NONE__', 'No Sub-Group']], values: existingSubGroups },
    { key: 'subnet', label: 'Filter by subnet /24', allLabel: 'All Subnets', values: subnets, mono: true },
    { key: 'site', label: 'Filter by site', allLabel: 'All Sites', values: sites },
    { key: 'department', label: 'Filter by department', allLabel: 'All Depts', values: departments },
    { key: 'environment', label: 'Filter by environment', allLabel: 'All Envs', values: ['Production', 'Staging', 'Corporate', 'Lab'] },
    { key: 'criticality', label: 'Filter by criticality', allLabel: 'All Criticality', values: ['Critical', 'High', 'Medium', 'Low'] },
    { key: 'support', label: 'Filter by lifecycle support status', allLabel: 'All Lifecycle', extra: [['Supported', 'Supported'], ['EOL', 'EOL / Soon']], values: [] },
  ];

  const runBusy = async (fn: () => Promise<void>) => {
    setBusy(true);
    try { await fn(); } finally { setBusy(false); }
  };

  return (
    <div className="space-y-3">
      {/* Compact Fleet Summary & Quick Filters */}
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-slate-600 px-1">
        <button type="button" onClick={resetAllFilters} className="hover:text-slate-900 tabular-nums transition-colors">
          <span className="font-semibold text-slate-900">{summary.total}</span> total
          {sorted.length !== summary.total && <span className="text-slate-400"> ({sorted.length} shown)</span>}
        </button>
        <span aria-hidden="true" className="text-slate-200">·</span>
        <button type="button" onClick={() => { setGroupBy('groupTag'); updateFilter('groupTag', 'ALL'); setCollapsedGroups(new Set()); }} className="hover:text-slate-900 tabular-nums transition-colors">
          <span className="font-semibold text-slate-900">{summary.groupedPct}%</span> grouped ({existingGroups.length})
        </button>
        <span aria-hidden="true" className="text-slate-200">·</span>
        <button
          type="button"
          onClick={() => updateFilter('groupTag', filters.groupTag === '__UNGROUPED__' ? 'ALL' : '__UNGROUPED__')}
          className={`tabular-nums transition-colors ${filters.groupTag === '__UNGROUPED__' ? 'text-amber-700 font-semibold underline underline-offset-4' : summary.ungrouped > 0 ? 'text-amber-700 hover:underline' : 'hover:text-slate-900'}`}
        >
          <span className="font-semibold">{summary.ungrouped}</span> ungrouped
        </button>
        <span aria-hidden="true" className="text-slate-200">·</span>
        <button type="button" onClick={() => { setGroupBy('subnet24'); setCollapsedGroups(new Set()); }} className={`tabular-nums transition-colors ${groupBy === 'subnet24' ? 'text-blue-700 font-semibold underline underline-offset-4' : 'hover:text-slate-900'}`}>
          <span className="font-semibold text-slate-900">{summary.uniqueSubnets}</span> subnets
        </button>
        <span aria-hidden="true" className="text-slate-200">·</span>
        <button type="button" onClick={() => { setGroupBy('domain'); setCollapsedGroups(new Set()); }} className={`tabular-nums transition-colors ${groupBy === 'domain' ? 'text-blue-700 font-semibold underline underline-offset-4' : 'hover:text-slate-900'}`}>
          <span className="font-semibold text-slate-900">{summary.uniqueDomains}</span> domains
        </button>
        <span aria-hidden="true" className="text-slate-200">·</span>
        <button
          type="button"
          onClick={() => updateFilter('health', filters.health === 'UnreachableOrStale' ? 'ALL' : 'UnreachableOrStale')}
          className={`tabular-nums transition-colors ${filters.health === 'UnreachableOrStale' ? 'text-red-700 font-semibold underline underline-offset-4' : summary.attention > 0 ? 'text-red-700 hover:underline' : 'text-emerald-700 hover:underline'}`}
        >
          <span className="font-semibold">{summary.attention}</span> need attention
        </button>
      </div>

      {/* Toolbar: Saved Views + Manual Actions */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 bg-white border border-slate-200 rounded-lg p-3.5">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-slate-600">Views:</span>
          <button onClick={resetAllFilters} className="px-2.5 py-1 text-xs rounded border border-slate-200 bg-slate-50 hover:bg-slate-100 text-slate-800">
            All ({workspace.assets.length})
          </button>
          {savedAssetFilters.map((sf) => (
            <div key={sf.id} className="inline-flex items-center rounded border border-slate-200 bg-white overflow-hidden">
              {editingFilterId === sf.id ? (
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    const trimmed = editingFilterName.trim();
                    if (!trimmed) return;
                    try {
                      await api.updateSavedFilter(sf.id, { name: trimmed });
                      await onRefreshWorkspace?.();
                      setEditingFilterId(null);
                      onNotify?.(`Renamed saved filter to "${trimmed}".`);
                    } catch (err) {
                      onNotify?.(err instanceof Error ? err.message : 'Rename failed', true);
                    }
                  }}
                  className="flex items-center"
                >
                  <input autoFocus value={editingFilterName} onChange={(e) => setEditingFilterName(e.target.value)} onKeyDown={(e) => { if (e.key === 'Escape') setEditingFilterId(null); }} className="px-2 py-1 text-xs w-32 focus:outline-none" />
                  <button type="submit" className="px-2 py-1 text-[11px] font-medium text-blue-700 hover:bg-blue-50 border-l border-slate-200">Save</button>
                </form>
              ) : (
                <>
                  <button onClick={() => { setFilters(criteriaToFilterState(sf.criteria)); setPage(1); }} className="px-2.5 py-1 text-xs hover:bg-slate-50 text-slate-700">
                    {sf.name}
                  </button>
                  <button type="button" title="Rename saved filter" aria-label={`Rename filter ${sf.name}`} onClick={() => { setEditingFilterId(sf.id); setEditingFilterName(sf.name); }} className="px-1.5 py-1 text-slate-400 hover:text-blue-700 hover:bg-slate-50 border-l border-slate-100">
                    <Pencil className="w-3 h-3" />
                  </button>
                  <button
                    type="button"
                    title="Delete saved filter"
                    aria-label={`Delete filter ${sf.name}`}
                    onClick={async () => {
                      try {
                        await api.deleteSavedFilter(sf.id);
                        await onRefreshWorkspace?.();
                        onNotify?.(`Deleted saved filter "${sf.name}".`);
                      } catch (err) {
                        onNotify?.(err instanceof Error ? err.message : 'Delete failed', true);
                      }
                    }}
                    className="px-1.5 py-1 text-slate-400 hover:text-red-700 hover:bg-red-50 border-l border-slate-100"
                  >
                    <Trash2 className="w-3 h-3" />
                  </button>
                </>
              )}
            </div>
          ))}
          {hasActiveFilters && (
            <button onClick={resetAllFilters} className="px-2.5 py-1 text-xs rounded border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 font-medium">
              Reset Filters
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button onClick={() => downloadAssetsCsv(sorted, softwareCountMap)} disabled={sorted.length === 0} className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-45 whitespace-nowrap">
            <Download className="w-3.5 h-3.5" /><span>Export CSV</span>
          </button>
          {canOperate && (
            <>
              <button onClick={() => setShowAutoGroupModal(true)} disabled={workspace.assets.length === 0} className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-900 bg-slate-900 text-white hover:bg-slate-800 disabled:opacity-45 whitespace-nowrap">
                <Sparkles className="w-3.5 h-3.5" /><span>Auto-Group</span>
              </button>
              <button type="button" onClick={() => setShowManageGroupsModal(true)} className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap">
                <FolderKanban className="w-3.5 h-3.5" /><span>Manage Groups</span>
              </button>
              {workspace.lastAutoGroupUndo && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => runBusy(async () => {
                    try {
                      const res = await api.undoLastAutoGroup();
                      await onRefreshWorkspace?.();
                      onNotify?.(`Rolled back auto-grouping across ${res.restoredCount} asset(s).`);
                    } catch (err) {
                      onNotify?.(err instanceof Error ? err.message : 'Undo failed', true);
                    }
                  })}
                  title={`Undo "${workspace.lastAutoGroupUndo.strategyLabel}"`}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-amber-300 bg-amber-50 text-amber-900 hover:bg-amber-100 disabled:opacity-50 whitespace-nowrap"
                >
                  <Undo2 className="w-3.5 h-3.5" /><span>Undo Group ({workspace.lastAutoGroupUndo.entries.length})</span>
                </button>
              )}
              <button disabled={busy} onClick={() => runBusy(onDiscoverLocal)} className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 disabled:opacity-50 whitespace-nowrap">
                <Server className="w-3.5 h-3.5" /><span>Manual Scan Local Host</span>
              </button>
              <button disabled={busy || workspace.assets.length === 0} onClick={() => runBusy(async () => { await onDiscover(undefined); })} className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap">
                <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} /><span>{busy ? 'Scanning...' : 'Manual Scan All'}</span>
              </button>
              <button onClick={() => setShowAddModal(true)} className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 whitespace-nowrap">
                <Plus className="w-3.5 h-3.5" /><span>Add Asset</span>
              </button>
              <button onClick={() => setShowCsvModal(true)} className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 whitespace-nowrap">
                <Upload className="w-3.5 h-3.5" /><span>CSV Import</span>
              </button>
            </>
          )}
        </div>
      </div>

      {/* Filters + Grouping Controls */}
      <div className="bg-white border border-slate-200 rounded-lg p-3.5 space-y-2.5">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
          <div className="lg:col-span-2 relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input type="text" value={filters.search} onChange={(e) => updateFilter('search', e.target.value)} placeholder="Search host, IP, MAC, CPU, BIOS, OS, software/version, group, tag..." className="w-full pl-9 pr-3 py-1.5 text-xs rounded-lg border border-slate-300 bg-white focus:outline-none focus:border-blue-600" />
          </div>
          <div className="flex items-center gap-1.5">
            <Layers className="w-4 h-4 text-slate-500 shrink-0" />
            <select aria-label="Group assets by" value={groupBy} onChange={(e) => { setGroupBy(e.target.value as AssetGroupByField); setCollapsedGroups(new Set()); }} className="flex-1 min-w-0 text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium text-slate-800">
              <option value="none">Group: None (Flat Table)</option>
              <option value="groupHierarchy">Group by: Group › Sub-Group (Hierarchy)</option>
              <option value="groupTag">Group by: Asset Group</option>
              <option value="subnet24">Group by: Subnet (/24)</option>
              <option value="subnet16">Group by: Supernet (/16)</option>
              <option value="nameSeries">Group by: Name Series</option>
              <option value="domain">Group by: Domain / Workgroup</option>
              <option value="osFamily">Group by: OS Family</option>
              <option value="chassis">Group by: Chassis / Form Factor</option>
              <option value="site">Group by: Site</option>
              <option value="department">Group by: Department</option>
              <option value="assetType">Group by: Asset Type</option>
              <option value="environment">Group by: Environment</option>
              <option value="criticality">Group by: Criticality</option>
              <option value="connectorHealth">Group by: Health</option>
              <option value="ringId">Group by: Ring</option>
            </select>
            {groupBy !== 'none' && groupedBuckets.length > 0 && (
              <div className="flex items-center gap-1 shrink-0">
                <button type="button" title="Expand all groups" aria-label="Expand all groups" onClick={() => setCollapsedGroups(new Set())} className="p-1.5 rounded-lg border border-slate-300 bg-white text-slate-600 hover:bg-slate-50"><ChevronsUpDown className="w-3.5 h-3.5" /></button>
                <button type="button" title="Collapse all groups" aria-label="Collapse all groups" onClick={() => setCollapsedGroups(new Set(groupedBuckets.map((b) => b.key)))} className="p-1.5 rounded-lg border border-slate-300 bg-white text-slate-600 hover:bg-slate-50"><ChevronsDownUp className="w-3.5 h-3.5" /></button>
              </div>
            )}
          </div>
          <button
            onClick={() => {
              const scopeLabel = filters.subnet !== 'ALL' ? filters.subnet : filters.groupTag !== 'ALL' ? filters.groupTag : filters.site === 'ALL' ? 'All Sites' : filters.site;
              onSaveFilter('assets', `${scopeLabel} / ${filters.assetType === 'ALL' ? 'All Types' : filters.assetType}`, { ...filters });
            }}
            className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-slate-50 hover:bg-slate-100 text-slate-700 whitespace-nowrap"
          >
            <Bookmark className="w-3.5 h-3.5" /><span>Save Filter View</span>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 text-[11px] pt-0.5">
          <span className="text-slate-500 font-medium mr-1">Quick categorize:</span>
          {([
            ['none', 'Flat List'], ['groupHierarchy', 'Group › Sub-Group'], ['department', 'Department'],
            ['osFamily', 'OS Type'], ['criticality', 'Criticality'], ['environment', 'Prod vs Test / Lab'], ['groupTag', 'Saved Groups'],
          ] as Array<[AssetGroupByField, string]>).map(([field, label]) => (
            <button
              key={field}
              type="button"
              onClick={() => { setGroupBy(field); setCollapsedGroups(new Set()); setPage(1); }}
              className={`px-2 py-0.5 rounded border font-medium transition-colors whitespace-nowrap shrink-0 ${groupBy === field ? 'border-blue-600 bg-blue-50 text-blue-800' : 'border-slate-200 bg-slate-50 text-slate-600 hover:bg-slate-100 hover:text-slate-900'}`}
            >
              {label}
            </button>
          ))}
        </div>

        {/* Primary Filter Bar */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
          <select aria-label="Filter by asset group" value={filters.groupTag} onChange={(e) => updateFilter('groupTag', e.target.value)} className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium">
            <option value="ALL">All Groups ({workspace.assets.length})</option>
            <option value="__UNGROUPED__">Ungrouped ({summary.ungrouped})</option>
            {existingGroups.map((g) => <option key={g} value={g}>{g} ({workspace.assets.filter((a) => a.groupTag === g).length})</option>)}
          </select>

          <select aria-label="Filter by asset type" value={filters.assetType} onChange={(e) => updateFilter('assetType', e.target.value)} className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5">
            <option value="ALL">All Asset Types</option>
            {assetTypes.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>

          <select aria-label="Filter by connector health" value={filters.health} onChange={(e) => updateFilter('health', e.target.value)} className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5">
            <option value="ALL">All Health &amp; Reachability</option>
            <option value="Healthy">Healthy ({workspace.assets.filter((a) => a.connectorHealth === 'Healthy').length})</option>
            <option value="UnreachableOrStale">Unreachable / Stale ({summary.attention})</option>
            <option value="Unreachable">Unreachable</option>
            <option value="Stale">Stale Check-in</option>
          </select>

          <button
            type="button"
            onClick={() => setShowMoreFilters((prev) => !prev)}
            className={`inline-flex items-center justify-between px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors ${showMoreFilters || activeSecondaryCount > 0 ? 'border-blue-300 bg-blue-50/60 text-blue-800' : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'}`}
          >
            <span className="flex items-center gap-1.5"><Filter className="w-3.5 h-3.5" /><span>More Filters</span></span>
            <div className="flex items-center gap-1">
              {activeSecondaryCount > 0 && <span className="px-1.5 py-0.2 rounded-full bg-blue-700 text-white font-mono text-[10px] tabular-nums">{activeSecondaryCount}</span>}
              <ChevronDown className={`w-3.5 h-3.5 transition-transform ${showMoreFilters ? 'rotate-180' : ''}`} />
            </div>
          </button>
        </div>

        {(showMoreFilters || activeSecondaryCount > 0) && (
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-7 gap-2 pt-2 border-t border-slate-100">
            {secondarySelectConfigs.map((cfg) => (
              <select
                key={cfg.key}
                aria-label={cfg.label}
                value={filters[cfg.key]}
                onChange={(e) => updateFilter(cfg.key, e.target.value)}
                className={`text-xs rounded-lg border border-slate-300 bg-white px-2 py-1.5 ${cfg.mono ? 'font-mono' : ''}`}
              >
                <option value="ALL">{cfg.allLabel}</option>
                {cfg.extra?.map(([val, lbl]) => <option key={val} value={val}>{lbl}</option>)}
                {cfg.values.map((v) => <option key={v} value={v}>{v}</option>)}
              </select>
            ))}
          </div>
        )}
      </div>

      {canOperate && (
        <AssetBulkBar
          selectedCount={selectedIds.length}
          totalFilteredCount={sorted.length}
          allFilteredSelected={allFilteredSelected}
          existingGroups={existingGroups}
          existingSubGroups={existingSubGroups}
          rings={workspace.rings}
          credentialRefs={workspace.credentialRefs}
          busy={busy}
          onSelectAllFiltered={() => setSelectedIds(sorted.map((a) => a.id))}
          onClearSelection={() => setSelectedIds([])}
          onScanSelected={() => runBusy(async () => { if (await onDiscover(selectedIds)) setSelectedIds([]); })}
          onBulkUpdate={(patch) => runBusy(() => onBulkUpdateAssets({ assetIds: selectedIds, ...patch }))}
          onExportSelected={() => downloadAssetsCsv(workspace.assets.filter((a) => selectedIds.includes(a.id)), softwareCountMap, `selected-assets-${new Date().toISOString().slice(0, 10)}.csv`)}
          onDeleteSelected={() => runBusy(async () => { await onBulkDeleteAssets(selectedIds); setSelectedIds([]); })}
        />
      )}

      <AssetsTable
        totalAssetCount={workspace.assets.length}
        visibleAssets={visibleAssets}
        sortedCount={sorted.length}
        groupedBuckets={groupedBuckets}
        groupBy={groupBy}
        collapsedGroups={collapsedGroups}
        selectedIds={selectedIds}
        softwareCountMap={softwareCountMap}
        sortBy={sortBy}
        hasActiveFilters={hasActiveFilters}
        currentPage={currentPage}
        totalPages={totalPages}
        pageSize={pageSize}
        onToggleSort={toggleSort}
        onToggleSelect={toggleSelect}
        onToggleSelectMany={toggleSelectMany}
        onToggleGroupCollapse={toggleGroupCollapse}
        onSelectAsset={onSelectAsset}
        onResetFilters={resetAllFilters}
        onPageChange={setPage}
      />

      {showAddModal && <RegisterAssetModal existingGroups={existingGroups} onClose={() => setShowAddModal(false)} onCreateAsset={onCreateAsset} onNotify={onNotify} />}
      {showCsvModal && <ImportCsvModal onClose={() => setShowCsvModal(false)} onImportCsv={onImportCsv} onNotify={onNotify} />}
      {showAutoGroupModal && <AssetAutoGroupModal allAssets={workspace.assets} filteredAssets={sorted} selectedIds={selectedIds} onClose={() => setShowAutoGroupModal(false)} onApply={onAutoGroupAssets} />}
      {showManageGroupsModal && <ManageGroupsModal workspace={workspace} existingGroups={existingGroups} onClose={() => setShowManageGroupsModal(false)} onRefreshWorkspace={onRefreshWorkspace} onNotify={onNotify} />}
    </div>
  );
}
