import {
  ArrowUpDown,
  Bookmark,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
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
  X,
} from 'lucide-react';
import React, { useEffect, useMemo, useState } from 'react';
import type {
  Asset,
  AssetType,
  AutoGroupRule,
  ConnectionMethod,
  Criticality,
  EnvironmentType,
} from '../../shared/types.ts';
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
  onBulkUpdateAssets: (payload: {
    assetIds: string[];
    groupTag?: string;
    subGroupTag?: string;
    site?: string;
    department?: string;
    environment?: EnvironmentType;
    criticality?: Criticality;
    ringId?: string;
    addTag?: string;
    credentialRefId?: string | null;
  }) => Promise<void>;
  onBulkDeleteAssets: (assetIds: string[]) => Promise<void>;
  onAutoGroupAssets: (payload: {
    assignments: Array<{ assetId: string; groupTag: string; addTag?: string }>;
    strategyLabel: string;
  }) => Promise<void>;
  onSaveFilter: (view: string, name: string, criteria: Record<string, string>) => Promise<void>;
  onRefreshWorkspace?: () => Promise<void>;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [search, setSearch] = useState(initialFilters?.search || '');
  const [typeFilter, setTypeFilter] = useState(initialFilters?.assetType || 'ALL');
  const [groupFilter, setGroupFilter] = useState(initialFilters?.groupTag || 'ALL');
  const [subGroupFilter, setSubGroupFilter] = useState(initialFilters?.subGroupTag || 'ALL');
  const [subnetFilter, setSubnetFilter] = useState(initialFilters?.subnet || 'ALL');
  const [siteFilter, setSiteFilter] = useState(initialFilters?.site || 'ALL');
  const [departmentFilter, setDepartmentFilter] = useState(initialFilters?.department || 'ALL');
  const [envFilter, setEnvFilter] = useState(initialFilters?.environment || 'ALL');
  const [critFilter, setCritFilter] = useState(initialFilters?.criticality || 'ALL');
  const [healthFilter, setHealthFilter] = useState(initialFilters?.health || 'ALL');
  const [supportFilter, setSupportFilter] = useState(initialFilters?.support || 'ALL');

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

  const [renameFromGroup, setRenameFromGroup] = useState('');
  const [renameToGroup, setRenameToGroup] = useState('');
  const [ruleName, setRuleName] = useState('');
  const [ruleField, setRuleField] = useState<AutoGroupRule['field']>('hostname');
  const [ruleOp, setRuleOp] = useState<AutoGroupRule['op']>('startsWith');
  const [rulePattern, setRulePattern] = useState('');
  const [ruleTargetGroup, setRuleTargetGroup] = useState('');
  const [ruleAddTag, setRuleAddTag] = useState('');
  const [ruleRunNow, setRuleRunNow] = useState(true);

  const [newHostname, setNewHostname] = useState('');
  const [newIp, setNewIp] = useState('');
  const [newType, setNewType] = useState<AssetType>('Windows Desktop');
  const [newGroup, setNewGroup] = useState('');
  const [newSite, setNewSite] = useState('Primary Site');
  const [newMethod, setNewMethod] = useState<ConnectionMethod>('WMI / CIM');
  const [newOs, setNewOs] = useState('');
  const [csvText, setCsvText] = useState('');

  useEffect(() => {
    const validIds = new Set(workspace.assets.map((a) => a.id));
    setSelectedIds((prev) => {
      const next = prev.filter((id) => validIds.has(id));
      return next.length === prev.length ? prev : next;
    });
  }, [workspace.assets]);

  useEffect(() => {
    if (!initialFilters) return;
    setSearch(initialFilters.search || '');
    setTypeFilter(initialFilters.assetType || 'ALL');
    setGroupFilter(initialFilters.groupTag || 'ALL');
    setSubGroupFilter(initialFilters.subGroupTag || 'ALL');
    setSubnetFilter(initialFilters.subnet || 'ALL');
    setSiteFilter(initialFilters.site || 'ALL');
    setDepartmentFilter(initialFilters.department || 'ALL');
    setEnvFilter(initialFilters.environment || 'ALL');
    setCritFilter(initialFilters.criticality || 'ALL');
    setHealthFilter(initialFilters.health || 'ALL');
    setSupportFilter(initialFilters.support || 'ALL');
    setPage(1);
  }, [initialFilters]);

  const softwareCountMap = useMemo(
    () => buildSoftwareCountMap(workspace.installedSoftware),
    [workspace.installedSoftware]
  );

  const existingGroups = useMemo(
    () =>
      Array.from(
        new Set(workspace.assets.map((a) => a.groupTag?.trim()).filter(Boolean) as string[])
      ).sort(),
    [workspace.assets]
  );
  const existingSubGroups = useMemo(
    () =>
      Array.from(
        new Set(workspace.assets.map((a) => a.subGroupTag?.trim()).filter(Boolean) as string[])
      ).sort(),
    [workspace.assets]
  );
  const subnets = useMemo(
    () =>
      Array.from(new Set(workspace.assets.map((a) => extractSubnetCidr(a, 24)))).sort(),
    [workspace.assets]
  );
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

  const summary = useMemo(() => {
    let grouped = 0;
    let healthy = 0;
    let attention = 0;
    const subnetSet = new Set<string>();
    const domainSet = new Set<string>();

    for (const a of workspace.assets) {
      if (a.groupTag && a.groupTag.trim()) grouped++;
      if (a.connectorHealth === 'Healthy') healthy++;
      if (a.connectorHealth === 'Unreachable' || a.connectorHealth === 'Stale') attention++;
      const s = extractSubnetCidr(a, 24);
      if (s !== 'No IPv4') subnetSet.add(s);
      const d = extractDomainName(a);
      if (d !== 'Standalone / Unknown') domainSet.add(d);
    }

    const total = workspace.assets.length;
    return {
      total,
      grouped,
      ungrouped: total - grouped,
      groupedPct: total > 0 ? Math.round((grouped / total) * 100) : 0,
      uniqueSubnets: subnetSet.size,
      uniqueDomains: domainSet.size,
      healthy,
      attention,
    };
  }, [workspace.assets]);

  const hasActiveFilters =
    Boolean(search.trim()) ||
    typeFilter !== 'ALL' ||
    groupFilter !== 'ALL' ||
    subGroupFilter !== 'ALL' ||
    subnetFilter !== 'ALL' ||
    siteFilter !== 'ALL' ||
    departmentFilter !== 'ALL' ||
    envFilter !== 'ALL' ||
    critFilter !== 'ALL' ||
    healthFilter !== 'ALL' ||
    supportFilter !== 'ALL';

  const resetAllFilters = () => {
    setSearch('');
    setTypeFilter('ALL');
    setGroupFilter('ALL');
    setSubGroupFilter('ALL');
    setSubnetFilter('ALL');
    setSiteFilter('ALL');
    setDepartmentFilter('ALL');
    setEnvFilter('ALL');
    setCritFilter('ALL');
    setHealthFilter('ALL');
    setSupportFilter('ALL');
    setPage(1);
  };

  const filtered = useMemo(
    () =>
      filterAssets(workspace.assets, workspace.installedSoftware, {
        search,
        assetType: typeFilter,
        groupTag: groupFilter,
        subGroupTag: subGroupFilter,
        subnet: subnetFilter,
        site: siteFilter,
        department: departmentFilter,
        environment: envFilter,
        criticality: critFilter,
        health: healthFilter,
        support: supportFilter,
      }),
    [
      workspace.assets,
      workspace.installedSoftware,
      search,
      typeFilter,
      groupFilter,
      subGroupFilter,
      subnetFilter,
      siteFilter,
      departmentFilter,
      envFilter,
      critFilter,
      healthFilter,
      supportFilter,
    ]
  );

  const sorted = useMemo(
    () => sortAssets(filtered, sortBy, sortDir, softwareCountMap),
    [filtered, sortBy, sortDir, softwareCountMap]
  );

  const totalPages = Math.max(1, Math.ceil(sorted.length / pageSize));
  const currentPage = Math.min(page, totalPages);
  const visibleAssets =
    groupBy === 'none'
      ? sorted.slice((currentPage - 1) * pageSize, currentPage * pageSize)
      : sorted;

  const groupedBuckets = useMemo(
    () => groupAssets(visibleAssets, groupBy, workspace.rings),
    [visibleAssets, groupBy, workspace.rings]
  );

  const toggleSort = (col: AssetSortField) => {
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

  const toggleSelectMany = (ids: string[]) => {
    const allIn = ids.length > 0 && ids.every((id) => selectedIds.includes(id));
    if (allIn) {
      setSelectedIds((prev) => prev.filter((id) => !ids.includes(id)));
    } else {
      setSelectedIds((prev) => Array.from(new Set([...prev, ...ids])));
    }
  };

  const toggleGroupCollapse = (key: string) => {
    setCollapsedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const savedAssetFilters = workspace.savedFilters.filter((f) => f.view === 'assets');
  const allFilteredSelected =
    sorted.length > 0 && sorted.every((a) => selectedIds.includes(a.id));

  const SortHeader = ({ field, label }: { field: AssetSortField; label: string }) => (
    <button
      onClick={() => toggleSort(field)}
      className={`inline-flex items-center gap-1 hover:text-slate-900 whitespace-nowrap ${
        sortBy === field ? 'text-blue-700 font-semibold' : ''
      }`}
    >
      <span>{label}</span>
      <ArrowUpDown className="w-3 h-3 shrink-0" />
    </button>
  );

  return (
    <div className="space-y-3">
      {/* Compact Fleet Summary & Quick Filters */}
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-slate-600 px-1">
        <button
          type="button"
          onClick={resetAllFilters}
          className="hover:text-slate-900 tabular-nums transition-colors"
        >
          <span className="font-semibold text-slate-900">{summary.total}</span> total
          {sorted.length !== summary.total && (
            <span className="text-slate-400"> ({sorted.length} shown)</span>
          )}
        </button>
        <span aria-hidden="true" className="text-slate-200">·</span>
        <button
          type="button"
          onClick={() => {
            setGroupBy('groupTag');
            setGroupFilter('ALL');
            setCollapsedGroups(new Set());
            setPage(1);
          }}
          className="hover:text-slate-900 tabular-nums transition-colors"
        >
          <span className="font-semibold text-slate-900">{summary.groupedPct}%</span> grouped ({existingGroups.length})
        </button>
        <span aria-hidden="true" className="text-slate-200">·</span>
        <button
          type="button"
          onClick={() => {
            setGroupFilter(groupFilter === '__UNGROUPED__' ? 'ALL' : '__UNGROUPED__');
            setPage(1);
          }}
          className={`tabular-nums transition-colors ${
            groupFilter === '__UNGROUPED__'
              ? 'text-amber-700 font-semibold underline underline-offset-4'
              : summary.ungrouped > 0
                ? 'text-amber-700 hover:underline'
                : 'hover:text-slate-900'
          }`}
        >
          <span className="font-semibold">{summary.ungrouped}</span> ungrouped
        </button>
        <span aria-hidden="true" className="text-slate-200">·</span>
        <button
          type="button"
          onClick={() => {
            setGroupBy('subnet24');
            setCollapsedGroups(new Set());
          }}
          className={`tabular-nums transition-colors ${
            groupBy === 'subnet24' ? 'text-blue-700 font-semibold underline underline-offset-4' : 'hover:text-slate-900'
          }`}
        >
          <span className="font-semibold text-slate-900">{summary.uniqueSubnets}</span> subnets
        </button>
        <span aria-hidden="true" className="text-slate-200">·</span>
        <button
          type="button"
          onClick={() => {
            setGroupBy('domain');
            setCollapsedGroups(new Set());
          }}
          className={`tabular-nums transition-colors ${
            groupBy === 'domain' ? 'text-blue-700 font-semibold underline underline-offset-4' : 'hover:text-slate-900'
          }`}
        >
          <span className="font-semibold text-slate-900">{summary.uniqueDomains}</span> domains
        </button>
        <span aria-hidden="true" className="text-slate-200">·</span>
        <button
          type="button"
          onClick={() => {
            setHealthFilter(
              healthFilter === 'UnreachableOrStale' ? 'ALL' : 'UnreachableOrStale'
            );
            setPage(1);
          }}
          className={`tabular-nums transition-colors ${
            healthFilter === 'UnreachableOrStale'
              ? 'text-red-700 font-semibold underline underline-offset-4'
              : summary.attention > 0
                ? 'text-red-700 hover:underline'
                : 'text-emerald-700 hover:underline'
          }`}
        >
          <span className="font-semibold">{summary.attention}</span> need attention
        </button>
      </div>

      {/* Toolbar: Saved Views + Manual Actions */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 bg-white border border-slate-200 rounded-lg p-3.5">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-slate-600">Views:</span>
          <button
            onClick={resetAllFilters}
            className="px-2.5 py-1 text-xs rounded border border-slate-200 bg-slate-50 hover:bg-slate-100 text-slate-800"
          >
            All ({workspace.assets.length})
          </button>
          {savedAssetFilters.map((sf) => (
            <div
              key={sf.id}
              className="inline-flex items-center rounded border border-slate-200 bg-white overflow-hidden"
            >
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
                  <input
                    autoFocus
                    value={editingFilterName}
                    onChange={(e) => setEditingFilterName(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Escape') setEditingFilterId(null);
                    }}
                    className="px-2 py-1 text-xs w-32 focus:outline-none"
                  />
                  <button
                    type="submit"
                    className="px-2 py-1 text-[11px] font-medium text-blue-700 hover:bg-blue-50 border-l border-slate-200"
                  >
                    Save
                  </button>
                </form>
              ) : (
                <>
                  <button
                    onClick={() => {
                      setSearch(sf.criteria.search || '');
                      setTypeFilter(sf.criteria.assetType || 'ALL');
                      setGroupFilter(sf.criteria.groupTag || 'ALL');
                      setSubGroupFilter(sf.criteria.subGroupTag || 'ALL');
                      setSubnetFilter(sf.criteria.subnet || 'ALL');
                      setSiteFilter(sf.criteria.site || 'ALL');
                      setDepartmentFilter(sf.criteria.department || 'ALL');
                      setEnvFilter(sf.criteria.environment || 'ALL');
                      setCritFilter(sf.criteria.criticality || 'ALL');
                      setHealthFilter(sf.criteria.health || 'ALL');
                      setSupportFilter(sf.criteria.support || 'ALL');
                      setPage(1);
                    }}
                    className="px-2.5 py-1 text-xs hover:bg-slate-50 text-slate-700"
                  >
                    {sf.name}
                  </button>
                  <button
                    type="button"
                    title="Rename saved filter"
                    aria-label={`Rename filter ${sf.name}`}
                    onClick={() => {
                      setEditingFilterId(sf.id);
                      setEditingFilterName(sf.name);
                    }}
                    className="px-1.5 py-1 text-slate-400 hover:text-blue-700 hover:bg-slate-50 border-l border-slate-100"
                  >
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
            <button
              onClick={resetAllFilters}
              className="px-2.5 py-1 text-xs rounded border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 font-medium"
            >
              Reset Filters
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => downloadAssetsCsv(sorted, softwareCountMap)}
            disabled={sorted.length === 0}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-45 whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export CSV</span>
          </button>
          {canOperate && (
            <>
              <button
                onClick={() => setShowAutoGroupModal(true)}
                disabled={workspace.assets.length === 0}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-900 bg-slate-900 text-white hover:bg-slate-800 disabled:opacity-45 whitespace-nowrap"
              >
                <Sparkles className="w-3.5 h-3.5" />
                <span>Auto-Group</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setRenameFromGroup(existingGroups[0] || '');
                  setShowManageGroupsModal(true);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap"
              >
                <FolderKanban className="w-3.5 h-3.5" />
                <span>Manage Groups</span>
              </button>
              {workspace.lastAutoGroupUndo && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      const res = await api.undoLastAutoGroup();
                      await onRefreshWorkspace?.();
                      onNotify?.(`Rolled back auto-grouping across ${res.restoredCount} asset(s).`);
                    } catch (err) {
                      onNotify?.(err instanceof Error ? err.message : 'Undo failed', true);
                    } finally {
                      setBusy(false);
                    }
                  }}
                  title={`Undo "${workspace.lastAutoGroupUndo.strategyLabel}"`}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-amber-300 bg-amber-50 text-amber-900 hover:bg-amber-100 disabled:opacity-50 whitespace-nowrap"
                >
                  <Undo2 className="w-3.5 h-3.5" />
                  <span>Undo Group ({workspace.lastAutoGroupUndo.entries.length})</span>
                </button>
              )}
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
                <span>Manual Scan Local Host</span>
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
                <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
                <span>{busy ? 'Scanning...' : 'Manual Scan All'}</span>
              </button>
              <button
                onClick={() => setShowAddModal(true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 whitespace-nowrap"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Add Asset</span>
              </button>
              <button
                onClick={() => setShowCsvModal(true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 whitespace-nowrap"
              >
                <Upload className="w-3.5 h-3.5" />
                <span>CSV Import</span>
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
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search host, IP, MAC, CPU, BIOS, OS, software/version, group, tag..."
              className="w-full pl-9 pr-3 py-1.5 text-xs rounded-lg border border-slate-300 bg-white focus:outline-none focus:border-blue-600"
            />
          </div>
          <div className="flex items-center gap-1.5">
            <Layers className="w-4 h-4 text-slate-500 shrink-0" />
            <select
              aria-label="Group assets by"
              value={groupBy}
              onChange={(e) => {
                setGroupBy(e.target.value as AssetGroupByField);
                setCollapsedGroups(new Set());
              }}
              className="flex-1 min-w-0 text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium text-slate-800"
            >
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
                <button
                  type="button"
                  title="Expand all groups"
                  aria-label="Expand all groups"
                  onClick={() => setCollapsedGroups(new Set())}
                  className="p-1.5 rounded-lg border border-slate-300 bg-white text-slate-600 hover:bg-slate-50"
                >
                  <ChevronsUpDown className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  title="Collapse all groups"
                  aria-label="Collapse all groups"
                  onClick={() => setCollapsedGroups(new Set(groupedBuckets.map((b) => b.key)))}
                  className="p-1.5 rounded-lg border border-slate-300 bg-white text-slate-600 hover:bg-slate-50"
                >
                  <ChevronsDownUp className="w-3.5 h-3.5" />
                </button>
              </div>
            )}
          </div>
          <button
            onClick={() => {
              const label = `${
                subnetFilter !== 'ALL'
                  ? subnetFilter
                  : groupFilter !== 'ALL'
                    ? groupFilter
                    : siteFilter === 'ALL'
                      ? 'All Sites'
                      : siteFilter
              } / ${typeFilter === 'ALL' ? 'All Types' : typeFilter}`;
              onSaveFilter('assets', label, {
                search,
                assetType: typeFilter,
                groupTag: groupFilter,
                subGroupTag: subGroupFilter,
                subnet: subnetFilter,
                site: siteFilter,
                department: departmentFilter,
                environment: envFilter,
                criticality: critFilter,
                health: healthFilter,
                support: supportFilter,
              });
            }}
            className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-slate-50 hover:bg-slate-100 text-slate-700 whitespace-nowrap"
          >
            <Bookmark className="w-3.5 h-3.5" />
            <span>Save Filter View</span>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 text-[11px] pt-0.5">
          <span className="text-slate-500 font-medium mr-1">Quick categorize:</span>
          {(
            [
              { field: 'none', label: 'Flat List' },
              { field: 'groupHierarchy', label: 'Group › Sub-Group' },
              { field: 'department', label: 'Department' },
              { field: 'osFamily', label: 'OS Type' },
              { field: 'criticality', label: 'Criticality' },
              { field: 'environment', label: 'Prod vs Test / Lab' },
              { field: 'groupTag', label: 'Saved Groups' },
            ] as Array<{ field: AssetGroupByField; label: string }>
          ).map((item) => {
            const active = groupBy === item.field;
            return (
              <button
                key={item.field}
                type="button"
                onClick={() => {
                  setGroupBy(item.field);
                  setCollapsedGroups(new Set());
                  setPage(1);
                }}
                className={`px-2 py-0.5 rounded border font-medium transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'border-blue-600 bg-blue-50 text-blue-800'
                    : 'border-slate-200 bg-slate-50 text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </div>

        {/* Primary Filter Bar */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
          <select
            aria-label="Filter by asset group"
            value={groupFilter}
            onChange={(e) => {
              setGroupFilter(e.target.value);
              setPage(1);
            }}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium"
          >
            <option value="ALL">All Groups ({workspace.assets.length})</option>
            <option value="__UNGROUPED__">Ungrouped ({summary.ungrouped})</option>
            {existingGroups.map((g) => {
              const count = workspace.assets.filter((a) => a.groupTag === g).length;
              return (
                <option key={g} value={g}>
                  {g} ({count})
                </option>
              );
            })}
          </select>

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
            aria-label="Filter by connector health"
            value={healthFilter}
            onChange={(e) => {
              setHealthFilter(e.target.value);
              setPage(1);
            }}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
          >
            <option value="ALL">All Health &amp; Reachability</option>
            <option value="Healthy">Healthy ({workspace.assets.filter((a) => a.connectorHealth === 'Healthy').length})</option>
            <option value="UnreachableOrStale">Unreachable / Stale ({summary.attention})</option>
            <option value="Unreachable">Unreachable</option>
            <option value="Stale">Stale Check-in</option>
          </select>

          <button
            type="button"
            onClick={() => setShowMoreFilters((prev) => !prev)}
            className={`inline-flex items-center justify-between px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
              showMoreFilters ||
              subGroupFilter !== 'ALL' ||
              subnetFilter !== 'ALL' ||
              siteFilter !== 'ALL' ||
              departmentFilter !== 'ALL' ||
              envFilter !== 'ALL' ||
              critFilter !== 'ALL' ||
              supportFilter !== 'ALL'
                ? 'border-blue-300 bg-blue-50/60 text-blue-800'
                : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
            }`}
          >
            <span className="flex items-center gap-1.5">
              <Filter className="w-3.5 h-3.5" />
              <span>More Filters</span>
            </span>
            <div className="flex items-center gap-1">
              {[
                subGroupFilter !== 'ALL',
                subnetFilter !== 'ALL',
                siteFilter !== 'ALL',
                departmentFilter !== 'ALL',
                envFilter !== 'ALL',
                critFilter !== 'ALL',
                supportFilter !== 'ALL',
              ].filter(Boolean).length > 0 && (
                <span className="px-1.5 py-0.2 rounded-full bg-blue-700 text-white font-mono text-[10px] tabular-nums">
                  {[
                    subGroupFilter !== 'ALL',
                    subnetFilter !== 'ALL',
                    siteFilter !== 'ALL',
                    departmentFilter !== 'ALL',
                    envFilter !== 'ALL',
                    critFilter !== 'ALL',
                    supportFilter !== 'ALL',
                  ].filter(Boolean).length}
                </span>
              )}
              <ChevronDown
                className={`w-3.5 h-3.5 transition-transform ${
                  showMoreFilters ? 'rotate-180' : ''
                }`}
              />
            </div>
          </button>
        </div>

        {/* Collapsible Secondary Filter Bar */}
        {(showMoreFilters ||
          subGroupFilter !== 'ALL' ||
          subnetFilter !== 'ALL' ||
          siteFilter !== 'ALL' ||
          departmentFilter !== 'ALL' ||
          envFilter !== 'ALL' ||
          critFilter !== 'ALL' ||
          supportFilter !== 'ALL') && (
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-7 gap-2 pt-2 border-t border-slate-100">
            <select
              aria-label="Filter by sub-group"
              value={subGroupFilter}
              onChange={(e) => {
                setSubGroupFilter(e.target.value);
                setPage(1);
              }}
              className="text-xs rounded-lg border border-slate-300 bg-white px-2 py-1.5"
            >
              <option value="ALL">All Sub-Groups</option>
              <option value="__NONE__">No Sub-Group</option>
              {existingSubGroups.map((sg) => (
                <option key={sg} value={sg}>
                  {sg}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter by subnet /24"
              value={subnetFilter}
              onChange={(e) => {
                setSubnetFilter(e.target.value);
                setPage(1);
              }}
              className="text-xs rounded-lg border border-slate-300 bg-white px-2 py-1.5 font-mono"
            >
              <option value="ALL">All Subnets</option>
              {subnets.map((s) => (
                <option key={s} value={s}>
                  {s}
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
              className="text-xs rounded-lg border border-slate-300 bg-white px-2 py-1.5"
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
              className="text-xs rounded-lg border border-slate-300 bg-white px-2 py-1.5"
            >
              <option value="ALL">All Depts</option>
              {departments.map((d) => (
                <option key={d} value={d}>
                  {d}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter by environment"
              value={envFilter}
              onChange={(e) => {
                setEnvFilter(e.target.value);
                setPage(1);
              }}
              className="text-xs rounded-lg border border-slate-300 bg-white px-2 py-1.5"
            >
              <option value="ALL">All Envs</option>
              <option value="Production">Production</option>
              <option value="Staging">Staging</option>
              <option value="Corporate">Corporate</option>
              <option value="Lab">Lab</option>
            </select>
            <select
              aria-label="Filter by criticality"
              value={critFilter}
              onChange={(e) => {
                setCritFilter(e.target.value);
                setPage(1);
              }}
              className="text-xs rounded-lg border border-slate-300 bg-white px-2 py-1.5"
            >
              <option value="ALL">All Criticality</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
            <select
              aria-label="Filter by lifecycle support status"
              value={supportFilter}
              onChange={(e) => {
                setSupportFilter(e.target.value);
                setPage(1);
              }}
              className="text-xs rounded-lg border border-slate-300 bg-white px-2 py-1.5"
            >
              <option value="ALL">All Lifecycle</option>
              <option value="Supported">Supported</option>
              <option value="EOL">EOL / Soon</option>
            </select>
          </div>
        )}
      </div>

      {/* Modular Bulk Action Bar */}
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
          onScanSelected={async () => {
            setBusy(true);
            try {
              const ok = await onDiscover(selectedIds);
              if (ok) setSelectedIds([]);
            } finally {
              setBusy(false);
            }
          }}
          onBulkUpdate={async (patch) => {
            setBusy(true);
            try {
              await onBulkUpdateAssets({ assetIds: selectedIds, ...patch });
            } finally {
              setBusy(false);
            }
          }}
          onExportSelected={() => {
            const chosen = workspace.assets.filter((a) => selectedIds.includes(a.id));
            downloadAssetsCsv(
              chosen,
              softwareCountMap,
              `selected-assets-${new Date().toISOString().slice(0, 10)}.csv`
            );
          }}
          onDeleteSelected={async () => {
            setBusy(true);
            try {
              await onBulkDeleteAssets(selectedIds);
              setSelectedIds([]);
            } finally {
              setBusy(false);
            }
          }}
        />
      )}

      {/* Desktop Grouped / Flat Table */}
      <div className="hidden md:block rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th className="px-3 py-2.5 w-9">
                  <input
                    type="checkbox"
                    aria-label="Select visible assets"
                    checked={
                      visibleAssets.length > 0 &&
                      visibleAssets.every((a) => selectedIds.includes(a.id))
                    }
                    onChange={() => toggleSelectMany(visibleAssets.map((a) => a.id))}
                  />
                </th>
                <th className="px-3 py-2.5 font-medium">
                  <SortHeader field="hostname" label="Hostname" />
                </th>
                <th className="px-3 py-2.5 font-medium">
                  <SortHeader field="ip" label="IP" />
                </th>
                <th className="px-3 py-2.5 font-medium">
                  <SortHeader field="group" label="Group · Site" />
                </th>
                <th className="px-3 py-2.5 font-medium">
                  <SortHeader field="assetType" label="Type" />
                </th>
                <th className="px-3 py-2.5 font-medium">
                  <SortHeader field="os" label="OS / Build" />
                </th>
                <th className="px-3 py-2.5 font-medium">
                  <SortHeader field="ram" label="Hardware" />
                </th>
                <th className="px-3 py-2.5 font-medium text-right">
                  <SortHeader field="softwareCount" label="Apps" />
                </th>
                <th className="px-3 py-2.5 font-medium">
                  <SortHeader field="health" label="Health" />
                </th>
                <th className="px-3 py-2.5 font-medium">
                  <SortHeader field="lastScanAt" label="Last Scan" />
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {visibleAssets.length === 0 ? (
                <tr>
                  <td colSpan={10} className="px-4 py-10 text-center text-slate-500 space-y-2">
                    <div>
                      {workspace.assets.length === 0
                        ? 'No devices scanned yet. Click Manual Scan Local Host or run the read-only connector agent.'
                        : 'No assets match your active filters.'}
                    </div>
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
                groupedBuckets.map((bucket) => {
                  const isCollapsed = collapsedGroups.has(bucket.key);
                  const bucketIds = bucket.assets.map((a) => a.id);
                  const allBucketSelected =
                    bucketIds.length > 0 && bucketIds.every((id) => selectedIds.includes(id));

                  return (
                    <React.Fragment key={bucket.key}>
                      {groupBy !== 'none' && (
                        <tr className="bg-slate-100/90 border-y border-slate-200">
                          <td className="px-3 py-2">
                            <input
                              type="checkbox"
                              aria-label={`Select group ${bucket.label}`}
                              checked={allBucketSelected}
                              onChange={() => toggleSelectMany(bucketIds)}
                            />
                          </td>
                          <td colSpan={9} className="px-3 py-2">
                            <div className="flex items-center justify-between gap-3">
                              <button
                                type="button"
                                onClick={() => toggleGroupCollapse(bucket.key)}
                                className="inline-flex items-center gap-2 font-semibold text-slate-900 hover:text-blue-700"
                              >
                                {isCollapsed ? (
                                  <ChevronRight className="w-3.5 h-3.5" />
                                ) : (
                                  <ChevronDown className="w-3.5 h-3.5" />
                                )}
                                <span className={groupBy === 'subnet24' || groupBy === 'subnet16' ? 'font-mono' : ''}>
                                  {bucket.label}
                                </span>
                                <span className="font-mono text-[11px] font-normal text-slate-500 tabular-nums">
                                  ({bucket.assets.length})
                                </span>
                              </button>
                              <div className="flex items-center gap-3 text-[11px] font-mono tabular-nums text-slate-500">
                                <span>
                                  {bucket.assets.filter((a) => a.connectorHealth === 'Healthy').length} healthy
                                </span>
                                {bucket.assets.some(
                                  (a) =>
                                    a.connectorHealth === 'Unreachable' ||
                                    a.connectorHealth === 'Stale'
                                ) && (
                                  <span className="text-rose-700">
                                    {
                                      bucket.assets.filter(
                                        (a) =>
                                          a.connectorHealth === 'Unreachable' ||
                                          a.connectorHealth === 'Stale'
                                      ).length
                                    }{' '}
                                    attention
                                  </span>
                                )}
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                      {!isCollapsed &&
                        bucket.assets.map((asset) => {
                          const swCount = softwareCountMap.get(asset.id) || 0;
                          return (
                            <tr
                              key={asset.id}
                              className={`hover:bg-slate-50 ${
                                selectedIds.includes(asset.id) ? 'bg-blue-50/40' : ''
                              }`}
                            >
                              <td className="px-3 py-2.5">
                                <input
                                  type="checkbox"
                                  checked={selectedIds.includes(asset.id)}
                                  onChange={() => toggleSelect(asset.id)}
                                  aria-label={`Select ${asset.hostname}`}
                                />
                              </td>
                              <td className="px-3 py-2.5">
                                <button
                                  onClick={() => onSelectAsset(asset)}
                                  className="font-mono font-semibold text-blue-700 hover:underline text-left"
                                >
                                  {asset.hostname}
                                </button>
                                {(asset.tags || []).length > 0 && (
                                  <div className="flex flex-wrap gap-1 mt-0.5">
                                    {(asset.tags || []).slice(0, 3).map((tag) => (
                                      <span
                                        key={tag}
                                        className="rounded border border-slate-200 bg-slate-50 px-1 py-0 text-[10px] font-mono text-slate-600"
                                      >
                                        {tag}
                                      </span>
                                    ))}
                                  </div>
                                )}
                              </td>
                              <td className="px-3 py-2.5 font-mono text-[11px] text-slate-700 tabular-nums whitespace-nowrap">
                                {asset.ipAddresses[0] || '-'}
                              </td>
                              <td className="px-3 py-2.5 text-slate-700">
                                <div className="font-medium text-slate-900">
                                  {asset.groupTag || 'Ungrouped'}
                                  {asset.subGroupTag && (
                                    <span className="text-slate-500 font-normal">
                                      {' '}› {asset.subGroupTag}
                                    </span>
                                  )}
                                </div>
                                <div className="text-[11px] text-slate-500">
                                  {asset.site} · {asset.criticality}
                                </div>
                              </td>
                              <td className="px-3 py-2.5 text-slate-700 whitespace-nowrap">
                                <div>{asset.assetType}</div>
                                <div className="text-[11px] text-slate-500">{asset.environment}</div>
                              </td>
                              <td
                                title={asset.osOrFirmwareVersion}
                                className="px-3 py-2.5 font-mono text-[11px] text-slate-800 max-w-[190px] truncate"
                              >
                                {asset.osOrFirmwareVersion}
                              </td>
                              <td className="px-3 py-2.5 font-mono text-[11px] text-slate-700 whitespace-nowrap tabular-nums">
                                {asset.hardware ? (
                                  <>
                                    <div>
                                      {asset.hardware.cpuThreads}T · {asset.hardware.ramTotalGb} GB
                                    </div>
                                    <div className="text-slate-500">
                                      {asset.hardware.architecture}
                                    </div>
                                  </>
                                ) : (
                                  <span className="text-slate-400">Not scanned</span>
                                )}
                              </td>
                              <td className="px-3 py-2.5 text-right font-mono tabular-nums text-slate-800">
                                {swCount}
                              </td>
                              <td className="px-3 py-2.5">
                                <StatusBadge label={asset.connectorHealth} compact />
                              </td>
                              <td className="px-3 py-2.5 font-mono text-[11px] text-slate-600 tabular-nums whitespace-nowrap">
                                {formatShortDate(asset.lastScanAt)}
                              </td>
                            </tr>
                          );
                        })}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Mobile Card Stack */}
      <div className="md:hidden space-y-2.5">
        {visibleAssets.length === 0 ? (
          <div className="rounded-lg border border-slate-200 bg-white p-4 text-center text-xs text-slate-500 space-y-1.5">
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
          groupedBuckets.map((bucket) => (
            <div key={bucket.key} className="space-y-2">
              {groupBy !== 'none' && (
                <div className="px-2 pt-1 text-xs font-semibold text-slate-700">
                  {bucket.label} ({bucket.assets.length})
                </div>
              )}
              {bucket.assets.map((asset) => {
                const swCount = softwareCountMap.get(asset.id) || 0;
                return (
                  <div
                    key={asset.id}
                    className="rounded-lg border border-slate-200 bg-white p-3.5 space-y-2"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <input
                          type="checkbox"
                          aria-label={`Select ${asset.hostname}`}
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
                      <StatusBadge label={asset.connectorHealth} compact />
                    </div>
                    <div className="text-xs text-slate-600">
                      {asset.groupTag || 'Ungrouped'}
                      {asset.subGroupTag ? ` › ${asset.subGroupTag}` : ''} · {asset.assetType} ·{' '}
                      <span className="font-mono">{asset.ipAddresses[0]}</span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-800 truncate">
                      {asset.osOrFirmwareVersion}
                    </div>
                    <div className="text-[11px] font-mono text-slate-500 flex items-center gap-2 flex-wrap">
                      {asset.hardware && (
                        <span>
                          {asset.hardware.cpuThreads}T · {asset.hardware.ramTotalGb} GB RAM
                        </span>
                      )}
                      <span>{swCount} software items</span>
                    </div>
                  </div>
                );
              })}
            </div>
          ))
        )}
      </div>

      {/* Pagination (flat view) */}
      {groupBy === 'none' && (
        <div className="flex items-center justify-between text-xs text-slate-600 bg-white border border-slate-200 rounded-lg px-4 py-2.5">
          <span className="tabular-nums">
            Showing {(currentPage - 1) * pageSize + (visibleAssets.length ? 1 : 0)}–
            {(currentPage - 1) * pageSize + visibleAssets.length} of {sorted.length} assets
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
      )}

      {/* Register Asset Modal */}
      {showAddModal && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) setShowAddModal(false);
          }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-md rounded-lg bg-white border border-slate-200 p-4 space-y-3 shadow-xl">
            <h3 className="text-base font-semibold text-slate-900">Add Infrastructure Asset</h3>
            <p className="text-xs text-slate-500">
              Assets are tracked strictly in read-only inventory mode. Run the manual scanner on
              each device to capture precise hardware, registry, and on-device software versions.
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
                  placeholder="e.g. wks-finance-01 or localhost"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">IP / DNS Target *</label>
                <input
                  value={newIp}
                  onChange={(e) => setNewIp(e.target.value)}
                  placeholder="e.g. 192.168.1.50"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
                />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block font-medium text-slate-700 mb-1">Asset Group</label>
                  <input
                    list="add-group-suggestions"
                    value={newGroup}
                    onChange={(e) => setNewGroup(e.target.value)}
                    placeholder="e.g. Finance PCs"
                    className="w-full rounded-lg border border-slate-300 px-2.5 py-2"
                  />
                  <datalist id="add-group-suggestions">
                    {existingGroups.map((g) => (
                      <option key={g} value={g} />
                    ))}
                  </datalist>
                </div>
                <div>
                  <label className="block font-medium text-slate-700 mb-1">Site</label>
                  <input
                    value={newSite}
                    onChange={(e) => setNewSite(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-2.5 py-2"
                  />
                </div>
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
                      'Windows Desktop',
                      'Windows Laptop',
                      'Windows Server',
                      'macOS Laptop',
                      'macOS Desktop',
                      'Linux Server',
                      'Virtual Machine',
                      'Mobile Device',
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
                  <label className="block font-medium text-slate-700 mb-1">Method</label>
                  <select
                    value={newMethod}
                    onChange={(e) => setNewMethod(e.target.value as ConnectionMethod)}
                    className="w-full rounded-lg border border-slate-300 px-2.5 py-2"
                  >
                    {[
                      'WMI / CIM',
                      'AD / WinRM',
                      'SSH',
                      'Local Host Agent',
                      'Vendor REST API',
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
              <div>
                <label className="block font-medium text-slate-700 mb-1">
                  OS / Firmware (optional)
                </label>
                <input
                  value={newOs}
                  onChange={(e) => setNewOs(e.target.value)}
                  placeholder="Populated automatically after manual scan"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
                />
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
                disabled={busy || !newHostname.trim() || !newIp.trim()}
                onClick={async () => {
                  if (busy || !newHostname.trim() || !newIp.trim()) return;
                  setBusy(true);
                  try {
                    await onCreateAsset({
                      hostname: newHostname.trim(),
                      ipAddresses: [newIp.trim()],
                      assetType: newType,
                      connectionMethod: newMethod,
                      site: newSite,
                      groupTag: newGroup.trim() || undefined,
                      osOrFirmwareVersion: newOs || 'Unscanned',
                    });
                    setNewHostname('');
                    setNewIp('');
                    setNewGroup('');
                    setNewOs('');
                    setShowAddModal(false);
                  } catch (err) {
                    onNotify?.(err instanceof Error ? err.message : 'Failed to save asset', true);
                  } finally {
                    setBusy(false);
                  }
                }}
                className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45"
              >
                {busy ? 'Saving...' : 'Save Asset'}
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
          <div className="w-full max-w-lg rounded-lg bg-white border border-slate-200 p-4 space-y-3 shadow-xl">
            <h3 className="text-base font-semibold text-slate-900">Import Assets via CSV</h3>
            <p className="text-xs text-slate-600">
              Format:{' '}
              <span className="font-mono">
                hostname,ip,assetType,site,department,osOrFirmware
              </span>
              . Imported assets stay Unscanned until you run a manual scan.
            </p>
            <textarea
              rows={5}
              value={csvText}
              onChange={(e) => setCsvText(e.target.value)}
              placeholder="wks-acc-01,192.168.10.20,Windows Desktop,HQ,Accounting,Windows 11 Pro"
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
                disabled={busy || !csvText.trim()}
                onClick={async () => {
                  if (busy) return;
                  const lines = csvText
                    .split('\n')
                    .map((l) => l.trim())
                    .filter(Boolean);
                  const rows = lines
                    .map((line, idx) => {
                      const [hostname, ip, assetType, site, department, osOrFirmwareVersion] = line
                        .split(',')
                        .map((s) => s.trim());
                      if (
                        idx === 0 &&
                        hostname.toLowerCase() === 'hostname' &&
                        (ip || '').toLowerCase().startsWith('ip')
                      ) {
                        return null;
                      }
                      if (!hostname || !ip) return null;
                      return {
                        hostname,
                        ip,
                        assetType: (assetType as AssetType) || 'Windows Desktop',
                        site,
                        department,
                        osOrFirmwareVersion,
                      };
                    })
                    .filter((r): r is NonNullable<typeof r> => r !== null);
                  if (rows.length === 0) {
                    onNotify?.('No valid rows found (each row requires hostname,ip).', true);
                    return;
                  }
                  setBusy(true);
                  try {
                    await onImportCsv(rows);
                    setCsvText('');
                    setShowCsvModal(false);
                  } catch (err) {
                    onNotify?.(err instanceof Error ? err.message : 'CSV import failed', true);
                  } finally {
                    setBusy(false);
                  }
                }}
                className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45"
              >
                {busy ? 'Importing...' : 'Import CSV'}
              </button>
            </div>
          </div>
        </div>
      )}
      {/* Auto-Group Studio Modal */}
      {showAutoGroupModal && (
        <AssetAutoGroupModal
          allAssets={workspace.assets}
          filteredAssets={sorted}
          selectedIds={selectedIds}
          onClose={() => setShowAutoGroupModal(false)}
          onApply={onAutoGroupAssets}
        />
      )}

      {/* Manage Groups & Persistent Auto-Group Rules Modal */}
      {showManageGroupsModal && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) setShowManageGroupsModal(false);
          }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-2xl max-h-[85vh] overflow-y-auto rounded-lg bg-white border border-slate-200 p-4 space-y-3.5 shadow-xl text-xs">
            <div className="flex items-start justify-between gap-3 border-b border-slate-200 pb-3">
              <div>
                <h3 className="text-base font-semibold text-slate-900">
                  Manage Asset Groups &amp; Auto-Group Rules
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Rename or merge groups, clear unused tags, or save rules that automatically classify newly added or imported assets. Use <span className="font-mono">Parent / Child</span> for hierarchy.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowManageGroupsModal(false)}
                aria-label="Close group manager"
                className="p-1.5 rounded text-slate-400 hover:text-slate-700 hover:bg-slate-100"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Existing Groups: Rename/Merge & Delete */}
            <div className="space-y-2.5">
              <div className="font-semibold text-slate-900">
                Existing Groups ({existingGroups.length})
              </div>
              {existingGroups.length === 0 ? (
                <div className="rounded-lg border border-dashed border-slate-200 p-4 text-center text-slate-500">
                  No asset groups defined yet.
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-center rounded-lg border border-slate-200 bg-slate-50 p-3">
                    <select
                      value={renameFromGroup}
                      onChange={(e) => setRenameFromGroup(e.target.value)}
                      className="sm:col-span-5 rounded border border-slate-300 bg-white px-2.5 py-1.5"
                    >
                      {existingGroups.map((g) => (
                        <option key={g} value={g}>
                          {g}
                        </option>
                      ))}
                    </select>
                    <input
                      value={renameToGroup}
                      onChange={(e) => setRenameToGroup(e.target.value)}
                      placeholder="New or target group (e.g. HQ / Workstations)"
                      className="sm:col-span-5 rounded border border-slate-300 bg-white px-2.5 py-1.5"
                    />
                    <button
                      type="button"
                      disabled={busy || !renameFromGroup || !renameToGroup.trim()}
                      onClick={async () => {
                        setBusy(true);
                        try {
                          const res = await api.renameAssetGroup(renameFromGroup, renameToGroup.trim());
                          await onRefreshWorkspace?.();
                          setRenameFromGroup(res.toGroup);
                          setRenameToGroup('');
                          onNotify?.(
                            `Moved ${res.movedCount} asset(s) from "${res.fromGroup}" to "${res.toGroup}".`
                          );
                        } catch (err) {
                          onNotify?.(err instanceof Error ? err.message : 'Rename failed', true);
                        } finally {
                          setBusy(false);
                        }
                      }}
                      className="sm:col-span-2 px-3 py-1.5 rounded bg-blue-700 text-white font-medium hover:bg-blue-800 disabled:opacity-45 whitespace-nowrap"
                    >
                      Rename
                    </button>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    {existingGroups.map((g) => {
                      const count = workspace.assets.filter((a) => (a.groupTag || '').trim() === g).length;
                      return (
                        <div
                          key={g}
                          className="inline-flex items-center gap-1.5 rounded border border-slate-200 bg-white px-2.5 py-1"
                        >
                          <span className="font-medium text-slate-800">{g}</span>
                          <span className="font-mono text-[10px] text-slate-400">({count})</span>
                          <button
                            type="button"
                            title={`Clear group "${g}" from ${count} asset(s)`}
                            onClick={async () => {
                              setBusy(true);
                              try {
                                const res = await api.deleteAssetGroup(g);
                                await onRefreshWorkspace?.();
                                onNotify?.(`Cleared group "${g}" from ${res.clearedCount} asset(s).`);
                              } catch (err) {
                                onNotify?.(err instanceof Error ? err.message : 'Delete failed', true);
                              } finally {
                                setBusy(false);
                              }
                            }}
                            className="text-slate-400 hover:text-red-700 ml-1"
                          >
                            <Trash2 className="w-3 h-3" />
                          </button>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>

            {/* Persistent Auto-Group Rules */}
            <div className="space-y-3 border-t border-slate-200 pt-4">
              <div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-semibold text-slate-900">
                    Saved Auto-Group Rules ({(workspace.autoGroupRules || []).length})
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => {
                        setRuleName('Mission-Critical Prod');
                        setRuleField('criticality');
                        setRuleOp('equals');
                        setRulePattern('Critical');
                        setRuleTargetGroup('Mission-Critical Production');
                        setRuleAddTag('tier:critical-prod');
                      }}
                      className="px-2 py-0.5 rounded border border-slate-200 bg-slate-50 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
                    >
                      Preset: Critical Prod
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setRuleName('Test & Staging Lab');
                        setRuleField('environment');
                        setRuleOp('equals');
                        setRulePattern('Lab');
                        setRuleTargetGroup('Test & Validation Lab');
                        setRuleAddTag('tier:test-lab');
                      }}
                      className="px-2 py-0.5 rounded border border-slate-200 bg-slate-50 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
                    >
                      Preset: Test / Lab
                    </button>
                  </div>
                </div>
                <p className="text-[11px] text-slate-500">
                  Automatically applied whenever new assets are created or imported from Domain Scan.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-12 gap-2 rounded-lg border border-slate-200 bg-slate-50 p-3">
                <input
                  value={ruleName}
                  onChange={(e) => setRuleName(e.target.value)}
                  placeholder="Rule name (e.g. Finance Department)"
                  className="sm:col-span-4 rounded border border-slate-300 bg-white px-2.5 py-1.5"
                />
                <select
                  value={ruleField}
                  onChange={(e) => setRuleField(e.target.value as AutoGroupRule['field'])}
                  className="sm:col-span-4 rounded border border-slate-300 bg-white px-2.5 py-1.5"
                >
                  <option value="hostname">Hostname</option>
                  <option value="department">Department</option>
                  <option value="os">OS / Firmware</option>
                  <option value="criticality">Criticality</option>
                  <option value="environment">Environment (Prod / Staging / Lab)</option>
                  <option value="assetType">Asset Type</option>
                  <option value="ip">IPv4 Address</option>
                  <option value="site">Site</option>
                  <option value="domain">Domain / Workgroup</option>
                </select>
                <select
                  value={ruleOp}
                  onChange={(e) => setRuleOp(e.target.value as AutoGroupRule['op'])}
                  className="sm:col-span-4 rounded border border-slate-300 bg-white px-2.5 py-1.5"
                >
                  <option value="startsWith">Starts with</option>
                  <option value="endsWith">Ends with</option>
                  <option value="contains">Contains</option>
                  <option value="equals">Equals</option>
                  <option value="cidrPrefix">IP Prefix (e.g. 10.20.)</option>
                </select>
                <input
                  value={rulePattern}
                  onChange={(e) => setRulePattern(e.target.value)}
                  placeholder="Match pattern (e.g. FIN- or 10.20.1.)"
                  className="sm:col-span-4 rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
                />
                <input
                  value={ruleTargetGroup}
                  onChange={(e) => setRuleTargetGroup(e.target.value)}
                  placeholder="Target group (Parent / Child)"
                  className="sm:col-span-4 rounded border border-slate-300 bg-white px-2.5 py-1.5"
                />
                <input
                  value={ruleAddTag}
                  onChange={(e) => setRuleAddTag(e.target.value)}
                  placeholder="Optional tag"
                  className="sm:col-span-4 rounded border border-slate-300 bg-white px-2.5 py-1.5"
                />
                <div className="sm:col-span-12 flex items-center justify-between gap-2 pt-1">
                  <label className="inline-flex items-center gap-2 text-slate-700 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={ruleRunNow}
                      onChange={(e) => setRuleRunNow(e.target.checked)}
                      className="rounded border-slate-300"
                    />
                    <span>Apply immediately to existing assets</span>
                  </label>
                  <button
                    type="button"
                    disabled={
                      busy || !ruleName.trim() || !rulePattern.trim() || !ruleTargetGroup.trim()
                    }
                    onClick={async () => {
                      setBusy(true);
                      try {
                        const res = await api.createAutoGroupRule({
                          name: ruleName.trim(),
                          field: ruleField,
                          op: ruleOp,
                          pattern: rulePattern.trim(),
                          targetGroup: ruleTargetGroup.trim(),
                          addTag: ruleAddTag.trim() || undefined,
                          runNow: ruleRunNow,
                        });
                        await onRefreshWorkspace?.();
                        setRuleName('');
                        setRulePattern('');
                        setRuleTargetGroup('');
                        setRuleAddTag('');
                        onNotify?.(
                          `Saved rule "${res.rule.name}"${ruleRunNow ? ` (${res.matchedCount} asset(s) updated).` : '.'}`
                        );
                      } catch (err) {
                        onNotify?.(err instanceof Error ? err.message : 'Rule creation failed', true);
                      } finally {
                        setBusy(false);
                      }
                    }}
                    className="px-3 py-1.5 rounded bg-slate-900 text-white font-medium hover:bg-slate-800 disabled:opacity-45"
                  >
                    Save Rule
                  </button>
                </div>
              </div>

              {(workspace.autoGroupRules || []).length > 0 && (
                <div className="divide-y divide-slate-200 border border-slate-200 rounded-lg overflow-hidden">
                  {(workspace.autoGroupRules || []).map((rule) => (
                    <div
                      key={rule.id}
                      className="px-3 py-2.5 flex items-center justify-between gap-3 bg-white"
                    >
                      <div className="min-w-0">
                        <div className="font-semibold text-slate-900">{rule.name}</div>
                        <div className="font-mono text-[11px] text-slate-500 truncate">
                          {rule.field} {rule.op} &quot;{rule.pattern}&quot; → {rule.targetGroup}
                          {rule.addTag ? ` [+${rule.addTag}]` : ''}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={async () => {
                          setBusy(true);
                          try {
                            await api.deleteAutoGroupRule(rule.id);
                            await onRefreshWorkspace?.();
                            onNotify?.(`Deleted rule "${rule.name}".`);
                          } catch (err) {
                            onNotify?.(err instanceof Error ? err.message : 'Delete failed', true);
                          } finally {
                            setBusy(false);
                          }
                        }}
                        className="p-1.5 rounded text-slate-400 hover:text-red-700 hover:bg-red-50 shrink-0"
                        aria-label={`Delete rule ${rule.name}`}
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
