import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  Globe,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
  XCircle,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  type CustomUpdateSource,
  type ExportableUpdateSource,
  formatAllowlistExport,
  UPDATE_SOURCE_CATEGORIES,
  UPDATE_SOURCE_ENTRIES,
  type UpdateSourceCategoryId,
  type UpdateSourceCheckResult,
  type UpdateSourceProtocol,
} from '../../../shared/updateSources.ts';
import { api } from '../../api.ts';
import { downloadBlob } from '../../utils/download.ts';
import { ModalShell, StatCard } from '../ui/ModalShell.tsx';

type UsageFilter = 'all' | 'active-fetch' | 'binary-download' | 'endpoint-allowlist' | 'custom';

interface DisplayRow extends ExportableUpdateSource {
  isCustom: boolean;
  enabled: boolean;
  customRecord?: CustomUpdateSource;
}

function UsageBadge({ usage }: { usage: DisplayRow['usage'] }) {
  if (usage === 'active-fetch') {
    return (
      <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-semibold bg-blue-50 text-blue-700 border border-blue-200 whitespace-nowrap">
        Live Fetch
      </span>
    );
  }
  if (usage === 'binary-download') {
    return (
      <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200 whitespace-nowrap">
        Download CDN
      </span>
    );
  }
  if (usage === 'custom') {
    return (
      <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-semibold bg-violet-50 text-violet-700 border border-violet-200 whitespace-nowrap">
        Custom
      </span>
    );
  }
  return (
    <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-semibold bg-slate-100 text-slate-700 border border-slate-200 whitespace-nowrap">
      Allowlist
    </span>
  );
}

export function UpdateSourcesTab({
  canOperate,
  isAdmin,
  lastFeedSyncAt,
  onNotify,
}: {
  canOperate: boolean;
  isAdmin: boolean;
  lastFeedSyncAt?: string | null;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [customSources, setCustomSources] = useState<CustomUpdateSource[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<'all' | UpdateSourceCategoryId>('all');
  const [usageFilter, setUsageFilter] = useState<UsageFilter>('all');
  const [checking, setChecking] = useState(false);
  const [checkResults, setCheckResults] = useState<Record<string, UpdateSourceCheckResult>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const [modalOpen, setModalOpen] = useState(false);
  const [editingSource, setEditingSource] = useState<CustomUpdateSource | null>(null);
  const [formLabel, setFormLabel] = useState('');
  const [formCategory, setFormCategory] = useState<UpdateSourceCategoryId>('ms-catalog');
  const [formHost, setFormHost] = useState('');
  const [formUrl, setFormUrl] = useState('');
  const [formProtocol, setFormProtocol] = useState<UpdateSourceProtocol>('HTTPS');
  const [formDescription, setFormDescription] = useState('');
  const [formAllowBinary, setFormAllowBinary] = useState(true);
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const loadSources = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const res = await api.getUpdateSources();
      setCustomSources(res.customSources ?? []);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to load update sources.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSources();
  }, [loadSources]);

  const allRows = useMemo<DisplayRow[]>(() => {
    const builtIn: DisplayRow[] = UPDATE_SOURCE_ENTRIES.map((e) => ({
      id: e.id,
      category: e.category,
      groupLabel: e.groupLabel,
      label: e.label,
      hostPattern: e.hostPattern,
      url: e.url,
      protocol: e.protocol,
      usage: e.usage,
      allowBinaryDownload: e.allowBinaryDownload,
      requiredFor: e.requiredFor,
      description: e.description,
      isCustom: false,
      enabled: true,
    }));
    const custom: DisplayRow[] = customSources.map((c) => ({
      id: c.id,
      category: c.category,
      groupLabel: 'Custom Admin Sources',
      label: c.label,
      hostPattern: c.hostPattern,
      url: c.url,
      protocol: c.protocol,
      usage: 'custom',
      allowBinaryDownload: c.allowBinaryDownload,
      requiredFor: c.allowBinaryDownload ? 'Custom binary downloads' : 'Custom firewall allowlist',
      description: c.description,
      isCustom: true,
      enabled: c.enabled,
      customRecord: c,
    }));
    return [...builtIn, ...custom];
  }, [customSources]);

  const filteredRows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return allRows.filter((row) => {
      if (categoryFilter !== 'all' && row.category !== categoryFilter) return false;
      if (usageFilter === 'custom' && !row.isCustom) return false;
      if (usageFilter === 'active-fetch' && row.usage !== 'active-fetch') return false;
      if (usageFilter === 'binary-download' && !row.allowBinaryDownload) return false;
      if (usageFilter === 'endpoint-allowlist' && row.usage !== 'endpoint-allowlist') return false;
      if (!q) return true;
      return (
        row.label.toLowerCase().includes(q) ||
        row.hostPattern.toLowerCase().includes(q) ||
        (row.url || '').toLowerCase().includes(q) ||
        row.groupLabel.toLowerCase().includes(q) ||
        row.requiredFor.toLowerCase().includes(q) ||
        row.description.toLowerCase().includes(q)
      );
    });
  }, [allRows, categoryFilter, search, usageFilter]);

  const groupedByCategory = useMemo(() => {
    const map = new Map<UpdateSourceCategoryId, DisplayRow[]>();
    for (const row of filteredRows) {
      const list = map.get(row.category) || [];
      list.push(row);
      map.set(row.category, list);
    }
    return UPDATE_SOURCE_CATEGORIES.filter((cat) => map.has(cat.id)).map((cat) => ({
      meta: cat,
      rows: map.get(cat.id) || [],
    }));
  }, [filteredRows]);

  const summary = useMemo(() => {
    const uniqueHosts = new Set(allRows.filter((r) => r.enabled).map((r) => r.hostPattern));
    return {
      totalEntries: allRows.length,
      uniqueHosts: uniqueHosts.size,
      activeFeeds: allRows.filter((r) => r.usage === 'active-fetch').length,
      binaryDownloadHosts: allRows.filter((r) => r.allowBinaryDownload && r.enabled).length,
      customCount: customSources.length,
    };
  }, [allRows, customSources.length]);

  const copyText = async (key: string, text: string, successMessage: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800);
      onNotify?.(successMessage);
    } catch {
      onNotify?.('Clipboard access denied by browser.', true);
    }
  };

  const handleExport = (format: 'txt' | 'csv' | 'json') => {
    const exportable = filteredRows.filter((r) => r.enabled);
    const content = formatAllowlistExport(exportable, format);
    const mime =
      format === 'json'
        ? 'application/json;charset=utf-8;'
        : format === 'csv'
          ? 'text/csv;charset=utf-8;'
          : 'text/plain;charset=utf-8;';
    const filename = `patchpilot-update-sources.${format}`;
    downloadBlob(new Blob([content], { type: mime }), filename);
    onNotify?.(`Exported ${exportable.length} endpoint(s) to ${filename}.`);
  };

  const handleCheckLinks = async () => {
    setChecking(true);
    try {
      const res = await api.checkUpdateSources();
      const map: Record<string, UpdateSourceCheckResult> = {};
      for (const r of res.results) map[r.id] = r;
      setCheckResults((prev) => ({ ...prev, ...map }));
      const checkedCount = res.results.filter((r) => r.checked).length;
      const reachableCount = res.results.filter((r) => r.checked && r.reachable).length;
      onNotify?.(
        checkedCount > 0
          ? `Checked ${checkedCount} live update link(s): ${reachableCount} reachable.`
          : 'No concrete HTTPS links available to check.',
        checkedCount > 0 && reachableCount === 0
      );
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Unable to check update links.', true);
    } finally {
      setChecking(false);
    }
  };

  const openAddModal = () => {
    setEditingSource(null);
    setFormLabel('');
    setFormCategory('ms-catalog');
    setFormHost('');
    setFormUrl('');
    setFormProtocol('HTTPS');
    setFormDescription('');
    setFormAllowBinary(true);
    setFormError(null);
    setModalOpen(true);
  };

  const openEditModal = (src: CustomUpdateSource) => {
    setEditingSource(src);
    setFormLabel(src.label);
    setFormCategory(src.category);
    setFormHost(src.hostPattern);
    setFormUrl(src.url || '');
    setFormProtocol(src.protocol);
    setFormDescription(src.description);
    setFormAllowBinary(src.allowBinaryDownload);
    setFormError(null);
    setModalOpen(true);
  };

  const handleSaveCustom = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (!formLabel.trim()) {
      setFormError('Enter a name for this update source.');
      return;
    }
    if (!formHost.trim() && !formUrl.trim()) {
      setFormError('Enter a domain/wildcard host pattern or a full HTTPS URL.');
      return;
    }
    setSaving(true);
    try {
      const payload = {
        label: formLabel.trim(),
        category: formCategory,
        hostPattern: formHost.trim() || undefined,
        url: formUrl.trim() || undefined,
        protocol: formProtocol,
        description: formDescription.trim(),
        allowBinaryDownload: formAllowBinary,
      };
      if (editingSource) {
        const updated = await api.updateCustomUpdateSource(editingSource.id, payload);
        setCustomSources((prev) => prev.map((c) => (c.id === updated.id ? updated : c)));
        onNotify?.(`Updated custom source "${updated.label}".`);
      } else {
        const created = await api.createCustomUpdateSource(payload);
        setCustomSources((prev) => [...prev, created]);
        onNotify?.(`Added custom source "${created.label}".`);
      }
      setModalOpen(false);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to save custom update source.');
    } finally {
      setSaving(false);
    }
  };

  const handleToggleCustom = async (src: CustomUpdateSource) => {
    try {
      const updated = await api.updateCustomUpdateSource(src.id, { enabled: !src.enabled });
      setCustomSources((prev) => prev.map((c) => (c.id === updated.id ? updated : c)));
      onNotify?.(`${updated.label} ${updated.enabled ? 'enabled' : 'disabled'}.`);
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Failed to update source.', true);
    }
  };

  const handleDeleteCustom = async (src: CustomUpdateSource) => {
    setDeletingId(src.id);
    try {
      await api.deleteCustomUpdateSource(src.id);
      setCustomSources((prev) => prev.filter((c) => c.id !== src.id));
      onNotify?.(`Removed custom source "${src.label}".`);
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Failed to delete source.', true);
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="space-y-4">
      {/* Header Banner */}
      <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
        <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-3">
          <div className="space-y-1">
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <Globe className="w-4 h-4 text-blue-700" />
              <span>Central Update Sources &amp; Firewall Allowlist</span>
            </h2>
            <p className="text-xs text-slate-600 max-w-3xl">
              Single source of truth for every link PatchPilot uses to fetch threat feeds, look up
              Microsoft Update Catalog packages, and download Windows, Microsoft 365, Edge,
              Defender, and Store/Intune updates. Share or export this list with your firewall or
              proxy team.
            </p>
            {lastFeedSyncAt && (
              <div className="text-[11px] text-slate-500">
                Last threat feed sync: {new Date(lastFeedSyncAt).toLocaleString()}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {canOperate && (
              <button
                type="button"
                disabled={checking}
                onClick={() => void handleCheckLinks()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${checking ? 'animate-spin' : ''}`} />
                <span>{checking ? 'Checking…' : 'Test Live Links'}</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => {
                const hosts = Array.from(
                  new Set(filteredRows.filter((r) => r.enabled).map((r) => r.hostPattern))
                ).join('\n');
                void copyText('all-hosts', hosts, 'Copied filtered host allowlist to clipboard.');
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              {copiedKey === 'all-hosts' ? (
                <Check className="w-3.5 h-3.5 text-emerald-600" />
              ) : (
                <Copy className="w-3.5 h-3.5" />
              )}
              <span>Copy Hosts</span>
            </button>
            <div className="inline-flex items-center rounded-md border border-slate-300 bg-white overflow-hidden">
              <button
                type="button"
                onClick={() => handleExport('txt')}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 border-r border-slate-200"
                title="Export plain-text domain list for firewall or proxy"
              >
                <Download className="w-3 h-3" />
                <span>TXT</span>
              </button>
              <button
                type="button"
                onClick={() => handleExport('csv')}
                className="px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 border-r border-slate-200"
                title="Export detailed CSV spreadsheet"
              >
                CSV
              </button>
              <button
                type="button"
                onClick={() => handleExport('json')}
                className="px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
                title="Export structured JSON feed"
              >
                JSON
              </button>
            </div>
            {isAdmin && (
              <button
                type="button"
                onClick={openAddModal}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-blue-700 text-white text-xs font-medium hover:bg-blue-800"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Add Custom Source</span>
              </button>
            )}
          </div>
        </div>

        {/* Summary KPIs */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 pt-1">
          <StatCard
            label="Total Endpoints"
            value={summary.totalEntries}
            subtext={`${summary.uniqueHosts} unique host patterns`}
          />
          <StatCard
            label="Live Fetch APIs"
            value={summary.activeFeeds}
            subtext="Feeds & Catalog lookups"
            valueClassName="text-blue-700"
          />
          <StatCard
            label="Download CDNs"
            value={summary.binaryDownloadHosts}
            subtext="Allowlisted for binaries"
            valueClassName="text-emerald-700"
          />
          <StatCard
            label="Custom Sources"
            value={summary.customCount}
            subtext="Admin-configured links"
            valueClassName="text-violet-700"
          />
        </div>
      </div>

      {/* Filters */}
      <div className="rounded-lg border border-slate-200 bg-white p-3 flex flex-col lg:flex-row lg:items-center gap-3">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search domains, URLs, Windows Update, Office, Edge, Defender, CRL…"
            className="w-full pl-8 pr-3 py-1.5 text-xs border border-slate-300 rounded-md text-slate-900 bg-white focus:outline-none focus:border-blue-600"
          />
        </div>

        <select
          aria-label="Filter by category"
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value as 'all' | UpdateSourceCategoryId)}
          className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md bg-white text-slate-800"
        >
          <option value="all">All Categories ({allRows.length})</option>
          {UPDATE_SOURCE_CATEGORIES.map((cat) => {
            const count = allRows.filter((r) => r.category === cat.id).length;
            return (
              <option key={cat.id} value={cat.id}>
                {cat.shortTitle} ({count})
              </option>
            );
          })}
        </select>

        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              ['all', 'All'],
              ['active-fetch', 'Live Fetch'],
              ['binary-download', 'Download CDNs'],
              ['endpoint-allowlist', 'Allowlist'],
              ['custom', 'Custom'],
            ] as Array<[UsageFilter, string]>
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setUsageFilter(id)}
              className={`px-2.5 py-1 rounded-md text-xs font-medium border transition-colors ${
                usageFilter === id
                  ? 'border-blue-600 bg-blue-50 text-blue-800'
                  : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {loadError && (
        <div className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-700">
          {loadError}
        </div>
      )}

      {loading ? (
        <div className="rounded-lg border border-slate-200 bg-white p-6 text-xs text-slate-500">
          Loading update sources…
        </div>
      ) : groupedByCategory.length === 0 ? (
        <div className="rounded-lg border border-slate-200 bg-white p-8 text-center space-y-2">
          <div className="text-sm font-medium text-slate-800">No endpoints match your filters</div>
          <p className="text-xs text-slate-500">
            Clear your search or choose another category to view all update sources.
          </p>
          <button
            type="button"
            onClick={() => {
              setSearch('');
              setCategoryFilter('all');
              setUsageFilter('all');
            }}
            className="mt-1 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
          >
            Reset Filters
          </button>
        </div>
      ) : (
        <div className="space-y-4">
          {groupedByCategory.map(({ meta, rows }) => (
            <section
              key={meta.id}
              className="rounded-lg border border-slate-200 bg-white overflow-hidden"
            >
              <div className="px-4 py-3 bg-slate-50 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2">
                    <h3 className="text-xs font-semibold text-slate-900">{meta.title}</h3>
                    <span className="text-[10px] font-medium text-slate-500 bg-white border border-slate-200 rounded px-1.5 py-0.5 tabular-nums">
                      {rows.length} endpoint{rows.length === 1 ? '' : 's'}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-600">
                    {meta.summary}
                    {meta.referenceNote ? ` ${meta.referenceNote}` : ''}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    const hosts = Array.from(new Set(rows.map((r) => r.hostPattern))).join('\n');
                    void copyText(
                      `cat-${meta.id}`,
                      hosts,
                      `Copied ${meta.shortTitle} domains to clipboard.`
                    );
                  }}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 bg-white text-[11px] font-medium text-slate-700 hover:bg-slate-100 shrink-0 self-start sm:self-center"
                >
                  {copiedKey === `cat-${meta.id}` ? (
                    <Check className="w-3 h-3 text-emerald-600" />
                  ) : (
                    <Copy className="w-3 h-3" />
                  )}
                  <span>Copy Section</span>
                </button>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-[11px] text-slate-500 uppercase tracking-wide bg-white">
                      <th className="py-2 px-4 font-semibold">Endpoint / Domain</th>
                      <th className="py-2 px-3 font-semibold">Group &amp; Purpose</th>
                      <th className="py-2 px-3 font-semibold">Type</th>
                      <th className="py-2 px-3 font-semibold">Protocol</th>
                      <th className="py-2 px-3 font-semibold">Status</th>
                      <th className="py-2 px-4 font-semibold text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {rows.map((row) => {
                      const check = checkResults[row.id];
                      const copyVal = row.url || row.hostPattern;
                      return (
                        <tr
                          key={row.id}
                          className={`hover:bg-slate-50/70 ${!row.enabled ? 'opacity-60' : ''}`}
                        >
                          <td className="py-2.5 px-4 align-top">
                            <div className="font-mono text-[11px] font-semibold text-slate-900 break-all">
                              {row.hostPattern}
                            </div>
                            {row.url && (
                              <div className="font-mono text-[10px] text-blue-700 break-all mt-0.5">
                                {row.url}
                              </div>
                            )}
                            <div className="text-[11px] text-slate-500 mt-0.5">{row.label}</div>
                          </td>
                          <td className="py-2.5 px-3 align-top max-w-md">
                            <div className="text-[11px] font-medium text-slate-800">
                              {row.groupLabel}
                            </div>
                            <div className="text-[11px] text-slate-500 mt-0.5">
                              {row.description}
                            </div>
                            <div className="text-[10px] text-slate-400 mt-0.5">
                              Used for: {row.requiredFor}
                            </div>
                          </td>
                          <td className="py-2.5 px-3 align-top whitespace-nowrap">
                            <div className="flex flex-col gap-1 items-start">
                              <UsageBadge usage={row.usage} />
                              {row.allowBinaryDownload && (
                                <span className="inline-flex items-center gap-1 text-[10px] text-emerald-700 font-medium">
                                  <ShieldCheck className="w-3 h-3" />
                                  Signed binary OK
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="py-2.5 px-3 align-top whitespace-nowrap font-mono text-[11px] text-slate-600">
                            {row.protocol}
                          </td>
                          <td className="py-2.5 px-3 align-top whitespace-nowrap">
                            {!row.enabled ? (
                              <span className="text-[11px] text-slate-500 font-medium">
                                Disabled
                              </span>
                            ) : check?.checked ? (
                              check.reachable ? (
                                <div className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-700">
                                  <CheckCircle2 className="w-3.5 h-3.5" />
                                  <span>
                                    HTTP {check.statusCode} · {check.latencyMs}ms
                                  </span>
                                </div>
                              ) : (
                                <div
                                  className="inline-flex items-center gap-1 text-[11px] font-medium text-red-700"
                                  title={check.error || 'Unreachable'}
                                >
                                  <XCircle className="w-3.5 h-3.5" />
                                  <span>{check.error || 'Unreachable'}</span>
                                </div>
                              )
                            ) : (
                              <span className="text-[11px] text-slate-400">
                                {row.url && !row.url.includes('{') ? 'Ready to test' : 'Allowlist rule'}
                              </span>
                            )}
                          </td>
                          <td className="py-2.5 px-4 align-top whitespace-nowrap text-right">
                            <div className="inline-flex items-center gap-1">
                              <button
                                type="button"
                                onClick={() =>
                                  void copyText(
                                    row.id,
                                    copyVal,
                                    `Copied ${copyVal} to clipboard.`
                                  )
                                }
                                className="p-1.5 rounded hover:bg-slate-100 text-slate-500 hover:text-slate-900"
                                title={`Copy ${copyVal}`}
                                aria-label={`Copy ${row.label}`}
                              >
                                {copiedKey === row.id ? (
                                  <Check className="w-3.5 h-3.5 text-emerald-600" />
                                ) : (
                                  <Copy className="w-3.5 h-3.5" />
                                )}
                              </button>
                              {isAdmin && row.customRecord && (
                                <>
                                  <button
                                    type="button"
                                    onClick={() => void handleToggleCustom(row.customRecord!)}
                                    className="px-1.5 py-0.5 text-[10px] font-medium rounded border border-slate-200 text-slate-600 hover:bg-slate-100"
                                  >
                                    {row.enabled ? 'Disable' : 'Enable'}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => openEditModal(row.customRecord!)}
                                    className="p-1.5 rounded hover:bg-slate-100 text-slate-500 hover:text-blue-700"
                                    title="Edit custom source"
                                    aria-label={`Edit ${row.label}`}
                                  >
                                    <Pencil className="w-3.5 h-3.5" />
                                  </button>
                                  <button
                                    type="button"
                                    disabled={deletingId === row.id}
                                    onClick={() => void handleDeleteCustom(row.customRecord!)}
                                    className="p-1.5 rounded hover:bg-red-50 text-slate-500 hover:text-red-700 disabled:opacity-50"
                                    title="Delete custom source"
                                    aria-label={`Delete ${row.label}`}
                                  >
                                    <Trash2 className="w-3.5 h-3.5" />
                                  </button>
                                </>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          ))}
        </div>
      )}

      {/* Privacy Notice */}
      <div className="rounded-lg border border-slate-200 bg-slate-50 px-4 py-2.5 text-[11px] text-slate-600">
        All built-in PatchPilot feed checks and downloads are strictly pull-only HTTPS requests.
        No telemetry, usage metrics, or device inventory data is sent to any external endpoint.
      </div>

      {/* Add / Edit Custom Source Modal */}
      {modalOpen && (
        <ModalShell
          title={editingSource ? 'Edit Custom Update Source' : 'Add Custom Update Source'}
          subtitle="Add an approved vendor download host or internal allowlist domain (HTTPS only)."
          onClose={() => setModalOpen(false)}
          footer={
            <>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="px-3 py-1.5 rounded-md border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                Cancel
              </button>
              <button
                type="submit"
                form="custom-update-source-form"
                disabled={saving}
                className="px-3 py-1.5 rounded-md bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-50"
              >
                {saving ? 'Saving…' : editingSource ? 'Save Changes' : 'Add Source'}
              </button>
            </>
          }
        >
          <form id="custom-update-source-form" onSubmit={handleSaveCustom} className="space-y-3">
            {formError && (
              <div className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700">
                {formError}
              </div>
            )}

            <div className="space-y-1">
              <label className="block text-[11px] font-medium text-slate-700">Source Name</label>
              <input
                type="text"
                value={formLabel}
                onChange={(e) => setFormLabel(e.target.value)}
                placeholder="e.g., Dell Command Update Catalog"
                className="w-full px-3 py-1.5 rounded-md border border-slate-300 text-xs text-slate-900"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="block text-[11px] font-medium text-slate-700">Category</label>
                <select
                  value={formCategory}
                  onChange={(e) => setFormCategory(e.target.value as UpdateSourceCategoryId)}
                  className="w-full px-2.5 py-1.5 rounded-md border border-slate-300 text-xs text-slate-900 bg-white"
                >
                  {UPDATE_SOURCE_CATEGORIES.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.shortTitle}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1">
                <label className="block text-[11px] font-medium text-slate-700">Protocol</label>
                <select
                  value={formProtocol}
                  onChange={(e) => setFormProtocol(e.target.value as UpdateSourceProtocol)}
                  className="w-full px-2.5 py-1.5 rounded-md border border-slate-300 text-xs text-slate-900 bg-white"
                >
                  <option value="HTTPS">HTTPS</option>
                  <option value="API">API</option>
                  <option value="HTTP/HTTPS">HTTP/HTTPS</option>
                </select>
              </div>
            </div>

            <div className="space-y-1">
              <label className="block text-[11px] font-medium text-slate-700">
                Host Pattern (domain or *.wildcard)
              </label>
              <input
                type="text"
                value={formHost}
                onChange={(e) => setFormHost(e.target.value)}
                placeholder="e.g., downloads.dell.com or *.vendorcdn.com"
                className="w-full px-3 py-1.5 rounded-md border border-slate-300 font-mono text-xs text-slate-900"
              />
            </div>

            <div className="space-y-1">
              <label className="block text-[11px] font-medium text-slate-700">
                Direct HTTPS URL (optional, used for link checks)
              </label>
              <input
                type="url"
                value={formUrl}
                onChange={(e) => setFormUrl(e.target.value)}
                placeholder="https://downloads.vendor.com/catalog"
                className="w-full px-3 py-1.5 rounded-md border border-slate-300 font-mono text-xs text-slate-900"
              />
            </div>

            <div className="space-y-1">
              <label className="block text-[11px] font-medium text-slate-700">
                Description / Purpose
              </label>
              <textarea
                rows={2}
                value={formDescription}
                onChange={(e) => setFormDescription(e.target.value)}
                placeholder="Explain what patches or firmware packages come from this source."
                className="w-full px-3 py-1.5 rounded-md border border-slate-300 text-xs text-slate-900"
              />
            </div>

            <label className="flex items-start gap-2 cursor-pointer pt-1">
              <input
                type="checkbox"
                checked={formAllowBinary}
                onChange={(e) => setFormAllowBinary(e.target.checked)}
                className="mt-0.5 rounded border-slate-300 text-blue-700"
              />
              <span className="text-[11px] text-slate-700">
                Allow this domain in binary patch download allowlist checks
              </span>
            </label>
          </form>
        </ModalShell>
      )}
    </div>
  );
}
