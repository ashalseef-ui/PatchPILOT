import { Layers, Sparkles, X } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type { Asset } from '../../../shared/types/index.ts';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';
import {
  buildAutoGroupPreview,
  type AutoGroupStrategy,
  type CustomRuleField,
  type CustomRuleOp,
} from '../../utils/assetManagement.ts';
import { SegmentedToggle } from '../dashboard/DashboardCharts.tsx';

const STRATEGY_LABELS: Record<AutoGroupStrategy, string> = {
  department: 'Department',
  criticality: 'Criticality Tier',
  environmentCriticality: 'Prod vs Test Tiers',
  osFamily: 'OS Family',
  subnet24: 'Subnet (/24)',
  subnet16: 'Supernet (/16)',
  nameSeries: 'Name Series',
  domain: 'Domain / Workgroup',
  vendorChassis: 'Vendor + Chassis',
  assetType: 'Asset Type',
  customRule: 'Custom Rule',
};

export function AssetAutoGroupModal({
  allAssets,
  filteredAssets,
  selectedIds,
  onClose,
  onApply,
}: {
  allAssets: Asset[];
  filteredAssets: Asset[];
  selectedIds: string[];
  onClose: () => void;
  onApply: (payload: {
    assignments: Array<{ assetId: string; groupTag: string; addTag?: string }>;
    strategyLabel: string;
  }) => Promise<void>;
}) {
  const [scope, setScope] = useState<'all' | 'filtered' | 'selected'>(
    selectedIds.length > 0 ? 'selected' : 'all'
  );
  const [strategy, setStrategy] = useState<AutoGroupStrategy>('subnet24');
  const [onlyUngrouped, setOnlyUngrouped] = useState(true);
  const [prefix, setPrefix] = useState('');
  const [seriesMode, setSeriesMode] = useState<'alphaPrefix' | 'firstSegment' | 'twoSegments'>(
    'alphaPrefix'
  );
  const [addStrategyTag, setAddStrategyTag] = useState(false);

  const [customField, setCustomField] = useState<CustomRuleField>('hostname');
  const [customOp, setCustomOp] = useState<CustomRuleOp>('startsWith');
  const [customPattern, setCustomPattern] = useState('');
  const [customGroupName, setCustomGroupName] = useState('');

  const [excludedGroups, setExcludedGroups] = useState<Set<string>>(new Set());
  const [applying, setApplying] = useState(false);

  const targetAssets = useMemo(() => {
    if (scope === 'selected') {
      const idSet = new Set(selectedIds);
      return allAssets.filter((a) => idSet.has(a.id));
    }
    if (scope === 'filtered') return filteredAssets;
    return allAssets;
  }, [scope, allAssets, filteredAssets, selectedIds]);

  const previewBuckets = useMemo(
    () =>
      buildAutoGroupPreview({
        assets: targetAssets,
        strategy,
        onlyUngrouped,
        prefix,
        seriesMode,
        customField,
        customOp,
        customPattern,
        customGroupName,
      }),
    [
      targetAssets,
      strategy,
      onlyUngrouped,
      prefix,
      seriesMode,
      customField,
      customOp,
      customPattern,
      customGroupName,
    ]
  );

  useEffect(() => {
    setExcludedGroups(new Set());
  }, [strategy, scope, onlyUngrouped, prefix, seriesMode, customField, customOp, customPattern, customGroupName]);

  const activeBuckets = useMemo(
    () => previewBuckets.filter((b) => !excludedGroups.has(b.groupName)),
    [previewBuckets, excludedGroups]
  );

  const totalAssetsToUpdate = useMemo(
    () => activeBuckets.reduce((sum, b) => sum + b.assets.length, 0),
    [activeBuckets]
  );

  const toggleBucket = (groupName: string) => {
    setExcludedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(groupName)) next.delete(groupName);
      else next.add(groupName);
      return next;
    });
  };

  const handleApply = async () => {
    const assignments: Array<{ assetId: string; groupTag: string; addTag?: string }> = [];
    const tagSlug = addStrategyTag ? `auto:${strategy}` : undefined;
    for (const bucket of activeBuckets) {
      for (const a of bucket.assets) {
        assignments.push({
          assetId: a.id,
          groupTag: bucket.groupName,
          addTag: tagSlug,
        });
      }
    }
    if (assignments.length === 0) return;
    setApplying(true);
    try {
      await onApply({
        assignments,
        strategyLabel: STRATEGY_LABELS[strategy],
      });
      onClose();
    } finally {
      setApplying(false);
    }
  };

  useDialogA11y(true, onClose, { disabled: applying });

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'Enter' && !applying && totalAssetsToUpdate > 0) {
        e.preventDefault();
        void handleApply();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  });

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 p-2 sm:p-4"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="auto-group-modal-title"
        className="w-full max-w-3xl max-h-[92vh] sm:max-h-[90vh] rounded-lg border border-slate-200 bg-white shadow-xl flex flex-col overflow-hidden text-xs"
      >
        {/* Header */}
        <div className="px-4 sm:px-5 py-3.5 sm:py-4 border-b border-slate-200 flex items-start justify-between gap-4">
          <div>
            <h3
              id="auto-group-modal-title"
              className="font-display text-base font-bold text-slate-900 flex items-center gap-2"
            >
              <Sparkles className="w-4 h-4 text-blue-700" />
              <span>Auto-Group Assets</span>
            </h3>
            <p className="text-[11px] text-slate-500 mt-0.5">
              Preview and apply persistent group assignments by subnet, naming series, domain, OS, hardware, or custom pattern rules.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close auto-group dialog"
            className="p-1.5 rounded text-slate-500 hover:bg-slate-100"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-3.5 space-y-3">
          {/* Scope & Strategy */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-400 mb-1">
                Apply Scope
              </div>
              <SegmentedToggle
                value={scope}
                onChange={setScope}
                options={[
                  { value: 'all', label: `All (${allAssets.length})` },
                  { value: 'filtered', label: `Filtered (${filteredAssets.length})` },
                  { value: 'selected', label: `Selected (${selectedIds.length})` },
                ]}
              />
            </div>

            <div className="flex flex-col gap-1.5 sm:items-end">
              <label className="inline-flex items-center gap-2 cursor-pointer select-none text-slate-700">
                <input
                  type="checkbox"
                  checked={onlyUngrouped}
                  onChange={(e) => setOnlyUngrouped(e.target.checked)}
                />
                <span>Only ungrouped assets (preserve manual groups)</span>
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer select-none text-slate-600">
                <input
                  type="checkbox"
                  checked={addStrategyTag}
                  onChange={(e) => setAddStrategyTag(e.target.checked)}
                />
                <span>Also tag assets with <span className="font-mono">auto:{strategy}</span></span>
              </label>
            </div>
          </div>

          {/* Strategy Selector Grid */}
          <div>
            <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-400 mb-1.5">
              Grouping Rule
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {(Object.keys(STRATEGY_LABELS) as AutoGroupStrategy[]).map((key) => {
                const active = strategy === key;
                return (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setStrategy(key)}
                    className={`px-3 py-2 rounded-md border text-left font-medium transition-colors ${
                      active
                        ? 'border-blue-600 bg-blue-50 text-blue-900'
                        : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                    }`}
                  >
                    {STRATEGY_LABELS[key]}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Strategy Options */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 bg-slate-50 border border-slate-200 rounded-md p-3">
            <div>
              <label htmlFor="autogroup-prefix" className="block font-medium text-slate-700 mb-1">
                Group Name Prefix (optional)
              </label>
              <input
                id="autogroup-prefix"
                value={prefix}
                onChange={(e) => setPrefix(e.target.value)}
                placeholder={strategy.startsWith('subnet') ? 'e.g. LAN-' : 'e.g. Fleet-'}
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono"
              />
            </div>

            {strategy === 'nameSeries' && (
              <div className="sm:col-span-2">
                <div className="block font-medium text-slate-700 mb-1">
                  Name Series Pattern
                </div>
                <SegmentedToggle
                  value={seriesMode}
                  onChange={setSeriesMode}
                  options={[
                    { value: 'alphaPrefix', label: 'Smart Prefix (FIN-PC-*)' },
                    { value: 'firstSegment', label: '1st Segment (FIN-*)' },
                    { value: 'twoSegments', label: '2 Segments (FIN-PC-*)' },
                  ]}
                />
              </div>
            )}

            {strategy === 'customRule' && (
              <>
                <div>
                  <label htmlFor="autogroup-custom-field" className="block font-medium text-slate-700 mb-1">Target Field</label>
                  <select
                    id="autogroup-custom-field"
                    value={customField}
                    onChange={(e) => setCustomField(e.target.value as CustomRuleField)}
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                  >
                    <option value="hostname">Hostname</option>
                    <option value="ip">IP Address</option>
                    <option value="os">OS / Version</option>
                    <option value="site">Site</option>
                    <option value="department">Department</option>
                    <option value="tag">Existing Tag</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="autogroup-custom-op" className="block font-medium text-slate-700 mb-1">Match Operator</label>
                  <select
                    id="autogroup-custom-op"
                    value={customOp}
                    onChange={(e) => setCustomOp(e.target.value as CustomRuleOp)}
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                  >
                    <option value="startsWith">Starts with</option>
                    <option value="contains">Contains</option>
                    <option value="endsWith">Ends with</option>
                    <option value="cidr">Matches CIDR</option>
                    <option value="regex">Regex</option>
                  </select>
                </div>
                <div className="sm:col-span-2">
                  <label htmlFor="autogroup-custom-pattern" className="block font-medium text-slate-700 mb-1">
                    Match Value / Pattern
                  </label>
                  <input
                    id="autogroup-custom-pattern"
                    value={customPattern}
                    onChange={(e) => setCustomPattern(e.target.value)}
                    placeholder={
                      customOp === 'cidr'
                        ? '192.168.10.0/24'
                        : customOp === 'regex'
                          ? '^(FIN|ACC)-\\d+'
                          : 'FIN-'
                    }
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono"
                  />
                </div>
                <div>
                  <label htmlFor="autogroup-custom-group" className="block font-medium text-slate-700 mb-1">Assign Group Name</label>
                  <input
                    id="autogroup-custom-group"
                    value={customGroupName}
                    onChange={(e) => setCustomGroupName(e.target.value)}
                    placeholder="Finance Workstations"
                    className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                  />
                </div>
              </>
            )}

            {strategy !== 'nameSeries' && strategy !== 'customRule' && (
              <div className="sm:col-span-2 flex items-center text-[11px] text-slate-500">
                Groups are generated automatically from live asset inventory attributes ({STRATEGY_LABELS[strategy]}).
              </div>
            )}
          </div>

          {/* Live Preview */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <div className="font-semibold text-slate-800 flex items-center gap-1.5">
                <Layers className="w-3.5 h-3.5 text-slate-500" />
                <span>
                  Live Preview: {activeBuckets.length} group(s) · {totalAssetsToUpdate} asset(s)
                </span>
              </div>
              {previewBuckets.length > 0 && (
                <button
                  type="button"
                  onClick={() =>
                    setExcludedGroups((prev) =>
                      prev.size === 0
                        ? new Set(previewBuckets.map((b) => b.groupName))
                        : new Set()
                    )
                  }
                  className="text-blue-700 hover:underline font-medium"
                >
                  {excludedGroups.size === 0 ? 'Uncheck All' : 'Check All'}
                </button>
              )}
            </div>

            {previewBuckets.length === 0 ? (
              <div className="rounded-md border border-dashed border-slate-300 p-4 text-center text-slate-500">
                {onlyUngrouped
                  ? 'No ungrouped assets matched this rule. Uncheck "Only ungrouped assets" to preview regrouping existing assets.'
                  : strategy === 'customRule'
                    ? 'Enter a match pattern and target group name to preview matching assets.'
                    : 'No assets available in the selected scope.'}
              </div>
            ) : (
              <div className="border border-slate-200 rounded-md divide-y divide-slate-100 max-h-60 overflow-y-auto">
                {previewBuckets.map((bucket) => {
                  const checked = !excludedGroups.has(bucket.groupName);
                  const sample = bucket.assets.slice(0, 4).map((a) => a.hostname).join(', ');
                  const extra = bucket.assets.length > 4 ? ` +${bucket.assets.length - 4} more` : '';
                  return (
                    <label
                      key={bucket.groupName}
                      className={`flex items-start gap-3 px-3.5 py-2.5 cursor-pointer transition-colors ${
                        checked ? 'bg-white hover:bg-slate-50' : 'bg-slate-50/70 opacity-60'
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleBucket(bucket.groupName)}
                        className="mt-0.5"
                      />
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-semibold text-slate-900 truncate">
                            {bucket.groupName}
                          </span>
                          <span className="font-mono text-[11px] text-slate-600 tabular-nums shrink-0">
                            {bucket.assets.length} asset(s)
                            {bucket.willChangeCount < bucket.assets.length
                              ? ` (${bucket.willChangeCount} changed)`
                              : ''}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-500 truncate mt-0.5">
                          {sample}
                          {extra}
                        </div>
                      </div>
                    </label>
                  );
                })}
              </div>
            )}
          </div>
        </div>

        {/* Footer */}
        <div className="px-4 sm:px-5 py-3.5 border-t border-slate-200 bg-slate-50 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="text-[11px] text-slate-500 tabular-nums">
            Ready to assign {totalAssetsToUpdate} asset(s) across {activeBuckets.length} group(s)
            <span className="hidden sm:inline text-slate-400"> · Esc to close · Ctrl+Enter to apply</span>
          </div>
          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-1.5 rounded-md border border-slate-300 bg-white text-slate-700 font-medium hover:bg-slate-100"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={applying || totalAssetsToUpdate === 0}
              onClick={handleApply}
              className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-md bg-blue-700 text-white font-semibold hover:bg-blue-800 disabled:opacity-50"
            >
              <Sparkles className="w-3.5 h-3.5" />
              <span>
                {applying
                  ? 'Applying…'
                  : `Apply to ${totalAssetsToUpdate} Asset(s)`}
              </span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
