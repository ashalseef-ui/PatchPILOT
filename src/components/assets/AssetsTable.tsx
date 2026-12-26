import { ArrowUpDown, ChevronDown, ChevronLeft, ChevronRight, Square } from 'lucide-react';
import React from 'react';
import type { Asset } from '../../../shared/types/index.ts';
import { useActiveScan } from '../../utils/activityStore.ts';
import type { AssetGroupBucket, AssetGroupByField, AssetSortField } from '../../utils/assetManagement.ts';
import { formatShortDate, StatusBadge } from '../ui/StatusBadge.tsx';

export function AssetsTable({
  totalAssetCount,
  visibleAssets,
  sortedCount,
  groupedBuckets,
  groupBy,
  collapsedGroups,
  selectedIds,
  softwareCountMap,
  sortBy,
  hasActiveFilters,
  currentPage,
  totalPages,
  pageSize,
  onToggleSort,
  onToggleSelect,
  onToggleSelectMany,
  onToggleGroupCollapse,
  onSelectAsset,
  onResetFilters,
  onPageChange,
  canOperate = false,
  onScanLocalHost,
  onAddAsset,
}: {
  totalAssetCount: number;
  visibleAssets: Asset[];
  sortedCount: number;
  groupedBuckets: AssetGroupBucket[];
  groupBy: AssetGroupByField;
  collapsedGroups: Set<string>;
  selectedIds: string[];
  softwareCountMap: Map<string, number>;
  sortBy: AssetSortField;
  hasActiveFilters: boolean;
  currentPage: number;
  totalPages: number;
  pageSize: number;
  onToggleSort: (col: AssetSortField) => void;
  onToggleSelect: (id: string) => void;
  onToggleSelectMany: (ids: string[]) => void;
  onToggleGroupCollapse: (key: string) => void;
  onSelectAsset: (asset: Asset) => void;
  onResetFilters: () => void;
  onPageChange: (nextPage: number) => void;
  canOperate?: boolean;
  onScanLocalHost?: () => void;
  onAddAsset?: () => void;
}) {
  const { activeScan, stoppingScan, stopActiveScan } = useActiveScan();
  const scanActive = Boolean(activeScan);

  const SortHeader = ({ field, label }: { field: AssetSortField; label: string }) => (
    <button
      onClick={() => onToggleSort(field)}
      className={`inline-flex items-center gap-1 hover:text-slate-900 whitespace-nowrap ${sortBy === field ? 'text-blue-700 font-semibold' : ''}`}
    >
      <span>{label}</span>
      <ArrowUpDown className="w-3 h-3 shrink-0" />
    </button>
  );

  const emptyMessage =
    totalAssetCount === 0
      ? 'No devices added yet. Scan this computer or add your first device to get started.'
      : 'No devices match your active filters.';

  return (
    <>
      {/* Desktop Grouped / Flat Table */}
      <div className="hidden md:block rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th scope="col" className="px-3 py-2.5 w-9">
                  <input
                    type="checkbox"
                    aria-label="Select visible assets"
                    checked={visibleAssets.length > 0 && visibleAssets.every((a) => selectedIds.includes(a.id))}
                    onChange={() => onToggleSelectMany(visibleAssets.map((a) => a.id))}
                  />
                </th>
                <th scope="col" className="px-3 py-2.5 font-medium"><SortHeader field="hostname" label="Hostname" /></th>
                <th scope="col" className="px-3 py-2.5 font-medium"><SortHeader field="ip" label="IP" /></th>
                <th scope="col" className="px-3 py-2.5 font-medium"><SortHeader field="group" label="Group · Site" /></th>
                <th scope="col" className="px-3 py-2.5 font-medium"><SortHeader field="assetType" label="Type" /></th>
                <th scope="col" className="px-3 py-2.5 font-medium"><SortHeader field="os" label="OS / Build" /></th>
                <th scope="col" className="px-3 py-2.5 font-medium"><SortHeader field="ram" label="Hardware" /></th>
                <th scope="col" className="px-3 py-2.5 font-medium text-right"><SortHeader field="softwareCount" label="Apps" /></th>
                <th scope="col" className="px-3 py-2.5 font-medium"><SortHeader field="health" label="Health" /></th>
                <th scope="col" className="px-3 py-2.5 font-medium"><SortHeader field="lastScanAt" label="Last Scan" /></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {visibleAssets.length === 0 ? (
                <tr>
                  <td colSpan={10} className="px-4 py-10 text-center text-slate-500 space-y-2.5">
                    <div>{emptyMessage}</div>
                    <div className="flex flex-wrap items-center justify-center gap-2">
                      {totalAssetCount === 0 && canOperate && onScanLocalHost && (
                        <>
                          <button
                            type="button"
                            disabled={scanActive}
                            onClick={onScanLocalHost}
                            title={activeScan ? `${activeScan.title} is already running` : 'Scan this computer'}
                            className="px-3.5 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50"
                          >
                            {activeScan ? 'Scan Running…' : 'Scan This PC'}
                          </button>
                          {scanActive && (
                            <button
                              type="button"
                              disabled={stoppingScan}
                              onClick={() => void stopActiveScan()}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-red-300 bg-red-50 text-red-800 hover:bg-red-100 disabled:opacity-60"
                            >
                              <Square className="w-3 h-3 fill-current" />
                              <span>{stoppingScan ? 'Stopping…' : 'Stop Scan'}</span>
                            </button>
                          )}
                        </>
                      )}
                      {totalAssetCount === 0 && canOperate && onAddAsset && (
                        <button
                          type="button"
                          onClick={onAddAsset}
                          className="px-3.5 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                        >
                          Add Device
                        </button>
                      )}
                      {hasActiveFilters && (
                        <button
                          type="button"
                          onClick={onResetFilters}
                          className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                        >
                          Reset Filters
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ) : (
                groupedBuckets.map((bucket) => {
                  const isCollapsed = collapsedGroups.has(bucket.key);
                  const bucketIds = bucket.assets.map((a) => a.id);
                  const allBucketSelected = bucketIds.length > 0 && bucketIds.every((id) => selectedIds.includes(id));
                  const attentionCount = bucket.assets.filter((a) => a.connectorHealth === 'Unreachable' || a.connectorHealth === 'Stale').length;

                  return (
                    <React.Fragment key={bucket.key}>
                      {groupBy !== 'none' && (
                        <tr className="bg-slate-100/90 border-y border-slate-200">
                          <td className="px-3 py-2">
                            <input type="checkbox" aria-label={`Select group ${bucket.label}`} checked={allBucketSelected} onChange={() => onToggleSelectMany(bucketIds)} />
                          </td>
                          <td colSpan={9} className="px-3 py-2">
                            <div className="flex items-center justify-between gap-3">
                              <button type="button" onClick={() => onToggleGroupCollapse(bucket.key)} className="inline-flex items-center gap-2 font-semibold text-slate-900 hover:text-blue-700">
                                {isCollapsed ? <ChevronRight className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                                <span className={groupBy === 'subnet24' || groupBy === 'subnet16' ? 'font-mono' : ''}>{bucket.label}</span>
                                <span className="font-mono text-[11px] font-normal text-slate-500 tabular-nums">({bucket.assets.length})</span>
                              </button>
                              <div className="flex items-center gap-3 text-[11px] font-mono tabular-nums text-slate-500">
                                <span>{bucket.assets.filter((a) => a.connectorHealth === 'Healthy').length} healthy</span>
                                {attentionCount > 0 && <span className="text-rose-700">{attentionCount} attention</span>}
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                      {!isCollapsed &&
                        bucket.assets.map((asset) => (
                          <tr key={asset.id} className={`hover:bg-slate-50 ${selectedIds.includes(asset.id) ? 'bg-blue-50/40' : ''}`}>
                            <td className="px-3 py-2.5">
                              <input type="checkbox" checked={selectedIds.includes(asset.id)} onChange={() => onToggleSelect(asset.id)} aria-label={`Select ${asset.hostname}`} />
                            </td>
                            <td className="px-3 py-2.5">
                              <button onClick={() => onSelectAsset(asset)} className="font-mono font-semibold text-blue-700 hover:underline text-left">
                                {asset.hostname}
                              </button>
                              {(asset.tags || []).length > 0 && (
                                <div className="flex flex-wrap gap-1 mt-0.5">
                                  {(asset.tags || []).slice(0, 3).map((tag) => (
                                    <span key={tag} className="rounded border border-slate-200 bg-slate-50 px-1 py-0 text-[10px] font-mono text-slate-600">{tag}</span>
                                  ))}
                                </div>
                              )}
                            </td>
                            <td className="px-3 py-2.5 font-mono text-[11px] text-slate-700 tabular-nums whitespace-nowrap">{asset.ipAddresses[0] || '-'}</td>
                            <td className="px-3 py-2.5 text-slate-700">
                              <div className="font-medium text-slate-900">
                                {asset.groupTag || 'Ungrouped'}
                                {asset.subGroupTag && <span className="text-slate-500 font-normal"> › {asset.subGroupTag}</span>}
                              </div>
                              <div className="text-[11px] text-slate-500">{asset.site} · {asset.criticality}</div>
                            </td>
                            <td className="px-3 py-2.5 text-slate-700 whitespace-nowrap">
                              <div>{asset.assetType}</div>
                              <div className="text-[11px] text-slate-500">{asset.environment}</div>
                            </td>
                            <td title={asset.osOrFirmwareVersion} className="px-3 py-2.5 font-mono text-[11px] text-slate-800 max-w-[190px] truncate">{asset.osOrFirmwareVersion}</td>
                            <td className="px-3 py-2.5 font-mono text-[11px] text-slate-700 whitespace-nowrap tabular-nums">
                              {asset.hardware ? (
                                <>
                                  <div>{asset.hardware.cpuThreads}T · {asset.hardware.ramTotalGb} GB</div>
                                  <div className="text-slate-500">{asset.hardware.architecture}</div>
                                </>
                              ) : (
                                <span className="text-slate-400">Not scanned</span>
                              )}
                            </td>
                            <td className="px-3 py-2.5 text-right font-mono tabular-nums text-slate-800">{softwareCountMap.get(asset.id) || 0}</td>
                            <td className="px-3 py-2.5"><StatusBadge label={asset.connectorHealth} compact /></td>
                            <td className="px-3 py-2.5 font-mono text-[11px] text-slate-600 tabular-nums whitespace-nowrap">{formatShortDate(asset.lastScanAt)}</td>
                          </tr>
                        ))}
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
          <div className="rounded-lg border border-slate-200 bg-white p-4 text-center text-xs text-slate-500 space-y-2">
            <div>{emptyMessage}</div>
            <div className="flex flex-wrap items-center justify-center gap-2">
              {totalAssetCount === 0 && canOperate && onScanLocalHost && (
                <>
                  <button
                    type="button"
                    disabled={scanActive}
                    onClick={onScanLocalHost}
                    title={activeScan ? `${activeScan.title} is already running` : 'Scan this computer'}
                    className="px-3 py-1.5 rounded-lg bg-blue-700 text-white font-medium disabled:opacity-50"
                  >
                    {activeScan ? 'Scan Running…' : 'Scan This PC'}
                  </button>
                  {scanActive && (
                    <button
                      type="button"
                      disabled={stoppingScan}
                      onClick={() => void stopActiveScan()}
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-red-300 bg-red-50 text-red-800 font-semibold disabled:opacity-60"
                    >
                      <Square className="w-3 h-3 fill-current" />
                      <span>{stoppingScan ? 'Stopping…' : 'Stop Scan'}</span>
                    </button>
                  )}
                </>
              )}
              {totalAssetCount === 0 && canOperate && onAddAsset && (
                <button
                  type="button"
                  onClick={onAddAsset}
                  className="px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 font-medium"
                >
                  Add Device
                </button>
              )}
              {hasActiveFilters && (
                <button
                  type="button"
                  onClick={onResetFilters}
                  className="px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 font-medium"
                >
                  Reset Filters
                </button>
              )}
            </div>
          </div>
        ) : (
          groupedBuckets.map((bucket) => (
            <div key={bucket.key} className="space-y-2">
              {groupBy !== 'none' && <div className="px-2 pt-1 text-xs font-semibold text-slate-700">{bucket.label} ({bucket.assets.length})</div>}
              {bucket.assets.map((asset) => (
                <div key={asset.id} className="rounded-lg border border-slate-200 bg-white p-3.5 space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <input type="checkbox" aria-label={`Select ${asset.hostname}`} checked={selectedIds.includes(asset.id)} onChange={() => onToggleSelect(asset.id)} />
                      <button onClick={() => onSelectAsset(asset)} className="font-mono text-sm font-semibold text-blue-700 truncate">{asset.hostname}</button>
                    </div>
                    <StatusBadge label={asset.connectorHealth} compact />
                  </div>
                  <div className="text-xs text-slate-600">
                    {asset.groupTag || 'Ungrouped'}{asset.subGroupTag ? ` › ${asset.subGroupTag}` : ''} · {asset.assetType} · <span className="font-mono">{asset.ipAddresses[0]}</span>
                  </div>
                  <div className="text-[11px] font-mono text-slate-800 truncate">{asset.osOrFirmwareVersion}</div>
                  <div className="text-[11px] font-mono text-slate-500 flex items-center gap-2 flex-wrap">
                    {asset.hardware && <span>{asset.hardware.cpuThreads}T · {asset.hardware.ramTotalGb} GB RAM</span>}
                    <span>{softwareCountMap.get(asset.id) || 0} software items</span>
                  </div>
                </div>
              ))}
            </div>
          ))
        )}
      </div>

      {/* Pagination */}
      {groupBy === 'none' && (
        <div className="flex items-center justify-between text-xs text-slate-600 bg-white border border-slate-200 rounded-lg px-4 py-2.5">
          <span className="tabular-nums">
            Showing {(currentPage - 1) * pageSize + (visibleAssets.length ? 1 : 0)}–{(currentPage - 1) * pageSize + visibleAssets.length} of {sortedCount} assets
          </span>
          <div className="flex items-center gap-1.5">
            <button disabled={currentPage <= 1} onClick={() => onPageChange(Math.max(1, currentPage - 1))} className="p-1.5 rounded border border-slate-200 disabled:opacity-40 hover:bg-slate-50">
              <ChevronLeft className="w-4 h-4" />
            </button>
            <span className="px-2 font-mono tabular-nums">{currentPage} / {totalPages}</span>
            <button disabled={currentPage >= totalPages} onClick={() => onPageChange(Math.min(totalPages, currentPage + 1))} className="p-1.5 rounded border border-slate-200 disabled:opacity-40 hover:bg-slate-50">
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      )}
    </>
  );
}
