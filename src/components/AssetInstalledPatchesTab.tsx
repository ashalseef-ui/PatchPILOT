import { AlertTriangle, ExternalLink, RotateCcw, Search, Trash2 } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type {
  Asset,
  AssetUpdate,
  Deployment,
  DeploymentTarget,
  InstalledSoftware,
  UpdateItem,
} from '../../shared/types.ts';
import {
  aggregateInstalledPatchesAndUpdates,
  getUninstallCommandPreview,
  type FleetInstalledPatchGroup,
  type InstalledPatchKind,
} from '../../shared/uninstall.ts';
import { StatusBadge } from './StatusBadge.tsx';

export function AssetInstalledPatchesTab({
  asset,
  software,
  updates,
  assetUpdates,
  deployments = [],
  deploymentTargets = [],
  canOperate = false,
  readOnlyMode = false,
  onOpenSettings,
  onSelectUpdate,
  onUninstallPatches,
  onRollbackDeployment,
}: {
  asset: Asset;
  software: InstalledSoftware[];
  updates: UpdateItem[];
  assetUpdates: AssetUpdate[];
  deployments?: Deployment[];
  deploymentTargets?: DeploymentTarget[];
  canOperate?: boolean;
  readOnlyMode?: boolean;
  onOpenSettings?: () => void;
  onSelectUpdate?: (update: UpdateItem) => void;
  onUninstallPatches?: (patches: FleetInstalledPatchGroup[], reason: string) => Promise<void>;
  onRollbackDeployment?: (deploymentId: string) => Promise<void>;
}) {
  const [query, setQuery] = useState('');
  const [kindFilter, setKindFilter] = useState<'ALL' | InstalledPatchKind>('ALL');
  const [hideProtected, setHideProtected] = useState(true);
  const [selectedKeys, setSelectedKeys] = useState<string[]>([]);
  const [confirmTargets, setConfirmTargets] = useState<FleetInstalledPatchGroup[]>([]);
  const [uninstallReason, setUninstallReason] = useState('');
  const [busy, setBusy] = useState(false);

  const patches = useMemo(
    () =>
      aggregateInstalledPatchesAndUpdates({
        assets: [asset],
        installedSoftware: software,
        updates,
        assetUpdates,
        deployments,
        deploymentTargets,
      }),
    [asset, software, updates, assetUpdates, deployments, deploymentTargets]
  );

  useEffect(() => {
    setSelectedKeys([]);
    setConfirmTargets([]);
  }, [asset.id]);

  useEffect(() => {
    const valid = new Set(patches.map((p) => p.key));
    setSelectedKeys((prev) => {
      const next = prev.filter((k) => valid.has(k));
      return next.length === prev.length ? prev : next;
    });
  }, [patches]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return patches.filter((p) => {
      if (hideProtected && p.protectedReason) return false;
      if (kindFilter !== 'ALL' && p.kind !== kindFilter) return false;
      if (
        q &&
        !p.name.toLowerCase().includes(q) &&
        !(p.kbId || '').toLowerCase().includes(q) &&
        !p.uninstallPackageName.toLowerCase().includes(q) &&
        !p.versions.some((v) => v.toLowerCase().includes(q)) &&
        !p.cves.some((c) => c.toLowerCase().includes(q))
      ) {
        return false;
      }
      return true;
    });
  }, [patches, query, kindFilter, hideProtected]);

  const selectableFiltered = useMemo(
    () => filtered.filter((p) => !p.protectedReason),
    [filtered]
  );

  const allSelectableChecked =
    selectableFiltered.length > 0 &&
    selectableFiltered.every((p) => selectedKeys.includes(p.key));

  const selectedItems = useMemo(
    () => patches.filter((p) => selectedKeys.includes(p.key)),
    [patches, selectedKeys]
  );

  const openConfirmFor = (items: FleetInstalledPatchGroup[]) => {
    if (items.length === 0) return;
    setConfirmTargets(items);
    if (items.length === 1) {
      setUninstallReason(
        `Uninstall patch/update "${items[0].kbId || items[0].name}" from ${asset.hostname}`
      );
    } else {
      setUninstallReason(
        `Uninstall ${items.length} installed patch/update(s) from ${asset.hostname}`
      );
    }
  };

  return (
    <div className="space-y-3 text-xs">
      {readOnlyMode && onUninstallPatches && (
        <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2.5 text-amber-950 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
            <span>
              <strong>Read-Only Inventory Mode is active.</strong> Select patches to preview exact
              removal commands, or enable Managed Mode in Settings to execute uninstalls.
            </span>
          </div>
          {onOpenSettings && (
            <button
              type="button"
              onClick={onOpenSettings}
              className="px-2.5 py-1 rounded bg-amber-700 text-white font-medium hover:bg-amber-800 whitespace-nowrap"
            >
              Open Settings
            </button>
          )}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search KB, CVE, patch name, or version..."
            className="w-full pl-9 pr-3 py-1.5 rounded-lg border border-slate-300"
          />
        </div>
        <select
          aria-label="Filter device installed patch type"
          value={kindFilter}
          onChange={(e) => setKindFilter(e.target.value as 'ALL' | InstalledPatchKind)}
          className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
        >
          <option value="ALL">All Types ({patches.length})</option>
          <option value="Windows Hotfix (KB)">Windows Hotfix (KB)</option>
          <option value="Security / Distro Patch">Security / Distro Patch</option>
          <option value="OS Patch">OS Patch</option>
          <option value="Application Update">Application Update</option>
          <option value="Driver">Driver</option>
          <option value="Firmware">Firmware</option>
        </select>
        <label className="inline-flex items-center gap-1.5 text-slate-600 cursor-pointer select-none px-1">
          <input
            type="checkbox"
            checked={hideProtected}
            onChange={(e) => setHideProtected(e.target.checked)}
          />
          <span>Hide protected</span>
        </label>
      </div>

      {canOperate && onUninstallPatches && selectedKeys.length > 0 && (
        <div className="rounded-lg border border-blue-200 bg-blue-50 px-3 py-2 flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-blue-950 tabular-nums">
            {selectedKeys.length} patch/update(s) selected
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => openConfirmFor(selectedItems)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-red-700 text-white font-medium hover:bg-red-800"
            >
              <Trash2 className="w-3 h-3" />
              <span>
                {readOnlyMode
                  ? `Preview Uninstall (${selectedKeys.length})`
                  : `Uninstall Selected (${selectedKeys.length})`}
              </span>
            </button>
            <button
              type="button"
              onClick={() => setSelectedKeys([])}
              className="px-2 py-1 text-slate-600 hover:text-slate-900"
            >
              Clear
            </button>
          </div>
        </div>
      )}

      <div className="border border-slate-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto max-h-[50vh]">
          <table className="w-full text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600 sticky top-0">
              <tr>
                {canOperate && onUninstallPatches && (
                  <th className="px-3 py-2 w-8">
                    <input
                      type="checkbox"
                      aria-label="Select all uninstallable patches on device"
                      disabled={selectableFiltered.length === 0}
                      checked={allSelectableChecked}
                      onChange={() => {
                        if (allSelectableChecked) {
                          const vis = new Set(selectableFiltered.map((p) => p.key));
                          setSelectedKeys((prev) => prev.filter((k) => !vis.has(k)));
                        } else {
                          setSelectedKeys((prev) =>
                            Array.from(new Set([...prev, ...selectableFiltered.map((p) => p.key)]))
                          );
                        }
                      }}
                    />
                  </th>
                )}
                <th className="px-3 py-2 font-medium">Installed Patch / Update</th>
                <th className="px-3 py-2 font-medium">Version</th>
                <th className="px-3 py-2 font-medium">Status</th>
                {onUninstallPatches && (
                  <th className="px-3 py-2 font-medium text-right">Action</th>
                )}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filtered.length === 0 ? (
                <tr>
                  <td
                    colSpan={(onUninstallPatches ? 4 : 3) + (canOperate && onUninstallPatches ? 1 : 0)}
                    className="px-4 py-8 text-center text-slate-500"
                  >
                    No installed patches, hotfixes, or verified updates found for this filter.
                  </td>
                </tr>
              ) : (
                filtered.map((patch) => {
                  const checked = selectedKeys.includes(patch.key);
                  return (
                    <tr
                      key={patch.key}
                      className={`hover:bg-slate-50 ${checked ? 'bg-blue-50/40' : ''}`}
                    >
                      {canOperate && onUninstallPatches && (
                        <td className="px-3 py-2 align-top">
                          <input
                            type="checkbox"
                            aria-label={`Select ${patch.name}`}
                            disabled={Boolean(patch.protectedReason)}
                            title={patch.protectedReason || `Select ${patch.name}`}
                            checked={checked}
                            onChange={() =>
                              setSelectedKeys((prev) =>
                                prev.includes(patch.key)
                                  ? prev.filter((k) => k !== patch.key)
                                  : [...prev, patch.key]
                              )
                            }
                          />
                        </td>
                      )}
                      <td className="px-3 py-2 align-top">
                        <div className="font-medium text-slate-900">{patch.name}</div>
                        <div className="text-[10px] text-slate-500 flex flex-wrap items-center gap-2 mt-0.5">
                          <span>{patch.kind}</span>
                          {patch.relatedUpdate && onSelectUpdate && (
                            <button
                              type="button"
                              onClick={() => onSelectUpdate(patch.relatedUpdate!)}
                              className="inline-flex items-center gap-0.5 text-blue-700 hover:underline font-mono"
                            >
                              <span>{patch.relatedUpdate.externalId}</span>
                              <ExternalLink className="w-2.5 h-2.5" />
                            </button>
                          )}
                        </div>
                      </td>
                      <td className="px-3 py-2 align-top font-mono text-[11px] text-slate-800 whitespace-nowrap">
                        {patch.versions.slice(0, 2).join(', ') || 'Installed'}
                      </td>
                      <td className="px-3 py-2 align-top whitespace-nowrap">
                        <StatusBadge label={patch.statuses[0] || 'Installed'} compact />
                      </td>
                      {onUninstallPatches && (
                        <td className="px-3 py-2 align-top text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            {patch.rollbackDeploymentId &&
                              onRollbackDeployment &&
                              canOperate &&
                              !readOnlyMode && (
                                <button
                                  type="button"
                                  disabled={busy}
                                  onClick={async () => {
                                    setBusy(true);
                                    try {
                                      await onRollbackDeployment(patch.rollbackDeploymentId!);
                                    } finally {
                                      setBusy(false);
                                    }
                                  }}
                                  className="inline-flex items-center gap-1 px-2 py-1 rounded border border-amber-200 bg-amber-50 text-amber-900 hover:bg-amber-100 text-[11px] font-medium"
                                >
                                  <RotateCcw className="w-3 h-3" />
                                  <span>Rollback</span>
                                </button>
                              )}
                            {patch.protectedReason ? (
                              <span title={patch.protectedReason} className="text-[10px] text-slate-400">
                                Protected
                              </span>
                            ) : !canOperate ? (
                              <span className="text-[10px] text-slate-400">Read-only role</span>
                            ) : (
                              <button
                                type="button"
                                onClick={() => openConfirmFor([patch])}
                                className={`inline-flex items-center gap-1 px-2 py-1 rounded border text-[11px] font-medium ${
                                  readOnlyMode
                                    ? 'border-amber-200 bg-amber-50 text-amber-800 hover:bg-amber-100'
                                    : 'border-red-200 bg-white text-red-700 hover:bg-red-50'
                                }`}
                              >
                                <Trash2 className="w-3 h-3" />
                                <span>{readOnlyMode ? 'Preview' : 'Uninstall'}</span>
                              </button>
                            )}
                          </div>
                        </td>
                      )}
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {confirmTargets.length > 0 && onUninstallPatches && (
        <div className="rounded-lg border border-red-200 bg-red-50/70 p-3.5 space-y-2.5 text-xs">
          <div className="font-semibold text-red-950">
            {confirmTargets.length === 1
              ? `Confirm Patch Uninstall: ${confirmTargets[0].kbId || confirmTargets[0].name} on ${asset.hostname}`
              : `Confirm Patch Uninstall: ${confirmTargets.length} items on ${asset.hostname}`}
          </div>
          <div className="space-y-1 max-h-32 overflow-y-auto">
            {confirmTargets.map((item) => (
              <div
                key={item.key}
                className="font-mono text-[11px] text-slate-800 bg-white border border-red-200 rounded px-2.5 py-1.5"
              >
                {getUninstallCommandPreview(asset, item.uninstallPackageName, item.sourceCategory)}
              </div>
            ))}
          </div>
          <input
            value={uninstallReason}
            onChange={(e) => setUninstallReason(e.target.value)}
            placeholder="Reason for patch removal..."
            className="w-full rounded border border-red-200 bg-white px-2.5 py-1.5"
          />
          {readOnlyMode && (
            <div className="rounded border border-amber-200 bg-amber-50 px-2.5 py-2 text-amber-950 flex flex-wrap items-center justify-between gap-2">
              <span>
                Read-Only Mode is active. Enable Managed Mode in Settings to execute patch removal.
              </span>
              {onOpenSettings && (
                <button
                  type="button"
                  onClick={onOpenSettings}
                  className="px-2.5 py-1 rounded bg-amber-700 text-white font-medium hover:bg-amber-800"
                >
                  Open Settings
                </button>
              )}
            </div>
          )}
          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setConfirmTargets([])}
              className="px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={readOnlyMode || busy || !uninstallReason.trim()}
              onClick={async () => {
                setBusy(true);
                try {
                  await onUninstallPatches(confirmTargets, uninstallReason.trim());
                  const removedKeys = new Set(confirmTargets.map((t) => t.key));
                  setSelectedKeys((prev) => prev.filter((k) => !removedKeys.has(k)));
                  setConfirmTargets([]);
                } finally {
                  setBusy(false);
                }
              }}
              className="px-3 py-1 rounded bg-red-700 text-white font-medium hover:bg-red-800 disabled:opacity-45"
            >
              {readOnlyMode
                ? 'Locked (Read-Only Mode)'
                : busy
                  ? 'Removing...'
                  : confirmTargets.length === 1
                    ? 'Confirm Uninstall'
                    : `Confirm Uninstall (${confirmTargets.length})`}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
