import { AlertTriangle, ExternalLink, RotateCcw, Search, Trash2, X } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { formatFriendlyError } from '../../../shared/errorHints.ts';
import type {
  Asset,
  AssetUpdate,
  Deployment,
  DeploymentTarget,
  InstalledSoftware,
  UpdateItem,
} from '../../../shared/types.ts';
import {
  aggregateInstalledPatchesAndUpdates,
  getUninstallCommandPreview,
  type FleetInstalledPatchGroup,
  type InstalledPatchKind,
  type UninstallBatchOutcome,
} from '../../../shared/uninstall.ts';
import {
  MissingUpdatesBanner,
  collectMissingUpdatesForCategory,
} from '../dashboard/MissingUpdatesBanner.tsx';
import { StatusBadge } from '../ui/StatusBadge.tsx';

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
  onEnableManagedMode,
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
  onEnableManagedMode?: () => Promise<void>;
  onSelectUpdate?: (update: UpdateItem) => void;
  onUninstallPatches?: (
    patches: FleetInstalledPatchGroup[],
    reason: string
  ) => Promise<UninstallBatchOutcome | void>;
  onRollbackDeployment?: (deploymentId: string) => Promise<void>;
}) {
  const [query, setQuery] = useState('');
  const [kindFilter, setKindFilter] = useState<'ALL' | InstalledPatchKind>('ALL');
  const [hideProtected, setHideProtected] = useState(true);
  const [selectedKeys, setSelectedKeys] = useState<string[]>([]);
  const [confirmTargets, setConfirmTargets] = useState<FleetInstalledPatchGroup[]>([]);
  const [uninstallReason, setUninstallReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [enablingManaged, setEnablingManaged] = useState(false);
  const [actionOutcome, setActionOutcome] = useState<{
    kind: 'success' | 'error' | 'info';
    title: string;
    detail?: string | null;
  } | null>(null);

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

  const missingOsPatches = useMemo(
    () => collectMissingUpdatesForCategory(asset, 'OS Patch', assetUpdates, updates),
    [asset, assetUpdates, updates]
  );

  const [pendingAutoClearFilter, setPendingAutoClearFilter] = useState(false);

  useEffect(() => {
    setSelectedKeys([]);
    setConfirmTargets([]);
    setActionOutcome(null);
    setPendingAutoClearFilter(false);
  }, [asset.id]);

  useEffect(() => {
    const valid = new Set(patches.map((p) => p.key));
    setSelectedKeys((prev) => {
      const next = prev.filter((k) => valid.has(k));
      return next.length === prev.length ? prev : next;
    });
  }, [patches]);

  const hasActiveFilters = Boolean(query.trim()) || kindFilter !== 'ALL' || !hideProtected;

  const resetFilters = () => {
    setQuery('');
    setKindFilter('ALL');
    setHideProtected(true);
  };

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

  useEffect(() => {
    const visible = new Set(filtered.map((p) => p.key));
    setSelectedKeys((prev) => {
      const next = prev.filter((k) => visible.has(k));
      return next.length === prev.length ? prev : next;
    });
  }, [filtered]);

  useEffect(() => {
    if (!pendingAutoClearFilter) return;
    if (filtered.length === 0 && patches.length > 0 && hasActiveFilters) {
      resetFilters();
    }
    setPendingAutoClearFilter(false);
  }, [pendingAutoClearFilter, patches.length, filtered.length, hasActiveFilters]);

  const selectableFiltered = useMemo(
    () => filtered.filter((p) => !p.protectedReason),
    [filtered]
  );

  const allSelectableChecked =
    selectableFiltered.length > 0 &&
    selectableFiltered.every((p) => selectedKeys.includes(p.key));

  const selectedItems = useMemo(
    () => filtered.filter((p) => selectedKeys.includes(p.key)),
    [filtered, selectedKeys]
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
              <strong>Read-Only Inventory Mode is active.</strong> Enable Managed Mode to execute
              patch/hotfix uninstalls.
            </span>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {onEnableManagedMode && (
              <button
                type="button"
                disabled={enablingManaged}
                onClick={async () => {
                  setEnablingManaged(true);
                  try {
                    await onEnableManagedMode();
                  } finally {
                    setEnablingManaged(false);
                  }
                }}
                className="px-2.5 py-1 rounded bg-emerald-700 text-white font-medium hover:bg-emerald-800 whitespace-nowrap disabled:opacity-50"
              >
                {enablingManaged ? 'Enabling...' : 'Enable Managed Mode'}
              </button>
            )}
            {onOpenSettings && (
              <button
                type="button"
                onClick={onOpenSettings}
                className="px-2.5 py-1 rounded border border-amber-300 bg-white text-amber-900 font-medium hover:bg-amber-100 whitespace-nowrap"
              >
                Open Settings
              </button>
            )}
          </div>
        </div>
      )}

      {actionOutcome && (
        <div
          className={`rounded-lg border px-3 py-2.5 flex items-start justify-between gap-2 ${
            actionOutcome.kind === 'error'
              ? 'border-red-300 bg-red-50 text-red-950'
              : actionOutcome.kind === 'info'
                ? 'border-blue-200 bg-blue-50 text-blue-950'
                : 'border-emerald-200 bg-emerald-50 text-emerald-950'
          }`}
        >
          <div className="space-y-1 min-w-0">
            <div className="font-semibold">{actionOutcome.title}</div>
            {actionOutcome.detail && (
              <div className="font-mono text-[11px] break-words whitespace-pre-wrap opacity-90">
                {actionOutcome.detail}
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={() => setActionOutcome(null)}
            className="text-[11px] font-semibold shrink-0 hover:underline"
          >
            Dismiss
          </button>
        </div>
      )}

      <MissingUpdatesBanner
        title="Missing OS Patches"
        emptyLabel="OS patches"
        items={missingOsPatches}
        scannedAt={asset.pendingUpdatesScannedAt}
        note={asset.pendingUpdatesNote}
        onSelectUpdate={onSelectUpdate}
      />

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search KB, CVE, patch name, or version..."
            className={`w-full pl-9 py-1.5 rounded-lg border border-slate-300 ${query ? 'pr-8' : 'pr-3'}`}
          />
          {query && (
            <button
              type="button"
              aria-label="Clear search"
              onClick={() => setQuery('')}
              className="absolute right-2 top-1.5 p-0.5 rounded text-slate-400 hover:text-slate-700 hover:bg-slate-100"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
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
        {hasActiveFilters && (
          <button
            type="button"
            onClick={resetFilters}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 font-medium whitespace-nowrap"
          >
            <X className="w-3.5 h-3.5 text-slate-500" />
            <span>Clear filters</span>
          </button>
        )}
      </div>

      {canOperate && onUninstallPatches && selectedItems.length > 0 && (
        <div className="rounded-lg border border-blue-200 bg-blue-50 px-3 py-2 flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-blue-950 tabular-nums">
            {selectedItems.length} patch/update(s) selected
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
                  ? `Preview Uninstall (${selectedItems.length})`
                  : `Uninstall Selected (${selectedItems.length})`}
              </span>
            </button>
            <button
              type="button"
              onClick={() => setSelectedKeys([])}
              className="px-2 py-1 text-slate-600 hover:text-slate-900 font-medium"
            >
              Clear selection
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
                    className="px-3 py-5 text-center text-slate-500"
                  >
                    {patches.length === 0 ? (
                      'No installed patches, hotfixes, or verified updates recorded on this device.'
                    ) : (
                      <div className="space-y-2">
                        <div>No installed patches, hotfixes, or verified updates found for this filter.</div>
                        {hasActiveFilters && (
                          <button
                            type="button"
                            onClick={resetFilters}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 font-medium"
                          >
                            <X className="w-3 h-3" />
                            <span>Clear filters</span>
                          </button>
                        )}
                      </div>
                    )}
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
                {onEnableManagedMode
                  ? 'Read-Only Mode is active. Click below to enable Managed Mode and remove this patch, or open Settings.'
                  : 'Read-Only Mode is active. An Administrator must enable Managed Mode in Settings to execute patch removal.'}
              </span>
              {onOpenSettings && (
                <button
                  type="button"
                  onClick={onOpenSettings}
                  className="px-2.5 py-1 rounded border border-amber-300 bg-white text-amber-900 font-medium hover:bg-amber-100"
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
              disabled={
                (readOnlyMode && !onEnableManagedMode) ||
                busy ||
                enablingManaged ||
                !uninstallReason.trim()
              }
              onClick={async () => {
                setBusy(true);
                setActionOutcome(null);
                try {
                  if (readOnlyMode && onEnableManagedMode) {
                    await onEnableManagedMode();
                  }
                  const outcome = await onUninstallPatches(confirmTargets, uninstallReason.trim());
                  if (outcome?.cancelled) {
                    return;
                  }
                  if (outcome) {
                    const failedSet = new Set(outcome.failedPackageNames);
                    const succeededKeys = new Set(
                      confirmTargets
                        .filter((t) => !failedSet.has(t.uninstallPackageName))
                        .map((t) => t.key)
                    );
                    setSelectedKeys((prev) => prev.filter((k) => !succeededKeys.has(k)));
                    if (outcome.completedCount > 0 && outcome.failedCount === 0) {
                      setPendingAutoClearFilter(true);
                    }
                    const parts = [
                      outcome.completedCount > 0 ? `${outcome.completedCount} removed` : null,
                      outcome.runningCount > 0 ? `${outcome.runningCount} queued to connector` : null,
                      outcome.pendingApprovalCount > 0
                        ? `${outcome.pendingApprovalCount} pending approval`
                        : null,
                      outcome.failedCount > 0 ? `${outcome.failedCount} failed` : null,
                    ].filter(Boolean);
                    setActionOutcome({
                      kind:
                        outcome.failedCount > 0 &&
                        outcome.completedCount === 0 &&
                        outcome.runningCount === 0
                          ? 'error'
                          : outcome.runningCount > 0 || outcome.pendingApprovalCount > 0
                            ? 'info'
                            : 'success',
                      title: `Patch uninstall result: ${parts.join(' · ') || 'Completed'}`,
                      detail: outcome.firstError ? formatFriendlyError(outcome.firstError, outcome.firstError) : null,
                    });
                  } else {
                    const removedKeys = new Set(confirmTargets.map((t) => t.key));
                    setSelectedKeys((prev) => prev.filter((k) => !removedKeys.has(k)));
                  }
                  setConfirmTargets([]);
                } catch (err) {
                  const rawDetail = err instanceof Error ? err.message : 'Unable to execute patch removal.';
                  setActionOutcome({
                    kind: 'error',
                    title: 'Patch uninstall failed',
                    detail: formatFriendlyError(rawDetail, 'Unable to execute patch removal.'),
                  });
                } finally {
                  setBusy(false);
                }
              }}
              className="px-3 py-1 rounded bg-red-700 text-white font-medium hover:bg-red-800 disabled:opacity-45"
            >
              {readOnlyMode
                ? onEnableManagedMode
                  ? busy
                    ? 'Enabling & Removing...'
                    : confirmTargets.length === 1
                      ? 'Enable Managed Mode & Uninstall'
                      : `Enable Managed Mode & Uninstall (${confirmTargets.length})`
                  : 'Locked (Read-Only Mode)'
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
