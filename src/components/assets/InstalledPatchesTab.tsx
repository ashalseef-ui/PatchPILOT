import { AlertTriangle, ExternalLink, RotateCcw, Search, Trash2, X } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { formatFriendlyError } from '../../../shared/errorHints.ts';
import type { UpdateItem } from '../../../shared/types.ts';
import {
  aggregateInstalledPatchesAndUpdates,
  getUninstallCommandPreview,
  type FleetInstalledPatchGroup,
  type InstalledPatchKind,
  type UninstallBatchOutcome,
} from '../../../shared/uninstall.ts';
import type { WorkspacePayload } from '../../api.ts';
import { StatusBadge } from '../ui/StatusBadge.tsx';

export function InstalledPatchesTab({
  workspace,
  canOperate,
  isAdmin,
  readOnlyMode = false,
  onOpenSettings,
  onEnableManagedMode,
  onSelectUpdate,
  onScheduleUninstall,
  onBulkUninstallPatches,
  onRollbackDeployment,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  isAdmin: boolean;
  readOnlyMode?: boolean;
  onOpenSettings?: () => void;
  onEnableManagedMode?: () => Promise<void>;
  onSelectUpdate?: (update: UpdateItem) => void;
  onScheduleUninstall?: (patch: FleetInstalledPatchGroup) => void;
  onBulkUninstallPatches?: (
    patches: FleetInstalledPatchGroup[],
    reason: string
  ) => Promise<UninstallBatchOutcome | void>;
  onRollbackDeployment?: (deploymentId: string) => Promise<void>;
}) {
  const [query, setQuery] = useState('');
  const [kindFilter, setKindFilter] = useState<'ALL' | InstalledPatchKind>('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [hideProtected, setHideProtected] = useState(true);
  const [selectedKeys, setSelectedKeys] = useState<string[]>([]);
  const [bulkConfirmOpen, setBulkConfirmOpen] = useState(false);
  const [bulkReason, setBulkReason] = useState('');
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
        assets: workspace.assets,
        installedSoftware: workspace.installedSoftware,
        updates: workspace.updates,
        assetUpdates: workspace.assetUpdates,
        deployments: workspace.deployments,
        deploymentTargets: workspace.deploymentTargets,
      }),
    [
      workspace.assets,
      workspace.installedSoftware,
      workspace.updates,
      workspace.assetUpdates,
      workspace.deployments,
      workspace.deploymentTargets,
    ]
  );

  useEffect(() => {
    const validKeys = new Set(patches.map((p) => p.key));
    setSelectedKeys((prev) => {
      const next = prev.filter((k) => validKeys.has(k));
      return next.length === prev.length ? prev : next;
    });
  }, [patches]);

  const [pendingAutoClearFilter, setPendingAutoClearFilter] = useState(false);

  const hasActiveFilters =
    Boolean(query.trim()) ||
    kindFilter !== 'ALL' ||
    statusFilter !== 'ALL' ||
    !hideProtected;

  const resetFilters = () => {
    setQuery('');
    setKindFilter('ALL');
    setStatusFilter('ALL');
    setHideProtected(true);
  };

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return patches.filter((p) => {
      if (hideProtected && p.protectedReason) return false;
      if (kindFilter !== 'ALL' && p.kind !== kindFilter) return false;
      if (statusFilter !== 'ALL' && !p.statuses.includes(statusFilter)) return false;
      if (
        q &&
        !p.name.toLowerCase().includes(q) &&
        !(p.kbId || '').toLowerCase().includes(q) &&
        !p.vendor.toLowerCase().includes(q) &&
        !p.uninstallPackageName.toLowerCase().includes(q) &&
        !p.versions.some((v) => v.toLowerCase().includes(q)) &&
        !p.cves.some((c) => c.toLowerCase().includes(q))
      ) {
        return false;
      }
      return true;
    });
  }, [patches, query, kindFilter, statusFilter, hideProtected]);

  useEffect(() => {
    const visibleKeys = new Set(filtered.map((p) => p.key));
    setSelectedKeys((prev) => {
      const next = prev.filter((k) => visibleKeys.has(k));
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

  const selectableVisible = useMemo(
    () => filtered.slice(0, 150).filter((p) => !p.protectedReason),
    [filtered]
  );

  const allVisibleChecked =
    selectableVisible.length > 0 &&
    selectableVisible.every((p) => selectedKeys.includes(p.key));

  const selectedPatches = useMemo(
    () => filtered.filter((p) => selectedKeys.includes(p.key)),
    [filtered, selectedKeys]
  );

  useEffect(() => {
    if (selectedPatches.length === 0 && bulkConfirmOpen) {
      setBulkConfirmOpen(false);
    }
  }, [selectedPatches.length, bulkConfirmOpen]);

  return (
    <div className="space-y-3">
      {readOnlyMode && (
        <div className="rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-950 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
            <span>
              <strong>Read-Only Inventory Mode is active.</strong> Enable Managed Mode to uninstall
              or roll back installed patches.
            </span>
          </div>
          {isAdmin && (onEnableManagedMode || onOpenSettings) && (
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
                  className="px-3 py-1.5 rounded-md bg-emerald-700 text-white font-medium hover:bg-emerald-800 whitespace-nowrap disabled:opacity-50"
                >
                  {enablingManaged ? 'Enabling...' : 'Enable Managed Mode'}
                </button>
              )}
              {onOpenSettings && (
                <button
                  type="button"
                  onClick={onOpenSettings}
                  className="px-3 py-1.5 rounded-md border border-amber-300 bg-white text-amber-900 font-medium hover:bg-amber-100 whitespace-nowrap"
                >
                  Open Settings
                </button>
              )}
            </div>
          )}
        </div>
      )}

      {actionOutcome && (
        <div
          className={`rounded-lg border px-4 py-3 text-xs flex items-start justify-between gap-2 ${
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

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
          <div className="relative flex-1 min-w-[240px]">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search installed KB, CVE, security patch, or version..."
              className={`w-full pl-9 py-1.5 text-xs rounded-lg border border-slate-300 ${query ? 'pr-8' : 'pr-3'}`}
            />
            {query && (
              <button
                type="button"
                aria-label="Clear search"
                onClick={() => setQuery('')}
                className="absolute right-2 top-1.5 p-1 rounded text-slate-400 hover:text-slate-700 hover:bg-slate-100"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              aria-label="Filter installed patch type"
              value={kindFilter}
              onChange={(e) => setKindFilter(e.target.value as 'ALL' | InstalledPatchKind)}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
            >
              <option value="ALL">All Patch Types</option>
              <option value="Windows Hotfix (KB)">Windows Hotfix (KB)</option>
              <option value="Security / Distro Patch">Security / Distro Patch</option>
              <option value="OS Patch">OS Patch</option>
              <option value="Application Update">Application Update</option>
              <option value="Driver">Driver</option>
              <option value="Firmware">Firmware</option>
            </select>
            <select
              aria-label="Filter installed patch status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
            >
              <option value="ALL">All Statuses</option>
              <option value="Installed">Installed</option>
              <option value="Compliant">Compliant</option>
              <option value="Reboot required">Reboot required</option>
              <option value="Verification pending">Verification pending</option>
            </select>
            <label className="inline-flex items-center gap-1.5 text-slate-600 cursor-pointer select-none px-2 py-1">
              <input
                type="checkbox"
                checked={hideProtected}
                onChange={(e) => setHideProtected(e.target.checked)}
              />
              <span>Hide protected OS patches</span>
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
        </div>

        {canOperate && selectedPatches.length > 0 && (
          <div className="px-4 py-2.5 border-b border-blue-200 bg-blue-50 flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-blue-950 tabular-nums">
              {selectedPatches.length} patch/update(s) selected
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  if (selectedPatches.length === 1 && onScheduleUninstall && !onBulkUninstallPatches) {
                    onScheduleUninstall(selectedPatches[0]);
                    return;
                  }
                  setBulkReason(
                    `Uninstall ${selectedPatches.length} selected patch/update(s) (${selectedPatches
                      .slice(0, 3)
                      .map((p) => p.kbId || p.uninstallPackageName)
                      .join(', ')}${selectedPatches.length > 3 ? '...' : ''})`
                  );
                  setBulkConfirmOpen(true);
                }}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-red-700 text-white font-medium hover:bg-red-800"
              >
                <Trash2 className="w-3 h-3" />
                <span>
                  {readOnlyMode
                    ? `Preview Uninstall (${selectedPatches.length})`
                    : `Uninstall Selected (${selectedPatches.length})`}
                </span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setSelectedKeys([]);
                  setBulkConfirmOpen(false);
                }}
                className="px-2 py-1 text-slate-600 hover:text-slate-900 font-medium"
              >
                Clear selection
              </button>
            </div>
          </div>
        )}

        {bulkConfirmOpen && selectedPatches.length > 0 && (
          <div className="p-4 border-b border-red-200 bg-red-50/70 space-y-2.5 text-xs">
            <div className="font-semibold text-red-950">
              {readOnlyMode ? 'Preview Uninstall: ' : 'Confirm Uninstall: '}
              {selectedPatches.length} patch/update item(s) across affected hosts
            </div>
            <div className="space-y-1 max-h-36 overflow-y-auto">
              {selectedPatches.map((p) => {
                const sampleHost =
                  workspace.assets.find((a) => p.assetIds.includes(a.id)) || workspace.assets[0];
                return (
                  <div
                    key={p.key}
                    className="font-mono text-[11px] text-slate-800 bg-white border border-red-200 rounded px-2.5 py-1.5 flex flex-wrap items-center justify-between gap-2"
                  >
                    <span>
                      {sampleHost
                        ? getUninstallCommandPreview(
                            sampleHost,
                            p.uninstallPackageName,
                            p.sourceCategory
                          )
                        : p.uninstallPackageName}
                    </span>
                    <span className="text-slate-500">
                      {p.hostCount} host{p.hostCount === 1 ? '' : 's'}
                    </span>
                  </div>
                );
              })}
            </div>
            <input
              value={bulkReason}
              onChange={(e) => setBulkReason(e.target.value)}
              placeholder="Change reason / justification..."
              className="w-full rounded border border-red-200 bg-white px-2.5 py-1.5"
            />
            {readOnlyMode && (
              <div className="rounded border border-amber-200 bg-amber-50 px-2.5 py-2 text-amber-950 flex flex-wrap items-center justify-between gap-2">
                <span>
                  {onEnableManagedMode && isAdmin
                    ? 'Read-Only Mode is active. Click below to switch to Managed Mode and remove selected patches, or open Settings.'
                    : 'Read-Only Mode is active. An Administrator must enable Managed Mode in Settings to execute patch removals.'}
                </span>
                {onOpenSettings && isAdmin && (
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
                onClick={() => setBulkConfirmOpen(false)}
                className="px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
              >
                Cancel
              </button>
              {onBulkUninstallPatches && (
                <button
                  type="button"
                  disabled={
                    (readOnlyMode && !(onEnableManagedMode && isAdmin)) ||
                    busy ||
                    enablingManaged ||
                    !bulkReason.trim()
                  }
                  onClick={async () => {
                    setBusy(true);
                    setActionOutcome(null);
                    try {
                      if (readOnlyMode && onEnableManagedMode && isAdmin) {
                        await onEnableManagedMode();
                      }
                      const outcome = await onBulkUninstallPatches(selectedPatches, bulkReason.trim());
                      if (outcome?.cancelled) {
                        return;
                      }
                      if (outcome) {
                        const failedSet = new Set(outcome.failedPackageNames);
                        const succeededKeys = new Set(
                          selectedPatches
                            .filter((p) => !failedSet.has(p.uninstallPackageName))
                            .map((p) => p.key)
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
                          detail: outcome.firstError
                            ? formatFriendlyError(outcome.firstError, outcome.firstError)
                            : null,
                        });
                      } else {
                        setSelectedKeys([]);
                      }
                      setBulkConfirmOpen(false);
                    } catch (err) {
                      const rawDetail =
                        err instanceof Error ? err.message : 'Unable to execute patch removal.';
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
                    ? onEnableManagedMode && isAdmin
                      ? busy
                        ? 'Enabling & Removing...'
                        : `Enable Managed Mode & Uninstall (${selectedPatches.length})`
                      : 'Locked (Read-Only Mode)'
                    : busy
                      ? 'Submitting...'
                      : `Confirm Uninstall (${selectedPatches.length})`}
                </button>
              )}
            </div>
          </div>
        )}

        <div className="overflow-x-auto max-h-[460px]">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600 sticky top-0">
              <tr>
                {canOperate && (
                  <th className="px-3 py-2.5 w-8">
                    <input
                      type="checkbox"
                      aria-label="Select all uninstallable installed patches"
                      disabled={selectableVisible.length === 0}
                      checked={allVisibleChecked}
                      onChange={() => {
                        if (allVisibleChecked) {
                          const vis = new Set(selectableVisible.map((p) => p.key));
                          setSelectedKeys((prev) => prev.filter((k) => !vis.has(k)));
                        } else {
                          setSelectedKeys((prev) =>
                            Array.from(new Set([...prev, ...selectableVisible.map((p) => p.key)]))
                          );
                        }
                      }}
                    />
                  </th>
                )}
                <th className="px-4 py-2.5 font-medium">Installed Patch / Related Update</th>
                <th className="px-4 py-2.5 font-medium">Type</th>
                <th className="px-4 py-2.5 font-medium">Installed Version</th>
                <th className="px-4 py-2.5 font-medium">Status</th>
                <th className="px-4 py-2.5 font-medium text-right">Hosts</th>
                <th className="px-4 py-2.5 font-medium text-right">Uninstall / Rollback</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={canOperate ? 7 : 6} className="px-3 py-6 text-center text-slate-500">
                    {patches.length === 0 ? (
                      'No installed patches, hotfixes, or verified updates recorded yet. Scan assets or sync advisories first.'
                    ) : (
                      <div className="space-y-2">
                        <div>No installed patches or updates match your current filters.</div>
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
                filtered.slice(0, 150).map((patch) => {
                  const checked = selectedKeys.includes(patch.key);
                  return (
                    <tr
                      key={patch.key}
                      className={`hover:bg-slate-50 ${checked ? 'bg-blue-50/40' : ''}`}
                    >
                      {canOperate && (
                        <td className="px-3 py-2.5 align-top">
                          <input
                            type="checkbox"
                            aria-label={`Select patch ${patch.name}`}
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
                      <td className="px-4 py-2.5 align-top">
                        <div className="font-medium text-slate-900 flex flex-wrap items-center gap-1.5">
                          <span>{patch.name}</span>
                          {patch.kbId && (
                            <span className="font-mono text-[10px] rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-slate-700">
                              {patch.kbId}
                            </span>
                          )}
                        </div>
                        <div className="text-[11px] text-slate-500 mt-0.5 flex flex-wrap items-center gap-2">
                          <span>{patch.vendor}</span>
                          {patch.relatedUpdate && onSelectUpdate && (
                            <button
                              type="button"
                              onClick={() => onSelectUpdate(patch.relatedUpdate!)}
                              className="inline-flex items-center gap-1 text-blue-700 hover:underline font-mono"
                            >
                              <span>Advisory {patch.relatedUpdate.externalId}</span>
                              <ExternalLink className="w-3 h-3" />
                            </button>
                          )}
                          {patch.cves.length > 0 && (
                            <span className="font-mono text-[10px] text-slate-600">
                              {patch.cves.slice(0, 3).join(', ')}
                              {patch.cves.length > 3 ? ` (+${patch.cves.length - 3})` : ''}
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 align-top text-slate-700 whitespace-nowrap">
                        <div>{patch.kind}</div>
                        <div className="text-[10px] font-mono text-slate-500">
                          Target: {patch.uninstallPackageName}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 align-top font-mono text-[11px] text-slate-700 max-w-[200px] truncate">
                        {patch.versions.slice(0, 2).join(', ') || 'Installed'}
                        {patch.versions.length > 2 ? ` (+${patch.versions.length - 2})` : ''}
                      </td>
                      <td className="px-4 py-2.5 align-top whitespace-nowrap">
                        <StatusBadge label={patch.statuses[0] || 'Installed'} compact />
                      </td>
                      <td className="px-4 py-2.5 align-top text-right font-mono tabular-nums text-slate-900 font-semibold">
                        {patch.hostCount}
                      </td>
                      <td className="px-4 py-2.5 align-top text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          {patch.rollbackDeploymentId &&
                            onRollbackDeployment &&
                            canOperate &&
                            !readOnlyMode && (
                              <button
                                type="button"
                                disabled={busy}
                                onClick={async () => {
                                  setBusy(true);
                                  setActionOutcome(null);
                                  try {
                                    await onRollbackDeployment(patch.rollbackDeploymentId!);
                                  } catch (err) {
                                    const rawDetail =
                                      err instanceof Error ? err.message : 'Unable to roll back deployment.';
                                    setActionOutcome({
                                      kind: 'error',
                                      title: 'Patch rollback failed',
                                      detail: formatFriendlyError(rawDetail, 'Unable to roll back deployment.'),
                                    });
                                  } finally {
                                    setBusy(false);
                                  }
                                }}
                                title="Roll back the PatchPilot deployment that installed this update"
                                className="inline-flex items-center gap-1 px-2 py-1 rounded border border-amber-200 bg-amber-50 text-amber-900 hover:bg-amber-100 font-medium disabled:opacity-45"
                              >
                                <RotateCcw className="w-3 h-3" />
                                <span>Rollback</span>
                              </button>
                            )}
                          {patch.protectedReason ? (
                            <span
                              title={patch.protectedReason}
                              className="text-[11px] text-slate-400 font-medium"
                            >
                              Protected OS
                            </span>
                          ) : canOperate ? (
                            <button
                              type="button"
                              onClick={() => {
                                if (onScheduleUninstall) {
                                  onScheduleUninstall(patch);
                                  return;
                                }
                                setSelectedKeys([patch.key]);
                                setBulkReason(
                                  `Uninstall installed patch/update "${patch.kbId || patch.name}"`
                                );
                                setBulkConfirmOpen(true);
                              }}
                              className={`inline-flex items-center gap-1 px-2.5 py-1 rounded border font-medium ${
                                readOnlyMode
                                  ? 'border-amber-200 bg-amber-50 text-amber-800 hover:bg-amber-100'
                                  : 'border-red-200 bg-white text-red-700 hover:bg-red-50'
                              }`}
                            >
                              <Trash2 className="w-3 h-3" />
                              <span>{readOnlyMode ? 'Preview' : 'Uninstall'}</span>
                            </button>
                          ) : (
                            <span className="text-[11px] text-slate-400">Read-only role</span>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
