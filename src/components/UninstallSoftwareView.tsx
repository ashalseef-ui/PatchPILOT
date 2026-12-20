import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Play,
  Search,
  ShieldAlert,
  Trash2,
  X,
} from 'lucide-react';
import React, { useEffect, useMemo, useState } from 'react';
import type { SoftwareSourceCategory, UninstallJob, UpdateItem } from '../../shared/types.ts';
import {
  aggregateFleetSoftware,
  aggregateInstalledPatchesAndUpdates,
  getProtectedPackageReason,
  getUninstallCommandPreview,
  isSafeUninstallPackageName,
  type FleetInstalledPatchGroup,
  type FleetSoftwareGroup,
} from '../../shared/uninstall.ts';
import { validateMaintenanceWindowEligibility } from '../../shared/maintenance.ts';
import type { WorkspacePayload } from '../api.ts';
import { InstalledPatchesTab } from './InstalledPatchesTab.tsx';
import { formatShortDate, StatusBadge } from './StatusBadge.tsx';
import { SectionTabs } from './ui/SectionTabs.tsx';

export function UninstallSoftwareView({
  workspace,
  canOperate,
  isAdmin,
  readOnlyMode = false,
  preselectedAssetIds,
  onClearPreselectedAssets,
  onOpenSettings,
  onEnableManagedMode,
  onSelectUpdate,
  onRollbackDeployment,
  onCreateUninstall,
  onApproveUninstall,
  onExecuteUninstall,
  onCancelUninstall,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  isAdmin: boolean;
  readOnlyMode?: boolean;
  preselectedAssetIds?: string[] | null;
  onClearPreselectedAssets?: () => void;
  onOpenSettings?: () => void;
  onEnableManagedMode?: () => Promise<void>;
  onSelectUpdate?: (update: UpdateItem) => void;
  onRollbackDeployment?: (deploymentId: string) => Promise<void>;
  onCreateUninstall: (payload: {
    packageName: string;
    targetAssetIds: string[];
    sourceCategory?: SoftwareSourceCategory;
    maintenanceWindowId?: string | null;
    outsideWindowOverride?: boolean;
    overrideReason?: string;
    reason: string;
    executeNow?: boolean;
  }) => Promise<void>;
  onApproveUninstall: (id: string) => Promise<void>;
  onExecuteUninstall: (id: string) => Promise<void>;
  onCancelUninstall: (id: string) => Promise<void>;
}) {
  const [catalogTab, setCatalogTab] = useState<'software' | 'patches'>('software');
  const [query, setQuery] = useState('');
  const [sourceFilter, setSourceFilter] = useState<'ALL' | SoftwareSourceCategory>('ALL');
  const [hideProtected, setHideProtected] = useState(true);
  const [selectedSoftwareKeys, setSelectedSoftwareKeys] = useState<string[]>([]);
  const [bulkSwConfirmOpen, setBulkSwConfirmOpen] = useState(false);
  const [bulkSwReason, setBulkSwReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [enablingManaged, setEnablingManaged] = useState(false);

  // Modal / Drawer builder state
  const [showBuilder, setShowBuilder] = useState(false);
  const [packageName, setPackageName] = useState('');
  const [sourceCategory, setSourceCategory] = useState<SoftwareSourceCategory>('Package Manager');
  const [selectedAssetIds, setSelectedAssetIds] = useState<string[]>([]);
  const [assetSearch, setAssetSearch] = useState('');
  const [maintenanceWindowId, setMaintenanceWindowId] = useState('');
  const [outsideOverride, setOutsideOverride] = useState(false);
  const [overrideReason, setOverrideReason] = useState('');
  const [reason, setReason] = useState('');
  const [executeNow, setExecuteNow] = useState(true);
  const [expandedJobId, setExpandedJobId] = useState<string | null>(null);

  useEffect(() => {
    if (preselectedAssetIds && preselectedAssetIds.length > 0) {
      setPackageName('');
      setSourceCategory('Package Manager');
      setSelectedAssetIds(preselectedAssetIds);
      setReason('');
      setAssetSearch('');
      setMaintenanceWindowId('');
      setOutsideOverride(false);
      setOverrideReason('');
      setExecuteNow(true);
      setShowBuilder(true);
      onClearPreselectedAssets?.();
    }
  }, [preselectedAssetIds, onClearPreselectedAssets]);

  const fleetSoftware = useMemo(
    () => aggregateFleetSoftware(workspace.assets, workspace.installedSoftware),
    [workspace.assets, workspace.installedSoftware]
  );

  const fleetPatches = useMemo(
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
    const valid = new Set(fleetSoftware.map((s) => s.key));
    setSelectedSoftwareKeys((prev) => {
      const next = prev.filter((k) => valid.has(k));
      return next.length === prev.length ? prev : next;
    });
  }, [fleetSoftware]);

  const filteredSoftware = useMemo(() => {
    const q = query.trim().toLowerCase();
    return fleetSoftware.filter((item) => {
      if (hideProtected && item.protectedReason) return false;
      if (sourceFilter !== 'ALL' && item.sourceCategory !== sourceFilter) return false;
      if (
        q &&
        !item.name.toLowerCase().includes(q) &&
        !item.vendor.toLowerCase().includes(q) &&
        !item.versions.some((v) => v.toLowerCase().includes(q))
      ) {
        return false;
      }
      return true;
    });
  }, [fleetSoftware, query, sourceFilter, hideProtected]);

  const selectableSoftware = useMemo(
    () => filteredSoftware.slice(0, 100).filter((s) => !s.protectedReason),
    [filteredSoftware]
  );
  const allVisibleSoftwareChecked =
    selectableSoftware.length > 0 &&
    selectableSoftware.every((s) => selectedSoftwareKeys.includes(s.key));
  const selectedSoftwareItems = useMemo(
    () => fleetSoftware.filter((s) => selectedSoftwareKeys.includes(s.key)),
    [fleetSoftware, selectedSoftwareKeys]
  );

  const uninstallJobs: UninstallJob[] = workspace.uninstallJobs ?? [];

  const openBuilderForPackage = (pkg?: FleetSoftwareGroup) => {
    if (pkg) {
      setPackageName(pkg.name);
      setSourceCategory(pkg.sourceCategory);
      setSelectedAssetIds(pkg.assetIds);
      setReason(`Remove unapproved or deprecated software "${pkg.name}"`);
    } else {
      setPackageName('');
      setSourceCategory('Package Manager');
      setSelectedAssetIds([]);
      setReason('');
    }
    setAssetSearch('');
    setMaintenanceWindowId('');
    setOutsideOverride(false);
    setOverrideReason('');
    setExecuteNow(true);
    setShowBuilder(true);
  };

  const openBuilderForPatch = (patch: FleetInstalledPatchGroup) => {
    setPackageName(patch.uninstallPackageName);
    setSourceCategory(patch.sourceCategory);
    setSelectedAssetIds(patch.assetIds);
    setReason(`Uninstall installed patch/update "${patch.name}"`);
    setAssetSearch('');
    setMaintenanceWindowId('');
    setOutsideOverride(false);
    setOverrideReason('');
    setExecuteNow(true);
    setShowBuilder(true);
  };

  const trimmedPkg = packageName.trim();
  const protectedWarning = trimmedPkg ? getProtectedPackageReason(trimmedPkg) : null;
  const safeNameOk = trimmedPkg ? isSafeUninstallPackageName(trimmedPkg) : false;

  const matchingHostIds = useMemo(() => {
    if (!trimmedPkg) return new Set<string>();
    const norm = trimmedPkg.toLowerCase();
    return new Set(
      workspace.installedSoftware
        .filter((s) => s.name.trim().toLowerCase() === norm)
        .map((s) => s.assetId)
    );
  }, [trimmedPkg, workspace.installedSoftware]);

  const candidateAssets = useMemo(() => {
    const q = assetSearch.trim().toLowerCase();
    return workspace.assets
      .filter((a) => {
        if (
          q &&
          !a.hostname.toLowerCase().includes(q) &&
          !(a.groupTag || '').toLowerCase().includes(q) &&
          !a.ipAddresses.some((ip) => ip.toLowerCase().includes(q))
        ) {
          return false;
        }
        return true;
      })
      .sort((a, b) => {
        const aHas = matchingHostIds.has(a.id) ? 0 : 1;
        const bHas = matchingHostIds.has(b.id) ? 0 : 1;
        if (aHas !== bHas) return aHas - bHas;
        return a.hostname.localeCompare(b.hostname);
      });
  }, [workspace.assets, assetSearch, matchingHostIds]);

  const selectedWindow = workspace.maintenanceWindows.find((m) => m.id === maintenanceWindowId);
  const windowCheck = selectedWindow
    ? validateMaintenanceWindowEligibility(selectedWindow, outsideOverride, overrideReason, {
        checkTimeWindow: true,
      })
    : null;
  const windowBlockedReason =
    windowCheck && !windowCheck.valid ? windowCheck.reason || 'Maintenance window blocked.' : null;

  const selectedTargetsRequireApproval = useMemo(() => {
    if (!workspace.settings.requireSecondApproverForCritical) return false;
    if (selectedAssetIds.length > 5) return true;
    return selectedAssetIds.some((id) => {
      const a = workspace.assets.find((x) => x.id === id);
      if (!a) return false;
      return (
        a.criticality === 'Critical' ||
        (a.environment === 'Production' &&
          [
            'Windows Server',
            'Linux Server',
            'Hypervisor',
            'Firewall',
            'Router',
            'Network Switch',
            'Storage Array',
          ].includes(a.assetType))
      );
    });
  }, [selectedAssetIds, workspace.assets, workspace.settings.requireSecondApproverForCritical]);

  const previewAsset =
    workspace.assets.find((a) => selectedAssetIds.includes(a.id)) || workspace.assets[0];

  return (
    <div className="space-y-5">
      {/* Header & Primary Action */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-slate-900">
            Software Uninstallation &amp; Decommissioning
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Safely remove unauthorized, deprecated, or vulnerable software with core OS protection,
            approval gates, and post-removal verification.
          </p>
        </div>
        {canOperate && (
          <button
            type="button"
            disabled={workspace.assets.length === 0}
            onClick={() => openBuilderForPackage()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-red-700 text-white hover:bg-red-800 disabled:opacity-45 whitespace-nowrap shrink-0"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>Uninstall Custom Package</span>
          </button>
        )}
      </div>

      <SectionTabs
        ariaLabel="Software and installed patches catalog"
        active={catalogTab}
        onChange={setCatalogTab}
        tabs={[
          { id: 'software', label: 'Software Inventory', count: fleetSoftware.length },
          { id: 'patches', label: 'Installed Patches & Updates', count: fleetPatches.length },
        ]}
      />

      {catalogTab === 'patches' ? (
        <InstalledPatchesTab
          workspace={workspace}
          canOperate={canOperate}
          isAdmin={isAdmin}
          readOnlyMode={readOnlyMode}
          onOpenSettings={onOpenSettings}
          onEnableManagedMode={onEnableManagedMode}
          onSelectUpdate={onSelectUpdate}
          onScheduleUninstall={openBuilderForPatch}
          onBulkUninstallPatches={async (patches, bulkReasonText) => {
            for (const p of patches) {
              await onCreateUninstall({
                packageName: p.uninstallPackageName,
                targetAssetIds: p.assetIds,
                sourceCategory: p.sourceCategory,
                reason: bulkReasonText,
                executeNow: true,
              });
            }
          }}
          onRollbackDeployment={onRollbackDeployment}
        />
      ) : (
        <>
          {readOnlyMode && (
            <div className="rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-950 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
                <span>
                  <strong>Read-Only Inventory Mode is active.</strong> Enable Managed Mode to
                  execute software uninstalls across target hosts.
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

          {/* Fleet Software Catalog */}
          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="p-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
              <div className="relative flex-1 min-w-[240px]">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search discovered software across fleet..."
                  className="w-full pl-9 pr-3 py-1.5 text-xs rounded-lg border border-slate-300"
                />
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <select
                  aria-label="Filter software source category"
                  value={sourceFilter}
                  onChange={(e) =>
                    setSourceFilter(e.target.value as 'ALL' | SoftwareSourceCategory)
                  }
                  className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
                >
                  <option value="ALL">All Sources</option>
                  <option value="Package Manager">Package Manager</option>
                  <option value="Registry">Registry</option>
                  <option value="On-Device">On-Device</option>
                  <option value="Runtime">Runtime</option>
                </select>
                <label className="inline-flex items-center gap-1.5 text-slate-600 cursor-pointer select-none px-2 py-1">
                  <input
                    type="checkbox"
                    checked={hideProtected}
                    onChange={(e) => setHideProtected(e.target.checked)}
                  />
                  <span>Hide protected OS packages</span>
                </label>
              </div>
            </div>

            {canOperate && selectedSoftwareItems.length > 0 && (
              <div className="px-4 py-2.5 border-b border-blue-200 bg-blue-50 flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-semibold text-blue-950 tabular-nums">
                  {selectedSoftwareItems.length} software package(s) selected
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setBulkSwReason(
                        `Uninstall ${selectedSoftwareItems.length} selected package(s) (${selectedSoftwareItems
                          .slice(0, 3)
                          .map((s) => s.name)
                          .join(', ')}${selectedSoftwareItems.length > 3 ? '...' : ''})`
                      );
                      setBulkSwConfirmOpen(true);
                    }}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-red-700 text-white font-medium hover:bg-red-800"
                  >
                    <Trash2 className="w-3 h-3" />
                    <span>
                      {readOnlyMode
                        ? `Preview Uninstall (${selectedSoftwareItems.length})`
                        : `Uninstall Selected (${selectedSoftwareItems.length})`}
                    </span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedSoftwareKeys([]);
                      setBulkSwConfirmOpen(false);
                    }}
                    className="px-2 py-1 text-slate-600 hover:text-slate-900"
                  >
                    Clear
                  </button>
                </div>
              </div>
            )}

            {bulkSwConfirmOpen && selectedSoftwareItems.length > 0 && (
              <div className="p-4 border-b border-red-200 bg-red-50/70 space-y-2.5 text-xs">
                <div className="font-semibold text-red-950">
                  {readOnlyMode ? 'Preview Uninstall: ' : 'Confirm Uninstall: '}
                  {selectedSoftwareItems.length} package(s) across affected hosts
                </div>
                <div className="space-y-1 max-h-36 overflow-y-auto">
                  {selectedSoftwareItems.map((pkg) => {
                    const sampleHost =
                      workspace.assets.find((a) => pkg.assetIds.includes(a.id)) ||
                      workspace.assets[0];
                    return (
                      <div
                        key={pkg.key}
                        className="font-mono text-[11px] text-slate-800 bg-white border border-red-200 rounded px-2.5 py-1.5 flex flex-wrap items-center justify-between gap-2"
                      >
                        <span>
                          {sampleHost
                            ? getUninstallCommandPreview(sampleHost, pkg.name, pkg.sourceCategory)
                            : pkg.name}
                        </span>
                        <span className="text-slate-500">
                          {pkg.hostCount} host{pkg.hostCount === 1 ? '' : 's'}
                        </span>
                      </div>
                    );
                  })}
                </div>
                <input
                  value={bulkSwReason}
                  onChange={(e) => setBulkSwReason(e.target.value)}
                  placeholder="Change reason / justification..."
                  className="w-full rounded border border-red-200 bg-white px-2.5 py-1.5"
                />
                {readOnlyMode && (
                  <div className="rounded border border-amber-200 bg-amber-50 px-2.5 py-2 text-amber-950 flex flex-wrap items-center justify-between gap-2">
                    <span>
                      {onEnableManagedMode && isAdmin
                        ? 'Read-Only Mode is active. Click below to switch to Managed Mode and remove selected packages.'
                        : 'Read-Only Mode is active. An Administrator must enable Managed Mode in Settings.'}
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
                    onClick={() => setBulkSwConfirmOpen(false)}
                    className="px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    disabled={
                      (readOnlyMode && !(onEnableManagedMode && isAdmin)) ||
                      busy ||
                      enablingManaged ||
                      !bulkSwReason.trim()
                    }
                    onClick={async () => {
                      setBusy(true);
                      try {
                        if (readOnlyMode && onEnableManagedMode && isAdmin) {
                          await onEnableManagedMode();
                        }
                        for (const pkg of selectedSoftwareItems) {
                          await onCreateUninstall({
                            packageName: pkg.name,
                            targetAssetIds: pkg.assetIds,
                            sourceCategory: pkg.sourceCategory,
                            reason: bulkSwReason.trim(),
                            executeNow: true,
                          });
                        }
                        setSelectedSoftwareKeys([]);
                        setBulkSwConfirmOpen(false);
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
                          : `Enable Managed Mode & Uninstall (${selectedSoftwareItems.length})`
                        : 'Locked (Read-Only Mode)'
                      : busy
                        ? 'Submitting...'
                        : `Confirm Uninstall (${selectedSoftwareItems.length})`}
                  </button>
                </div>
              </div>
            )}

            <div className="overflow-x-auto max-h-[360px]">
              <table className="w-full text-xs text-left">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-600 sticky top-0">
                  <tr>
                    {canOperate && (
                      <th className="px-3 py-2.5 w-8">
                        <input
                          type="checkbox"
                          aria-label="Select all uninstallable fleet software"
                          disabled={selectableSoftware.length === 0}
                          checked={allVisibleSoftwareChecked}
                          onChange={() => {
                            if (allVisibleSoftwareChecked) {
                              const vis = new Set(selectableSoftware.map((s) => s.key));
                              setSelectedSoftwareKeys((prev) => prev.filter((k) => !vis.has(k)));
                            } else {
                              setSelectedSoftwareKeys((prev) =>
                                Array.from(new Set([...prev, ...selectableSoftware.map((s) => s.key)]))
                              );
                            }
                          }}
                        />
                      </th>
                    )}
                    <th className="px-4 py-2.5 font-medium">Software / Package</th>
                    <th className="px-4 py-2.5 font-medium">Source</th>
                    <th className="px-4 py-2.5 font-medium">Detected Versions</th>
                    <th className="px-4 py-2.5 font-medium text-right">Hosts</th>
                    <th className="px-4 py-2.5 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {filteredSoftware.length === 0 ? (
                    <tr>
                      <td colSpan={canOperate ? 6 : 5} className="px-4 py-8 text-center text-slate-500">
                        {fleetSoftware.length === 0
                          ? 'No software inventory scanned yet. Run Manual Scan Local Host or connect an On-Premises Connector first.'
                          : 'No discovered packages match your current filters.'}
                      </td>
                    </tr>
                  ) : (
                    filteredSoftware.slice(0, 100).map((pkg) => {
                      const checked = selectedSoftwareKeys.includes(pkg.key);
                      return (
                        <tr
                          key={pkg.key}
                          className={`hover:bg-slate-50 ${checked ? 'bg-blue-50/40' : ''}`}
                        >
                          {canOperate && (
                            <td className="px-3 py-2.5">
                              <input
                                type="checkbox"
                                aria-label={`Select ${pkg.name}`}
                                disabled={Boolean(pkg.protectedReason)}
                                title={pkg.protectedReason || `Select ${pkg.name}`}
                                checked={checked}
                                onChange={() =>
                                  setSelectedSoftwareKeys((prev) =>
                                    prev.includes(pkg.key)
                                      ? prev.filter((k) => k !== pkg.key)
                                      : [...prev, pkg.key]
                                  )
                                }
                              />
                            </td>
                          )}
                          <td className="px-4 py-2.5">
                            <div className="font-medium text-slate-900">{pkg.name}</div>
                            <div className="text-[11px] text-slate-500">{pkg.vendor}</div>
                          </td>
                          <td className="px-4 py-2.5 text-slate-700 whitespace-nowrap">
                            {pkg.sourceCategory}
                          </td>
                          <td className="px-4 py-2.5 font-mono text-[11px] text-slate-700 max-w-[260px] truncate">
                            {pkg.versions.slice(0, 3).join(', ')}
                            {pkg.versions.length > 3 ? ` (+${pkg.versions.length - 3})` : ''}
                          </td>
                          <td className="px-4 py-2.5 text-right font-mono tabular-nums text-slate-900 font-semibold">
                            {pkg.hostCount}
                          </td>
                          <td className="px-4 py-2.5 text-right whitespace-nowrap">
                            {pkg.protectedReason ? (
                              <span
                                title={pkg.protectedReason}
                                className="text-[11px] text-slate-400 font-medium"
                              >
                                Protected OS
                              </span>
                            ) : canOperate ? (
                              <button
                                type="button"
                                onClick={() => openBuilderForPackage(pkg)}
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
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}

      {/* Uninstall Jobs Queue & Audit Verification History */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">
              Uninstall Jobs &amp; Removal Verification ({uninstallJobs.length})
            </h3>
            <p className="text-xs text-slate-500">
              Tracks approval sign-offs, live package manager / connector removal, and post-uninstall
              verification.
            </p>
          </div>
        </div>

        {uninstallJobs.length === 0 ? (
          <div className="px-4 py-8 text-center text-xs text-slate-500">
            No software uninstall jobs have been scheduled yet.
          </div>
        ) : (
          <div className="divide-y divide-slate-200">
            {uninstallJobs.map((job) => {
              const isExpanded = expandedJobId === job.id;
              return (
                <div key={job.id} className="p-4 space-y-2.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <button
                      type="button"
                      onClick={() => setExpandedJobId(isExpanded ? null : job.id)}
                      className="inline-flex items-center gap-2 text-left hover:text-blue-700"
                    >
                      {isExpanded ? (
                        <ChevronDown className="w-4 h-4 text-slate-400 shrink-0" />
                      ) : (
                        <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
                      )}
                      <span className="font-mono font-semibold text-slate-900">
                        {job.packageName}
                      </span>
                      <span className="text-slate-400">·</span>
                      <span className="text-slate-600 tabular-nums">
                        {job.targets.length} host{job.targets.length === 1 ? '' : 's'}
                      </span>
                      <span className="text-slate-400">·</span>
                      <span className="font-mono tabular-nums text-slate-500">
                        {formatShortDate(job.createdAt)}
                      </span>
                    </button>

                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[11px] tabular-nums text-slate-600">
                        {job.successCount} removed · {job.failureCount} failed
                      </span>
                      <StatusBadge label={job.status} compact />

                      {(job.status === 'Pending Approval' ||
                        job.status === 'Queued' ||
                        job.status === 'Failed' ||
                        job.status === 'Partially Completed') &&
                        isAdmin &&
                        readOnlyMode &&
                        onEnableManagedMode && (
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
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-700 text-white font-medium hover:bg-emerald-800 disabled:opacity-50"
                          >
                            <span>{enablingManaged ? 'Enabling...' : 'Enable Managed Mode'}</span>
                          </button>
                        )}

                      {job.status === 'Pending Approval' && isAdmin && !readOnlyMode && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              await onApproveUninstall(job.id);
                            } finally {
                              setBusy(false);
                            }
                          }}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-blue-700 text-white font-medium hover:bg-blue-800 disabled:opacity-50"
                        >
                          <CheckCircle2 className="w-3 h-3" />
                          <span>
                            Approve ({job.approvedByUserIds.length}/{job.requiredApprovals})
                          </span>
                        </button>
                      )}

                      {(job.status === 'Queued' ||
                        job.status === 'Partially Completed' ||
                        job.status === 'Failed') &&
                        canOperate &&
                        !readOnlyMode && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={async () => {
                              setBusy(true);
                              try {
                                await onExecuteUninstall(job.id);
                              } finally {
                                setBusy(false);
                              }
                            }}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-red-700 text-white font-medium hover:bg-red-800 disabled:opacity-50"
                          >
                            <Play className="w-3 h-3" />
                            <span>
                              {job.status === 'Queued' ? 'Execute Uninstall' : 'Retry Failed'}
                            </span>
                          </button>
                        )}

                      {(job.status === 'Pending Approval' ||
                        job.status === 'Queued' ||
                        job.status === 'Running') &&
                        canOperate &&
                        !readOnlyMode && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={async () => {
                              setBusy(true);
                              try {
                                await onCancelUninstall(job.id);
                              } finally {
                                setBusy(false);
                              }
                            }}
                            className="px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                          >
                            Cancel
                          </button>
                        )}
                    </div>
                  </div>

                  <div className="text-[11px] text-slate-600 pl-6">
                    Requested by {job.requestedByName} · Reason: {job.reason}
                    {job.approvedByNames.length > 0 &&
                      ` · Approved by ${job.approvedByNames.join(', ')}`}
                  </div>

                  {job.status === 'Running' && (
                    <div className="ml-6 rounded border border-blue-200 bg-blue-50 px-2.5 py-1.5 text-[11px] text-blue-900">
                      Dispatched to On-Premises Connector — waiting for connector heartbeat/job
                      polling (<span className="font-mono">--execute-jobs</span>) to complete and
                      report signed verification.
                    </div>
                  )}

                  {(job.status === 'Failed' || job.status === 'Partially Completed') &&
                    job.targets.some((t) => t.error) && (
                      <div className="ml-6 rounded border border-red-200 bg-red-50 px-2.5 py-1.5 text-[11px] text-red-800">
                        {job.targets.find((t) => t.error)?.error}
                      </div>
                    )}

                  {isExpanded && (
                    <div className="mt-2 ml-6 border border-slate-200 rounded-lg overflow-hidden">
                      <table className="w-full text-left text-[11px]">
                        <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                          <tr>
                            <th className="px-3 py-2 font-medium">Host</th>
                            <th className="px-3 py-2 font-medium">Version</th>
                            <th className="px-3 py-2 font-medium">Command / Channel</th>
                            <th className="px-3 py-2 font-medium">Verification</th>
                            <th className="px-3 py-2 font-medium">Status</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200">
                          {job.targets.map((t) => (
                            <tr key={t.assetId}>
                              <td className="px-3 py-2 font-mono font-medium text-slate-900">
                                {t.hostname}
                              </td>
                              <td className="px-3 py-2 font-mono tabular-nums text-slate-600">
                                {t.installedVersion}
                              </td>
                              <td className="px-3 py-2 font-mono text-slate-700 max-w-[300px]">
                                <div className="truncate" title={t.commandPreview}>
                                  {t.commandPreview}
                                </div>
                                <div className="text-[10px] text-slate-500">{t.adapterUsed}</div>
                              </td>
                              <td className="px-3 py-2 text-slate-600">
                                {t.verifiedRemoved ? (
                                  <span className="text-emerald-700 font-medium">
                                    Confirmed removed
                                  </span>
                                ) : t.error ? (
                                  <span className="text-red-700">{t.error}</span>
                                ) : (
                                  <span className="text-slate-500">Pending verification</span>
                                )}
                              </td>
                              <td className="px-3 py-2">
                                <StatusBadge label={t.status} compact />
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Uninstall Builder Modal */}
      {showBuilder && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) setShowBuilder(false);
          }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 p-4"
        >
          <div className="w-full max-w-2xl rounded-lg bg-white border border-slate-200 shadow-xl flex flex-col max-h-[90vh]">
            <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200">
              <div>
                <h3 className="text-base font-semibold text-slate-900">
                  Schedule Software Uninstallation
                </h3>
                <p className="text-xs text-slate-500">
                  Core OS/security packages are blocked automatically; Production/Critical targets
                  require approval.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowBuilder(false)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-800 hover:bg-slate-100"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 overflow-y-auto space-y-4 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="sm:col-span-2">
                  <label className="block font-medium text-slate-700 mb-1">Package Name *</label>
                  <input
                    value={packageName}
                    onChange={(e) => setPackageName(e.target.value)}
                    placeholder="e.g. telnet, curl, 7-Zip, Apache Tomcat"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
                  />
                </div>
                <div>
                  <label className="block font-medium text-slate-700 mb-1">Source Category</label>
                  <select
                    value={sourceCategory}
                    onChange={(e) => setSourceCategory(e.target.value as SoftwareSourceCategory)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2"
                  >
                    <option value="Package Manager">Package Manager</option>
                    <option value="Registry">Registry</option>
                    <option value="On-Device">On-Device</option>
                    <option value="Runtime">Runtime</option>
                  </select>
                </div>
              </div>

              {trimmedPkg && !safeNameOk && (
                <div className="rounded-lg border border-red-200 bg-red-50 p-3 text-red-800 flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 shrink-0" />
                  <span>
                    Package name contains disallowed characters or starts with a flag prefix.
                  </span>
                </div>
              )}

              {protectedWarning && (
                <div className="rounded-lg border border-red-200 bg-red-50 p-3 text-red-900 flex items-start gap-2">
                  <ShieldAlert className="w-4 h-4 text-red-700 shrink-0 mt-0.5" />
                  <span>{protectedWarning}</span>
                </div>
              )}

              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label className="font-medium text-slate-700">
                    Target Assets ({selectedAssetIds.length} selected)
                  </label>
                  <div className="flex items-center gap-2">
                    {matchingHostIds.size > 0 && (
                      <button
                        type="button"
                        onClick={() => setSelectedAssetIds(Array.from(matchingHostIds))}
                        className="text-blue-700 hover:underline font-medium"
                      >
                        Select installed ({matchingHostIds.size})
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => setSelectedAssetIds([])}
                      className="text-slate-500 hover:text-slate-800"
                    >
                      Clear
                    </button>
                  </div>
                </div>
                <input
                  value={assetSearch}
                  onChange={(e) => setAssetSearch(e.target.value)}
                  placeholder="Filter target hosts..."
                  className="w-full rounded-lg border border-slate-300 px-3 py-1.5"
                />
                <div className="border border-slate-200 rounded-lg max-h-40 overflow-y-auto divide-y divide-slate-100">
                  {candidateAssets.map((a) => {
                    const checked = selectedAssetIds.includes(a.id);
                    const hasPkg = matchingHostIds.has(a.id);
                    return (
                      <label
                        key={a.id}
                        className="flex items-center justify-between gap-2 px-3 py-2 hover:bg-slate-50 cursor-pointer"
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() =>
                              setSelectedAssetIds((prev) =>
                                prev.includes(a.id)
                                  ? prev.filter((x) => x !== a.id)
                                  : [...prev, a.id]
                              )
                            }
                          />
                          <span className="font-mono font-medium text-slate-900 truncate">
                            {a.hostname}
                          </span>
                          <span className="text-slate-500 truncate">
                            {a.assetType} · {a.environment} · {a.criticality}
                          </span>
                        </div>
                        {hasPkg && (
                          <span className="text-[11px] font-medium text-blue-700 whitespace-nowrap">
                            Installed
                          </span>
                        )}
                      </label>
                    );
                  })}
                </div>
              </div>

              {previewAsset && trimmedPkg && (
                <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
                  <div className="text-[11px] font-medium text-slate-600 mb-1">
                    Sample Command Preview ({previewAsset.hostname})
                  </div>
                  <div className="font-mono text-[11px] text-slate-900 break-all">
                    {getUninstallCommandPreview(previewAsset, trimmedPkg, sourceCategory)}
                  </div>
                </div>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block font-medium text-slate-700 mb-1">
                    Maintenance Window (Optional)
                  </label>
                  <select
                    value={maintenanceWindowId}
                    onChange={(e) => setMaintenanceWindowId(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2"
                  >
                    <option value="">Immediate / No window restriction</option>
                    {workspace.maintenanceWindows.map((mw) => (
                      <option key={mw.id} value={mw.id}>
                        {mw.name} ({mw.timezone})
                      </option>
                    ))}
                  </select>
                </div>
                <div className="flex items-end">
                  <label className="flex items-center gap-2 rounded-lg border border-slate-200 px-3 py-2 w-full bg-slate-50 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={executeNow}
                      onChange={(e) => setExecuteNow(e.target.checked)}
                    />
                    <span className="text-slate-800">
                      Execute immediately if approval is not required
                    </span>
                  </label>
                </div>
              </div>

              {maintenanceWindowId && (
                <div className="space-y-2">
                  {windowBlockedReason && (
                    <div className="rounded-lg border border-amber-200 bg-amber-50 p-2.5 text-amber-900 flex items-start gap-2">
                      <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                      <span>{windowBlockedReason}</span>
                    </div>
                  )}
                  <label className="flex items-center gap-2 text-slate-700 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={outsideOverride}
                      onChange={(e) => setOutsideOverride(e.target.checked)}
                    />
                    <span>Emergency override outside maintenance window</span>
                  </label>
                  {outsideOverride && (
                    <input
                      value={overrideReason}
                      onChange={(e) => setOverrideReason(e.target.value)}
                      placeholder="Emergency override justification..."
                      className="w-full rounded-lg border border-slate-300 px-3 py-1.5"
                    />
                  )}
                </div>
              )}

              <div>
                <label className="block font-medium text-slate-700 mb-1">
                  Change Reason / Justification *
                </label>
                <input
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder="e.g. Decommission legacy insecure utility per security review"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2"
                />
              </div>

              {selectedTargetsRequireApproval && (
                <div className="rounded-lg border border-blue-200 bg-blue-50 p-3 text-blue-900">
                  Selected targets include Production/Critical systems or 6+ hosts — this job will
                  be queued as <span className="font-semibold">Pending Approval</span> for
                  Administrator sign-off before execution.
                </div>
              )}

              {readOnlyMode && (
                <div className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-amber-950 flex flex-wrap items-center justify-between gap-2">
                  <span>
                    {onEnableManagedMode && isAdmin
                      ? 'Read-Only Inventory Mode is enabled. Click below to enable Managed Mode and execute this uninstall, or open Settings.'
                      : 'Read-Only Inventory Mode is enabled. Turn off Read-Only Mode in Settings to submit or execute this uninstall job.'}
                  </span>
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
                          className="px-2.5 py-1 rounded bg-emerald-700 text-white font-medium hover:bg-emerald-800 disabled:opacity-50"
                        >
                          {enablingManaged ? 'Enabling...' : 'Enable Managed Mode'}
                        </button>
                      )}
                      {onOpenSettings && (
                        <button
                          type="button"
                          onClick={() => {
                            setShowBuilder(false);
                            onOpenSettings();
                          }}
                          className="px-2.5 py-1 rounded border border-amber-300 bg-white text-amber-900 font-medium hover:bg-amber-100"
                        >
                          Open Settings
                        </button>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>

            <div className="flex items-center justify-end gap-2 px-5 py-3.5 border-t border-slate-200 bg-slate-50">
              <button
                type="button"
                onClick={() => setShowBuilder(false)}
                className="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-100"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={
                  busy ||
                  enablingManaged ||
                  (readOnlyMode && !(onEnableManagedMode && isAdmin)) ||
                  !trimmedPkg ||
                  !safeNameOk ||
                  Boolean(protectedWarning) ||
                  selectedAssetIds.length === 0 ||
                  !reason.trim() ||
                  Boolean(windowBlockedReason)
                }
                onClick={async () => {
                  setBusy(true);
                  try {
                    if (readOnlyMode && onEnableManagedMode && isAdmin) {
                      await onEnableManagedMode();
                    }
                    await onCreateUninstall({
                      packageName: trimmedPkg,
                      targetAssetIds: selectedAssetIds,
                      sourceCategory,
                      maintenanceWindowId: maintenanceWindowId || null,
                      outsideWindowOverride: outsideOverride,
                      overrideReason: outsideOverride ? overrideReason : undefined,
                      reason: reason.trim(),
                      executeNow,
                    });
                    setShowBuilder(false);
                  } finally {
                    setBusy(false);
                  }
                }}
                className="px-4 py-2 text-xs font-medium rounded-lg bg-red-700 text-white hover:bg-red-800 disabled:opacity-45"
              >
                {readOnlyMode
                  ? onEnableManagedMode && isAdmin
                    ? busy
                      ? 'Enabling & Submitting...'
                      : selectedTargetsRequireApproval
                        ? 'Enable Managed Mode & Submit'
                        : executeNow
                          ? 'Enable Managed Mode & Uninstall'
                          : 'Enable Managed Mode & Queue'
                    : 'Locked in Read-Only Mode'
                  : busy
                    ? 'Submitting...'
                    : selectedTargetsRequireApproval
                      ? 'Submit for Approval'
                      : executeNow
                        ? 'Create & Uninstall'
                        : 'Queue Uninstall Job'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
