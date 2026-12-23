import { AlertTriangle, Archive, RefreshCw, Square, Upload, X } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type {
  Asset,
  Criticality,
  EnvironmentType,
  InstalledSoftware,
  StagedPatchFile,
  UpdateItem,
} from '../../../shared/types.ts';
import {
  aggregateInstalledPatchesAndUpdates,
  type FleetInstalledPatchGroup,
  type UninstallBatchOutcome,
} from '../../../shared/uninstall.ts';
import type { WorkspacePayload } from '../../api.ts';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';
import { useActiveScan } from '../../utils/activityStore.ts';
import {
  AssetDriversTab,
  AssetHardwareTab,
  AssetSoftwareTab,
} from './AssetDetailTabs.tsx';
import { AssetInstalledPatchesTab } from './AssetInstalledPatchesTab.tsx';
import { getMissingCountsByCategory } from '../dashboard/MissingUpdatesBanner.tsx';
import { StatusBadge } from '../ui/StatusBadge.tsx';
import {
  AssetOverviewTabContent,
  AssetUpdatesTabContent,
} from './AssetDrawerTabsContent.tsx';
import { AssetInstallMsiTab } from './AssetInstallMsiTab.tsx';

export function AssetDetailDrawer({
  asset,
  workspace,
  canOperate,
  onClose,
  onDiscoverOne,
  onCaptureBackup,
  onUpdateAsset,
  onOpenExclude,
  onSelectUpdate,
  onUninstallSoftware,
  onUninstallPatches,
  onRollbackDeployment,
  onInstallMsi,
  onPreCheckExistingFiles,
  onCollectRequiredPatches,
  onScheduleDeployment,
  onNotify,
}: {
  asset: Asset | null;
  workspace: WorkspacePayload;
  canOperate: boolean;
  onClose: () => void;
  onDiscoverOne: (assetId: string) => Promise<void>;
  onCaptureBackup: (assetId: string) => Promise<void>;
  onUpdateAsset: (
    assetId: string,
    patch: {
      groupTag?: string;
      subGroupTag?: string;
      site?: string;
      department?: string;
      owner?: string;
      environment?: EnvironmentType;
      criticality?: Criticality;
      tags?: string[];
      internetFacing?: boolean;
      credentialRefId?: string | null;
    }
  ) => Promise<void>;
  onOpenExclude: (assetId: string, updateId: string) => void;
  onSelectUpdate: (update: UpdateItem) => void;
  onUninstallSoftware?: (
    assetId: string,
    items: InstalledSoftware[],
    reason: string
  ) => Promise<UninstallBatchOutcome | void>;
  onUninstallPatches?: (
    assetId: string,
    patches: FleetInstalledPatchGroup[],
    reason: string
  ) => Promise<UninstallBatchOutcome | void>;
  onRollbackDeployment?: (deploymentId: string) => Promise<void>;
  onInstallMsi?: (
    assetId: string,
    payload: {
      filename: string;
      contentBase64: string;
      packageName?: string;
      siteToken?: string;
      additionalArgs?: string;
      credentialRefId?: string | null;
      domainUsername?: string;
      domainPassword?: string;
    }
  ) => Promise<{
    ok: boolean;
    verified: boolean;
    status: 'confirmed' | 'pending_verification' | 'dispatched' | 'failed';
    message: string;
    commandExecuted: string;
    logs: string[];
    detectedSoftware?: { name: string; version?: string };
    cancelled?: boolean;
  }>;
  onPreCheckExistingFiles?: () => Promise<StagedPatchFile[]>;
  onCollectRequiredPatches?: (updateIds?: string[], categoryLabel?: string) => Promise<void>;
  onScheduleDeployment?: (updateId: string) => void;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [busy, setBusy] = useState(false);
  const { activeScan, stoppingScan, stopActiveScan } = useActiveScan();
  const scanActive = busy || Boolean(activeScan);
  const [activeTab, setActiveTab] = useState<
    'overview' | 'hardware' | 'software' | 'patches' | 'updates'
  >('overview');
  const [hwSubTab, setHwSubTab] = useState<'specs' | 'drivers'>('specs');
  const [showMsiInstaller, setShowMsiInstaller] = useState(false);

  useEffect(() => {
    setActiveTab('overview');
    setHwSubTab('specs');
    setShowMsiInstaller(false);
  }, [asset?.id]);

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

  useDialogA11y(Boolean(asset), onClose);

  if (!asset) return null;

  const connector = workspace.connectors.find((c) => c.id === asset.connectorId);
  const boundCredential = asset.credentialRefId
    ? workspace.credentialRefs.find((c) => c.id === asset.credentialRefId)
    : undefined;
  const software = workspace.installedSoftware.filter((s) => s.assetId === asset.id);
  const pairs = workspace.assetUpdates.filter((au) => au.assetId === asset.id);
  const installedPatchCount = aggregateInstalledPatchesAndUpdates({
    assets: [asset],
    installedSoftware: software,
    updates: workspace.updates,
    assetUpdates: pairs,
    deployments: workspace.deployments,
    deploymentTargets: workspace.deploymentTargets,
  }).length;
  const missingCounts = getMissingCountsByCategory(asset, pairs, workspace.updates);
  const totalMissingCount =
    missingCounts['OS Patch'] +
    missingCounts.Driver +
    missingCounts.Software +
    missingCounts.Firmware;
  const backups = workspace.configurationBackups.filter((b) => b.assetId === asset.id);
  const supportsBackup = [
    'Linux Server',
    'Network Switch',
    'Firewall',
    'Router',
    'Storage Array',
  ].includes(asset.assetType);

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/35 backdrop-blur-[1px]"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="asset-drawer-title"
        className="w-full sm:max-w-3xl bg-white h-full border-l border-slate-200 flex flex-col shadow-xl"
      >
        <div className="flex items-start justify-between gap-3 px-4 py-3 border-b border-slate-200">
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 flex-wrap">
              <h2 id="asset-drawer-title" className="text-lg font-semibold text-slate-900 font-mono truncate">
                {asset.hostname}
              </h2>
              <StatusBadge label={asset.connectorHealth} compact />
            </div>
            <p className="text-xs text-slate-500 mt-0.5 truncate">
              {asset.assetType} · {asset.site} · {asset.environment}
              {asset.groupTag ? ` · ${asset.groupTag}${asset.subGroupTag ? ` › ${asset.subGroupTag}` : ''}` : ''}
              {asset.internetFacing ? ' · Internet-facing' : ''}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close asset details"
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100 transition-colors shrink-0"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Clean 5-Tab Bar */}
        <div role="tablist" aria-label="Device details sections" className="flex items-center gap-1 px-4 py-2 border-b border-slate-200 bg-slate-50 overflow-x-auto">
          {(
            [
              { id: 'overview', label: 'Overview' },
              {
                id: 'hardware',
                label: 'Hardware',
                count: missingCounts.Firmware + missingCounts.Driver,
                highlight: true,
              },
              {
                id: 'software',
                label: 'Software',
                count: software.length,
              },
              {
                id: 'patches',
                label: 'Patches',
                count: installedPatchCount,
              },
              {
                id: 'updates',
                label: 'Updates',
                count: totalMissingCount,
                highlight: true,
              },
            ] as Array<{ id: typeof activeTab; label: string; count?: number; highlight?: boolean }>
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={activeTab === tab.id}
              onClick={() => {
                setActiveTab(tab.id);
                if (tab.id !== 'software') setShowMsiInstaller(false);
              }}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap border transition-colors inline-flex items-center gap-1.5 ${
                activeTab === tab.id
                  ? 'border-blue-200 bg-blue-50 text-blue-800'
                  : 'border-transparent text-slate-600 hover:bg-white hover:text-slate-900'
              }`}
            >
              <span>{tab.label}</span>
              {typeof tab.count === 'number' && tab.count > 0 && (
                <span
                  className={`font-mono text-[10px] tabular-nums ${
                    tab.highlight ? 'text-amber-700 font-semibold' : 'text-slate-400'
                  }`}
                >
                  {tab.count}
                </span>
              )}
            </button>
          ))}
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-3">
          {asset.discoveryError && (() => {
            const isLoginPrompt = /login credentials are (required|missing)/i.test(
              asset.discoveryError
            );
            return (
              <div
                className={`rounded-lg border p-3 text-xs ${
                  isLoginPrompt
                    ? 'border-amber-200 bg-amber-50 text-amber-950'
                    : 'border-red-200 bg-red-50 text-red-900'
                }`}
              >
                <div className="flex items-center gap-2 font-semibold">
                  <AlertTriangle
                    className={`w-4 h-4 shrink-0 ${
                      isLoginPrompt ? 'text-amber-700' : 'text-red-700'
                    }`}
                  />
                  <span>{isLoginPrompt ? 'Login Required' : 'Reachability Note'}</span>
                </div>
                <p className="mt-1 leading-relaxed">{asset.discoveryError}</p>
              </div>
            );
          })()}

          {canOperate && (
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={scanActive}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await onDiscoverOne(asset.id);
                  } finally {
                    setBusy(false);
                  }
                }}
                title={activeScan ? `${activeScan.title} is already running` : 'Scan this endpoint'}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${scanActive ? 'animate-spin' : ''}`} />
                <span>{busy ? 'Scanning...' : activeScan ? 'Scan Running…' : 'Scan Device'}</span>
              </button>
              {scanActive && (
                <button
                  type="button"
                  disabled={stoppingScan}
                  onClick={() => void stopActiveScan()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-red-300 bg-red-50 text-red-800 hover:bg-red-100 disabled:opacity-60 whitespace-nowrap"
                >
                  <Square className="w-3 h-3 fill-current" />
                  <span>{stoppingScan ? 'Stopping…' : 'Stop Scan'}</span>
                </button>
              )}
              {activeTab === 'software' && onInstallMsi && (
                <button
                  type="button"
                  onClick={() => setShowMsiInstaller((v) => !v)}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border whitespace-nowrap ${
                    showMsiInstaller
                      ? 'border-blue-600 bg-blue-50 text-blue-800'
                      : 'border-slate-300 bg-white text-slate-800 hover:bg-slate-50'
                  }`}
                >
                  <Upload className="w-3.5 h-3.5" />
                  <span>{showMsiInstaller ? 'Back to Software List' : 'Install MSI'}</span>
                </button>
              )}
              {supportsBackup && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await onCaptureBackup(asset.id);
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
                >
                  <Archive className="w-3.5 h-3.5" />
                  <span>Config Backup</span>
                </button>
              )}
            </div>
          )}

          {activeTab === 'overview' && (
            <AssetOverviewTabContent
              asset={asset}
              softwareCount={software.length}
              missingCount={totalMissingCount}
              connector={connector}
              boundCredential={boundCredential}
              canOperate={canOperate}
              existingGroups={existingGroups}
              existingSubGroups={existingSubGroups}
              credentialRefs={workspace.credentialRefs}
              onUpdateAsset={onUpdateAsset}
            />
          )}

          {activeTab === 'hardware' && (
            <div className="space-y-3">
              <div className="inline-flex items-center rounded-lg bg-slate-100 p-0.5 text-xs">
                <button
                  type="button"
                  onClick={() => setHwSubTab('specs')}
                  className={`px-3 py-1 rounded-md font-medium transition-colors ${
                    hwSubTab === 'specs'
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Hardware &amp; Firmware
                </button>
                <button
                  type="button"
                  onClick={() => setHwSubTab('drivers')}
                  className={`px-3 py-1 rounded-md font-medium transition-colors ${
                    hwSubTab === 'drivers'
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Drivers ({asset.hardware?.drivers?.length ?? 0})
                </button>
              </div>
              {hwSubTab === 'specs' ? (
                <AssetHardwareTab
                  asset={asset}
                  assetUpdates={pairs}
                  updates={workspace.updates}
                  onSelectUpdate={onSelectUpdate}
                />
              ) : (
                <AssetDriversTab
                  asset={asset}
                  assetUpdates={pairs}
                  updates={workspace.updates}
                  onSelectUpdate={onSelectUpdate}
                />
              )}
            </div>
          )}

          {activeTab === 'software' && (
            showMsiInstaller ? (
              <AssetInstallMsiTab
                asset={asset}
                workspace={workspace}
                onDiscoverOne={onDiscoverOne}
                onInstallMsi={onInstallMsi}
                onNotify={onNotify}
              />
            ) : (
              <AssetSoftwareTab
                asset={asset}
                software={software}
                assetUpdates={pairs}
                updates={workspace.updates}
                canOperate={canOperate}
                onSelectUpdate={onSelectUpdate}
                onUninstallSoftware={
                  onUninstallSoftware
                    ? (items, reason) => onUninstallSoftware(asset.id, items, reason)
                    : undefined
                }
              />
            )
          )}

          {activeTab === 'patches' && (
            <AssetInstalledPatchesTab
              asset={asset}
              software={software}
              updates={workspace.updates}
              assetUpdates={pairs}
              deployments={workspace.deployments}
              deploymentTargets={workspace.deploymentTargets}
              canOperate={canOperate}
              onSelectUpdate={onSelectUpdate}
              onRollbackDeployment={onRollbackDeployment}
              onUninstallPatches={
                onUninstallPatches
                  ? (items, reason) => onUninstallPatches(asset.id, items, reason)
                  : undefined
              }
            />
          )}

          {activeTab === 'updates' && (
            <AssetUpdatesTabContent
              asset={asset}
              pairs={pairs}
              updates={workspace.updates}
              stagedPatches={workspace.stagedPatches}
              totalMissingCount={totalMissingCount}
              canOperate={canOperate}
              supportsBackup={supportsBackup}
              backups={backups}
              onSelectUpdate={onSelectUpdate}
              onOpenExclude={onOpenExclude}
              onPreCheckExistingFiles={onPreCheckExistingFiles}
              onCollectRequiredPatches={onCollectRequiredPatches}
              onScheduleDeployment={onScheduleDeployment}
              onNotify={onNotify}
            />
          )}
        </div>
      </div>
    </div>
  );
}
