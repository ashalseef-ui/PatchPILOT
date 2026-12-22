import { AlertTriangle, Archive, RefreshCw, X } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type {
  Asset,
  Criticality,
  EnvironmentType,
  InstalledSoftware,
  UpdateItem,
} from '../../../shared/types.ts';
import {
  aggregateInstalledPatchesAndUpdates,
  type FleetInstalledPatchGroup,
  type UninstallBatchOutcome,
} from '../../../shared/uninstall.ts';
import type { WorkspacePayload } from '../../api.ts';
import {
  AssetDriversTab,
  AssetHardwareTab,
  AssetSoftwareTab,
} from '../AssetDetailTabs.tsx';
import { AssetInstalledPatchesTab } from '../AssetInstalledPatchesTab.tsx';
import { getMissingCountsByCategory } from '../MissingUpdatesBanner.tsx';
import { StatusBadge } from '../StatusBadge.tsx';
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
  onOpenSettings,
  onEnableManagedMode,
  onInstallMsi,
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
  onOpenSettings?: () => void;
  onEnableManagedMode?: () => Promise<void>;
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
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [activeTab, setActiveTab] = useState<
    | 'overview'
    | 'hardware'
    | 'drivers'
    | 'software'
    | 'patches'
    | 'updates'
    | 'install-msi'
  >('overview');

  useEffect(() => {
    setActiveTab('overview');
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

  if (!asset) return null;

  const isReadOnly = workspace.settings.readOnlyMode;
  const ring = workspace.rings.find((r) => r.id === asset.ringId);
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

  const regCount = software.filter(
    (s) => s.sourceCategory === 'Registry' || s.sourceCategory === 'Package Manager'
  ).length;
  const deviceCount = software.filter(
    (s) => !s.sourceCategory || s.sourceCategory === 'On-Device' || s.sourceCategory === 'Runtime'
  ).length;

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/35 backdrop-blur-[1px]"
    >
      <div className="w-full sm:max-w-3xl bg-white h-full border-l border-slate-200 flex flex-col shadow-xl">
        <div className="flex items-start justify-between gap-3 px-4 py-2.5 border-b border-slate-200">
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h2 className="text-lg font-semibold text-slate-900 font-mono truncate">
                {asset.hostname}
              </h2>
              <StatusBadge label={asset.connectorHealth} />
              {(asset.groupTag || asset.subGroupTag) && (
                <span className="rounded border border-blue-200 bg-blue-50 px-2 py-0.5 text-[11px] font-medium text-blue-800">
                  {asset.groupTag || 'Ungrouped'}
                  {asset.subGroupTag ? ` › ${asset.subGroupTag}` : ''}
                </span>
              )}
              {asset.internetFacing && (
                <span className="rounded border border-amber-200 bg-amber-50 px-2 py-0.5 text-[11px] font-medium text-amber-800">
                  Internet-Facing / DMZ
                </span>
              )}
            </div>
            <p className="text-xs text-slate-500 mt-1">
              {asset.assetType} · {asset.model} · {asset.site} ·{' '}
              {asset.environment}
            </p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close asset details"
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Detail Tabs */}
        <div className="flex items-center gap-1 px-4 py-2 border-b border-slate-200 bg-slate-50 overflow-x-auto">
          {(
            [
              { id: 'overview', label: 'Overview & Grouping' },
              {
                id: 'hardware',
                label:
                  missingCounts.Firmware > 0
                    ? `Hardware (${missingCounts.Firmware} missing)`
                    : 'Hardware',
              },
              {
                id: 'drivers',
                label:
                  missingCounts.Driver > 0
                    ? `Drivers (${asset.hardware?.drivers?.length ?? 0} · ${missingCounts.Driver} missing)`
                    : `Drivers (${asset.hardware?.drivers?.length ?? 0})`,
              },
              {
                id: 'software',
                label:
                  missingCounts.Software > 0
                    ? `Software (${software.length} · ${missingCounts.Software} missing)`
                    : `Software (${software.length})`,
              },
              {
                id: 'patches',
                label:
                  missingCounts['OS Patch'] > 0
                    ? `Installed Patches (${installedPatchCount} · ${missingCounts['OS Patch']} missing)`
                    : `Installed Patches (${installedPatchCount})`,
              },
              {
                id: 'updates',
                label:
                  totalMissingCount > 0
                    ? `Updates (${pairs.length} · ${totalMissingCount} missing)`
                    : `Updates (${pairs.length})`,
              },
              { id: 'install-msi', label: 'Install MSI' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap border transition-colors ${
                activeTab === tab.id
                  ? 'border-blue-200 bg-blue-50 text-blue-800'
                  : 'border-transparent text-slate-600 hover:bg-white hover:text-slate-900'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="flex-1 overflow-y-auto p-3.5 space-y-3">
          {asset.discoveryError && (() => {
            const isLoginPrompt = /login credentials are (required|missing)/i.test(
              asset.discoveryError
            );
            return (
              <div
                className={`rounded-lg border p-3.5 text-sm ${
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
                  <span>
                    {isLoginPrompt ? 'Login Required' : 'Discovery / Reachability Note'}
                  </span>
                </div>
                <p
                  className={`mt-1 text-xs leading-relaxed ${
                    isLoginPrompt ? 'text-amber-900' : 'text-red-800'
                  }`}
                >
                  {asset.discoveryError}
                </p>
              </div>
            );
          })()}

          {canOperate && (
            <div className="space-y-2">
              <div className="flex flex-wrap gap-2">
                <button
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await onDiscoverOne(asset.id);
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
                  <span>{busy ? 'Scanning...' : 'Manual Read-Only Scan'}</span>
                </button>
                {supportsBackup && !isReadOnly && (
                  <button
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
                    <span>Capture Config Backup</span>
                  </button>
                )}
              </div>
            </div>
          )}

          {activeTab === 'overview' && (
            <AssetOverviewTabContent
              asset={asset}
              regCount={regCount}
              deviceCount={deviceCount}
              connector={connector}
              ring={ring}
              boundCredential={boundCredential}
              canOperate={canOperate}
              existingGroups={existingGroups}
              existingSubGroups={existingSubGroups}
              credentialRefs={workspace.credentialRefs}
              onUpdateAsset={onUpdateAsset}
            />
          )}

          {activeTab === 'hardware' && (
            <AssetHardwareTab
              asset={asset}
              assetUpdates={pairs}
              updates={workspace.updates}
              onSelectUpdate={onSelectUpdate}
            />
          )}

          {activeTab === 'drivers' && (
            <AssetDriversTab
              asset={asset}
              assetUpdates={pairs}
              updates={workspace.updates}
              onSelectUpdate={onSelectUpdate}
            />
          )}

          {activeTab === 'software' && (
            <AssetSoftwareTab
              asset={asset}
              software={software}
              assetUpdates={pairs}
              updates={workspace.updates}
              canOperate={canOperate}
              readOnlyMode={isReadOnly}
              onOpenSettings={() => {
                onClose();
                onOpenSettings?.();
              }}
              onEnableManagedMode={onEnableManagedMode}
              onSelectUpdate={onSelectUpdate}
              onUninstallSoftware={
                onUninstallSoftware
                  ? (items, reason) => onUninstallSoftware(asset.id, items, reason)
                  : undefined
              }
            />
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
              readOnlyMode={isReadOnly}
              onOpenSettings={() => {
                onClose();
                onOpenSettings?.();
              }}
              onEnableManagedMode={onEnableManagedMode}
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
              totalMissingCount={totalMissingCount}
              isReadOnly={isReadOnly}
              canOperate={canOperate}
              supportsBackup={supportsBackup}
              backups={backups}
              onSelectUpdate={onSelectUpdate}
              onOpenExclude={onOpenExclude}
            />
          )}

          {activeTab === 'install-msi' && (
            <AssetInstallMsiTab
              asset={asset}
              workspace={workspace}
              onDiscoverOne={onDiscoverOne}
              onInstallMsi={onInstallMsi}
              onNotify={onNotify}
            />
          )}
        </div>
      </div>
    </div>
  );
}
