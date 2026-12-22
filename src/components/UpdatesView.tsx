import { useEffect, useMemo, useState } from 'react';
import { buildInstallSequencePlan } from '../../shared/installSequence.ts';
import { rankVulnerabilitiesByRisk } from '../../shared/risk.ts';
import type { Asset, UpdateItem } from '../../shared/types.ts';
import {
  aggregateInstalledPatchesAndUpdates,
  type FleetInstalledPatchGroup,
  type UninstallBatchOutcome,
} from '../../shared/uninstall.ts';
import { UPDATE_SOURCE_ENTRIES } from '../../shared/updateSources.ts';
import type { WorkspacePayload } from '../api.ts';
import { ComplianceView } from './ComplianceView.tsx';
import { InstalledPatchesTab } from './InstalledPatchesTab.tsx';
import { InstallSequenceTab } from './InstallSequenceTab.tsx';
import { RiskPriorityTab } from './RiskPriorityTab.tsx';
import { SectionTabs } from './ui/SectionTabs.tsx';
import { AdvisoryCatalogTab } from './updates/AdvisoryCatalogTab.tsx';
import { ImportUpdateModal } from './updates/ImportUpdateModal.tsx';
import { PatchStorageTab } from './updates/PatchStorageTab.tsx';
import { StagePatchModal } from './updates/StagePatchModal.tsx';
import { UpdateSourcesTab } from './updates/UpdateSourcesTab.tsx';

type UpdatesSubView =
  | 'risk'
  | 'sequence'
  | 'compliance'
  | 'catalog'
  | 'installed'
  | 'repo'
  | 'sources';

type UpdatesPrimaryTab = 'priority' | 'compliance' | 'installed' | 'storage';

function toPrimaryTab(sub: UpdatesSubView): UpdatesPrimaryTab {
  if (sub === 'risk' || sub === 'sequence') return 'priority';
  if (sub === 'compliance' || sub === 'catalog') return 'compliance';
  if (sub === 'installed') return 'installed';
  return 'storage';
}

export function UpdatesView({
  workspace,
  canOperate,
  isAdmin = false,
  initialTab,
  canManageExclusions,
  canRevokeExclusions,
  onSelectUpdate,
  onSelectAsset,
  onOpenExclude,
  onRevokeExclusion,
  onScheduleDeployment,
  onSyncFeeds,
  onImportUpdate,
  onSavePatchRepoConfig,
  onScanPatchRepo,
  onCollectRequiredPatches,
  onStagePatchFile,
  onCollectPatchFromUrl,
  onDeleteStagedPatch,
  onOpenSettings,
  onEnableManagedMode,
  onUninstallPatches,
  onRollbackDeployment,
  onNotify,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  isAdmin?: boolean;
  initialTab?: UpdatesSubView;
  canManageExclusions?: boolean;
  canRevokeExclusions?: boolean;
  onSelectUpdate: (update: UpdateItem) => void;
  onSelectAsset?: (asset: Asset) => void;
  onOpenExclude?: (assetId: string, updateId: string) => void;
  onRevokeExclusion?: (exclusionId: string) => Promise<void>;
  onScheduleDeployment?: (updateId: string) => void;
  onSyncFeeds: () => Promise<void>;
  onImportUpdate: (payload: Partial<UpdateItem>) => Promise<void>;
  onSavePatchRepoConfig: (payload: {
    localPatchRepoPath?: string;
    patchRepoMode?: 'local' | 'shared';
    sharedPatchFolderPath?: string;
    organizeByUpdateFolders?: boolean;
    preferLocalPatchRepo?: boolean;
    requireCentralRepoOnly?: boolean;
    requireStagedPackageChecksum?: boolean;
  }) => Promise<void>;
  onScanPatchRepo: () => Promise<void>;
  onCollectRequiredPatches: (updateIds?: string[], categoryLabel?: string) => Promise<void>;
  onStagePatchFile: (payload: {
    filename: string;
    contentBase64: string;
    updateId?: string | null;
    expectedSha256?: string;
  }) => Promise<void>;
  onCollectPatchFromUrl: (payload: {
    url: string;
    updateId?: string | null;
    filename?: string;
    expectedSha256?: string;
  }) => Promise<void>;
  onDeleteStagedPatch: (id: string) => Promise<void>;
  onOpenSettings?: () => void;
  onEnableManagedMode?: () => Promise<void>;
  onUninstallPatches?: (
    patches: FleetInstalledPatchGroup[],
    reason: string
  ) => Promise<UninstallBatchOutcome | void>;
  onRollbackDeployment?: (deploymentId: string) => Promise<void>;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [activeSubView, setActiveSubView] = useState<UpdatesSubView>(initialTab || 'risk');
  useEffect(() => {
    if (initialTab) setActiveSubView(initialTab);
  }, [initialTab]);

  const primaryTab = toPrimaryTab(activeSubView);

  const handlePrimaryTabChange = (next: UpdatesPrimaryTab) => {
    if (next === 'priority') setActiveSubView('risk');
    else if (next === 'compliance') setActiveSubView('compliance');
    else if (next === 'installed') setActiveSubView('installed');
    else setActiveSubView('repo');
  };

  const [showImport, setShowImport] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [repoBusy, setRepoBusy] = useState<'scan' | 'collect' | 'stage' | 'config' | null>(null);
  const [showStageModal, setShowStageModal] = useState(false);
  const [stagePreselectId, setStagePreselectId] = useState('');

  const isReadOnly = Boolean(workspace.settings.readOnlyMode);

  const riskBadgeCount = useMemo(() => {
    const { summary } = rankVulnerabilitiesByRisk({
      assets: workspace.assets,
      updates: workspace.updates,
      assetUpdates: workspace.assetUpdates,
      stagedPatches: workspace.stagedPatches,
      staleHours: workspace.settings.staleAssetHours || 72,
    });
    return summary.exposedUpdatesCount > 0
      ? summary.exposedUpdatesCount
      : workspace.updates.filter((u) => u.knownExploited).length;
  }, [
    workspace.assets,
    workspace.updates,
    workspace.assetUpdates,
    workspace.stagedPatches,
    workspace.settings.staleAssetHours,
  ]);

  const sequenceBadgeCount = useMemo(
    () =>
      buildInstallSequencePlan({
        assets: workspace.assets,
        updates: workspace.updates,
        assetUpdates: workspace.assetUpdates,
        stagedPatches: workspace.stagedPatches,
        staleHours: workspace.settings.staleAssetHours || 72,
      }).summary.selectedStepCount,
    [
      workspace.assets,
      workspace.updates,
      workspace.assetUpdates,
      workspace.stagedPatches,
      workspace.settings.staleAssetHours,
    ]
  );

  const installedPatchCount = useMemo(
    () =>
      aggregateInstalledPatchesAndUpdates({
        assets: workspace.assets,
        installedSoftware: workspace.installedSoftware,
        updates: workspace.updates,
        assetUpdates: workspace.assetUpdates,
        deployments: workspace.deployments,
        deploymentTargets: workspace.deploymentTargets,
      }).length,
    [
      workspace.assets,
      workspace.installedSoftware,
      workspace.updates,
      workspace.assetUpdates,
      workspace.deployments,
      workspace.deploymentTargets,
    ]
  );

  const renderToggle = <T extends string>(
    current: T,
    onChange: (next: T) => void,
    items: Array<{ id: T; label: string; count?: number }>
  ) => (
    <div className="inline-flex items-center rounded-lg bg-slate-100 p-0.5 text-xs">
      {items.map((item) => (
        <button
          key={item.id}
          type="button"
          onClick={() => onChange(item.id)}
          className={`px-3 py-1 rounded-md font-medium whitespace-nowrap transition-colors ${
            current === item.id
              ? 'bg-white text-slate-900 shadow-sm'
              : 'text-slate-600 hover:text-slate-900'
          }`}
        >
          {item.label}
          {typeof item.count === 'number' ? ` (${item.count})` : ''}
        </button>
      ))}
    </div>
  );

  return (
    <div className="space-y-3">
      {/* Consolidated 4-Tab Navigation */}
      <SectionTabs
        ariaLabel="Patches sections"
        active={primaryTab}
        onChange={handlePrimaryTabChange}
        tabs={[
          { id: 'priority', label: 'Missing & Priority', count: riskBadgeCount },
          {
            id: 'compliance',
            label: 'Compliance & Catalog',
            count: workspace.summary.applicableNonExcludedPairs,
          },
          { id: 'installed', label: 'Installed Patches', count: installedPatchCount },
          { id: 'storage', label: 'Storage & Sources', count: workspace.stagedPatches.length },
        ]}
      />

      {primaryTab === 'priority' && (
        <div className="space-y-3">
          {renderToggle(activeSubView === 'sequence' ? 'sequence' : 'risk', setActiveSubView, [
            { id: 'risk', label: 'Priority Risk', count: riskBadgeCount },
            { id: 'sequence', label: 'Install Sequence', count: sequenceBadgeCount },
          ])}

          {activeSubView === 'sequence' ? (
            <InstallSequenceTab
              workspace={workspace}
              canOperate={canOperate}
              isReadOnly={isReadOnly}
              onEnableManagedMode={onEnableManagedMode}
              onSelectUpdate={onSelectUpdate}
              onScheduleDeployment={onScheduleDeployment}
              onCollectRequiredPatches={onCollectRequiredPatches}
            />
          ) : (
            <RiskPriorityTab
              workspace={workspace}
              canOperate={canOperate}
              isAdmin={isAdmin}
              isReadOnly={isReadOnly}
              syncing={syncing}
              onSyncFeeds={async () => {
                setSyncing(true);
                try {
                  await onSyncFeeds();
                } finally {
                  setSyncing(false);
                }
              }}
              onCollectRequiredPatches={onCollectRequiredPatches}
              onEnableManagedMode={onEnableManagedMode}
              onSelectUpdate={onSelectUpdate}
              onScheduleDeployment={onScheduleDeployment}
            />
          )}
        </div>
      )}

      {primaryTab === 'compliance' && (
        <div className="space-y-3">
          {renderToggle(
            activeSubView === 'catalog' ? 'catalog' : 'compliance',
            setActiveSubView,
            [
              {
                id: 'compliance',
                label: 'Compliance Matrix',
                count: workspace.summary.applicableNonExcludedPairs,
              },
              { id: 'catalog', label: 'Advisory Catalog', count: workspace.updates.length },
            ]
          )}

          {activeSubView === 'catalog' ? (
            <AdvisoryCatalogTab
              workspace={workspace}
              canOperate={canOperate}
              onSelectUpdate={onSelectUpdate}
              onSyncFeeds={onSyncFeeds}
              onOpenImport={() => setShowImport(true)}
            />
          ) : (
            <ComplianceView
              workspace={workspace}
              canManageExclusions={Boolean(canManageExclusions)}
              canRevokeExclusions={Boolean(canRevokeExclusions)}
              onSelectAsset={onSelectAsset || (() => {})}
              onSelectUpdate={onSelectUpdate}
              onOpenExclude={onOpenExclude || (() => {})}
              onRevokeExclusion={onRevokeExclusion || (async () => {})}
            />
          )}
        </div>
      )}

      {primaryTab === 'installed' && (
        <InstalledPatchesTab
          workspace={workspace}
          canOperate={canOperate}
          isAdmin={isAdmin}
          readOnlyMode={isReadOnly}
          onOpenSettings={onOpenSettings}
          onEnableManagedMode={onEnableManagedMode}
          onSelectUpdate={onSelectUpdate}
          onBulkUninstallPatches={onUninstallPatches}
          onRollbackDeployment={onRollbackDeployment}
        />
      )}

      {primaryTab === 'storage' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            {renderToggle(activeSubView === 'sources' ? 'sources' : 'repo', setActiveSubView, [
              { id: 'repo', label: 'Patch Storage', count: workspace.stagedPatches.length },
              {
                id: 'sources',
                label: 'Update Sources',
                count: UPDATE_SOURCE_ENTRIES.length + (workspace.customUpdateSources?.length ?? 0),
              },
            ])}
          </div>

          {activeSubView === 'sources' ? (
            <UpdateSourcesTab
              canOperate={canOperate}
              isAdmin={isAdmin}
              lastFeedSyncAt={workspace.settings.lastFeedSyncAt}
              onNotify={onNotify}
            />
          ) : (
            <PatchStorageTab
              workspace={workspace}
              canOperate={canOperate}
              isAdmin={isAdmin}
              isReadOnly={isReadOnly}
              repoBusy={repoBusy}
              setRepoBusy={setRepoBusy}
              onSavePatchRepoConfig={onSavePatchRepoConfig}
              onScanPatchRepo={onScanPatchRepo}
              onCollectRequiredPatches={onCollectRequiredPatches}
              onOpenStageModal={(id = '') => {
                setStagePreselectId(id);
                setShowStageModal(true);
              }}
              onDeleteStagedPatch={onDeleteStagedPatch}
              onScheduleDeployment={onScheduleDeployment}
              onEnableManagedMode={onEnableManagedMode}
              onOpenUpdateSources={() => setActiveSubView('sources')}
            />
          )}
        </div>
      )}

      <StagePatchModal
        open={showStageModal}
        preselectedUpdateId={stagePreselectId}
        updates={workspace.updates}
        repoBusy={repoBusy}
        setRepoBusy={setRepoBusy}
        onClose={() => setShowStageModal(false)}
        onStagePatchFile={onStagePatchFile}
        onCollectPatchFromUrl={onCollectPatchFromUrl}
      />

      <ImportUpdateModal
        open={showImport}
        onClose={() => setShowImport(false)}
        onImportUpdate={onImportUpdate}
      />
    </div>
  );
}
