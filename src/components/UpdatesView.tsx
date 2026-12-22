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
  initialTab?: 'risk' | 'sequence' | 'compliance' | 'catalog' | 'installed' | 'repo' | 'sources';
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
  onCollectRequiredPatches: (updateIds?: string[]) => Promise<void>;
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
  const [activeTab, setActiveTab] = useState<
    'risk' | 'sequence' | 'compliance' | 'catalog' | 'installed' | 'repo' | 'sources'
  >(initialTab || 'risk');
  useEffect(() => {
    if (initialTab) setActiveTab(initialTab);
  }, [initialTab]);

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

  return (
    <div className="space-y-3">
      {/* Sub-navigation Tabs */}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <SectionTabs
          ariaLabel="Updates and vulnerability views"
          active={activeTab}
          onChange={setActiveTab}
          tabs={[
            { id: 'risk', label: 'Priority Vulnerabilities', count: riskBadgeCount },
            { id: 'sequence', label: 'Install Sequence', count: sequenceBadgeCount },
            { id: 'compliance', label: 'Compliance Matrix', count: workspace.summary.applicableNonExcludedPairs },
            { id: 'catalog', label: 'Advisory Catalog', count: workspace.updates.length },
            { id: 'installed', label: 'Installed Patches', count: installedPatchCount },
            { id: 'repo', label: 'Patch Storage', count: workspace.stagedPatches.length },
            {
              id: 'sources',
              label: 'Update Sources',
              count: UPDATE_SOURCE_ENTRIES.length + (workspace.customUpdateSources?.length ?? 0),
            },
          ]}
        />
        <div className="text-[11px] text-slate-500 font-mono truncate max-w-full pb-2">
          Repo: {workspace.resolvedPatchRepoPath}
        </div>
      </div>

      {activeTab === 'risk' ? (
        <RiskPriorityTab
          workspace={workspace}
          canOperate={canOperate}
          syncing={syncing}
          onSyncFeeds={async () => {
            setSyncing(true);
            try {
              await onSyncFeeds();
            } finally {
              setSyncing(false);
            }
          }}
          onSelectUpdate={onSelectUpdate}
          onScheduleDeployment={onScheduleDeployment}
        />
      ) : activeTab === 'sequence' ? (
        <InstallSequenceTab
          workspace={workspace}
          canOperate={canOperate}
          onSelectUpdate={onSelectUpdate}
          onScheduleDeployment={onScheduleDeployment}
          onCollectRequiredPatches={onCollectRequiredPatches}
        />
      ) : activeTab === 'compliance' ? (
        <ComplianceView
          workspace={workspace}
          canManageExclusions={Boolean(canManageExclusions)}
          canRevokeExclusions={Boolean(canRevokeExclusions)}
          onSelectAsset={onSelectAsset || (() => {})}
          onSelectUpdate={onSelectUpdate}
          onOpenExclude={onOpenExclude || (() => {})}
          onRevokeExclusion={onRevokeExclusion || (async () => {})}
        />
      ) : activeTab === 'catalog' ? (
        <AdvisoryCatalogTab
          workspace={workspace}
          canOperate={canOperate}
          onSelectUpdate={onSelectUpdate}
          onSyncFeeds={onSyncFeeds}
          onOpenImport={() => setShowImport(true)}
        />
      ) : activeTab === 'installed' ? (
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
      ) : activeTab === 'sources' ? (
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
          onOpenUpdateSources={() => setActiveTab('sources')}
        />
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
