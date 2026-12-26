import { lazy, Suspense, useEffect, useMemo, useState } from 'react';
import { buildInstallSequencePlan } from '../../../shared/installSequence.ts';
import { rankVulnerabilitiesByRisk } from '../../../shared/risk.ts';
import type { Asset, UpdateItem } from '../../../shared/types/index.ts';
import {
  aggregateInstalledPatchesAndUpdates,
  type FleetInstalledPatchGroup,
  type UninstallBatchOutcome,
} from '../../../shared/uninstall.ts';
import { UPDATE_SOURCE_ENTRIES } from '../../../shared/update-sources/index.ts';
import type { WorkspacePayload } from '../../api.ts';
import { RiskPriorityTab } from './RiskPriorityTab.tsx';
import { SectionTabs } from '../ui/SectionTabs.tsx';

const ComplianceView = lazy(() =>
  import('./ComplianceView.tsx').then((m) => ({ default: m.ComplianceView }))
);
const InstalledPatchesTab = lazy(() =>
  import('../assets/InstalledPatchesTab.tsx').then((m) => ({ default: m.InstalledPatchesTab }))
);
const InstallSequenceTab = lazy(() =>
  import('./InstallSequenceTab.tsx').then((m) => ({ default: m.InstallSequenceTab }))
);
const AdvisoryCatalogTab = lazy(() =>
  import('./AdvisoryCatalogTab.tsx').then((m) => ({ default: m.AdvisoryCatalogTab }))
);
const ImportUpdateModal = lazy(() =>
  import('./ImportUpdateModal.tsx').then((m) => ({ default: m.ImportUpdateModal }))
);
const PatchStorageTab = lazy(() =>
  import('./PatchStorageTab.tsx').then((m) => ({ default: m.PatchStorageTab }))
);
const StagePatchModal = lazy(() =>
  import('./StagePatchModal.tsx').then((m) => ({ default: m.StagePatchModal }))
);
const UpdateSourcesTab = lazy(() =>
  import('./UpdateSourcesTab.tsx').then((m) => ({ default: m.UpdateSourcesTab }))
);

function TabFallback() {
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-6 text-xs text-slate-500">
      Loading section…
    </div>
  );
}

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
  onApproveExclusion,
  onRejectExclusion,
  onScheduleDeployment,
  onSyncFeeds,
  onImportUpdate,
  onSavePatchRepoConfig,
  onScanPatchRepo,
  onCollectRequiredPatches,
  onStagePatchFile,
  onCollectPatchFromUrl,
  onDeleteStagedPatch,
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
  onApproveExclusion?: (exclusionId: string) => Promise<void>;
  onRejectExclusion?: (exclusionId: string) => Promise<void>;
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
    requireAuthenticodeSignature?: boolean;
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
  }) => Promise<boolean | void>;
  onDeleteStagedPatch: (id: string) => Promise<void>;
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

  const rankedRisk = useMemo(
    () =>
      rankVulnerabilitiesByRisk({
        assets: workspace.assets,
        updates: workspace.updates,
        assetUpdates: workspace.assetUpdates,
        stagedPatches: workspace.stagedPatches,
        staleHours: workspace.settings.staleAssetHours || 72,
        riskSlaDays: workspace.settings.riskSlaDays,
      }),
    [
      workspace.assets,
      workspace.updates,
      workspace.assetUpdates,
      workspace.stagedPatches,
      workspace.settings.staleAssetHours,
      workspace.settings.riskSlaDays,
    ]
  );

  const riskBadgeCount = useMemo(
    () =>
      rankedRisk.summary.exposedUpdatesCount > 0
        ? rankedRisk.summary.exposedUpdatesCount
        : workspace.updates.filter((u) => u.knownExploited).length,
    [rankedRisk.summary.exposedUpdatesCount, workspace.updates]
  );

  const sequenceBadgeCount = useMemo(() => {
    if (primaryTab !== 'priority') return undefined;
    return buildInstallSequencePlan({
      assets: workspace.assets,
      updates: workspace.updates,
      assetUpdates: workspace.assetUpdates,
      stagedPatches: workspace.stagedPatches,
      staleHours: workspace.settings.staleAssetHours || 72,
    }).summary.selectedStepCount;
  }, [
    primaryTab,
    workspace.assets,
    workspace.updates,
    workspace.assetUpdates,
    workspace.stagedPatches,
    workspace.settings.staleAssetHours,
  ]);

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
            <Suspense fallback={<TabFallback />}>
              <InstallSequenceTab
                workspace={workspace}
                canOperate={canOperate}
                onSelectUpdate={onSelectUpdate}
                onScheduleDeployment={onScheduleDeployment}
                onCollectRequiredPatches={onCollectRequiredPatches}
              />
            </Suspense>
          ) : (
            <RiskPriorityTab
              workspace={workspace}
              canOperate={canOperate}
              syncing={syncing}
              precomputedRisk={rankedRisk}
              onSyncFeeds={async () => {
                setSyncing(true);
                try {
                  await onSyncFeeds();
                } finally {
                  setSyncing(false);
                }
              }}
              onCollectRequiredPatches={onCollectRequiredPatches}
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

          <Suspense fallback={<TabFallback />}>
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
                onApproveExclusion={onApproveExclusion}
                onRejectExclusion={onRejectExclusion}
              />
            )}
          </Suspense>
        </div>
      )}

      {primaryTab === 'installed' && (
        <Suspense fallback={<TabFallback />}>
          <InstalledPatchesTab
            workspace={workspace}
            canOperate={canOperate}
            onSelectUpdate={onSelectUpdate}
            onBulkUninstallPatches={onUninstallPatches}
            onRollbackDeployment={onRollbackDeployment}
          />
        </Suspense>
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

          <Suspense fallback={<TabFallback />}>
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
                onOpenUpdateSources={() => setActiveSubView('sources')}
              />
            )}
          </Suspense>
        </div>
      )}

      {showStageModal && (
        <Suspense fallback={null}>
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
        </Suspense>
      )}

      {showImport && (
        <Suspense fallback={null}>
          <ImportUpdateModal
            open={showImport}
            onClose={() => setShowImport(false)}
            onImportUpdate={onImportUpdate}
          />
        </Suspense>
      )}
    </div>
  );
}
