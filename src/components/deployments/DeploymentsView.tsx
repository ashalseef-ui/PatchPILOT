import { useEffect, useState } from 'react';
import type { Deployment, DeploymentReadinessReport } from '../../../shared/types/index.ts';
import type { WorkspacePayload } from '../../api.ts';
import { api } from '../../api.ts';
import { DeploymentsJobsTable } from './DeploymentsJobsTable.tsx';
import { DeploymentReadinessPanel } from './DeploymentReadinessPanel.tsx';
import { ScheduleDeploymentModal } from './ScheduleDeploymentModal.tsx';

export function DeploymentsView({
  workspace,
  canOperate,
  preselectedUpdateId,
  onSelectDeployment,
  onRetryFailedDeployment,
  onCreateDeployment,
  onCollectRequiredPatches,
  onRefresh,
  onNotify,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  preselectedUpdateId?: string | null;
  onSelectDeployment: (dep: Deployment) => void;
  onRetryFailedDeployment?: (dep: Deployment) => void;
  onCreateDeployment: (payload: {
    name?: string;
    updateId: string;
    targetAssetIds?: string[];
    rollbackPlan?: string;
  }) => Promise<void>;
  onCollectRequiredPatches?: (updateIds?: string[], categoryLabel?: string) => Promise<void>;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}) {
  const [checkUpdateId, setCheckUpdateId] = useState(
    preselectedUpdateId || workspace.updates[0]?.id || ''
  );
  const [readinessReport, setReadinessReport] = useState<DeploymentReadinessReport | null>(null);

  const [showSchedule, setShowSchedule] = useState(Boolean(preselectedUpdateId));
  const [schedUpdateId, setSchedUpdateId] = useState(
    preselectedUpdateId || workspace.updates[0]?.id || ''
  );
  const [selectedAssetIds, setSelectedAssetIds] = useState<string[]>([]);
  const [rollbackPlan, setRollbackPlan] = useState('');
  const [depStatusFilter, setDepStatusFilter] = useState('ALL');
  const [busy, setBusy] = useState(false);

  const filteredDeployments = workspace.deployments.filter(
    (d) => depStatusFilter === 'ALL' || d.status === depStatusFilter
  );

  useEffect(() => {
    if (preselectedUpdateId) {
      setSchedUpdateId(preselectedUpdateId);
      setCheckUpdateId(preselectedUpdateId);
      setSelectedAssetIds([]);
      setShowSchedule(true);
    }
  }, [preselectedUpdateId]);

  useEffect(() => {
    if (!checkUpdateId && workspace.updates[0]?.id) setCheckUpdateId(workspace.updates[0].id);
    if (!schedUpdateId && workspace.updates[0]?.id) {
      setSchedUpdateId(workspace.updates[0].id);
    }
  }, [workspace.updates, checkUpdateId, schedUpdateId]);

  useEffect(() => {
    if (!checkUpdateId) {
      setReadinessReport(null);
      return;
    }
    let active = true;
    api
      .checkDeploymentReadiness(checkUpdateId)
      .then((res) => {
        if (active) setReadinessReport(res);
      })
      .catch(() => {
        if (active) setReadinessReport(null);
      });
    return () => {
      active = false;
    };
  }, [
    checkUpdateId,
    workspace.assets,
    workspace.configurationBackups,
    workspace.assetUpdates,
    workspace.deployments,
    workspace.stagedPatches,
  ]);

  const handleCaptureBackups = async (assetIds: string[], kind: 'missing-gate' | 'network') => {
    setBusy(true);
    try {
      const res = await api.captureBackups(assetIds);
      await onRefresh();
      const label =
        kind === 'missing-gate'
          ? 'verified pre-change configuration backup(s)'
          : 'verified configuration backup(s)';
      onNotify(
        res.errors.length > 0
          ? `Captured ${res.created.length} backup(s); ${res.errors.length} failed (${res.errors[0]}).`
          : `Captured ${res.created.length} ${label}.`,
        res.created.length === 0 && res.errors.length > 0
      );
    } catch (err) {
      onNotify(
        err instanceof Error
          ? err.message
          : kind === 'missing-gate'
            ? 'Backup failed'
            : 'Backup capture failed',
        true
      );
    } finally {
      setBusy(false);
    }
  };

  const handleRetrySave = async (dep: Deployment) => {
    setBusy(true);
    try {
      await api.retrySaveDeployment(dep.id);
      await onRefresh();
      onNotify(`Saved deployment result for "${dep.name}" without re-running device changes.`);
    } catch (err) {
      onNotify(
        err instanceof Error ? err.message : 'Retry save failed — result remains held as Unsaved.',
        true
      );
    } finally {
      setBusy(false);
    }
  };

  const unsavedDeployments = workspace.deployments.filter((d) => d.status === 'Unsaved');

  return (
    <div className="space-y-3">
      {unsavedDeployments.length > 0 && (
        <div role="alert" className="rounded-lg border border-red-300 bg-red-50 px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-red-950">
          <span>
            <strong>{unsavedDeployments.length} deployment result{unsavedDeployments.length === 1 ? ' is' : 's are'} Unsaved.</strong>{' '}
            Device changes completed, but saving failed. Click <strong>Retry Save</strong> to persist the record without re-running changes on endpoints.
          </span>
          {canOperate && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleRetrySave(unsavedDeployments[0])}
              className="px-3 py-1 rounded bg-red-700 text-white font-medium hover:bg-red-800 disabled:opacity-50 whitespace-nowrap"
            >
              Retry Save
            </button>
          )}
        </div>
      )}

      <DeploymentReadinessPanel
        workspace={workspace}
        canOperate={canOperate}
        busy={busy}
        checkUpdateId={checkUpdateId}
        readinessReport={readinessReport}
        onCheckUpdateChange={setCheckUpdateId}
        onOpenSchedule={(updateId) => {
          if (updateId) setSchedUpdateId(updateId);
          setSelectedAssetIds([]);
          setShowSchedule(true);
        }}
        onCaptureBackups={handleCaptureBackups}
      />

      <DeploymentsJobsTable
        deployments={filteredDeployments}
        totalCount={workspace.deployments.length}
        updates={workspace.updates}
        statusFilter={depStatusFilter}
        canOperate={canOperate}
        onStatusFilterChange={setDepStatusFilter}
        onSelectDeployment={onSelectDeployment}
        onRetryFailed={onRetryFailedDeployment}
        onRetrySave={handleRetrySave}
        onOpenSchedule={() => {
          setSelectedAssetIds([]);
          setShowSchedule(true);
        }}
      />

      {showSchedule && (
        <ScheduleDeploymentModal
          workspace={workspace}
          busy={busy}
          schedUpdateId={schedUpdateId}
          selectedAssetIds={selectedAssetIds}
          rollbackPlan={rollbackPlan}
          onUpdateChange={(nextUpdateId) => {
            setSchedUpdateId(nextUpdateId);
            setSelectedAssetIds([]);
          }}
          onSelectedAssetIdsChange={setSelectedAssetIds}
          onRollbackPlanChange={setRollbackPlan}
          onDownloadUpdate={
            onCollectRequiredPatches
              ? async (updateId) => {
                  await onCollectRequiredPatches([updateId]);
                }
              : undefined
          }
          onClose={() => setShowSchedule(false)}
          onSubmit={async () => {
            setBusy(true);
            try {
              await onCreateDeployment({
                updateId: schedUpdateId,
                targetAssetIds: selectedAssetIds.length > 0 ? selectedAssetIds : undefined,
                rollbackPlan: rollbackPlan || undefined,
              });
              setSelectedAssetIds([]);
              setShowSchedule(false);
            } finally {
              setBusy(false);
            }
          }}
        />
      )}
    </div>
  );
}
