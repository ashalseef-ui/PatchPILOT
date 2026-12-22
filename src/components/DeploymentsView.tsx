import { useEffect, useState } from 'react';
import type { Deployment, PromotionGateReport } from '../../shared/types.ts';
import type { WorkspacePayload } from '../api.ts';
import { api } from '../api.ts';
import { DeploymentsJobsTable } from './deployments/DeploymentsJobsTable.tsx';
import { PromotionGatePanel } from './deployments/PromotionGatePanel.tsx';
import { ScheduleDeploymentModal } from './deployments/ScheduleDeploymentModal.tsx';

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
    ringId: string;
    rollbackPlan?: string;
  }) => Promise<void>;
  onCollectRequiredPatches?: (updateIds?: string[], categoryLabel?: string) => Promise<void>;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}) {
  const [promoUpdateId, setPromoUpdateId] = useState(
    preselectedUpdateId || workspace.updates[0]?.id || ''
  );
  const [fromRingId, setFromRingId] = useState('ring-pilot');
  const [toRingId, setToRingId] = useState('ring-broad');
  const [gateReport, setGateReport] = useState<PromotionGateReport | null>(null);

  const [showSchedule, setShowSchedule] = useState(Boolean(preselectedUpdateId));
  const [schedUpdateId, setSchedUpdateId] = useState(
    preselectedUpdateId || workspace.updates[0]?.id || ''
  );
  const [schedRingId, setSchedRingId] = useState('ring-pilot');
  const [rollbackPlan, setRollbackPlan] = useState('');
  const [depStatusFilter, setDepStatusFilter] = useState('ALL');
  const [busy, setBusy] = useState(false);

  const filteredDeployments = workspace.deployments.filter(
    (d) => depStatusFilter === 'ALL' || d.status === depStatusFilter
  );

  useEffect(() => {
    if (preselectedUpdateId) {
      setSchedUpdateId(preselectedUpdateId);
      setPromoUpdateId(preselectedUpdateId);
      setShowSchedule(true);
    }
  }, [preselectedUpdateId]);

  useEffect(() => {
    if (!promoUpdateId && workspace.updates[0]?.id) setPromoUpdateId(workspace.updates[0].id);
    if (!schedUpdateId && workspace.updates[0]?.id) setSchedUpdateId(workspace.updates[0].id);
  }, [workspace.updates, promoUpdateId, schedUpdateId]);

  useEffect(() => {
    if (!promoUpdateId) {
      setGateReport(null);
      return;
    }
    let active = true;
    api
      .checkPromotionGate(promoUpdateId, fromRingId, toRingId)
      .then((res) => {
        if (active) setGateReport(res);
      })
      .catch(() => {
        if (active) setGateReport(null);
      });
    return () => {
      active = false;
    };
  }, [
    promoUpdateId,
    fromRingId,
    toRingId,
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
        kind === 'missing-gate' ? 'verified pre-change configuration backup(s)' : 'verified configuration backup(s)';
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

  return (
    <div className="space-y-3">
      <PromotionGatePanel
        workspace={workspace}
        canOperate={canOperate}
        busy={busy}
        promoUpdateId={promoUpdateId}
        fromRingId={fromRingId}
        toRingId={toRingId}
        gateReport={gateReport}
        onPromoUpdateChange={setPromoUpdateId}
        onFromRingChange={setFromRingId}
        onToRingChange={setToRingId}
        onOpenSchedule={(ringId, updateId) => {
          if (updateId) setSchedUpdateId(updateId);
          if (ringId) setSchedRingId(ringId);
          setShowSchedule(true);
        }}
        onCaptureBackups={handleCaptureBackups}
      />

      <DeploymentsJobsTable
        deployments={filteredDeployments}
        totalCount={workspace.deployments.length}
        updates={workspace.updates}
        rings={workspace.rings}
        statusFilter={depStatusFilter}
        canOperate={canOperate}
        onStatusFilterChange={setDepStatusFilter}
        onSelectDeployment={onSelectDeployment}
        onRetryFailed={onRetryFailedDeployment}
        onOpenSchedule={() => setShowSchedule(true)}
      />

      {showSchedule && (
        <ScheduleDeploymentModal
          workspace={workspace}
          busy={busy}
          schedUpdateId={schedUpdateId}
          schedRingId={schedRingId}
          rollbackPlan={rollbackPlan}
          onUpdateChange={setSchedUpdateId}
          onRingChange={setSchedRingId}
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
                ringId: schedRingId,
                rollbackPlan: rollbackPlan || undefined,
              });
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
