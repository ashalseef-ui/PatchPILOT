import type { DatabaseSync } from 'node:sqlite';
import type {
  Deployment,
  DeploymentExecutionSummary,
  DeploymentTarget,
  DeploymentTargetExecutionReport,
  PreInstallSafetyCheck,
  RebootOrchestrationSummary,
  RebootOrchestrationTargetResult,
  RollbackSummary,
  RollbackTargetResult,
} from '../../../../shared/types/index.ts';
import {
  type CollectionDiffRecord,
  fromBoolInt,
  fromNullableBoolInt,
  groupByKey,
  toBoolInt,
} from './types.ts';

export function loadDeployments(db: DatabaseSync, tenantId: string): Deployment[] {
  const rows = db
    .prepare('SELECT * FROM deployments WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;

  const execRows = db
    .prepare('SELECT * FROM deployment_execution_summaries WHERE tenant_id = ?')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  const execTargetRows = db
    .prepare('SELECT * FROM deployment_execution_targets WHERE tenant_id = ? ORDER BY seq ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;

  const rbRows = db
    .prepare('SELECT * FROM deployment_rollback_summaries WHERE tenant_id = ?')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  const rbTargetRows = db
    .prepare('SELECT * FROM deployment_rollback_targets WHERE tenant_id = ? ORDER BY seq ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;

  const rebRows = db
    .prepare('SELECT * FROM deployment_reboot_summaries WHERE tenant_id = ?')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  const rebTargetRows = db
    .prepare('SELECT * FROM deployment_reboot_targets WHERE tenant_id = ? ORDER BY seq ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;

  const execByDep = new Map(execRows.map((r) => [String(r.deployment_id), r]));
  const execTargetsByDep = groupByKey(execTargetRows, (r) => String(r.deployment_id));
  const rbByDep = new Map(rbRows.map((r) => [String(r.deployment_id), r]));
  const rbTargetsByDep = groupByKey(rbTargetRows, (r) => String(r.deployment_id));
  const rebByDep = new Map(rebRows.map((r) => [String(r.deployment_id), r]));
  const rebTargetsByDep = groupByKey(rebTargetRows, (r) => String(r.deployment_id));

  return rows.map((r) => {
    const id = String(r.id);
    const dep: Deployment = {
      id,
      name: String(r.name),
      updateId: String(r.update_id),
      maintenanceWindowId: (r.maintenance_window_id as string | null) ?? null,
      status: r.status as Deployment['status'],
      requestedByUserId: String(r.requested_by_user_id ?? ''),
      requestedByName: String(r.requested_by_name ?? ''),
      outsideWindowOverride: Boolean(r.outside_window_override),
      overrideReason: (r.override_reason as string | null) ?? null,
      requirePreBackup: Boolean(r.require_pre_backup),
      adapterMode: r.adapter_mode as Deployment['adapterMode'],
      createdAt: String(r.created_at),
      startedAt: (r.started_at as string | null) ?? null,
      completedAt: (r.completed_at as string | null) ?? null,
      failureCount: Number(r.failure_count ?? 0),
      successCount: Number(r.success_count ?? 0),
      pausedReason: (r.paused_reason as string | null) ?? null,
      rollbackPlan: String(r.rollback_plan ?? ''),
      validationSummary: String(r.validation_summary ?? ''),
    };
    if (r.unsaved_error !== null) dep.unsavedError = String(r.unsaved_error);
    if (r.unsaved_at !== null) dep.unsavedAt = String(r.unsaved_at);
    if (r.requires_credential_reentry !== null) {
      dep.requiresCredentialReentry = Boolean(r.requires_credential_reentry);
    }

    const ex = execByDep.get(id);
    if (ex) {
      const targets: DeploymentTargetExecutionReport[] = (execTargetsByDep.get(id) ?? []).map((t) => {
        let safetyCheck: PreInstallSafetyCheck | null = null;
        if (Boolean(t.has_safety_check)) {
          safetyCheck = {
            safe: Boolean(t.sc_safe),
            deferrable: Boolean(t.sc_deferrable),
            pendingShutdown: Boolean(t.sc_pending_shutdown),
            pendingReboot: Boolean(t.sc_pending_reboot),
            installerLockActive: Boolean(t.sc_installer_lock_active),
            lockDetails: (t.sc_lock_details as string | null) ?? null,
            diskOk: Boolean(t.sc_disk_ok),
            diskReason: (t.sc_disk_reason as string | null) ?? null,
            checkedAt: String(t.sc_checked_at ?? ''),
            reason: (t.sc_reason as string | null) ?? null,
          };
          if (t.sc_bitlocker_suspended !== null) {
            safetyCheck.bitlockerSuspended = Boolean(t.sc_bitlocker_suspended);
          }
          if (t.sc_bitlocker_status !== null) {
            safetyCheck.bitlockerStatus = String(t.sc_bitlocker_status);
          }
          if (t.sc_restore_point_status !== null) {
            safetyCheck.restorePointStatus =
              t.sc_restore_point_status as PreInstallSafetyCheck['restorePointStatus'];
          }
          if (t.sc_restore_point_detail !== null) {
            safetyCheck.restorePointDetail = String(t.sc_restore_point_detail);
          }
        }
        const report: DeploymentTargetExecutionReport = {
          assetId: String(t.asset_id),
          hostname: String(t.hostname),
          status: t.status as DeploymentTargetExecutionReport['status'],
          adapterUsed: String(t.adapter_used ?? ''),
          attemptsMade: Number(t.attempts_made ?? 0),
          retriedTransientError: Boolean(t.retried_transient_error),
          deferredRetryScheduledAt: (t.deferred_retry_scheduled_at as string | null) ?? null,
          deferredRetryAttempted: Boolean(t.deferred_retry_attempted),
          safetyCheck,
          verifiedInstalled: Boolean(t.verified_installed),
          durationMs: Number(t.duration_ms ?? 0),
          error: (t.error as string | null) ?? null,
          completedAt: (t.completed_at as string | null) ?? null,
        };
        if (t.login_attempts !== null) report.loginAttempts = Number(t.login_attempts);
        if (t.failure_type !== null) {
          report.failureType = t.failure_type as DeploymentTargetExecutionReport['failureType'];
        }
        if (t.skipped_excluded !== null) report.skippedExcluded = Boolean(t.skipped_excluded);
        return report;
      });
      const summary: DeploymentExecutionSummary = {
        jobId: String(ex.job_id),
        initiatedByUserId: String(ex.initiated_by_user_id ?? ''),
        initiatedByName: String(ex.initiated_by_name ?? ''),
        initiatedAt: String(ex.initiated_at),
        completedAt: (ex.completed_at as string | null) ?? null,
        timeoutPerDeviceMs: Number(ex.timeout_per_device_ms ?? 0),
        deferredRetryDelayMs: Number(ex.deferred_retry_delay_ms ?? 0),
        overallStatus: ex.overall_status as DeploymentExecutionSummary['overallStatus'],
        succeededCount: Number(ex.succeeded_count ?? 0),
        rebootRequiredCount: Number(ex.reboot_required_count ?? 0),
        deferredCount: Number(ex.deferred_count ?? 0),
        skippedCount: Number(ex.skipped_count ?? 0),
        failedCount: Number(ex.failed_count ?? 0),
        queuedCount: Number(ex.queued_count ?? 0),
        retriedCount: Number(ex.retried_count ?? 0),
        targets,
      };
      if (ex.unverified_count !== null) summary.unverifiedCount = Number(ex.unverified_count);
      if (ex.not_executed_count !== null) summary.notExecutedCount = Number(ex.not_executed_count);
      if (ex.skipped_excluded_count !== null) summary.skippedExcludedCount = Number(ex.skipped_excluded_count);
      if (ex.auth_failed_count !== null) summary.authFailedCount = Number(ex.auth_failed_count);
      if (ex.safety_failed_count !== null) summary.safetyFailedCount = Number(ex.safety_failed_count);
      if (ex.exec_failed_count !== null) summary.execFailedCount = Number(ex.exec_failed_count);
      if (ex.wake_timeout_count !== null) summary.wakeTimeoutCount = Number(ex.wake_timeout_count);
      if (ex.auto_rollback_triggered !== null) summary.autoRollbackTriggered = Boolean(ex.auto_rollback_triggered);
      if (ex.root_cause_summary !== null) summary.rootCauseSummary = String(ex.root_cause_summary);
      if (ex.requires_credential_reentry !== null) {
        summary.requiresCredentialReentry = Boolean(ex.requires_credential_reentry);
      }
      if (ex.unsaved_error !== null) summary.unsavedError = String(ex.unsaved_error);
      if (ex.unsaved_at !== null) summary.unsavedAt = String(ex.unsaved_at);
      dep.executionSummary = summary;
    }

    const rb = rbByDep.get(id);
    if (rb) {
      const rbTargets: RollbackTargetResult[] = (rbTargetsByDep.get(id) ?? []).map((t) => ({
        assetId: String(t.asset_id),
        hostname: String(t.hostname),
        status: t.status as RollbackTargetResult['status'],
        mode: t.mode as RollbackTargetResult['mode'],
        adapterUsed: String(t.adapter_used ?? ''),
        commandExecuted: (t.command_executed as string | null) ?? null,
        verifiedReverted: Boolean(t.verified_reverted),
        rebootRequired: Boolean(t.reboot_required),
        preBackupId: (t.pre_backup_id as string | null) ?? null,
        previousVersion: (t.previous_version as string | null) ?? null,
        error: (t.error as string | null) ?? null,
        completedAt: (t.completed_at as string | null) ?? null,
      }));
      dep.rollbackSummary = {
        jobId: String(rb.job_id),
        initiatedByUserId: String(rb.initiated_by_user_id ?? ''),
        initiatedByName: String(rb.initiated_by_name ?? ''),
        initiatedAt: String(rb.initiated_at),
        completedAt: (rb.completed_at as string | null) ?? null,
        reason: String(rb.reason ?? ''),
        mode: rb.mode as RollbackSummary['mode'],
        overallStatus: rb.overall_status as RollbackSummary['overallStatus'],
        revertedCount: Number(rb.reverted_count ?? 0),
        rebootRequiredCount: Number(rb.reboot_required_count ?? 0),
        queuedCount: Number(rb.queued_count ?? 0),
        cancelledCount: Number(rb.cancelled_count ?? 0),
        failedCount: Number(rb.failed_count ?? 0),
        skippedCount: Number(rb.skipped_count ?? 0),
        targets: rbTargets,
      };
    }

    const reb = rebByDep.get(id);
    if (reb) {
      const rebTargets: RebootOrchestrationTargetResult[] = (rebTargetsByDep.get(id) ?? []).map((t) => {
        const entry: RebootOrchestrationTargetResult = {
          assetId: String(t.asset_id),
          hostname: String(t.hostname),
          status: t.status as RebootOrchestrationTargetResult['status'],
          mode: t.mode as RebootOrchestrationTargetResult['mode'],
          rebootIssued: Boolean(t.reboot_issued),
          verifiedInstalled: Boolean(t.verified_installed),
          detail: (t.detail as string | null) ?? null,
          error: (t.error as string | null) ?? null,
          completedAt: (t.completed_at as string | null) ?? null,
        };
        if (t.wave !== null) entry.wave = Number(t.wave);
        return entry;
      });
      dep.rebootOrchestration = {
        jobId: String(reb.job_id),
        strategy: reb.strategy as RebootOrchestrationSummary['strategy'],
        batchSize: Number(reb.batch_size ?? 1),
        delaySeconds: Number(reb.delay_seconds ?? 0),
        initiatedByUserId: String(reb.initiated_by_user_id ?? ''),
        initiatedByName: String(reb.initiated_by_name ?? ''),
        initiatedAt: String(reb.initiated_at),
        completedAt: (reb.completed_at as string | null) ?? null,
        overallStatus: reb.overall_status as RebootOrchestrationSummary['overallStatus'],
        rebootedAndVerifiedCount: Number(reb.rebooted_and_verified_count ?? 0),
        triggeredCount: Number(reb.triggered_count ?? 0),
        suppressedCount: Number(reb.suppressed_count ?? 0),
        failedCount: Number(reb.failed_count ?? 0),
        targets: rebTargets,
      };
    }

    return dep;
  });
}

export function upsertDeployments(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const insDep = db.prepare(
    `INSERT OR REPLACE INTO deployments (
      tenant_id, id, name, update_id, maintenance_window_id, status, requested_by_user_id, requested_by_name,
      outside_window_override, override_reason, require_pre_backup, adapter_mode, created_at, started_at,
      completed_at, failure_count, success_count, paused_reason, rollback_plan, validation_summary,
      unsaved_error, unsaved_at, requires_credential_reentry, sort_order
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insExec = db.prepare(
    `INSERT INTO deployment_execution_summaries (
      tenant_id, deployment_id, job_id, initiated_by_user_id, initiated_by_name, initiated_at, completed_at,
      timeout_per_device_ms, deferred_retry_delay_ms, overall_status, succeeded_count, reboot_required_count,
      unverified_count, not_executed_count, deferred_count, skipped_count, skipped_excluded_count, failed_count,
      auth_failed_count, safety_failed_count, exec_failed_count, wake_timeout_count, queued_count, retried_count,
      auto_rollback_triggered, root_cause_summary, requires_credential_reentry, unsaved_error, unsaved_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insExecTarget = db.prepare(
    `INSERT INTO deployment_execution_targets (
      tenant_id, deployment_id, seq, asset_id, hostname, status, adapter_used, attempts_made, login_attempts,
      failure_type, skipped_excluded, retried_transient_error, deferred_retry_scheduled_at, deferred_retry_attempted,
      verified_installed, duration_ms, error, completed_at, has_safety_check, sc_safe, sc_deferrable,
      sc_pending_shutdown, sc_pending_reboot, sc_installer_lock_active, sc_lock_details, sc_disk_ok, sc_disk_reason,
      sc_bitlocker_suspended, sc_bitlocker_status, sc_restore_point_status, sc_restore_point_detail, sc_checked_at, sc_reason
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insRb = db.prepare(
    `INSERT INTO deployment_rollback_summaries (
      tenant_id, deployment_id, job_id, initiated_by_user_id, initiated_by_name, initiated_at, completed_at,
      reason, mode, overall_status, reverted_count, reboot_required_count, queued_count, cancelled_count,
      failed_count, skipped_count
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insRbTarget = db.prepare(
    `INSERT INTO deployment_rollback_targets (
      tenant_id, deployment_id, seq, asset_id, hostname, status, mode, adapter_used, command_executed,
      verified_reverted, reboot_required, pre_backup_id, previous_version, error, completed_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insReb = db.prepare(
    `INSERT INTO deployment_reboot_summaries (
      tenant_id, deployment_id, job_id, strategy, batch_size, delay_seconds, initiated_by_user_id, initiated_by_name,
      initiated_at, completed_at, overall_status, rebooted_and_verified_count, triggered_count, suppressed_count, failed_count
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insRebTarget = db.prepare(
    `INSERT INTO deployment_reboot_targets (
      tenant_id, deployment_id, seq, asset_id, hostname, wave, status, mode, reboot_issued,
      verified_installed, detail, error, completed_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );

  for (const rec of records) {
    const d = rec.item as Deployment;
    const depId = d.id || rec.id;
    insDep.run(
      tenantId,
      depId,
      d.name,
      d.updateId,
      d.maintenanceWindowId ?? null,
      d.status,
      d.requestedByUserId ?? '',
      d.requestedByName ?? '',
      d.outsideWindowOverride ? 1 : 0,
      d.overrideReason ?? null,
      d.requirePreBackup ? 1 : 0,
      d.adapterMode ?? 'Direct Network Probe',
      d.createdAt,
      d.startedAt ?? null,
      d.completedAt ?? null,
      d.failureCount ?? 0,
      d.successCount ?? 0,
      d.pausedReason ?? null,
      d.rollbackPlan ?? '',
      d.validationSummary ?? '',
      d.unsavedError ?? null,
      d.unsavedAt ?? null,
      toBoolInt(d.requiresCredentialReentry),
      rec.sortOrder
    );

    if (d.executionSummary) {
      const s = d.executionSummary;
      insExec.run(
        tenantId,
        depId,
        s.jobId,
        s.initiatedByUserId ?? '',
        s.initiatedByName ?? '',
        s.initiatedAt,
        s.completedAt ?? null,
        s.timeoutPerDeviceMs ?? 0,
        s.deferredRetryDelayMs ?? 0,
        s.overallStatus,
        s.succeededCount ?? 0,
        s.rebootRequiredCount ?? 0,
        s.unverifiedCount ?? null,
        s.notExecutedCount ?? null,
        s.deferredCount ?? 0,
        s.skippedCount ?? 0,
        s.skippedExcludedCount ?? null,
        s.failedCount ?? 0,
        s.authFailedCount ?? null,
        s.safetyFailedCount ?? null,
        s.execFailedCount ?? null,
        s.wakeTimeoutCount ?? null,
        s.queuedCount ?? 0,
        s.retriedCount ?? 0,
        toBoolInt(s.autoRollbackTriggered),
        s.rootCauseSummary ?? null,
        toBoolInt(s.requiresCredentialReentry),
        s.unsavedError ?? null,
        s.unsavedAt ?? null
      );
      for (let seq = 0; seq < (s.targets || []).length; seq++) {
        const t = s.targets[seq];
        const sc = t.safetyCheck;
        insExecTarget.run(
          tenantId,
          depId,
          seq,
          t.assetId,
          t.hostname,
          t.status,
          t.adapterUsed ?? '',
          t.attemptsMade ?? 0,
          t.loginAttempts ?? null,
          t.failureType ?? null,
          toBoolInt(t.skippedExcluded),
          t.retriedTransientError ? 1 : 0,
          t.deferredRetryScheduledAt ?? null,
          t.deferredRetryAttempted ? 1 : 0,
          t.verifiedInstalled ? 1 : 0,
          t.durationMs ?? 0,
          t.error ?? null,
          t.completedAt ?? null,
          sc ? 1 : 0,
          sc ? (sc.safe ? 1 : 0) : null,
          sc ? (sc.deferrable ? 1 : 0) : null,
          sc ? (sc.pendingShutdown ? 1 : 0) : null,
          sc ? (sc.pendingReboot ? 1 : 0) : null,
          sc ? (sc.installerLockActive ? 1 : 0) : null,
          sc?.lockDetails ?? null,
          sc ? (sc.diskOk ? 1 : 0) : null,
          sc?.diskReason ?? null,
          sc ? toBoolInt(sc.bitlockerSuspended) : null,
          sc?.bitlockerStatus ?? null,
          sc?.restorePointStatus ?? null,
          sc?.restorePointDetail ?? null,
          sc?.checkedAt ?? null,
          sc?.reason ?? null
        );
      }
    }

    if (d.rollbackSummary) {
      const rb = d.rollbackSummary;
      insRb.run(
        tenantId,
        depId,
        rb.jobId,
        rb.initiatedByUserId ?? '',
        rb.initiatedByName ?? '',
        rb.initiatedAt,
        rb.completedAt ?? null,
        rb.reason ?? '',
        rb.mode,
        rb.overallStatus,
        rb.revertedCount ?? 0,
        rb.rebootRequiredCount ?? 0,
        rb.queuedCount ?? 0,
        rb.cancelledCount ?? 0,
        rb.failedCount ?? 0,
        rb.skippedCount ?? 0
      );
      for (let seq = 0; seq < (rb.targets || []).length; seq++) {
        const t = rb.targets[seq];
        insRbTarget.run(
          tenantId,
          depId,
          seq,
          t.assetId,
          t.hostname,
          t.status,
          t.mode,
          t.adapterUsed ?? '',
          t.commandExecuted ?? null,
          t.verifiedReverted ? 1 : 0,
          t.rebootRequired ? 1 : 0,
          t.preBackupId ?? null,
          t.previousVersion ?? null,
          t.error ?? null,
          t.completedAt ?? null
        );
      }
    }

    if (d.rebootOrchestration) {
      const reb = d.rebootOrchestration;
      insReb.run(
        tenantId,
        depId,
        reb.jobId,
        reb.strategy,
        reb.batchSize ?? 1,
        reb.delaySeconds ?? 0,
        reb.initiatedByUserId ?? '',
        reb.initiatedByName ?? '',
        reb.initiatedAt,
        reb.completedAt ?? null,
        reb.overallStatus,
        reb.rebootedAndVerifiedCount ?? 0,
        reb.triggeredCount ?? 0,
        reb.suppressedCount ?? 0,
        reb.failedCount ?? 0
      );
      for (let seq = 0; seq < (reb.targets || []).length; seq++) {
        const t = reb.targets[seq];
        insRebTarget.run(
          tenantId,
          depId,
          seq,
          t.assetId,
          t.hostname,
          t.wave ?? null,
          t.status,
          t.mode,
          t.rebootIssued ? 1 : 0,
          t.verifiedInstalled ? 1 : 0,
          t.detail ?? null,
          t.error ?? null,
          t.completedAt ?? null
        );
      }
    }
  }
}

export function loadDeploymentTargets(db: DatabaseSync, tenantId: string): DeploymentTarget[] {
  const rows = db
    .prepare('SELECT * FROM deployment_targets WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;

  return rows.map((r) => {
    const t: DeploymentTarget = {
      id: String(r.id),
      deploymentId: String(r.deployment_id),
      assetId: String(r.asset_id),
      status: r.status as DeploymentTarget['status'],
      progressPercent: Number(r.progress_percent ?? 0),
      preBackupId: (r.pre_backup_id as string | null) ?? null,
      attempts: Number(r.attempts ?? 0),
      lastError: (r.last_error as string | null) ?? null,
      verifiedByScanAt: (r.verified_by_scan_at as string | null) ?? null,
    };
    if (r.login_attempts !== null) t.loginAttempts = Number(r.login_attempts);
    if (r.failure_type !== null) t.failureType = r.failure_type as DeploymentTarget['failureType'];
    const skipped = fromBoolInt(r.skipped_excluded as number | null);
    if (skipped !== undefined) t.skippedExcluded = skipped;
    if (r.wol_attempted_at !== null) t.wolAttemptedAt = String(r.wol_attempted_at);
    if (r.wol_deadline_at !== null) t.wolDeadlineAt = String(r.wol_deadline_at);
    return t;
  });
}

export function upsertDeploymentTargets(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const stmt = db.prepare(
    `INSERT OR REPLACE INTO deployment_targets (
      tenant_id, id, deployment_id, asset_id, status, progress_percent, pre_backup_id, attempts,
      login_attempts, failure_type, skipped_excluded, wol_attempted_at, wol_deadline_at,
      last_error, verified_by_scan_at, sort_order
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const rec of records) {
    const t = rec.item as DeploymentTarget;
    stmt.run(
      tenantId,
      t.id || rec.id,
      t.deploymentId,
      t.assetId,
      t.status,
      t.progressPercent ?? 0,
      t.preBackupId ?? null,
      t.attempts ?? 0,
      t.loginAttempts ?? null,
      t.failureType ?? null,
      toBoolInt(t.skippedExcluded),
      t.wolAttemptedAt ?? null,
      t.wolDeadlineAt ?? null,
      t.lastError ?? null,
      t.verifiedByScanAt ?? null,
      rec.sortOrder
    );
  }
}

void fromNullableBoolInt;
