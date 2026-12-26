import type { DatabaseSync } from 'node:sqlite';
import type {
  ApprovalDecision,
  ApprovalRequest,
  AutoGroupRule,
  ComplianceTrendPoint,
  ConfigurationBackup,
  Exclusion,
  MaintenanceWindow,
  QuarantinedPatchFile,
  SavedFilter,
  StagedPatchFile,
} from '../../../../shared/types/index.ts';
import type { CustomUpdateSource } from '../../../../shared/update-sources/index.ts';
import { type CollectionDiffRecord, groupByKey, toBoolInt } from './types.ts';

export function loadStagedPatches(db: DatabaseSync, tenantId: string): StagedPatchFile[] {
  const rows = db
    .prepare('SELECT * FROM staged_patches WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;

  return rows.map((r) => {
    const p: StagedPatchFile = {
      id: String(r.id),
      updateId: (r.update_id as string | null) ?? null,
      externalId: String(r.external_id ?? ''),
      filename: String(r.filename),
      sizeBytes: Number(r.size_bytes ?? 0),
      sha256: String(r.sha256 ?? ''),
      sourceType: r.source_type as StagedPatchFile['sourceType'],
      stagedAt: String(r.staged_at),
      verified: Boolean(r.verified),
    };
    if (r.relative_path !== null) p.relativePath = String(r.relative_path);
    if (r.folder_name !== null) p.folderName = String(r.folder_name);
    if (r.source_url !== null) p.sourceUrl = String(r.source_url);
    if (r.source_update_id !== null) p.sourceUpdateId = String(r.source_update_id);
    if (r.revision_number !== null) p.revisionNumber = Number(r.revision_number);
    return p;
  });
}

export function upsertStagedPatches(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const stmt = db.prepare(
    `INSERT OR REPLACE INTO staged_patches (
      tenant_id, id, update_id, external_id, filename, relative_path, folder_name, size_bytes,
      sha256, source_type, source_url, source_update_id, revision_number, staged_at, verified, sort_order
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const rec of records) {
    const p = rec.item as StagedPatchFile;
    stmt.run(
      tenantId,
      p.id || rec.id,
      p.updateId ?? null,
      p.externalId ?? '',
      p.filename,
      p.relativePath ?? null,
      p.folderName ?? null,
      p.sizeBytes ?? 0,
      p.sha256 ?? '',
      p.sourceType ?? 'Manual Local File',
      p.sourceUrl ?? null,
      p.sourceUpdateId ?? null,
      p.revisionNumber ?? null,
      p.stagedAt,
      p.verified ? 1 : 0,
      rec.sortOrder
    );
  }
}

export function loadQuarantinedPatches(db: DatabaseSync, tenantId: string): QuarantinedPatchFile[] {
  const rows = db
    .prepare('SELECT * FROM quarantined_patches WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;

  return rows.map((r) => {
    const q: QuarantinedPatchFile = {
      id: String(r.id),
      updateId: (r.update_id as string | null) ?? null,
      externalId: String(r.external_id ?? ''),
      filename: String(r.filename),
      quarantinePath: String(r.quarantine_path),
      reason: String(r.reason ?? ''),
      attempts: Number(r.attempts ?? 0),
      maxAttempts: Number(r.max_attempts ?? 3),
      quarantinedAt: String(r.quarantined_at),
      terminalFailure: Boolean(r.terminal_failure),
    };
    if (r.expected_sha256 !== null) q.expectedSha256 = String(r.expected_sha256);
    if (r.actual_sha256 !== null) q.actualSha256 = String(r.actual_sha256);
    return q;
  });
}

export function upsertQuarantinedPatches(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const stmt = db.prepare(
    `INSERT OR REPLACE INTO quarantined_patches (
      tenant_id, id, update_id, external_id, filename, quarantine_path, expected_sha256,
      actual_sha256, reason, attempts, max_attempts, quarantined_at, terminal_failure, sort_order
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const rec of records) {
    const q = rec.item as QuarantinedPatchFile;
    stmt.run(
      tenantId,
      q.id || rec.id,
      q.updateId ?? null,
      q.externalId ?? '',
      q.filename,
      q.quarantinePath,
      q.expectedSha256 ?? null,
      q.actualSha256 ?? null,
      q.reason ?? '',
      q.attempts ?? 0,
      q.maxAttempts ?? 3,
      q.quarantinedAt,
      q.terminalFailure ? 1 : 0,
      rec.sortOrder
    );
  }
}

export function loadCustomSources(db: DatabaseSync, tenantId: string): CustomUpdateSource[] {
  const rows = db
    .prepare('SELECT * FROM custom_update_sources WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;

  return rows.map((r) => {
    const s: CustomUpdateSource = {
      id: String(r.id),
      category: r.category as CustomUpdateSource['category'],
      label: String(r.label),
      hostPattern: String(r.host_pattern),
      description: String(r.description ?? ''),
      protocol: r.protocol as CustomUpdateSource['protocol'],
      allowBinaryDownload: Boolean(r.allow_binary_download),
      enabled: Boolean(r.enabled),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
    if (r.url !== null) s.url = String(r.url);
    return s;
  });
}

export function upsertCustomSources(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const stmt = db.prepare(
    `INSERT OR REPLACE INTO custom_update_sources (
      tenant_id, id, category, label, host_pattern, url, description,
      protocol, allow_binary_download, enabled, created_at, updated_at, sort_order
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const rec of records) {
    const s = rec.item as CustomUpdateSource;
    stmt.run(
      tenantId,
      s.id || rec.id,
      s.category,
      s.label,
      s.hostPattern,
      s.url ?? null,
      s.description ?? '',
      s.protocol ?? 'HTTPS',
      s.allowBinaryDownload ? 1 : 0,
      s.enabled ? 1 : 0,
      s.createdAt,
      s.updatedAt,
      rec.sortOrder
    );
  }
}

export function loadMaintenanceWindows(db: DatabaseSync, tenantId: string): MaintenanceWindow[] {
  const rows = db
    .prepare('SELECT * FROM maintenance_windows WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  const listRows = db
    .prepare('SELECT window_id, list_kind, value FROM maintenance_window_lists WHERE tenant_id = ? ORDER BY seq ASC')
    .all(tenantId) as Array<{ window_id: string; list_kind: string; value: string }>;
  const listsByKey = groupByKey(listRows, (r) => `${r.window_id}|${r.list_kind}`);

  return rows.map((r) => {
    const id = String(r.id);
    return {
      id,
      name: String(r.name),
      assetGroup: String(r.asset_group ?? ''),
      recurrence: r.recurrence as MaintenanceWindow['recurrence'],
      dayOfWeek: String(r.day_of_week ?? 'Sunday'),
      startTime: String(r.start_time ?? '00:00'),
      endTime: String(r.end_time ?? '04:00'),
      nextRunAt: String(r.next_run_at ?? ''),
      timezone: String(r.timezone ?? 'UTC'),
      blackoutDates: (listsByKey.get(`${id}|blackoutDates`) ?? []).map((x) => x.value),
      maxConcurrentJobs: Number(r.max_concurrent_jobs ?? 10),
      preHealthChecks: (listsByKey.get(`${id}|preHealthChecks`) ?? []).map((x) => x.value),
      postHealthChecks: (listsByKey.get(`${id}|postHealthChecks`) ?? []).map((x) => x.value),
      failureThresholdPercent: Number(r.failure_threshold_percent ?? 25),
      rebootCoordination: r.reboot_coordination as MaintenanceWindow['rebootCoordination'],
      sequencingStrategy: r.sequencing_strategy as MaintenanceWindow['sequencingStrategy'],
      active: Boolean(r.active),
    };
  });
}

export function upsertMaintenanceWindows(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const insWin = db.prepare(
    `INSERT OR REPLACE INTO maintenance_windows (
      tenant_id, id, name, asset_group, recurrence, day_of_week, start_time, end_time, next_run_at,
      timezone, max_concurrent_jobs, failure_threshold_percent, reboot_coordination,
      sequencing_strategy, active, sort_order
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insList = db.prepare(
    'INSERT INTO maintenance_window_lists (tenant_id, window_id, list_kind, seq, value) VALUES (?, ?, ?, ?, ?)'
  );

  for (const rec of records) {
    const w = rec.item as MaintenanceWindow;
    const id = w.id || rec.id;
    insWin.run(
      tenantId,
      id,
      w.name,
      w.assetGroup ?? '',
      w.recurrence ?? 'Weekly',
      w.dayOfWeek ?? 'Sunday',
      w.startTime ?? '00:00',
      w.endTime ?? '04:00',
      w.nextRunAt ?? '',
      w.timezone ?? 'UTC',
      w.maxConcurrentJobs ?? 10,
      w.failureThresholdPercent ?? 25,
      w.rebootCoordination ?? 'Automatic',
      w.sequencingStrategy ?? 'Parallel',
      w.active ? 1 : 0,
      rec.sortOrder
    );
    const writeList = (kind: string, values: string[]) => {
      for (let seq = 0; seq < values.length; seq++) {
        insList.run(tenantId, id, kind, seq, values[seq]);
      }
    };
    writeList('blackoutDates', w.blackoutDates || []);
    writeList('preHealthChecks', w.preHealthChecks || []);
    writeList('postHealthChecks', w.postHealthChecks || []);
  }
}

export function loadApprovals(db: DatabaseSync, tenantId: string): ApprovalRequest[] {
  const rows = db
    .prepare('SELECT * FROM approvals WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  const decRows = db
    .prepare('SELECT * FROM approval_decisions WHERE tenant_id = ? ORDER BY seq ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  const decByApproval = groupByKey(decRows, (r) => String(r.approval_id));

  return rows.map((r) => {
    const id = String(r.id);
    const decisions: ApprovalDecision[] = (decByApproval.get(id) ?? []).map((d) => ({
      approverUserId: String(d.approver_user_id),
      approverName: String(d.approver_name),
      approverRole: d.approver_role as ApprovalDecision['approverRole'],
      decision: d.decision as ApprovalDecision['decision'],
      comment: String(d.comment ?? ''),
      decidedAt: String(d.decided_at),
    }));
    return {
      id,
      deploymentId: String(r.deployment_id),
      updateId: String(r.update_id),
      targetCount: Number(r.target_count ?? 0),
      riskLevel: r.risk_level as ApprovalRequest['riskLevel'],
      requiredApprovals: (Number(r.required_approvals) === 2 ? 2 : 1) as ApprovalRequest['requiredApprovals'],
      status: r.status as ApprovalRequest['status'],
      requestedByUserId: String(r.requested_by_user_id ?? ''),
      requestedByName: String(r.requested_by_name ?? ''),
      requestedAt: String(r.requested_at),
      proposedTargetsSummary: String(r.proposed_targets_summary ?? ''),
      maintenanceWindowSummary: String(r.maintenance_window_summary ?? ''),
      rollbackPlan: String(r.rollback_plan ?? ''),
      validationResults: String(r.validation_results ?? ''),
      decisions,
    };
  });
}

export function upsertApprovals(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const insApr = db.prepare(
    `INSERT OR REPLACE INTO approvals (
      tenant_id, id, deployment_id, update_id, target_count, risk_level, required_approvals, status,
      requested_by_user_id, requested_by_name, requested_at, proposed_targets_summary,
      maintenance_window_summary, rollback_plan, validation_results, sort_order
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insDec = db.prepare(
    `INSERT INTO approval_decisions (
      tenant_id, approval_id, seq, approver_user_id, approver_name, approver_role, decision, comment, decided_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );

  for (const rec of records) {
    const a = rec.item as ApprovalRequest;
    const id = a.id || rec.id;
    insApr.run(
      tenantId,
      id,
      a.deploymentId,
      a.updateId,
      a.targetCount ?? 0,
      a.riskLevel,
      a.requiredApprovals ?? 1,
      a.status,
      a.requestedByUserId ?? '',
      a.requestedByName ?? '',
      a.requestedAt,
      a.proposedTargetsSummary ?? '',
      a.maintenanceWindowSummary ?? '',
      a.rollbackPlan ?? '',
      a.validationResults ?? '',
      rec.sortOrder
    );
    for (let seq = 0; seq < (a.decisions || []).length; seq++) {
      const d = a.decisions[seq];
      insDec.run(
        tenantId,
        id,
        seq,
        d.approverUserId,
        d.approverName,
        d.approverRole,
        d.decision,
        d.comment ?? '',
        d.decidedAt
      );
    }
  }
}

export function loadExclusions(db: DatabaseSync, tenantId: string): Exclusion[] {
  const rows = db
    .prepare('SELECT * FROM exclusions WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;

  return rows.map((r) => {
    const ex: Exclusion = {
      id: String(r.id),
      assetId: String(r.asset_id),
      updateId: String(r.update_id),
      reason: String(r.reason ?? ''),
      owner: String(r.owner ?? ''),
      approvedBy: String(r.approved_by ?? ''),
      createdAt: String(r.created_at),
      expiresAt: String(r.expires_at),
      active: Boolean(r.active),
    };
    if (r.status !== null) ex.status = r.status as Exclusion['status'];
    if (r.requested_by_user_id !== null) ex.requestedByUserId = String(r.requested_by_user_id);
    if (r.requested_by_name !== null) ex.requestedByName = String(r.requested_by_name);
    if (r.approver_user_id !== null) ex.approverUserId = String(r.approver_user_id);
    if (r.approved_at !== null) ex.approvedAt = String(r.approved_at);
    if (r.sole_admin_auto_approved !== null) {
      ex.soleAdminAutoApproved = Boolean(r.sole_admin_auto_approved);
    }
    if (r.rejected_reason !== null) ex.rejectedReason = String(r.rejected_reason);
    if (r.expired_at !== null) ex.expiredAt = String(r.expired_at);
    return ex;
  });
}

export function upsertExclusions(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const stmt = db.prepare(
    `INSERT OR REPLACE INTO exclusions (
      tenant_id, id, asset_id, update_id, reason, owner, approved_by, created_at, expires_at, active,
      status, requested_by_user_id, requested_by_name, approver_user_id, approved_at,
      sole_admin_auto_approved, rejected_reason, expired_at, sort_order
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const rec of records) {
    const e = rec.item as Exclusion;
    stmt.run(
      tenantId,
      e.id || rec.id,
      e.assetId,
      e.updateId,
      e.reason ?? '',
      e.owner ?? '',
      e.approvedBy ?? '',
      e.createdAt,
      e.expiresAt,
      e.active ? 1 : 0,
      e.status ?? null,
      e.requestedByUserId ?? null,
      e.requestedByName ?? null,
      e.approverUserId ?? null,
      e.approvedAt ?? null,
      toBoolInt(e.soleAdminAutoApproved),
      e.rejectedReason ?? null,
      e.expiredAt ?? null,
      rec.sortOrder
    );
  }
}

export function loadConfigBackups(db: DatabaseSync, tenantId: string): ConfigurationBackup[] {
  const rows = db
    .prepare('SELECT * FROM configuration_backups WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;

  return rows.map((r) => ({
    id: String(r.id),
    assetId: String(r.asset_id),
    createdAt: String(r.created_at),
    sizeKb: Number(r.size_kb ?? 0),
    checksumSha256: String(r.checksum_sha256 ?? ''),
    configSummary: String(r.config_summary ?? ''),
    triggeredBy: String(r.triggered_by ?? ''),
    status: r.status as ConfigurationBackup['status'],
  }));
}

export function upsertConfigBackups(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const stmt = db.prepare(
    `INSERT OR REPLACE INTO configuration_backups (
      tenant_id, id, asset_id, created_at, size_kb, checksum_sha256,
      config_summary, triggered_by, status, sort_order
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const rec of records) {
    const b = rec.item as ConfigurationBackup;
    stmt.run(
      tenantId,
      b.id || rec.id,
      b.assetId,
      b.createdAt,
      b.sizeKb ?? 0,
      b.checksumSha256 ?? '',
      b.configSummary ?? '',
      b.triggeredBy ?? '',
      b.status,
      rec.sortOrder
    );
  }
}

export function loadSavedFilters(db: DatabaseSync, tenantId: string): SavedFilter[] {
  const rows = db
    .prepare('SELECT * FROM saved_filters WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  const critRows = db
    .prepare('SELECT filter_id, criteria_key, criteria_value FROM saved_filter_criteria WHERE tenant_id = ? ORDER BY seq ASC')
    .all(tenantId) as Array<{ filter_id: string; criteria_key: string; criteria_value: string }>;
  const critByFilter = groupByKey(critRows, (r) => r.filter_id);

  return rows.map((r) => {
    const id = String(r.id);
    const criteria: Record<string, string> = {};
    for (const c of critByFilter.get(id) ?? []) {
      criteria[c.criteria_key] = c.criteria_value;
    }
    return {
      id,
      view: String(r.view),
      name: String(r.name),
      criteria,
    };
  });
}

export function upsertSavedFilters(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const insFilter = db.prepare(
    'INSERT OR REPLACE INTO saved_filters (tenant_id, id, view, name, sort_order) VALUES (?, ?, ?, ?, ?)'
  );
  const insCrit = db.prepare(
    'INSERT INTO saved_filter_criteria (tenant_id, filter_id, seq, criteria_key, criteria_value) VALUES (?, ?, ?, ?, ?)'
  );

  for (const rec of records) {
    const f = rec.item as SavedFilter;
    const id = f.id || rec.id;
    insFilter.run(tenantId, id, f.view, f.name, rec.sortOrder);
    const entries = Object.entries(f.criteria || {});
    for (let seq = 0; seq < entries.length; seq++) {
      insCrit.run(tenantId, id, seq, entries[seq][0], String(entries[seq][1] ?? ''));
    }
  }
}

export function loadTrendHistory(db: DatabaseSync, tenantId: string): ComplianceTrendPoint[] {
  const rows = db
    .prepare('SELECT * FROM trend_history WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;

  return rows.map((r) => ({
    date: String(r.date),
    compliancePercent: Number(r.compliance_percent ?? 0),
    compliantPairs: Number(r.compliant_pairs ?? 0),
    nonCompliantPairs: Number(r.non_compliant_pairs ?? 0),
    excludedPairs: Number(r.excluded_pairs ?? 0),
  }));
}

export function upsertTrendHistory(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const stmt = db.prepare(
    `INSERT OR REPLACE INTO trend_history (
      tenant_id, id, date, compliance_percent, compliant_pairs, non_compliant_pairs, excluded_pairs, sort_order
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const rec of records) {
    const t = rec.item as ComplianceTrendPoint;
    stmt.run(
      tenantId,
      rec.id,
      t.date,
      t.compliancePercent ?? 0,
      t.compliantPairs ?? 0,
      t.nonCompliantPairs ?? 0,
      t.excludedPairs ?? 0,
      rec.sortOrder
    );
  }
}

export function loadAutoGroupRules(db: DatabaseSync, tenantId: string): AutoGroupRule[] {
  const rows = db
    .prepare('SELECT * FROM auto_group_rules WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;

  return rows.map((r) => {
    const rule: AutoGroupRule = {
      id: String(r.id),
      name: String(r.name),
      field: r.field as AutoGroupRule['field'],
      op: r.op as AutoGroupRule['op'],
      pattern: String(r.pattern),
      targetGroup: String(r.target_group),
      enabled: Boolean(r.enabled),
      createdAt: String(r.created_at),
    };
    if (r.add_tag !== null) rule.addTag = String(r.add_tag);
    return rule;
  });
}

export function upsertAutoGroupRules(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const stmt = db.prepare(
    `INSERT OR REPLACE INTO auto_group_rules (
      tenant_id, id, name, field, op, pattern, target_group, add_tag, enabled, created_at, sort_order
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const rec of records) {
    const r = rec.item as AutoGroupRule;
    stmt.run(
      tenantId,
      r.id || rec.id,
      r.name,
      r.field,
      r.op,
      r.pattern,
      r.targetGroup,
      r.addTag ?? null,
      r.enabled ? 1 : 0,
      r.createdAt,
      rec.sortOrder
    );
  }
}
