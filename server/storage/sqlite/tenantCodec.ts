import type { DatabaseSync } from 'node:sqlite';
import type {
  Asset,
  AssetAdMetadata,
  AssetDiskVolume,
  AssetDriverInfo,
  AssetGpuInfo,
  AssetHardwareDetails,
  AssetMemoryModule,
  AssetNetworkInterface,
  AssetPendingUpdate,
  AssetPhysicalDisk,
  AssetUpdate,
  AuditEvent,
  AutoGroupUndoSnapshot,
  GovernanceSettings,
  InstalledSoftware,
  SetupWizardProgress,
  SsoConfig,
  TenantRecord,
  UpdateItem,
} from '../../../shared/types/index.ts';

function toBoolInt(val: boolean | null | undefined): number | null {
  if (val === undefined || val === null) return null;
  return val ? 1 : 0;
}

function fromBoolInt(val: number | null | undefined): boolean | undefined {
  if (val === null || val === undefined) return undefined;
  return Boolean(val);
}

function fromNullableBoolInt(val: number | null | undefined): boolean | null | undefined {
  if (val === null || val === undefined) return null;
  return Boolean(val);
}

function groupByKey<T>(rows: T[], keyFn: (r: T) => string): Map<string, T[]> {
  const map = new Map<string, T[]>();
  for (const r of rows) {
    const k = keyFn(r);
    const arr = map.get(k);
    if (arr) arr.push(r);
    else map.set(k, [r]);
  }
  return map;
}

// ---------- Tenants + SSO Config ----------

export function loadTenantsWithSso(db: DatabaseSync): TenantRecord[] {
  const rows = db
    .prepare(
      `SELECT t.id, t.name, t.slug, t.subscription_status, t.billing_email, t.created_at, t.updated_at,
              s.enabled, s.provider, s.issuer_url, s.client_id, s.domain_hint, s.enforce_sso,
              s.default_role, s.has_client_secret, s.last_tested_at, s.last_test_status
       FROM tenants t
       LEFT JOIN tenant_sso_config s ON s.tenant_id = t.id
       ORDER BY t.created_at ASC`
    )
    .all() as Array<{
    id: string;
    name: string;
    slug: string;
    subscription_status: TenantRecord['subscriptionStatus'];
    billing_email: string;
    created_at: string;
    updated_at: string;
    enabled: number | null;
    provider: SsoConfig['provider'] | null;
    issuer_url: string | null;
    client_id: string | null;
    domain_hint: string | null;
    enforce_sso: number | null;
    default_role: SsoConfig['defaultRole'] | null;
    has_client_secret: number | null;
    last_tested_at: string | null;
    last_test_status: string | null;
  }>;

  return rows.map((r) => {
    const ssoConfig: SsoConfig = {
      enabled: Boolean(r.enabled),
      provider: r.provider || 'OIDC',
      issuerUrl: r.issuer_url || '',
      clientId: r.client_id || '',
      domainHint: r.domain_hint || '',
      enforceSso: Boolean(r.enforce_sso),
      defaultRole: r.default_role || 'Read-only user',
      hasClientSecret: Boolean(r.has_client_secret),
      lastTestedAt: r.last_tested_at ?? null,
      lastTestStatus: r.last_test_status ?? null,
    };
    return {
      id: r.id,
      name: r.name,
      slug: r.slug,
      subscriptionStatus: r.subscription_status,
      billingEmail: r.billing_email,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
      ssoConfig,
    };
  });
}

export function upsertTenantWithSso(db: DatabaseSync, t: TenantRecord): void {
  db.prepare(
    `INSERT INTO tenants (id, name, slug, subscription_status, billing_email, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET
       name = excluded.name,
       slug = excluded.slug,
       subscription_status = excluded.subscription_status,
       billing_email = excluded.billing_email,
       created_at = excluded.created_at,
       updated_at = excluded.updated_at`
  ).run(
    t.id,
    t.name,
    t.slug,
    t.subscriptionStatus,
    t.billingEmail || '',
    t.createdAt,
    t.updatedAt
  );

  const s = t.ssoConfig;
  db.prepare(
    `INSERT INTO tenant_sso_config (
       tenant_id, enabled, provider, issuer_url, client_id, domain_hint, enforce_sso,
       default_role, has_client_secret, last_tested_at, last_test_status
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(tenant_id) DO UPDATE SET
       enabled = excluded.enabled,
       provider = excluded.provider,
       issuer_url = excluded.issuer_url,
       client_id = excluded.client_id,
       domain_hint = excluded.domain_hint,
       enforce_sso = excluded.enforce_sso,
       default_role = excluded.default_role,
       has_client_secret = excluded.has_client_secret,
       last_tested_at = excluded.last_tested_at,
       last_test_status = excluded.last_test_status`
  ).run(
    t.id,
    s?.enabled ? 1 : 0,
    s?.provider || 'OIDC',
    s?.issuerUrl || '',
    s?.clientId || '',
    s?.domainHint || '',
    s?.enforceSso ? 1 : 0,
    s?.defaultRole || 'Read-only user',
    s?.hasClientSecret ? 1 : 0,
    s?.lastTestedAt ?? null,
    s?.lastTestStatus ?? null
  );
}

// ---------- Tenant Settings & Singletons ----------

export function loadTenantSettings(db: DatabaseSync, tenantId: string): GovernanceSettings | null {
  const r = db
    .prepare('SELECT * FROM tenant_settings WHERE tenant_id = ?')
    .get(tenantId) as Record<string, string | number | null> | undefined;
  if (!r) return null;

  const settings: GovernanceSettings = {
    orgName: String(r.org_name ?? ''),
    requireSecondApproverForCritical: Boolean(r.require_second_approver_critical),
    requireSecondApproverForProdInfra: Boolean(r.require_second_approver_prod_infra),
    requireBackupBeforeFirmware: Boolean(r.require_backup_before_firmware),
    defaultFailureThresholdPercent: Number(r.default_failure_threshold_percent ?? 25),
    staleAssetHours: Number(r.stale_asset_hours ?? 24),
    connectorTokenTtlMinutes: Number(r.connector_token_ttl_minutes ?? 60),
    alertEmailRecipients: String(r.alert_email_recipients ?? ''),
    alertWebhookEnabled: Boolean(r.alert_webhook_enabled),
    alertWebhookUrl: String(r.alert_webhook_url ?? ''),
    alertLastDispatchAt: (r.alert_last_dispatch_at as string | null) ?? null,
    alertLastDispatchStatus: (r.alert_last_dispatch_status as string | null) ?? null,
    alertOnKevMissing: Boolean(r.alert_on_kev_missing),
    alertOnDeploymentFailure: Boolean(r.alert_on_deployment_failure),
    alertOnStaleConnector: Boolean(r.alert_on_stale_connector),
    localPatchRepoPath: String(r.local_patch_repo_path ?? './patch-repository'),
    patchRepoMode: r.patch_repo_mode === 'shared' ? 'shared' : 'local',
    sharedPatchFolderPath: String(r.shared_patch_folder_path ?? ''),
    organizeByUpdateFolders: Boolean(r.organize_by_update_folders),
    preferLocalPatchRepo: Boolean(r.prefer_local_patch_repo),
    requireCentralRepoOnly: Boolean(r.require_central_repo_only),
    requireStagedPackageChecksum: Boolean(r.require_staged_package_checksum),
    requireAuthenticodeSignature: Boolean(r.require_authenticode_signature),
    autoRollbackOnFailure: Boolean(r.auto_rollback_on_failure),
    manualScanOnly: Boolean(r.manual_scan_only),
    auditRetentionDays: Number(r.audit_retention_days ?? 365),
    riskSlaDays: {
      Critical: Number(r.risk_sla_critical ?? 7),
      High: Number(r.risk_sla_high ?? 14),
      Medium: Number(r.risk_sla_medium ?? 30),
      Low: Number(r.risk_sla_low ?? 90),
    },
    autoSyncFeedsHours: Number(r.auto_sync_feeds_hours ?? 0),
    lastFeedSyncAt: (r.last_feed_sync_at as string | null) ?? null,
    lastGoodFeedSyncAt: (r.last_good_feed_sync_at as string | null) ?? null,
    lastFeedSyncStatus: (r.last_feed_sync_status as GovernanceSettings['lastFeedSyncStatus']) ?? null,
    lastFeedSyncError: (r.last_feed_sync_error as string | null) ?? null,
    feedStale: Boolean(r.feed_stale),
  };

  if (r.auto_discovery_interval_hours !== null) {
    settings.autoDiscoveryIntervalHours = Number(r.auto_discovery_interval_hours);
  }
  if (r.auto_discovery_cidrs !== null) {
    settings.autoDiscoveryCidrs = String(r.auto_discovery_cidrs);
  }
  if (r.auto_import_discovered_hosts !== null) {
    settings.autoImportDiscoveredHosts = Boolean(r.auto_import_discovered_hosts);
  }
  if (r.last_auto_discovery_at !== null) {
    settings.lastAutoDiscoveryAt = String(r.last_auto_discovery_at);
  }
  if (r.last_auto_discovery_summary !== null) {
    settings.lastAutoDiscoverySummary = String(r.last_auto_discovery_summary);
  }
  if (r.post_patch_reboot_mode !== null) {
    settings.postPatchRebootMode = r.post_patch_reboot_mode as GovernanceSettings['postPatchRebootMode'];
  }
  if (r.require_restore_point_before_os_patch !== null) {
    settings.requireRestorePointBeforeOsPatch = Boolean(r.require_restore_point_before_os_patch);
  }
  if (r.suspend_bitlocker_for_firmware !== null) {
    settings.suspendBitlockerForFirmware = Boolean(r.suspend_bitlocker_for_firmware);
  }
  if (r.require_reboot_approval !== null) {
    settings.requireRebootApproval = Boolean(r.require_reboot_approval);
  }
  return settings;
}

export function saveTenantSettings(
  db: DatabaseSync,
  tenantId: string,
  s: GovernanceSettings,
  nowIso: string
): void {
  db.prepare(
    `INSERT INTO tenant_settings (
       tenant_id, org_name, require_second_approver_critical, require_second_approver_prod_infra,
       require_backup_before_firmware, default_failure_threshold_percent, stale_asset_hours,
       connector_token_ttl_minutes, alert_email_recipients, alert_webhook_enabled, alert_webhook_url,
       alert_last_dispatch_at, alert_last_dispatch_status, alert_on_kev_missing,
       alert_on_deployment_failure, alert_on_stale_connector, local_patch_repo_path,
       patch_repo_mode, shared_patch_folder_path, organize_by_update_folders,
       prefer_local_patch_repo, require_central_repo_only, require_staged_package_checksum,
       require_authenticode_signature, auto_rollback_on_failure, manual_scan_only,
       audit_retention_days, risk_sla_critical, risk_sla_high, risk_sla_medium, risk_sla_low,
       auto_sync_feeds_hours, last_feed_sync_at, last_good_feed_sync_at, last_feed_sync_status,
       last_feed_sync_error, feed_stale, auto_discovery_interval_hours, auto_discovery_cidrs,
       auto_import_discovered_hosts, last_auto_discovery_at, last_auto_discovery_summary,
       post_patch_reboot_mode, require_restore_point_before_os_patch,
       suspend_bitlocker_for_firmware, require_reboot_approval, updated_at
     ) VALUES (
       ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
       ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
     )
     ON CONFLICT(tenant_id) DO UPDATE SET
       org_name = excluded.org_name,
       require_second_approver_critical = excluded.require_second_approver_critical,
       require_second_approver_prod_infra = excluded.require_second_approver_prod_infra,
       require_backup_before_firmware = excluded.require_backup_before_firmware,
       default_failure_threshold_percent = excluded.default_failure_threshold_percent,
       stale_asset_hours = excluded.stale_asset_hours,
       connector_token_ttl_minutes = excluded.connector_token_ttl_minutes,
       alert_email_recipients = excluded.alert_email_recipients,
       alert_webhook_enabled = excluded.alert_webhook_enabled,
       alert_webhook_url = excluded.alert_webhook_url,
       alert_last_dispatch_at = excluded.alert_last_dispatch_at,
       alert_last_dispatch_status = excluded.alert_last_dispatch_status,
       alert_on_kev_missing = excluded.alert_on_kev_missing,
       alert_on_deployment_failure = excluded.alert_on_deployment_failure,
       alert_on_stale_connector = excluded.alert_on_stale_connector,
       local_patch_repo_path = excluded.local_patch_repo_path,
       patch_repo_mode = excluded.patch_repo_mode,
       shared_patch_folder_path = excluded.shared_patch_folder_path,
       organize_by_update_folders = excluded.organize_by_update_folders,
       prefer_local_patch_repo = excluded.prefer_local_patch_repo,
       require_central_repo_only = excluded.require_central_repo_only,
       require_staged_package_checksum = excluded.require_staged_package_checksum,
       require_authenticode_signature = excluded.require_authenticode_signature,
       auto_rollback_on_failure = excluded.auto_rollback_on_failure,
       manual_scan_only = excluded.manual_scan_only,
       audit_retention_days = excluded.audit_retention_days,
       risk_sla_critical = excluded.risk_sla_critical,
       risk_sla_high = excluded.risk_sla_high,
       risk_sla_medium = excluded.risk_sla_medium,
       risk_sla_low = excluded.risk_sla_low,
       auto_sync_feeds_hours = excluded.auto_sync_feeds_hours,
       last_feed_sync_at = excluded.last_feed_sync_at,
       last_good_feed_sync_at = excluded.last_good_feed_sync_at,
       last_feed_sync_status = excluded.last_feed_sync_status,
       last_feed_sync_error = excluded.last_feed_sync_error,
       feed_stale = excluded.feed_stale,
       auto_discovery_interval_hours = excluded.auto_discovery_interval_hours,
       auto_discovery_cidrs = excluded.auto_discovery_cidrs,
       auto_import_discovered_hosts = excluded.auto_import_discovered_hosts,
       last_auto_discovery_at = excluded.last_auto_discovery_at,
       last_auto_discovery_summary = excluded.last_auto_discovery_summary,
       post_patch_reboot_mode = excluded.post_patch_reboot_mode,
       require_restore_point_before_os_patch = excluded.require_restore_point_before_os_patch,
       suspend_bitlocker_for_firmware = excluded.suspend_bitlocker_for_firmware,
       require_reboot_approval = excluded.require_reboot_approval,
       updated_at = excluded.updated_at`
  ).run(
    tenantId,
    s.orgName ?? '',
    s.requireSecondApproverForCritical ? 1 : 0,
    s.requireSecondApproverForProdInfra ? 1 : 0,
    s.requireBackupBeforeFirmware ? 1 : 0,
    s.defaultFailureThresholdPercent ?? 25,
    s.staleAssetHours ?? 24,
    s.connectorTokenTtlMinutes ?? 60,
    s.alertEmailRecipients ?? '',
    s.alertWebhookEnabled ? 1 : 0,
    s.alertWebhookUrl ?? '',
    s.alertLastDispatchAt ?? null,
    s.alertLastDispatchStatus ?? null,
    (s.alertOnKevMissing ?? true) ? 1 : 0,
    (s.alertOnDeploymentFailure ?? true) ? 1 : 0,
    (s.alertOnStaleConnector ?? true) ? 1 : 0,
    s.localPatchRepoPath ?? './patch-repository',
    s.patchRepoMode === 'shared' ? 'shared' : 'local',
    s.sharedPatchFolderPath ?? '',
    s.organizeByUpdateFolders ? 1 : 0,
    (s.preferLocalPatchRepo ?? true) ? 1 : 0,
    s.requireCentralRepoOnly ? 1 : 0,
    (s.requireStagedPackageChecksum ?? true) ? 1 : 0,
    s.requireAuthenticodeSignature ? 1 : 0,
    s.autoRollbackOnFailure ? 1 : 0,
    (s.manualScanOnly ?? true) ? 1 : 0,
    s.auditRetentionDays ?? 365,
    s.riskSlaDays?.Critical ?? 7,
    s.riskSlaDays?.High ?? 14,
    s.riskSlaDays?.Medium ?? 30,
    s.riskSlaDays?.Low ?? 90,
    s.autoSyncFeedsHours ?? 0,
    s.lastFeedSyncAt ?? null,
    s.lastGoodFeedSyncAt ?? null,
    s.lastFeedSyncStatus ?? null,
    s.lastFeedSyncError ?? null,
    s.feedStale ? 1 : 0,
    s.autoDiscoveryIntervalHours ?? null,
    s.autoDiscoveryCidrs ?? null,
    toBoolInt(s.autoImportDiscoveredHosts),
    s.lastAutoDiscoveryAt ?? null,
    s.lastAutoDiscoverySummary ?? null,
    s.postPatchRebootMode ?? null,
    toBoolInt(s.requireRestorePointBeforeOsPatch),
    toBoolInt(s.suspendBitlockerForFirmware),
    toBoolInt(s.requireRebootApproval),
    nowIso
  );
}

export function loadAcknowledgedAlerts(
  db: DatabaseSync,
  tenantId: string
): Record<string, { by: string; at: string }> {
  const rows = db
    .prepare(
      'SELECT alert_key, acknowledged_by, acknowledged_at FROM tenant_acknowledged_alerts WHERE tenant_id = ?'
    )
    .all(tenantId) as Array<{
    alert_key: string;
    acknowledged_by: string;
    acknowledged_at: string;
  }>;
  const out: Record<string, { by: string; at: string }> = {};
  for (const r of rows) {
    out[r.alert_key] = { by: r.acknowledged_by, at: r.acknowledged_at };
  }
  return out;
}

export function saveAcknowledgedAlerts(
  db: DatabaseSync,
  tenantId: string,
  alerts: Record<string, { by: string; at: string }>
): void {
  db.prepare('DELETE FROM tenant_acknowledged_alerts WHERE tenant_id = ?').run(tenantId);
  const stmt = db.prepare(
    'INSERT INTO tenant_acknowledged_alerts (tenant_id, alert_key, acknowledged_by, acknowledged_at) VALUES (?, ?, ?, ?)'
  );
  for (const [k, v] of Object.entries(alerts || {})) {
    stmt.run(tenantId, k, v.by ?? '', v.at ?? '');
  }
}

export function loadWizardProgress(
  db: DatabaseSync,
  tenantId: string
): SetupWizardProgress | null {
  const r = db
    .prepare(
      'SELECT last_step_id, credentials_pending, completed_at, saved_at FROM tenant_wizard_progress WHERE tenant_id = ?'
    )
    .get(tenantId) as
    | {
        last_step_id: SetupWizardProgress['lastStepId'];
        credentials_pending: number | null;
        completed_at: string | null;
        saved_at: string | null;
      }
    | undefined;
  if (!r) return null;
  const skippedRows = db
    .prepare(
      'SELECT step_id FROM tenant_wizard_skipped_steps WHERE tenant_id = ? ORDER BY seq ASC'
    )
    .all(tenantId) as Array<{ step_id: SetupWizardProgress['lastStepId'] }>;
  const out: SetupWizardProgress = {
    lastStepId: r.last_step_id,
    skippedStepIds: skippedRows.map((s) => s.step_id),
    completedAt: r.completed_at ?? null,
    savedAt: r.saved_at ?? null,
  };
  if (r.credentials_pending !== null) {
    out.credentialsPending = Boolean(r.credentials_pending);
  }
  return out;
}

export function saveWizardProgress(
  db: DatabaseSync,
  tenantId: string,
  progress: SetupWizardProgress | null | undefined
): void {
  db.prepare('DELETE FROM tenant_wizard_progress WHERE tenant_id = ?').run(tenantId);
  if (!progress) return;
  db.prepare(
    'INSERT INTO tenant_wizard_progress (tenant_id, last_step_id, credentials_pending, completed_at, saved_at) VALUES (?, ?, ?, ?, ?)'
  ).run(
    tenantId,
    progress.lastStepId,
    toBoolInt(progress.credentialsPending),
    progress.completedAt ?? null,
    progress.savedAt ?? null
  );
  const skipped = progress.skippedStepIds ?? [];
  if (skipped.length > 0) {
    const stmt = db.prepare(
      'INSERT INTO tenant_wizard_skipped_steps (tenant_id, seq, step_id) VALUES (?, ?, ?)'
    );
    for (let i = 0; i < skipped.length; i++) stmt.run(tenantId, i, skipped[i]);
  }
}

export function loadAutoGroupUndo(
  db: DatabaseSync,
  tenantId: string
): AutoGroupUndoSnapshot | null {
  const r = db
    .prepare(
      'SELECT id, created_at, strategy_label FROM tenant_auto_group_undo WHERE tenant_id = ?'
    )
    .get(tenantId) as { id: string; created_at: string; strategy_label: string } | undefined;
  if (!r) return null;
  const entryRows = db
    .prepare(
      'SELECT asset_id, hostname, previous_group_tag FROM tenant_auto_group_undo_entries WHERE tenant_id = ? ORDER BY seq ASC'
    )
    .all(tenantId) as Array<{ asset_id: string; hostname: string; previous_group_tag: string }>;
  return {
    id: r.id,
    createdAt: r.created_at,
    strategyLabel: r.strategy_label,
    entries: entryRows.map((e) => ({
      assetId: e.asset_id,
      hostname: e.hostname,
      previousGroupTag: e.previous_group_tag,
    })),
  };
}

export function saveAutoGroupUndo(
  db: DatabaseSync,
  tenantId: string,
  undo: AutoGroupUndoSnapshot | null | undefined
): void {
  db.prepare('DELETE FROM tenant_auto_group_undo WHERE tenant_id = ?').run(tenantId);
  if (!undo) return;
  db.prepare(
    'INSERT INTO tenant_auto_group_undo (tenant_id, id, created_at, strategy_label) VALUES (?, ?, ?, ?)'
  ).run(tenantId, undo.id, undo.createdAt, undo.strategyLabel);
  const entries = undo.entries ?? [];
  if (entries.length > 0) {
    const stmt = db.prepare(
      'INSERT INTO tenant_auto_group_undo_entries (tenant_id, seq, asset_id, hostname, previous_group_tag) VALUES (?, ?, ?, ?, ?)'
    );
    for (let i = 0; i < entries.length; i++) {
      stmt.run(tenantId, i, entries[i].assetId, entries[i].hostname, entries[i].previousGroupTag);
    }
  }
}

// ---------- Assets + Hardware + AD + Pending Updates ----------

export function loadAssetsRelational(db: DatabaseSync, tenantId: string): Asset[] {
  const rows = db
    .prepare('SELECT * FROM assets WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  if (rows.length === 0) return [];

  const ipsByAsset = groupByKey(
    db
      .prepare(
        'SELECT asset_id, ip_address FROM asset_ip_addresses WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC'
      )
      .all(tenantId) as Array<{ asset_id: string; ip_address: string }>,
    (r) => r.asset_id
  );
  const tagsByAsset = groupByKey(
    db
      .prepare(
        'SELECT asset_id, tag FROM asset_tags WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC'
      )
      .all(tenantId) as Array<{ asset_id: string; tag: string }>,
    (r) => r.asset_id
  );
  const adGroupsByAsset = groupByKey(
    db
      .prepare(
        'SELECT asset_id, group_name FROM asset_ad_security_groups WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC'
      )
      .all(tenantId) as Array<{ asset_id: string; group_name: string }>,
    (r) => r.asset_id
  );
  const pendingByAsset = groupByKey(
    db
      .prepare(
        'SELECT * FROM asset_pending_updates WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC'
      )
      .all(tenantId) as Array<Record<string, string | number | null>>,
    (r) => String(r.asset_id)
  );

  const hwRows = db
    .prepare('SELECT * FROM asset_hardware WHERE tenant_id = ?')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  const hwByAsset = new Map<string, Record<string, string | number | null>>();
  for (const h of hwRows) hwByAsset.set(String(h.asset_id), h);

  let disksByAsset = new Map<string, Array<Record<string, string | number | null>>>();
  let physDisksByAsset = new Map<string, Array<Record<string, string | number | null>>>();
  let memByAsset = new Map<string, Array<Record<string, string | number | null>>>();
  let gpusByAsset = new Map<string, Array<Record<string, string | number | null>>>();
  let driversByAsset = new Map<string, Array<Record<string, string | number | null>>>();
  let nicsByAsset = new Map<string, Array<Record<string, string | number | null>>>();
  let nicDnsByKey = new Map<string, Array<{ server_ip: string }>>();
  let hwListsByAsset = new Map<string, Array<{ asset_id: string; list_kind: string; value: string }>>();

  if (hwRows.length > 0) {
    disksByAsset = groupByKey(
      db.prepare('SELECT * FROM asset_hw_disks WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC').all(tenantId) as Array<Record<string, string | number | null>>,
      (r) => String(r.asset_id)
    );
    physDisksByAsset = groupByKey(
      db.prepare('SELECT * FROM asset_hw_physical_disks WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC').all(tenantId) as Array<Record<string, string | number | null>>,
      (r) => String(r.asset_id)
    );
    memByAsset = groupByKey(
      db.prepare('SELECT * FROM asset_hw_memory_modules WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC').all(tenantId) as Array<Record<string, string | number | null>>,
      (r) => String(r.asset_id)
    );
    gpusByAsset = groupByKey(
      db.prepare('SELECT * FROM asset_hw_gpus WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC').all(tenantId) as Array<Record<string, string | number | null>>,
      (r) => String(r.asset_id)
    );
    driversByAsset = groupByKey(
      db.prepare('SELECT * FROM asset_hw_drivers WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC').all(tenantId) as Array<Record<string, string | number | null>>,
      (r) => String(r.asset_id)
    );
    nicsByAsset = groupByKey(
      db.prepare('SELECT * FROM asset_hw_nics WHERE tenant_id = ? ORDER BY asset_id ASC, seq ASC').all(tenantId) as Array<Record<string, string | number | null>>,
      (r) => String(r.asset_id)
    );
    nicDnsByKey = groupByKey(
      db.prepare('SELECT asset_id, nic_seq, server_ip FROM asset_hw_nic_dns WHERE tenant_id = ? ORDER BY asset_id ASC, nic_seq ASC, seq ASC').all(tenantId) as Array<{ asset_id: string; nic_seq: number; server_ip: string }>,
      (r) => `${r.asset_id}::${r.nic_seq}`
    );
    hwListsByAsset = groupByKey(
      db.prepare('SELECT asset_id, list_kind, value FROM asset_hw_list_values WHERE tenant_id = ? ORDER BY asset_id ASC, list_kind ASC, seq ASC').all(tenantId) as Array<{ asset_id: string; list_kind: string; value: string }>,
      (r) => r.asset_id
    );
  }

  return rows.map((r) => {
    const id = String(r.id);
    const asset: Asset = {
      id,
      hostname: String(r.hostname),
      ipAddresses: (ipsByAsset.get(id) ?? []).map((x) => x.ip_address),
      macAddress: String(r.mac_address ?? ''),
      serialNumber: String(r.serial_number ?? ''),
      assetType: r.asset_type as Asset['assetType'],
      manufacturer: String(r.manufacturer ?? ''),
      model: String(r.model ?? ''),
      osOrFirmwareVersion: String(r.os_or_firmware_version ?? ''),
      site: String(r.site ?? ''),
      department: String(r.department ?? ''),
      owner: String(r.owner ?? ''),
      environment: r.environment as Asset['environment'],
      criticality: r.criticality as Asset['criticality'],
      maintenanceGroup: String(r.maintenance_group ?? ''),
      lastDiscoveryAt: (r.last_discovery_at as string | null) ?? null,
      lastCheckInAt: (r.last_check_in_at as string | null) ?? null,
      lastScanAt: (r.last_scan_at as string | null) ?? null,
      lastSuccessfulUpdateAt: (r.last_successful_update_at as string | null) ?? null,
      connectionMethod: r.connection_method as Asset['connectionMethod'],
      connectorId: String(r.connector_id ?? ''),
      connectorHealth: r.connector_health as Asset['connectorHealth'],
      discoveryError: (r.discovery_error as string | null) ?? null,
      supportStatus: r.support_status as Asset['supportStatus'],
      eolDate: (r.eol_date as string | null) ?? null,
      credentialRefId: (r.credential_ref_id as string | null) ?? null,
    };

    if (r.group_tag !== null) asset.groupTag = String(r.group_tag);
    if (r.sub_group_tag !== null) asset.subGroupTag = String(r.sub_group_tag);
    if (r.internet_facing !== null) asset.internetFacing = Boolean(r.internet_facing);
    if (r.warranty_end_date !== null) asset.warrantyEndDate = String(r.warranty_end_date);
    if (r.purchase_date !== null) asset.purchaseDate = String(r.purchase_date);
    if (r.pending_updates_scanned_at !== null) asset.pendingUpdatesScannedAt = String(r.pending_updates_scanned_at);
    if (r.pending_updates_note !== null) asset.pendingUpdatesNote = String(r.pending_updates_note);
    if (r.pending_updates_wua_ok !== null) asset.pendingUpdatesWuaOk = Boolean(r.pending_updates_wua_ok);
    if (r.pending_updates_reboot_pending !== null) asset.pendingUpdatesRebootPending = Boolean(r.pending_updates_reboot_pending);

    if (Boolean(r.has_tags)) {
      asset.tags = (tagsByAsset.get(id) ?? []).map((t) => t.tag);
    }

    if (Boolean(r.has_ad_metadata)) {
      const ad: AssetAdMetadata = {
        distinguishedName: (r.ad_distinguished_name as string | null) ?? null,
        ouPath: (r.ad_ou_path as string | null) ?? null,
        domain: (r.ad_domain as string | null) ?? null,
        site: (r.ad_site as string | null) ?? null,
        department: (r.ad_department as string | null) ?? null,
        description: (r.ad_description as string | null) ?? null,
        managedBy: (r.ad_managed_by as string | null) ?? null,
        lastLogon: (r.ad_last_logon as string | null) ?? null,
      };
      if (Boolean(r.has_ad_security_groups)) {
        ad.securityGroups = (adGroupsByAsset.get(id) ?? []).map((g) => g.group_name);
      }
      asset.adMetadata = ad;
    }

    if (Boolean(r.has_pending_updates)) {
      asset.pendingUpdates = (pendingByAsset.get(id) ?? []).map((p): AssetPendingUpdate => {
        const pu: AssetPendingUpdate = {
          id: String(p.id),
          category: p.category as AssetPendingUpdate['category'],
          title: String(p.title),
          source: p.source as AssetPendingUpdate['source'],
        };
        if (p.current_version !== null) pu.currentVersion = String(p.current_version);
        if (p.available_version !== null) pu.availableVersion = String(p.available_version);
        if (p.kb_id !== null) pu.kbId = String(p.kb_id);
        if (p.severity !== null) pu.severity = String(p.severity);
        if (p.reboot_required !== null) pu.rebootRequired = Boolean(p.reboot_required);
        if (p.source_update_id !== null) pu.sourceUpdateId = String(p.source_update_id);
        if (p.revision_number !== null) pu.revisionNumber = Number(p.revision_number);
        if (p.max_download_size_bytes !== null) pu.maxDownloadSizeBytes = Number(p.max_download_size_bytes);
        return pu;
      });
    }

    const hw = hwByAsset.get(id);
    if (hw) {
      const lists = hwListsByAsset.get(id) ?? [];
      const sources: string[] = [];
      const warnings: string[] = [];
      for (const lv of lists) {
        if (lv.list_kind === 'source') sources.push(lv.value);
        else if (lv.list_kind === 'warning') warnings.push(lv.value);
      }
      const details: AssetHardwareDetails = {
        systemManufacturer: (hw.system_manufacturer as string | null) ?? null,
        systemModel: (hw.system_model as string | null) ?? null,
        systemFamily: (hw.system_family as string | null) ?? null,
        chassisType: (hw.chassis_type as string | null) ?? null,
        domainOrWorkgroup: (hw.domain_or_workgroup as string | null) ?? null,
        cpuModel: String(hw.cpu_model ?? ''),
        cpuManufacturer: (hw.cpu_manufacturer as string | null) ?? null,
        cpuSocket: (hw.cpu_socket as string | null) ?? null,
        cpuCores: Number(hw.cpu_cores ?? 0),
        cpuThreads: Number(hw.cpu_threads ?? 0),
        cpuSpeedMhz: Number(hw.cpu_speed_mhz ?? 0),
        cpuMaxClockMhz: hw.cpu_max_clock_mhz !== null ? Number(hw.cpu_max_clock_mhz) : null,
        architecture: String(hw.architecture ?? ''),
        ramTotalMb: Number(hw.ram_total_mb ?? 0),
        ramTotalGb: Number(hw.ram_total_gb ?? 0),
        ramAvailableGb: hw.ram_available_gb !== null ? Number(hw.ram_available_gb) : null,
        disks: (disksByAsset.get(id) ?? []).map((d): AssetDiskVolume => {
          const vol: AssetDiskVolume = {
            mount: String(d.mount),
            device: String(d.device),
            filesystem: String(d.filesystem),
            totalGb: Number(d.total_gb),
            usedGb: Number(d.used_gb),
            freeGb: Number(d.free_gb),
          };
          if (d.label !== null) vol.label = String(d.label);
          if (d.used_percent !== null) vol.usedPercent = Number(d.used_percent);
          return vol;
        }),
        networkInterfaces: (nicsByAsset.get(id) ?? []).map((n): AssetNetworkInterface => {
          const nic: AssetNetworkInterface = {
            name: String(n.name),
            ip: String(n.ip),
            mac: String(n.mac),
            family: String(n.family),
            internal: Boolean(n.internal),
          };
          if (n.description !== null) nic.description = String(n.description);
          if (n.speed_mbps !== null) nic.speedMbps = Number(n.speed_mbps);
          if (n.status !== null) nic.status = String(n.status);
          if (n.gateway !== null) nic.gateway = String(n.gateway);
          if (Boolean(n.has_dns_servers)) {
            nic.dnsServers = (nicDnsByKey.get(`${id}::${n.seq}`) ?? []).map((x) => x.server_ip);
          }
          return nic;
        }),
        biosVendor: (hw.bios_vendor as string | null) ?? null,
        biosVersion: (hw.bios_version as string | null) ?? null,
        biosReleaseDate: (hw.bios_release_date as string | null) ?? null,
        boardManufacturer: (hw.board_manufacturer as string | null) ?? null,
        boardProduct: (hw.board_product as string | null) ?? null,
        boardSerial: (hw.board_serial as string | null) ?? null,
        systemUuid: (hw.system_uuid as string | null) ?? null,
        osName: String(hw.os_name ?? ''),
        osVersion: String(hw.os_version ?? ''),
        osBuild: (hw.os_build as string | null) ?? null,
        osDisplayVersion: (hw.os_display_version as string | null) ?? null,
        osInstallDate: (hw.os_install_date as string | null) ?? null,
        kernelVersion: String(hw.kernel_version ?? ''),
        uptimeHours: Number(hw.uptime_hours ?? 0),
        platform: String(hw.platform ?? ''),
        virtualization: (hw.virtualization as string | null) ?? null,
        collectedAt: String(hw.collected_at ?? ''),
        collectionSources: sources,
      };
      if (Boolean(hw.has_battery)) {
        details.battery = {
          chargePercent: hw.battery_charge_percent !== null ? Number(hw.battery_charge_percent) : null,
          status: String(hw.battery_status ?? ''),
          designCapacityMwh:
            hw.battery_design_capacity_mwh !== null ? Number(hw.battery_design_capacity_mwh) : null,
        };
      }
      if (Boolean(hw.has_ram_modules)) {
        details.ramModules = (memByAsset.get(id) ?? []).map((m): AssetMemoryModule => ({
          slot: String(m.slot),
          capacityGb: Number(m.capacity_gb),
          speedMhz: m.speed_mhz !== null ? Number(m.speed_mhz) : null,
          memoryType: String(m.memory_type),
          manufacturer: (m.manufacturer as string | null) ?? null,
          partNumber: (m.part_number as string | null) ?? null,
          serialNumber: (m.serial_number as string | null) ?? null,
        }));
      }
      if (Boolean(hw.has_physical_disks)) {
        details.physicalDisks = (physDisksByAsset.get(id) ?? []).map((pd): AssetPhysicalDisk => ({
          model: String(pd.model),
          mediaType: String(pd.media_type),
          busType: String(pd.bus_type),
          sizeGb: Number(pd.size_gb),
          serialNumber: (pd.serial_number as string | null) ?? null,
          healthStatus: (pd.health_status as string | null) ?? null,
          firmwareVersion: (pd.firmware_version as string | null) ?? null,
        }));
      }
      if (Boolean(hw.has_gpus)) {
        details.gpus = (gpusByAsset.get(id) ?? []).map((g): AssetGpuInfo => ({
          name: String(g.name),
          vendor: (g.vendor as string | null) ?? null,
          vramMb: g.vram_mb !== null ? Number(g.vram_mb) : null,
          driverVersion: (g.driver_version as string | null) ?? null,
          driverDate: (g.driver_date as string | null) ?? null,
        }));
      }
      if (Boolean(hw.has_drivers)) {
        details.drivers = (driversByAsset.get(id) ?? []).map((drv): AssetDriverInfo => ({
          deviceName: String(drv.device_name),
          deviceClass: (drv.device_class as string | null) ?? null,
          provider: (drv.provider as string | null) ?? null,
          driverVersion: (drv.driver_version as string | null) ?? null,
          driverDate: (drv.driver_date as string | null) ?? null,
          signer: (drv.signer as string | null) ?? null,
          infName: (drv.inf_name as string | null) ?? null,
          hardwareId: (drv.hardware_id as string | null) ?? null,
        }));
      }
      if (Boolean(hw.has_warnings)) {
        details.warnings = warnings;
      }
      asset.hardware = details;
    }

    return asset;
  });
}

export function upsertAssetsRelational(
  db: DatabaseSync,
  tenantId: string,
  upserts: ReadonlyArray<{ id: string; sortOrder: number; item: Asset }>
): void {
  if (upserts.length === 0) return;

  const insertAsset = db.prepare(
    `INSERT OR REPLACE INTO assets (
       tenant_id, id, hostname, mac_address, serial_number, asset_type, manufacturer, model,
       os_or_firmware_version, site, department, owner, environment, criticality, maintenance_group,
       group_tag, sub_group_tag, internet_facing, last_discovery_at, last_check_in_at,
       last_scan_at, last_successful_update_at, connection_method, connector_id, connector_health,
       discovery_error, support_status, eol_date, warranty_end_date, purchase_date,
       credential_ref_id, pending_updates_scanned_at, pending_updates_note,
       pending_updates_wua_ok, pending_updates_reboot_pending, has_ad_metadata,
       ad_distinguished_name, ad_ou_path, ad_domain, ad_site, ad_department, ad_description,
       ad_managed_by, ad_last_logon, has_pending_updates, has_tags, has_ad_security_groups,
       sort_order
     ) VALUES (
       ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
       ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
     )`
  );
  const insertIp = db.prepare('INSERT INTO asset_ip_addresses (tenant_id, asset_id, seq, ip_address) VALUES (?, ?, ?, ?)');
  const insertTag = db.prepare('INSERT INTO asset_tags (tenant_id, asset_id, seq, tag) VALUES (?, ?, ?, ?)');
  const insertAdGrp = db.prepare('INSERT INTO asset_ad_security_groups (tenant_id, asset_id, seq, group_name) VALUES (?, ?, ?, ?)');
  const insertPending = db.prepare(
    `INSERT INTO asset_pending_updates (
       tenant_id, asset_id, seq, id, category, title, current_version, available_version,
       kb_id, severity, source, reboot_required, source_update_id, revision_number, max_download_size_bytes
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insertHw = db.prepare(
    `INSERT INTO asset_hardware (
       tenant_id, asset_id, system_manufacturer, system_model, system_family, chassis_type,
       domain_or_workgroup, cpu_model, cpu_manufacturer, cpu_socket, cpu_cores, cpu_threads,
       cpu_speed_mhz, cpu_max_clock_mhz, architecture, ram_total_mb, ram_total_gb, ram_available_gb,
       has_battery, battery_charge_percent, battery_status, battery_design_capacity_mwh,
       bios_vendor, bios_version, bios_release_date, board_manufacturer, board_product,
       board_serial, system_uuid, os_name, os_version, os_build, os_display_version,
       os_install_date, kernel_version, uptime_hours, platform, virtualization, collected_at,
       has_ram_modules, has_physical_disks, has_gpus, has_drivers, has_warnings
     ) VALUES (
       ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
       ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
     )`
  );
  const insertDisk = db.prepare(
    'INSERT INTO asset_hw_disks (tenant_id, asset_id, seq, mount, device, label, filesystem, total_gb, used_gb, free_gb, used_percent) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
  );
  const insertPhysDisk = db.prepare(
    'INSERT INTO asset_hw_physical_disks (tenant_id, asset_id, seq, model, media_type, bus_type, size_gb, serial_number, health_status, firmware_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
  );
  const insertMem = db.prepare(
    'INSERT INTO asset_hw_memory_modules (tenant_id, asset_id, seq, slot, capacity_gb, speed_mhz, memory_type, manufacturer, part_number, serial_number) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
  );
  const insertGpu = db.prepare(
    'INSERT INTO asset_hw_gpus (tenant_id, asset_id, seq, name, vendor, vram_mb, driver_version, driver_date) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
  );
  const insertDriver = db.prepare(
    'INSERT INTO asset_hw_drivers (tenant_id, asset_id, seq, device_name, device_class, provider, driver_version, driver_date, signer, inf_name, hardware_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
  );
  const insertNic = db.prepare(
    'INSERT INTO asset_hw_nics (tenant_id, asset_id, seq, name, description, ip, mac, family, internal, speed_mbps, status, gateway, has_dns_servers) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
  );
  const insertNicDns = db.prepare(
    'INSERT INTO asset_hw_nic_dns (tenant_id, asset_id, nic_seq, seq, server_ip) VALUES (?, ?, ?, ?, ?)'
  );
  const insertHwList = db.prepare(
    'INSERT INTO asset_hw_list_values (tenant_id, asset_id, list_kind, seq, value) VALUES (?, ?, ?, ?, ?)'
  );

  for (const rec of upserts) {
    const a = rec.item;
    const ad = a.adMetadata;
    // INSERT OR REPLACE deletes the prior asset row and cascades all old child rows cleanly.
    insertAsset.run(
      tenantId,
      a.id,
      a.hostname ?? '',
      a.macAddress ?? '',
      a.serialNumber ?? '',
      a.assetType ?? 'Windows Desktop',
      a.manufacturer ?? '',
      a.model ?? '',
      a.osOrFirmwareVersion ?? '',
      a.site ?? '',
      a.department ?? '',
      a.owner ?? '',
      a.environment ?? 'Production',
      a.criticality ?? 'Medium',
      a.maintenanceGroup ?? '',
      a.groupTag ?? null,
      a.subGroupTag ?? null,
      toBoolInt(a.internetFacing),
      a.lastDiscoveryAt ?? null,
      a.lastCheckInAt ?? null,
      a.lastScanAt ?? null,
      a.lastSuccessfulUpdateAt ?? null,
      a.connectionMethod ?? 'Manual / CSV',
      a.connectorId ?? '',
      a.connectorHealth ?? 'Stale',
      a.discoveryError ?? null,
      a.supportStatus ?? 'Supported',
      a.eolDate ?? null,
      a.warrantyEndDate ?? null,
      a.purchaseDate ?? null,
      a.credentialRefId ?? null,
      a.pendingUpdatesScannedAt ?? null,
      a.pendingUpdatesNote ?? null,
      toBoolInt(a.pendingUpdatesWuaOk),
      toBoolInt(a.pendingUpdatesRebootPending),
      ad ? 1 : 0,
      ad?.distinguishedName ?? null,
      ad?.ouPath ?? null,
      ad?.domain ?? null,
      ad?.site ?? null,
      ad?.department ?? null,
      ad?.description ?? null,
      ad?.managedBy ?? null,
      ad?.lastLogon ?? null,
      Array.isArray(a.pendingUpdates) ? 1 : 0,
      Array.isArray(a.tags) ? 1 : 0,
      Array.isArray(ad?.securityGroups) ? 1 : 0,
      rec.sortOrder
    );

    const ips = Array.isArray(a.ipAddresses) ? a.ipAddresses : [];
    for (let i = 0; i < ips.length; i++) insertIp.run(tenantId, a.id, i, String(ips[i]));

    if (Array.isArray(a.tags)) {
      for (let i = 0; i < a.tags.length; i++) insertTag.run(tenantId, a.id, i, String(a.tags[i]));
    }
    if (Array.isArray(ad?.securityGroups)) {
      for (let i = 0; i < ad.securityGroups.length; i++) {
        insertAdGrp.run(tenantId, a.id, i, String(ad.securityGroups[i]));
      }
    }
    if (Array.isArray(a.pendingUpdates)) {
      for (let i = 0; i < a.pendingUpdates.length; i++) {
        const pu = a.pendingUpdates[i];
        insertPending.run(
          tenantId, a.id, i, pu.id, pu.category, pu.title,
          pu.currentVersion ?? null, pu.availableVersion ?? null, pu.kbId ?? null,
          pu.severity ?? null, pu.source, toBoolInt(pu.rebootRequired),
          pu.sourceUpdateId ?? null, pu.revisionNumber ?? null, pu.maxDownloadSizeBytes ?? null
        );
      }
    }

    const hw = a.hardware;
    if (hw) {
      insertHw.run(
        tenantId, a.id,
        hw.systemManufacturer ?? null, hw.systemModel ?? null, hw.systemFamily ?? null,
        hw.chassisType ?? null, hw.domainOrWorkgroup ?? null, hw.cpuModel ?? '',
        hw.cpuManufacturer ?? null, hw.cpuSocket ?? null, hw.cpuCores ?? 0, hw.cpuThreads ?? 0,
        hw.cpuSpeedMhz ?? 0, hw.cpuMaxClockMhz ?? null, hw.architecture ?? '',
        hw.ramTotalMb ?? 0, hw.ramTotalGb ?? 0, hw.ramAvailableGb ?? null,
        hw.battery ? 1 : 0, hw.battery?.chargePercent ?? null, hw.battery?.status ?? null,
        hw.battery?.designCapacityMwh ?? null, hw.biosVendor ?? null, hw.biosVersion ?? null,
        hw.biosReleaseDate ?? null, hw.boardManufacturer ?? null, hw.boardProduct ?? null,
        hw.boardSerial ?? null, hw.systemUuid ?? null, hw.osName ?? '', hw.osVersion ?? '',
        hw.osBuild ?? null, hw.osDisplayVersion ?? null, hw.osInstallDate ?? null,
        hw.kernelVersion ?? '', hw.uptimeHours ?? 0, hw.platform ?? '', hw.virtualization ?? null,
        hw.collectedAt ?? '',
        Array.isArray(hw.ramModules) ? 1 : 0,
        Array.isArray(hw.physicalDisks) ? 1 : 0,
        Array.isArray(hw.gpus) ? 1 : 0,
        Array.isArray(hw.drivers) ? 1 : 0,
        Array.isArray(hw.warnings) ? 1 : 0
      );
      for (let i = 0; i < (hw.disks ?? []).length; i++) {
        const d = hw.disks[i];
        insertDisk.run(tenantId, a.id, i, d.mount, d.device, d.label ?? null, d.filesystem, d.totalGb, d.usedGb, d.freeGb, d.usedPercent ?? null);
      }
      for (let i = 0; i < (hw.physicalDisks ?? []).length; i++) {
        const pd = hw.physicalDisks![i];
        insertPhysDisk.run(tenantId, a.id, i, pd.model, pd.mediaType, pd.busType, pd.sizeGb, pd.serialNumber ?? null, pd.healthStatus ?? null, pd.firmwareVersion ?? null);
      }
      for (let i = 0; i < (hw.ramModules ?? []).length; i++) {
        const m = hw.ramModules![i];
        insertMem.run(tenantId, a.id, i, m.slot, m.capacityGb, m.speedMhz ?? null, m.memoryType, m.manufacturer ?? null, m.partNumber ?? null, m.serialNumber ?? null);
      }
      for (let i = 0; i < (hw.gpus ?? []).length; i++) {
        const g = hw.gpus![i];
        insertGpu.run(tenantId, a.id, i, g.name, g.vendor ?? null, g.vramMb ?? null, g.driverVersion ?? null, g.driverDate ?? null);
      }
      for (let i = 0; i < (hw.drivers ?? []).length; i++) {
        const drv = hw.drivers![i];
        insertDriver.run(tenantId, a.id, i, drv.deviceName, drv.deviceClass ?? null, drv.provider ?? null, drv.driverVersion ?? null, drv.driverDate ?? null, drv.signer ?? null, drv.infName ?? null, drv.hardwareId ?? null);
      }
      for (let i = 0; i < (hw.networkInterfaces ?? []).length; i++) {
        const n = hw.networkInterfaces[i];
        insertNic.run(tenantId, a.id, i, n.name, n.description ?? null, n.ip, n.mac, n.family, n.internal ? 1 : 0, n.speedMbps ?? null, n.status ?? null, n.gateway ?? null, Array.isArray(n.dnsServers) ? 1 : 0);
        if (Array.isArray(n.dnsServers)) {
          for (let j = 0; j < n.dnsServers.length; j++) {
            insertNicDns.run(tenantId, a.id, i, j, String(n.dnsServers[j]));
          }
        }
      }
      for (let i = 0; i < (hw.collectionSources ?? []).length; i++) {
        insertHwList.run(tenantId, a.id, 'source', i, String(hw.collectionSources[i]));
      }
      for (let i = 0; i < (hw.warnings ?? []).length; i++) {
        insertHwList.run(tenantId, a.id, 'warning', i, String(hw.warnings![i]));
      }
    }
  }
}

// ---------- Installed Software ----------

export function loadInstalledSoftwareRelational(db: DatabaseSync, tenantId: string): InstalledSoftware[] {
  const rows = db
    .prepare('SELECT * FROM installed_software WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  return rows.map((r) => {
    const sw: InstalledSoftware = {
      id: String(r.id),
      assetId: String(r.asset_id),
      name: String(r.name),
      vendor: String(r.vendor ?? ''),
      version: String(r.version ?? ''),
      installDate: String(r.install_date ?? ''),
      source: String(r.source ?? ''),
    };
    if (r.source_category !== null) sw.sourceCategory = r.source_category as InstalledSoftware['sourceCategory'];
    if (r.architecture !== null) sw.architecture = String(r.architecture);
    if (r.install_path !== null) sw.installPath = String(r.install_path);
    if (r.size_mb !== null) sw.sizeMb = Number(r.size_mb);
    return sw;
  });
}

export function upsertInstalledSoftwareRelational(
  db: DatabaseSync,
  tenantId: string,
  upserts: ReadonlyArray<{ id: string; sortOrder: number; item: InstalledSoftware }>
): void {
  if (upserts.length === 0) return;
  const stmt = db.prepare(
    `INSERT OR REPLACE INTO installed_software (
       tenant_id, id, asset_id, name, vendor, version, install_date, source,
       source_category, architecture, install_path, size_mb, sort_order
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const rec of upserts) {
    const s = rec.item;
    stmt.run(
      tenantId, s.id, s.assetId, s.name, s.vendor ?? '', s.version ?? '',
      s.installDate ?? '', s.source ?? '', s.sourceCategory ?? null,
      s.architecture ?? null, s.installPath ?? null, s.sizeMb ?? null, rec.sortOrder
    );
  }
}

// ---------- Updates ----------

export function loadUpdatesRelational(db: DatabaseSync, tenantId: string): UpdateItem[] {
  const rows = db
    .prepare('SELECT * FROM updates WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  if (rows.length === 0) return [];

  const listsByUpd = groupByKey(
    db
      .prepare('SELECT update_id, list_kind, value FROM update_list_values WHERE tenant_id = ? ORDER BY update_id ASC, list_kind ASC, seq ASC')
      .all(tenantId) as Array<{ update_id: string; list_kind: string; value: string }>,
    (r) => r.update_id
  );

  return rows.map((r) => {
    const id = String(r.id);
    const lists = listsByUpd.get(id) ?? [];
    const cves: string[] = [];
    const cwes: string[] = [];
    const affectedProducts: string[] = [];
    const intermediateReleases: string[] = [];
    const prerequisites: string[] = [];
    for (const lv of lists) {
      if (lv.list_kind === 'cve') cves.push(lv.value);
      else if (lv.list_kind === 'cwe') cwes.push(lv.value);
      else if (lv.list_kind === 'product') affectedProducts.push(lv.value);
      else if (lv.list_kind === 'intermediate') intermediateReleases.push(lv.value);
      else if (lv.list_kind === 'prereq') prerequisites.push(lv.value);
    }

    const u: UpdateItem = {
      id,
      externalId: String(r.external_id),
      title: String(r.title),
      updateType: r.update_type as UpdateItem['updateType'],
      vendor: String(r.vendor ?? ''),
      category: String(r.category ?? ''),
      bulletinId: String(r.bulletin_id ?? ''),
      cves,
      severity: r.severity as UpdateItem['severity'],
      cvssScore: Number(r.cvss_score ?? 0),
      knownExploited: Boolean(r.known_exploited),
      affectedProducts,
      targetVersion: String(r.target_version ?? ''),
      minRequiredVersion: (r.min_required_version as string | null) ?? null,
      intermediateReleases,
      releaseDate: String(r.release_date ?? ''),
      downloadSizeMb: Number(r.download_size_mb ?? 0),
      source: r.source as UpdateItem['source'],
      supersededBy: (r.superseded_by as string | null) ?? null,
      prerequisites,
      rebootRequired: Boolean(r.reboot_required),
      serviceDisruption: Boolean(r.service_disruption),
      upgradePathNotes: String(r.upgrade_path_notes ?? ''),
      supportStatus: r.support_status as UpdateItem['supportStatus'],
      eolDate: (r.eol_date as string | null) ?? null,
    };
    if (r.known_ransomware_campaign !== null) u.knownRansomwareCampaign = Boolean(r.known_ransomware_campaign);
    if (r.kev_due_date !== null) u.kevDueDate = String(r.kev_due_date);
    if (Boolean(r.has_cwes)) u.cwes = cwes;
    if (r.epss_score !== null) u.epssScore = Number(r.epss_score);
    if (r.epss_percentile !== null) u.epssPercentile = Number(r.epss_percentile);
    if (r.threat_intel_updated_at !== null) u.threatIntelUpdatedAt = String(r.threat_intel_updated_at);
    if (r.download_url !== null) u.downloadUrl = String(r.download_url);
    if (r.expected_sha256 !== null) u.expectedSha256 = String(r.expected_sha256);
    if (r.source_update_id !== null) u.sourceUpdateId = String(r.source_update_id);
    if (r.revision_number !== null) u.revisionNumber = Number(r.revision_number);
    return u;
  });
}

export function upsertUpdatesRelational(
  db: DatabaseSync,
  tenantId: string,
  upserts: ReadonlyArray<{ id: string; sortOrder: number; item: UpdateItem }>
): void {
  if (upserts.length === 0) return;
  const stmt = db.prepare(
    `INSERT OR REPLACE INTO updates (
       tenant_id, id, external_id, title, update_type, vendor, category, bulletin_id, severity,
       cvss_score, known_exploited, known_ransomware_campaign, kev_due_date, epss_score,
       epss_percentile, threat_intel_updated_at, target_version, min_required_version,
       release_date, download_size_mb, source, superseded_by, reboot_required, service_disruption,
       upgrade_path_notes, download_url, expected_sha256, source_update_id, revision_number,
       support_status, eol_date, has_cwes, sort_order
     ) VALUES (
       ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
     )`
  );
  const insertList = db.prepare(
    'INSERT INTO update_list_values (tenant_id, update_id, list_kind, seq, value) VALUES (?, ?, ?, ?, ?)'
  );
  for (const rec of upserts) {
    const u = rec.item;
    stmt.run(
      tenantId, u.id, u.externalId, u.title, u.updateType, u.vendor ?? '', u.category ?? '',
      u.bulletinId ?? '', u.severity, u.cvssScore ?? 0, u.knownExploited ? 1 : 0,
      toBoolInt(u.knownRansomwareCampaign), u.kevDueDate ?? null, u.epssScore ?? null,
      u.epssPercentile ?? null, u.threatIntelUpdatedAt ?? null, u.targetVersion ?? '',
      u.minRequiredVersion ?? null, u.releaseDate ?? '', u.downloadSizeMb ?? 0,
      u.source ?? 'Manual Import', u.supersededBy ?? null, u.rebootRequired ? 1 : 0,
      u.serviceDisruption ? 1 : 0, u.upgradePathNotes ?? '', u.downloadUrl ?? null,
      u.expectedSha256 ?? null, u.sourceUpdateId ?? null, u.revisionNumber ?? null,
      u.supportStatus ?? 'Supported', u.eolDate ?? null, Array.isArray(u.cwes) ? 1 : 0, rec.sortOrder
    );
    const writeList = (kind: string, arr: string[] | undefined) => {
      if (!Array.isArray(arr)) return;
      for (let i = 0; i < arr.length; i++) insertList.run(tenantId, u.id, kind, i, String(arr[i]));
    };
    writeList('cve', u.cves);
    writeList('cwe', u.cwes);
    writeList('product', u.affectedProducts);
    writeList('intermediate', u.intermediateReleases);
    writeList('prereq', u.prerequisites);
  }
}

// ---------- Asset Updates ----------

export function loadAssetUpdatesRelational(db: DatabaseSync, tenantId: string): AssetUpdate[] {
  const rows = db
    .prepare('SELECT * FROM asset_updates WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  return rows.map((r) => ({
    id: String(r.id),
    assetId: String(r.asset_id),
    updateId: String(r.update_id),
    status: r.status as AssetUpdate['status'],
    evidence: String(r.evidence ?? ''),
    detectedVersion: (r.detected_version as string | null) ?? null,
    targetVersion: (r.target_version as string | null) ?? null,
    assessedAt: (r.assessed_at as string | null) ?? null,
    updatedAt: String(r.updated_at ?? ''),
    verifiedAt: (r.verified_at as string | null) ?? null,
    exclusionId: (r.exclusion_id as string | null) ?? null,
  }));
}

export function upsertAssetUpdatesRelational(
  db: DatabaseSync,
  tenantId: string,
  upserts: ReadonlyArray<{ id: string; sortOrder: number; item: AssetUpdate }>
): void {
  if (upserts.length === 0) return;
  const stmt = db.prepare(
    `INSERT OR REPLACE INTO asset_updates (
       tenant_id, id, asset_id, update_id, status, evidence, detected_version, target_version,
       assessed_at, updated_at, verified_at, exclusion_id, sort_order
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const rec of upserts) {
    const au = rec.item;
    stmt.run(
      tenantId, au.id, au.assetId, au.updateId, au.status, au.evidence ?? '',
      au.detectedVersion ?? null, au.targetVersion ?? null, au.assessedAt ?? null,
      au.updatedAt ?? '', au.verifiedAt ?? null, au.exclusionId ?? null, rec.sortOrder
    );
  }
}

// ---------- Audit Log ----------

export function loadAuditLogRelational(db: DatabaseSync, tenantId: string): AuditEvent[] {
  const rows = db
    .prepare('SELECT * FROM audit_log WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  return rows.map((r) => ({
    id: String(r.id),
    timestamp: String(r.timestamp),
    actorUserId: String(r.actor_user_id),
    actorName: String(r.actor_name ?? ''),
    actorRole: r.actor_role as AuditEvent['actorRole'],
    action: String(r.action),
    targetType: String(r.target_type),
    targetId: String(r.target_id),
    targetLabel: String(r.target_label ?? ''),
    previousValue: String(r.previous_value ?? ''),
    newValue: String(r.new_value ?? ''),
    reason: String(r.reason ?? ''),
    correlationId: String(r.correlation_id ?? ''),
  }));
}

export function upsertAuditLogRelational(
  db: DatabaseSync,
  tenantId: string,
  upserts: ReadonlyArray<{ id: string; sortOrder: number; item: AuditEvent }>
): void {
  if (upserts.length === 0) return;
  const stmt = db.prepare(
    `INSERT OR REPLACE INTO audit_log (
       tenant_id, id, timestamp, actor_user_id, actor_name, actor_role, action, target_type,
       target_id, target_label, previous_value, new_value, reason, correlation_id, sort_order
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const rec of upserts) {
    const ev = rec.item;
    stmt.run(
      tenantId, ev.id, ev.timestamp, ev.actorUserId ?? '', ev.actorName ?? '',
      ev.actorRole ?? 'Administrator', ev.action ?? '', ev.targetType ?? '',
      ev.targetId ?? '', ev.targetLabel ?? '', ev.previousValue ?? '',
      ev.newValue ?? '', ev.reason ?? '', ev.correlationId ?? '', rec.sortOrder
    );
  }
}

export { fromBoolInt, fromNullableBoolInt, groupByKey, toBoolInt };
