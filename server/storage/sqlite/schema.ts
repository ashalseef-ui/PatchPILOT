import type { DatabaseSync } from 'node:sqlite';
import type { PatchPilotDatabase } from '../../../shared/types/index.ts';

export const SQLITE_NORMALIZED_SCHEMA_VERSION = '2';

export type TenantCollectionKey = Exclude<
  keyof PatchPilotDatabase,
  | 'users'
  | 'assets'
  | 'installedSoftware'
  | 'updates'
  | 'assetUpdates'
  | 'auditLog'
  | 'settings'
  | 'acknowledgedAlerts'
  | 'lastAutoGroupUndo'
  | 'wizardProgress'
>;

const TENANT_COLLECTION_KEY_MAP: Record<TenantCollectionKey, true> = {
  stagedPatches: true,
  customUpdateSources: true,
  maintenanceWindows: true,
  deployments: true,
  deploymentTargets: true,
  approvals: true,
  exclusions: true,
  connectors: true,
  jobs: true,
  jobEvents: true,
  configurationBackups: true,
  credentialRefs: true,
  savedFilters: true,
  trendHistory: true,
  autoGroupRules: true,
  discoveryProfiles: true,
  domainScanJobs: true,
  uninstallJobs: true,
  quarantinedPatches: true,
};

export const TENANT_COLLECTION_KEYS: ReadonlyArray<TenantCollectionKey> = Object.keys(
  TENANT_COLLECTION_KEY_MAP
) as TenantCollectionKey[];

export function tableExists(db: DatabaseSync, tableName: string): boolean {
  const row = db
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?")
    .get(tableName) as { name: string } | undefined;
  return Boolean(row?.name);
}

export function tableHasColumn(db: DatabaseSync, tableName: string, columnName: string): boolean {
  if (!tableExists(db, tableName)) return false;
  const cols = db.prepare(`PRAGMA table_info("${tableName.replace(/"/g, '""')}")`).all() as Array<{
    name: string;
  }>;
  return cols.some((c) => c.name === columnName);
}

export function applySqlitePragmas(db: DatabaseSync): void {
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA busy_timeout = 5000;
    PRAGMA foreign_keys = ON;
    PRAGMA wal_autocheckpoint = 1000;
    PRAGMA temp_store = MEMORY;
    PRAGMA cache_size = -32000;
    PRAGMA mmap_size = 134217728;
  `);
}

export const NORMALIZED_SCHEMA_SQL = `
  CREATE TABLE IF NOT EXISTS platform_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    subscription_status TEXT NOT NULL,
    billing_email TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS tenant_sso_config (
    tenant_id TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 0,
    provider TEXT NOT NULL DEFAULT 'OIDC',
    issuer_url TEXT NOT NULL DEFAULT '',
    client_id TEXT NOT NULL DEFAULT '',
    domain_hint TEXT NOT NULL DEFAULT '',
    enforce_sso INTEGER NOT NULL DEFAULT 0,
    default_role TEXT NOT NULL DEFAULT 'Read-only user',
    has_client_secret INTEGER NOT NULL DEFAULT 0,
    last_tested_at TEXT,
    last_test_status TEXT,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS user_credentials (
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    token_version INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL,
    last_login_at TEXT,
    reset_token_hash TEXT,
    reset_token_expires_at TEXT,
    PRIMARY KEY (tenant_id, user_id)
  );
  CREATE INDEX IF NOT EXISTS idx_user_credentials_email ON user_credentials (email);

  CREATE TABLE IF NOT EXISTS revoked_sessions (
    jti TEXT PRIMARY KEY,
    expires_at_ms INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS connector_registry (
    connector_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    token_version INTEGER NOT NULL,
    site TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS tenant_settings (
    tenant_id TEXT PRIMARY KEY,
    org_name TEXT NOT NULL,
    require_second_approver_critical INTEGER NOT NULL DEFAULT 0,
    require_second_approver_prod_infra INTEGER NOT NULL DEFAULT 0,
    require_backup_before_firmware INTEGER NOT NULL DEFAULT 0,
    default_failure_threshold_percent REAL NOT NULL DEFAULT 25,
    stale_asset_hours REAL NOT NULL DEFAULT 24,
    connector_token_ttl_minutes REAL NOT NULL DEFAULT 60,
    alert_email_recipients TEXT NOT NULL DEFAULT '',
    alert_webhook_enabled INTEGER NOT NULL DEFAULT 0,
    alert_webhook_url TEXT NOT NULL DEFAULT '',
    alert_last_dispatch_at TEXT,
    alert_last_dispatch_status TEXT,
    alert_on_kev_missing INTEGER NOT NULL DEFAULT 1,
    alert_on_deployment_failure INTEGER NOT NULL DEFAULT 1,
    alert_on_stale_connector INTEGER NOT NULL DEFAULT 1,
    local_patch_repo_path TEXT NOT NULL DEFAULT './patch-repository',
    patch_repo_mode TEXT NOT NULL DEFAULT 'local',
    shared_patch_folder_path TEXT NOT NULL DEFAULT '',
    organize_by_update_folders INTEGER NOT NULL DEFAULT 0,
    prefer_local_patch_repo INTEGER NOT NULL DEFAULT 1,
    require_central_repo_only INTEGER NOT NULL DEFAULT 0,
    require_staged_package_checksum INTEGER NOT NULL DEFAULT 1,
    require_authenticode_signature INTEGER NOT NULL DEFAULT 0,
    auto_rollback_on_failure INTEGER NOT NULL DEFAULT 0,
    manual_scan_only INTEGER NOT NULL DEFAULT 1,
    audit_retention_days INTEGER NOT NULL DEFAULT 365,
    risk_sla_critical INTEGER NOT NULL DEFAULT 7,
    risk_sla_high INTEGER NOT NULL DEFAULT 14,
    risk_sla_medium INTEGER NOT NULL DEFAULT 30,
    risk_sla_low INTEGER NOT NULL DEFAULT 90,
    auto_sync_feeds_hours REAL NOT NULL DEFAULT 0,
    last_feed_sync_at TEXT,
    last_good_feed_sync_at TEXT,
    last_feed_sync_status TEXT,
    last_feed_sync_error TEXT,
    feed_stale INTEGER NOT NULL DEFAULT 0,
    auto_discovery_interval_hours REAL,
    auto_discovery_cidrs TEXT,
    auto_import_discovered_hosts INTEGER,
    last_auto_discovery_at TEXT,
    last_auto_discovery_summary TEXT,
    post_patch_reboot_mode TEXT,
    require_restore_point_before_os_patch INTEGER,
    suspend_bitlocker_for_firmware INTEGER,
    require_reboot_approval INTEGER,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS tenant_acknowledged_alerts (
    tenant_id TEXT NOT NULL,
    alert_key TEXT NOT NULL,
    acknowledged_by TEXT NOT NULL,
    acknowledged_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, alert_key)
  );

  CREATE TABLE IF NOT EXISTS tenant_wizard_progress (
    tenant_id TEXT PRIMARY KEY,
    last_step_id TEXT NOT NULL,
    credentials_pending INTEGER,
    completed_at TEXT,
    saved_at TEXT
  );

  CREATE TABLE IF NOT EXISTS tenant_wizard_skipped_steps (
    tenant_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    step_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, seq),
    FOREIGN KEY (tenant_id) REFERENCES tenant_wizard_progress(tenant_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS tenant_auto_group_undo (
    tenant_id TEXT PRIMARY KEY,
    id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    strategy_label TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS tenant_auto_group_undo_entries (
    tenant_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    asset_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    previous_group_tag TEXT NOT NULL,
    PRIMARY KEY (tenant_id, seq),
    FOREIGN KEY (tenant_id) REFERENCES tenant_auto_group_undo(tenant_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS users (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    email TEXT NOT NULL,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    department TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    password_set INTEGER NOT NULL DEFAULT 0,
    last_login_at TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_users_tenant_email ON users (tenant_id, email);

  CREATE TABLE IF NOT EXISTS assets (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    mac_address TEXT NOT NULL DEFAULT '',
    serial_number TEXT NOT NULL DEFAULT '',
    asset_type TEXT NOT NULL,
    manufacturer TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    os_or_firmware_version TEXT NOT NULL DEFAULT '',
    site TEXT NOT NULL,
    department TEXT NOT NULL,
    owner TEXT NOT NULL DEFAULT '',
    environment TEXT NOT NULL,
    criticality TEXT NOT NULL,
    maintenance_group TEXT NOT NULL DEFAULT '',
    group_tag TEXT,
    sub_group_tag TEXT,
    internet_facing INTEGER,
    last_discovery_at TEXT,
    last_check_in_at TEXT,
    last_scan_at TEXT,
    last_successful_update_at TEXT,
    connection_method TEXT NOT NULL DEFAULT 'Manual / CSV',
    connector_id TEXT NOT NULL DEFAULT '',
    connector_health TEXT NOT NULL,
    discovery_error TEXT,
    support_status TEXT NOT NULL,
    eol_date TEXT,
    warranty_end_date TEXT,
    purchase_date TEXT,
    credential_ref_id TEXT,
    pending_updates_scanned_at TEXT,
    pending_updates_note TEXT,
    pending_updates_wua_ok INTEGER,
    pending_updates_reboot_pending INTEGER,
    has_ad_metadata INTEGER NOT NULL DEFAULT 0,
    ad_distinguished_name TEXT,
    ad_ou_path TEXT,
    ad_domain TEXT,
    ad_site TEXT,
    ad_department TEXT,
    ad_description TEXT,
    ad_managed_by TEXT,
    ad_last_logon TEXT,
    has_pending_updates INTEGER NOT NULL DEFAULT 0,
    has_tags INTEGER NOT NULL DEFAULT 0,
    has_ad_security_groups INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_assets_tenant_hostname ON assets (tenant_id, hostname);
  CREATE INDEX IF NOT EXISTS idx_assets_tenant_site ON assets (tenant_id, site);
  CREATE INDEX IF NOT EXISTS idx_assets_tenant_group ON assets (tenant_id, group_tag);
  CREATE INDEX IF NOT EXISTS idx_assets_tenant_health ON assets (tenant_id, connector_health);
  CREATE INDEX IF NOT EXISTS idx_assets_tenant_cred ON assets (tenant_id, credential_ref_id);
  CREATE INDEX IF NOT EXISTS idx_assets_tenant_last_scan ON assets (tenant_id, last_scan_at);
  CREATE INDEX IF NOT EXISTS idx_assets_tenant_eol ON assets (tenant_id, eol_date);

  CREATE TABLE IF NOT EXISTS asset_ip_addresses (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    ip_address TEXT NOT NULL,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets(tenant_id, id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_asset_ips_lookup ON asset_ip_addresses (tenant_id, ip_address);

  CREATE TABLE IF NOT EXISTS asset_tags (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    tag TEXT NOT NULL,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets(tenant_id, id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_asset_tags_lookup ON asset_tags (tenant_id, tag);

  CREATE TABLE IF NOT EXISTS asset_ad_security_groups (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    group_name TEXT NOT NULL,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_hardware (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    system_manufacturer TEXT,
    system_model TEXT,
    system_family TEXT,
    chassis_type TEXT,
    domain_or_workgroup TEXT,
    cpu_model TEXT NOT NULL DEFAULT '',
    cpu_manufacturer TEXT,
    cpu_socket TEXT,
    cpu_cores INTEGER NOT NULL DEFAULT 0,
    cpu_threads INTEGER NOT NULL DEFAULT 0,
    cpu_speed_mhz REAL NOT NULL DEFAULT 0,
    cpu_max_clock_mhz REAL,
    architecture TEXT NOT NULL DEFAULT '',
    ram_total_mb REAL NOT NULL DEFAULT 0,
    ram_total_gb REAL NOT NULL DEFAULT 0,
    ram_available_gb REAL,
    has_battery INTEGER NOT NULL DEFAULT 0,
    battery_charge_percent REAL,
    battery_status TEXT,
    battery_design_capacity_mwh REAL,
    bios_vendor TEXT,
    bios_version TEXT,
    bios_release_date TEXT,
    board_manufacturer TEXT,
    board_product TEXT,
    board_serial TEXT,
    system_uuid TEXT,
    os_name TEXT NOT NULL DEFAULT '',
    os_version TEXT NOT NULL DEFAULT '',
    os_build TEXT,
    os_display_version TEXT,
    os_install_date TEXT,
    kernel_version TEXT NOT NULL DEFAULT '',
    uptime_hours REAL NOT NULL DEFAULT 0,
    platform TEXT NOT NULL DEFAULT '',
    virtualization TEXT,
    collected_at TEXT NOT NULL DEFAULT '',
    has_ram_modules INTEGER NOT NULL DEFAULT 0,
    has_physical_disks INTEGER NOT NULL DEFAULT 0,
    has_gpus INTEGER NOT NULL DEFAULT 0,
    has_drivers INTEGER NOT NULL DEFAULT 0,
    has_warnings INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, asset_id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_hw_disks (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    mount TEXT NOT NULL,
    device TEXT NOT NULL,
    label TEXT,
    filesystem TEXT NOT NULL,
    total_gb REAL NOT NULL,
    used_gb REAL NOT NULL,
    free_gb REAL NOT NULL,
    used_percent REAL,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES asset_hardware(tenant_id, asset_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_hw_physical_disks (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    model TEXT NOT NULL,
    media_type TEXT NOT NULL,
    bus_type TEXT NOT NULL,
    size_gb REAL NOT NULL,
    serial_number TEXT,
    health_status TEXT,
    firmware_version TEXT,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES asset_hardware(tenant_id, asset_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_hw_memory_modules (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    slot TEXT NOT NULL,
    capacity_gb REAL NOT NULL,
    speed_mhz REAL,
    memory_type TEXT NOT NULL,
    manufacturer TEXT,
    part_number TEXT,
    serial_number TEXT,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES asset_hardware(tenant_id, asset_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_hw_gpus (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    name TEXT NOT NULL,
    vendor TEXT,
    vram_mb REAL,
    driver_version TEXT,
    driver_date TEXT,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES asset_hardware(tenant_id, asset_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_hw_drivers (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    device_name TEXT NOT NULL,
    device_class TEXT,
    provider TEXT,
    driver_version TEXT,
    driver_date TEXT,
    signer TEXT,
    inf_name TEXT,
    hardware_id TEXT,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES asset_hardware(tenant_id, asset_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_hw_nics (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    ip TEXT NOT NULL,
    mac TEXT NOT NULL,
    family TEXT NOT NULL,
    internal INTEGER NOT NULL DEFAULT 0,
    speed_mbps REAL,
    status TEXT,
    gateway TEXT,
    has_dns_servers INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES asset_hardware(tenant_id, asset_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_hw_nic_dns (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    nic_seq INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    server_ip TEXT NOT NULL,
    PRIMARY KEY (tenant_id, asset_id, nic_seq, seq),
    FOREIGN KEY (tenant_id, asset_id, nic_seq) REFERENCES asset_hw_nics(tenant_id, asset_id, seq) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_hw_list_values (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    list_kind TEXT NOT NULL,
    seq INTEGER NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (tenant_id, asset_id, list_kind, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES asset_hardware(tenant_id, asset_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS asset_pending_updates (
    tenant_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    id TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    current_version TEXT,
    available_version TEXT,
    kb_id TEXT,
    severity TEXT,
    source TEXT NOT NULL,
    reboot_required INTEGER,
    source_update_id TEXT,
    revision_number INTEGER,
    max_download_size_bytes INTEGER,
    PRIMARY KEY (tenant_id, asset_id, seq),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets(tenant_id, id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_pending_updates_kb ON asset_pending_updates (tenant_id, kb_id);

  CREATE TABLE IF NOT EXISTS installed_software (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    name TEXT NOT NULL,
    vendor TEXT NOT NULL,
    version TEXT NOT NULL,
    install_date TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    source_category TEXT,
    architecture TEXT,
    install_path TEXT,
    size_mb REAL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_software_tenant_asset ON installed_software (tenant_id, asset_id);
  CREATE INDEX IF NOT EXISTS idx_software_tenant_name ON installed_software (tenant_id, name);

  CREATE TABLE IF NOT EXISTS updates (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    external_id TEXT NOT NULL,
    title TEXT NOT NULL,
    update_type TEXT NOT NULL,
    vendor TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT '',
    bulletin_id TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL,
    cvss_score REAL NOT NULL DEFAULT 0,
    known_exploited INTEGER NOT NULL DEFAULT 0,
    known_ransomware_campaign INTEGER,
    kev_due_date TEXT,
    epss_score REAL,
    epss_percentile REAL,
    threat_intel_updated_at TEXT,
    target_version TEXT NOT NULL DEFAULT '',
    min_required_version TEXT,
    release_date TEXT NOT NULL,
    download_size_mb REAL NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT 'Manual Import',
    superseded_by TEXT,
    reboot_required INTEGER NOT NULL DEFAULT 0,
    service_disruption INTEGER NOT NULL DEFAULT 0,
    upgrade_path_notes TEXT NOT NULL DEFAULT '',
    download_url TEXT,
    expected_sha256 TEXT,
    source_update_id TEXT,
    revision_number INTEGER,
    support_status TEXT NOT NULL DEFAULT 'Supported',
    eol_date TEXT,
    has_cwes INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_updates_tenant_external ON updates (tenant_id, external_id);
  CREATE INDEX IF NOT EXISTS idx_updates_tenant_sev ON updates (tenant_id, severity);

  CREATE TABLE IF NOT EXISTS update_list_values (
    tenant_id TEXT NOT NULL,
    update_id TEXT NOT NULL,
    list_kind TEXT NOT NULL,
    seq INTEGER NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (tenant_id, update_id, list_kind, seq),
    FOREIGN KEY (tenant_id, update_id) REFERENCES updates(tenant_id, id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_update_list_lookup ON update_list_values (tenant_id, list_kind, value);

  CREATE TABLE IF NOT EXISTS asset_updates (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    update_id TEXT NOT NULL,
    status TEXT NOT NULL,
    evidence TEXT NOT NULL DEFAULT '',
    detected_version TEXT,
    target_version TEXT,
    assessed_at TEXT,
    updated_at TEXT NOT NULL,
    verified_at TEXT,
    exclusion_id TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_asset_updates_tenant_asset ON asset_updates (tenant_id, asset_id);
  CREATE INDEX IF NOT EXISTS idx_asset_updates_tenant_update ON asset_updates (tenant_id, update_id);
  CREATE INDEX IF NOT EXISTS idx_asset_updates_tenant_status ON asset_updates (tenant_id, status);

  CREATE TABLE IF NOT EXISTS audit_log (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    actor_user_id TEXT NOT NULL,
    actor_name TEXT NOT NULL DEFAULT '',
    actor_role TEXT NOT NULL DEFAULT 'Administrator',
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    target_label TEXT NOT NULL DEFAULT '',
    previous_value TEXT NOT NULL DEFAULT '',
    new_value TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    correlation_id TEXT NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_audit_tenant_ts ON audit_log (tenant_id, timestamp);
  CREATE INDEX IF NOT EXISTS idx_audit_tenant_ts_desc ON audit_log (tenant_id, timestamp DESC);
  CREATE INDEX IF NOT EXISTS idx_audit_tenant_action ON audit_log (tenant_id, action);

  CREATE TABLE IF NOT EXISTS staged_patches (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    update_id TEXT,
    external_id TEXT NOT NULL DEFAULT '',
    filename TEXT NOT NULL,
    relative_path TEXT,
    folder_name TEXT,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL DEFAULT '',
    source_type TEXT NOT NULL DEFAULT 'Manual Local File',
    source_url TEXT,
    source_update_id TEXT,
    revision_number INTEGER,
    staged_at TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_staged_patches_update ON staged_patches (tenant_id, update_id);

  CREATE TABLE IF NOT EXISTS quarantined_patches (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    update_id TEXT,
    external_id TEXT NOT NULL DEFAULT '',
    filename TEXT NOT NULL,
    quarantine_path TEXT NOT NULL,
    expected_sha256 TEXT,
    actual_sha256 TEXT,
    reason TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    quarantined_at TEXT NOT NULL,
    terminal_failure INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS custom_update_sources (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    category TEXT NOT NULL,
    label TEXT NOT NULL,
    host_pattern TEXT NOT NULL,
    url TEXT,
    description TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT 'HTTPS',
    allow_binary_download INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS maintenance_windows (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    asset_group TEXT NOT NULL DEFAULT '',
    recurrence TEXT NOT NULL DEFAULT 'Weekly',
    day_of_week TEXT NOT NULL DEFAULT 'Sunday',
    start_time TEXT NOT NULL DEFAULT '00:00',
    end_time TEXT NOT NULL DEFAULT '04:00',
    next_run_at TEXT NOT NULL DEFAULT '',
    timezone TEXT NOT NULL DEFAULT 'UTC',
    max_concurrent_jobs INTEGER NOT NULL DEFAULT 10,
    failure_threshold_percent REAL NOT NULL DEFAULT 25,
    reboot_coordination TEXT NOT NULL DEFAULT 'Automatic',
    sequencing_strategy TEXT NOT NULL DEFAULT 'Parallel',
    active INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS maintenance_window_lists (
    tenant_id TEXT NOT NULL,
    window_id TEXT NOT NULL,
    list_kind TEXT NOT NULL,
    seq INTEGER NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (tenant_id, window_id, list_kind, seq),
    FOREIGN KEY (tenant_id, window_id) REFERENCES maintenance_windows(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS deployments (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    update_id TEXT NOT NULL,
    maintenance_window_id TEXT,
    status TEXT NOT NULL,
    requested_by_user_id TEXT NOT NULL DEFAULT '',
    requested_by_name TEXT NOT NULL DEFAULT '',
    outside_window_override INTEGER NOT NULL DEFAULT 0,
    override_reason TEXT,
    require_pre_backup INTEGER NOT NULL DEFAULT 0,
    adapter_mode TEXT NOT NULL DEFAULT 'Direct Network Probe',
    created_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    failure_count INTEGER NOT NULL DEFAULT 0,
    success_count INTEGER NOT NULL DEFAULT 0,
    paused_reason TEXT,
    rollback_plan TEXT NOT NULL DEFAULT '',
    validation_summary TEXT NOT NULL DEFAULT '',
    unsaved_error TEXT,
    unsaved_at TEXT,
    requires_credential_reentry INTEGER,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_deployments_tenant_status ON deployments (tenant_id, status);
  CREATE INDEX IF NOT EXISTS idx_deployments_tenant_update ON deployments (tenant_id, update_id);

  CREATE TABLE IF NOT EXISTS deployment_execution_summaries (
    tenant_id TEXT NOT NULL,
    deployment_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    initiated_by_user_id TEXT NOT NULL DEFAULT '',
    initiated_by_name TEXT NOT NULL DEFAULT '',
    initiated_at TEXT NOT NULL,
    completed_at TEXT,
    timeout_per_device_ms INTEGER NOT NULL DEFAULT 0,
    deferred_retry_delay_ms INTEGER NOT NULL DEFAULT 0,
    overall_status TEXT NOT NULL,
    succeeded_count INTEGER NOT NULL DEFAULT 0,
    reboot_required_count INTEGER NOT NULL DEFAULT 0,
    unverified_count INTEGER,
    not_executed_count INTEGER,
    deferred_count INTEGER NOT NULL DEFAULT 0,
    skipped_count INTEGER NOT NULL DEFAULT 0,
    skipped_excluded_count INTEGER,
    failed_count INTEGER NOT NULL DEFAULT 0,
    auth_failed_count INTEGER,
    safety_failed_count INTEGER,
    exec_failed_count INTEGER,
    wake_timeout_count INTEGER,
    queued_count INTEGER NOT NULL DEFAULT 0,
    retried_count INTEGER NOT NULL DEFAULT 0,
    auto_rollback_triggered INTEGER,
    root_cause_summary TEXT,
    requires_credential_reentry INTEGER,
    unsaved_error TEXT,
    unsaved_at TEXT,
    PRIMARY KEY (tenant_id, deployment_id),
    FOREIGN KEY (tenant_id, deployment_id) REFERENCES deployments(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS deployment_execution_targets (
    tenant_id TEXT NOT NULL,
    deployment_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    asset_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    status TEXT NOT NULL,
    adapter_used TEXT NOT NULL DEFAULT '',
    attempts_made INTEGER NOT NULL DEFAULT 0,
    login_attempts INTEGER,
    failure_type TEXT,
    skipped_excluded INTEGER,
    retried_transient_error INTEGER NOT NULL DEFAULT 0,
    deferred_retry_scheduled_at TEXT,
    deferred_retry_attempted INTEGER NOT NULL DEFAULT 0,
    verified_installed INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    completed_at TEXT,
    has_safety_check INTEGER NOT NULL DEFAULT 0,
    sc_safe INTEGER,
    sc_deferrable INTEGER,
    sc_pending_shutdown INTEGER,
    sc_pending_reboot INTEGER,
    sc_installer_lock_active INTEGER,
    sc_lock_details TEXT,
    sc_disk_ok INTEGER,
    sc_disk_reason TEXT,
    sc_bitlocker_suspended INTEGER,
    sc_bitlocker_status TEXT,
    sc_restore_point_status TEXT,
    sc_restore_point_detail TEXT,
    sc_checked_at TEXT,
    sc_reason TEXT,
    PRIMARY KEY (tenant_id, deployment_id, seq),
    FOREIGN KEY (tenant_id, deployment_id) REFERENCES deployment_execution_summaries(tenant_id, deployment_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS deployment_rollback_summaries (
    tenant_id TEXT NOT NULL,
    deployment_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    initiated_by_user_id TEXT NOT NULL DEFAULT '',
    initiated_by_name TEXT NOT NULL DEFAULT '',
    initiated_at TEXT NOT NULL,
    completed_at TEXT,
    reason TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL,
    overall_status TEXT NOT NULL,
    reverted_count INTEGER NOT NULL DEFAULT 0,
    reboot_required_count INTEGER NOT NULL DEFAULT 0,
    queued_count INTEGER NOT NULL DEFAULT 0,
    cancelled_count INTEGER NOT NULL DEFAULT 0,
    failed_count INTEGER NOT NULL DEFAULT 0,
    skipped_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, deployment_id),
    FOREIGN KEY (tenant_id, deployment_id) REFERENCES deployments(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS deployment_rollback_targets (
    tenant_id TEXT NOT NULL,
    deployment_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    asset_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    status TEXT NOT NULL,
    mode TEXT NOT NULL,
    adapter_used TEXT NOT NULL DEFAULT '',
    command_executed TEXT,
    verified_reverted INTEGER NOT NULL DEFAULT 0,
    reboot_required INTEGER NOT NULL DEFAULT 0,
    pre_backup_id TEXT,
    previous_version TEXT,
    error TEXT,
    completed_at TEXT,
    PRIMARY KEY (tenant_id, deployment_id, seq),
    FOREIGN KEY (tenant_id, deployment_id) REFERENCES deployment_rollback_summaries(tenant_id, deployment_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS deployment_reboot_summaries (
    tenant_id TEXT NOT NULL,
    deployment_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    strategy TEXT NOT NULL,
    batch_size INTEGER NOT NULL DEFAULT 1,
    delay_seconds INTEGER NOT NULL DEFAULT 0,
    initiated_by_user_id TEXT NOT NULL DEFAULT '',
    initiated_by_name TEXT NOT NULL DEFAULT '',
    initiated_at TEXT NOT NULL,
    completed_at TEXT,
    overall_status TEXT NOT NULL,
    rebooted_and_verified_count INTEGER NOT NULL DEFAULT 0,
    triggered_count INTEGER NOT NULL DEFAULT 0,
    suppressed_count INTEGER NOT NULL DEFAULT 0,
    failed_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, deployment_id),
    FOREIGN KEY (tenant_id, deployment_id) REFERENCES deployments(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS deployment_reboot_targets (
    tenant_id TEXT NOT NULL,
    deployment_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    asset_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    wave INTEGER,
    status TEXT NOT NULL,
    mode TEXT NOT NULL,
    reboot_issued INTEGER NOT NULL DEFAULT 0,
    verified_installed INTEGER NOT NULL DEFAULT 0,
    detail TEXT,
    error TEXT,
    completed_at TEXT,
    PRIMARY KEY (tenant_id, deployment_id, seq),
    FOREIGN KEY (tenant_id, deployment_id) REFERENCES deployment_reboot_summaries(tenant_id, deployment_id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS deployment_targets (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    deployment_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    status TEXT NOT NULL,
    progress_percent REAL NOT NULL DEFAULT 0,
    pre_backup_id TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    login_attempts INTEGER,
    failure_type TEXT,
    skipped_excluded INTEGER,
    wol_attempted_at TEXT,
    wol_deadline_at TEXT,
    last_error TEXT,
    verified_by_scan_at TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_deploy_targets_dep ON deployment_targets (tenant_id, deployment_id);
  CREATE INDEX IF NOT EXISTS idx_deploy_targets_asset ON deployment_targets (tenant_id, asset_id);

  CREATE TABLE IF NOT EXISTS approvals (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    deployment_id TEXT NOT NULL,
    update_id TEXT NOT NULL,
    target_count INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL,
    required_approvals INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    requested_by_user_id TEXT NOT NULL DEFAULT '',
    requested_by_name TEXT NOT NULL DEFAULT '',
    requested_at TEXT NOT NULL,
    proposed_targets_summary TEXT NOT NULL DEFAULT '',
    maintenance_window_summary TEXT NOT NULL DEFAULT '',
    rollback_plan TEXT NOT NULL DEFAULT '',
    validation_results TEXT NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_approvals_dep ON approvals (tenant_id, deployment_id);
  CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals (tenant_id, status);

  CREATE TABLE IF NOT EXISTS approval_decisions (
    tenant_id TEXT NOT NULL,
    approval_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    approver_user_id TEXT NOT NULL,
    approver_name TEXT NOT NULL,
    approver_role TEXT NOT NULL,
    decision TEXT NOT NULL,
    comment TEXT NOT NULL DEFAULT '',
    decided_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, approval_id, seq),
    FOREIGN KEY (tenant_id, approval_id) REFERENCES approvals(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS exclusions (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    update_id TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    owner TEXT NOT NULL DEFAULT '',
    approved_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    status TEXT,
    requested_by_user_id TEXT,
    requested_by_name TEXT,
    approver_user_id TEXT,
    approved_at TEXT,
    sole_admin_auto_approved INTEGER,
    rejected_reason TEXT,
    expired_at TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_exclusions_asset_update ON exclusions (tenant_id, asset_id, update_id);

  CREATE TABLE IF NOT EXISTS connectors (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    site TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    auth_mode TEXT NOT NULL DEFAULT '',
    token_expires_at TEXT NOT NULL DEFAULT '',
    last_heartbeat_at TEXT NOT NULL DEFAULT '',
    managed_asset_count INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS connector_capabilities (
    tenant_id TEXT NOT NULL,
    connector_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    capability TEXT NOT NULL,
    PRIMARY KEY (tenant_id, connector_id, seq),
    FOREIGN KEY (tenant_id, connector_id) REFERENCES connectors(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS jobs (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    deployment_id TEXT,
    connector_id TEXT NOT NULL,
    job_type TEXT NOT NULL,
    state TEXT NOT NULL,
    idempotency_key TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_retries INTEGER NOT NULL DEFAULT 0,
    timeout_seconds INTEGER NOT NULL DEFAULT 0,
    credential_ref_id TEXT,
    has_staged_patch INTEGER NOT NULL DEFAULT 0,
    sp_filename TEXT,
    sp_sha256 TEXT,
    sp_download_path TEXT,
    has_uninstall_payload INTEGER NOT NULL DEFAULT 0,
    up_uninstall_job_id TEXT,
    up_package_name TEXT,
    up_source_category TEXT,
    has_rollback_payload INTEGER NOT NULL DEFAULT 0,
    rp_deployment_id TEXT,
    rp_update_id TEXT,
    rp_external_id TEXT,
    rp_package_name TEXT,
    rp_kb_id TEXT,
    rp_previous_version TEXT,
    rp_source_category TEXT,
    rp_pre_backup_id TEXT,
    rp_pre_backup_checksum_sha256 TEXT,
    rp_reason TEXT,
    has_target_asset_ids INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_jobs_connector_state ON jobs (tenant_id, connector_id, state);

  CREATE TABLE IF NOT EXISTS job_target_assets (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    asset_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, job_id, seq),
    FOREIGN KEY (tenant_id, job_id) REFERENCES jobs(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS job_events (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    deployment_id TEXT,
    asset_id TEXT,
    timestamp TEXT NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_job_events_job ON job_events (tenant_id, job_id);

  CREATE TABLE IF NOT EXISTS configuration_backups (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    size_kb REAL NOT NULL DEFAULT 0,
    checksum_sha256 TEXT NOT NULL DEFAULT '',
    config_summary TEXT NOT NULL DEFAULT '',
    triggered_by TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_config_backups_asset ON configuration_backups (tenant_id, asset_id);

  CREATE TABLE IF NOT EXISTS credential_refs (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    protocol TEXT NOT NULL,
    category TEXT,
    auth_type TEXT,
    username TEXT,
    domain TEXT,
    port INTEGER,
    use_tls INTEGER,
    privilege_escalation TEXT,
    has_snmp_config INTEGER NOT NULL DEFAULT 0,
    snmp_security_level TEXT,
    snmp_auth_protocol TEXT,
    snmp_priv_protocol TEXT,
    snmp_context_name TEXT,
    endpoint_url TEXT,
    scope TEXT NOT NULL DEFAULT '',
    rotation_interval_days INTEGER,
    expires_at TEXT,
    rotated_at TEXT NOT NULL,
    vault_key_id TEXT NOT NULL,
    secret_present INTEGER,
    key_version INTEGER,
    fingerprint TEXT,
    last_verified_at TEXT,
    last_verified_status TEXT,
    last_verified_detail TEXT,
    created_at TEXT,
    has_target_asset_types INTEGER NOT NULL DEFAULT 0,
    has_target_sites INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS credential_ref_lists (
    tenant_id TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    list_kind TEXT NOT NULL,
    seq INTEGER NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (tenant_id, credential_id, list_kind, seq),
    FOREIGN KEY (tenant_id, credential_id) REFERENCES credential_refs(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS saved_filters (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    view TEXT NOT NULL,
    name TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS saved_filter_criteria (
    tenant_id TEXT NOT NULL,
    filter_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    criteria_key TEXT NOT NULL,
    criteria_value TEXT NOT NULL,
    PRIMARY KEY (tenant_id, filter_id, seq),
    FOREIGN KEY (tenant_id, filter_id) REFERENCES saved_filters(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS trend_history (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    date TEXT NOT NULL,
    compliance_percent REAL NOT NULL DEFAULT 0,
    compliant_pairs INTEGER NOT NULL DEFAULT 0,
    non_compliant_pairs INTEGER NOT NULL DEFAULT 0,
    excluded_pairs INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );
  CREATE INDEX IF NOT EXISTS idx_trend_tenant_date ON trend_history (tenant_id, date);

  CREATE TABLE IF NOT EXISTS auto_group_rules (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    field TEXT NOT NULL,
    op TEXT NOT NULL,
    pattern TEXT NOT NULL,
    target_group TEXT NOT NULL,
    add_tag TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS discovery_profiles (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    req_mode TEXT NOT NULL,
    req_domain TEXT,
    req_ou_filter TEXT,
    req_cidr TEXT,
    req_max_hosts INTEGER,
    req_probe_ports INTEGER,
    req_timeout_ms INTEGER,
    req_concurrency INTEGER,
    req_delay_ms INTEGER,
    req_port_probe_mode TEXT,
    req_include_disabled INTEGER,
    req_windows_only INTEGER,
    req_ad_credential_ref_id TEXT,
    req_has_ports INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_run_at TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS discovery_profile_ports (
    tenant_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    port INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, profile_id, seq),
    FOREIGN KEY (tenant_id, profile_id) REFERENCES discovery_profiles(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS domain_scan_jobs (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    label TEXT NOT NULL DEFAULT '',
    req_mode TEXT NOT NULL DEFAULT 'both',
    req_domain TEXT,
    req_ou_filter TEXT,
    req_cidr TEXT,
    req_max_hosts INTEGER,
    req_probe_ports INTEGER,
    req_timeout_ms INTEGER,
    req_concurrency INTEGER,
    req_delay_ms INTEGER,
    req_port_probe_mode TEXT,
    req_include_disabled INTEGER,
    req_windows_only INTEGER,
    req_ad_credential_ref_id TEXT,
    req_has_ports INTEGER NOT NULL DEFAULT 0,
    total_found INTEGER NOT NULL DEFAULT 0,
    reachable_count INTEGER NOT NULL DEFAULT 0,
    new_count INTEGER NOT NULL DEFAULT 0,
    existing_count INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    has_progress INTEGER NOT NULL DEFAULT 0,
    prog_checked INTEGER,
    prog_total INTEGER,
    prog_found INTEGER,
    prog_phase TEXT,
    has_result INTEGER NOT NULL DEFAULT 0,
    res_mode TEXT,
    res_domain_queried TEXT,
    res_cidr_scanned TEXT,
    res_total_found INTEGER,
    res_reachable_count INTEGER,
    res_new_count INTEGER,
    res_existing_count INTEGER,
    res_skipped_non_windows_count INTEGER,
    res_duration_ms INTEGER,
    res_scanned_at TEXT,
    res_total_targets_checked INTEGER,
    res_aborted INTEGER,
    res_port_probing_enabled INTEGER,
    res_has_skipped_hosts INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS domain_scan_job_ports (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    port INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, job_id, seq),
    FOREIGN KEY (tenant_id, job_id) REFERENCES domain_scan_jobs(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS domain_scan_warnings (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    seq INTEGER NOT NULL,
    warning TEXT NOT NULL,
    PRIMARY KEY (tenant_id, job_id, scope, seq),
    FOREIGN KEY (tenant_id, job_id) REFERENCES domain_scan_jobs(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS domain_scan_hosts (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    host_bucket TEXT NOT NULL,
    seq INTEGER NOT NULL,
    id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    fqdn TEXT,
    ip TEXT,
    os_hint TEXT NOT NULL DEFAULT '',
    os_version TEXT,
    suggested_asset_type TEXT NOT NULL,
    ou_group TEXT NOT NULL DEFAULT '',
    sub_group TEXT,
    ou_path TEXT,
    distinguished_name TEXT,
    domain TEXT,
    ad_site TEXT,
    ad_department TEXT,
    ad_description TEXT,
    ad_managed_by TEXT,
    last_logon TEXT,
    reachable INTEGER NOT NULL DEFAULT 0,
    port_probed INTEGER,
    source TEXT NOT NULL,
    already_in_inventory INTEGER NOT NULL DEFAULT 0,
    existing_asset_id TEXT,
    windows_confidence TEXT,
    verification_note TEXT,
    skip_reason TEXT,
    has_ad_groups INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, job_id, host_bucket, seq),
    FOREIGN KEY (tenant_id, job_id) REFERENCES domain_scan_jobs(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS domain_scan_host_lists (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    host_bucket TEXT NOT NULL,
    host_seq INTEGER NOT NULL,
    list_kind TEXT NOT NULL,
    seq INTEGER NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (tenant_id, job_id, host_bucket, host_seq, list_kind, seq),
    FOREIGN KEY (tenant_id, job_id, host_bucket, host_seq) REFERENCES domain_scan_hosts(tenant_id, job_id, host_bucket, seq) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS uninstall_jobs (
    tenant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    package_name TEXT NOT NULL,
    normalized_package_name TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    source_category TEXT NOT NULL DEFAULT 'Registry',
    maintenance_window_id TEXT,
    outside_window_override INTEGER NOT NULL DEFAULT 0,
    override_reason TEXT,
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    requires_approval INTEGER NOT NULL DEFAULT 0,
    required_approvals INTEGER NOT NULL DEFAULT 1,
    requested_by_user_id TEXT NOT NULL DEFAULT '',
    requested_by_name TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    success_count INTEGER NOT NULL DEFAULT 0,
    failure_count INTEGER NOT NULL DEFAULT 0,
    skipped_count INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, id)
  );

  CREATE TABLE IF NOT EXISTS uninstall_job_lists (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    list_kind TEXT NOT NULL,
    seq INTEGER NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (tenant_id, job_id, list_kind, seq),
    FOREIGN KEY (tenant_id, job_id) REFERENCES uninstall_jobs(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS uninstall_job_targets (
    tenant_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    asset_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    installed_version TEXT NOT NULL DEFAULT '',
    source_category TEXT NOT NULL DEFAULT 'Registry',
    status TEXT NOT NULL,
    adapter_used TEXT NOT NULL DEFAULT '',
    command_preview TEXT NOT NULL DEFAULT '',
    verified_removed INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    completed_at TEXT,
    PRIMARY KEY (tenant_id, job_id, seq),
    FOREIGN KEY (tenant_id, job_id) REFERENCES uninstall_jobs(tenant_id, id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS vault_entries (
    vault_key_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    encrypted_payload TEXT NOT NULL,
    iv TEXT NOT NULL,
    tag TEXT NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_vault_entries_tenant ON vault_entries (tenant_id);
  CREATE INDEX IF NOT EXISTS idx_jobs_tenant_deployment ON jobs (tenant_id, deployment_id);
  CREATE INDEX IF NOT EXISTS idx_jobs_tenant_state ON jobs (tenant_id, state);
  CREATE INDEX IF NOT EXISTS idx_connectors_tenant_status ON connectors (tenant_id, status);
  CREATE INDEX IF NOT EXISTS idx_exclusions_tenant_status ON exclusions (tenant_id, status);
  CREATE INDEX IF NOT EXISTS idx_domain_scan_jobs_tenant_status ON domain_scan_jobs (tenant_id, status);
  CREATE INDEX IF NOT EXISTS idx_uninstall_jobs_tenant_status ON uninstall_jobs (tenant_id, status);
`;

export function withSqliteTransaction<T>(db: DatabaseSync, fn: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // Ignore rollback failure when connection already closed/rolled back
    }
    throw err;
  }
}
