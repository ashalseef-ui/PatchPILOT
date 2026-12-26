import type { DatabaseSync } from 'node:sqlite';
import type {
  DiscoveryProfile,
  DomainDiscoveredHost,
  DomainScanJobRecord,
  DomainScanRequest,
  DomainScanResult,
  UninstallJob,
  UninstallTargetResult,
} from '../../../../shared/types/index.ts';
import { type CollectionDiffRecord, groupByKey, toBoolInt } from './types.ts';

function rowToRequest(r: Record<string, string | number | null>, ports: number[] | undefined): DomainScanRequest {
  const req: DomainScanRequest = {
    mode: r.req_mode as DomainScanRequest['mode'],
  };
  if (r.req_domain !== null) req.domain = String(r.req_domain);
  if (r.req_ou_filter !== null) req.ouFilter = String(r.req_ou_filter);
  if (r.req_cidr !== null) req.cidr = String(r.req_cidr);
  if (r.req_max_hosts !== null) req.maxHosts = Number(r.req_max_hosts);
  if (r.req_probe_ports !== null) req.probePorts = Boolean(r.req_probe_ports);
  if (Boolean(r.req_has_ports)) req.ports = ports ?? [];
  if (r.req_timeout_ms !== null) req.timeoutMs = Number(r.req_timeout_ms);
  if (r.req_concurrency !== null) req.concurrency = Number(r.req_concurrency);
  if (r.req_delay_ms !== null) req.delayMs = Number(r.req_delay_ms);
  if (r.req_port_probe_mode !== null) {
    req.portProbeMode = r.req_port_probe_mode as DomainScanRequest['portProbeMode'];
  }
  if (r.req_include_disabled !== null) req.includeDisabled = Boolean(r.req_include_disabled);
  if (r.req_windows_only !== null) req.windowsOnly = Boolean(r.req_windows_only);
  if (r.req_ad_credential_ref_id !== null) req.adCredentialRefId = String(r.req_ad_credential_ref_id);
  return req;
}

export function loadDiscoveryProfiles(db: DatabaseSync, tenantId: string): DiscoveryProfile[] {
  const rows = db
    .prepare('SELECT * FROM discovery_profiles WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  const portRows = db
    .prepare('SELECT profile_id, port FROM discovery_profile_ports WHERE tenant_id = ? ORDER BY seq ASC')
    .all(tenantId) as Array<{ profile_id: string; port: number }>;
  const portsByProfile = groupByKey(portRows, (r) => r.profile_id);

  return rows.map((r) => {
    const id = String(r.id);
    const ports = (portsByProfile.get(id) ?? []).map((p) => Number(p.port));
    const profile: DiscoveryProfile = {
      id,
      name: String(r.name),
      request: rowToRequest(r, ports),
      createdAt: String(r.created_at),
    };
    if (r.last_run_at !== null) profile.lastRunAt = String(r.last_run_at);
    return profile;
  });
}

export function upsertDiscoveryProfiles(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const insProf = db.prepare(
    `INSERT OR REPLACE INTO discovery_profiles (
      tenant_id, id, name, req_mode, req_domain, req_ou_filter, req_cidr, req_max_hosts, req_probe_ports,
      req_timeout_ms, req_concurrency, req_delay_ms, req_port_probe_mode, req_include_disabled,
      req_windows_only, req_ad_credential_ref_id, req_has_ports, created_at, last_run_at, sort_order
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insPort = db.prepare(
    'INSERT INTO discovery_profile_ports (tenant_id, profile_id, seq, port) VALUES (?, ?, ?, ?)'
  );

  for (const rec of records) {
    const p = rec.item as DiscoveryProfile;
    const id = p.id || rec.id;
    const req = p.request || { mode: 'both' };
    const hasPorts = Array.isArray(req.ports);
    insProf.run(
      tenantId,
      id,
      p.name,
      req.mode ?? 'both',
      req.domain ?? null,
      req.ouFilter ?? null,
      req.cidr ?? null,
      req.maxHosts ?? null,
      toBoolInt(req.probePorts),
      req.timeoutMs ?? null,
      req.concurrency ?? null,
      req.delayMs ?? null,
      req.portProbeMode ?? null,
      toBoolInt(req.includeDisabled),
      toBoolInt(req.windowsOnly),
      req.adCredentialRefId ?? null,
      hasPorts ? 1 : 0,
      p.createdAt,
      p.lastRunAt ?? null,
      rec.sortOrder
    );
    if (hasPorts && req.ports) {
      for (let seq = 0; seq < req.ports.length; seq++) {
        insPort.run(tenantId, id, seq, req.ports[seq]);
      }
    }
  }
}

export function loadDomainScanJobs(db: DatabaseSync, tenantId: string): DomainScanJobRecord[] {
  const rows = db
    .prepare('SELECT * FROM domain_scan_jobs WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  const portRows = db
    .prepare('SELECT job_id, port FROM domain_scan_job_ports WHERE tenant_id = ? ORDER BY seq ASC')
    .all(tenantId) as Array<{ job_id: string; port: number }>;
  const warnRows = db
    .prepare('SELECT job_id, scope, warning FROM domain_scan_warnings WHERE tenant_id = ? ORDER BY seq ASC')
    .all(tenantId) as Array<{ job_id: string; scope: string; warning: string }>;
  const hostRows = db
    .prepare('SELECT * FROM domain_scan_hosts WHERE tenant_id = ? ORDER BY seq ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  const hostListRows = db
    .prepare(
      'SELECT job_id, host_bucket, host_seq, list_kind, value FROM domain_scan_host_lists WHERE tenant_id = ? ORDER BY seq ASC'
    )
    .all(tenantId) as Array<{ job_id: string; host_bucket: string; host_seq: number; list_kind: string; value: string }>;

  const portsByJob = groupByKey(portRows, (r) => r.job_id);
  const warnsByJobScope = groupByKey(warnRows, (r) => `${r.job_id}|${r.scope}`);
  const hostsByJobBucket = groupByKey(hostRows, (r) => `${r.job_id}|${r.host_bucket}`);
  const listsByHostKey = groupByKey(
    hostListRows,
    (r) => `${r.job_id}|${r.host_bucket}|${r.host_seq}|${r.list_kind}`
  );

  const mapHostRow = (r: Record<string, string | number | null>): DomainDiscoveredHost => {
    const baseKey = `${r.job_id}|${r.host_bucket}|${r.seq}`;
    const openPorts = (listsByHostKey.get(`${baseKey}|openPorts`) ?? []).map((x) => Number(x.value));
    const host: DomainDiscoveredHost = {
      id: String(r.id),
      hostname: String(r.hostname),
      fqdn: (r.fqdn as string | null) ?? null,
      ip: (r.ip as string | null) ?? null,
      osHint: String(r.os_hint ?? ''),
      osVersion: (r.os_version as string | null) ?? null,
      suggestedAssetType: r.suggested_asset_type as DomainDiscoveredHost['suggestedAssetType'],
      ouGroup: String(r.ou_group ?? ''),
      distinguishedName: (r.distinguished_name as string | null) ?? null,
      domain: (r.domain as string | null) ?? null,
      lastLogon: (r.last_logon as string | null) ?? null,
      openPorts,
      reachable: Boolean(r.reachable),
      source: r.source as DomainDiscoveredHost['source'],
      alreadyInInventory: Boolean(r.already_in_inventory),
      existingAssetId: (r.existing_asset_id as string | null) ?? null,
    };
    if (r.sub_group !== null) host.subGroup = String(r.sub_group);
    if (r.ou_path !== null) host.ouPath = String(r.ou_path);
    if (r.ad_site !== null) host.adSite = String(r.ad_site);
    if (r.ad_department !== null) host.adDepartment = String(r.ad_department);
    if (r.ad_description !== null) host.adDescription = String(r.ad_description);
    if (r.ad_managed_by !== null) host.adManagedBy = String(r.ad_managed_by);
    if (Boolean(r.has_ad_groups)) {
      host.adGroups = (listsByHostKey.get(`${baseKey}|adGroups`) ?? []).map((x) => x.value);
    }
    if (r.port_probed !== null) host.portProbed = Boolean(r.port_probed);
    if (r.windows_confidence !== null) {
      host.windowsConfidence = r.windows_confidence as DomainDiscoveredHost['windowsConfidence'];
    }
    if (r.verification_note !== null) host.verificationNote = String(r.verification_note);
    if (r.skip_reason !== null) host.skipReason = String(r.skip_reason);
    return host;
  };

  return rows.map((r) => {
    const id = String(r.id);
    const ports = (portsByJob.get(id) ?? []).map((p) => Number(p.port));
    const warnings = (warnsByJobScope.get(`${id}|job`) ?? []).map((w) => w.warning);

    let result: DomainScanResult | null = null;
    if (Boolean(r.has_result)) {
      const hosts = (hostsByJobBucket.get(`${id}|hosts`) ?? []).map(mapHostRow);
      result = {
        mode: r.res_mode as DomainScanResult['mode'],
        domainQueried: (r.res_domain_queried as string | null) ?? null,
        cidrScanned: (r.res_cidr_scanned as string | null) ?? null,
        hosts,
        totalFound: Number(r.res_total_found ?? 0),
        reachableCount: Number(r.res_reachable_count ?? 0),
        newCount: Number(r.res_new_count ?? 0),
        existingCount: Number(r.res_existing_count ?? 0),
        durationMs: Number(r.res_duration_ms ?? 0),
        warnings: (warnsByJobScope.get(`${id}|result`) ?? []).map((w) => w.warning),
        scannedAt: String(r.res_scanned_at ?? ''),
      };
      if (Boolean(r.res_has_skipped_hosts)) {
        result.skippedHosts = (hostsByJobBucket.get(`${id}|skipped`) ?? []).map(mapHostRow);
      }
      if (r.res_skipped_non_windows_count !== null) {
        result.skippedNonWindowsCount = Number(r.res_skipped_non_windows_count);
      }
      if (r.res_total_targets_checked !== null) {
        result.totalTargetsChecked = Number(r.res_total_targets_checked);
      }
      if (r.res_aborted !== null) result.aborted = Boolean(r.res_aborted);
      if (r.res_port_probing_enabled !== null) {
        result.portProbingEnabled = Boolean(r.res_port_probing_enabled);
      }
    }

    const job: DomainScanJobRecord = {
      id,
      status: r.status as DomainScanJobRecord['status'],
      startedAt: String(r.started_at),
      completedAt: (r.completed_at as string | null) ?? null,
      label: String(r.label ?? ''),
      request: rowToRequest(r, ports),
      totalFound: Number(r.total_found ?? 0),
      reachableCount: Number(r.reachable_count ?? 0),
      newCount: Number(r.new_count ?? 0),
      existingCount: Number(r.existing_count ?? 0),
      durationMs: Number(r.duration_ms ?? 0),
      warnings,
      result,
    };
    if (r.error !== null) job.error = String(r.error);
    if (Boolean(r.has_progress)) {
      job.progress = {
        checked: Number(r.prog_checked ?? 0),
        total: Number(r.prog_total ?? 0),
        found: Number(r.prog_found ?? 0),
        phase: (r.prog_phase as 'ad' | 'subnet') || 'subnet',
      };
    }
    return job;
  });
}

export function upsertDomainScanJobs(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const insJob = db.prepare(
    `INSERT OR REPLACE INTO domain_scan_jobs (
      tenant_id, id, status, started_at, completed_at, label, req_mode, req_domain, req_ou_filter, req_cidr,
      req_max_hosts, req_probe_ports, req_timeout_ms, req_concurrency, req_delay_ms, req_port_probe_mode,
      req_include_disabled, req_windows_only, req_ad_credential_ref_id, req_has_ports, total_found,
      reachable_count, new_count, existing_count, duration_ms, error, has_progress, prog_checked, prog_total,
      prog_found, prog_phase, has_result, res_mode, res_domain_queried, res_cidr_scanned, res_total_found,
      res_reachable_count, res_new_count, res_existing_count, res_skipped_non_windows_count, res_duration_ms,
      res_scanned_at, res_total_targets_checked, res_aborted, res_port_probing_enabled, res_has_skipped_hosts, sort_order
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insPort = db.prepare(
    'INSERT INTO domain_scan_job_ports (tenant_id, job_id, seq, port) VALUES (?, ?, ?, ?)'
  );
  const insWarn = db.prepare(
    'INSERT INTO domain_scan_warnings (tenant_id, job_id, scope, seq, warning) VALUES (?, ?, ?, ?, ?)'
  );
  const insHost = db.prepare(
    `INSERT INTO domain_scan_hosts (
      tenant_id, job_id, host_bucket, seq, id, hostname, fqdn, ip, os_hint, os_version, suggested_asset_type,
      ou_group, sub_group, ou_path, distinguished_name, domain, ad_site, ad_department, ad_description,
      ad_managed_by, last_logon, reachable, port_probed, source, already_in_inventory, existing_asset_id,
      windows_confidence, verification_note, skip_reason, has_ad_groups
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insHostList = db.prepare(
    `INSERT INTO domain_scan_host_lists (
      tenant_id, job_id, host_bucket, host_seq, list_kind, seq, value
    ) VALUES (?, ?, ?, ?, ?, ?, ?)`
  );

  for (const rec of records) {
    const j = rec.item as DomainScanJobRecord;
    const id = j.id || rec.id;
    const req = j.request || { mode: 'both' };
    const hasPorts = Array.isArray(req.ports);
    const prog = j.progress;
    const res = j.result;
    const hasSkipped = Boolean(res && Array.isArray(res.skippedHosts));

    insJob.run(
      tenantId,
      id,
      j.status,
      j.startedAt,
      j.completedAt ?? null,
      j.label ?? '',
      req.mode ?? 'both',
      req.domain ?? null,
      req.ouFilter ?? null,
      req.cidr ?? null,
      req.maxHosts ?? null,
      toBoolInt(req.probePorts),
      req.timeoutMs ?? null,
      req.concurrency ?? null,
      req.delayMs ?? null,
      req.portProbeMode ?? null,
      toBoolInt(req.includeDisabled),
      toBoolInt(req.windowsOnly),
      req.adCredentialRefId ?? null,
      hasPorts ? 1 : 0,
      j.totalFound ?? 0,
      j.reachableCount ?? 0,
      j.newCount ?? 0,
      j.existingCount ?? 0,
      j.durationMs ?? 0,
      j.error ?? null,
      prog ? 1 : 0,
      prog?.checked ?? null,
      prog?.total ?? null,
      prog?.found ?? null,
      prog?.phase ?? null,
      res ? 1 : 0,
      res?.mode ?? null,
      res?.domainQueried ?? null,
      res?.cidrScanned ?? null,
      res?.totalFound ?? null,
      res?.reachableCount ?? null,
      res?.newCount ?? null,
      res?.existingCount ?? null,
      res?.skippedNonWindowsCount ?? null,
      res?.durationMs ?? null,
      res?.scannedAt ?? null,
      res?.totalTargetsChecked ?? null,
      toBoolInt(res?.aborted),
      toBoolInt(res?.portProbingEnabled),
      hasSkipped ? 1 : 0,
      rec.sortOrder
    );

    if (hasPorts && req.ports) {
      for (let seq = 0; seq < req.ports.length; seq++) {
        insPort.run(tenantId, id, seq, req.ports[seq]);
      }
    }
    for (let seq = 0; seq < (j.warnings || []).length; seq++) {
      insWarn.run(tenantId, id, 'job', seq, j.warnings[seq]);
    }
    if (res) {
      for (let seq = 0; seq < (res.warnings || []).length; seq++) {
        insWarn.run(tenantId, id, 'result', seq, res.warnings[seq]);
      }
      const insertHostBucket = (bucket: 'hosts' | 'skipped', list: DomainDiscoveredHost[]) => {
        for (let hSeq = 0; hSeq < list.length; hSeq++) {
          const h = list[hSeq];
          const hasAdGroups = Array.isArray(h.adGroups);
          insHost.run(
            tenantId,
            id,
            bucket,
            hSeq,
            h.id,
            h.hostname,
            h.fqdn ?? null,
            h.ip ?? null,
            h.osHint ?? '',
            h.osVersion ?? null,
            h.suggestedAssetType,
            h.ouGroup ?? '',
            h.subGroup ?? null,
            h.ouPath ?? null,
            h.distinguishedName ?? null,
            h.domain ?? null,
            h.adSite ?? null,
            h.adDepartment ?? null,
            h.adDescription ?? null,
            h.adManagedBy ?? null,
            h.lastLogon ?? null,
            h.reachable ? 1 : 0,
            toBoolInt(h.portProbed),
            h.source,
            h.alreadyInInventory ? 1 : 0,
            h.existingAssetId ?? null,
            h.windowsConfidence ?? null,
            h.verificationNote ?? null,
            h.skipReason ?? null,
            hasAdGroups ? 1 : 0
          );
          for (let pSeq = 0; pSeq < (h.openPorts || []).length; pSeq++) {
            insHostList.run(tenantId, id, bucket, hSeq, 'openPorts', pSeq, String(h.openPorts[pSeq]));
          }
          if (hasAdGroups && h.adGroups) {
            for (let gSeq = 0; gSeq < h.adGroups.length; gSeq++) {
              insHostList.run(tenantId, id, bucket, hSeq, 'adGroups', gSeq, h.adGroups[gSeq]);
            }
          }
        }
      };
      insertHostBucket('hosts', res.hosts || []);
      if (res.skippedHosts) {
        insertHostBucket('skipped', res.skippedHosts);
      }
    }
  }
}

export function loadUninstallJobs(db: DatabaseSync, tenantId: string): UninstallJob[] {
  const rows = db
    .prepare('SELECT * FROM uninstall_jobs WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  const listRows = db
    .prepare('SELECT job_id, list_kind, value FROM uninstall_job_lists WHERE tenant_id = ? ORDER BY seq ASC')
    .all(tenantId) as Array<{ job_id: string; list_kind: string; value: string }>;
  const targetRows = db
    .prepare('SELECT * FROM uninstall_job_targets WHERE tenant_id = ? ORDER BY seq ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;

  const listsByKey = groupByKey(listRows, (r) => `${r.job_id}|${r.list_kind}`);
  const targetsByJob = groupByKey(targetRows, (r) => String(r.job_id));

  return rows.map((r) => {
    const id = String(r.id);
    const targets: UninstallTargetResult[] = (targetsByJob.get(id) ?? []).map((t) => ({
      assetId: String(t.asset_id),
      hostname: String(t.hostname),
      installedVersion: String(t.installed_version ?? ''),
      sourceCategory: t.source_category as UninstallTargetResult['sourceCategory'],
      status: t.status as UninstallTargetResult['status'],
      adapterUsed: String(t.adapter_used ?? ''),
      commandPreview: String(t.command_preview ?? ''),
      verifiedRemoved: Boolean(t.verified_removed),
      error: (t.error as string | null) ?? null,
      completedAt: (t.completed_at as string | null) ?? null,
    }));

    return {
      id,
      packageName: String(r.package_name),
      normalizedPackageName: String(r.normalized_package_name ?? ''),
      vendor: String(r.vendor ?? ''),
      sourceCategory: r.source_category as UninstallJob['sourceCategory'],
      targetAssetIds: (listsByKey.get(`${id}|targetAssetIds`) ?? []).map((x) => x.value),
      maintenanceWindowId: (r.maintenance_window_id as string | null) ?? null,
      outsideWindowOverride: Boolean(r.outside_window_override),
      overrideReason: (r.override_reason as string | null) ?? null,
      reason: String(r.reason ?? ''),
      status: r.status as UninstallJob['status'],
      requiresApproval: Boolean(r.requires_approval),
      requiredApprovals: (Number(r.required_approvals) === 2 ? 2 : 1) as UninstallJob['requiredApprovals'],
      requestedByUserId: String(r.requested_by_user_id ?? ''),
      requestedByName: String(r.requested_by_name ?? ''),
      approvedByUserIds: (listsByKey.get(`${id}|approvedByUserIds`) ?? []).map((x) => x.value),
      approvedByNames: (listsByKey.get(`${id}|approvedByNames`) ?? []).map((x) => x.value),
      createdAt: String(r.created_at),
      startedAt: (r.started_at as string | null) ?? null,
      completedAt: (r.completed_at as string | null) ?? null,
      successCount: Number(r.success_count ?? 0),
      failureCount: Number(r.failure_count ?? 0),
      skippedCount: Number(r.skipped_count ?? 0),
      targets,
    };
  });
}

export function upsertUninstallJobs(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const insJob = db.prepare(
    `INSERT OR REPLACE INTO uninstall_jobs (
      tenant_id, id, package_name, normalized_package_name, vendor, source_category, maintenance_window_id,
      outside_window_override, override_reason, reason, status, requires_approval, required_approvals,
      requested_by_user_id, requested_by_name, created_at, started_at, completed_at,
      success_count, failure_count, skipped_count, sort_order
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insList = db.prepare(
    'INSERT INTO uninstall_job_lists (tenant_id, job_id, list_kind, seq, value) VALUES (?, ?, ?, ?, ?)'
  );
  const insTarget = db.prepare(
    `INSERT INTO uninstall_job_targets (
      tenant_id, job_id, seq, asset_id, hostname, installed_version, source_category, status,
      adapter_used, command_preview, verified_removed, error, completed_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );

  for (const rec of records) {
    const j = rec.item as UninstallJob;
    const id = j.id || rec.id;
    insJob.run(
      tenantId,
      id,
      j.packageName,
      j.normalizedPackageName ?? '',
      j.vendor ?? '',
      j.sourceCategory ?? 'Registry',
      j.maintenanceWindowId ?? null,
      j.outsideWindowOverride ? 1 : 0,
      j.overrideReason ?? null,
      j.reason ?? '',
      j.status,
      j.requiresApproval ? 1 : 0,
      j.requiredApprovals ?? 1,
      j.requestedByUserId ?? '',
      j.requestedByName ?? '',
      j.createdAt,
      j.startedAt ?? null,
      j.completedAt ?? null,
      j.successCount ?? 0,
      j.failureCount ?? 0,
      j.skippedCount ?? 0,
      rec.sortOrder
    );

    const writeList = (kind: string, values: string[]) => {
      for (let seq = 0; seq < values.length; seq++) {
        insList.run(tenantId, id, kind, seq, values[seq]);
      }
    };
    writeList('targetAssetIds', j.targetAssetIds || []);
    writeList('approvedByUserIds', j.approvedByUserIds || []);
    writeList('approvedByNames', j.approvedByNames || []);

    for (let seq = 0; seq < (j.targets || []).length; seq++) {
      const t = j.targets[seq];
      insTarget.run(
        tenantId,
        id,
        seq,
        t.assetId,
        t.hostname,
        t.installedVersion ?? '',
        t.sourceCategory ?? 'Registry',
        t.status,
        t.adapterUsed ?? '',
        t.commandPreview ?? '',
        t.verifiedRemoved ? 1 : 0,
        t.error ?? null,
        t.completedAt ?? null
      );
    }
  }
}
