import type { DatabaseSync } from 'node:sqlite';
import type {
  AssetType,
  Connector,
  CredentialRef,
  Job,
  JobEvent,
  SnmpV3Config,
  SoftwareSourceCategory,
} from '../../../../shared/types/index.ts';
import { type CollectionDiffRecord, groupByKey, toBoolInt } from './types.ts';

export function loadConnectors(db: DatabaseSync, tenantId: string): Connector[] {
  const rows = db
    .prepare('SELECT * FROM connectors WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  const capRows = db
    .prepare('SELECT connector_id, capability FROM connector_capabilities WHERE tenant_id = ? ORDER BY seq ASC')
    .all(tenantId) as Array<{ connector_id: string; capability: string }>;
  const capsByConn = groupByKey(capRows, (r) => r.connector_id);

  return rows.map((r) => {
    const id = String(r.id);
    return {
      id,
      name: String(r.name),
      site: String(r.site ?? ''),
      hostname: String(r.hostname ?? ''),
      version: String(r.version ?? ''),
      status: r.status as Connector['status'],
      authMode: String(r.auth_mode ?? ''),
      tokenExpiresAt: String(r.token_expires_at ?? ''),
      lastHeartbeatAt: String(r.last_heartbeat_at ?? ''),
      capabilities: (capsByConn.get(id) ?? []).map((c) => c.capability),
      managedAssetCount: Number(r.managed_asset_count ?? 0),
    };
  });
}

export function upsertConnectors(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const insConn = db.prepare(
    `INSERT OR REPLACE INTO connectors (
      tenant_id, id, name, site, hostname, version, status, auth_mode,
      token_expires_at, last_heartbeat_at, managed_asset_count, sort_order
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insCap = db.prepare(
    'INSERT INTO connector_capabilities (tenant_id, connector_id, seq, capability) VALUES (?, ?, ?, ?)'
  );

  for (const rec of records) {
    const c = rec.item as Connector;
    const id = c.id || rec.id;
    insConn.run(
      tenantId,
      id,
      c.name,
      c.site ?? '',
      c.hostname ?? '',
      c.version ?? '',
      c.status,
      c.authMode ?? '',
      c.tokenExpiresAt ?? '',
      c.lastHeartbeatAt ?? '',
      c.managedAssetCount ?? 0,
      rec.sortOrder
    );
    for (let seq = 0; seq < (c.capabilities || []).length; seq++) {
      insCap.run(tenantId, id, seq, c.capabilities[seq]);
    }
  }
}

export function loadCredentialRefs(db: DatabaseSync, tenantId: string): CredentialRef[] {
  const rows = db
    .prepare('SELECT * FROM credential_refs WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  const listRows = db
    .prepare('SELECT credential_id, list_kind, value FROM credential_ref_lists WHERE tenant_id = ? ORDER BY seq ASC')
    .all(tenantId) as Array<{ credential_id: string; list_kind: string; value: string }>;
  const listsByKey = groupByKey(listRows, (r) => `${r.credential_id}|${r.list_kind}`);

  return rows.map((r) => {
    const id = String(r.id);
    const cred: CredentialRef = {
      id,
      name: String(r.name),
      protocol: r.protocol as CredentialRef['protocol'],
      scope: String(r.scope ?? ''),
      rotatedAt: String(r.rotated_at),
      vaultKeyId: String(r.vault_key_id),
    };
    if (r.description !== null) cred.description = String(r.description);
    if (r.category !== null) cred.category = r.category as CredentialRef['category'];
    if (r.auth_type !== null) cred.authType = r.auth_type as CredentialRef['authType'];
    if (r.username !== null) cred.username = String(r.username);
    if (r.domain !== null) cred.domain = String(r.domain);
    if (r.port !== null) cred.port = Number(r.port);
    if (r.use_tls !== null) cred.useTls = Boolean(r.use_tls);
    if (r.privilege_escalation !== null) {
      cred.privilegeEscalation = r.privilege_escalation as CredentialRef['privilegeEscalation'];
    }
    if (Boolean(r.has_snmp_config)) {
      const snmpConfig: SnmpV3Config = {
        securityLevel: r.snmp_security_level as SnmpV3Config['securityLevel'],
        authProtocol: r.snmp_auth_protocol as SnmpV3Config['authProtocol'],
        privProtocol: r.snmp_priv_protocol as SnmpV3Config['privProtocol'],
      };
      if (r.snmp_context_name !== null) snmpConfig.contextName = String(r.snmp_context_name);
      cred.snmpConfig = snmpConfig;
    }
    if (r.endpoint_url !== null) cred.endpointUrl = String(r.endpoint_url);
    if (r.rotation_interval_days !== null) cred.rotationIntervalDays = Number(r.rotation_interval_days);
    if (r.expires_at !== null) cred.expiresAt = String(r.expires_at);
    if (r.secret_present !== null) cred.secretPresent = Boolean(r.secret_present);
    if (r.key_version !== null) cred.keyVersion = Number(r.key_version);
    if (r.fingerprint !== null) cred.fingerprint = String(r.fingerprint);
    if (r.last_verified_at !== null) cred.lastVerifiedAt = String(r.last_verified_at);
    if (r.last_verified_status !== null) {
      cred.lastVerifiedStatus = r.last_verified_status as CredentialRef['lastVerifiedStatus'];
    }
    if (r.last_verified_detail !== null) cred.lastVerifiedDetail = String(r.last_verified_detail);
    if (r.created_at !== null) cred.createdAt = String(r.created_at);
    if (Boolean(r.has_target_asset_types)) {
      cred.targetAssetTypes = (listsByKey.get(`${id}|targetAssetTypes`) ?? []).map(
        (x) => x.value as AssetType
      );
    }
    if (Boolean(r.has_target_sites)) {
      cred.targetSites = (listsByKey.get(`${id}|targetSites`) ?? []).map((x) => x.value);
    }
    return cred;
  });
}

export function upsertCredentialRefs(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const insCred = db.prepare(
    `INSERT OR REPLACE INTO credential_refs (
      tenant_id, id, name, description, protocol, category, auth_type, username, domain, port, use_tls,
      privilege_escalation, has_snmp_config, snmp_security_level, snmp_auth_protocol, snmp_priv_protocol,
      snmp_context_name, endpoint_url, scope, rotation_interval_days, expires_at, rotated_at, vault_key_id,
      secret_present, key_version, fingerprint, last_verified_at, last_verified_status, last_verified_detail,
      created_at, has_target_asset_types, has_target_sites, sort_order
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insList = db.prepare(
    'INSERT INTO credential_ref_lists (tenant_id, credential_id, list_kind, seq, value) VALUES (?, ?, ?, ?, ?)'
  );

  for (const rec of records) {
    const c = rec.item as CredentialRef;
    const id = c.id || rec.id;
    const snmp = c.snmpConfig;
    const hasTypes = Array.isArray(c.targetAssetTypes);
    const hasSites = Array.isArray(c.targetSites);

    insCred.run(
      tenantId,
      id,
      c.name,
      c.description ?? null,
      c.protocol,
      c.category ?? null,
      c.authType ?? null,
      c.username ?? null,
      c.domain ?? null,
      c.port ?? null,
      toBoolInt(c.useTls),
      c.privilegeEscalation ?? null,
      snmp ? 1 : 0,
      snmp?.securityLevel ?? null,
      snmp?.authProtocol ?? null,
      snmp?.privProtocol ?? null,
      snmp?.contextName ?? null,
      c.endpointUrl ?? null,
      c.scope ?? '',
      c.rotationIntervalDays ?? null,
      c.expiresAt ?? null,
      c.rotatedAt,
      c.vaultKeyId,
      toBoolInt(c.secretPresent),
      c.keyVersion ?? null,
      c.fingerprint ?? null,
      c.lastVerifiedAt ?? null,
      c.lastVerifiedStatus ?? null,
      c.lastVerifiedDetail ?? null,
      c.createdAt ?? null,
      hasTypes ? 1 : 0,
      hasSites ? 1 : 0,
      rec.sortOrder
    );

    if (hasTypes && c.targetAssetTypes) {
      for (let seq = 0; seq < c.targetAssetTypes.length; seq++) {
        insList.run(tenantId, id, 'targetAssetTypes', seq, c.targetAssetTypes[seq]);
      }
    }
    if (hasSites && c.targetSites) {
      for (let seq = 0; seq < c.targetSites.length; seq++) {
        insList.run(tenantId, id, 'targetSites', seq, c.targetSites[seq]);
      }
    }
  }
}

export function loadJobs(db: DatabaseSync, tenantId: string): Job[] {
  const rows = db
    .prepare('SELECT * FROM jobs WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  const targetRows = db
    .prepare('SELECT job_id, asset_id FROM job_target_assets WHERE tenant_id = ? ORDER BY seq ASC')
    .all(tenantId) as Array<{ job_id: string; asset_id: string }>;
  const targetsByJob = groupByKey(targetRows, (r) => r.job_id);

  return rows.map((r) => {
    const id = String(r.id);
    const job: Job = {
      id,
      deploymentId: (r.deployment_id as string | null) ?? null,
      connectorId: String(r.connector_id),
      jobType: r.job_type as Job['jobType'],
      state: r.state as Job['state'],
      idempotencyKey: String(r.idempotency_key ?? ''),
      attempts: Number(r.attempts ?? 0),
      maxRetries: Number(r.max_retries ?? 0),
      timeoutSeconds: Number(r.timeout_seconds ?? 0),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
    if (r.credential_ref_id !== null) job.credentialRefId = String(r.credential_ref_id);
    if (Boolean(r.has_target_asset_ids)) {
      job.targetAssetIds = (targetsByJob.get(id) ?? []).map((x) => x.asset_id);
    }
    if (Boolean(r.has_staged_patch)) {
      job.stagedPatch = {
        filename: String(r.sp_filename ?? ''),
        sha256: String(r.sp_sha256 ?? ''),
        downloadPath: String(r.sp_download_path ?? ''),
      };
    }
    if (Boolean(r.has_uninstall_payload)) {
      job.uninstallPayload = {
        uninstallJobId: String(r.up_uninstall_job_id ?? ''),
        packageName: String(r.up_package_name ?? ''),
      };
      if (r.up_source_category !== null) {
        job.uninstallPayload.sourceCategory = r.up_source_category as SoftwareSourceCategory;
      }
    }
    if (Boolean(r.has_rollback_payload)) {
      job.rollbackPayload = {
        deploymentId: String(r.rp_deployment_id ?? ''),
        updateId: String(r.rp_update_id ?? ''),
        externalId: String(r.rp_external_id ?? ''),
        packageName: String(r.rp_package_name ?? ''),
      };
      if (r.rp_kb_id !== null) job.rollbackPayload.kbId = String(r.rp_kb_id);
      if (r.rp_previous_version !== null) job.rollbackPayload.previousVersion = String(r.rp_previous_version);
      if (r.rp_source_category !== null) {
        job.rollbackPayload.sourceCategory = r.rp_source_category as SoftwareSourceCategory;
      }
      if (r.rp_pre_backup_id !== null) job.rollbackPayload.preBackupId = String(r.rp_pre_backup_id);
      if (r.rp_pre_backup_checksum_sha256 !== null) {
        job.rollbackPayload.preBackupChecksumSha256 = String(r.rp_pre_backup_checksum_sha256);
      }
      if (r.rp_reason !== null) job.rollbackPayload.reason = String(r.rp_reason);
    }
    return job;
  });
}

export function upsertJobs(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const insJob = db.prepare(
    `INSERT OR REPLACE INTO jobs (
      tenant_id, id, deployment_id, connector_id, job_type, state, idempotency_key, attempts, max_retries,
      timeout_seconds, credential_ref_id, has_staged_patch, sp_filename, sp_sha256, sp_download_path,
      has_uninstall_payload, up_uninstall_job_id, up_package_name, up_source_category,
      has_rollback_payload, rp_deployment_id, rp_update_id, rp_external_id, rp_package_name, rp_kb_id,
      rp_previous_version, rp_source_category, rp_pre_backup_id, rp_pre_backup_checksum_sha256, rp_reason,
      has_target_asset_ids, created_at, updated_at, sort_order
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insTarget = db.prepare(
    'INSERT INTO job_target_assets (tenant_id, job_id, seq, asset_id) VALUES (?, ?, ?, ?)'
  );

  for (const rec of records) {
    const j = rec.item as Job;
    const id = j.id || rec.id;
    const sp = j.stagedPatch;
    const up = j.uninstallPayload;
    const rp = j.rollbackPayload;
    const hasTargets = Array.isArray(j.targetAssetIds);

    insJob.run(
      tenantId,
      id,
      j.deploymentId ?? null,
      j.connectorId,
      j.jobType,
      j.state,
      j.idempotencyKey ?? '',
      j.attempts ?? 0,
      j.maxRetries ?? 0,
      j.timeoutSeconds ?? 0,
      j.credentialRefId ?? null,
      sp ? 1 : 0,
      sp?.filename ?? null,
      sp?.sha256 ?? null,
      sp?.downloadPath ?? null,
      up ? 1 : 0,
      up?.uninstallJobId ?? null,
      up?.packageName ?? null,
      up?.sourceCategory ?? null,
      rp ? 1 : 0,
      rp?.deploymentId ?? null,
      rp?.updateId ?? null,
      rp?.externalId ?? null,
      rp?.packageName ?? null,
      rp?.kbId ?? null,
      rp?.previousVersion ?? null,
      rp?.sourceCategory ?? null,
      rp?.preBackupId ?? null,
      rp?.preBackupChecksumSha256 ?? null,
      rp?.reason ?? null,
      hasTargets ? 1 : 0,
      j.createdAt,
      j.updatedAt,
      rec.sortOrder
    );

    if (hasTargets && j.targetAssetIds) {
      for (let seq = 0; seq < j.targetAssetIds.length; seq++) {
        insTarget.run(tenantId, id, seq, j.targetAssetIds[seq]);
      }
    }
  }
}

export function loadJobEvents(db: DatabaseSync, tenantId: string): JobEvent[] {
  const rows = db
    .prepare('SELECT * FROM job_events WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;

  return rows.map((r) => ({
    id: String(r.id),
    jobId: String(r.job_id),
    deploymentId: (r.deployment_id as string | null) ?? null,
    assetId: (r.asset_id as string | null) ?? null,
    timestamp: String(r.timestamp),
    level: r.level as JobEvent['level'],
    message: String(r.message ?? ''),
  }));
}

export function upsertJobEvents(
  db: DatabaseSync,
  tenantId: string,
  records: ReadonlyArray<CollectionDiffRecord>
): void {
  const stmt = db.prepare(
    `INSERT OR REPLACE INTO job_events (
      tenant_id, id, job_id, deployment_id, asset_id, timestamp, level, message, sort_order
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const rec of records) {
    const e = rec.item as JobEvent;
    stmt.run(
      tenantId,
      e.id || rec.id,
      e.jobId,
      e.deploymentId ?? null,
      e.assetId ?? null,
      e.timestamp,
      e.level,
      e.message ?? '',
      rec.sortOrder
    );
  }
}
