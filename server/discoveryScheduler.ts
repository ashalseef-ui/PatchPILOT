import crypto from 'node:crypto';
import type { Asset, DomainDiscoveredHost, PatchPilotDatabase, UserAccount } from '../shared/types.ts';
import { scanDomainAndNetwork, suggestLocalCidrs } from './domainScan.ts';
import { appendAudit, getDatabase, persistDatabase } from './engine/context.ts';
import { assessAllAssetsAgainstUpdates, discoverLiveLocalHost } from './feeds.ts';
import { applySavedAutoGroupRules } from './groupRules.ts';
import { checkAssetQuota, getPlatformState, runInTenantContext } from './storage.ts';

export interface AutoDiscoveryRunResult {
  cidrsScanned: string[];
  totalFound: number;
  reachableCount: number;
  enrolledCount: number;
  updatedExistingCount: number;
  warnings: string[];
  summary: string;
}

function enrollDiscoveredHost(
  db: PatchPilotDatabase,
  tenantId: string,
  host: DomainDiscoveredHost,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>
): 'created' | 'updated' | 'skipped' {
  const now = new Date().toISOString();
  const cleanHost = host.hostname.trim();
  const lower = cleanHost.toLowerCase();
  const short = lower.split('.')[0];
  const existing = db.assets.find(
    (a) =>
      a.hostname.toLowerCase() === lower ||
      a.hostname.toLowerCase().split('.')[0] === short ||
      (host.ip ? a.ipAddresses.includes(host.ip) : false)
  );

  if (existing) {
    if (host.ip && !existing.ipAddresses.includes(host.ip)) {
      existing.ipAddresses = [...existing.ipAddresses, host.ip].slice(0, 6);
    }
    if (!existing.groupTag && host.ouGroup) existing.groupTag = host.ouGroup;
    if (!existing.subGroupTag && host.subGroup) existing.subGroupTag = host.subGroup;
    if (host.distinguishedName || host.ouPath || host.adGroups?.length) {
      existing.adMetadata = {
        distinguishedName: host.distinguishedName ?? existing.adMetadata?.distinguishedName ?? null,
        ouPath: host.ouPath ?? existing.adMetadata?.ouPath ?? null,
        domain: host.domain ?? existing.adMetadata?.domain ?? null,
        site: host.adSite ?? existing.adMetadata?.site ?? null,
        department: host.adDepartment ?? existing.adMetadata?.department ?? null,
        description: host.adDescription ?? existing.adMetadata?.description ?? null,
        managedBy: host.adManagedBy ?? existing.adMetadata?.managedBy ?? null,
        securityGroups: host.adGroups?.length ? host.adGroups.slice(0, 20) : existing.adMetadata?.securityGroups,
        lastLogon: host.lastLogon ?? existing.adMetadata?.lastLogon ?? null,
      };
    }
    existing.lastDiscoveryAt = now;
    if (host.reachable) {
      existing.lastCheckInAt = now;
      existing.connectorHealth = 'Healthy';
      existing.discoveryError = null;
    }
    return 'updated';
  }

  const quota = checkAssetQuota(tenantId, 1);
  if (!quota.allowed) return 'skipped';

  const openPorts = Array.isArray(host.openPorts) ? host.openPorts : [];
  const connMethod: Asset['connectionMethod'] =
    openPorts.includes(5985) || openPorts.includes(5986)
      ? 'AD / WinRM'
      : openPorts.includes(22)
        ? 'SSH'
        : openPorts.includes(161)
          ? 'SNMPv3'
          : host.suggestedAssetType === 'Mobile Device' || openPorts.includes(443)
            ? 'Vendor REST API'
            : 'Manual / CSV';

  const isEndpointWorkstation =
    host.suggestedAssetType === 'Windows Desktop' ||
    host.suggestedAssetType === 'Windows Laptop' ||
    host.suggestedAssetType === 'macOS Laptop' ||
    host.suggestedAssetType === 'macOS Desktop' ||
    host.suggestedAssetType === 'Mobile Device';

  const isServerOrInfra =
    host.suggestedAssetType === 'Windows Server' ||
    host.suggestedAssetType === 'Linux Server' ||
    host.suggestedAssetType === 'Virtual Machine' ||
    host.suggestedAssetType === 'Hypervisor' ||
    host.suggestedAssetType === 'Firewall' ||
    host.suggestedAssetType === 'Router' ||
    host.suggestedAssetType === 'Network Switch' ||
    host.suggestedAssetType === 'Storage Array' ||
    host.suggestedAssetType === 'Backup Appliance';

  const asset: Asset = {
    id: `ast-${crypto.randomUUID().slice(0, 8)}`,
    hostname: cleanHost,
    ipAddresses: host.ip ? [host.ip] : [],
    macAddress: '00:00:00:00:00:00',
    serialNumber: `AUTO-${crypto.randomUUID().slice(0, 6).toUpperCase()}`,
    assetType: host.suggestedAssetType,
    manufacturer: host.suggestedAssetType.startsWith('macOS')
      ? 'Apple'
      : host.osHint.toLowerCase().includes('windows')
        ? 'Microsoft / PC'
        : 'Discovered Endpoint',
    model: 'Auto-Discovered Endpoint',
    osOrFirmwareVersion: host.osVersion ? `${host.osHint} (${host.osVersion})` : host.osHint,
    site: host.adSite?.trim() || host.domain || 'Primary Site',
    department: host.adDepartment?.trim() || (isEndpointWorkstation ? 'End-User Computing' : 'Infrastructure'),
    owner: host.adManagedBy?.trim() || actor.name,
    environment: isEndpointWorkstation ? 'Corporate' : 'Production',
    criticality: isServerOrInfra ? 'High' : 'Medium',
    ringId: db.rings[0]?.id || 'ring-test',
    maintenanceGroup: 'MG-DEFAULT',
    groupTag: host.ouGroup || 'Auto-Discovered',
    subGroupTag: host.subGroup?.trim() || undefined,
    adMetadata:
      host.distinguishedName || host.ouPath || host.adGroups?.length
        ? {
            distinguishedName: host.distinguishedName ?? null,
            ouPath: host.ouPath ?? null,
            domain: host.domain ?? null,
            site: host.adSite ?? null,
            department: host.adDepartment ?? null,
            description: host.adDescription ?? null,
            managedBy: host.adManagedBy ?? null,
            securityGroups: host.adGroups?.slice(0, 20),
            lastLogon: host.lastLogon ?? null,
          }
        : undefined,
    tags: ['auto-discovery', 'read-only'],
    lastDiscoveryAt: now,
    lastCheckInAt: host.reachable ? now : null,
    lastScanAt: null,
    lastSuccessfulUpdateAt: null,
    connectionMethod: connMethod,
    connectorId: db.connectors[0]?.id || 'direct-probe',
    connectorHealth: host.reachable ? 'Healthy' : 'Stale',
    discoveryError: host.reachable
      ? 'Auto-discovered on network — pending credentialed inventory check'
      : null,
    supportStatus: 'Supported',
    eolDate: null,
    credentialRefId: null,
  };

  db.assets.unshift(asset);
  applySavedAutoGroupRules(db.autoGroupRules ?? [], [asset], true);
  db.ringMembers.push({
    id: `rm-${crypto.randomUUID().slice(0, 8)}`,
    ringId: asset.ringId,
    assetId: asset.id,
    assignedBy: 'Rule',
    assignedAt: now,
  });
  return 'created';
}

export async function runAutoDiscoveryForCurrentTenant(
  tenantId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  opts?: { cidrOverride?: string; autoEnroll?: boolean }
): Promise<AutoDiscoveryRunResult> {
  const db = getDatabase();
  const configuredRaw = (opts?.cidrOverride ?? db.settings.autoDiscoveryCidrs ?? '').trim();
  const cidrs = configuredRaw
    ? configuredRaw
        .split(/[\s,;]+/)
        .map((c) => c.trim())
        .filter(Boolean)
    : suggestLocalCidrs();

  // Always refresh live local host telemetry first (OS, hardware, software catalog)
  await discoverLiveLocalHost(db);

  let totalFound = 0;
  let reachableCount = 0;
  let enrolledCount = 0;
  let updatedExistingCount = 0;
  const warnings: string[] = [];
  const shouldEnroll = opts?.autoEnroll ?? Boolean(db.settings.autoImportDiscoveredHosts);

  if (cidrs.length > 0) {
    const cidrTarget = cidrs.join(', ');
    const scanRes = await scanDomainAndNetwork(
      {
        mode: 'subnet',
        cidr: cidrTarget,
        probePorts: true,
        ports: [445, 135, 5985, 3389, 22, 443, 548, 62078, 902, 161],
        timeoutMs: 250,
        concurrency: 48,
        portProbeMode: 'parallel',
        maxHosts: 512,
      },
      db.assets
    );
    totalFound = scanRes.totalFound;
    reachableCount = scanRes.reachableCount;
    warnings.push(...scanRes.warnings);

    const jobRecord = {
      id: `dscan-auto-${crypto.randomUUID().slice(0, 8)}`,
      status: 'Completed' as const,
      startedAt: new Date(Date.now() - scanRes.durationMs).toISOString(),
      completedAt: scanRes.scannedAt,
      label: `Auto-Discovery (${cidrTarget})`,
      request: { mode: 'subnet' as const, cidr: cidrTarget },
      totalFound: scanRes.totalFound,
      reachableCount: scanRes.reachableCount,
      newCount: scanRes.newCount,
      existingCount: scanRes.existingCount,
      durationMs: scanRes.durationMs,
      warnings: scanRes.warnings,
      progress: null,
      result: scanRes,
    };
    db.domainScanJobs = [jobRecord, ...(db.domainScanJobs ?? [])].slice(0, 20);

    if (shouldEnroll && scanRes.hosts.length > 0) {
      for (const host of scanRes.hosts) {
        const outcome = enrollDiscoveredHost(db, tenantId, host, actor);
        if (outcome === 'created') enrolledCount++;
        else if (outcome === 'updated') updatedExistingCount++;
      }
    }
  } else {
    warnings.push('No routable local subnets detected and no automatic discovery CIDRs configured.');
  }

  assessAllAssetsAgainstUpdates(db);

  const now = new Date().toISOString();
  const summary =
    cidrs.length > 0
      ? `Scanned ${cidrs.join(', ')}: ${totalFound} endpoint(s) detected (${reachableCount} reachable)${
          shouldEnroll ? `, ${enrolledCount} enrolled, ${updatedExistingCount} refreshed` : ''
        }`
      : 'Refreshed local host inventory (no network CIDR configured)';

  db.settings.lastAutoDiscoveryAt = now;
  db.settings.lastAutoDiscoverySummary = summary;

  appendAudit(
    db,
    actor,
    'AUTO_DISCOVERY_EXECUTED',
    'Discovery',
    'auto-discovery',
    cidrs.join(', ') || 'Local Host',
    'Scheduled / automatic endpoint discovery',
    summary,
    'Multi-OS & endpoint auto-discovery cycle'
  );
  persistDatabase();

  return {
    cidrsScanned: cidrs,
    totalFound,
    reachableCount,
    enrolledCount,
    updatedExistingCount,
    warnings,
    summary,
  };
}

export function startDiscoveryScheduler(): void {
  const activeTenants = new Set<string>();
  const runTick = async () => {
    const tenants = getPlatformState().tenants;
    for (const tenant of tenants) {
      if (activeTenants.has(tenant.id)) continue;
      await runInTenantContext(tenant.id, async () => {
        const db = getDatabase();
        const intervalHours = db.settings.autoDiscoveryIntervalHours || 0;
        if (db.settings.manualScanOnly || intervalHours <= 0) return;

        const lastMs = db.settings.lastAutoDiscoveryAt
          ? Date.parse(db.settings.lastAutoDiscoveryAt)
          : NaN;
        const due =
          !Number.isFinite(lastMs) || Date.now() - lastMs >= intervalHours * 3_600_000;
        if (!due) return;

        activeTenants.add(tenant.id);
        try {
          const sysActor: Pick<UserAccount, 'id' | 'name' | 'role'> =
            db.users.find((u) => u.role === 'Administrator') || {
              id: 'usr-discovery-scheduler',
              name: 'Scheduled Endpoint Discovery',
              role: 'Administrator',
            };
          await runAutoDiscoveryForCurrentTenant(tenant.id, sysActor);
        } catch (err) {
          console.error(`[discovery] Auto-discovery failed for tenant ${tenant.id}:`, err);
        } finally {
          activeTenants.delete(tenant.id);
        }
      });
    }
  };

  setInterval(() => {
    void runTick();
  }, 15 * 60_000).unref();
}
