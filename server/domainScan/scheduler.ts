import crypto from 'node:crypto';
import type { Asset, DomainDiscoveredHost, PatchPilotDatabase, UserAccount } from '../../shared/types.ts';
import {
  addActivityStep,
  finishActivity,
  getActivityAbortSignal,
  getActiveScanTask,
  isActivityCancelled,
  reserveScanSlot,
  setActivityProgress,
  startActivity,
  updateActivityStep,
} from '../services/activityTracker.ts';
import { DEFAULT_READ_ONLY_PORTS, isWindowsManagedHost, scanDomainAndNetwork, suggestLocalCidrs } from '../domainScan.ts';
import {
  CREDENTIALS_REQUIRED_ERROR,
  appendAudit,
  getDatabase,
  hasUsableVaultCredentials,
  persistDatabase,
} from '../engine/context.ts';
import { assessAllAssetsAgainstUpdates, discoverLiveLocalHost } from '../feeds.ts';
import { applySavedAutoGroupRules } from './groupRules.ts';
import { runInventoryScanForTargets } from '../inventory/batchScan.ts';
import { getPlatformState, runInTenantContext } from '../storage.ts';

interface AutoDiscoveryRunResult {
  cidrsScanned: string[];
  totalFound: number;
  reachableCount: number;
  enrolledCount: number;
  updatedExistingCount: number;
  newAssetIds: string[];
  assignedCredentialId: string | null;
  inventoryScannedCount: number;
  softwareItemsCollected: number;
  inventoryWarningCount: number;
  stopped: boolean;
  warnings: string[];
  summary: string;
}

export function resolveDiscoveryCredentialId(
  db: PatchPilotDatabase,
  requestedCredId: string | null | undefined
): { credentialRefId: string | null; error?: string } {
  if (requestedCredId === null) {
    return { credentialRefId: null };
  }
  if (typeof requestedCredId === 'string') {
    const trimmed = requestedCredId.trim();
    if (!trimmed) {
      return { credentialRefId: null };
    }
    const found = db.credentialRefs.find((c) => c.id === trimmed);
    if (!found) {
      return { credentialRefId: null, error: 'Selected vaulted credential profile was not found.' };
    }
    return { credentialRefId: found.id };
  }
  // Omitted -> default to tenant's primary vaulted credential when available
  return { credentialRefId: db.credentialRefs[0]?.id ?? null };
}

function enrollDiscoveredHost(
  db: PatchPilotDatabase,
  _tenantId: string,
  host: DomainDiscoveredHost,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  credentialRefId: string | null
): { status: 'created' | 'updated' | 'skipped'; asset: Asset } {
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
    if (!existing.credentialRefId && credentialRefId) {
      existing.credentialRefId = credentialRefId;
    }
    if (
      host.distinguishedName ||
      host.domain ||
      host.adSite ||
      host.adDepartment ||
      host.adDescription ||
      host.adManagedBy
    ) {
      existing.adMetadata = {
        distinguishedName: host.distinguishedName ?? existing.adMetadata?.distinguishedName ?? null,
        domain: host.domain ?? existing.adMetadata?.domain ?? null,
        site: host.adSite ?? existing.adMetadata?.site ?? null,
        department: host.adDepartment ?? existing.adMetadata?.department ?? null,
        description: host.adDescription ?? existing.adMetadata?.description ?? null,
        managedBy: host.adManagedBy ?? existing.adMetadata?.managedBy ?? null,
        lastLogon: host.lastLogon ?? existing.adMetadata?.lastLogon ?? null,
      };
    }
    existing.lastDiscoveryAt = now;
    if (host.reachable) {
      existing.lastCheckInAt = now;
      existing.connectorHealth = 'Healthy';
      existing.discoveryError = null;
    }
    return { status: 'updated', asset: existing };
  }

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
    manufacturer: '',
    model: 'Auto-Discovered Endpoint',
    osOrFirmwareVersion: host.osVersion ? `${host.osHint} (${host.osVersion})` : host.osHint,
    site: host.adSite?.trim() || host.domain || 'Primary Site',
    department: host.adDepartment?.trim() || (isEndpointWorkstation ? 'End-User Computing' : 'Infrastructure'),
    owner: host.adManagedBy?.trim() || actor.name,
    environment: isEndpointWorkstation ? 'Corporate' : 'Production',
    criticality: isServerOrInfra ? 'High' : 'Medium',
    maintenanceGroup: 'MG-DEFAULT',
    groupTag: host.ouGroup || 'Auto-Discovered',
    subGroupTag: host.subGroup?.trim() || undefined,
    adMetadata:
      host.distinguishedName ||
      host.domain ||
      host.adSite ||
      host.adDepartment ||
      host.adDescription ||
      host.adManagedBy
        ? {
            distinguishedName: host.distinguishedName ?? null,
            domain: host.domain ?? null,
            site: host.adSite ?? null,
            department: host.adDepartment ?? null,
            description: host.adDescription ?? null,
            managedBy: host.adManagedBy ?? null,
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
      ? 'Auto-discovered on network — pending full hardware/software inventory scan'
      : null,
    supportStatus: 'Supported',
    eolDate: null,
    credentialRefId,
  };

  db.assets.unshift(asset);
  applySavedAutoGroupRules(db.autoGroupRules ?? [], [asset], true);
  return { status: 'created', asset };
}

export async function runAutoDiscoveryForCurrentTenant(
  tenantId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  opts?: {
    cidrOverride?: string;
    autoEnroll?: boolean;
    credentialRefId?: string | null;
    autoScanNewHosts?: boolean;
  }
): Promise<AutoDiscoveryRunResult> {
  const db = getDatabase();
  if (!hasUsableVaultCredentials(db, tenantId)) {
    throw new Error(CREDENTIALS_REQUIRED_ERROR);
  }
  const slot = reserveScanSlot(tenantId);
  if (!slot.ok) {
    const err = new Error(slot.message) as Error & { statusCode?: number };
    err.statusCode = 409;
    throw err;
  }
  const credRes = resolveDiscoveryCredentialId(db, opts?.credentialRefId);
  if (credRes.error) {
    slot.release();
    throw new Error(credRes.error);
  }
  const assignedCredentialId = credRes.credentialRefId;
  const assignedCredName = assignedCredentialId
    ? db.credentialRefs.find((c) => c.id === assignedCredentialId)?.name || null
    : null;

  const configuredRaw = (opts?.cidrOverride ?? db.settings.autoDiscoveryCidrs ?? '').trim();
  const cidrs = configuredRaw
    ? configuredRaw
        .split(/[\s,;]+/)
        .map((c) => c.trim())
        .filter(Boolean)
    : suggestLocalCidrs();

  const targetLabel = cidrs.length > 0 ? cidrs.join(', ') : 'Local Host';
  const actId = startActivity(tenantId, {
    kind: 'domain-scan',
    title: 'CIDR Discovery & Full Inventory',
    targetLabel,
    currentStep: 'Refreshing local host telemetry',
    currentCommand:
      cidrs.length > 0
        ? `Subnet sweep -> ${targetLabel}${assignedCredName ? ` [cred: ${assignedCredName}]` : ''}`
        : 'discoverLiveLocalHost',
  });
  const signal = getActivityAbortSignal(tenantId, actId) ?? undefined;

  let totalFound = 0;
  let reachableCount = 0;
  let enrolledCount = 0;
  let updatedExistingCount = 0;
  let inventoryScannedCount = 0;
  let softwareItemsCollected = 0;
  let inventoryWarningCount = 0;
  let stopped = false;
  const newAssets: Asset[] = [];
  const warnings: string[] = [];
  const shouldEnroll = opts?.autoEnroll ?? Boolean(db.settings.autoImportDiscoveredHosts);
  const shouldAutoScanNew = opts?.autoScanNewHosts !== false;

  try {
    // Always refresh live local host telemetry first (OS, hardware, software catalog)
    await discoverLiveLocalHost(db);

    if (cidrs.length > 0 && !isActivityCancelled(tenantId, actId)) {
      const cidrTarget = cidrs.join(', ');
      const sweepStep = addActivityStep(tenantId, actId, {
        label: `Sweeping full CIDR range ${cidrTarget}`,
        command: `TCP probe (no 512-host cap) -> ${cidrTarget}`,
      });
      const scanRes = await scanDomainAndNetwork(
        {
          mode: 'subnet',
          cidr: cidrTarget,
          probePorts: true,
          ports: [...DEFAULT_READ_ONLY_PORTS],
          windowsOnly: true,
          timeoutMs: 250,
          concurrency: 48,
          portProbeMode: 'parallel',
          maxHosts: 0,
        },
        db.assets,
        signal,
        undefined,
        (prog) => {
          setActivityProgress(tenantId, actId, {
            currentStep: `Sweeping subnet (Windows focus): ${prog.checked.toLocaleString()} / ${prog.total.toLocaleString()} checked · ${prog.found} found`,
            completedCount: prog.checked,
            totalCount: prog.total,
          });
        }
      );
      totalFound = scanRes.totalFound;
      reachableCount = scanRes.reachableCount;
      stopped = Boolean(scanRes.aborted || isActivityCancelled(tenantId, actId));
      warnings.push(...scanRes.warnings);

      updateActivityStep(tenantId, actId, sweepStep, {
        status: stopped ? 'warning' : 'completed',
        detail: `${scanRes.totalTargetsChecked ?? 0} checked · ${totalFound} found (${reachableCount} reachable)${stopped ? ' · stopped early' : ''}`,
      });

      const jobRecord = {
        id: `dscan-auto-${crypto.randomUUID().slice(0, 8)}`,
        status: (stopped ? 'Cancelled' : 'Completed') as 'Cancelled' | 'Completed',
        startedAt: new Date(Date.now() - scanRes.durationMs).toISOString(),
        completedAt: scanRes.scannedAt,
        label: `CIDR Sweep (${cidrTarget})`,
        request: { mode: 'subnet' as const, cidr: cidrTarget, maxHosts: 0 },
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
        const enrollStep = addActivityStep(tenantId, actId, {
          label: `Enrolling Windows endpoints${assignedCredName ? ` & assigning "${assignedCredName}"` : ''}`,
          command: `enrollDiscoveredHost (${scanRes.hosts.length} host(s))`,
        });
        let skippedEnrollCount = 0;
        let heldUnconfirmedCount = 0;
        for (const host of scanRes.hosts) {
          if (
            !isWindowsManagedHost({
              osHint: host.osHint,
              suggestedAssetType: host.suggestedAssetType,
              openPorts: host.openPorts ?? [],
              hostname: host.hostname,
              description: host.adDescription,
              ouPath: host.ouPath,
              source: host.source,
              winRmVerified: Boolean(host.verificationNote?.includes('WinRM')),
            })
          ) {
            skippedEnrollCount++;
            continue;
          }
          if (host.windowsConfidence === 'low') {
            heldUnconfirmedCount++;
            continue;
          }
          const outcome = enrollDiscoveredHost(db, tenantId, host, actor, assignedCredentialId);
          if (outcome.status === 'created') {
            enrolledCount++;
            newAssets.push(outcome.asset);
          } else if (outcome.status === 'updated') {
            updatedExistingCount++;
          }
        }
        if (heldUnconfirmedCount > 0) {
          warnings.push(
            `Held ${heldUnconfirmedCount} unconfirmed SMB-only host(s) for manual review under Assets → CIDR Scan so printers without port 9100/631/515 aren't auto-added.`
          );
        }
        updateActivityStep(tenantId, actId, enrollStep, {
          status: 'completed',
          detail: `${enrolledCount} added, ${updatedExistingCount} refreshed${skippedEnrollCount ? `, ${skippedEnrollCount} skipped (non-Windows/printer)` : ''}${heldUnconfirmedCount ? `, ${heldUnconfirmedCount} held for review` : ''}${assignedCredName ? ` · cred: ${assignedCredName}` : ''}`,
        });
        persistDatabase();
      }
    } else if (cidrs.length === 0) {
      warnings.push('No routable local subnets detected and no automatic discovery CIDRs configured.');
    }

    // Automatically scan all newly added endpoints for full hardware/software/3rd-party/KB/driver inventory
    if (shouldEnroll && shouldAutoScanNew && !stopped && newAssets.length > 0) {
      setActivityProgress(tenantId, actId, {
        currentStep: `Scanning full inventory on ${newAssets.length} newly added endpoint(s)`,
        completedCount: 0,
        totalCount: newAssets.length,
      });
      const invOutcome = await runInventoryScanForTargets({
        db,
        tenantId,
        actor,
        targets: newAssets,
        overrideCredId: null, // Uses each asset's newly bound credentialRefId
        activityId: actId,
        ownActivity: false,
        auditAction: 'CIDR_AUTO_INVENTORY_EXECUTED',
        auditReason: 'Automatic hardware, software, 3rd-party & update scan after CIDR discovery',
        signal,
      });
      inventoryScannedCount = invOutcome.discoveredCount;
      softwareItemsCollected = invOutcome.softwareItemsCollected;
      inventoryWarningCount = invOutcome.inventoryWarningCount;
      if (invOutcome.stopped) stopped = true;
      if (invOutcome.lastInventoryWarning) warnings.push(invOutcome.lastInventoryWarning);
    } else {
      assessAllAssetsAgainstUpdates(db);
    }

    const now = new Date().toISOString();
    const parts: string[] = [];
    if (cidrs.length > 0) {
      parts.push(
        `${stopped ? 'Stopped early · ' : ''}Scanned ${cidrs.join(', ')}: ${totalFound} endpoint(s) detected (${reachableCount} reachable)`
      );
      if (shouldEnroll) {
        parts.push(
          `${enrolledCount} added, ${updatedExistingCount} refreshed${assignedCredName ? ` (credential: ${assignedCredName})` : ''}`
        );
      }
      if (inventoryScannedCount > 0 || softwareItemsCollected > 0) {
        parts.push(
          `${inventoryScannedCount} inventoried (${softwareItemsCollected} software/KB items collected)`
        );
      }
    } else {
      parts.push('Refreshed local host inventory (no network CIDR configured)');
    }
    const summary = parts.join(' · ');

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

    finishActivity(
      tenantId,
      actId,
      stopped ? 'warning' : inventoryWarningCount > 0 ? 'warning' : 'completed',
      summary
    );

    return {
      cidrsScanned: cidrs,
      totalFound,
      reachableCount,
      enrolledCount,
      updatedExistingCount,
      newAssetIds: newAssets.map((a) => a.id),
      assignedCredentialId,
      inventoryScannedCount,
      softwareItemsCollected,
      inventoryWarningCount,
      stopped,
      warnings,
      summary,
    };
  } catch (err) {
    finishActivity(
      tenantId,
      actId,
      'failed',
      err instanceof Error ? err.message : 'Auto-discovery sweep failed.'
    );
    throw err;
  } finally {
    slot.release();
  }
}

export function startDiscoveryScheduler(): void {
  const activeTenants = new Set<string>();
  const runTick = async () => {
    const tenants = getPlatformState().tenants;
    for (const tenant of tenants) {
      if (activeTenants.has(tenant.id)) continue;
      try {
        await runInTenantContext(tenant.id, async () => {
          const db = getDatabase();
          const intervalHours = db.settings.autoDiscoveryIntervalHours || 0;
          if (db.settings.manualScanOnly || intervalHours <= 0) return;
          if (!hasUsableVaultCredentials(db, tenant.id)) return;

          const lastMs = db.settings.lastAutoDiscoveryAt
            ? Date.parse(db.settings.lastAutoDiscoveryAt)
            : NaN;
          const due =
            !Number.isFinite(lastMs) || Date.now() - lastMs >= intervalHours * 3_600_000;
          if (!due) return;
          if (getActiveScanTask(tenant.id)) return;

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
      } catch (err) {
        activeTenants.delete(tenant.id);
        console.error(`[discovery] Tenant discovery context error for ${tenant.id}:`, err);
      }
    }
  };

  setInterval(() => {
    void runTick().catch((err) => {
      console.error('[discovery] Scheduler tick error:', err);
    });
  }, 15 * 60_000).unref();
}
