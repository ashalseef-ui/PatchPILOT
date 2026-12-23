import crypto from 'node:crypto';
import type { Router } from 'express';
import type { Asset, DomainDiscoveredHost } from '../../../shared/types.ts';
import {
  resolveDiscoveryCredentialId,
  runAutoDiscoveryForCurrentTenant,
} from '../../domainScan/scheduler.ts';
import {
  appendAudit,
  getDatabase,
  hasUsableVaultCredentials,
  persistDatabase,
  requireVaultCredentials,
} from '../../engine/context.ts';
import { assessAllAssetsAgainstUpdates } from '../../feeds.ts';
import { applySavedAutoGroupRules } from '../../domainScan/groupRules.ts';
import { getActiveScanTask, reserveScanSlot } from '../../services/activityTracker.ts';
import { runInventoryScanForTargets } from '../../inventory/batchScan.ts';
import { type AuthedRequest, asyncHandler, requireRole } from '../../security/middleware.ts';
import { runInTenantContext } from '../../storage.ts';

const INFRA_ASSET_TYPES = new Set([
  'Network Switch',
  'Firewall',
  'Router',
  'Wireless AP',
  'Storage Array',
  'Hypervisor',
  'UPS',
  'Backup Appliance',
]);

const WORKSTATION_ASSET_TYPES = new Set([
  'Windows Desktop',
  'Windows Laptop',
  'macOS Laptop',
  'macOS Desktop',
  'Mobile Device',
]);

export function registerAssetDomainImportRoutes(router: Router): void {
  router.post(
    '/assets/domain-import',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const {
        hosts,
        defaultSite,
        defaultDepartment,
        credentialRefId: requestedCredId,
        autoScanNewHosts = true,
      } = (req.body || {}) as {
        hosts?: DomainDiscoveredHost[];
        defaultSite?: string;
        defaultDepartment?: string;
        credentialRefId?: string | null;
        autoScanNewHosts?: boolean;
      };
      if (!Array.isArray(hosts) || hosts.length === 0) {
        res.status(400).json({ error: 'Select at least one discovered host to import.' });
        return;
      }

      const credRes = resolveDiscoveryCredentialId(db, requestedCredId);
      if (credRes.error) {
        res.status(400).json({ error: credRes.error });
        return;
      }
      const assignedCredentialId = credRes.credentialRefId;

      const byFqdn = new Map<string, Asset>();
      const byShortHost = new Map<string, Asset>();
      const byIp = new Map<string, Asset>();
      const indexAsset = (asset: Asset) => {
        const fqdn = asset.hostname.toLowerCase();
        const short = fqdn.split('.')[0];
        if (!byFqdn.has(fqdn)) byFqdn.set(fqdn, asset);
        if (short && !byShortHost.has(short)) byShortHost.set(short, asset);
        for (const ip of asset.ipAddresses) {
          if (ip && !byIp.has(ip)) byIp.set(ip, asset);
        }
      };
      for (const a of db.assets) indexAsset(a);

      const findExistingHost = (cleanHost: string, cleanIp: string | null): Asset | undefined => {
        const lower = cleanHost.toLowerCase();
        return (
          byFqdn.get(lower) ??
          byShortHost.get(lower.split('.')[0]) ??
          (cleanIp ? byIp.get(cleanIp) : undefined)
        );
      };

      const now = new Date().toISOString();
      let createdCount = 0;
      let updatedCount = 0;
      const createdAssets: Asset[] = [];

      for (const h of hosts) {
        const cleanHost = String(h.hostname || '').trim();
        if (!cleanHost) continue;
        const cleanIp = h.ip ? String(h.ip).trim() : null;
        const existing = findExistingHost(cleanHost, cleanIp);

        const sourceTag = h.source.toLowerCase().includes('ad') ? 'domain-scan' : 'lan-scan';
        const openPorts = Array.isArray(h.openPorts) ? h.openPorts : [];
        const isInfraAsset = INFRA_ASSET_TYPES.has(h.suggestedAssetType || '');
        const connMethod: Asset['connectionMethod'] =
          openPorts.includes(5985) || openPorts.includes(5986)
            ? 'AD / WinRM'
            : openPorts.includes(22)
              ? 'SSH'
              : openPorts.includes(161)
                ? 'SNMPv3'
                : openPorts.includes(443) && isInfraAsset
                  ? 'Vendor REST API'
                  : h.source.includes('AD')
                    ? 'WMI / CIM'
                    : 'Manual / CSV';
        const inferredEnv: Asset['environment'] = WORKSTATION_ASSET_TYPES.has(
          h.suggestedAssetType || ''
        )
          ? 'Corporate'
          : 'Production';

        const incomingAdMeta =
          h.distinguishedName ||
          h.domain ||
          h.adSite ||
          h.adDepartment ||
          h.adDescription ||
          h.adManagedBy ||
          h.lastLogon
            ? {
                distinguishedName: h.distinguishedName ?? null,
                domain: h.domain ?? null,
                site: h.adSite ?? null,
                department: h.adDepartment ?? null,
                description: h.adDescription ?? null,
                managedBy: h.adManagedBy ?? null,
                lastLogon: h.lastLogon ?? null,
              }
            : null;

        if (existing) {
          if (cleanIp && !existing.ipAddresses.includes(cleanIp)) {
            existing.ipAddresses = [...existing.ipAddresses, cleanIp];
          }
          if (!existing.groupTag && h.ouGroup) existing.groupTag = h.ouGroup;
          if (!existing.subGroupTag && h.subGroup) existing.subGroupTag = h.subGroup;
          if (!existing.credentialRefId && assignedCredentialId) {
            existing.credentialRefId = assignedCredentialId;
          }
          if (h.adSite && (!existing.site || existing.site === 'Primary Site')) existing.site = h.adSite;
          if (h.adDepartment && (!existing.department || existing.department === 'IT Operations')) {
            existing.department = h.adDepartment;
          }
          if (h.adManagedBy && !existing.owner) existing.owner = h.adManagedBy;
          if (incomingAdMeta) {
            existing.adMetadata = {
              distinguishedName: incomingAdMeta.distinguishedName ?? existing.adMetadata?.distinguishedName ?? null,
              domain: incomingAdMeta.domain ?? existing.adMetadata?.domain ?? null,
              site: incomingAdMeta.site ?? existing.adMetadata?.site ?? null,
              department: incomingAdMeta.department ?? existing.adMetadata?.department ?? null,
              description: incomingAdMeta.description ?? existing.adMetadata?.description ?? null,
              managedBy: incomingAdMeta.managedBy ?? existing.adMetadata?.managedBy ?? null,
              lastLogon: incomingAdMeta.lastLogon ?? existing.adMetadata?.lastLogon ?? null,
            };
          }
          if (
            (!existing.osOrFirmwareVersion ||
              existing.osOrFirmwareVersion === 'Unknown' ||
              existing.osOrFirmwareVersion === 'Unscanned') &&
            h.osHint
          ) {
            existing.osOrFirmwareVersion = h.osVersion ? `${h.osHint} (${h.osVersion})` : h.osHint;
          }
          existing.tags = Array.from(new Set([...(existing.tags || []), sourceTag, 'read-only'])).slice(0, 20);
          existing.lastDiscoveryAt = now;
          if (h.reachable) {
            existing.connectorHealth = 'Healthy';
            existing.lastCheckInAt = now;
            existing.discoveryError = null;
          }
          updatedCount++;
          continue;
        }

        const newAsset: Asset = {
          id: `ast-${crypto.randomUUID().slice(0, 8)}`,
          hostname: cleanHost,
          ipAddresses: cleanIp ? [cleanIp] : [],
          macAddress: '00:00:00:00:00:00',
          serialNumber: `DISC-${crypto.randomUUID().slice(0, 6).toUpperCase()}`,
          assetType: h.suggestedAssetType || 'Windows Desktop',
          manufacturer: '',
          model: h.source,
          osOrFirmwareVersion: h.osVersion ? `${h.osHint} (${h.osVersion})` : h.osHint || 'Unscanned',
          site: h.adSite?.trim() || defaultSite?.trim() || h.domain || 'Primary Site',
          department: h.adDepartment?.trim() || defaultDepartment?.trim() || 'IT Operations',
          owner: h.adManagedBy?.trim() || actor.name,
          environment: inferredEnv,
          criticality:
            h.suggestedAssetType === 'Windows Server' ||
            h.suggestedAssetType === 'Linux Server' ||
            h.suggestedAssetType === 'Virtual Machine' ||
            isInfraAsset
              ? 'High'
              : 'Medium',
          maintenanceGroup: 'MG-DEFAULT',
          groupTag: h.ouGroup || 'Domain Discovered',
          subGroupTag: h.subGroup?.trim() || undefined,
          adMetadata: incomingAdMeta,
          tags: [sourceTag, 'read-only'],
          lastDiscoveryAt: now,
          lastCheckInAt: h.reachable ? now : null,
          lastScanAt: null,
          lastSuccessfulUpdateAt: null,
          connectionMethod: connMethod,
          connectorId:
            db.connectors[0]?.id ||
            (['localhost', '127.0.0.1', '::1'].includes((h.ip || h.hostname).toLowerCase())
              ? 'local-host'
              : 'direct-probe'),
          connectorHealth: h.reachable ? 'Healthy' : 'Stale',
          discoveryError: h.reachable
            ? 'Discovered via Network Scan — pending full hardware/software inventory scan'
            : h.portProbed === false
              ? 'Discovered in AD directory — reachability not probed yet (enable TCP port probing or assign an On-Prem Connector)'
              : 'Discovered in AD directory — host currently offline or TCP ports filtered',
          supportStatus: 'Supported',
          eolDate: null,
          credentialRefId: assignedCredentialId,
        };
        db.assets.unshift(newAsset);
        indexAsset(newAsset);
        applySavedAutoGroupRules(db.autoGroupRules ?? [], [newAsset], true);
        createdAssets.push(newAsset);
        createdCount++;
      }

      const assignedCredName = assignedCredentialId
        ? db.credentialRefs.find((c) => c.id === assignedCredentialId)?.name || null
        : null;
      const shouldStartAutoScan =
        Boolean(autoScanNewHosts) &&
        createdAssets.length > 0 &&
        hasUsableVaultCredentials(db, tenantId) &&
        !getActiveScanTask(tenantId);

      assessAllAssetsAgainstUpdates(db);
      appendAudit(
        db,
        actor,
        'DOMAIN_HOSTS_IMPORTED',
        'AssetBatch',
        'domain-import',
        `${createdCount + updatedCount} host(s)`,
        'Domain / CIDR scan preview',
        `${createdCount} created, ${updatedCount} updated${assignedCredName ? ` [cred: ${assignedCredName}]` : ''}${shouldStartAutoScan ? ' · auto-scan started' : ''}`,
        'Imported selected discovered hosts from manual read-only discovery scan'
      );
      persistDatabase();

      if (shouldStartAutoScan) {
        const targetIds = createdAssets.map((a) => a.id);
        setImmediate(() => {
          const slot = reserveScanSlot(tenantId);
          if (!slot.ok) return;
          void runInTenantContext(tenantId, async () => {
            try {
              const liveDb = getDatabase();
              const liveTargets = liveDb.assets.filter((a) => targetIds.includes(a.id));
              if (liveTargets.length === 0) return;
              await runInventoryScanForTargets({
                db: liveDb,
                tenantId,
                actor,
                targets: liveTargets,
                activityTitle: `Post-Import Inventory Scan (${liveTargets.length} new)`,
                auditAction: 'CIDR_AUTO_INVENTORY_EXECUTED',
                auditReason: 'Automatic hardware, software, 3rd-party & update scan after import',
              });
            } finally {
              slot.release();
            }
          }).catch((err) => {
            slot.release();
            console.error('[domain-import] Background inventory scan failed:', err);
          });
        });
      }

      res.status(201).json({
        createdCount,
        updatedCount,
        newAssetIds: createdAssets.map((a) => a.id),
        assignedCredentialId,
        autoScanStarted: shouldStartAutoScan,
      });
    }
  );

  router.post(
    '/assets/auto-discovery/run',
    requireRole(['Administrator', 'Operator']),
    asyncHandler(async (req: AuthedRequest, res) => {
      const actor = req.user!;
      if (!requireVaultCredentials(getDatabase(), req.tenantId!, res)) return;
      const body = (req.body || {}) as {
        cidrOverride?: string;
        autoEnroll?: boolean;
        credentialRefId?: string | null;
        autoScanNewHosts?: boolean;
      };
      try {
        const result = await runAutoDiscoveryForCurrentTenant(req.tenantId!, actor, {
          cidrOverride: typeof body.cidrOverride === 'string' ? body.cidrOverride : undefined,
          autoEnroll: typeof body.autoEnroll === 'boolean' ? body.autoEnroll : undefined,
          credentialRefId:
            body.credentialRefId === null
              ? null
              : typeof body.credentialRefId === 'string'
                ? body.credentialRefId
                : undefined,
          autoScanNewHosts:
            typeof body.autoScanNewHosts === 'boolean' ? body.autoScanNewHosts : undefined,
        });
        res.json({ result, settings: getDatabase().settings });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Auto-discovery sweep failed.';
        const statusCode =
          err && typeof err === 'object' && 'statusCode' in err && (err as { statusCode?: number }).statusCode === 409
            ? 409
            : 400;
        res.status(statusCode).json({ error: msg });
      }
    })
  );
}
