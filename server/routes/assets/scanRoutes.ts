import os from 'node:os';
import type { Router } from 'express';
import type { ScanScope } from '../../../shared/types/index.ts';
import { getActivityTitleForScope } from '../../../shared/scanScopes.ts';
import {
  addActivityStep,
  finishActivity,
  getActivityAbortSignal,
  isActivityCancelled,
  reserveScanSlot,
  setActivityProgress,
  startActivity,
  updateActivityStep,
} from '../../services/activityTracker.ts';
import {
  appendAudit,
  getDatabase,
  persistDatabase,
  requireVaultCredentials,
} from '../../engine/context.ts';
import { recordDailyTrendSnapshot } from '../../engine/reporting.ts';
import { assessAllAssetsAgainstUpdates, discoverLiveLocalHost } from '../../feeds/index.ts';
import { runInventoryScanForTargets } from '../../inventory/batchScan.ts';
import { type AuthedRequest, asyncHandler, requireRole } from '../../security/middleware.ts';
import { buildEphemeralDomainCredentialContext } from '../../remote-scan/index.ts';
import { scanLivePendingUpdatesForAsset } from './helpers.ts';

export function registerAssetScanRoutes(router: Router): void {
  router.post(
    '/assets/discover-local',
    requireRole(['Administrator', 'Operator']),
    asyncHandler(async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      if (!requireVaultCredentials(db, tenantId, res)) return;
      const slot = reserveScanSlot(tenantId);
      if (!slot.ok) {
        res.status(409).json({ error: slot.message, activeScan: slot.activeTask });
        return;
      }
      const isWindowsLocal = os.platform() === 'win32';
      const localTotalSteps = isWindowsLocal ? 3 : 2;
      const actId = startActivity(tenantId, {
        kind: 'local-scan',
        title: 'Local Host Scan',
        targetLabel: os.hostname(),
        currentStep: 'Reading OS, hardware, drivers, KBs & software',
        totalCount: localTotalSteps,
        currentCommand: isWindowsLocal
          ? 'powershell.exe -> Get-CimInstance Win32_OperatingSystem, Win32_BIOS, Win32_QuickFixEngineering, Win32_PnPSignedDriver, Uninstall registry'
          : 'os.* + dpkg-query -W -f=... / installed package managers',
      });
      const signal = getActivityAbortSignal(tenantId, actId) ?? undefined;
      try {
        const invStep = addActivityStep(tenantId, actId, {
          label: 'Collecting local OS, hardware, drivers, KBs & software',
          command:
            os.platform() === 'win32'
              ? 'powershell.exe -> Get-CimInstance (Hardware, BIOS, KBs, Drivers) + Registry Uninstall keys'
              : 'Local host OS & package inventory collector',
        });
        const { asset, softwareCount, created } = await discoverLiveLocalHost(db);
        updateActivityStep(tenantId, actId, invStep, {
          status: 'completed',
          detail: `${asset.osOrFirmwareVersion} · ${softwareCount} software/KB items`,
        });
        setActivityProgress(tenantId, actId, {
          completedCount: 1,
          totalCount: localTotalSteps,
          currentStep: isWindowsLocal
            ? 'Checking missing Windows updates & WinGet upgrades'
            : 'Matching inventory against advisory catalog',
        });
        let stopped = isActivityCancelled(tenantId, actId);
        if (!stopped && isWindowsLocal) {
          await scanLivePendingUpdatesForAsset(
            asset,
            null,
            true,
            {
              tenantId,
              actId,
              label: 'Checking missing Windows updates & WinGet upgrades',
              command:
                'Microsoft.Update.Session.Search("IsInstalled=0 and IsHidden=0") + winget.exe upgrade --accept-source-agreements --disable-interactivity',
              pluralUnit: 'update(s)/upgrade(s) reported',
            },
            signal
          );
          stopped = isActivityCancelled(tenantId, actId);
          setActivityProgress(tenantId, actId, {
            completedCount: 2,
            totalCount: localTotalSteps,
            currentStep: 'Matching inventory against advisory catalog',
          });
        }
        const matchStep = addActivityStep(tenantId, actId, {
          label: 'Matching inventory against advisory catalog',
          command: 'assessAllAssetsAgainstUpdates(db)',
        });
        const matchedPairs = assessAllAssetsAgainstUpdates(db);
        updateActivityStep(tenantId, actId, matchStep, {
          status: 'completed',
          detail: `${matchedPairs} advisory match(es)`,
        });
        setActivityProgress(tenantId, actId, {
          completedCount: localTotalSteps,
          totalCount: localTotalSteps,
        });

        appendAudit(
          db,
          actor,
          'LOCAL_HOST_DISCOVERED',
          'Asset',
          asset.id,
          asset.hostname,
          created ? 'Not inventoried' : 'Prior host snapshot',
          `${asset.osOrFirmwareVersion} (${softwareCount} packages inventoried)`,
          'Live local host OS, network, and package discovery'
        );
        recordDailyTrendSnapshot(db);
        persistDatabase();
        finishActivity(
          tenantId,
          actId,
          stopped ? 'warning' : asset.pendingUpdatesNote ? 'warning' : 'completed',
          stopped
            ? `Stopped by user (${asset.hostname} local inventory saved)`
            : `Scanned ${asset.hostname} (${softwareCount} items, ${matchedPairs} catalog match(es))`
        );

        res.status(created ? 201 : 200).json({
          asset,
          softwareCount,
          created,
          matchedPairs,
          stopped,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Local host scan failed.';
        finishActivity(tenantId, actId, 'failed', msg);
        if (!res.headersSent) {
          res.status(500).json({ error: msg });
        }
      } finally {
        slot.release();
      }
    })
  );

  router.post(
    '/assets/discover',
    requireRole(['Administrator', 'Operator']),
    asyncHandler(async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const { assetIds, credentialRefId, domainUsername, domainPassword, scanScope } = (req.body || {}) as {
        assetIds?: string[];
        credentialRefId?: string | null;
        domainUsername?: unknown;
        domainPassword?: unknown;
        scanScope?: unknown;
      };

      const validScopes: ScanScope[] = [
        'all',
        'reachability',
        'hardware',
        'software',
        'pending_updates',
        'compliance',
      ];
      const effectiveScope: ScanScope =
        typeof scanScope === 'string' && (validScopes as string[]).includes(scanScope)
          ? (scanScope as ScanScope)
          : 'all';

      const overrideCredId =
        typeof credentialRefId === 'string' && credentialRefId.trim()
          ? credentialRefId.trim()
          : null;
      if (overrideCredId && !db.credentialRefs.some((c) => c.id === overrideCredId)) {
        res.status(400).json({ error: 'Selected vaulted credential profile was not found.' });
        return;
      }

      const { ctx: ephemeralDomainCtx, error: domainCredError } =
        buildEphemeralDomainCredentialContext(domainUsername, domainPassword);
      if (domainCredError) {
        res.status(400).json({ error: domainCredError });
        return;
      }

      const cleanAssetIds = Array.isArray(assetIds)
        ? Array.from(
            new Set(
              assetIds
                .filter((id): id is string => typeof id === 'string' && id.trim().length > 0)
                .map((id) => id.trim())
            )
          )
        : [];

      if (cleanAssetIds.length === 0) {
        res.status(400).json({
          code: 'NO_ASSETS_SELECTED',
          error: 'No devices selected to scan. Select one or more endpoints first.',
        });
        return;
      }

      if (effectiveScope !== 'reachability' && effectiveScope !== 'compliance') {
        if (!requireVaultCredentials(db, tenantId, res, { allowInline: Boolean(ephemeralDomainCtx) })) {
          return;
        }
      }

      const selectedSet = new Set(cleanAssetIds);
      const targets = db.assets.filter((a) => selectedSet.has(a.id));

      if (targets.length === 0) {
        res.status(404).json({ error: 'No matching selected endpoints found to scan.' });
        return;
      }

      const slot = reserveScanSlot(tenantId);
      if (!slot.ok) {
        res.status(409).json({ error: slot.message, activeScan: slot.activeTask });
        return;
      }

      try {
        const result = await runInventoryScanForTargets({
          db,
          tenantId,
          actor,
          targets,
          overrideCredId,
          ephemeralDomainCtx,
          scanScope: effectiveScope,
          activityTitle: getActivityTitleForScope(effectiveScope, targets.length),
        });
        res.json(result);
      } finally {
        slot.release();
      }
    })
  );
}
