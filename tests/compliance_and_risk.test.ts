import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { computeCompliancePercent, isAssetReachableAndFresh, isPairVerifiedCompliant } from '../shared/compliance.ts';
import { computeVulnerabilityRiskScore, rankVulnerabilitiesByRisk } from '../shared/risk.ts';
import type { AssetUpdate, UpdateItem } from '../shared/types.ts';
import { assessAllAssetsAgainstUpdates, selectKevsForImport, syncPendingUpdatesToCatalog, type CisaKevEntry } from '../server/feeds.ts';
import { getRequiredPatchManifest } from '../server/patchRepo.ts';
import { normalizeRawWindowsPendingUpdates } from '../server/remoteScan/windowsPending.ts';
import { computeDashboardSummary, recordDailyTrendSnapshot } from '../server/engine.ts';
import { createLiveDatabase } from '../server/seed.ts';
import { computeDashboardAnalytics, formatCountdown, getEffectiveAssetHealth } from '../src/utils/dashboardAnalytics.ts';
import {
  makeApproval, makeAsset, makeAssetUpdate, makeConnector, makeDeployment,
  makeDeploymentTarget, makeHardware, makeJob, makeMaintenanceWindow, makeSoftware, makeUpdate,
} from './testFixtures.ts';

describe('Compliance math (shared/compliance.ts)', () => {
  const now = Date.parse('2026-06-01T12:00:00.000Z');

  it('never fakes 100% when applicable pair count is zero', () => {
    assert.equal(computeCompliancePercent(0, 0, 1), 0);
    assert.equal(computeCompliancePercent(5, 0, 0), 0);
  });

  it('rounds percentages accurately to 0 or 1 decimal places', () => {
    assert.equal(computeCompliancePercent(2, 3, 1), 66.7);
    assert.equal(computeCompliancePercent(2, 3, 0), 67);
    assert.equal(computeCompliancePercent(3, 4, 1), 75);
    assert.equal(computeCompliancePercent(4, 4, 1), 100);
  });

  it('requires reachable, healthy, and fresh check-in for asset freshness', () => {
    const freshCheckIn = new Date(now - 2 * 3600_000).toISOString();
    const staleCheckIn = new Date(now - 48 * 3600_000).toISOString();

    assert.equal(isAssetReachableAndFresh({ connectorHealth: 'Healthy', lastCheckInAt: freshCheckIn }, 24, now), true);
    assert.equal(isAssetReachableAndFresh({ connectorHealth: 'Healthy', lastCheckInAt: staleCheckIn }, 24, now), false);
    assert.equal(isAssetReachableAndFresh({ connectorHealth: 'Unreachable', lastCheckInAt: freshCheckIn }, 24, now), false);
    assert.equal(isAssetReachableAndFresh({ connectorHealth: 'Stale', lastCheckInAt: freshCheckIn }, 24, now), false);
    assert.equal(isAssetReachableAndFresh({ connectorHealth: 'Healthy', lastCheckInAt: null }, 24, now), false);
  });

  it('counts a pair as verified compliant only with verifiedAt and fresh reachable asset', () => {
    const freshCheckIn = new Date(now - 1 * 3600_000).toISOString();
    const asset = { connectorHealth: 'Healthy' as const, lastCheckInAt: freshCheckIn };

    assert.equal(isPairVerifiedCompliant({ status: 'Compliant', verifiedAt: freshCheckIn }, asset, 24, now), true);
    assert.equal(isPairVerifiedCompliant({ status: 'Compliant', verifiedAt: null }, asset, 24, now), false);
    assert.equal(isPairVerifiedCompliant({ status: 'Pending', verifiedAt: freshCheckIn }, asset, 24, now), false);
  });
});

describe('Dashboard KPI consistency (src/utils/dashboardAnalytics.ts)', () => {
  it('excludes unverified, stale-by-age, and unreachable pairs from verified compliance and marks stale hosts accurately', () => {
    const nowMs = Date.parse('2026-06-10T12:00:00.000Z');
    const freshIso = new Date(nowMs - 4 * 3600_000).toISOString();
    const staleIso = new Date(nowMs - 100 * 3600_000).toISOString(); // > 72h

    const freshHealthy = makeAsset({ id: 'a-fresh', hostname: 'SRV-FRESH', connectorHealth: 'Healthy', lastCheckInAt: freshIso, lastScanAt: freshIso });
    const staleHealthy = makeAsset({ id: 'a-stale', hostname: 'SRV-STALE', connectorHealth: 'Healthy', lastCheckInAt: staleIso, lastScanAt: staleIso });
    const unreachable = makeAsset({ id: 'a-off', hostname: 'SRV-OFFLINE', connectorHealth: 'Unreachable', lastCheckInAt: freshIso, lastScanAt: freshIso });

    assert.equal(getEffectiveAssetHealth(freshHealthy, 72, nowMs), 'Healthy');
    assert.equal(getEffectiveAssetHealth(staleHealthy, 72, nowMs), 'Stale');
    assert.equal(getEffectiveAssetHealth(unreachable, 72, nowMs), 'Unreachable');

    const update = makeUpdate({
      id: 'u-crit', title: 'Critical Security Fix', bulletinId: 'KB500001', cvssScore: 9.8,
      knownExploited: true, targetVersion: '24H2', releaseDate: freshIso, downloadSizeMb: 120,
      source: 'CISA KEV Live', rebootRequired: true,
    });

    const pairs: AssetUpdate[] = [
      makeAssetUpdate({ id: 'au-1', assetId: 'a-fresh', updateId: 'u-crit', status: 'Compliant', evidence: 'verified', detectedVersion: '24H2', targetVersion: '24H2', assessedAt: freshIso, updatedAt: freshIso, verifiedAt: freshIso }),
      makeAssetUpdate({ id: 'au-2', assetId: 'a-fresh', updateId: 'u-crit', status: 'Compliant', evidence: 'unverified', detectedVersion: '24H2', targetVersion: '24H2', assessedAt: freshIso, updatedAt: freshIso, verifiedAt: null }),
      makeAssetUpdate({ id: 'au-3', assetId: 'a-stale', updateId: 'u-crit', status: 'Compliant', evidence: 'old', detectedVersion: '24H2', targetVersion: '24H2', assessedAt: staleIso, updatedAt: staleIso, verifiedAt: staleIso }),
      makeAssetUpdate({ id: 'au-4', assetId: 'a-off', updateId: 'u-crit', status: 'Compliant', evidence: 'offline', detectedVersion: '24H2', targetVersion: '24H2', assessedAt: freshIso, updatedAt: freshIso, verifiedAt: freshIso }),
    ];

    const res = computeDashboardAnalytics({ assets: [freshHealthy, staleHealthy, unreachable], installedSoftware: [], updates: [update], assetUpdates: pairs, staleHours: 72, nowMs });

    assert.equal(res.healthCounts.Healthy, 1);
    assert.equal(res.healthCounts.Stale, 1);
    assert.equal(res.healthCounts.Unreachable, 1);
    assert.equal(res.reachabilityPct, 33);

    assert.equal(res.applicablePairs, 4);
    assert.equal(res.compliantPairs, 1);
    assert.equal(res.compliancePct, 25);
    assert.equal(res.missingCriticalCount, 3);
    assert.equal(res.missingKevCount, 3);

    const critBucket = res.severityExposure.find((s) => s.severity === 'Critical')!;
    assert.equal(critBucket.compliant, 1);
    assert.equal(critBucket.open, 3);

    const staleRow = res.matrixRows.find((r) => r.asset.id === 'a-stale')!;
    assert.equal(staleRow.effectiveHealth, 'Stale');
    assert.equal(staleRow.openCriticalCount, 1);
    assert.ok(res.attentionAssets.some((a) => a.id === 'a-stale' && a.effectiveHealth === 'Stale'));
  });

  it('tracks worst single volume percentage and unknown SMART health disks accurately', () => {
    const fwHost = makeAsset({
      id: 'fw-1',
      hostname: 'FW-EDGE-01',
      hardware: makeHardware({
        physicalDisks: [
          { model: 'SSD-1', mediaType: 'SSD', busType: 'NVMe', sizeGb: 100, serialNumber: 'S1', healthStatus: 'Healthy' },
          { model: 'HDD-2', mediaType: 'HDD', busType: 'SATA', sizeGb: 10000, serialNumber: 'S2', healthStatus: null },
        ],
        disks: [
          { mount: '/var', device: '/dev/sda1', filesystem: 'ext4', totalGb: 100, usedGb: 98, freeGb: 2, usedPercent: 98 },
          { mount: '/data', device: '/dev/sdb1', filesystem: 'ext4', totalGb: 10000, usedGb: 100, freeGb: 9900, usedPercent: 1 },
        ],
      }),
    });

    const res = computeDashboardAnalytics({ assets: [fwHost], installedSoftware: [], updates: [], assetUpdates: [], staleHours: 72 });

    assert.equal(res.totalPhysicalDisks, 2);
    assert.equal(res.healthyDisks, 1);
    assert.equal(res.unknownHealthDisks, 1);
    assert.equal(res.unhealthyDisks, 0);
    assert.equal(res.maxVolumeUsedPct, 98);
    assert.equal(res.maxVolumeLabel, 'FW-EDGE-01 /var');

    const row = res.matrixRows[0];
    assert.equal(row.diskUsedPct, 2); // Aggregate average hides the crisis
    assert.equal(row.worstVolumePct, 98); // Worst volume exposes it
    assert.equal(row.worstVolumeMount, '/var');
  });

  it('returns untruncated scoped openCriticalCves sorted by age then CVSS even past backend top-12 cap', () => {
    const nowMs = Date.parse('2026-06-15T12:00:00.000Z');
    const freshIso = new Date(nowMs - 2 * 3600_000).toISOString();
    const hqHost = makeAsset({ id: 'hq-1', hostname: 'HQ-SRV-01', site: 'HQ', lastCheckInAt: freshIso, lastScanAt: freshIso });
    const branchHost = makeAsset({ id: 'br-1', hostname: 'BR-SRV-01', site: 'Branch', lastCheckInAt: freshIso, lastScanAt: freshIso });

    const makeCritUpdate = (id: string, daysAgo: number, cvssScore: number): UpdateItem =>
      makeUpdate({
        id, externalId: `CVE-2026-${id}`, title: `Critical Fix ${id}`, bulletinId: `KB-${id}`,
        cves: [`CVE-2026-${id}`], cvssScore, targetVersion: '24H2',
        releaseDate: new Date(nowMs - daysAgo * 86400_000).toISOString(), downloadSizeMb: 50,
      });

    const updates: UpdateItem[] = [];
    const assetUpdates: AssetUpdate[] = [];
    const pushExposed = (hostId: string, upd: UpdateItem) => {
      updates.push(upd);
      assetUpdates.push(makeAssetUpdate({ id: `au-${upd.id}`, assetId: hostId, updateId: upd.id, evidence: 'missing', detectedVersion: '23H2', targetVersion: '24H2', assessedAt: freshIso, updatedAt: freshIso }));
    };

    // 14 older critical CVEs on HQ (exceeds backend's top-12 cap) + 3 newer on Branch
    for (let i = 0; i < 14; i++) pushExposed(hqHost.id, makeCritUpdate(`hq-${i}`, 60 + i, 9.0));
    for (const upd of [makeCritUpdate('br-a', 5, 9.1), makeCritUpdate('br-b', 10, 9.8), makeCritUpdate('br-c', 10, 9.9)]) {
      pushExposed(branchHost.id, upd);
    }

    const db = createLiveDatabase();
    db.assets = [hqHost, branchHost];
    db.updates = updates;
    db.assetUpdates = assetUpdates;

    // Backend summary still caps oldestUnpatchedCritical at 12 org-wide
    const summary = computeDashboardSummary(db);
    assert.equal(summary.oldestUnpatchedCritical.length, 12);
    assert.ok(summary.oldestUnpatchedCritical.every((c) => c.site === 'HQ'));

    // Scoped dashboard analytics keeps all 17 org-wide and all 3 Branch CVEs sorted properly
    const orgAnalytics = computeDashboardAnalytics({ assets: db.assets, installedSoftware: [], updates: db.updates, assetUpdates: db.assetUpdates, staleHours: 72, nowMs });
    assert.equal(orgAnalytics.openCriticalCves.length, 17);

    const branchAnalytics = computeDashboardAnalytics({ assets: [branchHost], installedSoftware: [], updates: db.updates, assetUpdates: db.assetUpdates, staleHours: 72, nowMs });
    assert.deepEqual(branchAnalytics.openCriticalCves.map((c) => c.updateId), ['br-c', 'br-b', 'br-a']);
  });

  it('computes SLA breach metrics, OS/role composition, rollout rings, and per-asset compliancePct cleanly', () => {
    const nowMs = Date.parse('2026-06-15T12:00:00.000Z');
    const freshIso = new Date(nowMs - 2 * 3600_000).toISOString();
    const oldExposedIso = new Date(nowMs - 20 * 86400_000).toISOString();

    const winAsset = makeAsset({ id: 'w-1', hostname: 'WIN-SRV-01', assetType: 'Windows Server', environment: 'Production', criticality: 'Critical', ringId: 'ring-pilot', osOrFirmwareVersion: 'Windows Server 2022', lastCheckInAt: freshIso, lastScanAt: freshIso });
    const linuxAsset = makeAsset({ id: 'l-1', hostname: 'LNX-APP-01', assetType: 'Linux Server', environment: 'Staging', criticality: 'Medium', ringId: 'ring-test', osOrFirmwareVersion: 'Ubuntu 24.04 LTS', lastCheckInAt: freshIso, lastScanAt: freshIso });

    const kevUpd = makeUpdate({
      id: 'u-kev', externalId: 'CVE-2026-9999', title: 'Critical KEV Ransomware Bug', bulletinId: 'KB9999',
      cves: ['CVE-2026-9999'], cvssScore: 9.8, knownExploited: true, knownRansomwareCampaign: true,
      affectedProducts: ['Windows Server 2022'], targetVersion: '22H2', releaseDate: oldExposedIso,
      downloadSizeMb: 80, source: 'CISA KEV Live', rebootRequired: true,
    });

    const pairs: AssetUpdate[] = [
      makeAssetUpdate({ id: 'au-w1', assetId: 'w-1', updateId: 'u-kev', status: 'Reboot required', evidence: 'installed pending reboot', detectedVersion: '21H2', targetVersion: '22H2', assessedAt: oldExposedIso, updatedAt: freshIso }),
      makeAssetUpdate({ id: 'au-l1', assetId: 'l-1', updateId: 'u-kev', status: 'Compliant', evidence: 'patched', detectedVersion: '22H2', targetVersion: '22H2', assessedAt: freshIso, updatedAt: freshIso, verifiedAt: freshIso }),
    ];

    const analytics = computeDashboardAnalytics({
      assets: [winAsset, linuxAsset], installedSoftware: [], updates: [kevUpd], assetUpdates: pairs,
      rings: [
        { id: 'ring-test', name: 'Test', order: 1, description: 'Canary', criteriaSummary: '' },
        { id: 'ring-pilot', name: 'Pilot', order: 2, description: 'Pilot', criteriaSummary: '' },
      ],
      ringMembers: [],
      deployments: [
        makeDeployment({ id: 'dep-1', name: 'Emergency KEV Rollout', updateId: 'u-kev', ringId: 'ring-pilot', status: 'Running', requestedByUserId: 'u1', requirePreBackup: true, createdAt: freshIso, startedAt: freshIso, successCount: 1, rollbackPlan: 'Revert', validationSummary: 'Ok' }),
      ],
      staleHours: 72,
      nowMs,
    });

    assert.equal(analytics.ransomwareLinkedCount, 1);
    assert.equal(analytics.slaMetrics.breachedCount, 1);
    assert.equal(analytics.missingUpdatePairs, 1);
    assert.equal(analytics.deploymentStats.active, 1);
    assert.equal(analytics.osBreakdown.find((b) => b.label === 'Windows')?.count, 1);
    assert.equal(analytics.osBreakdown.find((b) => b.label === 'Linux')?.count, 1);
    assert.equal(analytics.endpointCategoryBreakdown.find((b) => b.label === 'Servers')?.count, 2);
    assert.equal(analytics.ringRolloutStats.find((r) => r.name === 'Pilot')?.assetCount, 1);
    const winRow = analytics.matrixRows.find((r) => r.asset.id === 'w-1')!;
    assert.equal(winRow.compliancePct, 0);
    assert.equal(winRow.rebootPending, true);
    const linuxRow = analytics.matrixRows.find((r) => r.asset.id === 'l-1')!;
    assert.equal(linuxRow.compliancePct, 100);
    assert.equal(linuxRow.rebootPending, false);
  });

  it('keeps computeDashboardSummary pure without mutating trendHistory and caps recordDailyTrendSnapshot at 30', () => {
    const nowIso = new Date().toISOString();
    const db = createLiveDatabase();
    const asset = makeAsset({ id: 'a-trend', hostname: 'TREND-01', lastCheckInAt: nowIso, lastScanAt: nowIso });
    const upd = makeUpdate({ id: 'u-trend', externalId: 'CVE-2026-9999', title: 'Trend Test Patch', bulletinId: 'KB999', cves: ['CVE-2026-9999'], severity: 'Important', cvssScore: 7.5, targetVersion: '24H2', releaseDate: nowIso, downloadSizeMb: 40 });
    db.assets = [asset];
    db.updates = [upd];
    db.assetUpdates = [
      makeAssetUpdate({ id: 'au-trend', assetId: asset.id, updateId: upd.id, status: 'Compliant', evidence: 'verified', detectedVersion: '24H2', targetVersion: '24H2', assessedAt: nowIso, updatedAt: nowIso, verifiedAt: nowIso }),
    ];

    // Seed 30 prior days so adding today tests the 30-entry cap
    const baseMs = Date.now() - 31 * 86400_000;
    db.trendHistory = Array.from({ length: 30 }, (_, idx) => ({
      date: new Date(baseMs + idx * 86400_000).toISOString().slice(0, 10),
      compliancePercent: 50, compliantPairs: 1, nonCompliantPairs: 1, excludedPairs: 0,
    }));
    const originalSnapshot = structuredClone(db.trendHistory);

    const summary = computeDashboardSummary(db);
    assert.deepEqual(db.trendHistory, originalSnapshot);
    assert.equal(summary.trend30Days.length, 30);
    assert.equal(summary.trend30Days[29].date, nowIso.slice(0, 10));
    assert.equal(summary.trend30Days[29].compliancePercent, 100);

    recordDailyTrendSnapshot(db);
    assert.equal(db.trendHistory.length, 30);
    assert.equal(db.trendHistory[29].date, nowIso.slice(0, 10));
    assert.equal(db.trendHistory[29].compliancePercent, 100);
  });

  it('computes connector heartbeats, stuck jobs, 7-day backup readiness, approvals/countdown, firmware drift, subnet reachability, and reboot queue', () => {
    const nowMs = Date.parse('2026-06-20T12:00:00.000Z');
    const freshIso = new Date(nowMs - 2 * 3600_000).toISOString();
    const staleIso = new Date(nowMs - 100 * 3600_000).toISOString();

    const sw1 = makeAsset({ id: 'sw-1', hostname: 'SW-CORE-01', assetType: 'Network Switch', manufacturer: 'Cisco', model: 'Catalyst 9300', osOrFirmwareVersion: 'IOS XE 17.9.4', ipAddresses: ['10.10.1.2'], criticality: 'Critical', lastCheckInAt: freshIso, lastScanAt: freshIso });
    const sw2 = makeAsset({ id: 'sw-2', hostname: 'SW-ACCESS-02', assetType: 'Network Switch', manufacturer: 'Cisco', model: 'Catalyst 9300', osOrFirmwareVersion: 'IOS XE 17.6.3', ipAddresses: ['10.10.1.3'], criticality: 'High', lastCheckInAt: staleIso, lastScanAt: staleIso });
    const fw1 = makeAsset({ id: 'fw-1', hostname: 'FW-EDGE-01', assetType: 'Firewall', manufacturer: 'Fortinet', model: 'FortiGate 60F', osOrFirmwareVersion: 'FortiOS 7.4.3', ipAddresses: ['10.20.1.1'], criticality: 'Critical', lastCheckInAt: freshIso, lastScanAt: freshIso });

    assert.equal(formatCountdown(new Date(nowMs + (2 * 24 * 60 + 180) * 60_000).toISOString(), nowMs), 'in 2d 3h');
    assert.equal(formatCountdown(new Date(nowMs - 90 * 60_000).toISOString(), nowMs), 'Past due 1h');

    const res = computeDashboardAnalytics({
      assets: [sw1, sw2, fw1], installedSoftware: [], updates: [],
      assetUpdates: [
        makeAssetUpdate({ id: 'au-rb-1', assetId: sw1.id, updateId: 'u-ios', status: 'Reboot required', evidence: 'awaiting reboot', detectedVersion: '17.9.4', targetVersion: '17.9.5', assessedAt: freshIso, updatedAt: freshIso }),
      ],
      connectors: [
        makeConnector({ id: 'c-1', hostname: 'conn-hq', version: '1.0.0', tokenExpiresAt: new Date(nowMs + 3600_000).toISOString(), lastHeartbeatAt: new Date(nowMs - 2 * 60_000).toISOString(), capabilities: [], managedAssetCount: 2 }),
        makeConnector({ id: 'c-2', name: 'Branch Connector', site: 'Branch', hostname: 'conn-br', version: '1.0.0', tokenExpiresAt: new Date(nowMs + 3600_000).toISOString(), lastHeartbeatAt: new Date(nowMs - 45 * 60_000).toISOString(), capabilities: [] }),
      ],
      jobs: [
        makeJob({ id: 'j-stuck', connectorId: 'c-1', idempotencyKey: 'k1', createdAt: new Date(nowMs - 40 * 60_000).toISOString(), updatedAt: new Date(nowMs - 40 * 60_000).toISOString() }),
        makeJob({ id: 'j-fail', connectorId: 'c-2', jobType: 'Backup', state: 'Failed', idempotencyKey: 'k2', attempts: 3, createdAt: freshIso, updatedAt: freshIso }),
      ],
      deployments: [
        makeDeployment({ id: 'dep-1', name: 'Core Firmware Rollout', updateId: 'u-ios', ringId: 'ring-broad', status: 'Failed', requirePreBackup: true, adapterMode: 'On-Premises Connector', createdAt: freshIso, startedAt: freshIso, completedAt: freshIso, failureCount: 1, rollbackPlan: 'Revert', validationSummary: 'Failed' }),
      ],
      deploymentTargets: [makeDeploymentTarget({ id: 'dt-1', assetId: fw1.id, status: 'Reboot Required', progressPercent: 100, attempts: 1 })],
      configurationBackups: [
        { id: 'bk-1', assetId: sw1.id, createdAt: new Date(nowMs - 2 * 86400_000).toISOString(), sizeKb: 42, checksumSha256: 'abc123', configSummary: 'Running config', triggeredBy: 'Admin', status: 'Verified' },
        { id: 'bk-2', assetId: sw2.id, createdAt: new Date(nowMs - 12 * 86400_000).toISOString(), sizeKb: 40, checksumSha256: 'oldhash', configSummary: 'Old config', triggeredBy: 'Admin', status: 'Verified' },
        { id: 'bk-3', assetId: fw1.id, createdAt: freshIso, sizeKb: 0, checksumSha256: '', configSummary: 'Failed', triggeredBy: 'Admin', status: 'Failed' },
      ],
      approvals: [
        makeApproval({ id: 'ap-1', updateId: 'u-ios', targetCount: 2, riskLevel: 'Critical Production', requiredApprovals: 2, requestedByName: 'Ops', requestedAt: freshIso, proposedTargetsSummary: 'Core switches', maintenanceWindowSummary: 'Sunday 02:00' }),
      ],
      maintenanceWindows: [
        makeMaintenanceWindow({ name: 'Sunday Core Window', assetGroup: 'Core Network', endTime: '04:00', nextRunAt: new Date(nowMs + 5 * 3600_000).toISOString(), failureThresholdPercent: 10 }),
      ],
      staleHours: 72,
      nowMs,
    });

    assert.equal(res.connectorHealth.online, 1);
    assert.equal(res.connectorHealth.offline, 1);
    assert.equal(res.connectorHealth.staleHeartbeats, 1);
    assert.equal(res.jobQueue.stuck, 1);
    assert.equal(res.jobQueue.failed, 1);
    assert.equal(res.jobQueue.failedRollouts.length, 1);
    assert.equal(res.backupReadiness.eligibleCount, 3);
    assert.equal(res.backupReadiness.coveredCount, 1);
    assert.equal(res.backupReadiness.missingCount, 2);
    assert.equal(res.backupReadiness.readinessPct, 33);
    assert.equal(res.pendingApprovals.length, 1);
    assert.equal(res.criticalApprovalsCount, 1);
    assert.equal(res.nextMaintenanceWindow?.countdownLabel, 'in 5h');
    assert.equal(res.driftedGroupCount, 1);
    assert.equal(res.firmwareDrift[0].model, 'Catalyst 9300');
    assert.equal(res.firmwareDrift[0].distinctVersions, 2);
    assert.equal(res.firmwareDrift[0].drifted, true);

    // 10.10.1.0/24 (50%) sorts before 10.20.1.0/24 (100%)
    assert.equal(res.subnetReachability[0].subnet, '10.10.1.0/24');
    assert.equal(res.subnetReachability[0].reachabilityPct, 50);
    assert.equal(res.subnetReachability[1].subnet, '10.20.1.0/24');
    assert.equal(res.subnetReachability[1].reachabilityPct, 100);

    assert.equal(res.rebootRequiredHosts.length, 2);
    assert.deepEqual(res.rebootRequiredHosts.map((r) => r.asset.id).sort(), ['fw-1', 'sw-1']);
  });
});

describe('Vulnerability risk prioritization (shared/risk.ts)', () => {
  it('ranks ransomware-linked overdue KEV above higher-CVSS non-exploited advisories and scores EPSS + blast radius', () => {
    const nowMs = Date.parse('2026-12-20T00:00:00.000Z');
    const freshIso = new Date(nowMs - 2 * 3600_000).toISOString();

    const fw = makeAsset({ id: 'fw-crit', hostname: 'FW-CORE-01', assetType: 'Firewall', criticality: 'Critical', environment: 'Production', lastCheckInAt: freshIso, lastScanAt: freshIso });
    const srv = makeAsset({ id: 'srv-low', hostname: 'DEV-BOX-01', assetType: 'Linux Server', criticality: 'Low', environment: 'Lab', lastCheckInAt: freshIso, lastScanAt: freshIso });

    const baseUpd = makeUpdate({
      id: 'u-base', title: 'Base', updateType: 'Firmware', vendor: 'Vendor', bulletinId: 'B-1',
      cvssScore: 9.8, affectedProducts: ['FortiOS'], targetVersion: '7.4.5', releaseDate: freshIso,
      downloadSizeMb: 10, rebootRequired: true, serviceDisruption: true,
    });

    const nonExploitedHighCvss: UpdateItem = { ...baseUpd, id: 'u-cvss', externalId: 'CVE-2026-CVSS', knownRansomwareCampaign: false, epssScore: 0.02 };
    const ransomwareOverdueKev: UpdateItem = {
      ...baseUpd, id: 'u-ransom', externalId: 'CVE-2026-RANSOM', cvssScore: 7.8,
      knownExploited: true, knownRansomwareCampaign: true, kevDueDate: '2026-12-10', // 10 days overdue
      epssScore: 0.85, epssPercentile: 0.99,
    };
    const unexposedRansom: UpdateItem = { ...ransomwareOverdueKev, id: 'u-unexposed', externalId: 'CVE-2026-SAFE' };

    const directScore = computeVulnerabilityRiskScore({ update: ransomwareOverdueKev, exposedAssets: [fw], nowMs });
    assert.equal(directScore.isOverdueKev, true);
    assert.equal(directScore.breakdown.kevActive, 28);
    assert.equal(directScore.breakdown.ransomware, 20);
    assert.equal(directScore.breakdown.kevDueUrgency, 6);
    assert.ok(directScore.breakdown.epssProbability >= 10);
    assert.ok(directScore.score >= 85);
    assert.equal(directScore.tier, 'Critical');

    const ranked = rankVulnerabilitiesByRisk({
      assets: [fw, srv],
      updates: [nonExploitedHighCvss, unexposedRansom, ransomwareOverdueKev],
      assetUpdates: [
        makeAssetUpdate({ id: 'au-r', assetId: fw.id, updateId: ransomwareOverdueKev.id, evidence: 'vulnerable', detectedVersion: '7.4.1', targetVersion: '7.4.5', assessedAt: freshIso, updatedAt: freshIso }),
        makeAssetUpdate({ id: 'au-c', assetId: srv.id, updateId: nonExploitedHighCvss.id, evidence: 'vulnerable', detectedVersion: '1.0', targetVersion: '2.0', assessedAt: freshIso, updatedAt: freshIso }),
        makeAssetUpdate({ id: 'au-s', assetId: fw.id, updateId: unexposedRansom.id, status: 'Compliant', evidence: 'patched', detectedVersion: '7.4.5', targetVersion: '7.4.5', assessedAt: freshIso, updatedAt: freshIso, verifiedAt: freshIso }),
      ],
      staleHours: 72,
      nowMs,
    });

    assert.deepEqual(ranked.rows.map((r) => r.update.id), ['u-ransom', 'u-cvss', 'u-unexposed']);
    assert.equal(ranked.summary.exposedUpdatesCount, 2);
    assert.equal(ranked.summary.ransomwareOpenCount, 1);
    assert.equal(ranked.summary.kevOpenCount, 1);
    assert.equal(ranked.summary.overdueKevCount, 1);
    assert.equal(ranked.summary.highEpssCount, 1);
  });

  it('treats stale or unverified Compliant pairs as exposed and breaks ties using overdue KEV', () => {
    const nowMs = Date.parse('2026-12-20T00:00:00.000Z');
    const freshIso = new Date(nowMs - 2 * 3600_000).toISOString();
    const staleIso = new Date(nowMs - 96 * 3600_000).toISOString();

    const staleHost = makeAsset({ id: 'srv-stale', hostname: 'STALE-01', criticality: 'High', lastCheckInAt: staleIso, lastScanAt: staleIso });
    const freshHost = makeAsset({ id: 'srv-fresh', hostname: 'FRESH-01', criticality: 'High', lastCheckInAt: freshIso, lastScanAt: freshIso });

    const baseUpd = makeUpdate({
      id: 'u-tie-1', externalId: 'CVE-2026-1111', title: 'Overdue KEV', vendor: 'Vendor', bulletinId: 'B-11',
      cves: ['CVE-2026-1111'], cvssScore: 0, // force severity fallback (9.0)
      knownExploited: true, knownRansomwareCampaign: true, kevDueDate: '2026-12-15', epssScore: 0.7,
      affectedProducts: ['Linux'], targetVersion: '2.0', releaseDate: freshIso, downloadSizeMb: 10, rebootRequired: true,
    });
    const unverifiedOnFresh = { ...baseUpd, id: 'u-tie-2', externalId: 'CVE-2026-2222', title: 'Same score, not overdue', kevDueDate: '2027-01-15' };

    const ranked = rankVulnerabilitiesByRisk({
      assets: [staleHost, freshHost],
      updates: [unverifiedOnFresh, baseUpd],
      assetUpdates: [
        makeAssetUpdate({ id: 'au-stale-compliant', assetId: staleHost.id, updateId: baseUpd.id, status: 'Compliant', evidence: 'claimed compliant but host is stale', detectedVersion: '2.0', targetVersion: '2.0', assessedAt: staleIso, updatedAt: staleIso, verifiedAt: staleIso }),
        makeAssetUpdate({ id: 'au-unverified-compliant', assetId: freshHost.id, updateId: unverifiedOnFresh.id, status: 'Compliant', evidence: 'missing verifiedAt', detectedVersion: '2.0', targetVersion: '2.0', assessedAt: freshIso, updatedAt: freshIso, verifiedAt: null }),
      ],
      staleHours: 72,
      nowMs,
    });

    assert.equal(ranked.summary.exposedUpdatesCount, 2);
    assert.equal(ranked.rows[0].update.id, 'u-tie-1');
    assert.equal(ranked.rows[0].exposedAssetCount, 1);
    assert.equal(ranked.rows[0].risk.isOverdueKev, true);
    assert.ok(ranked.rows[0].risk.factors.includes('High EPSS 70%'));
    assert.equal(ranked.rows[0].risk.breakdown.cvssBase, 25); // fallback 9.0/10 * 28 = 25
  });
});

describe('Unified risk queue & passive reassessment', () => {
  it('surfaces Important ransomware/KEV updates first in topRiskPriorities and updates Pending pairs when package upgrades', () => {
    const nowMs = Date.parse('2026-12-20T00:00:00.000Z');
    const freshIso = new Date(nowMs - 3600_000).toISOString();
    const db = createLiveDatabase();
    const host = makeAsset({ id: 'ast-risk-1', hostname: 'APP-EDGE-01', criticality: 'Critical', lastCheckInAt: freshIso, lastScanAt: freshIso });
    db.assets = [host];
    db.installedSoftware = [
      makeSoftware({ id: 'sw-1', assetId: host.id, name: 'curl', vendor: 'Debian', version: '8.5.0', installDate: freshIso }),
      makeSoftware({ id: 'sw-2', assetId: host.id, name: 'openssl', vendor: 'Debian', version: '3.0.10', installDate: freshIso }),
    ];

    const impRansomware = makeUpdate({
      id: 'u-imp-kev', externalId: 'CVE-2026-7777', title: 'curl active ransomware exploit', updateType: 'Application Update',
      vendor: 'curl', bulletinId: 'CVE-2026-7777', cves: ['CVE-2026-7777'], severity: 'Important', cvssScore: 7.8,
      knownExploited: true, knownRansomwareCampaign: true, epssScore: 0.9, affectedProducts: ['curl'],
      targetVersion: '8.6.0', releaseDate: freshIso, downloadSizeMb: 5, source: 'CISA KEV Live',
    });

    const critUnexploited: UpdateItem = {
      ...impRansomware, id: 'u-crit-no-kev', externalId: 'CVE-2026-8888', title: 'openssl non-exploited critical',
      vendor: 'OpenSSL', cves: ['CVE-2026-8888'], severity: 'Critical', cvssScore: 9.8,
      knownExploited: false, knownRansomwareCampaign: false, epssScore: 0.01, affectedProducts: ['openssl'], targetVersion: '3.0.15',
    };

    db.updates = [critUnexploited, impRansomware];
    assert.equal(assessAllAssetsAgainstUpdates(db), 2);

    const analytics = computeDashboardAnalytics({ assets: db.assets, installedSoftware: db.installedSoftware, updates: db.updates, assetUpdates: db.assetUpdates, staleHours: 72, nowMs });
    assert.equal(analytics.topRiskPriorities[0].update.id, 'u-imp-kev');
    assert.ok(analytics.topRiskPriorities[0].risk.score > analytics.topRiskPriorities[1].risk.score);

    // Exclude openssl pair, upgrade curl -> re-assessment updates curl to Compliant and preserves exclusion
    db.assetUpdates.find((p) => p.updateId === 'u-crit-no-kev')!.status = 'Excluded';
    db.installedSoftware[0].version = '8.6.1';

    assert.equal(assessAllAssetsAgainstUpdates(db), 1);
    assert.equal(db.assetUpdates.find((p) => p.updateId === 'u-imp-kev')?.status, 'Compliant');
    assert.equal(db.assetUpdates.find((p) => p.updateId === 'u-crit-no-kev')?.status, 'Excluded');
  });

  it('weights Internet-Facing/DMZ assets (+4) and evaluates custom risk-tier SLA countdowns/breaches', () => {
    const nowMs = Date.parse('2026-12-20T00:00:00.000Z');
    const exposed10DaysAgo = new Date(nowMs - 10 * 86_400_000).toISOString();

    const internalHost = makeAsset({ id: 'srv-int', hostname: 'INT-APP-01', criticality: 'High', internetFacing: false, lastCheckInAt: new Date(nowMs - 3600_000).toISOString() });
    const dmzHost = makeAsset({ id: 'srv-dmz', hostname: 'EDGE-DMZ-01', criticality: 'High', internetFacing: true, lastCheckInAt: new Date(nowMs - 3600_000).toISOString() });

    const vuln = makeUpdate({
      id: 'u-dmz', externalId: 'CVE-2026-9901', title: 'Edge reverse proxy RCE', updateType: 'Application Update',
      vendor: 'Nginx', bulletinId: 'CVE-2026-9901', cves: ['CVE-2026-9901'], severity: 'Important', cvssScore: 7.5,
      knownExploited: true, knownRansomwareCampaign: false, epssScore: 0.4, affectedProducts: ['nginx'],
      targetVersion: '1.26.2', releaseDate: exposed10DaysAgo, downloadSizeMb: 4, source: 'CISA KEV Live',
    });

    const riskSlaDays = { Critical: 7, High: 14, Medium: 30, Low: 90 };
    const internalScore = computeVulnerabilityRiskScore({ update: vuln, exposedAssets: [internalHost], riskSlaDays, earliestExposedAtMs: Date.parse(exposed10DaysAgo), nowMs });
    const dmzScore = computeVulnerabilityRiskScore({ update: vuln, exposedAssets: [dmzHost], riskSlaDays, earliestExposedAtMs: Date.parse(exposed10DaysAgo), nowMs });

    assert.equal(internalScore.breakdown.internetExposure, 0);
    assert.equal(dmzScore.breakdown.internetExposure, 4);
    assert.equal(dmzScore.score - internalScore.score, 4);
    assert.ok(dmzScore.factors.includes('Internet-Facing'));
    assert.equal(dmzScore.tier, 'High');
    assert.equal(dmzScore.slaTargetDays, 14);
    assert.equal(dmzScore.slaDaysRemaining, 4);
    assert.equal(dmzScore.isSlaBreached, false);

    // Tighter High SLA (5d) breaches at 10d elapsed
    const tightSla = rankVulnerabilitiesByRisk({
      assets: [dmzHost],
      updates: [vuln],
      assetUpdates: [makeAssetUpdate({ id: 'au-dmz', assetId: dmzHost.id, updateId: vuln.id, evidence: 'vulnerable', detectedVersion: '1.24.0', targetVersion: '1.26.2', assessedAt: exposed10DaysAgo, updatedAt: exposed10DaysAgo })],
      riskSlaDays: { Critical: 3, High: 5, Medium: 14, Low: 30 },
      nowMs,
    });
    assert.equal(tightSla.rows[0].risk.isSlaBreached, true);
    assert.equal(tightSla.rows[0].risk.slaDaysRemaining, -5);
    assert.equal(tightSla.summary.slaBreachedCount, 1);
    assert.equal(tightSla.summary.internetFacingOpenCount, 1);
  });

  it('selects recent KEVs plus older fleet-matched vendor/product KEV entries while skipping existing ones', () => {
    const fortinetAsset = makeAsset({ id: 'fw-1', hostname: 'FW-PERIMETER-01', manufacturer: 'Fortinet', model: 'FortiGate 200F', osOrFirmwareVersion: 'FortiOS 7.2.4', assetType: 'Firewall' });

    const kevs: CisaKevEntry[] = [
      { cveID: 'CVE-2026-0002', vendorProject: 'Apache', product: 'Tomcat', vulnerabilityName: 'Recent KEV', dateAdded: '2026-12-18', shortDescription: '', requiredAction: '', dueDate: '2026-12-28' },
      { cveID: 'CVE-2026-0001', vendorProject: 'Adobe', product: 'ColdFusion', vulnerabilityName: 'Already Imported', dateAdded: '2026-12-19', shortDescription: '', requiredAction: '', dueDate: '2026-12-29' },
      { cveID: 'CVE-2023-27997', vendorProject: 'Fortinet', product: 'FortiOS', vulnerabilityName: 'Older FortiOS SSL-VPN RCE', dateAdded: '2023-06-13', shortDescription: '', requiredAction: '', dueDate: '2023-07-04' },
      { cveID: 'CVE-2021-99999', vendorProject: 'UnrelatedVendor', product: 'LegacySCADA', vulnerabilityName: 'Unmatched Old KEV', dateAdded: '2021-11-03', shortDescription: '', requiredAction: '', dueDate: '2021-11-17' },
    ];

    const selected = selectKevsForImport(
      kevs,
      [fortinetAsset],
      [makeSoftware({ id: 'sw-curl', assetId: fortinetAsset.id, vendor: 'curl', installDate: '2026-12-01', source: 'pkg' })],
      new Set(['CVE-2026-0001']),
      1 // Only 1 newest KEV window, plus fleet-matched older KEV
    );

    const ids = selected.map((k) => k.cveID);
    assert.ok(!ids.includes('CVE-2026-0001')); // skipped already existing
    assert.ok(!ids.includes('CVE-2021-99999')); // unrelated older KEV omitted
    assert.ok(ids.includes('CVE-2023-27997')); // older Fortinet/FortiOS fleet match included
  });

  it('auto-promotes live pendingUpdates into catalog updates, requiredPatchManifest, and marks resolved items Compliant', () => {
    const db = createLiveDatabase();
    const winAsset = makeAsset({
      id: 'win-live-1',
      hostname: 'WIN10-LAB-01',
      assetType: 'Windows Desktop',
      osOrFirmwareVersion: 'Windows 10 Pro 1709',
      pendingUpdatesScannedAt: '2026-12-22T13:28:00.000Z',
      pendingUpdates: [
        {
          id: 'pu-kb-1',
          category: 'OS Patch',
          title: '2021-05 Update for Windows 10 Version 1709 (KB4023057)',
          kbId: 'KB4023057',
          source: 'Windows Update',
          rebootRequired: false,
        },
        {
          id: 'pu-drv-1',
          category: 'Driver',
          title: 'Intel Corporation - Display - 27.20.100.8854',
          availableVersion: '2020-10-14',
          source: 'Windows Update',
          rebootRequired: false,
        },
      ],
    });
    db.assets = [winAsset];
    db.updates = [];
    db.assetUpdates = [];

    const firstPass = syncPendingUpdatesToCatalog(db);
    assert.ok(firstPass >= 4);
    assert.equal(db.updates.length, 2);
    assert.equal(db.assetUpdates.length, 2);
    assert.ok(db.assetUpdates.every((au) => au.status === 'Pending'));

    const manifest = getRequiredPatchManifest(db);
    assert.equal(manifest.length, 2);
    assert.ok(manifest.some((m) => m.externalId === 'KB4023057'));
    assert.ok(manifest.some((m) => m.title.includes('Intel Corporation - Display')));

    // Idempotent across repeated calls and assessAllAssetsAgainstUpdates
    assert.equal(syncPendingUpdatesToCatalog(db), 0);
    assessAllAssetsAgainstUpdates(db);
    assert.ok(db.assetUpdates.every((au) => au.status === 'Pending'));

    // Next live scan no longer reports the KB -> marked Compliant automatically
    winAsset.pendingUpdates = (winAsset.pendingUpdates ?? []).filter((p) => p.kbId !== 'KB4023057');
    winAsset.pendingUpdatesScannedAt = '2026-12-23T09:00:00.000Z';
    syncPendingUpdatesToCatalog(db);

    const kbUpdate = db.updates.find((u) => u.externalId === 'KB4023057');
    assert.ok(kbUpdate);
    const kbPair = db.assetUpdates.find((au) => au.updateId === kbUpdate.id);
    assert.equal(kbPair?.status, 'Compliant');
    assert.equal(getRequiredPatchManifest(db).length, 1);
  });

  it('preserves live Pending status when matched to an existing MSRC catalog update with non-comparable targetVersion', () => {
    const db = createLiveDatabase();
    const msrcUpdate = makeUpdate({
      id: 'upd-msrc-5039211',
      externalId: 'KB5039211',
      bulletinId: 'KB5039211',
      title: 'Windows 10 Cumulative Update KB5039211',
      targetVersion: 'Latest',
      affectedProducts: ['Windows 10'],
      source: 'Microsoft MSRC Live',
    });
    const winAsset = makeAsset({
      id: 'win-live-msrc',
      hostname: 'WIN10-MSRC-01',
      assetType: 'Windows Desktop',
      osOrFirmwareVersion: 'Windows 10 Pro 22H2',
      pendingUpdatesScannedAt: '2026-12-22T13:28:00.000Z',
      pendingUpdates: [
        {
          id: 'pu-msrc-1',
          category: 'OS Patch',
          title: 'Cumulative Update for Windows 10 (KB5039211)',
          kbId: 'KB5039211',
          source: 'Windows Update',
          rebootRequired: true,
        },
      ],
    });
    db.assets = [winAsset];
    db.updates = [msrcUpdate];
    db.assetUpdates = [];

    assessAllAssetsAgainstUpdates(db);

    assert.equal(db.updates.length, 1, 'Should reuse existing MSRC update instead of duplicating');
    const pair = db.assetUpdates.find((au) => au.assetId === winAsset.id && au.updateId === msrcUpdate.id);
    assert.equal(pair?.status, 'Pending', 'Live Pending finding must not be downgraded to Not assessed');
  });

  it('captures UpdateID + RevisionNumber + MaxDownloadSize, merges identical revisions across endpoints, separates distinct revisions, and flips resolved Reboot required to Compliant', () => {
    const rawItems = [
      {
        title: '2026-12 Cumulative Update for Windows 11 (KB5049999)',
        updateId: '11111111-2222-3333-4444-555555555555',
        revisionNumber: 201,
        maxDownloadSizeBytes: 700 * 1024 * 1024,
        kbIds: ['5049999'],
        severity: 'Critical',
        categories: ['Security Updates'],
        rebootRequired: true,
      },
      // Duplicate exact UpdateID + RevisionNumber should collapse
      {
        title: '2026-12 Cumulative Update for Windows 11 (KB5049999)',
        updateId: '11111111-2222-3333-4444-555555555555',
        revisionNumber: 201,
        maxDownloadSizeBytes: 700 * 1024 * 1024,
        kbIds: ['5049999'],
        severity: 'Critical',
        categories: ['Security Updates'],
        rebootRequired: true,
      },
      // Different RevisionNumber for the same UpdateID + KB must remain distinct
      {
        title: '2026-12 Cumulative Update for Windows 11 (KB5049999)',
        updateId: '11111111-2222-3333-4444-555555555555',
        revisionNumber: 202,
        maxDownloadSizeBytes: 710 * 1024 * 1024,
        kbIds: ['5049999'],
        severity: 'Critical',
        categories: ['Security Updates'],
        rebootRequired: true,
      },
    ];

    const normalized = normalizeRawWindowsPendingUpdates(rawItems);
    assert.equal(normalized.length, 2);
    assert.equal(normalized[0].sourceUpdateId, '11111111-2222-3333-4444-555555555555');
    assert.equal(normalized[0].revisionNumber, 201);
    assert.equal(normalized[0].maxDownloadSizeBytes, 700 * 1024 * 1024);
    assert.equal(normalized[1].revisionNumber, 202);
    assert.notEqual(normalized[0].id, normalized[1].id);

    const db = createLiveDatabase();
    const pc1 = makeAsset({
      id: 'pc-1',
      hostname: 'WS-01',
      assetType: 'Windows Desktop',
      pendingUpdatesScannedAt: '2026-12-22T12:00:00.000Z',
      pendingUpdates: [normalized[0]],
    });
    const pc2 = makeAsset({
      id: 'pc-2',
      hostname: 'WS-02',
      assetType: 'Windows Desktop',
      pendingUpdatesScannedAt: '2026-12-22T12:00:00.000Z',
      pendingUpdates: [normalized[0]],
    });
    const pc3 = makeAsset({
      id: 'pc-3',
      hostname: 'WS-03',
      assetType: 'Windows Desktop',
      pendingUpdatesScannedAt: '2026-12-22T12:00:00.000Z',
      pendingUpdates: [normalized[1]],
    });
    db.assets = [pc1, pc2, pc3];
    db.updates = [];
    db.assetUpdates = [];

    syncPendingUpdatesToCatalog(db);
    assert.equal(db.updates.length, 2, 'Rev 201 and Rev 202 must remain separate catalog updates');
    const manifest = getRequiredPatchManifest(db);
    const rev201 = manifest.find((m) => m.revisionNumber === 201);
    const rev202 = manifest.find((m) => m.revisionNumber === 202);
    assert.ok(rev201 && rev202);
    assert.equal(rev201.affectedAssets, 2, 'PC-1 and PC-2 reporting Rev 201 merge into one entry');
    assert.equal(rev201.estimatedSizeBytes, 700 * 1024 * 1024);
    assert.equal(rev202.affectedAssets, 1);

    // Mark PC-1 Reboot required -> rescan while still reported keeps Reboot required
    const pc1Pair = db.assetUpdates.find((au) => au.assetId === 'pc-1' && au.updateId === rev201.updateId)!;
    pc1Pair.status = 'Reboot required';
    syncPendingUpdatesToCatalog(db);
    assert.equal(pc1Pair.status, 'Reboot required');

    // After reboot, PC-1 rescan no longer reports Rev 201 -> flips to Compliant
    pc1.pendingUpdates = [];
    pc1.pendingUpdatesScannedAt = '2026-12-23T08:00:00.000Z';
    syncPendingUpdatesToCatalog(db);
    assert.equal(pc1Pair.status, 'Compliant');
  });

  it('does not flip upd-live-* pairs from Pending to Compliant when Windows Update scan failed or reboot is pending', () => {
    const db = createLiveDatabase();
    const pendingItem = normalizeRawWindowsPendingUpdates([
      {
        title: '2026-12 Cumulative Update for Windows 11 (KB5066791)',
        updateId: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
        revisionNumber: 1,
        kbIds: ['5066791'],
        severity: 'Critical',
        categories: ['Security Updates'],
        rebootRequired: true,
      },
    ])[0];

    const host = makeAsset({
      id: 'win-reboot-1',
      hostname: 'WIN-RB-01',
      assetType: 'Windows Desktop',
      pendingUpdatesScannedAt: '2026-12-22T12:00:00.000Z',
      pendingUpdatesWuaOk: true,
      pendingUpdatesRebootPending: false,
      pendingUpdates: [pendingItem],
    });
    db.assets = [host];
    db.updates = [];
    db.assetUpdates = [];

    syncPendingUpdatesToCatalog(db);
    const livePair = db.assetUpdates.find((au) => au.assetId === host.id && au.updateId.startsWith('upd-live-'));
    assert.equal(livePair?.status, 'Pending');

    // Scenario 1: Rescan returns empty WUA list because WUA failed (pendingUpdatesWuaOk === false) -> must remain Pending
    host.pendingUpdates = [];
    host.pendingUpdatesWuaOk = false;
    host.pendingUpdatesRebootPending = false;
    host.pendingUpdatesScannedAt = '2026-12-22T13:00:00.000Z';
    syncPendingUpdatesToCatalog(db);
    assert.equal(livePair?.status, 'Pending');

    // Scenario 2: Rescan returns empty WUA list while device is waiting on a reboot after uninstall -> must remain Pending
    host.pendingUpdatesWuaOk = true;
    host.pendingUpdatesRebootPending = true;
    host.pendingUpdatesScannedAt = '2026-12-22T14:00:00.000Z';
    syncPendingUpdatesToCatalog(db);
    assert.equal(livePair?.status, 'Pending');

    // Scenario 3: Device restarts and clean WUA rescan no longer reports it -> flips to Compliant
    host.pendingUpdatesWuaOk = true;
    host.pendingUpdatesRebootPending = false;
    host.pendingUpdatesScannedAt = '2026-12-22T15:00:00.000Z';
    syncPendingUpdatesToCatalog(db);
    assert.equal(livePair?.status, 'Compliant');
  });
});

