import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  UNSPECIFIED_TARGET_VERSION,
  compareComparableVersions,
  compareLooseVersions,
  doesAssetMatchAffectedProduct,
  extractComparableFirmwareOrBiosVersion,
  extractFixedVersionFromText,
  extractVersionAfterProduct,
  findExactInstalledPackage,
  isComparableVersion,
  isValidDebianPackageName,
} from '../server/adapters/index.ts';
import { computeDashboardSummary, recordDailyTrendSnapshot } from '../server/engine/index.ts';
import {
  type CisaKevEntry,
  assessAllAssetsAgainstUpdates,
  extractFixedVersionFromEndoflife,
  extractFixedVersionFromNvdCve,
  extractFixedVersionFromOsvVuln,
  extractMsrcCvrfDetails,
  inferOsFirmwareEndoflifeSlug,
  selectKevsForImport,
  syncLiveVulnerabilityFeeds,
  syncPendingUpdatesToCatalog,
} from '../server/feeds/index.ts';
import { getRequiredPatchManifest } from '../server/patch-repo/index.ts';
import { parseSnmpV2cSysDescrResponse } from '../server/remote-scan/snmpProbe.ts';
import { normalizeRawWindowsPendingUpdates } from '../server/remote-scan/windowsPending.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import { computeCompliancePercent, isAssetReachableAndFresh, isPairVerifiedCompliant } from '../shared/compliance.ts';
import { computeVulnerabilityRiskScore, rankVulnerabilitiesByRisk } from '../shared/risk.ts';
import type { AssetUpdate, UpdateItem } from '../shared/types/index.ts';
import { computeDashboardAnalytics, formatCountdown, getEffectiveAssetHealth } from '../src/utils/dashboardAnalytics.ts';
import {
  makeApproval,
  makeAsset,
  makeAssetUpdate,
  makeConnector,
  makeDeployment,
  makeDeploymentTarget,
  makeHardware,
  makeJob,
  makeMaintenanceWindow,
  makeSoftware,
  makeUpdate,
} from './helpers/testFixtures.ts';

describe('Compliance, Risk Scoring, Version Matching & Threat Feeds', () => {
  it('computes compliance percentages, asset check-in freshness, and verified pair eligibility', () => {
    const now = Date.parse('2026-06-01T12:00:00.000Z');
    assert.equal(computeCompliancePercent(0, 0, 1), 0);
    assert.equal(computeCompliancePercent(5, 0, 0), 0);
    assert.equal(computeCompliancePercent(2, 3, 1), 66.7);
    assert.equal(computeCompliancePercent(2, 3, 0), 67);
    assert.equal(computeCompliancePercent(3, 4, 1), 75);
    assert.equal(computeCompliancePercent(4, 4, 1), 100);

    const freshCheckIn = new Date(now - 2 * 3600_000).toISOString();
    const staleCheckIn = new Date(now - 48 * 3600_000).toISOString();
    assert.equal(isAssetReachableAndFresh({ connectorHealth: 'Healthy', lastCheckInAt: freshCheckIn }, 24, now), true);
    assert.equal(isAssetReachableAndFresh({ connectorHealth: 'Healthy', lastCheckInAt: staleCheckIn }, 24, now), false);
    assert.equal(isAssetReachableAndFresh({ connectorHealth: 'Unreachable', lastCheckInAt: freshCheckIn }, 24, now), false);
    assert.equal(isAssetReachableAndFresh({ connectorHealth: 'Stale', lastCheckInAt: freshCheckIn }, 24, now), false);
    assert.equal(isAssetReachableAndFresh({ connectorHealth: 'Healthy', lastCheckInAt: null }, 24, now), false);

    const freshAsset = { connectorHealth: 'Healthy' as const, lastCheckInAt: freshCheckIn };
    assert.equal(isPairVerifiedCompliant({ status: 'Compliant', verifiedAt: freshCheckIn }, freshAsset, 24, now), true);
    assert.equal(isPairVerifiedCompliant({ status: 'Compliant', verifiedAt: null }, freshAsset, 24, now), false);
    assert.equal(isPairVerifiedCompliant({ status: 'Pending', verifiedAt: freshCheckIn }, freshAsset, 24, now), false);
  });

  it('computes consistent dashboard analytics across health, worst volume usage, scoped CVEs, SLA breaches, and 30-day trends', () => {
    const nowMs = Date.parse('2026-06-15T12:00:00.000Z');
    const freshIso = new Date(nowMs - 4 * 3600_000).toISOString();
    const staleIso = new Date(nowMs - 100 * 3600_000).toISOString();
    const oldExposedIso = new Date(nowMs - 20 * 86400_000).toISOString();

    const freshHealthy = makeAsset({ id: 'a-fresh', hostname: 'SRV-FRESH', connectorHealth: 'Healthy', lastCheckInAt: freshIso, lastScanAt: freshIso });
    const staleHealthy = makeAsset({ id: 'a-stale', hostname: 'SRV-STALE', connectorHealth: 'Healthy', lastCheckInAt: staleIso, lastScanAt: staleIso });
    const unreachable = makeAsset({ id: 'a-off', hostname: 'SRV-OFFLINE', connectorHealth: 'Unreachable', lastCheckInAt: freshIso, lastScanAt: freshIso });
    assert.equal(getEffectiveAssetHealth(freshHealthy, 72, nowMs), 'Healthy');
    assert.equal(getEffectiveAssetHealth(staleHealthy, 72, nowMs), 'Stale');
    assert.equal(getEffectiveAssetHealth(unreachable, 72, nowMs), 'Unreachable');

    const critKev = makeUpdate({ id: 'u-crit', title: 'Critical Fix', bulletinId: 'KB500001', cvssScore: 9.8, knownExploited: true, targetVersion: '24H2', releaseDate: freshIso, downloadSizeMb: 120, source: 'CISA KEV Live', rebootRequired: true });
    const kpiRes = computeDashboardAnalytics({
      assets: [freshHealthy, staleHealthy, unreachable],
      installedSoftware: [],
      updates: [critKev],
      assetUpdates: [
        makeAssetUpdate({ id: 'au-1', assetId: 'a-fresh', updateId: 'u-crit', status: 'Compliant', evidence: 'verified', detectedVersion: '24H2', targetVersion: '24H2', assessedAt: freshIso, updatedAt: freshIso, verifiedAt: freshIso }),
        makeAssetUpdate({ id: 'au-2', assetId: 'a-fresh', updateId: 'u-crit', status: 'Compliant', evidence: 'unverified', detectedVersion: '24H2', targetVersion: '24H2', assessedAt: freshIso, updatedAt: freshIso, verifiedAt: null }),
        makeAssetUpdate({ id: 'au-3', assetId: 'a-stale', updateId: 'u-crit', status: 'Compliant', evidence: 'old', detectedVersion: '24H2', targetVersion: '24H2', assessedAt: staleIso, updatedAt: staleIso, verifiedAt: staleIso }),
        makeAssetUpdate({ id: 'au-4', assetId: 'a-off', updateId: 'u-crit', status: 'Compliant', evidence: 'offline', detectedVersion: '24H2', targetVersion: '24H2', assessedAt: freshIso, updatedAt: freshIso, verifiedAt: freshIso }),
      ],
      staleHours: 72,
      nowMs,
    });
    assert.deepEqual(kpiRes.healthCounts, { Healthy: 1, Degraded: 0, Stale: 1, Unreachable: 1 });
    assert.equal(kpiRes.reachabilityPct, 33);
    assert.equal(kpiRes.compliantPairs, 1);
    assert.equal(kpiRes.compliancePct, 25);
    assert.equal(kpiRes.missingCriticalCount, 3);
    assert.equal(kpiRes.missingKevCount, 3);
    assert.equal(kpiRes.severityExposure.find((s) => s.severity === 'Critical')?.open, 3);
    assert.ok(kpiRes.attentionAssets.some((a) => a.id === 'a-stale' && a.effectiveHealth === 'Stale'));

    // Disk worst-volume % vs aggregate average + unknown SMART disk tracking
    const diskHost = makeAsset({
      id: 'fw-disk', hostname: 'FW-EDGE-01',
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
    const diskRes = computeDashboardAnalytics({ assets: [diskHost], installedSoftware: [], updates: [], assetUpdates: [], staleHours: 72 });
    assert.deepEqual({ total: diskRes.totalPhysicalDisks, healthy: diskRes.healthyDisks, unknown: diskRes.unknownHealthDisks, unhealthy: diskRes.unhealthyDisks }, { total: 2, healthy: 1, unknown: 1, unhealthy: 0 });
    assert.equal(diskRes.maxVolumeUsedPct, 98);
    assert.equal(diskRes.maxVolumeLabel, 'FW-EDGE-01 /var');
    assert.equal(diskRes.matrixRows[0].diskUsedPct, 2);
    assert.equal(diskRes.matrixRows[0].worstVolumePct, 98);

    // Untruncated scoped openCriticalCves past backend 12-item cap + SLA/OS composition
    const db = createLiveDatabase();
    const hqHost = makeAsset({ id: 'hq-1', hostname: 'HQ-SRV-01', site: 'HQ', assetType: 'Windows Server', lastCheckInAt: freshIso, lastScanAt: freshIso });
    const brHost = makeAsset({ id: 'br-1', hostname: 'BR-SRV-01', site: 'Branch', assetType: 'Linux Server', lastCheckInAt: freshIso, lastScanAt: freshIso });
    const mkCrit = (id: string, daysAgo: number, cvssScore: number) =>
      makeUpdate({ id, externalId: `CVE-2026-${id}`, title: `Crit ${id}`, bulletinId: `KB-${id}`, cves: [`CVE-2026-${id}`], cvssScore, targetVersion: '24H2', releaseDate: new Date(nowMs - daysAgo * 86400_000).toISOString(), downloadSizeMb: 50 });
    const critUpds: UpdateItem[] = [];
    const critPairs: AssetUpdate[] = [];
    for (let i = 0; i < 14; i++) {
      const u = mkCrit(`hq-${i}`, 60 + i, 9.0);
      critUpds.push(u);
      critPairs.push(makeAssetUpdate({ id: `au-${u.id}`, assetId: hqHost.id, updateId: u.id, status: 'Pending', assessedAt: freshIso, updatedAt: freshIso }));
    }
    for (const u of [mkCrit('br-a', 5, 9.1), mkCrit('br-b', 10, 9.8), mkCrit('br-c', 10, 9.9)]) {
      critUpds.push(u);
      critPairs.push(makeAssetUpdate({ id: `au-${u.id}`, assetId: brHost.id, updateId: u.id, status: 'Pending', assessedAt: freshIso, updatedAt: freshIso }));
    }
    db.assets = [hqHost, brHost];
    db.updates = critUpds;
    db.assetUpdates = critPairs;
    const summary = computeDashboardSummary(db);
    assert.equal(summary.oldestUnpatchedCritical.length, 12);
    assert.ok(summary.oldestUnpatchedCritical.every((c) => c.site === 'HQ'));
    assert.equal(computeDashboardAnalytics({ assets: db.assets, installedSoftware: [], updates: db.updates, assetUpdates: db.assetUpdates, staleHours: 72, nowMs }).openCriticalCves.length, 17);
    assert.deepEqual(computeDashboardAnalytics({ assets: [brHost], installedSoftware: [], updates: db.updates, assetUpdates: db.assetUpdates, staleHours: 72, nowMs }).openCriticalCves.map((c) => c.updateId), ['br-c', 'br-b', 'br-a']);

    // SLA breach, OS/role breakdown & 30-day trendHistory cap purity
    const kevBug = makeUpdate({ id: 'u-kev', externalId: 'CVE-2026-9999', title: 'Ransomware Bug', cvssScore: 9.8, knownExploited: true, knownRansomwareCampaign: true, releaseDate: oldExposedIso });
    const slaRes = computeDashboardAnalytics({
      assets: [hqHost, brHost], installedSoftware: [], updates: [kevBug],
      assetUpdates: [
        makeAssetUpdate({ id: 'au-w', assetId: hqHost.id, updateId: 'u-kev', status: 'Reboot required', assessedAt: oldExposedIso, updatedAt: freshIso }),
        makeAssetUpdate({ id: 'au-l', assetId: brHost.id, updateId: 'u-kev', status: 'Compliant', assessedAt: freshIso, updatedAt: freshIso, verifiedAt: freshIso }),
      ],
      deployments: [makeDeployment({ id: 'dep-r', status: 'Running', updateId: 'u-kev', successCount: 1, createdAt: freshIso, startedAt: freshIso })],
      staleHours: 72, nowMs,
    });
    assert.equal(slaRes.ransomwareLinkedCount, 1);
    assert.equal(slaRes.slaMetrics.breachedCount, 1);
    assert.equal(slaRes.deploymentStats.active, 1);
    assert.equal(slaRes.endpointCategoryBreakdown.find((b) => b.label === 'Servers')?.count, 2);

    const trendDb = createLiveDatabase();
    const todayIso = new Date().toISOString();
    trendDb.assets = [makeAsset({ id: 'a-t', hostname: 'TREND-01', lastCheckInAt: todayIso, lastScanAt: todayIso })];
    trendDb.updates = [makeUpdate({ id: 'u-t', targetVersion: '24H2', releaseDate: todayIso })];
    trendDb.assetUpdates = [makeAssetUpdate({ id: 'au-t', assetId: 'a-t', updateId: 'u-t', status: 'Compliant', detectedVersion: '24H2', targetVersion: '24H2', verifiedAt: todayIso })];
    const baseMs = Date.now() - 31 * 86400_000;
    trendDb.trendHistory = Array.from({ length: 30 }, (_, idx) => ({ date: new Date(baseMs + idx * 86400_000).toISOString().slice(0, 10), compliancePercent: 50, compliantPairs: 1, nonCompliantPairs: 1, excludedPairs: 0 }));
    const origSnap = structuredClone(trendDb.trendHistory);
    const pureSummary = computeDashboardSummary(trendDb);
    assert.deepEqual(trendDb.trendHistory, origSnap);
    assert.equal(pureSummary.trend30Days[29].compliancePercent, 100);
    recordDailyTrendSnapshot(trendDb);
    assert.equal(trendDb.trendHistory.length, 30);
  });

  it('tracks connector heartbeats, stuck jobs, 7-day backup readiness, countdowns, firmware drift, subnet reachability, and reboot queue', () => {
    const nowMs = Date.parse('2026-06-20T12:00:00.000Z');
    const freshIso = new Date(nowMs - 2 * 3600_000).toISOString();
    const staleIso = new Date(nowMs - 100 * 3600_000).toISOString();
    assert.equal(formatCountdown(new Date(nowMs + (2 * 24 * 60 + 180) * 60_000).toISOString(), nowMs), 'in 2d 3h');
    assert.equal(formatCountdown(new Date(nowMs - 90 * 60_000).toISOString(), nowMs), 'Past due 1h');

    const sw1 = makeAsset({ id: 'sw-1', hostname: 'SW-CORE-01', assetType: 'Network Switch', manufacturer: 'Cisco', model: 'Catalyst 9300', osOrFirmwareVersion: 'IOS XE 17.9.4', ipAddresses: ['10.10.1.2'], criticality: 'Critical', lastCheckInAt: freshIso, lastScanAt: freshIso });
    const sw2 = makeAsset({ id: 'sw-2', hostname: 'SW-ACCESS-02', assetType: 'Network Switch', manufacturer: 'Cisco', model: 'Catalyst 9300', osOrFirmwareVersion: 'IOS XE 17.6.3', ipAddresses: ['10.10.1.3'], criticality: 'High', lastCheckInAt: staleIso, lastScanAt: staleIso });
    const fw1 = makeAsset({ id: 'fw-1', hostname: 'FW-EDGE-01', assetType: 'Firewall', manufacturer: 'Fortinet', model: 'FortiGate 60F', osOrFirmwareVersion: 'FortiOS 7.4.3', ipAddresses: ['10.20.1.1'], criticality: 'Critical', lastCheckInAt: freshIso, lastScanAt: freshIso });

    const res = computeDashboardAnalytics({
      assets: [sw1, sw2, fw1], installedSoftware: [], updates: [],
      assetUpdates: [makeAssetUpdate({ id: 'au-rb-1', assetId: sw1.id, updateId: 'u-ios', status: 'Reboot required', assessedAt: freshIso, updatedAt: freshIso })],
      connectors: [
        makeConnector({ id: 'c-1', hostname: 'conn-hq', version: '1.0.0', tokenExpiresAt: new Date(nowMs + 3600_000).toISOString(), lastHeartbeatAt: new Date(nowMs - 2 * 60_000).toISOString(), managedAssetCount: 2 }),
        makeConnector({ id: 'c-2', name: 'Branch', site: 'Branch', hostname: 'conn-br', version: '1.0.0', tokenExpiresAt: new Date(nowMs + 3600_000).toISOString(), lastHeartbeatAt: new Date(nowMs - 45 * 60_000).toISOString() }),
      ],
      jobs: [
        makeJob({ id: 'j-stuck', connectorId: 'c-1', idempotencyKey: 'k1', createdAt: new Date(nowMs - 40 * 60_000).toISOString(), updatedAt: new Date(nowMs - 40 * 60_000).toISOString() }),
        makeJob({ id: 'j-fail', connectorId: 'c-2', jobType: 'Backup', state: 'Failed', idempotencyKey: 'k2', attempts: 3, createdAt: freshIso, updatedAt: freshIso }),
      ],
      deployments: [makeDeployment({ id: 'dep-1', name: 'Core Firmware', updateId: 'u-ios', status: 'Failed', adapterMode: 'On-Premises Connector', createdAt: freshIso, startedAt: freshIso, completedAt: freshIso, failureCount: 1 })],
      deploymentTargets: [makeDeploymentTarget({ id: 'dt-1', assetId: fw1.id, status: 'Reboot Required', progressPercent: 100, attempts: 1 })],
      configurationBackups: [
        { id: 'bk-1', assetId: sw1.id, createdAt: new Date(nowMs - 2 * 86400_000).toISOString(), sizeKb: 42, checksumSha256: 'abc', configSummary: 'Running', triggeredBy: 'Admin', status: 'Verified' },
        { id: 'bk-2', assetId: sw2.id, createdAt: new Date(nowMs - 12 * 86400_000).toISOString(), sizeKb: 40, checksumSha256: 'old', configSummary: 'Old', triggeredBy: 'Admin', status: 'Verified' },
        { id: 'bk-3', assetId: fw1.id, createdAt: freshIso, sizeKb: 0, checksumSha256: '', configSummary: 'Fail', triggeredBy: 'Admin', status: 'Failed' },
      ],
      approvals: [makeApproval({ id: 'ap-1', riskLevel: 'Critical Production', requiredApprovals: 2, requestedAt: freshIso })],
      maintenanceWindows: [makeMaintenanceWindow({ nextRunAt: new Date(nowMs + 5 * 3600_000).toISOString() })],
      staleHours: 72, nowMs,
    });

    assert.deepEqual({ on: res.connectorHealth.online, off: res.connectorHealth.offline, stale: res.connectorHealth.staleHeartbeats }, { on: 1, off: 1, stale: 1 });
    assert.deepEqual({ stuck: res.jobQueue.stuck, fail: res.jobQueue.failed, rollouts: res.jobQueue.failedRollouts.length }, { stuck: 1, fail: 1, rollouts: 1 });
    const { eligibleCount, coveredCount, missingCount, readinessPct } = res.backupReadiness;
    assert.deepEqual({ eligibleCount, coveredCount, missingCount, readinessPct }, { eligibleCount: 3, coveredCount: 1, missingCount: 2, readinessPct: 33 });
    assert.equal(res.nextMaintenanceWindow?.countdownLabel, 'in 5h');
    assert.equal(res.firmwareDrift[0].drifted, true);
    assert.equal(res.subnetReachability[0].subnet, '10.10.1.0/24');
    assert.equal(res.subnetReachability[0].reachabilityPct, 50);
    assert.deepEqual(res.rebootRequiredHosts.map((r) => r.asset.id).sort(), ['fw-1', 'sw-1']);
  });

  it('scores ransomware/overdue KEV/EPSS, Internet-Facing DMZ, SLA breaches, zero-day -0 safety, and passive reassessment', () => {
    const nowMs = Date.parse('2026-12-20T00:00:00.000Z');
    const freshIso = new Date(nowMs - 2 * 3600_000).toISOString();
    const staleIso = new Date(nowMs - 96 * 3600_000).toISOString();
    const fw = makeAsset({ id: 'fw-crit', hostname: 'FW-CORE-01', assetType: 'Firewall', criticality: 'Critical', environment: 'Production', lastCheckInAt: freshIso });
    const srv = makeAsset({ id: 'srv-low', hostname: 'DEV-BOX-01', assetType: 'Linux Server', criticality: 'Low', environment: 'Lab', lastCheckInAt: freshIso });

    const nonExploited = makeUpdate({ id: 'u-cvss', externalId: 'CVE-2026-CVSS', cvssScore: 9.8, knownExploited: false, knownRansomwareCampaign: false, epssScore: 0.02, releaseDate: freshIso });
    const ransomOverdue = makeUpdate({ id: 'u-ransom', externalId: 'CVE-2026-RANSOM', cvssScore: 7.8, knownExploited: true, knownRansomwareCampaign: true, kevDueDate: '2026-12-10', epssScore: 0.85, releaseDate: freshIso, rebootRequired: true, serviceDisruption: true });
    const unexposed = { ...ransomOverdue, id: 'u-unexposed', externalId: 'CVE-2026-SAFE' };

    const directScore = computeVulnerabilityRiskScore({ update: ransomOverdue, exposedAssets: [fw], nowMs });
    assert.equal(directScore.isOverdueKev, true);
    assert.equal(directScore.breakdown.kevActive, 28);
    assert.equal(directScore.breakdown.ransomware, 20);
    assert.equal(directScore.breakdown.kevDueUrgency, 6);
    assert.equal(directScore.tier, 'Critical');

    const ranked = rankVulnerabilitiesByRisk({
      assets: [fw, srv],
      updates: [nonExploited, unexposed, ransomOverdue],
      assetUpdates: [
        makeAssetUpdate({ id: 'au-r', assetId: fw.id, updateId: ransomOverdue.id, assessedAt: freshIso, updatedAt: freshIso }),
        makeAssetUpdate({ id: 'au-c', assetId: srv.id, updateId: nonExploited.id, assessedAt: freshIso, updatedAt: freshIso }),
        makeAssetUpdate({ id: 'au-s', assetId: fw.id, updateId: unexposed.id, status: 'Compliant', detectedVersion: '7.4.5', targetVersion: '7.4.5', verifiedAt: freshIso }),
      ],
      staleHours: 72, nowMs,
    });
    assert.deepEqual(ranked.rows.map((r) => r.update.id), ['u-ransom', 'u-cvss', 'u-unexposed']);
    assert.deepEqual({ exposed: ranked.summary.exposedUpdatesCount, ransom: ranked.summary.ransomwareOpenCount, overdue: ranked.summary.overdueKevCount, highEpss: ranked.summary.highEpssCount }, { exposed: 2, ransom: 1, overdue: 1, highEpss: 1 });

    // Stale/unverified Compliant exposure, fallback CVSS, and -0 daysUntilDue prevention
    const staleHost = makeAsset({ id: 'srv-stale', hostname: 'STALE-01', criticality: 'High', lastCheckInAt: staleIso });
    const freshHost = makeAsset({ id: 'srv-fresh', hostname: 'FRESH-01', criticality: 'High', lastCheckInAt: freshIso });
    const tieOverdue = makeUpdate({ id: 'u-tie-1', externalId: 'CVE-2026-1111', cvssScore: 0, knownExploited: true, knownRansomwareCampaign: true, kevDueDate: '2026-12-15', epssScore: 0.7, releaseDate: freshIso, rebootRequired: true });
    const tieSameDay = { ...tieOverdue, id: 'u-tie-2', kevDueDate: '2026-12-20' };
    const tieRanked = rankVulnerabilitiesByRisk({
      assets: [staleHost, freshHost],
      updates: [tieSameDay, tieOverdue],
      assetUpdates: [
        makeAssetUpdate({ id: 'au-sc', assetId: staleHost.id, updateId: tieOverdue.id, status: 'Compliant', verifiedAt: staleIso }),
        makeAssetUpdate({ id: 'au-uc', assetId: freshHost.id, updateId: tieSameDay.id, status: 'Compliant', verifiedAt: null }),
      ],
      staleHours: 72, nowMs,
    });
    assert.equal(tieRanked.rows[0].update.id, 'u-tie-1');
    assert.equal(tieRanked.rows[0].risk.breakdown.cvssBase, 25);
    assert.equal(Object.is(tieRanked.rows[1].risk.daysUntilDue, 0), true);

    // Internet-Facing DMZ (+4) + custom SLA breach
    const exposed10DaysAgo = new Date(nowMs - 10 * 86_400_000).toISOString();
    const internalHost = makeAsset({ id: 'srv-int', hostname: 'INT-01', criticality: 'High', internetFacing: false, lastCheckInAt: freshIso });
    const dmzHost = makeAsset({ id: 'srv-dmz', hostname: 'DMZ-01', criticality: 'High', internetFacing: true, lastCheckInAt: freshIso });
    const dmzVuln = makeUpdate({ id: 'u-dmz', severity: 'Important', cvssScore: 7.5, knownExploited: true, epssScore: 0.4, releaseDate: exposed10DaysAgo });
    const intScore = computeVulnerabilityRiskScore({ update: dmzVuln, exposedAssets: [internalHost], riskSlaDays: { Critical: 7, High: 14, Medium: 30, Low: 90 }, earliestExposedAtMs: Date.parse(exposed10DaysAgo), nowMs });
    const dmzScore = computeVulnerabilityRiskScore({ update: dmzVuln, exposedAssets: [dmzHost], riskSlaDays: { Critical: 7, High: 14, Medium: 30, Low: 90 }, earliestExposedAtMs: Date.parse(exposed10DaysAgo), nowMs });
    assert.equal(dmzScore.score - intScore.score, 4);
    assert.equal(dmzScore.slaDaysRemaining, 4);
    const breached = rankVulnerabilitiesByRisk({
      assets: [dmzHost], updates: [dmzVuln],
      assetUpdates: [makeAssetUpdate({ id: 'au-dmz', assetId: dmzHost.id, updateId: dmzVuln.id, assessedAt: exposed10DaysAgo, updatedAt: exposed10DaysAgo })],
      riskSlaDays: { Critical: 3, High: 5, Medium: 14, Low: 30 }, nowMs,
    });
    assert.equal(breached.rows[0].risk.isSlaBreached, true);
    assert.equal(breached.rows[0].risk.slaDaysRemaining, -5);

    // Unified passive reassessment & Excluded preservation (using current clock for live check-in freshness)
    const pDb = createLiveDatabase();
    const pHost = makeAsset({ id: 'srv-passive', hostname: 'FRESH-PASSIVE', criticality: 'High' });
    const pNowIso = pHost.lastCheckInAt!;
    pDb.assets = [pHost];
    pDb.installedSoftware = [makeSoftware({ id: 'sw-1', assetId: pHost.id, name: 'curl', version: '8.5.0', installDate: pNowIso }), makeSoftware({ id: 'sw-2', assetId: pHost.id, name: 'openssl', version: '3.0.10', installDate: pNowIso })];
    pDb.updates = [
      makeUpdate({ id: 'u-imp-kev', updateType: 'Application Update', severity: 'Important', cvssScore: 7.8, knownExploited: true, knownRansomwareCampaign: true, epssScore: 0.9, affectedProducts: ['curl'], targetVersion: '8.6.0', releaseDate: pNowIso }),
      makeUpdate({ id: 'u-crit-no-kev', updateType: 'Application Update', severity: 'Critical', cvssScore: 9.8, knownExploited: false, epssScore: 0.01, affectedProducts: ['openssl'], targetVersion: '3.0.15', releaseDate: pNowIso }),
    ];
    assert.equal(assessAllAssetsAgainstUpdates(pDb), 2);
    assert.equal(computeDashboardAnalytics({ assets: pDb.assets, installedSoftware: pDb.installedSoftware, updates: pDb.updates, assetUpdates: pDb.assetUpdates, staleHours: 72 }).topRiskPriorities[0].update.id, 'u-imp-kev');
    pDb.assetUpdates.find((p) => p.updateId === 'u-crit-no-kev')!.status = 'Excluded';
    pDb.installedSoftware[0].version = '8.6.1';
    assert.equal(assessAllAssetsAgainstUpdates(pDb), 1);
    assert.equal(pDb.assetUpdates.find((p) => p.updateId === 'u-imp-kev')?.status, 'Compliant');
    assert.equal(pDb.assetUpdates.find((p) => p.updateId === 'u-crit-no-kev')?.status, 'Excluded');
  });

  it('compares loose & vendor versions, avoids noisy product matches, and assesses AD/Lenovo/Cisco/FortiGate vendor payloads', () => {
    assert.equal(compareLooseVersions('v2.1.3', '2.1.3'), true);
    assert.equal(compareLooseVersions('1.14.2', '1.14.1'), true);
    assert.equal(compareLooseVersions('1.14.0', '1.14.1'), false);
    assert.equal(compareLooseVersions('OpenSSL 3.0.13', '3.0.12'), true);
    assert.equal(compareLooseVersions('OpenSSL 3.0.11', '3.0.12'), false);
    assert.equal(compareLooseVersions('custom-a', 'custom-a'), true);
    assert.equal(compareLooseVersions('custom-a', 'custom-b'), false);

    for (const nonComp of ['Latest Patched Release', UNSPECIFIED_TARGET_VERSION, '2026-Jun', 'Windows 11 Pro 23H2', 'a1b2c3d4e5f6789012345678901234567890abcd']) {
      assert.equal(isComparableVersion(nonComp), false);
    }
    assert.equal(isComparableVersion('3.0.13-1ubuntu3'), true);
    assert.equal(compareLooseVersions('1:3.0.13-1ubuntu3', '3.0.12'), true);
    assert.equal(compareComparableVersions('1.2.3', 'Latest Patched Release'), null);
    assert.equal(compareComparableVersions('3.0.11', '3.0.12'), -1);

    assert.equal(isValidDebianPackageName('openssl'), true);
    assert.equal(isValidDebianPackageName('libssl3t64'), true);
    for (const badPkg of ['-y', 'openssl; rm -rf /', 'a']) assert.equal(isValidDebianPackageName(badPkg), false);

    const packages = [{ name: 'at', version: '3.2.5' }, { name: 'openssl:amd64', version: '3.0.12' }];
    assert.equal(findExactInstalledPackage(packages, { affectedProducts: ['Authentication Gateway'] }), undefined);
    assert.equal(findExactInstalledPackage(packages, { affectedProducts: ['OpenSSL'] })?.name, 'openssl:amd64');
    assert.equal(extractFixedVersionFromText('Upgrade to version 2.4.58 or later to mitigate.'), '2.4.58');
    assert.equal(extractFixedVersionFromText('Apply mitigations per vendor instructions.'), null);

    // Messy Cisco SNMPv2c >160 chars, Lenovo BIOS parenthetical, AD nested "10.0 (22631)", FortiGate, noisy noise skip
    const longSysDescr = 'Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4a, RELEASE SOFTWARE (fc3) Technical Support: http://www.cisco.com/techsupport Copyright (c) 1986-2024 by Cisco Systems, Inc. Compiled Fri 19-Jan-24 14:22 by mcpre';
    const valBuf = Buffer.from(longSysDescr, 'utf8');
    const oidBytes = Buffer.from([0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00]);
    const snmpPacket = Buffer.concat([
      Buffer.from([0x30, 0x82, 0x01, 0x20, 0x02, 0x01, 0x01, 0x04, 0x06]), Buffer.from('public'),
      Buffer.from([0xa2, 0x82, 0x01, 0x10, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x82, 0x01, 0x00, 0x30, 0x82, 0x00, 0xfc]),
      oidBytes, Buffer.from([0x04, 0x81, valBuf.length]), valBuf,
    ]);
    const snmpParsed = parseSnmpV2cSysDescrResponse(snmpPacket);
    assert.equal(snmpParsed.ok, true);
    assert.equal(extractComparableFirmwareOrBiosVersion('N3CET49W (1.29 )'), '1.29');
    assert.equal(extractVersionAfterProduct('Windows 11 Enterprise (10.0 (22631))', 'Windows 11'), '10.0.22631');
    assert.equal(compareComparableVersions('17.9.4a', '17.9.4b'), -1);

    const nowIso = '2026-12-24T12:00:00Z';
    const adWin = makeAsset({ id: 'ad-win11', hostname: 'AD-WKS-01', manufacturer: 'Lenovo', model: 'ThinkPad T14 Gen 4', osOrFirmwareVersion: 'Windows 11 Enterprise (10.0 (22631))', hardware: makeHardware({ platform: 'win32', biosVersion: 'N3CET49W (1.29 )' }), lastCheckInAt: nowIso });
    const ciscoSw = makeAsset({ id: 'sw-cat9k', hostname: 'CORE-SW-01', assetType: 'Network Switch', manufacturer: 'Cisco', osOrFirmwareVersion: snmpParsed.sysDescr!, hardware: undefined });
    const fortiFw = makeAsset({ id: 'fw-fg60f', hostname: 'EDGE-FW-01', assetType: 'Firewall', manufacturer: 'Fortinet', osOrFirmwareVersion: 'FortiGate-60F v7.2.4,build1396 (GA)', hardware: undefined });
    const linuxHost = makeAsset({ id: 'lin-1', hostname: 'WEB-01', assetType: 'Linux Server', osOrFirmwareVersion: 'Ubuntu 24.04.1 LTS' });

    assert.equal(doesAssetMatchAffectedProduct(adWin, 'Windows'), false);
    assert.equal(doesAssetMatchAffectedProduct(adWin, 'Lenovo'), false);
    assert.equal(doesAssetMatchAffectedProduct(ciscoSw, 'Cisco IOS XE'), true);
    assert.equal(doesAssetMatchAffectedProduct(fortiFw, 'FortiOS'), true);

    const db = createLiveDatabase();
    db.assets = [adWin, ciscoSw, fortiFw, linuxHost];
    db.installedSoftware = [
      makeSoftware({ id: 'sw-curl', assetId: linuxHost.id, name: 'curl', version: '8.5.0', installDate: nowIso }),
      makeSoftware({ id: 'sw-nginx', assetId: linuxHost.id, name: 'nginx', version: '1.26.1', installDate: nowIso }),
    ];
    db.updates = [
      makeUpdate({ id: 'u-noise', title: 'Generic Linux Appliance', updateType: 'Application Update', affectedProducts: ['Linux', 'Acme Appliance'], targetVersion: '2.0.0' }),
      makeUpdate({ id: 'u-curl', updateType: 'Application Update', affectedProducts: ['curl'], targetVersion: '8.6.0' }),
      makeUpdate({ id: 'u-nginx', updateType: 'Application Update', affectedProducts: ['nginx'], targetVersion: '1.24.0' }),
      makeUpdate({ id: 'u-curl-kev', updateType: 'Application Update', affectedProducts: ['curl'], targetVersion: UNSPECIFIED_TARGET_VERSION }),
      makeUpdate({ id: 'upd-msrc', externalId: 'KB5046617', bulletinId: 'KB5046617', affectedProducts: ['Windows 11'], targetVersion: '10.0.22631.4460' }),
      makeUpdate({ id: 'upd-bios', externalId: 'LEN-BIOS', updateType: 'Firmware', vendor: 'Lenovo', affectedProducts: ['ThinkPad T14 Gen 4 BIOS'], targetVersion: '1.32' }),
      makeUpdate({ id: 'upd-iosxe', externalId: 'cisco-sa', updateType: 'Firmware', vendor: 'Cisco', affectedProducts: ['Cisco IOS XE'], targetVersion: '17.9.4b' }),
      makeUpdate({ id: 'upd-fortios', externalId: 'FG-IR', updateType: 'Firmware', vendor: 'Fortinet', affectedProducts: ['FortiOS'], targetVersion: '7.2.10' }),
    ];
    assessAllAssetsAgainstUpdates(db);
    assert.equal(db.assetUpdates.some((a) => a.updateId === 'u-noise'), false);
    assert.equal(db.assetUpdates.find((a) => a.updateId === 'u-curl')?.status, 'Pending');
    assert.equal(db.assetUpdates.find((a) => a.updateId === 'u-nginx')?.status, 'Compliant');
    assert.equal(db.assetUpdates.find((a) => a.updateId === 'u-curl-kev')?.status, 'Not assessed');
    assert.equal(db.assetUpdates.find((a) => a.updateId === 'upd-msrc')?.detectedVersion, '10.0.22631');
    assert.equal(db.assetUpdates.find((a) => a.updateId === 'upd-bios')?.detectedVersion, '1.29');
    assert.equal(db.assetUpdates.find((a) => a.updateId === 'upd-iosxe')?.detectedVersion, '17.9.4a');
    assert.equal(db.assetUpdates.find((a) => a.updateId === 'upd-fortios')?.detectedVersion, '7.2.4');
  });

  it('extracts fixed versions from NVD/OSV/endoflife/MSRC CVRF, filters recent/fleet KEVs, and resolves umbrella feeds online', async () => {
    const srv = makeAsset({ id: 'win-srv-1', hostname: 'DC-01', assetType: 'Windows Server', osOrFirmwareVersion: 'Windows Server 2022 (10.0.20348.2227)' });
    const w11 = makeAsset({ id: 'win-11-1', hostname: 'WS-23H2-01', osOrFirmwareVersion: 'Microsoft Windows 11 Pro 23H2 (Build 22631.4317)' });
    assert.equal(extractVersionAfterProduct(w11.osOrFirmwareVersion, 'Windows 11 Version 23H2'), '22631.4317');
    assert.equal(compareComparableVersions('22631.4317', '10.0.22631.4602'), -1);
    assert.equal(compareComparableVersions('22631.4602', '10.0.22631.4602'), 0);

    // Nested NVD boolean tree, major-only rejection, OSV, endoflife.date, and multi-word PAN-OS text
    assert.equal(extractFixedVersionFromNvdCve({
      configurations: [{ nodes: [{ operator: 'OR', nodes: [{ operator: 'AND', cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*', versionEndExcluding: '10.2.9-h1' }] }] }] }],
    }, ['PAN-OS']), '10.2.9-h1');
    assert.equal(extractFixedVersionFromText('Upgrade Palo Alto PAN-OS to version 10.2.9-h1 or 11.1.2-h3.'), '10.2.9-h1');
    assert.equal(extractFixedVersionFromNvdCve({
      configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:o:microsoft:windows_server_2022:-:*:*:*:*:*:*:*', versionEndExcluding: '10.0' }] }] }],
    }, ['Windows Server 2022']), null);
    assert.equal(extractFixedVersionFromOsvVuln({
      affected: [
        { package: { name: 'openssl', ecosystem: 'GIT' }, ranges: [{ type: 'GIT', events: [{ fixed: '1234567890abcdef1234567890abcdef12345678' }] }] },
        { package: { name: 'openssl', ecosystem: 'Debian:12' }, ranges: [{ type: 'ECOSYSTEM', events: [{ fixed: '3.0.15-1~deb12u1' }] }] },
      ],
    }, ['OpenSSL']), '3.0.15-1~deb12u1');
    assert.deepEqual(inferOsFirmwareEndoflifeSlug(['FortiOS'], 'Fortinet FortiOS 7.2 Auth Bypass', 'Fortinet'), { slug: 'fortios', cycleHint: '7.2' });
    assert.equal(inferOsFirmwareEndoflifeSlug(['Google Chrome'], 'Chrome V8 Bug', 'Google'), null);
    assert.equal(extractFixedVersionFromEndoflife([{ cycle: '2022', latest: '2022', eol: false }], 'windows-server', '2022'), null);

    // MSRC CVRF parsing
    const cvrf = extractMsrcCvrfDetails({
      ProductTree: { FullProductName: [{ ProductID: '12242', Value: 'Windows 11 Version 23H2 for x64-based Systems' }] },
      Vulnerability: [
        { CVE: 'CVE-2026-1001', CVSSScoreSets: [{ BaseScore: 9.8, ProductID: ['12242'] }], Threats: [{ Type: 3, Description: { Value: 'Critical' }, ProductID: ['12242'] }], Remediations: [{ Type: 2, Description: { Value: '5048685' }, ProductID: ['12242'], FixedBuild: '10.0.22631.4602', RestartRequired: { Value: 'Yes' } }] },
        { CVE: 'CVE-2026-1002', CVSSScoreSets: [{ BaseScore: 7.8, ProductID: ['12242'] }], Remediations: [{ Type: 2, Description: { Value: '5048685' }, ProductID: ['12242'], FixedBuild: '10.0.22631.4602' }] },
      ],
    });
    assert.deepEqual(cvrf.remediations[0]?.cves, ['CVE-2026-1001', 'CVE-2026-1002']);

    // KEV selection
    const forti = makeAsset({ id: 'fw-k', hostname: 'FW-01', manufacturer: 'Fortinet', osOrFirmwareVersion: 'FortiOS 7.2.4', assetType: 'Firewall' });
    const kevs: CisaKevEntry[] = [
      { cveID: 'CVE-2026-0002', vendorProject: 'Apache', product: 'Tomcat', vulnerabilityName: 'Recent', dateAdded: '2026-12-18', shortDescription: '', requiredAction: '', dueDate: '2026-12-28' },
      { cveID: 'CVE-2026-0001', vendorProject: 'Adobe', product: 'ColdFusion', vulnerabilityName: 'Existing', dateAdded: '2026-12-19', shortDescription: '', requiredAction: '', dueDate: '2026-12-29' },
      { cveID: 'CVE-2023-27997', vendorProject: 'Fortinet', product: 'FortiOS', vulnerabilityName: 'Old Match', dateAdded: '2023-06-13', shortDescription: '', requiredAction: '', dueDate: '2023-07-04' },
      { cveID: 'CVE-2021-99999', vendorProject: 'Other', product: 'LegacySCADA', vulnerabilityName: 'Unmatched', dateAdded: '2021-11-03', shortDescription: '', requiredAction: '', dueDate: '2021-11-17' },
    ];
    const picked = selectKevsForImport(kevs, [forti], [], new Set(['CVE-2026-0001']), 1).map((k) => k.cveID);
    assert.equal(picked.includes('CVE-2026-0001'), false);
    assert.equal(picked.includes('CVE-2021-99999'), false);
    assert.equal(picked.includes('CVE-2023-27997'), true);

    // Online syncLiveVulnerabilityFeeds umbrella resolution + NVD + endoflife
    const nowIso = new Date().toISOString();
    const db = createLiveDatabase();
    db.assets = [
      { ...srv, lastCheckInAt: nowIso, lastScanAt: nowIso },
      makeAsset({ id: 'fw-eol', hostname: 'FW-BR', assetType: 'Firewall', manufacturer: 'Fortinet', osOrFirmwareVersion: 'FortiOS 7.2.4', lastCheckInAt: nowIso }),
      makeAsset({ id: 'lin-osv', hostname: 'APP-DEB', assetType: 'Linux Server', osOrFirmwareVersion: 'Ubuntu 22.04', lastCheckInAt: nowIso }),
    ];
    db.updates = [
      makeUpdate({ id: 'upd-old-msrc', externalId: 'MSRC-2026-Dec', bulletinId: '2026-Dec', affectedProducts: ['Windows Server'], targetVersion: '2026-Dec', source: 'Microsoft MSRC Live' }),
      makeUpdate({ id: 'upd-kev-forti', externalId: 'CVE-2026-5555', updateType: 'Firmware', vendor: 'Fortinet', affectedProducts: ['FortiOS'], targetVersion: UNSPECIFIED_TARGET_VERSION, knownExploited: true, source: 'CISA KEV Live' }),
    ];
    db.assetUpdates = [];

    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (input: string | URL | Request) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/cvrf/v3.0/updates')) return new Response(JSON.stringify({ value: [{ ID: '2026-Dec', DocumentTitle: 'Dec 2026', Severity: 'Critical', InitialReleaseDate: '2026-12-08T00:00:00Z', CurrentReleaseDate: '2026-12-08T00:00:00Z' }] }), { status: 200 });
      if (url.includes('/cvrf/v3.0/cvrf/2026-Dec')) return new Response(JSON.stringify({ ProductTree: { FullProductName: [{ ProductID: '11923', Value: 'Windows Server 2022' }] }, Vulnerability: [{ CVE: 'CVE-2026-49112', CVSSScoreSets: [{ BaseScore: 9.8, ProductID: ['11923'] }], Remediations: [{ Type: 2, Description: { Value: '5048654' }, ProductID: ['11923'], FixedBuild: '10.0.20348.2966' }] }] }), { status: 200 });
      if (url.includes('known_exploited_vulnerabilities.json')) return new Response(JSON.stringify({ vulnerabilities: [{ cveID: 'CVE-2026-7777', vendorProject: 'Canonical', product: 'Ubuntu', vulnerabilityName: 'Ubuntu Kernel', dateAdded: '2026-12-10', shortDescription: '', requiredAction: '', dueDate: '2026-12-24', knownRansomwareCampaignUse: 'Known' }] }), { status: 200 });
      if (url.includes('services.nvd.nist.gov') && url.includes('CVE-2026-7777')) return new Response(JSON.stringify({ vulnerabilities: [{ cve: { metrics: { cvssMetricV31: [{ cvssData: { baseScore: 8.4 } }] }, configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*', versionEndExcluding: '22.04.5' }] }] }] } }] }), { status: 200 });
      if (url.includes('endoflife.date/api/fortios.json')) return new Response(JSON.stringify([{ cycle: '7.4', latest: '7.4.5', eol: false }, { cycle: '7.2', latest: '7.2.10', eol: false }]), { status: 200 });
      return new Response(JSON.stringify({ data: [], vulnerabilities: [], affected: [] }), { status: 200 });
    }) as typeof fetch;

    try {
      const result = await syncLiveVulnerabilityFeeds(db);
      assert.equal(result.errors.length, 0);
      assert.ok(result.fixedVersionsResolvedCount >= 3);
      assert.equal(db.updates.some((u) => u.externalId === 'MSRC-2026-Dec'), false);
      assert.equal(db.updates.find((u) => u.externalId === 'KB5048654')?.targetVersion, '10.0.20348.2966');
      assert.equal(db.updates.find((u) => u.externalId === 'CVE-2026-5555')?.targetVersion, '7.2.10');
      assert.equal(db.updates.find((u) => u.externalId === 'CVE-2026-7777')?.targetVersion, '22.04.5');
      assert.ok(db.assetUpdates.filter((au) => ['win-srv-1', 'fw-eol', 'lin-osv'].includes(au.assetId)).every((p) => p.status === 'Pending'));
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('auto-promotes live pendingUpdates with UpdateID+RevisionNumber deduplication and prevents false Compliant flips on WUA/reboot failure', () => {
    // 1. Live pending promotion + MSRC Pending preservation
    const db = createLiveDatabase();
    const msrc = makeUpdate({ id: 'upd-msrc-5039211', externalId: 'KB5039211', bulletinId: 'KB5039211', title: 'Win 10 KB5039211', targetVersion: 'Latest', affectedProducts: ['Windows 10'], source: 'Microsoft MSRC Live' });
    const winAsset = makeAsset({
      id: 'win-live-1', hostname: 'WIN10-LAB-01', osOrFirmwareVersion: 'Windows 10 Pro 22H2', pendingUpdatesScannedAt: '2026-12-22T13:28:00.000Z',
      pendingUpdates: [
        { id: 'pu-msrc', category: 'OS Patch', title: 'Cumulative Update (KB5039211)', kbId: 'KB5039211', source: 'Windows Update', rebootRequired: true },
        { id: 'pu-drv', category: 'Driver', title: 'Intel - Display - 27.20.100.8854', availableVersion: '2020-10-14', source: 'Windows Update', rebootRequired: false },
      ],
    });
    db.assets = [winAsset];
    db.updates = [msrc];
    db.assetUpdates = [];
    assessAllAssetsAgainstUpdates(db);
    assert.equal(db.assetUpdates.find((au) => au.updateId === msrc.id)?.status, 'Pending');
    assert.ok(getRequiredPatchManifest(db).some((m) => m.externalId === 'KB5039211'));
    const liveDrvAu = db.assetUpdates.find((au) => au.updateId.startsWith('upd-live-'))!;
    assert.equal(liveDrvAu.status, 'Pending');
    assert.equal(syncPendingUpdatesToCatalog(db), 0);

    winAsset.pendingUpdates = winAsset.pendingUpdates!.filter((p) => p.id !== 'pu-drv');
    syncPendingUpdatesToCatalog(db);
    assert.equal(liveDrvAu.status, 'Compliant');

    // 2. UpdateID+RevisionNumber disambiguation & WUA failure / rebootPending guards
    const normalized = normalizeRawWindowsPendingUpdates([
      { title: 'Win 11 KB5049999', updateId: '11111111-2222-3333-4444-555555555555', revisionNumber: 201, maxDownloadSizeBytes: 700 * 1024 * 1024, kbIds: ['5049999'], severity: 'Critical', categories: ['Security Updates'], rebootRequired: true },
      { title: 'Win 11 KB5049999', updateId: '11111111-2222-3333-4444-555555555555', revisionNumber: 201, maxDownloadSizeBytes: 700 * 1024 * 1024, kbIds: ['5049999'], severity: 'Critical', categories: ['Security Updates'], rebootRequired: true },
      { title: 'Win 11 KB5049999', updateId: '11111111-2222-3333-4444-555555555555', revisionNumber: 202, maxDownloadSizeBytes: 710 * 1024 * 1024, kbIds: ['5049999'], severity: 'Critical', categories: ['Security Updates'], rebootRequired: true },
    ]);
    assert.equal(normalized.length, 2);

    const revDb = createLiveDatabase();
    const pc1 = makeAsset({ id: 'pc-1', hostname: 'WS-01', pendingUpdatesScannedAt: '2026-12-22T12:00:00Z', pendingUpdatesWuaOk: true, pendingUpdatesRebootPending: false, pendingUpdates: [normalized[0]] });
    const pc2 = makeAsset({ id: 'pc-2', hostname: 'WS-02', pendingUpdatesScannedAt: '2026-12-22T12:00:00Z', pendingUpdates: [normalized[0]] });
    const pc3 = makeAsset({ id: 'pc-3', hostname: 'WS-03', pendingUpdatesScannedAt: '2026-12-22T12:00:00Z', pendingUpdates: [normalized[1]] });
    revDb.assets = [pc1, pc2, pc3];
    revDb.updates = [];
    revDb.assetUpdates = [];
    syncPendingUpdatesToCatalog(revDb);
    const rev201 = getRequiredPatchManifest(revDb).find((m) => m.revisionNumber === 201)!;
    assert.equal(rev201.affectedAssets, 2);

    const pc1Pair = revDb.assetUpdates.find((au) => au.assetId === 'pc-1' && au.updateId === rev201.updateId)!;
    pc1Pair.status = 'Reboot required';
    syncPendingUpdatesToCatalog(revDb);
    assert.equal(pc1Pair.status, 'Reboot required');

    // Empty WUA list while WUA failed or reboot is pending must NOT clear Pending/Reboot required
    pc1.pendingUpdates = [];
    pc1.pendingUpdatesWuaOk = false;
    syncPendingUpdatesToCatalog(revDb);
    assert.equal(pc1Pair.status, 'Reboot required');
    pc1.pendingUpdatesWuaOk = true;
    pc1.pendingUpdatesRebootPending = true;
    syncPendingUpdatesToCatalog(revDb);
    assert.equal(pc1Pair.status, 'Reboot required');
    pc1.pendingUpdatesRebootPending = false;
    syncPendingUpdatesToCatalog(revDb);
    assert.equal(pc1Pair.status, 'Compliant');
  });
});
