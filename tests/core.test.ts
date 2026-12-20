import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  computeCompliancePercent,
  isAssetReachableAndFresh,
  isPairVerifiedCompliant,
} from '../shared/compliance.ts';
import {
  computeVulnerabilityRiskScore,
  rankVulnerabilitiesByRisk,
} from '../shared/risk.ts';
import type { Asset, AssetUpdate, AutoGroupRule, UpdateItem } from '../shared/types.ts';
import {
  compareComparableVersions,
  compareLooseVersions,
  doesAssetMatchAffectedProduct,
  extractFixedVersionFromText,
  findExactInstalledPackage,
  isComparableVersion,
  isValidDebianPackageName,
  UNSPECIFIED_TARGET_VERSION,
} from '../server/adapters.ts';
import { assessAllAssetsAgainstUpdates } from '../server/feeds.ts';
import { buildStandaloneReadOnlyAgentScript } from '../server/connectorAgent.ts';
import {
  buildAssetLookupIndex,
  countSpanTargets,
  expandIpv4Cidr,
  parseIpv4TargetSpans,
} from '../server/domainScan.ts';
import {
  applyAutoGroupAssignments,
  applySavedAutoGroupRules,
  doesRuleMatchAsset,
} from '../server/groupRules.ts';
import {
  getPatchRepoHealth,
  resolvePatchRepoDir,
  stagePatchBuffer,
  validateAndConfigurePatchRepoPath,
} from '../server/patchRepo.ts';
import {
  extractHostnameSeries,
  extractOsFamily,
  extractSubnetCidr,
} from '../src/utils/assetManagement.ts';
import {
  computeDashboardSummary,
  evaluatePromotionGate,
  recordDailyTrendSnapshot,
  rollbackDeployment,
} from '../server/engine.ts';
import { createLiveDatabase } from '../server/seed.ts';
import {
  computeDashboardAnalytics,
  formatCountdown,
  getEffectiveAssetHealth,
} from '../src/utils/dashboardAnalytics.ts';

function makeAsset(overrides: Partial<Asset> & Pick<Asset, 'id' | 'hostname'>): Asset {
  const now = new Date().toISOString();
  return {
    ipAddresses: ['10.0.10.5'],
    macAddress: '00:11:22:33:44:55',
    serialNumber: 'SN-1234',
    assetType: 'Windows Desktop',
    manufacturer: 'Dell',
    model: 'Latitude 5540',
    osOrFirmwareVersion: 'Windows 11 Pro 23H2',
    site: 'HQ',
    department: 'IT',
    owner: 'Ops',
    environment: 'Production',
    criticality: 'Medium',
    ringId: 'ring-1',
    maintenanceGroup: 'MG-1',
    tags: [],
    lastDiscoveryAt: now,
    lastCheckInAt: now,
    lastScanAt: now,
    lastSuccessfulUpdateAt: null,
    connectionMethod: 'AD / WinRM',
    connectorId: 'conn-1',
    connectorHealth: 'Healthy',
    discoveryError: null,
    supportStatus: 'Supported',
    eolDate: null,
    credentialRefId: null,
    ...overrides,
  };
}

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

    assert.equal(
      isAssetReachableAndFresh({ connectorHealth: 'Healthy', lastCheckInAt: freshCheckIn }, 24, now),
      true
    );
    assert.equal(
      isAssetReachableAndFresh({ connectorHealth: 'Healthy', lastCheckInAt: staleCheckIn }, 24, now),
      false
    );
    assert.equal(
      isAssetReachableAndFresh({ connectorHealth: 'Unreachable', lastCheckInAt: freshCheckIn }, 24, now),
      false
    );
    assert.equal(
      isAssetReachableAndFresh({ connectorHealth: 'Stale', lastCheckInAt: freshCheckIn }, 24, now),
      false
    );
    assert.equal(
      isAssetReachableAndFresh({ connectorHealth: 'Healthy', lastCheckInAt: null }, 24, now),
      false
    );
  });

  it('counts a pair as verified compliant only with verifiedAt and fresh reachable asset', () => {
    const freshCheckIn = new Date(now - 1 * 3600_000).toISOString();
    const asset = { connectorHealth: 'Healthy' as const, lastCheckInAt: freshCheckIn };

    assert.equal(isPairVerifiedCompliant({ status: 'Compliant', verifiedAt: freshCheckIn }, asset, 24, now), true);
    assert.equal(isPairVerifiedCompliant({ status: 'Compliant', verifiedAt: null }, asset, 24, now), false);
    assert.equal(isPairVerifiedCompliant({ status: 'Pending', verifiedAt: freshCheckIn }, asset, 24, now), false);
  });
});

describe('CIDR & IPv4 range parsing (server/domainScan.ts)', () => {
  it('parses /24, /30, /31, and /32 CIDR blocks accurately', () => {
    const s24 = parseIpv4TargetSpans('192.168.10.0/24');
    assert.equal(countSpanTargets(s24), 254);

    const s30 = parseIpv4TargetSpans('10.0.0.0/30');
    assert.equal(countSpanTargets(s30), 2);
    assert.deepEqual(expandIpv4Cidr('10.0.0.0/30'), ['10.0.0.1', '10.0.0.2']);

    assert.deepEqual(expandIpv4Cidr('10.0.0.0/31'), ['10.0.0.0', '10.0.0.1']);
    assert.deepEqual(expandIpv4Cidr('192.168.5.7/32'), ['192.168.5.7']);
  });

  it('parses full, short, reversed, and multi-token ranges', () => {
    assert.deepEqual(expandIpv4Cidr('192.168.1.10-12'), [
      '192.168.1.10',
      '192.168.1.11',
      '192.168.1.12',
    ]);
    assert.deepEqual(expandIpv4Cidr('10.0.0.5-10.0.0.3'), [
      '10.0.0.3',
      '10.0.0.4',
      '10.0.0.5',
    ]);
    assert.deepEqual(expandIpv4Cidr('10.0.0.1, 10.0.0.2; 10.0.0.9', 2), [
      '10.0.0.1',
      '10.0.0.2',
    ]);
  });

  it('rejects empty and malformed targets', () => {
    assert.throws(() => parseIpv4TargetSpans('   '));
    assert.throws(() => parseIpv4TargetSpans('999.0.0.1/24'));
    assert.throws(() => parseIpv4TargetSpans('10.0.0.0/33'));
    assert.throws(() => parseIpv4TargetSpans('not-an-ip'));
  });
});

describe('Loose version matching & package safety (server/adapters.ts)', () => {
  it('compares semantic and loosely prefixed versions', () => {
    assert.equal(compareLooseVersions('v2.1.3', '2.1.3'), true);
    assert.equal(compareLooseVersions('1.14.2', '1.14.1'), true);
    assert.equal(compareLooseVersions('1.14.0', '1.14.1'), false);
    assert.equal(compareLooseVersions('10.0.22631', '10.0.22621'), true);
    assert.equal(compareLooseVersions('OpenSSL 3.0.13', '3.0.12'), true);
    assert.equal(compareLooseVersions('OpenSSL 3.0.11', '3.0.12'), false);
    assert.equal(compareLooseVersions('custom-a', 'custom-a'), true);
    assert.equal(compareLooseVersions('custom-a', 'custom-b'), false);
  });

  it('never treats placeholder or bulletin target versions as satisfied', () => {
    assert.equal(isComparableVersion('Latest Patched Release'), false);
    assert.equal(isComparableVersion(UNSPECIFIED_TARGET_VERSION), false);
    assert.equal(isComparableVersion('2026-Jun'), false);
    assert.equal(isComparableVersion('Windows 11 Pro 23H2'), false);
    assert.equal(isComparableVersion('3.0.13-1ubuntu3'), true);
    assert.equal(isComparableVersion('1:3.0.13-1ubuntu3'), true);

    assert.equal(compareComparableVersions('1.2.3', 'Latest Patched Release'), null);
    assert.equal(compareLooseVersions('1.2.3', 'Latest Patched Release'), false);
    assert.equal(compareLooseVersions('1.2.3', UNSPECIFIED_TARGET_VERSION), false);
    assert.equal(compareLooseVersions('1.2.3', '2026-Jun'), false);
    assert.equal(compareLooseVersions('1:3.0.13-1ubuntu3', '3.0.12'), true);
    assert.equal(compareComparableVersions('3.0.11', '3.0.12'), -1);
  });

  it('validates Debian package names and matches affected products strictly', () => {
    assert.equal(isValidDebianPackageName('openssl'), true);
    assert.equal(isValidDebianPackageName('libssl3t64'), true);
    assert.equal(isValidDebianPackageName('-y'), false);
    assert.equal(isValidDebianPackageName('openssl; rm -rf /'), false);
    assert.equal(isValidDebianPackageName('a'), false);

    const packages = [
      { name: 'at', version: '3.2.5' },
      { name: 'go', version: '1.21.0' },
      { name: 'openssl:amd64', version: '3.0.12' },
    ];
    // Short package names must never match advisory titles
    assert.equal(
      findExactInstalledPackage(packages, { affectedProducts: ['Authentication Gateway'] }),
      undefined
    );
    // Exact package match strips Debian architecture suffix
    assert.equal(
      findExactInstalledPackage(packages, { affectedProducts: ['OpenSSL'] })?.name,
      'openssl:amd64'
    );
    assert.equal(
      extractFixedVersionFromText('Upgrade to version 2.4.58 or later to mitigate.'),
      '2.4.58'
    );
    assert.equal(
      extractFixedVersionFromText('Apply mitigations per vendor instructions.'),
      null
    );
  });

  it('avoids noisy manufacturer, generic platform, and substring matches in assessAllAssetsAgainstUpdates', () => {
    const nowIso = new Date().toISOString();
    const winHost = makeAsset({
      id: 'win-1',
      hostname: 'LAPTOP-01',
      assetType: 'Windows Desktop',
      manufacturer: 'Dell',
      model: 'Latitude 5540',
      osOrFirmwareVersion: 'Windows 11 Pro 23H2',
      lastCheckInAt: nowIso,
      lastScanAt: nowIso,
    });
    const linuxHost = makeAsset({
      id: 'lin-1',
      hostname: 'WEB-01',
      assetType: 'Linux Server',
      manufacturer: 'HP',
      model: 'ProLiant DL380',
      osOrFirmwareVersion: 'Ubuntu 24.04.1 LTS',
      lastCheckInAt: nowIso,
      lastScanAt: nowIso,
    });
    const fwHost = makeAsset({
      id: 'fw-1',
      hostname: 'FG-EDGE-01',
      assetType: 'Firewall',
      manufacturer: 'Fortinet',
      model: 'FortiGate 60F',
      osOrFirmwareVersion: 'FortiOS 7.2.4',
      lastCheckInAt: nowIso,
      lastScanAt: nowIso,
    });

    assert.equal(doesAssetMatchAffectedProduct(winHost, 'Windows'), false);
    assert.equal(doesAssetMatchAffectedProduct(winHost, 'Dell'), false);
    assert.equal(doesAssetMatchAffectedProduct(winHost, 'Windows 10'), false);
    assert.equal(doesAssetMatchAffectedProduct(winHost, 'Windows 11'), true);
    assert.equal(doesAssetMatchAffectedProduct(linuxHost, 'Linux'), false);

    const db = createLiveDatabase();
    db.assets = [winHost, linuxHost, fwHost];
    db.installedSoftware = [
      {
        id: 'sw-at',
        assetId: linuxHost.id,
        name: 'at',
        vendor: 'Debian',
        version: '3.2.5',
        installDate: nowIso,
        source: 'dpkg',
      },
      {
        id: 'sw-curl',
        assetId: linuxHost.id,
        name: 'curl',
        vendor: 'Debian',
        version: '8.5.0',
        installDate: nowIso,
        source: 'dpkg',
      },
      {
        id: 'sw-nginx',
        assetId: linuxHost.id,
        name: 'nginx',
        vendor: 'Debian',
        version: '1.26.1',
        installDate: nowIso,
        source: 'dpkg',
      },
    ];

    const baseUpd = {
      updateType: 'Application Update' as const,
      vendor: 'Vendor',
      category: 'Security',
      bulletinId: 'B-1',
      cves: ['CVE-2026-1000'],
      severity: 'Critical' as const,
      cvssScore: 9.0,
      knownExploited: false,
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate: nowIso,
      downloadSizeMb: 10,
      source: 'Manual Import' as const,
      supersededBy: null,
      prerequisites: [],
      rebootRequired: false,
      serviceDisruption: false,
      upgradePathNotes: '',
      supportStatus: 'Supported' as const,
      eolDate: null,
    };

    db.updates = [
      // Should NOT match linuxHost via 'at' substring in title or generic 'Linux'
      {
        ...baseUpd,
        id: 'u-noise-1',
        externalId: 'CVE-NOISE-1',
        title: 'Authentication Bypass in Generic Linux Appliance',
        affectedProducts: ['Linux', 'Acme Appliance'],
        targetVersion: '2.0.0',
      },
      // Should NOT match winHost via manufacturer 'Dell' alone
      {
        ...baseUpd,
        id: 'u-noise-2',
        externalId: 'CVE-NOISE-2',
        title: 'Dell Printer Spooler Issue for Windows',
        vendor: 'Dell',
        affectedProducts: ['Dell', 'Dell LaserJet 9000', 'Windows'],
        targetVersion: '4.1.0',
      },
      // Should match linuxHost curl -> Pending (8.5.0 < 8.6.0)
      {
        ...baseUpd,
        id: 'u-curl',
        externalId: 'CVE-CURL-1',
        title: 'curl Buffer Overflow',
        affectedProducts: ['curl'],
        targetVersion: '8.6.0',
      },
      // Should match linuxHost nginx -> Compliant (1.26.1 >= 1.24.0)
      {
        ...baseUpd,
        id: 'u-nginx',
        externalId: 'CVE-NGINX-1',
        title: 'nginx HTTP/2 Fix',
        affectedProducts: ['nginx'],
        targetVersion: '1.24.0',
      },
      // Should match linuxHost curl -> Not assessed (unspecified target version)
      {
        ...baseUpd,
        id: 'u-curl-kev',
        externalId: 'CVE-CURL-KEV',
        title: 'curl KEV Advisory',
        affectedProducts: ['curl'],
        targetVersion: UNSPECIFIED_TARGET_VERSION,
      },
      // Should match fwHost FortiOS -> Pending (7.2.4 < 7.2.8)
      {
        ...baseUpd,
        id: 'u-forti',
        externalId: 'CVE-FORTI-1',
        title: 'FortiOS Auth Advisory',
        affectedProducts: ['FortiOS'],
        targetVersion: '7.2.8',
      },
    ];

    const count = assessAllAssetsAgainstUpdates(db);
    assert.equal(count, 4);

    assert.equal(db.assetUpdates.some((a) => a.updateId === 'u-noise-1'), false);
    assert.equal(db.assetUpdates.some((a) => a.updateId === 'u-noise-2'), false);

    const curlAu = db.assetUpdates.find((a) => a.updateId === 'u-curl')!;
    assert.equal(curlAu.status, 'Pending');
    assert.equal(curlAu.detectedVersion, '8.5.0');

    const nginxAu = db.assetUpdates.find((a) => a.updateId === 'u-nginx')!;
    assert.equal(nginxAu.status, 'Compliant');
    assert.ok(nginxAu.verifiedAt);

    const curlKevAu = db.assetUpdates.find((a) => a.updateId === 'u-curl-kev')!;
    assert.equal(curlKevAu.status, 'Not assessed');
    assert.equal(curlKevAu.targetVersion, null);

    const fortiAu = db.assetUpdates.find((a) => a.updateId === 'u-forti')!;
    assert.equal(fortiAu.assetId, fwHost.id);
    assert.equal(fortiAu.status, 'Pending');
    assert.equal(fortiAu.detectedVersion, '7.2.4');
  });
});

describe('Grouping rules & batch reporting (server/groupRules.ts & src/utils/assetManagement.ts)', () => {
  it('matches saved rules and respects onlyUngrouped', () => {
    const rule: AutoGroupRule = {
      id: 'agr-1',
      name: 'Finance Subnet',
      field: 'ip',
      op: 'cidrPrefix',
      pattern: '10.20.',
      targetGroup: 'Finance LAN',
      addTag: 'auto-fin',
      enabled: true,
      createdAt: new Date().toISOString(),
    };

    const a1 = makeAsset({ id: 'a1', hostname: 'FIN-PC-01', ipAddresses: ['10.20.1.15'] });
    const a2 = makeAsset({ id: 'a2', hostname: 'FIN-PC-02', ipAddresses: ['10.20.1.16'], groupTag: 'Manual' });
    const a3 = makeAsset({ id: 'a3', hostname: 'HR-PC-01', ipAddresses: ['10.30.1.5'] });

    assert.equal(doesRuleMatchAsset(rule, a1), true);
    assert.equal(doesRuleMatchAsset(rule, a3), false);

    const changes = applySavedAutoGroupRules([rule], [a1, a2, a3], true);
    assert.equal(changes.length, 1);
    assert.equal(a1.groupTag, 'Finance LAN');
    assert.deepEqual(a1.tags, ['auto-fin']);
    assert.equal(a2.groupTag, 'Manual');
    assert.equal(a3.groupTag, undefined);
  });

  it('tracks skipped items, blank group names, missing IDs, and duplicate conflicts', () => {
    const a1 = makeAsset({ id: 'a1', hostname: 'WEB-01', groupTag: 'Old' });
    const a2 = makeAsset({ id: 'a2', hostname: 'DB-01' });

    const result = applyAutoGroupAssignments(
      [a1, a2],
      [
        { assetId: 'a1', groupTag: 'Web Servers', addTag: 'tier:web' },
        { assetId: 'a1', groupTag: 'Conflicting Group' },
        { assetId: 'missing-id', groupTag: 'Orphans' },
        { assetId: 'a2', groupTag: '   ' },
        { assetId: '', groupTag: 'Empty ID' },
        { assetId: 'a2', groupTag: 'Databases' },
      ]
    );

    assert.equal(result.updatedCount, 2);
    assert.equal(result.groupCount, 2);
    assert.equal(result.skippedCount, 4);
    assert.equal(result.conflictCount, 1);
    assert.equal(a1.groupTag, 'Web Servers');
    assert.equal(a2.groupTag, 'Databases');
    assert.deepEqual(result.skipped.map((s) => s.reason), [
      'duplicate_asset',
      'missing_asset',
      'blank_group',
      'invalid_asset_id',
    ]);
    assert.deepEqual(result.conflicts[0], {
      assetId: 'a1',
      hostname: 'WEB-01',
      firstGroup: 'Web Servers',
      conflictingGroup: 'Conflicting Group',
    });
  });

  it('extracts OS family, subnet CIDR, and hostname series', () => {
    assert.equal(extractOsFamily('Ubuntu 24.04.1 LTS'), 'Ubuntu Linux');
    assert.equal(extractOsFamily('Windows 11 Enterprise 23H2'), 'Windows 11');
    assert.equal(extractOsFamily('Unknown / Unscanned'), 'Unscanned');

    const host = makeAsset({ id: 'h1', hostname: 'FIN-PC-014.corp.local', ipAddresses: ['127.0.0.1', '192.168.42.19'] });
    assert.equal(extractSubnetCidr(host, 24), '192.168.42.0/24');
    assert.equal(extractSubnetCidr(host, 16), '192.168.0.0/16');

    assert.equal(extractHostnameSeries('FIN-PC-014.corp.local', 'alphaPrefix'), 'FIN-PC-*');
    assert.equal(extractHostnameSeries('FIN-PC-014.corp.local', 'firstSegment'), 'FIN-*');
    assert.equal(extractHostnameSeries('192.168.1.5', 'alphaPrefix'), 'IP-Only Hosts');
  });
});

describe('Dashboard KPI consistency (src/utils/dashboardAnalytics.ts)', () => {
  it('excludes unverified, stale-by-age, and unreachable pairs from verified compliance and marks stale hosts accurately', () => {
    const nowMs = Date.parse('2026-06-10T12:00:00.000Z');
    const freshIso = new Date(nowMs - 4 * 3600_000).toISOString();
    const staleIso = new Date(nowMs - 100 * 3600_000).toISOString(); // > 72h

    const freshHealthy = makeAsset({
      id: 'a-fresh',
      hostname: 'SRV-FRESH',
      connectorHealth: 'Healthy',
      lastCheckInAt: freshIso,
      lastScanAt: freshIso,
    });
    const staleHealthy = makeAsset({
      id: 'a-stale',
      hostname: 'SRV-STALE',
      connectorHealth: 'Healthy', // stale strictly by check-in age
      lastCheckInAt: staleIso,
      lastScanAt: staleIso,
    });
    const unreachable = makeAsset({
      id: 'a-off',
      hostname: 'SRV-OFFLINE',
      connectorHealth: 'Unreachable',
      lastCheckInAt: freshIso,
      lastScanAt: freshIso,
    });

    assert.equal(getEffectiveAssetHealth(freshHealthy, 72, nowMs), 'Healthy');
    assert.equal(getEffectiveAssetHealth(staleHealthy, 72, nowMs), 'Stale');
    assert.equal(getEffectiveAssetHealth(unreachable, 72, nowMs), 'Unreachable');

    const update: UpdateItem = {
      id: 'u-crit',
      externalId: 'CVE-2026-0001',
      title: 'Critical Security Fix',
      updateType: 'OS Patch',
      vendor: 'Microsoft',
      category: 'Security',
      bulletinId: 'KB500001',
      cves: ['CVE-2026-0001'],
      severity: 'Critical',
      cvssScore: 9.8,
      knownExploited: true,
      affectedProducts: ['Windows 11'],
      targetVersion: '24H2',
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate: freshIso,
      downloadSizeMb: 120,
      source: 'CISA KEV Live',
      supersededBy: null,
      prerequisites: [],
      rebootRequired: true,
      serviceDisruption: false,
      upgradePathNotes: '',
      supportStatus: 'Supported',
      eolDate: null,
    };

    const pairs: AssetUpdate[] = [
      // Valid verified compliant
      {
        id: 'au-1',
        assetId: 'a-fresh',
        updateId: 'u-crit',
        status: 'Compliant',
        evidence: 'verified',
        detectedVersion: '24H2',
        targetVersion: '24H2',
        assessedAt: freshIso,
        updatedAt: freshIso,
        verifiedAt: freshIso,
        exclusionId: null,
      },
      // Fresh asset but missing verifiedAt -> NOT compliant
      {
        id: 'au-2',
        assetId: 'a-fresh',
        updateId: 'u-crit',
        status: 'Compliant',
        evidence: 'unverified',
        detectedVersion: '24H2',
        targetVersion: '24H2',
        assessedAt: freshIso,
        updatedAt: freshIso,
        verifiedAt: null,
        exclusionId: null,
      },
      // Stale-by-age asset marked Compliant -> NOT compliant
      {
        id: 'au-3',
        assetId: 'a-stale',
        updateId: 'u-crit',
        status: 'Compliant',
        evidence: 'old',
        detectedVersion: '24H2',
        targetVersion: '24H2',
        assessedAt: staleIso,
        updatedAt: staleIso,
        verifiedAt: staleIso,
        exclusionId: null,
      },
      // Unreachable asset marked Compliant -> NOT compliant
      {
        id: 'au-4',
        assetId: 'a-off',
        updateId: 'u-crit',
        status: 'Compliant',
        evidence: 'offline',
        detectedVersion: '24H2',
        targetVersion: '24H2',
        assessedAt: freshIso,
        updatedAt: freshIso,
        verifiedAt: freshIso,
        exclusionId: null,
      },
    ];

    const res = computeDashboardAnalytics({
      assets: [freshHealthy, staleHealthy, unreachable],
      installedSoftware: [],
      updates: [update],
      assetUpdates: pairs,
      staleHours: 72,
      nowMs,
    });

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
    const now = new Date().toISOString();
    const fwHost = makeAsset({
      id: 'fw-1',
      hostname: 'FW-EDGE-01',
      hardware: {
        collectedAt: now,
        osName: 'Linux',
        osVersion: '6.1',
        osBuild: '6.1',
        kernelVersion: '6.1',
        architecture: 'x86_64',
        domainOrWorkgroup: 'CORP',
        uptimeHours: 12,
        platform: 'linux',
        virtualization: null,
        cpuModel: 'Xeon',
        cpuCores: 8,
        cpuThreads: 16,
        cpuSpeedMhz: 3200,
        ramTotalMb: 32768,
        ramTotalGb: 32,
        ramAvailableGb: 20,
        gpus: [],
        physicalDisks: [
          { model: 'SSD-1', mediaType: 'SSD', busType: 'NVMe', sizeGb: 100, serialNumber: 'S1', healthStatus: 'Healthy' },
          { model: 'HDD-2', mediaType: 'HDD', busType: 'SATA', sizeGb: 10000, serialNumber: 'S2', healthStatus: null },
        ],
        disks: [
          { mount: '/var', device: '/dev/sda1', filesystem: 'ext4', totalGb: 100, usedGb: 98, freeGb: 2, usedPercent: 98 },
          { mount: '/data', device: '/dev/sdb1', filesystem: 'ext4', totalGb: 10000, usedGb: 100, freeGb: 9900, usedPercent: 1 },
        ],
        networkInterfaces: [],
        biosVendor: null,
        biosVersion: null,
        biosReleaseDate: null,
        boardManufacturer: null,
        boardProduct: null,
        systemUuid: null,
        collectionSources: ['test'],
      },
    });

    const res = computeDashboardAnalytics({
      assets: [fwHost],
      installedSoftware: [],
      updates: [],
      assetUpdates: [],
      staleHours: 72,
    });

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

    const makeCritUpdate = (id: string, daysAgo: number, cvssScore: number): UpdateItem => ({
      id,
      externalId: `CVE-2026-${id}`,
      title: `Critical Fix ${id}`,
      updateType: 'OS Patch',
      vendor: 'Microsoft',
      category: 'Security',
      bulletinId: `KB-${id}`,
      cves: [`CVE-2026-${id}`],
      severity: 'Critical',
      cvssScore,
      knownExploited: false,
      affectedProducts: ['Windows 11'],
      targetVersion: '24H2',
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate: new Date(nowMs - daysAgo * 86400_000).toISOString(),
      downloadSizeMb: 50,
      source: 'Manual Import',
      supersededBy: null,
      prerequisites: [],
      rebootRequired: false,
      serviceDisruption: false,
      upgradePathNotes: '',
      supportStatus: 'Supported',
      eolDate: null,
    });

    const updates: UpdateItem[] = [];
    const assetUpdates: AssetUpdate[] = [];

    // 14 older critical CVEs on HQ (exceeds backend's top-12 cap)
    for (let i = 0; i < 14; i++) {
      const upd = makeCritUpdate(`hq-${i}`, 60 + i, 9.0);
      updates.push(upd);
      assetUpdates.push({
        id: `au-hq-${i}`,
        assetId: hqHost.id,
        updateId: upd.id,
        status: 'Pending',
        evidence: 'missing',
        detectedVersion: '23H2',
        targetVersion: '24H2',
        assessedAt: freshIso,
        updatedAt: freshIso,
        verifiedAt: null,
        exclusionId: null,
      });
    }

    // 3 newer critical CVEs on Branch (would be completely dropped by org-wide top-12)
    const branchUpdates = [
      makeCritUpdate('br-a', 5, 9.1),
      makeCritUpdate('br-b', 10, 9.8),
      makeCritUpdate('br-c', 10, 9.9),
    ];
    for (const upd of branchUpdates) {
      updates.push(upd);
      assetUpdates.push({
        id: `au-${upd.id}`,
        assetId: branchHost.id,
        updateId: upd.id,
        status: 'Pending',
        evidence: 'missing',
        detectedVersion: '23H2',
        targetVersion: '24H2',
        assessedAt: freshIso,
        updatedAt: freshIso,
        verifiedAt: null,
        exclusionId: null,
      });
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
    const orgAnalytics = computeDashboardAnalytics({
      assets: db.assets,
      installedSoftware: [],
      updates: db.updates,
      assetUpdates: db.assetUpdates,
      staleHours: 72,
      nowMs,
    });
    assert.equal(orgAnalytics.openCriticalCves.length, 17);

    const branchAnalytics = computeDashboardAnalytics({
      assets: [branchHost],
      installedSoftware: [],
      updates: db.updates,
      assetUpdates: db.assetUpdates,
      staleHours: 72,
      nowMs,
    });
    assert.deepEqual(
      branchAnalytics.openCriticalCves.map((c) => c.updateId),
      ['br-c', 'br-b', 'br-a']
    );
  });

  it('keeps computeDashboardSummary pure without mutating trendHistory and caps recordDailyTrendSnapshot at 30', () => {
    const nowIso = new Date().toISOString();
    const db = createLiveDatabase();
    const asset = makeAsset({ id: 'a-trend', hostname: 'TREND-01', lastCheckInAt: nowIso, lastScanAt: nowIso });
    const upd: UpdateItem = {
      id: 'u-trend',
      externalId: 'CVE-2026-9999',
      title: 'Trend Test Patch',
      updateType: 'OS Patch',
      vendor: 'Microsoft',
      category: 'Security',
      bulletinId: 'KB999',
      cves: ['CVE-2026-9999'],
      severity: 'Important',
      cvssScore: 7.5,
      knownExploited: false,
      affectedProducts: ['Windows 11'],
      targetVersion: '24H2',
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate: nowIso,
      downloadSizeMb: 40,
      source: 'Manual Import',
      supersededBy: null,
      prerequisites: [],
      rebootRequired: false,
      serviceDisruption: false,
      upgradePathNotes: '',
      supportStatus: 'Supported',
      eolDate: null,
    };
    db.assets = [asset];
    db.updates = [upd];
    db.assetUpdates = [
      {
        id: 'au-trend',
        assetId: asset.id,
        updateId: upd.id,
        status: 'Compliant',
        evidence: 'verified',
        detectedVersion: '24H2',
        targetVersion: '24H2',
        assessedAt: nowIso,
        updatedAt: nowIso,
        verifiedAt: nowIso,
        exclusionId: null,
      },
    ];

    // Seed 30 prior days so adding today tests the 30-entry cap
    const baseMs = Date.now() - 31 * 86400_000;
    db.trendHistory = Array.from({ length: 30 }, (_, idx) => ({
      date: new Date(baseMs + idx * 86400_000).toISOString().slice(0, 10),
      compliancePercent: 50,
      compliantPairs: 1,
      nonCompliantPairs: 1,
      excludedPairs: 0,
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

    const sw1 = makeAsset({
      id: 'sw-1',
      hostname: 'SW-CORE-01',
      assetType: 'Network Switch',
      manufacturer: 'Cisco',
      model: 'Catalyst 9300',
      osOrFirmwareVersion: 'IOS XE 17.9.4',
      ipAddresses: ['10.10.1.2'],
      criticality: 'Critical',
      lastCheckInAt: freshIso,
      lastScanAt: freshIso,
    });
    const sw2 = makeAsset({
      id: 'sw-2',
      hostname: 'SW-ACCESS-02',
      assetType: 'Network Switch',
      manufacturer: 'Cisco',
      model: 'Catalyst 9300',
      osOrFirmwareVersion: 'IOS XE 17.6.3',
      ipAddresses: ['10.10.1.3'],
      criticality: 'High',
      lastCheckInAt: staleIso,
      lastScanAt: staleIso,
    });
    const fw1 = makeAsset({
      id: 'fw-1',
      hostname: 'FW-EDGE-01',
      assetType: 'Firewall',
      manufacturer: 'Fortinet',
      model: 'FortiGate 60F',
      osOrFirmwareVersion: 'FortiOS 7.4.3',
      ipAddresses: ['10.20.1.1'],
      criticality: 'Critical',
      lastCheckInAt: freshIso,
      lastScanAt: freshIso,
    });

    assert.equal(formatCountdown(new Date(nowMs + (2 * 24 * 60 + 180) * 60_000).toISOString(), nowMs), 'in 2d 3h');
    assert.equal(formatCountdown(new Date(nowMs - 90 * 60_000).toISOString(), nowMs), 'Past due 1h');

    const res = computeDashboardAnalytics({
      assets: [sw1, sw2, fw1],
      installedSoftware: [],
      updates: [],
      assetUpdates: [
        {
          id: 'au-rb-1',
          assetId: sw1.id,
          updateId: 'u-ios',
          status: 'Reboot required',
          evidence: 'awaiting reboot',
          detectedVersion: '17.9.4',
          targetVersion: '17.9.5',
          assessedAt: freshIso,
          updatedAt: freshIso,
          verifiedAt: null,
          exclusionId: null,
        },
      ],
      connectors: [
        {
          id: 'c-1',
          name: 'HQ Connector',
          site: 'HQ',
          hostname: 'conn-hq',
          version: '1.0.0',
          status: 'Online',
          authMode: 'Token',
          tokenExpiresAt: new Date(nowMs + 3600_000).toISOString(),
          lastHeartbeatAt: new Date(nowMs - 2 * 60_000).toISOString(),
          capabilities: [],
          managedAssetCount: 2,
        },
        {
          id: 'c-2',
          name: 'Branch Connector',
          site: 'Branch',
          hostname: 'conn-br',
          version: '1.0.0',
          status: 'Online', // Stale heartbeat (>15m) -> effectively Offline
          authMode: 'Token',
          tokenExpiresAt: new Date(nowMs + 3600_000).toISOString(),
          lastHeartbeatAt: new Date(nowMs - 45 * 60_000).toISOString(),
          capabilities: [],
          managedAssetCount: 1,
        },
      ],
      jobs: [
        {
          id: 'j-stuck',
          deploymentId: null,
          connectorId: 'c-1',
          jobType: 'Discovery',
          state: 'Running',
          idempotencyKey: 'k1',
          attempts: 1,
          maxRetries: 3,
          timeoutSeconds: 300,
          createdAt: new Date(nowMs - 40 * 60_000).toISOString(),
          updatedAt: new Date(nowMs - 40 * 60_000).toISOString(),
        },
        {
          id: 'j-fail',
          deploymentId: null,
          connectorId: 'c-2',
          jobType: 'Backup',
          state: 'Failed',
          idempotencyKey: 'k2',
          attempts: 3,
          maxRetries: 3,
          timeoutSeconds: 300,
          createdAt: freshIso,
          updatedAt: freshIso,
        },
      ],
      deployments: [
        {
          id: 'dep-1',
          name: 'Core Firmware Rollout',
          updateId: 'u-ios',
          ringId: 'ring-broad',
          maintenanceWindowId: null,
          status: 'Failed',
          requestedByUserId: 'u-1',
          requestedByName: 'Admin',
          outsideWindowOverride: false,
          overrideReason: null,
          requirePreBackup: true,
          adapterMode: 'On-Premises Connector',
          createdAt: freshIso,
          startedAt: freshIso,
          completedAt: freshIso,
          failureCount: 1,
          successCount: 0,
          pausedReason: null,
          rollbackPlan: 'Revert',
          validationSummary: 'Failed',
        },
      ],
      deploymentTargets: [
        {
          id: 'dt-1',
          deploymentId: 'dep-1',
          assetId: fw1.id,
          status: 'Reboot Required',
          progressPercent: 100,
          preBackupId: null,
          attempts: 1,
          lastError: null,
          verifiedByScanAt: null,
        },
      ],
      configurationBackups: [
        // Valid verified backup for sw1 (2 days old)
        {
          id: 'bk-1',
          assetId: sw1.id,
          createdAt: new Date(nowMs - 2 * 86400_000).toISOString(),
          sizeKb: 42,
          checksumSha256: 'abc123',
          configSummary: 'Running config',
          triggeredBy: 'Admin',
          status: 'Verified',
        },
        // Expired/old backup for sw2 (12 days old) -> does NOT count
        {
          id: 'bk-2',
          assetId: sw2.id,
          createdAt: new Date(nowMs - 12 * 86400_000).toISOString(),
          sizeKb: 40,
          checksumSha256: 'oldhash',
          configSummary: 'Old config',
          triggeredBy: 'Admin',
          status: 'Verified',
        },
        // Failed backup for fw1 -> does NOT count
        {
          id: 'bk-3',
          assetId: fw1.id,
          createdAt: freshIso,
          sizeKb: 0,
          checksumSha256: '',
          configSummary: 'Failed',
          triggeredBy: 'Admin',
          status: 'Failed',
        },
      ],
      approvals: [
        {
          id: 'ap-1',
          deploymentId: 'dep-1',
          updateId: 'u-ios',
          targetCount: 2,
          riskLevel: 'Critical Production',
          requiredApprovals: 2,
          status: 'Pending',
          requestedByUserId: 'u-1',
          requestedByName: 'Ops',
          requestedAt: freshIso,
          proposedTargetsSummary: 'Core switches',
          maintenanceWindowSummary: 'Sunday 02:00',
          rollbackPlan: 'Revert',
          validationResults: 'OK',
          decisions: [],
        },
      ],
      maintenanceWindows: [
        {
          id: 'mw-1',
          name: 'Sunday Core Window',
          assetGroup: 'Core Network',
          recurrence: 'Weekly',
          dayOfWeek: 'Sunday',
          startTime: '02:00',
          endTime: '04:00',
          nextRunAt: new Date(nowMs + 5 * 3600_000).toISOString(),
          timezone: 'UTC',
          blackoutDates: [],
          maxConcurrentJobs: 2,
          preHealthChecks: [],
          postHealthChecks: [],
          failureThresholdPercent: 10,
          rebootCoordination: 'Staggered',
          sequencingStrategy: 'Rolling',
          active: true,
        },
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
    assert.deepEqual(
      res.rebootRequiredHosts.map((r) => r.asset.id).sort(),
      ['fw-1', 'sw-1']
    );
  });
});

describe('Central patch repository configuration (server/patchRepo.ts)', () => {
  it('blocks unsafe system directories and null bytes while allowing safe repository paths', () => {
    for (const unsafe of ['/', '/var', '/etc/cron.d', '/bin/sub', '/proc/1', '/sys/fs', '/dev/null', '/tmp/bad\0path']) {
      assert.throws(() => resolvePatchRepoDir(unsafe), `Expected unsafe path to throw: ${unsafe}`);
    }

    assert.equal(resolvePatchRepoDir('./patch-repository'), path.resolve(process.cwd(), './patch-repository'));
    assert.equal(resolvePatchRepoDir('/srv/patches'), '/srv/patches');
    assert.equal(resolvePatchRepoDir('/var/lib/patchpilot-repo'), '/var/lib/patchpilot-repo');
  });

  it('creates a missing folder, verifies writability, updates settings, and reports staged file health', () => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'patchpilot-repo-test-'));
    try {
      const targetDir = path.join(tmpBase, 'nested', 'central-repo');
      const db = createLiveDatabase();

      const configured = validateAndConfigurePatchRepoPath(db, `  ${targetDir}  `);
      assert.equal(configured.repoPath, targetDir);
      assert.equal(db.settings.localPatchRepoPath, targetDir);
      assert.equal(configured.health.exists, true);
      assert.equal(configured.health.writable, true);
      assert.equal(configured.health.fileCount, 0);
      assert.equal(configured.health.totalBytes, 0);
      assert.equal(configured.health.error, null);

      const payload = Buffer.from('fake-deb-binary-content');
      stagePatchBuffer(db, 'curl_8.5.0-2ubuntu10_amd64.deb', payload, null, 'Uploaded');

      const healthAfter = getPatchRepoHealth(targetDir);
      assert.equal(healthAfter.fileCount, 1);
      assert.equal(healthAfter.totalBytes, payload.byteLength);
      assert.equal(healthAfter.writable, true);

      const forbiddenHealth = getPatchRepoHealth('/etc/patch-repo');
      assert.equal(forbiddenHealth.exists, false);
      assert.equal(forbiddenHealth.writable, false);
      assert.ok(forbiddenHealth.error);
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  it('blocks evaluatePromotionGate when requireCentralRepoOnly artifact is missing or SHA-256 tampered, and clears verifiedAt on rollback', () => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'patchpilot-gate-test-'));
    try {
      const nowIso = new Date().toISOString();
      const db = createLiveDatabase();
      db.settings.localPatchRepoPath = tmpBase;
      db.settings.requireCentralRepoOnly = true;
      db.settings.requireStagedPackageChecksum = true;

      const asset = makeAsset({
        id: 'a-gate',
        hostname: 'SRV-GATE-01',
        ringId: 'ring-broad',
        lastCheckInAt: nowIso,
        lastScanAt: nowIso,
      });
      const upd: UpdateItem = {
        id: 'u-gate',
        externalId: 'CVE-2026-GATE',
        title: 'Gate Test Update',
        updateType: 'OS Patch',
        vendor: 'Debian',
        category: 'Security',
        bulletinId: 'DSA-1',
        cves: ['CVE-2026-GATE'],
        severity: 'Critical',
        cvssScore: 9.8,
        knownExploited: false,
        affectedProducts: ['curl'],
        targetVersion: '8.5.0',
        minRequiredVersion: null,
        intermediateReleases: [],
        releaseDate: nowIso,
        downloadSizeMb: 5,
        source: 'Manual Import',
        supersededBy: null,
        prerequisites: [],
        rebootRequired: false,
        serviceDisruption: false,
        upgradePathNotes: '',
        supportStatus: 'Supported',
        eolDate: null,
      };
      db.assets = [asset];
      db.updates = [upd];
      db.assetUpdates = [
        {
          id: 'au-gate',
          assetId: asset.id,
          updateId: upd.id,
          status: 'Compliant',
          evidence: 'pre-rollback',
          detectedVersion: '8.5.0',
          targetVersion: '8.5.0',
          assessedAt: nowIso,
          updatedAt: nowIso,
          verifiedAt: nowIso,
          exclusionId: null,
        },
      ];

      // 1. Missing artifact -> blocked before scheduling
      const missingGate = evaluatePromotionGate(db, upd.id, 'ring-pilot', 'ring-broad');
      assert.equal(missingGate.blocked, true);
      assert.ok(missingGate.missingStagedRepoArtifact);

      // 2. Valid staged artifact -> allowed
      const staged = stagePatchBuffer(
        db,
        'curl_8.5.0_amd64.deb',
        Buffer.from('valid-deb-bytes'),
        upd.id,
        'Uploaded'
      );
      const validGate = evaluatePromotionGate(db, upd.id, 'ring-pilot', 'ring-broad');
      assert.equal(validGate.blocked, false);
      assert.equal(validGate.missingStagedRepoArtifact, null);

      // 3. Tampered file on disk (SHA-256 mismatch) -> blocked
      fs.writeFileSync(path.join(tmpBase, staged.filename), Buffer.from('tampered-bytes'));
      const tamperedGate = evaluatePromotionGate(db, upd.id, 'ring-pilot', 'ring-broad');
      assert.equal(tamperedGate.blocked, true);
      assert.ok(tamperedGate.missingStagedRepoArtifact);

      // 4. Rollback clears verifiedAt and marks status 'Rolled back'
      db.deployments = [
        {
          id: 'dep-rb',
          name: 'Rollback Test',
          updateId: upd.id,
          ringId: 'ring-broad',
          maintenanceWindowId: null,
          status: 'Failed',
          requestedByUserId: 'u-1',
          requestedByName: 'Admin',
          outsideWindowOverride: false,
          overrideReason: null,
          requirePreBackup: false,
          adapterMode: 'Local Host Agent',
          createdAt: nowIso,
          startedAt: nowIso,
          completedAt: null,
          failureCount: 1,
          successCount: 0,
          pausedReason: null,
          rollbackPlan: 'Restore previous package version',
          validationSummary: 'Failed post-check',
        },
      ];
      db.deploymentTargets = [
        {
          id: 'dt-rb',
          deploymentId: 'dep-rb',
          assetId: asset.id,
          status: 'Failed',
          progressPercent: 45,
          preBackupId: null,
          attempts: 1,
          lastError: 'Install failed',
          verifiedByScanAt: null,
        },
      ];

      rollbackDeployment(db, 'dep-rb', { id: 'u-1', name: 'Admin', role: 'Administrator' }, 'Health check failed');
      assert.equal(db.deploymentTargets[0].status, 'Rolled Back');
      assert.equal(db.assetUpdates[0].status, 'Rolled back');
      assert.equal(db.assetUpdates[0].verifiedAt, null);

      // 5. 'Not assessed' pairs are excluded from promotion eligibility and flagged
      db.settings.requireCentralRepoOnly = false;
      db.assetUpdates[0].status = 'Not assessed';
      const unassessedGate = evaluatePromotionGate(db, upd.id, 'ring-pilot', 'ring-broad');
      assert.equal(unassessedGate.eligibleAssetCount, 0);
      assert.equal(unassessedGate.unreachableOrFailedAssets.length, 1);
      assert.match(unassessedGate.unreachableOrFailedAssets[0].reason, /Not assessed/);
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  });
});

describe('Vulnerability risk prioritization (shared/risk.ts)', () => {
  it('ranks ransomware-linked overdue KEV above higher-CVSS non-exploited advisories and scores EPSS + blast radius', () => {
    const nowMs = Date.parse('2026-12-20T00:00:00.000Z');
    const freshIso = new Date(nowMs - 2 * 3600_000).toISOString();

    const fw = makeAsset({
      id: 'fw-crit',
      hostname: 'FW-CORE-01',
      assetType: 'Firewall',
      criticality: 'Critical',
      environment: 'Production',
      lastCheckInAt: freshIso,
      lastScanAt: freshIso,
    });
    const srv = makeAsset({
      id: 'srv-low',
      hostname: 'DEV-BOX-01',
      assetType: 'Linux Server',
      criticality: 'Low',
      environment: 'Lab',
      lastCheckInAt: freshIso,
      lastScanAt: freshIso,
    });

    const baseUpd: UpdateItem = {
      id: 'u-base',
      externalId: 'CVE-2026-0001',
      title: 'Base',
      updateType: 'Firmware',
      vendor: 'Vendor',
      category: 'Security',
      bulletinId: 'B-1',
      cves: ['CVE-2026-0001'],
      severity: 'Critical',
      cvssScore: 9.8,
      knownExploited: false,
      affectedProducts: ['FortiOS'],
      targetVersion: '7.4.5',
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate: freshIso,
      downloadSizeMb: 10,
      source: 'Manual Import',
      supersededBy: null,
      prerequisites: [],
      rebootRequired: true,
      serviceDisruption: true,
      upgradePathNotes: '',
      supportStatus: 'Supported',
      eolDate: null,
    };

    const nonExploitedHighCvss: UpdateItem = {
      ...baseUpd,
      id: 'u-cvss',
      externalId: 'CVE-2026-CVSS',
      cvssScore: 9.8,
      knownExploited: false,
      knownRansomwareCampaign: false,
      epssScore: 0.02,
    };

    const ransomwareOverdueKev: UpdateItem = {
      ...baseUpd,
      id: 'u-ransom',
      externalId: 'CVE-2026-RANSOM',
      cvssScore: 7.8,
      knownExploited: true,
      knownRansomwareCampaign: true,
      kevDueDate: '2026-12-10', // 10 days overdue
      epssScore: 0.85,
      epssPercentile: 0.99,
    };

    const unexposedRansom: UpdateItem = {
      ...ransomwareOverdueKev,
      id: 'u-unexposed',
      externalId: 'CVE-2026-SAFE',
    };

    const directScore = computeVulnerabilityRiskScore({
      update: ransomwareOverdueKev,
      exposedAssets: [fw],
      nowMs,
    });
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
        {
          id: 'au-r',
          assetId: fw.id,
          updateId: ransomwareOverdueKev.id,
          status: 'Pending',
          evidence: 'vulnerable',
          detectedVersion: '7.4.1',
          targetVersion: '7.4.5',
          assessedAt: freshIso,
          updatedAt: freshIso,
          verifiedAt: null,
          exclusionId: null,
        },
        {
          id: 'au-c',
          assetId: srv.id,
          updateId: nonExploitedHighCvss.id,
          status: 'Pending',
          evidence: 'vulnerable',
          detectedVersion: '1.0',
          targetVersion: '2.0',
          assessedAt: freshIso,
          updatedAt: freshIso,
          verifiedAt: null,
          exclusionId: null,
        },
        // Verified compliant -> NOT counted as exposed
        {
          id: 'au-s',
          assetId: fw.id,
          updateId: unexposedRansom.id,
          status: 'Compliant',
          evidence: 'patched',
          detectedVersion: '7.4.5',
          targetVersion: '7.4.5',
          assessedAt: freshIso,
          updatedAt: freshIso,
          verifiedAt: freshIso,
          exclusionId: null,
        },
      ],
      staleHours: 72,
      nowMs,
    });

    assert.deepEqual(
      ranked.rows.map((r) => r.update.id),
      ['u-ransom', 'u-cvss', 'u-unexposed']
    );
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

    const staleHost = makeAsset({
      id: 'srv-stale',
      hostname: 'STALE-01',
      criticality: 'High',
      environment: 'Production',
      lastCheckInAt: staleIso,
      lastScanAt: staleIso,
    });
    const freshHost = makeAsset({
      id: 'srv-fresh',
      hostname: 'FRESH-01',
      criticality: 'High',
      environment: 'Production',
      lastCheckInAt: freshIso,
      lastScanAt: freshIso,
    });

    const baseUpd: UpdateItem = {
      id: 'u-tie-1',
      externalId: 'CVE-2026-1111',
      title: 'Overdue KEV',
      updateType: 'OS Patch',
      vendor: 'Vendor',
      category: 'Security',
      bulletinId: 'B-11',
      cves: ['CVE-2026-1111'],
      severity: 'Critical',
      cvssScore: 0, // force severity fallback (9.0)
      knownExploited: true,
      knownRansomwareCampaign: true,
      kevDueDate: '2026-12-15',
      epssScore: 0.7,
      affectedProducts: ['Linux'],
      targetVersion: '2.0',
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate: freshIso,
      downloadSizeMb: 10,
      source: 'Manual Import',
      supersededBy: null,
      prerequisites: [],
      rebootRequired: true,
      serviceDisruption: false,
      upgradePathNotes: '',
      supportStatus: 'Supported',
      eolDate: null,
    };

    const unverifiedOnFresh = {
      ...baseUpd,
      id: 'u-tie-2',
      externalId: 'CVE-2026-2222',
      title: 'Same score, not overdue',
      kevDueDate: '2027-01-15',
    };

    const ranked = rankVulnerabilitiesByRisk({
      assets: [staleHost, freshHost],
      updates: [unverifiedOnFresh, baseUpd],
      assetUpdates: [
        {
          id: 'au-stale-compliant',
          assetId: staleHost.id,
          updateId: baseUpd.id,
          status: 'Compliant',
          evidence: 'claimed compliant but host is stale',
          detectedVersion: '2.0',
          targetVersion: '2.0',
          assessedAt: staleIso,
          updatedAt: staleIso,
          verifiedAt: staleIso,
          exclusionId: null,
        },
        {
          id: 'au-unverified-compliant',
          assetId: freshHost.id,
          updateId: unverifiedOnFresh.id,
          status: 'Compliant',
          evidence: 'missing verifiedAt',
          detectedVersion: '2.0',
          targetVersion: '2.0',
          assessedAt: freshIso,
          updatedAt: freshIso,
          verifiedAt: null,
          exclusionId: null,
        },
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

describe('Discovery robustness (server/domainScan.ts & server/connectorAgent.ts)', () => {
  it('builds O(1) asset lookup indexes by hostname, short host, and IPv4 address', () => {
    const a1 = makeAsset({
      id: 'a-1',
      hostname: 'APP-01.corp.local',
      ipAddresses: ['10.20.30.10', '10.20.30.11'],
    });
    const idx = buildAssetLookupIndex([a1]);
    assert.equal(idx.byHost.get('app-01.corp.local')?.id, 'a-1');
    assert.equal(idx.byShortHost.get('app-01')?.id, 'a-1');
    assert.equal(idx.byIp.get('10.20.30.11')?.id, 'a-1');
    assert.equal(idx.byIp.get('10.20.30.99'), undefined);
  });

  it('generates standalone connector script with direct PowerShell args, RPM fallback, usedPercent, and retry', () => {
    const script = buildStandaloneReadOnlyAgentScript();
    assert.match(script, /script\.length >= 20000/);
    assert.match(script, /HardwareInformation\.qwMemorySize/);
    assert.match(script, /Sort-Object -Property InstalledOn -Descending/);
    assert.match(script, /execFileAsync\('rpm'/);
    assert.match(script, /usedPercent:/);
    assert.match(script, /postHeartbeatWithRetry/);
  });
});


