import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import fs from 'node:fs';
import net from 'node:net';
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
import {
  CREDENTIAL_PROTOCOL_CATALOG,
  buildVaultedSecretPayload,
  computeCredentialRotationHealth,
  doesAssetMatchCredential,
  getProtocolDefinition,
  hasRequiredSecretsForProtocol,
  sanitizePrivilegeEscalation,
  sanitizeSnmpV3Config,
} from '../shared/credentials.ts';
import type {
  ApprovalRequest,
  Asset,
  AssetUpdate,
  AutoGroupRule,
  DomainDiscoveredHost,
  MaintenanceWindow,
  UpdateItem,
} from '../shared/types.ts';
import {
  NetworkProbeAdapter,
  compareComparableVersions,
  compareLooseVersions,
  doesAssetMatchAffectedProduct,
  extractFixedVersionFromText,
  findExactInstalledPackage,
  isComparableVersion,
  isLocalHostAsset,
  isValidDebianPackageName,
  UNSPECIFIED_TARGET_VERSION,
} from '../server/adapters.ts';
import {
  assessAllAssetsAgainstUpdates,
  selectKevsForImport,
  type CisaKevEntry,
} from '../server/feeds.ts';
import { buildStandaloneReadOnlyAgentScript } from '../server/connectorAgent.ts';
import {
  buildAssetLookupIndex,
  countSpanTargets,
  expandIpv4Cidr,
  extractAdGroupingDetails,
  findMatchingAdEntries,
  indexAdDiscoveredEntry,
  inferAssetType,
  parseIpv4TargetSpans,
  parseLdifComputerEntries,
} from '../server/domainScan.ts';
import {
  parseFlatpakListOutput,
  parseHomebrewListOutput,
  parseSnapListOutput,
} from '../server/inventory/posix.ts';
import {
  buildPendingUpdatesPowerShellScript,
  buildRemoteUninstallPowerShellScript,
  buildSnmpV2cSysDescrPacket,
  discoverRemoteAssetWithCredential,
  formatFriendlyWindowsScanError,
  isSafeRemoteHost,
  isSafeRemoteUsername,
  normalizeRawWindowsPendingUpdates,
  normalizeRemoteWindowsCollectorPayload,
  parseSnmpV2cSysDescrResponse,
  parseSshInventoryOutput,
  parseWinGetUpgradeOutput,
} from '../server/remoteScan.ts';
import {
  addActivityStep,
  clearActivityForTests,
  finishActivity,
  getActivityAbortSignal,
  getActivitySnapshot,
  isActivityCancelled,
  requestStopActivity,
  requestStopAllActive,
  sanitizeActivityCommand,
  setActivityProgress,
  startActivity,
  updateActivityStep,
} from '../server/activityTracker.ts';
import {
  applyAutoGroupAssignments,
  applySavedAutoGroupRules,
  doesRuleMatchAsset,
} from '../server/groupRules.ts';
import {
  collectRequiredPatchesToRepo,
  findVerifiedStagedPatchForUpdate,
  getPatchRepoHealth,
  getUpdateFolderRelativePath,
  resolvePatchRepoDir,
  resolveSafeRepoRelativeFile,
  scanLocalPatchRepository,
  stagePatchBuffer,
  validateAndConfigurePatchRepoPath,
} from '../server/patchRepo.ts';
import { validateSafeHttpsUrl } from '../server/sso.ts';
import {
  buildAutoGroupPreview,
  classifyEnvironmentCriticalityGroup,
  extractHostnameSeries,
  extractOsFamily,
  extractOsPlatform,
  extractSubnetCidr,
  filterAssets,
  groupAssets,
} from '../src/utils/assetManagement.ts';
import {
  applyApprovalDecision,
  applyConnectorJobResult,
  approveUninstallJob,
  cancelUninstallJob,
  computeDashboardSummary,
  createUninstallJob,
  determineApprovalRequirement,
  doesSoftwareMatchPackage,
  evaluatePromotionGate,
  executeUninstallJob,
  markUninstalledUpdatesPending,
  recordDailyTrendSnapshot,
  rollbackDeployment,
  runDeploymentExecution,
  validateMaintenanceWindowEligibility,
} from '../server/engine.ts';
import { executeLocalOsUninstall } from '../server/uninstallExecutor.ts';
import {
  aggregateFleetSoftware,
  aggregateInstalledPatchesAndUpdates,
  buildWindowsSilentUninstallCommand,
  extractKbId,
  getProtectedPackageReason,
  getUninstallCommandPreview,
  isInstalledPatchRecord,
  isSafeUninstallPackageName,
} from '../shared/uninstall.ts';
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

  it('computes SLA breach metrics, OS/role composition, rollout rings, and per-asset compliancePct cleanly', () => {
    const nowMs = Date.parse('2026-06-15T12:00:00.000Z');
    const freshIso = new Date(nowMs - 2 * 3600_000).toISOString();
    const oldExposedIso = new Date(nowMs - 20 * 86400_000).toISOString();

    const winAsset = makeAsset({
      id: 'w-1',
      hostname: 'WIN-SRV-01',
      assetType: 'Windows Server',
      environment: 'Production',
      criticality: 'Critical',
      ringId: 'ring-pilot',
      osOrFirmwareVersion: 'Windows Server 2022',
      lastCheckInAt: freshIso,
      lastScanAt: freshIso,
    });
    const linuxAsset = makeAsset({
      id: 'l-1',
      hostname: 'LNX-APP-01',
      assetType: 'Linux Server',
      environment: 'Staging',
      criticality: 'Medium',
      ringId: 'ring-test',
      osOrFirmwareVersion: 'Ubuntu 24.04 LTS',
      lastCheckInAt: freshIso,
      lastScanAt: freshIso,
    });

    const kevUpd: UpdateItem = {
      id: 'u-kev',
      externalId: 'CVE-2026-9999',
      title: 'Critical KEV Ransomware Bug',
      updateType: 'OS Patch',
      vendor: 'Microsoft',
      category: 'Security',
      bulletinId: 'KB9999',
      cves: ['CVE-2026-9999'],
      severity: 'Critical',
      cvssScore: 9.8,
      knownExploited: true,
      knownRansomwareCampaign: true,
      affectedProducts: ['Windows Server 2022'],
      targetVersion: '22H2',
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate: oldExposedIso,
      downloadSizeMb: 80,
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
      {
        id: 'au-w1',
        assetId: 'w-1',
        updateId: 'u-kev',
        status: 'Reboot required',
        evidence: 'installed pending reboot',
        detectedVersion: '21H2',
        targetVersion: '22H2',
        assessedAt: oldExposedIso,
        updatedAt: freshIso,
        verifiedAt: null,
        exclusionId: null,
      },
      {
        id: 'au-l1',
        assetId: 'l-1',
        updateId: 'u-kev',
        status: 'Compliant',
        evidence: 'patched',
        detectedVersion: '22H2',
        targetVersion: '22H2',
        assessedAt: freshIso,
        updatedAt: freshIso,
        verifiedAt: freshIso,
        exclusionId: null,
      },
    ];

    const analytics = computeDashboardAnalytics({
      assets: [winAsset, linuxAsset],
      installedSoftware: [],
      updates: [kevUpd],
      assetUpdates: pairs,
      rings: [
        { id: 'ring-test', name: 'Test', order: 1, description: 'Canary', criteriaSummary: '' },
        { id: 'ring-pilot', name: 'Pilot', order: 2, description: 'Pilot', criteriaSummary: '' },
      ],
      ringMembers: [],
      deployments: [
        {
          id: 'dep-1',
          name: 'Emergency KEV Rollout',
          updateId: 'u-kev',
          ringId: 'ring-pilot',
          maintenanceWindowId: null,
          status: 'Running',
          requestedByUserId: 'u1',
          requestedByName: 'Admin',
          outsideWindowOverride: false,
          overrideReason: null,
          requirePreBackup: true,
          adapterMode: 'Local Host Agent',
          createdAt: freshIso,
          startedAt: freshIso,
          completedAt: null,
          failureCount: 0,
          successCount: 1,
          pausedReason: null,
          rollbackPlan: 'Revert',
          validationSummary: 'Ok',
        },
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

      rollbackDeployment(db, 'dep-rb', { id: 'u-1', name: 'Admin', role: 'Administrator' }, 'Health check failed', { skipPersist: true });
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

  it('organizes patches into per-update folders for local shared folder mode and blocks relative path traversal', async () => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'patchpilot-shared-folder-'));
    try {
      const nowIso = new Date().toISOString();
      const db = createLiveDatabase();
      db.settings.localPatchRepoPath = tmpBase;
      db.settings.patchRepoMode = 'shared';
      db.settings.sharedPatchFolderPath = '\\\\FILESERVER\\PatchShare';
      db.settings.organizeByUpdateFolders = true;

      const winAsset = makeAsset({
        id: 'a-win-1',
        hostname: 'WS-FIN-01',
        assetType: 'Windows Desktop',
        lastCheckInAt: nowIso,
        lastScanAt: nowIso,
      });
      const kbUpdate: UpdateItem = {
        id: 'u-kb5034763',
        externalId: 'KB5034763',
        title: '2026-02 Cumulative Update for Windows 11',
        updateType: 'OS Patch',
        vendor: 'Microsoft',
        category: 'Security',
        bulletinId: 'KB5034763',
        cves: ['CVE-2026-21410'],
        severity: 'Critical',
        cvssScore: 9.1,
        knownExploited: true,
        affectedProducts: ['Windows 11'],
        targetVersion: '10.0.22631',
        minRequiredVersion: null,
        intermediateReleases: [],
        releaseDate: nowIso,
        downloadSizeMb: 420,
        source: 'Microsoft MSRC Live',
        supersededBy: null,
        prerequisites: [],
        rebootRequired: true,
        serviceDisruption: false,
        upgradePathNotes: '',
        supportStatus: 'Supported',
        eolDate: null,
      };
      const appUpdate: UpdateItem = {
        id: 'u-7zip',
        externalId: 'CVE-2026-7ZIP',
        title: '7-Zip Security Update 24.09',
        updateType: 'Application Update',
        vendor: 'Igor Pavlov',
        category: 'Security',
        bulletinId: '7ZIP-2409',
        cves: ['CVE-2026-7ZIP'],
        severity: 'Important',
        cvssScore: 7.8,
        knownExploited: false,
        affectedProducts: ['7-Zip'],
        targetVersion: '24.09',
        minRequiredVersion: null,
        intermediateReleases: [],
        releaseDate: nowIso,
        downloadSizeMb: 2,
        source: 'Manual Import',
        supersededBy: null,
        prerequisites: [],
        rebootRequired: false,
        serviceDisruption: false,
        upgradePathNotes: '',
        supportStatus: 'Supported',
        eolDate: null,
      };

      db.assets = [winAsset];
      db.updates = [kbUpdate, appUpdate];
      db.assetUpdates = [
        {
          id: 'au-kb',
          assetId: winAsset.id,
          updateId: kbUpdate.id,
          status: 'Pending',
          evidence: 'Missing KB5034763',
          detectedVersion: '10.0.22621',
          targetVersion: '10.0.22631',
          assessedAt: nowIso,
          updatedAt: nowIso,
          verifiedAt: null,
          exclusionId: null,
        },
        {
          id: 'au-app',
          assetId: winAsset.id,
          updateId: appUpdate.id,
          status: 'Pending',
          evidence: '7-Zip 23.01 installed',
          detectedVersion: '23.01',
          targetVersion: '24.09',
          assessedAt: nowIso,
          updatedAt: nowIso,
          verifiedAt: null,
          exclusionId: null,
        },
      ];

      assert.equal(getUpdateFolderRelativePath(kbUpdate), 'OS_Patches/KB5034763');
      assert.equal(getUpdateFolderRelativePath(appUpdate), 'Application_Updates/CVE-2026-7ZIP');

      // Stage KB installer — saved directly into OS_Patches/KB5034763/
      const stagedKb = stagePatchBuffer(
        db,
        'windows11.0-kb5034763-x64.msu',
        Buffer.from('msu-payload-bytes'),
        kbUpdate.id,
        'Uploaded'
      );
      assert.equal(stagedKb.folderName, 'OS_Patches/KB5034763');
      assert.equal(stagedKb.relativePath, 'OS_Patches/KB5034763/windows11.0-kb5034763-x64.msu');
      assert.equal(
        fs.existsSync(path.join(tmpBase, 'OS_Patches', 'KB5034763', 'windows11.0-kb5034763-x64.msu')),
        true
      );

      // Collect required patches scaffolds missing Application_Updates/CVE-2026-7ZIP folder + README_PATCH_INFO.txt
      const collectRes = await collectRequiredPatchesToRepo(db);
      assert.equal(collectRes.alreadyStagedCount, 1);
      assert.equal(collectRes.createdFoldersCount, 1);
      assert.deepEqual(collectRes.folderPaths, [
        'OS_Patches/KB5034763',
        'Application_Updates/CVE-2026-7ZIP',
      ]);
      const appFolder = path.join(tmpBase, 'Application_Updates', 'CVE-2026-7ZIP');
      assert.equal(fs.existsSync(path.join(appFolder, 'README_PATCH_INFO.txt')), true);

      // Drop an installer directly into the shared folder's update directory and rescan
      fs.writeFileSync(path.join(appFolder, 'installer-x64.msi'), Buffer.from('7zip-msi-bytes'));
      const scanRes = scanLocalPatchRepository(db);
      assert.equal(scanRes.scannedCount, 2); // README_PATCH_INFO.txt is ignored
      assert.equal(scanRes.matchedCount, 2);
      const verifiedApp = findVerifiedStagedPatchForUpdate(db, appUpdate.id);
      assert.ok(verifiedApp);
      assert.equal(
        verifiedApp.record.relativePath,
        'Application_Updates/CVE-2026-7ZIP/installer-x64.msi'
      );

      // Traversal confinement on relative path resolution
      assert.equal(
        resolveSafeRepoRelativeFile(tmpBase, 'Application_Updates/CVE-2026-7ZIP/installer-x64.msi'),
        path.join(appFolder, 'installer-x64.msi')
      );
      assert.throws(() => resolveSafeRepoRelativeFile(tmpBase, '../outside.exe'));
      assert.throws(() => resolveSafeRepoRelativeFile(tmpBase, '/etc/passwd'));
      assert.throws(() => resolveSafeRepoRelativeFile(tmpBase, 'OS_Patches/../../secret'));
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

describe('Unified risk queue & passive reassessment', () => {
  it('surfaces Important ransomware/KEV updates first in topRiskPriorities and updates Pending pairs when package upgrades', () => {
    const nowMs = Date.parse('2026-12-20T00:00:00.000Z');
    const freshIso = new Date(nowMs - 3600_000).toISOString();
    const db = createLiveDatabase();
    const host = makeAsset({
      id: 'ast-risk-1',
      hostname: 'APP-EDGE-01',
      criticality: 'Critical',
      environment: 'Production',
      lastCheckInAt: freshIso,
      lastScanAt: freshIso,
    });
    db.assets = [host];
    db.installedSoftware = [
      {
        id: 'sw-1',
        assetId: host.id,
        name: 'curl',
        vendor: 'Debian',
        version: '8.5.0',
        installDate: freshIso,
        source: 'dpkg',
      },
      {
        id: 'sw-2',
        assetId: host.id,
        name: 'openssl',
        vendor: 'Debian',
        version: '3.0.10',
        installDate: freshIso,
        source: 'dpkg',
      },
    ];

    const impRansomware: UpdateItem = {
      id: 'u-imp-kev',
      externalId: 'CVE-2026-7777',
      title: 'curl active ransomware exploit',
      updateType: 'Application Update',
      vendor: 'curl',
      category: 'Security',
      bulletinId: 'CVE-2026-7777',
      cves: ['CVE-2026-7777'],
      severity: 'Important',
      cvssScore: 7.8,
      knownExploited: true,
      knownRansomwareCampaign: true,
      epssScore: 0.9,
      affectedProducts: ['curl'],
      targetVersion: '8.6.0',
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate: freshIso,
      downloadSizeMb: 5,
      source: 'CISA KEV Live',
      supersededBy: null,
      prerequisites: [],
      rebootRequired: false,
      serviceDisruption: false,
      upgradePathNotes: '',
      supportStatus: 'Supported',
      eolDate: null,
    };

    const critUnexploited: UpdateItem = {
      ...impRansomware,
      id: 'u-crit-no-kev',
      externalId: 'CVE-2026-8888',
      title: 'openssl non-exploited critical',
      vendor: 'OpenSSL',
      cves: ['CVE-2026-8888'],
      severity: 'Critical',
      cvssScore: 9.8,
      knownExploited: false,
      knownRansomwareCampaign: false,
      epssScore: 0.01,
      affectedProducts: ['openssl'],
      targetVersion: '3.0.15',
    };

    db.updates = [critUnexploited, impRansomware];
    const firstAssess = assessAllAssetsAgainstUpdates(db);
    assert.equal(firstAssess, 2);

    const analytics = computeDashboardAnalytics({
      assets: db.assets,
      installedSoftware: db.installedSoftware,
      updates: db.updates,
      assetUpdates: db.assetUpdates,
      staleHours: 72,
      nowMs,
    });
    assert.equal(analytics.topRiskPriorities[0].update.id, 'u-imp-kev');
    assert.ok(analytics.topRiskPriorities[0].risk.score > analytics.topRiskPriorities[1].risk.score);

    // Exclude openssl pair, upgrade curl -> re-assessment updates curl to Compliant and preserves exclusion
    const sslPair = db.assetUpdates.find((p) => p.updateId === 'u-crit-no-kev')!;
    sslPair.status = 'Excluded';
    db.installedSoftware[0].version = '8.6.1';

    const reassessed = assessAllAssetsAgainstUpdates(db);
    assert.equal(reassessed, 1);
    assert.equal(db.assetUpdates.find((p) => p.updateId === 'u-imp-kev')?.status, 'Compliant');
    assert.equal(db.assetUpdates.find((p) => p.updateId === 'u-crit-no-kev')?.status, 'Excluded');
  });

  it('weights Internet-Facing/DMZ assets (+4) and evaluates custom risk-tier SLA countdowns/breaches', () => {
    const nowMs = Date.parse('2026-12-20T00:00:00.000Z');
    const exposed10DaysAgo = new Date(nowMs - 10 * 86_400_000).toISOString();

    const internalHost = makeAsset({
      id: 'srv-int',
      hostname: 'INT-APP-01',
      criticality: 'High',
      environment: 'Production',
      internetFacing: false,
      lastCheckInAt: nowMs ? new Date(nowMs - 3600_000).toISOString() : null,
    });
    const dmzHost = makeAsset({
      id: 'srv-dmz',
      hostname: 'EDGE-DMZ-01',
      criticality: 'High',
      environment: 'Production',
      internetFacing: true,
      lastCheckInAt: new Date(nowMs - 3600_000).toISOString(),
    });

    const vuln: UpdateItem = {
      id: 'u-dmz',
      externalId: 'CVE-2026-9901',
      title: 'Edge reverse proxy RCE',
      updateType: 'Application Update',
      vendor: 'Nginx',
      category: 'Security',
      bulletinId: 'CVE-2026-9901',
      cves: ['CVE-2026-9901'],
      severity: 'Important',
      cvssScore: 7.5,
      knownExploited: true,
      knownRansomwareCampaign: false,
      epssScore: 0.4,
      affectedProducts: ['nginx'],
      targetVersion: '1.26.2',
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate: exposed10DaysAgo,
      downloadSizeMb: 4,
      source: 'CISA KEV Live',
      supersededBy: null,
      prerequisites: [],
      rebootRequired: false,
      serviceDisruption: false,
      upgradePathNotes: '',
      supportStatus: 'Supported',
      eolDate: null,
    };

    const internalScore = computeVulnerabilityRiskScore({
      update: vuln,
      exposedAssets: [internalHost],
      riskSlaDays: { Critical: 7, High: 14, Medium: 30, Low: 90 },
      earliestExposedAtMs: Date.parse(exposed10DaysAgo),
      nowMs,
    });
    const dmzScore = computeVulnerabilityRiskScore({
      update: vuln,
      exposedAssets: [dmzHost],
      riskSlaDays: { Critical: 7, High: 14, Medium: 30, Low: 90 },
      earliestExposedAtMs: Date.parse(exposed10DaysAgo),
      nowMs,
    });

    assert.equal(internalScore.breakdown.internetExposure, 0);
    assert.equal(dmzScore.breakdown.internetExposure, 4);
    assert.equal(dmzScore.score - internalScore.score, 4);
    assert.ok(dmzScore.factors.includes('Internet-Facing'));
    // High tier -> 14d SLA -> 10d elapsed -> 4d remaining (not breached)
    assert.equal(dmzScore.tier, 'High');
    assert.equal(dmzScore.slaTargetDays, 14);
    assert.equal(dmzScore.slaDaysRemaining, 4);
    assert.equal(dmzScore.isSlaBreached, false);

    // Tighter High SLA (5d) breaches at 10d elapsed
    const tightSla = rankVulnerabilitiesByRisk({
      assets: [dmzHost],
      updates: [vuln],
      assetUpdates: [
        {
          id: 'au-dmz',
          assetId: dmzHost.id,
          updateId: vuln.id,
          status: 'Pending',
          evidence: 'vulnerable',
          detectedVersion: '1.24.0',
          targetVersion: '1.26.2',
          assessedAt: exposed10DaysAgo,
          updatedAt: exposed10DaysAgo,
          verifiedAt: null,
          exclusionId: null,
        },
      ],
      riskSlaDays: { Critical: 3, High: 5, Medium: 14, Low: 30 },
      nowMs,
    });
    assert.equal(tightSla.rows[0].risk.isSlaBreached, true);
    assert.equal(tightSla.rows[0].risk.slaDaysRemaining, -5);
    assert.equal(tightSla.summary.slaBreachedCount, 1);
    assert.equal(tightSla.summary.internetFacingOpenCount, 1);
  });

  it('selects recent KEVs plus older fleet-matched vendor/product KEV entries while skipping existing ones', () => {
    const fortinetAsset = makeAsset({
      id: 'fw-1',
      hostname: 'FW-PERIMETER-01',
      manufacturer: 'Fortinet',
      model: 'FortiGate 200F',
      osOrFirmwareVersion: 'FortiOS 7.2.4',
      assetType: 'Firewall',
    });

    const kevs: CisaKevEntry[] = [
      {
        cveID: 'CVE-2026-0002',
        vendorProject: 'Apache',
        product: 'Tomcat',
        vulnerabilityName: 'Recent KEV',
        dateAdded: '2026-12-18',
        shortDescription: '',
        requiredAction: '',
        dueDate: '2026-12-28',
      },
      {
        cveID: 'CVE-2026-0001',
        vendorProject: 'Adobe',
        product: 'ColdFusion',
        vulnerabilityName: 'Already Imported',
        dateAdded: '2026-12-19',
        shortDescription: '',
        requiredAction: '',
        dueDate: '2026-12-29',
      },
      {
        cveID: 'CVE-2023-27997',
        vendorProject: 'Fortinet',
        product: 'FortiOS',
        vulnerabilityName: 'Older FortiOS SSL-VPN RCE',
        dateAdded: '2023-06-13',
        shortDescription: '',
        requiredAction: '',
        dueDate: '2023-07-04',
      },
      {
        cveID: 'CVE-2021-99999',
        vendorProject: 'UnrelatedVendor',
        product: 'LegacySCADA',
        vulnerabilityName: 'Unmatched Old KEV',
        dateAdded: '2021-11-03',
        shortDescription: '',
        requiredAction: '',
        dueDate: '2021-11-17',
      },
    ];

    const selected = selectKevsForImport(
      kevs,
      [fortinetAsset],
      [
        {
          id: 'sw-curl',
          assetId: fortinetAsset.id,
          name: 'curl',
          vendor: 'curl',
          version: '8.5.0',
          installDate: '2026-12-01',
          source: 'pkg',
        },
      ],
      new Set(['CVE-2026-0001']),
      1 // Only 1 newest KEV window, plus fleet-matched older KEV
    );

    const ids = selected.map((k) => k.cveID);
    assert.ok(!ids.includes('CVE-2026-0001')); // skipped already existing
    assert.ok(!ids.includes('CVE-2021-99999')); // unrelated older KEV omitted
    assert.ok(ids.includes('CVE-2023-27997')); // older Fortinet/FortiOS fleet match included
  });
});

describe('Testing, Validation & Safety Controls (shared/maintenance.ts & server/engine.ts)', () => {
  it('enforces timezone-aware day, time, overnight spillover, blackout dates, and schedule mode', () => {
    const sundayWindow: MaintenanceWindow = {
      id: 'mw-sun',
      name: 'Sunday NY Maintenance',
      assetGroup: 'MG-PROD',
      recurrence: 'Weekly',
      dayOfWeek: 'Sunday',
      startTime: '02:00',
      endTime: '05:00',
      nextRunAt: '2026-12-20T07:00:00.000Z',
      timezone: 'America/New_York', // EST = UTC-5 in December
      blackoutDates: ['2026-12-27'],
      maxConcurrentJobs: 2,
      preHealthChecks: ['Disk space check'],
      postHealthChecks: ['Verification scan'],
      failureThresholdPercent: 25,
      rebootCoordination: 'Staggered',
      sequencingStrategy: 'Rolling',
      active: true,
    };

    // 2026-12-20T07:30:00Z = Sunday 02:30 AM EST -> inside window
    const inside = validateMaintenanceWindowEligibility(
      sundayWindow,
      false,
      '2026-12-20T07:30:00.000Z'
    );
    assert.equal(inside.valid, true);
    assert.equal(inside.inActiveSlot, true);
    assert.equal(inside.localDate, '2026-12-20');
    assert.equal(inside.localWeekday, 'Sunday');

    // 2026-12-20T06:30:00Z = Sunday 01:30 AM EST -> outside 02:00-05:00
    const beforeStart = validateMaintenanceWindowEligibility(
      sundayWindow,
      false,
      '2026-12-20T06:30:00.000Z'
    );
    assert.equal(beforeStart.valid, false);
    assert.equal(beforeStart.inActiveSlot, false);
    assert.match(beforeStart.reason || '', /outside maintenance window/i);

    // Schedule mode (checkTimeWindow: false) allows advance scheduling outside slot but surfaces notice
    const schedOutside = validateMaintenanceWindowEligibility(
      sundayWindow,
      false,
      '2026-12-16T15:00:00.000Z', // Wednesday
      { checkTimeWindow: false }
    );
    assert.equal(schedOutside.valid, true);
    assert.equal(schedOutside.inActiveSlot, false);
    assert.ok(schedOutside.slotNotice);

    // Blackout date in window's timezone blocks even if checkTimeWindow is false
    const blackout = validateMaintenanceWindowEligibility(
      sundayWindow,
      false,
      '2026-12-27T07:30:00.000Z',
      { checkTimeWindow: false }
    );
    assert.equal(blackout.valid, false);
    assert.match(blackout.reason || '', /blackout date/i);

    // Overnight window: Saturday 22:00 - 04:00 UTC
    const overnightWindow: MaintenanceWindow = {
      ...sundayWindow,
      id: 'mw-overnight',
      dayOfWeek: 'Saturday',
      startTime: '22:00',
      endTime: '04:00',
      timezone: 'UTC',
      blackoutDates: [],
    };
    assert.equal(
      validateMaintenanceWindowEligibility(overnightWindow, false, '2026-12-19T23:15:00.000Z').valid,
      true
    ); // Saturday 23:15 UTC
    assert.equal(
      validateMaintenanceWindowEligibility(overnightWindow, false, '2026-12-20T03:30:00.000Z').valid,
      true
    ); // Sunday 03:30 UTC spillover from Saturday 22:00
    assert.equal(
      validateMaintenanceWindowEligibility(overnightWindow, false, '2026-12-20T04:05:00.000Z').valid,
      false
    ); // Sunday 04:05 UTC closed

    // Invalid timezone falls back gracefully to UTC without throwing
    const badTzWindow: MaintenanceWindow = {
      ...overnightWindow,
      timezone: 'Mars/Olympus_Mons',
    };
    const badTzRes = validateMaintenanceWindowEligibility(
      badTzWindow,
      false,
      '2026-12-19T23:15:00.000Z'
    );
    assert.equal(badTzRes.valid, true);
    assert.equal(badTzRes.resolvedTimeZone, 'UTC');

    // Outside-window override bypasses paused/time checks
    assert.equal(
      validateMaintenanceWindowEligibility(
        { ...sundayWindow, active: false },
        true,
        '2026-12-16T15:00:00.000Z'
      ).valid,
      true
    );
  });

  it('enforces dual-approver segregation when 2+ approvers exist and avoids single-admin deadlock', () => {
    const db = createLiveDatabase();
    db.users = [
      { id: 'u-admin1', name: 'Alice Admin', email: 'alice@corp.local', role: 'Administrator', department: 'IT Infrastructure', active: true },
      { id: 'u-admin2', name: 'Bob Admin', email: 'bob@corp.local', role: 'Administrator', department: 'IT Security', active: true },
      { id: 'u-op', name: 'Oscar Ops', email: 'oscar@corp.local', role: 'Operator', department: 'IT Operations', active: true },
    ];
    db.updates = [
      {
        id: 'upd-1',
        externalId: 'CVE-2026-5000',
        title: 'Critical Prod Firmware',
        updateType: 'Firmware',
        vendor: 'Cisco',
        category: 'Firmware',
        bulletinId: 'CSC-1',
        cves: ['CVE-2026-5000'],
        severity: 'Critical',
        cvssScore: 9.8,
        knownExploited: true,
        affectedProducts: ['IOS XE'],
        targetVersion: '17.12.2',
        minRequiredVersion: null,
        intermediateReleases: [],
        releaseDate: '2026-12-01T00:00:00.000Z',
        downloadSizeMb: 200,
        source: 'Manual Import',
        supersededBy: null,
        prerequisites: [],
        rebootRequired: true,
        serviceDisruption: true,
        upgradePathNotes: '',
        supportStatus: 'Supported',
        eolDate: null,
      },
    ];
    const prodSwitch = makeAsset({
      id: 'sw-1',
      hostname: 'CORE-SW-01',
      assetType: 'Network Switch',
      environment: 'Production',
      criticality: 'Critical',
    });
    const reqInfo = determineApprovalRequirement(db, 'upd-1', [prodSwitch]);
    assert.equal(reqInfo.riskLevel, 'Critical Production');
    assert.equal(reqInfo.requiredApprovals, 2);

    const makeApproval = (requestedByUserId: string): ApprovalRequest => ({
      id: `apr-${Math.random().toString(36).slice(2, 7)}`,
      deploymentId: 'dep-1',
      updateId: 'upd-1',
      targetCount: 1,
      riskLevel: 'Critical Production',
      requiredApprovals: 2,
      status: 'Pending',
      requestedByUserId,
      requestedByName: 'Requester',
      requestedAt: new Date().toISOString(),
      proposedTargetsSummary: 'CORE-SW-01',
      maintenanceWindowSummary: 'Sunday 02:00-05:00',
      rollbackPlan: 'Revert bootvar',
      validationResults: 'Risk: Critical Production',
      decisions: [],
    });

    // With 2 active admins, Alice cannot self-approve her Critical Production request
    const apr1 = makeApproval('u-admin1');
    const selfAttempt = applyApprovalDecision(db, apr1, db.users[0], 'Approved', 'self');
    assert.equal(selfAttempt.ok, false);
    if (!selfAttempt.ok) assert.equal(selfAttempt.statusCode, 403);

    // Operator requests -> Bob approves (1/2) -> Bob cannot vote twice -> Alice approves (2/2)
    const apr2 = makeApproval('u-op');
    const firstVote = applyApprovalDecision(db, apr2, db.users[1], 'Approved', 'LGTM');
    assert.equal(firstVote.ok, true);
    assert.equal(apr2.status, 'Pending');

    const dupVote = applyApprovalDecision(db, apr2, db.users[1], 'Approved', 'Again');
    assert.equal(dupVote.ok, false);
    if (!dupVote.ok) assert.equal(dupVote.statusCode, 400);

    const secondVote = applyApprovalDecision(db, apr2, db.users[0], 'Approved', 'Second sign-off');
    assert.equal(secondVote.ok, true);
    assert.equal(apr2.status, 'Approved');

    // Single-admin tenant (< 2 active approvers) allows sole Administrator finalization without deadlock
    db.users = [db.users[0], db.users[2]];
    const apr3 = makeApproval('u-admin1');
    const soleAdminVote = applyApprovalDecision(db, apr3, db.users[0], 'Approved', 'Emergency single-admin');
    assert.equal(soleAdminVote.ok, true);
    assert.equal(apr3.status, 'Approved');
    if (soleAdminVote.ok) assert.equal(soleAdminVote.soleAdminSignoff, true);
  });

  it('blocks promotion gate on prior-ring failed/rolled-back targets and catches missing disk headroom & threshold auto-pause', async () => {
    const db = createLiveDatabase();
    const now = new Date().toISOString();
    const testAsset = makeAsset({
      id: 'a-test',
      hostname: 'TEST-WEB-01',
      ringId: 'ring-test',
      connectorHealth: 'Healthy',
      lastScanAt: now,
    });
    const pilotAssetDiskFull = makeAsset({
      id: 'a-pilot-disk',
      hostname: 'PILOT-DISK-FULL',
      ringId: 'ring-pilot',
      connectorHealth: 'Healthy',
      lastScanAt: now,
      hardware: {
        cpuModel: 'Xeon',
        cpuCores: 4,
        cpuThreads: 8,
        cpuSpeedMhz: 2600,
        architecture: 'x86_64',
        ramTotalMb: 8192,
        ramTotalGb: 8,
        disks: [
          { mount: '/', device: '/dev/sda1', filesystem: 'ext4', totalGb: 50, usedGb: 49.9, freeGb: 0.1, usedPercent: 99 },
        ],
        networkInterfaces: [],
        biosVendor: null,
        biosVersion: null,
        biosReleaseDate: null,
        boardManufacturer: null,
        boardProduct: null,
        systemUuid: null,
        osName: 'Ubuntu Linux',
        osVersion: '24.04',
        osBuild: null,
        kernelVersion: '6.8',
        uptimeHours: 24,
        platform: 'linux',
        virtualization: null,
        collectedAt: now,
        collectionSources: ['test'],
      },
    });
    const pilotAssetUnreachable = makeAsset({
      id: 'a-pilot-off',
      hostname: 'PILOT-OFFLINE',
      ringId: 'ring-pilot',
      connectorHealth: 'Unreachable',
      discoveryError: 'Connection timed out',
      lastScanAt: now,
    });
    const broadAsset = makeAsset({
      id: 'a-broad',
      hostname: 'BROAD-WEB-01',
      ringId: 'ring-broad',
      connectorHealth: 'Healthy',
      lastScanAt: now,
    });

    db.assets = [testAsset, pilotAssetDiskFull, pilotAssetUnreachable, broadAsset];
    db.updates = [
      {
        id: 'upd-pkg',
        externalId: 'CVE-2026-8888',
        title: 'curl security fix',
        updateType: 'Application Update',
        vendor: 'curl',
        category: 'Security',
        bulletinId: 'DSA-1',
        cves: ['CVE-2026-8888'],
        severity: 'Critical',
        cvssScore: 9.1,
        knownExploited: false,
        affectedProducts: ['curl'],
        targetVersion: '8.8.0',
        minRequiredVersion: null,
        intermediateReleases: [],
        releaseDate: now,
        downloadSizeMb: 40,
        source: 'Manual Import',
        supersededBy: null,
        prerequisites: [],
        rebootRequired: false,
        serviceDisruption: false,
        upgradePathNotes: '',
        supportStatus: 'Supported',
        eolDate: null,
      },
    ];
    db.assetUpdates = [
      {
        id: 'au-test',
        assetId: testAsset.id,
        updateId: 'upd-pkg',
        status: 'Verification pending',
        evidence: 'Post-install verify failed',
        detectedVersion: '8.5.0',
        targetVersion: '8.8.0',
        assessedAt: now,
        updatedAt: now,
        verifiedAt: null,
        exclusionId: null,
      },
      {
        id: 'au-broad',
        assetId: broadAsset.id,
        updateId: 'upd-pkg',
        status: 'Approved',
        evidence: 'Needs update',
        detectedVersion: '8.5.0',
        targetVersion: '8.8.0',
        assessedAt: now,
        updatedAt: now,
        verifiedAt: null,
        exclusionId: null,
      },
    ];

    // 1. evaluatePromotionGate blocks Test -> Broad when Test has 'Verification pending'
    const gate = evaluatePromotionGate(db, 'upd-pkg', 'ring-test', 'ring-broad');
    assert.equal(gate.blocked, true);
    assert.equal(gate.previousRingFailures.length, 1);
    assert.equal(gate.previousRingFailures[0].hostname, 'TEST-WEB-01');

    // 2. runDeploymentExecution enforces maintenance window, approval, disk pre-health, and threshold auto-pause
    const sundayMw: MaintenanceWindow = {
      id: 'mw-exec',
      name: 'Sunday UTC',
      assetGroup: 'MG-PILOT',
      recurrence: 'Weekly',
      dayOfWeek: 'Sunday',
      startTime: '02:00',
      endTime: '05:00',
      nextRunAt: '2026-12-20T03:00:00.000Z',
      timezone: 'UTC',
      blackoutDates: [],
      maxConcurrentJobs: 1, // Force sequential 1-per-wave to test wave pause
      preHealthChecks: ['Disk space check'],
      postHealthChecks: ['Verification scan'],
      failureThresholdPercent: 50,
      rebootCoordination: 'Staggered',
      sequencingStrategy: 'Rolling',
      active: true,
    };
    db.maintenanceWindows = [sundayMw];
    db.deployments = [
      {
        id: 'dep-exec',
        name: 'Pilot Wave',
        updateId: 'upd-pkg',
        ringId: 'ring-pilot',
        maintenanceWindowId: sundayMw.id,
        status: 'Queued',
        requestedByUserId: 'u-admin',
        requestedByName: 'Admin',
        outsideWindowOverride: false,
        overrideReason: null,
        requirePreBackup: false,
        adapterMode: 'Direct Network Probe',
        createdAt: now,
        startedAt: null,
        completedAt: null,
        failureCount: 0,
        successCount: 0,
        pausedReason: null,
        rollbackPlan: 'Revert curl',
        validationSummary: '2 targets',
      },
    ];
    db.approvals = [
      {
        id: 'apr-exec',
        deploymentId: 'dep-exec',
        updateId: 'upd-pkg',
        targetCount: 2,
        riskLevel: 'High-Risk',
        requiredApprovals: 1,
        status: 'Pending',
        requestedByUserId: 'u-op',
        requestedByName: 'Ops',
        requestedAt: now,
        proposedTargetsSummary: 'PILOT-DISK-FULL, PILOT-OFFLINE',
        maintenanceWindowSummary: 'Sunday 02:00-05:00 UTC',
        rollbackPlan: 'Revert curl',
        validationResults: 'Risk: High-Risk',
        decisions: [],
      },
    ];
    db.deploymentTargets = [
      {
        id: 'dt-1',
        deploymentId: 'dep-exec',
        assetId: pilotAssetDiskFull.id,
        status: 'Queued',
        progressPercent: 0,
        preBackupId: null,
        attempts: 0,
        lastError: null,
        verifiedByScanAt: null,
      },
      {
        id: 'dt-2',
        deploymentId: 'dep-exec',
        assetId: pilotAssetUnreachable.id,
        status: 'Queued',
        progressPercent: 0,
        preBackupId: null,
        attempts: 0,
        lastError: null,
        verifiedByScanAt: null,
      },
    ];

    const actor = { id: 'u-admin', name: 'Admin', role: 'Administrator' as const };

    // Unapproved deployment must fail
    await assert.rejects(
      runDeploymentExecution(db, 'dep-exec', actor, {
        referenceIsoDate: '2026-12-20T03:00:00.000Z',
        skipPersist: true,
      }),
      /Approval .* is Pending/
    );

    // Approve, then attempt outside maintenance window -> must fail
    db.approvals[0].status = 'Approved';
    await assert.rejects(
      runDeploymentExecution(db, 'dep-exec', actor, {
        referenceIsoDate: '2026-12-18T14:00:00.000Z', // Friday
        skipPersist: true,
      }),
      /blocked outside maintenance window/i
    );

    // Execute inside window -> disk-full host fails pre-health check (1/2 = 50% >= 50%), triggering auto-pause on wave 2!
    const execRes = await runDeploymentExecution(db, 'dep-exec', actor, {
      referenceIsoDate: '2026-12-20T03:00:00.000Z',
      skipPersist: true,
    });
    assert.equal(execRes.pausedDueToThreshold, true);
    assert.equal(execRes.deployment.status, 'Paused');
    assert.equal(db.deploymentTargets.find((t) => t.id === 'dt-1')!.status, 'Failed');
    assert.match(
      db.deploymentTargets.find((t) => t.id === 'dt-1')!.lastError || '',
      /Pre-health check failed.*volume "\/"/
    );
    assert.equal(db.deploymentTargets.find((t) => t.id === 'dt-2')!.status, 'Paused');
  });
});

describe('Network Designer & SaaS Control Plane Hardening', () => {
  it('probes SNMPv3 over UDP and respects explicit :port across NetworkProbeAdapter methods', async () => {
    const adapter = new NetworkProbeAdapter();
    const udpServer = dgram.createSocket('udp4');
    const tcpServer = net.createServer((sock) => sock.end());

    const udpPort = await new Promise<number>((resolve, reject) => {
      udpServer.once('error', reject);
      udpServer.on('message', (_msg, rinfo) => {
        // Minimal valid ASN.1 SEQUENCE SNMPv3 Report frame (starts with 0x30)
        const snmpReport = Buffer.from([0x30, 0x06, 0x02, 0x01, 0x03, 0x04, 0x01, 0x00]);
        udpServer.send(snmpReport, rinfo.port, rinfo.address);
      });
      udpServer.bind(0, '127.0.0.1', () => {
        resolve((udpServer.address() as net.AddressInfo).port);
      });
    });

    const tcpPort = await new Promise<number>((resolve, reject) => {
      tcpServer.once('error', reject);
      tcpServer.listen(0, '127.0.0.1', () => {
        resolve((tcpServer.address() as net.AddressInfo).port);
      });
    });

    try {
      const snmpAsset = makeAsset({
        id: 'sw-snmp',
        hostname: 'CORE-SW-SNMP',
        assetType: 'Network Switch',
        connectionMethod: 'SNMPv3',
        ipAddresses: [`127.0.0.1:${udpPort}`],
      });
      const dummyUpd: UpdateItem = {
        id: 'u-ios',
        externalId: 'IOS-17.12',
        title: 'IOS XE Upgrade',
        updateType: 'Firmware',
        vendor: 'Cisco',
        category: 'Firmware',
        bulletinId: 'CSC-99',
        cves: [],
        severity: 'Critical',
        cvssScore: 9.0,
        knownExploited: false,
        affectedProducts: ['IOS XE'],
        targetVersion: '17.12.2',
        minRequiredVersion: null,
        intermediateReleases: [],
        releaseDate: '2026-12-01T00:00:00.000Z',
        downloadSizeMb: 50,
        source: 'Manual Import',
        supersededBy: null,
        prerequisites: [],
        rebootRequired: true,
        serviceDisruption: true,
        upgradePathNotes: '',
        supportStatus: 'Supported',
        eolDate: null,
      };

      const disc = await adapter.discover(snmpAsset);
      assert.equal(disc.reachable, true);

      const backup = await adapter.captureBackup(snmpAsset, 'Admin');
      assert.equal(backup.success, false);
      assert.match(backup.error || '', new RegExp(`UDP/${udpPort} reachable`));

      const verify = await adapter.verify(snmpAsset, dummyUpd);
      assert.match(verify.evidence, new RegExp(`UDP/${udpPort} responded`));

      const sshAsset = makeAsset({
        id: 'srv-ssh',
        hostname: 'APP-SSH',
        assetType: 'Linux Server',
        connectionMethod: 'SSH',
        ipAddresses: [`127.0.0.1:${tcpPort}`],
      });
      const tcpVerify = await adapter.verify(sshAsset, dummyUpd);
      assert.match(tcpVerify.evidence, new RegExp(`TCP/${tcpPort} responded`));
    } finally {
      await new Promise<void>((resolve) => udpServer.close(() => resolve()));
      await new Promise<void>((resolve) => tcpServer.close(() => resolve()));
    }
  });

  it('classifies routers/firewalls/switches accurately and deduplicates AD+LAN hosts by FQDN/rDNS', () => {
    assert.equal(inferAssetType('Cisco ISR 4331 Router', [22, 161]), 'Router');
    assert.equal(inferAssetType('Cisco ASA 5516 Firewall', [443]), 'Firewall');
    assert.equal(inferAssetType('Cisco Catalyst 9300', [22, 161]), 'Network Switch');
    assert.equal(inferAssetType('UniFi U6 Pro Access Point', [22]), 'Wireless AP');
    assert.equal(inferAssetType('Synology DiskStation NAS', [445]), 'Storage Array');
    assert.equal(inferAssetType('APC Smart-UPS 3000', [161]), 'UPS');
    assert.notEqual(inferAssetType('Network / SNMP / Printer Device', [9100]), 'Network Switch');

    const adEntriesByIp = new Map<string, DomainDiscoveredHost[]>();
    const adEntriesByName = new Map<string, DomainDiscoveredHost[]>();
    const adHost: DomainDiscoveredHost = {
      id: 'disc-ad-1',
      hostname: 'APP-01.corp.local',
      fqdn: 'APP-01.corp.local',
      ip: null, // DNS lookup failed during AD pass
      osHint: 'Windows Server 2022',
      osVersion: '10.0',
      suggestedAssetType: 'Windows Server',
      ouGroup: 'Servers',
      distinguishedName: 'CN=APP-01,OU=Servers,DC=corp,DC=local',
      domain: 'corp.local',
      lastLogon: '2026-12-19',
      openPorts: [],
      reachable: false,
      source: 'AD Directory',
      alreadyInInventory: false,
      existingAssetId: null,
    };
    indexAdDiscoveredEntry(adEntriesByIp, adEntriesByName, adHost);

    const matchedByRdns = findMatchingAdEntries(
      adEntriesByIp,
      adEntriesByName,
      '10.20.0.15',
      'app-01.corp.local'
    );
    assert.equal(matchedByRdns.length, 1);
    assert.equal(matchedByRdns[0].id, 'disc-ad-1');

    const matchedByShortName = findMatchingAdEntries(adEntriesByIp, adEntriesByName, '10.20.0.15', 'APP-01');
    assert.equal(matchedByShortName.length, 1);
  });

  it('aggregates partially completed, paused, and connector-named audits in applyConnectorJobResult', () => {
    const db = createLiveDatabase();
    const now = new Date().toISOString();
    db.connectors = [
      {
        id: 'conn-branch',
        name: 'Branch Office Connector',
        site: 'Branch',
        hostname: 'conn-br-01',
        version: '1.2.0',
        status: 'Online',
        authMode: 'Token',
        tokenExpiresAt: now,
        lastHeartbeatAt: now,
        capabilities: ['SSH'],
        managedAssetCount: 2,
      },
    ];
    const a1 = makeAsset({ id: 'a-1', hostname: 'HOST-1' });
    const a2 = makeAsset({ id: 'a-2', hostname: 'HOST-2' });
    db.assets = [a1, a2];
    db.deployments = [
      {
        id: 'dep-conn',
        name: 'Branch Wave',
        updateId: 'u-1',
        ringId: 'ring-pilot',
        maintenanceWindowId: null,
        status: 'Running',
        requestedByUserId: 'u-1',
        requestedByName: 'Admin',
        outsideWindowOverride: false,
        overrideReason: null,
        requirePreBackup: false,
        adapterMode: 'On-Premises Connector',
        createdAt: now,
        startedAt: now,
        completedAt: null,
        failureCount: 0,
        successCount: 0,
        pausedReason: null,
        rollbackPlan: 'Revert',
        validationSummary: '2 targets',
      },
    ];
    db.deploymentTargets = [
      {
        id: 'dt-c1',
        deploymentId: 'dep-conn',
        assetId: 'a-1',
        status: 'Queued',
        progressPercent: 0,
        preBackupId: null,
        attempts: 1,
        lastError: null,
        verifiedByScanAt: null,
      },
      {
        id: 'dt-c2',
        deploymentId: 'dep-conn',
        assetId: 'a-2',
        status: 'Skipped',
        progressPercent: 0,
        preBackupId: null,
        attempts: 0,
        lastError: 'Excluded',
        verifiedByScanAt: null,
      },
    ];
    const job = {
      id: 'job-1',
      deploymentId: 'dep-conn',
      connectorId: 'conn-branch',
      jobType: 'Deployment' as const,
      state: 'Running' as const,
      targetAssetIds: ['a-1'],
      idempotencyKey: 'idem-1',
      attempts: 1,
      maxRetries: 3,
      timeoutSeconds: 300,
      createdAt: now,
      updatedAt: now,
    };
    db.jobs = [job];

    applyConnectorJobResult(db, job, 'Completed', 'Patched HOST-1');
    assert.equal(db.deployments[0].status, 'Partially Completed');
    assert.match(db.deployments[0].pausedReason || '', /1 skipped target/);
    assert.equal(db.auditLog[0].actorName, 'Branch Office Connector');

    db.deploymentTargets[1].status = 'Paused';
    applyConnectorJobResult(db, job, 'Completed', 'Wave held on HOST-2');
    assert.equal(db.deployments[0].status, 'Paused');
    assert.equal(db.deployments[0].completedAt, null);
  });

  it('rejects private, loopback, metadata, and non-HTTPS OIDC issuer URLs', async () => {
    for (const unsafe of [
      'http://login.example.com',
      'https://localhost/auth',
      'https://127.0.0.1/auth',
      'https://169.254.169.254/latest',
      'https://10.0.0.5/oidc',
      'https://idp.internal/realms/main',
    ]) {
      await assert.rejects(validateSafeHttpsUrl(unsafe, 'OIDC Issuer URL'));
    }
  });

  it('prevents remote/direct-probe assets from being hijacked by LocalHostAdapter and supports multi-IP fallback', async () => {
    const remoteConnHost = makeAsset({
      id: 'rem-conn',
      hostname: 'BRANCH-DC-01',
      ipAddresses: ['127.0.0.1'],
      connectionMethod: 'AD / WinRM',
      connectorId: 'conn-branch',
    });
    assert.equal(isLocalHostAsset(remoteConnHost), false);

    const directProbeLoopback = makeAsset({
      id: 'direct-ssh',
      hostname: 'LOOPBACK-SSH',
      ipAddresses: ['127.0.0.1'],
      connectionMethod: 'SSH',
      connectorId: 'direct-probe',
    });
    assert.equal(isLocalHostAsset(directProbeLoopback), false);

    const realLocal = makeAsset({
      id: 'real-local',
      hostname: os.hostname(),
      ipAddresses: ['127.0.0.1'],
      connectionMethod: 'Local Host Agent',
      connectorId: 'local-host',
    });
    assert.equal(isLocalHostAsset(realLocal), true);

    const tcpServer = net.createServer((s) => s.end());
    await new Promise<void>((resolve) => tcpServer.listen(0, '127.0.0.1', () => resolve()));
    const tcpPort = (tcpServer.address() as net.AddressInfo).port;
    try {
      const adapter = new NetworkProbeAdapter();
      const multiIpAsset = makeAsset({
        id: 'multi-ip',
        hostname: 'MULTI-IP-HOST',
        ipAddresses: ['127.0.0.1:1', `127.0.0.1:${tcpPort}`],
        connectionMethod: 'SSH',
        connectorId: 'direct-probe',
      });
      const res = await adapter.discover(multiIpAsset);
      assert.equal(res.reachable, true);
    } finally {
      await new Promise<void>((resolve) => tcpServer.close(() => resolve()));
    }
  });

  it('updates asset health and clears discoveryError when a connector Discovery job completes', () => {
    const now = new Date().toISOString();
    const asset = makeAsset({
      id: 'a-disc-1',
      hostname: 'BRANCH-SW-01',
      connectorId: 'conn-branch',
      connectorHealth: 'Stale',
      discoveryError: 'Pending connector Discovery job',
      lastScanAt: null,
    });
    const db = createLiveDatabase();
    db.assets = [asset];
    db.connectors = [
      {
        id: 'conn-branch',
        name: 'Branch Office Connector',
        site: 'Branch',
        hostname: 'conn-br-01',
        version: '4.1.0',
        status: 'Online',
        authMode: 'Token',
        tokenExpiresAt: now,
        lastHeartbeatAt: now,
        managedAssetCount: 1,
        capabilities: ['Discovery'],
      },
    ];
    const discJob = {
      id: 'job-disc-1',
      deploymentId: null,
      connectorId: 'conn-branch',
      jobType: 'Discovery' as const,
      state: 'Queued' as const,
      targetAssetIds: ['a-disc-1'],
      idempotencyKey: 'idem-disc-1',
      attempts: 1,
      maxRetries: 2,
      timeoutSeconds: 300,
      createdAt: now,
      updatedAt: now,
    };
    db.jobs = [discJob];

    applyConnectorJobResult(db, discJob, 'Completed', 'SNMPv3 UDP/161 reachable inside Branch LAN');
    assert.equal(asset.connectorHealth, 'Healthy');
    assert.equal(asset.discoveryError, null);
    assert.ok(asset.lastScanAt);
    assert.equal(db.auditLog[0].action, 'CONNECTOR_DISCOVERY_COMPLETED');
    assert.equal(db.auditLog[0].actorName, 'Branch Office Connector');
  });
});

describe('Software Uninstalling Module (shared/uninstall.ts & server/engine.ts)', () => {
  it('blocks protected OS packages, shell injection characters, and aggregates fleet software cleanly', () => {
    assert.equal(isSafeUninstallPackageName('telnet'), true);
    assert.equal(isSafeUninstallPackageName('7-Zip (x64)'), true);
    assert.equal(isSafeUninstallPackageName('telnet; rm -rf /'), false);
    assert.equal(isSafeUninstallPackageName('-rf'), false);
    assert.ok(getProtectedPackageReason('systemd'));
    assert.ok(getProtectedPackageReason('linux-image-6.8.0-generic'));
    assert.ok(getProtectedPackageReason('openssh-server'));
    assert.equal(getProtectedPackageReason('telnet'), null);

    const a1 = makeAsset({ id: 'a-u1', hostname: 'WKS-01', assetType: 'Windows Desktop', osOrFirmwareVersion: 'Windows 11' });
    const a2 = makeAsset({ id: 'a-u2', hostname: 'LNX-01', assetType: 'Linux Server', osOrFirmwareVersion: 'Rocky Linux 9' });
    assert.match(getUninstallCommandPreview(a1, '7-Zip', 'Registry'), /Uninstall-Package/);
    assert.match(getUninstallCommandPreview(a2, 'telnet', 'Package Manager'), /^rpm -e -- telnet$/);

    const fleet = aggregateFleetSoftware(
      [a1, a2],
      [
        {
          id: 'sw-1',
          assetId: 'a-u1',
          name: 'telnet',
          vendor: 'Distro',
          version: '0.17',
          installDate: '2026-12-01',
          source: 'dpkg',
          sourceCategory: 'Package Manager',
        },
        {
          id: 'sw-2',
          assetId: 'a-u2',
          name: 'telnet',
          vendor: 'Distro',
          version: '0.17-85',
          installDate: '2026-12-01',
          source: 'rpm',
          sourceCategory: 'Package Manager',
        },
        {
          id: 'sw-3',
          assetId: 'a-u2',
          name: 'systemd',
          vendor: 'Red Hat',
          version: '252',
          installDate: '2026-12-01',
          source: 'rpm',
          sourceCategory: 'Package Manager',
        },
      ]
    );
    assert.equal(fleet.length, 2);
    assert.equal(fleet[0].name, 'telnet');
    assert.equal(fleet[0].hostCount, 2);
    assert.equal(fleet[0].protectedReason, null);
    assert.ok(fleet[1].protectedReason);
  });

  it('enforces protected package rejection, dual-approver segregation, connector Uninstall completion, and cancellation', async () => {
    const db = createLiveDatabase();
    const now = new Date().toISOString();
    const admin1 = { id: 'adm-1', name: 'Alice Admin', email: 'a@corp.local', role: 'Administrator' as const, department: 'IT', active: true };
    const admin2 = { id: 'adm-2', name: 'Bob Admin', email: 'b@corp.local', role: 'Administrator' as const, department: 'SecOps', active: true };
    db.users = [admin1, admin2];
    db.connectors = [
      {
        id: 'conn-hq',
        name: 'HQ Connector',
        site: 'HQ',
        hostname: 'conn-hq-01',
        version: '4.1.0',
        status: 'Online',
        authMode: 'Token',
        tokenExpiresAt: now,
        lastHeartbeatAt: now,
        managedAssetCount: 1,
        capabilities: ['Uninstall'],
      },
    ];
    const prodSrv = makeAsset({
      id: 'srv-prod-1',
      hostname: 'PROD-WEB-01',
      assetType: 'Linux Server',
      environment: 'Production',
      criticality: 'Critical',
      connectorId: 'conn-hq',
      connectionMethod: 'SSH',
    });
    db.assets = [prodSrv];
    db.installedSoftware = [
      {
        id: 'sw-rem-1',
        assetId: 'srv-prod-1',
        name: 'telnet',
        vendor: 'Debian',
        version: '0.17-44',
        installDate: now,
        source: 'dpkg-query',
        sourceCategory: 'Package Manager',
      },
    ];

    assert.throws(
      () =>
        createUninstallJob(
          db,
          { packageName: 'systemd', targetAssetIds: ['srv-prod-1'], reason: 'test' },
          admin1
        ),
      /protected/i
    );

    const job = createUninstallJob(
      db,
      { packageName: 'telnet', targetAssetIds: ['srv-prod-1'], reason: 'Disable insecure telnet' },
      admin1
    );
    assert.equal(job.status, 'Pending Approval');
    assert.equal(job.requiredApprovals, 2);

    // Dual-approver segregation prevents requester from self-approving when 2+ admins exist
    assert.throws(() => approveUninstallJob(db, job.id, admin1), /Segregation of duties/);
    approveUninstallJob(db, job.id, admin2);
    assert.equal(job.status, 'Pending Approval');
    assert.equal(job.approvedByUserIds.length, 1);

    // Requester can provide the second distinct sign-off after admin2 approved
    approveUninstallJob(db, job.id, admin1);
    assert.equal(job.status, 'Queued');

    const executed = await executeUninstallJob(db, job.id, admin1);
    assert.equal(executed.status, 'Running');
    const connJob = db.jobs.find((j) => j.jobType === 'Uninstall');
    assert.ok(connJob);
    assert.equal(connJob.uninstallPayload?.packageName, 'telnet');

    applyConnectorJobResult(db, connJob, 'Completed', 'Removed telnet and verified absent');
    assert.equal(executed.status, 'Completed');
    assert.equal(executed.successCount, 1);
    assert.equal(executed.targets[0].verifiedRemoved, true);
    assert.equal(db.installedSoftware.length, 0);

    // Cancellation flow on a non-production asset
    const labBox = makeAsset({
      id: 'lab-1',
      hostname: 'LAB-01',
      environment: 'Lab',
      criticality: 'Low',
      connectorId: 'conn-hq',
    });
    db.assets.push(labBox);
    const job2 = createUninstallJob(
      db,
      { packageName: 'netcat', targetAssetIds: ['lab-1'], reason: 'Cleanup lab' },
      admin1
    );
    assert.equal(job2.status, 'Queued');
    const cancelled = cancelUninstallJob(db, job2.id, admin2);
    assert.equal(cancelled.status, 'Cancelled');
    assert.equal(cancelled.targets[0].status, 'Skipped');
  });

  it('aggregates installed patches, Windows KB hotfixes, Linux distro patches, and rollback deployments', () => {
    assert.equal(extractKbId('Security Update for Microsoft Windows (KB5046617)'), 'KB5046617');
    assert.equal(extractKbId('regular-app 1.2.3'), null);
    assert.ok(getProtectedPackageReason('base-files'));

    const winHost = makeAsset({
      id: 'win-patch-1',
      hostname: 'WIN-APP-01',
      assetType: 'Windows Server',
      osOrFirmwareVersion: 'Windows Server 2022',
    });
    const debHost = makeAsset({
      id: 'deb-patch-1',
      hostname: 'DEB-WEB-01',
      assetType: 'Linux Server',
      osOrFirmwareVersion: 'Debian 12 (bookworm)',
    });

    assert.equal(
      getUninstallCommandPreview(winHost, 'KB5046617', 'On-Device'),
      'PowerShell/WinRM: wusa.exe /uninstall /kb:5046617 /quiet /norestart'
    );

    assert.equal(
      isInstalledPatchRecord({
        name: 'Security Update for Microsoft Windows (KB5046617)',
        version: 'KB5046617',
        source: 'Win32_QuickFixEngineering',
        sourceCategory: 'On-Device',
      }),
      true
    );
    assert.equal(
      isInstalledPatchRecord({
        name: 'curl',
        version: '7.88.1-10+deb12u8',
        source: 'dpkg-query',
        sourceCategory: 'Package Manager',
      }),
      true
    );
    assert.equal(
      isInstalledPatchRecord({
        name: 'htop',
        version: '3.2.2-2',
        source: 'dpkg-query',
        sourceCategory: 'Package Manager',
      }),
      false
    );

    const kbUpdate: UpdateItem = {
      id: 'upd-kb-1',
      externalId: 'KB5046617',
      title: '2026-11 Cumulative Update for Windows Server 2022',
      vendor: 'Microsoft',
      updateType: 'OS Patch',
      category: 'Security Update',
      bulletinId: 'KB5046617',
      severity: 'Critical',
      cvssScore: 9.8,
      cves: ['CVE-2026-1100'],
      releaseDate: '2026-11-12',
      affectedProducts: ['Windows Server 2022'],
      targetVersion: '10.0.20348.2849',
      minRequiredVersion: null,
      intermediateReleases: [],
      downloadSizeMb: 420,
      rebootRequired: true,
      serviceDisruption: true,
      upgradePathNotes: '',
      supportStatus: 'Supported',
      eolDate: null,
      supersededBy: null,
      prerequisites: [],
      knownExploited: false,
      knownRansomwareCampaign: false,
      source: 'Microsoft MSRC Live',
    };

    const appUpdate: UpdateItem = {
      id: 'upd-app-1',
      externalId: 'DSA-5800-1',
      title: 'curl security update',
      vendor: 'Debian',
      updateType: 'Application Update',
      category: 'Security Update',
      bulletinId: 'DSA-5800-1',
      severity: 'Important',
      cvssScore: 7.5,
      cves: ['CVE-2026-2200'],
      releaseDate: '2026-11-14',
      affectedProducts: ['curl'],
      targetVersion: '7.88.1-10+deb12u8',
      minRequiredVersion: null,
      intermediateReleases: [],
      downloadSizeMb: 1.5,
      rebootRequired: false,
      serviceDisruption: false,
      upgradePathNotes: '',
      supportStatus: 'Supported',
      eolDate: null,
      supersededBy: null,
      prerequisites: [],
      knownExploited: false,
      knownRansomwareCampaign: false,
      source: 'OS Package Repo',
    };

    const now = new Date().toISOString();
    const groups = aggregateInstalledPatchesAndUpdates({
      assets: [winHost, debHost],
      installedSoftware: [
        {
          id: 'sw-kb',
          assetId: 'win-patch-1',
          name: 'Security Update for Microsoft Windows (KB5046617)',
          vendor: 'Microsoft Corporation',
          version: 'KB5046617',
          installDate: '2026-11-13',
          source: 'Win32_QuickFixEngineering',
          sourceCategory: 'On-Device',
        },
        {
          id: 'sw-curl',
          assetId: 'deb-patch-1',
          name: 'curl',
          vendor: 'Debian',
          version: '7.88.1-10+deb12u8',
          installDate: '2026-11-15',
          source: 'dpkg-query',
          sourceCategory: 'Package Manager',
        },
        {
          id: 'sw-base',
          assetId: 'deb-patch-1',
          name: 'base-files',
          vendor: 'Debian',
          version: '12.4+deb12u15',
          installDate: '2026-11-15',
          source: 'dpkg-query',
          sourceCategory: 'Package Manager',
        },
        {
          id: 'sw-htop',
          assetId: 'deb-patch-1',
          name: 'htop',
          vendor: 'Debian',
          version: '3.2.2-2',
          installDate: '2026-11-15',
          source: 'dpkg-query',
          sourceCategory: 'Package Manager',
        },
      ],
      updates: [kbUpdate, appUpdate],
      assetUpdates: [
        {
          id: 'au-kb',
          assetId: 'win-patch-1',
          updateId: 'upd-kb-1',
          status: 'Compliant',
          evidence: 'KB5046617 installed',
          detectedVersion: 'KB5046617',
          targetVersion: '10.0.20348.2849',
          assessedAt: now,
          updatedAt: now,
          verifiedAt: now,
          exclusionId: null,
        },
        {
          id: 'au-curl',
          assetId: 'deb-patch-1',
          updateId: 'upd-app-1',
          status: 'Compliant',
          evidence: 'curl 7.88.1-10+deb12u8 installed',
          detectedVersion: '7.88.1-10+deb12u8',
          targetVersion: '7.88.1-10+deb12u8',
          assessedAt: now,
          updatedAt: now,
          verifiedAt: now,
          exclusionId: null,
        },
      ],
      deployments: [
        {
          id: 'dep-curl-1',
          name: 'Deploy curl patch',
          updateId: 'upd-app-1',
          ringId: 'ring-1',
          maintenanceWindowId: null,
          outsideWindowOverride: false,
          overrideReason: '',
          requirePreBackup: false,
          adapterMode: 'Local Host Agent',
          requestedByUserId: 'adm-1',
          requestedByName: 'Alice Admin',
          createdAt: now,
          startedAt: now,
          completedAt: now,
          status: 'Completed',
          rollbackPlan: 'apt-get install curl=previous',
          validationSummary: 'Pre-checks passed',
          failureCount: 0,
          successCount: 1,
          pausedReason: null,
        },
      ],
      deploymentTargets: [
        {
          id: 'dt-curl-1',
          deploymentId: 'dep-curl-1',
          assetId: 'deb-patch-1',
          status: 'Succeeded',
          progressPercent: 100,
          preBackupId: null,
          attempts: 1,
          lastError: null,
          verifiedByScanAt: now,
        },
      ],
    });

    assert.equal(groups.length, 3);
    const kbGroup = groups.find((g) => g.kbId === 'KB5046617');
    assert.ok(kbGroup);
    assert.equal(kbGroup.uninstallPackageName, 'KB5046617');
    assert.equal(kbGroup.kind, 'Windows Hotfix (KB)');
    assert.equal(kbGroup.relatedUpdate?.id, 'upd-kb-1');
    assert.deepEqual(kbGroup.cves, ['CVE-2026-1100']);
    assert.equal(kbGroup.protectedReason, null);
    assert.ok(kbGroup.statuses.includes('Compliant'));

    const curlGroup = groups.find((g) => g.uninstallPackageName === 'curl');
    assert.ok(curlGroup);
    assert.equal(curlGroup.rollbackDeploymentId, 'dep-curl-1');
    assert.equal(curlGroup.relatedUpdate?.id, 'upd-app-1');
    assert.equal(curlGroup.protectedReason, null);

    const baseGroup = groups.find((g) => g.uninstallPackageName === 'base-files');
    assert.ok(baseGroup);
    assert.ok(baseGroup.protectedReason);
    assert.equal(groups.some((g) => g.uninstallPackageName === 'htop'), false);
  });

  it('matches KB hotfix inventory records on uninstall, reverts AssetUpdate status to Pending, and rejects protected/unsafe OS commands', async () => {
    const db = createLiveDatabase();
    const now = new Date().toISOString();
    const admin1 = {
      id: 'adm-kb-1',
      name: 'Alice Admin',
      email: 'alice-kb@corp.local',
      role: 'Administrator' as const,
      department: 'IT',
      active: true,
    };
    db.users = [admin1];
    db.connectors = [
      {
        id: 'conn-kb',
        name: 'KB Connector',
        site: 'HQ',
        hostname: 'conn-kb-01',
        version: '4.1.0',
        status: 'Online',
        authMode: 'Token',
        tokenExpiresAt: now,
        lastHeartbeatAt: now,
        managedAssetCount: 1,
        capabilities: ['Uninstall'],
      },
    ];
    const winHost = makeAsset({
      id: 'win-kb-1',
      hostname: 'WIN-KB-01',
      assetType: 'Windows Server',
      osOrFirmwareVersion: 'Windows Server 2022',
      environment: 'Lab',
      criticality: 'Low',
      connectorId: 'conn-kb',
      connectionMethod: 'AD / WinRM',
    });
    db.assets = [winHost];
    db.installedSoftware = [
      {
        id: 'sw-kb-5046617',
        assetId: 'win-kb-1',
        name: 'Security Update for Microsoft Windows (KB5046617)',
        vendor: 'Microsoft Corporation',
        version: 'KB5046617',
        installDate: now,
        source: 'Win32_QuickFixEngineering',
        sourceCategory: 'On-Device',
      },
    ];
    db.updates = [
      {
        id: 'upd-kb-5046617',
        externalId: 'KB5046617',
        title: '2026-11 Cumulative Update for Windows Server 2022',
        vendor: 'Microsoft',
        updateType: 'OS Patch',
        category: 'Security Update',
        bulletinId: 'KB5046617',
        severity: 'Critical',
        cvssScore: 9.8,
        cves: ['CVE-2026-1100'],
        releaseDate: '2026-11-12',
        affectedProducts: ['Windows Server 2022'],
        targetVersion: '10.0.20348.2849',
        minRequiredVersion: null,
        intermediateReleases: [],
        downloadSizeMb: 420,
        rebootRequired: true,
        serviceDisruption: true,
        upgradePathNotes: '',
        supportStatus: 'Supported',
        eolDate: null,
        supersededBy: null,
        prerequisites: [],
        knownExploited: false,
        knownRansomwareCampaign: false,
        source: 'Microsoft MSRC Live',
      },
    ];
    db.assetUpdates = [
      {
        id: 'au-kb-5046617',
        assetId: 'win-kb-1',
        updateId: 'upd-kb-5046617',
        status: 'Compliant',
        evidence: 'KB5046617 installed',
        detectedVersion: 'KB5046617',
        targetVersion: '10.0.20348.2849',
        assessedAt: now,
        updatedAt: now,
        verifiedAt: now,
        exclusionId: null,
      },
    ];

    assert.equal(doesSoftwareMatchPackage(db.installedSoftware[0], 'KB5046617'), true);
    assert.equal(doesSoftwareMatchPackage(db.installedSoftware[0], 'KB9999999'), false);

    const job = createUninstallJob(
      db,
      {
        packageName: 'KB5046617',
        targetAssetIds: ['win-kb-1'],
        sourceCategory: 'On-Device',
        reason: 'Remove faulty hotfix',
      },
      admin1
    );
    assert.equal(job.status, 'Queued');
    const executed = await executeUninstallJob(db, job.id, admin1);
    assert.equal(executed.status, 'Running');

    const connJob = db.jobs.find((j) => j.jobType === 'Uninstall' && j.connectorId === 'conn-kb');
    assert.ok(connJob);
    applyConnectorJobResult(db, connJob, 'Completed', 'Uninstalled KB5046617 via wusa.exe');

    assert.equal(db.installedSoftware.length, 0);
    assert.equal(db.assetUpdates[0].status, 'Pending');
    assert.equal(db.assetUpdates[0].verifiedAt, null);
    assert.match(db.assetUpdates[0].evidence, /was uninstalled/i);

    // Also verify local OS executor guards reject unsafe/protected targets cleanly before spawning OS commands
    const unsafeRes = await executeLocalOsUninstall('HOST-1', 'curl; rm -rf /', 'Package Manager');
    assert.equal(unsafeRes.success, false);
    assert.match(unsafeRes.error || '', /safety validation/i);

    const protectedRes = await executeLocalOsUninstall('HOST-1', 'systemd', 'Package Manager');
    assert.equal(protectedRes.success, false);
    assert.match(protectedRes.error || '', /protected|core os/i);

    const runtimeProtectedRes = await executeLocalOsUninstall('HOST-1', 'Node.js Runtime (Host Process)', 'Runtime');
    assert.equal(runtimeProtectedRes.success, false);
    assert.match(runtimeProtectedRes.error || '', /protected|core os/i);

    const onDeviceRes = await executeLocalOsUninstall('HOST-1', 'yarn-v1.22.22', 'On-Device');
    assert.equal(onDeviceRes.success, false);
    assert.match(onDeviceRes.error || '', /On-Device\/Runtime/i);

    // Direct markUninstalledUpdatesPending helper check for product match
    db.updates.push({
      ...db.updates[0],
      id: 'upd-curl',
      externalId: 'DSA-5999',
      bulletinId: 'DSA-5999',
      affectedProducts: ['curl'],
    });
    db.assetUpdates.push({
      id: 'au-curl-revert',
      assetId: 'win-kb-1',
      updateId: 'upd-curl',
      status: 'Reboot required',
      evidence: 'curl upgraded',
      detectedVersion: '8.0.0',
      targetVersion: '8.0.0',
      assessedAt: now,
      updatedAt: now,
      verifiedAt: now,
      exclusionId: null,
    });
    const reverted = markUninstalledUpdatesPending(db, 'win-kb-1', 'curl', now);
    assert.equal(reverted, 1);
    assert.equal(db.assetUpdates[1].status, 'Pending');
  });
});

describe('Enterprise Credential Manager protocols & helpers (shared/credentials.ts)', () => {
  it('exposes streamlined 8-protocol catalog across 4 infrastructure categories', () => {
    assert.equal(CREDENTIAL_PROTOCOL_CATALOG.length, 8);
    const categories = new Set(CREDENTIAL_PROTOCOL_CATALOG.map((p) => p.category));
    assert.deepEqual(
      Array.from(categories).sort(),
      [
        'API & Cloud',
        'Linux / Unix',
        'Network / SNMP',
        'Windows / AD',
      ].sort()
    );
    const domainCredDef = getProtocolDefinition('Domain User / Password');
    assert.equal(domainCredDef.category, 'Windows / AD');
    assert.equal(domainCredDef.authType, 'Password');
    assert.equal(domainCredDef.defaultPort, 445);
    assert.equal(domainCredDef.supportsDomain, true);
    assert.equal(getProtocolDefinition('SSH Ed25519').defaultPort, 22);
    assert.equal(getProtocolDefinition('WinRM / Kerberos').tlsPort, 5986);
    assert.equal(getProtocolDefinition('SNMPv3').transport, 'UDP');
    assert.equal(getProtocolDefinition('Vendor API Token').defaultPort, 443);
  });

  it('validates structured protocol secrets, SNMPv3 security levels, API tokens, and legacy strings', () => {
    assert.equal(hasRequiredSecretsForProtocol('Domain User / Password', {}).ok, false);
    assert.equal(
      hasRequiredSecretsForProtocol('Domain User / Password', { password: 'DomainPass#123' }).ok,
      true
    );

    const sshMissing = hasRequiredSecretsForProtocol('SSH Ed25519', { passphrase: 'p' });
    assert.equal(sshMissing.ok, false);
    assert.match(sshMissing.missingLabels[0], /Ed25519 Private Key/);

    const sshOk = hasRequiredSecretsForProtocol('SSH Ed25519', {
      privateKeyPem: '-----BEGIN OPENSSH PRIVATE KEY-----\nTEST\n-----END OPENSSH PRIVATE KEY-----',
      escalationPassword: 'sudo-secret',
    });
    assert.equal(sshOk.ok, true);

    const authPrivMissing = hasRequiredSecretsForProtocol(
      'SNMPv3',
      { authPassphrase: 'auth-passphrase-1' },
      sanitizeSnmpV3Config({ securityLevel: 'authPriv', authProtocol: 'SHA-256', privProtocol: 'AES-128' })
    );
    assert.equal(authPrivMissing.ok, false);
    assert.match(authPrivMissing.missingLabels.join(' '), /Privacy Encryption Key/);

    const authNoPrivOk = hasRequiredSecretsForProtocol(
      'SNMPv3',
      { authPassphrase: 'auth-passphrase-1' },
      sanitizeSnmpV3Config({ securityLevel: 'authNoPriv', authProtocol: 'SHA-256' })
    );
    assert.equal(authNoPrivOk.ok, true);

    const apiMissingToken = hasRequiredSecretsForProtocol('Vendor API Token', {});
    assert.equal(apiMissingToken.ok, false);

    // Backward-compatible legacy secret mapping
    const legacyMapped = buildVaultedSecretPayload({
      protocol: 'Vendor API Token',
      secretMaterial: 'tok_live_12345',
    });
    assert.equal(legacyMapped.apiToken, 'tok_live_12345');
    assert.equal(hasRequiredSecretsForProtocol('Vendor API Token', 'legacy-raw-secret').ok, true);

    assert.equal(sanitizePrivilegeEscalation('sudo'), 'sudo');
    assert.equal(sanitizePrivilegeEscalation('rm -rf'), 'None');
  });

  it('computes rotation health accurately and matches compatible fleet assets', () => {
    const baseNow = Date.parse('2026-06-15T12:00:00.000Z');
    const rotatedCurrent = new Date(baseNow - 20 * 86_400_000).toISOString();
    const rotatedDueSoon = new Date(baseNow - 80 * 86_400_000).toISOString();
    const rotatedOverdue = new Date(baseNow - 100 * 86_400_000).toISOString();

    assert.equal(
      computeCredentialRotationHealth({ rotatedAt: rotatedCurrent, rotationIntervalDays: 90, secretPresent: true }, baseNow).status,
      'Current'
    );
    assert.equal(
      computeCredentialRotationHealth({ rotatedAt: rotatedDueSoon, rotationIntervalDays: 90, secretPresent: true }, baseNow).status,
      'Due Soon'
    );
    assert.equal(
      computeCredentialRotationHealth({ rotatedAt: rotatedOverdue, rotationIntervalDays: 90, secretPresent: true }, baseNow).status,
      'Overdue'
    );
    assert.equal(
      computeCredentialRotationHealth({ rotatedAt: rotatedOverdue, rotationIntervalDays: 0, secretPresent: true }, baseNow).status,
      'Manual'
    );
    assert.equal(
      computeCredentialRotationHealth({ rotatedAt: rotatedCurrent, rotationIntervalDays: 90, secretPresent: false }, baseNow).status,
      'Missing Secret'
    );

    const linuxProd = makeAsset({
      id: 'lin-prod',
      hostname: 'APP-01',
      assetType: 'Linux Server',
      connectionMethod: 'SSH',
      site: 'DC-East',
      environment: 'Production',
    });
    const linuxCorp = makeAsset({
      id: 'lin-corp',
      hostname: 'LAB-01',
      assetType: 'Linux Server',
      connectionMethod: 'SSH',
      site: 'HQ',
      environment: 'Corporate',
    });
    const winProd = makeAsset({
      id: 'win-prod',
      hostname: 'DC-01',
      assetType: 'Windows Server',
      connectionMethod: 'AD / WinRM',
      site: 'DC-East',
      environment: 'Production',
    });

    const sshCred = {
      protocol: 'SSH Ed25519' as const,
      targetAssetTypes: ['Linux Server' as const],
      targetSites: ['DC-East'],
      scope: 'Production Linux Servers',
    };
    assert.equal(doesAssetMatchCredential(linuxProd, sshCred), true);
    assert.equal(doesAssetMatchCredential(linuxCorp, sshCred), false);
    assert.equal(doesAssetMatchCredential(winProd, sshCred), false);
  });

  it('validates remote scan hosts/usernames, LDIF computer parsing, and SNMPv2c packets safely', async () => {
    assert.equal(isSafeRemoteHost('10.0.10.25'), true);
    assert.equal(isSafeRemoteHost('srv-app-01.corp.local'), true);
    assert.equal(isSafeRemoteHost('169.254.169.254'), false);
    assert.equal(isSafeRemoteHost('metadata.google.internal'), false);
    assert.equal(isSafeRemoteHost('-oProxyCommand=id'), false);
    assert.equal(isSafeRemoteHost('host;rm -rf /'), false);

    assert.equal(isSafeRemoteUsername('patchpilot', false), true);
    assert.equal(isSafeRemoteUsername('-oBatchMode=no', false), false);
    assert.equal(isSafeRemoteUsername('CORP\\svc-winrm', false), false);
    assert.equal(isSafeRemoteUsername('CORP\\gmsa-patch$', true), true);

    const ldif = [
      'dn: CN=APP-01,OU=Servers,DC=corp,DC=local',
      'name: APP-01',
      'dNSHostName: app-01.corp.local',
      'operatingSystem: Windows Server 2022 Standard',
      'operatingSystemVersion: 10.0 (20348)',
      'userAccountControl: 4096',
      '',
      'dn: CN=OLD-PC,OU=Archive,DC=corp,DC=local',
      'name: OLD-PC',
      'userAccountControl: 4098',
    ].join('\n');
    const comps = parseLdifComputerEntries(ldif);
    assert.equal(comps.length, 2);
    assert.equal(comps[0].dnsHostName, 'app-01.corp.local');
    assert.equal(comps[0].disabled, false);
    assert.equal(comps[1].disabled, true);

    const pkt = buildSnmpV2cSysDescrPacket('public-ro', 0x2001);
    assert.equal(pkt[0], 0x30);
    // Construct minimal GetResponse (0xa2) with errorStatus=0 + OID + OctetString "Linux 6.8"
    const oid = Buffer.from([0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00]);
    const val = Buffer.from([0x04, 0x09, ...Buffer.from('Linux 6.8', 'utf8')]);
    const inner = Buffer.concat([
      Buffer.from([0x02, 0x01, 0x01]), // req id
      Buffer.from([0x02, 0x01, 0x00]), // error-status 0
      Buffer.from([0x02, 0x01, 0x00]), // error-index 0
      Buffer.from([0x30, oid.length + val.length + 2, 0x30, oid.length + val.length, ...oid, ...val]),
    ]);
    const resp = Buffer.from([0x30, inner.length + 2 + 5, 0x02, 0x01, 0x01, 0x04, 0x02, 0x72, 0x6f, 0xa2, inner.length, ...inner]);
    const decoded = parseSnmpV2cSysDescrResponse(resp);
    assert.equal(decoded.ok, true);
    assert.equal(decoded.sysDescr, 'Linux 6.8');

    const metaAsset = makeAsset({
      id: 'meta-blocked',
      hostname: '169.254.169.254',
      ipAddresses: ['169.254.169.254'],
    });
    const blocked = await discoverRemoteAssetWithCredential(metaAsset, null, async () => {
      throw new Error('should not call fallback');
    });
    assert.equal(blocked.result.reachable, false);
    assert.match(blocked.result.error || '', /restricted target address/i);
  });

  it('detects laptops, servers, VMs, mobile devices and parses macOS/Linux third-party software catalogs', () => {
    assert.equal(inferAssetType('Windows 11 Pro', [445, 5985], 'FIN-LT-042'), 'Windows Laptop');
    assert.equal(inferAssetType('macOS 15.2 Sequoia', [22, 548], 'eng-macbook-pro.local'), 'macOS Laptop');
    assert.equal(inferAssetType('Darwin 24.2', [548], 'studio-imac-02.corp.local'), 'macOS Desktop');
    assert.equal(inferAssetType('Ubuntu 24.04 LTS', [22], 'k8s-worker-vm01'), 'Virtual Machine');
    assert.equal(inferAssetType('Apple iOS', [62078], 'exec-iphone-16'), 'Mobile Device');
    assert.equal(inferAssetType('Android 15', [5555], 'warehouse-tablet-03'), 'Mobile Device');

    const brewApps = parseHomebrewListOutput('git 2.47.1\npython@3.12 3.12.7\n', 'brew formula');
    assert.equal(brewApps.length, 2);
    assert.equal(brewApps[0].name, 'git');
    assert.equal(brewApps[0].version, '2.47.1');

    const snapApps = parseSnapListOutput(
      'Name   Version  Rev   Tracking  Publisher  Notes\nfirefox  134.0.2  5437  latest/stable  mozilla  -\n'
    );
    assert.equal(snapApps.length, 1);
    assert.equal(snapApps[0].name, 'firefox');
    assert.equal(snapApps[0].vendor, 'mozilla');

    const flatApps = parseFlatpakListOutput('org.mozilla.firefox\t134.0\tflathub\n');
    assert.equal(flatApps.length, 1);
    assert.equal(flatApps[0].source, 'flatpak list');

    const macParsed = parseSshInventoryOutput(
      [
        'MAC_PRODUCT=macOS',
        'MAC_VERSION=15.2',
        'MAC_BUILD=24C101',
        '===PKG:MACAPP===',
        'Slack\t4.41.98\tcom.tinyspeck.slackmacgap\t/Applications/Slack.app',
        'Google Chrome\t132.0.6834.110\tcom.google.Chrome\t/Applications/Google Chrome.app',
        '===PKG:BREW===',
        'jq 1.7.1',
        'visual-studio-code 1.96.2',
      ].join('\n')
    );
    assert.equal(macParsed.osOrFirmwareVersion, 'macOS 15.2 (24C101)');
    assert.equal(macParsed.software.length, 4);
    assert.equal(macParsed.software.some((s) => s.name === 'Slack' && s.sourceCategory === 'On-Device'), true);
    assert.equal(macParsed.software.some((s) => s.name === 'visual-studio-code' && s.source === 'SSH brew list'), true);

    const linuxParsed = parseSshInventoryOutput(
      [
        'PRETTY_NAME="Ubuntu 24.04.1 LTS"',
        '===PKG:APT===',
        'openssl\t3.0.13-0ubuntu3.4\tamd64\tUbuntu Developers',
        '===PKG:SNAP===',
        'Name   Version  Rev  Tracking  Publisher  Notes',
        'code   1.96.0   178  latest/stable  vscode  classic',
      ].join('\n')
    );
    assert.equal(linuxParsed.osOrFirmwareVersion, 'Ubuntu 24.04.1 LTS');
    assert.equal(linuxParsed.software.length, 2);
    assert.equal(linuxParsed.software[1].name, 'code');
  });

  it('groups endpoints cleanly by department, OS platform, criticality, and prod-vs-test rules', () => {
    const prodCrit = makeAsset({
      id: 'prod-crit',
      hostname: 'DB-PROD-01',
      assetType: 'Linux Server',
      osOrFirmwareVersion: 'Ubuntu 24.04 LTS',
      department: 'Core Banking',
      environment: 'Production',
      criticality: 'Critical',
    });
    const macLaptop = makeAsset({
      id: 'mac-lt',
      hostname: 'ENG-MBP-11',
      assetType: 'macOS Laptop',
      osOrFirmwareVersion: 'macOS 15.2',
      department: 'Engineering',
      environment: 'Corporate',
      criticality: 'Medium',
    });
    const testLab = makeAsset({
      id: 'test-vm',
      hostname: 'QA-VM-04',
      assetType: 'Virtual Machine',
      osOrFirmwareVersion: 'Windows 11 Pro',
      department: 'QA',
      environment: 'Lab',
      criticality: 'Low',
    });

    assert.equal(extractOsPlatform(macLaptop), 'macOS');
    assert.equal(classifyEnvironmentCriticalityGroup(prodCrit), 'Mission-Critical Production');
    assert.equal(classifyEnvironmentCriticalityGroup(testLab), 'Test & Validation (Lab)');

    const deptPreview = buildAutoGroupPreview({
      assets: [prodCrit, macLaptop, testLab],
      strategy: 'department',
      onlyUngrouped: true,
    });
    assert.equal(deptPreview.length, 3);

    const tierPreview = buildAutoGroupPreview({
      assets: [prodCrit, testLab],
      strategy: 'environmentCriticality',
      onlyUngrouped: true,
    });
    assert.deepEqual(
      tierPreview.map((b) => b.groupName).sort(),
      ['Mission-Critical Production', 'Test & Validation (Lab)']
    );

    const rule: AutoGroupRule = {
      id: 'rule-dept-1',
      name: 'Core Banking Production',
      field: 'department',
      op: 'equals',
      pattern: 'Core Banking',
      targetGroup: 'Banking / Prod',
      addTag: 'tier:critical',
      enabled: true,
      createdAt: new Date().toISOString(),
    };
    assert.equal(doesRuleMatchAsset(rule, prodCrit), true);
    assert.equal(doesRuleMatchAsset(rule, testLab), false);
    const applied = applySavedAutoGroupRules([rule], [prodCrit, macLaptop, testLab], true);
    assert.equal(applied.length, 1);
    assert.equal(prodCrit.groupTag, 'Banking / Prod');
  });

  it('extracts multi-level AD OU hierarchy, attributes, security groups, and supports hierarchical/AD group bucketing', () => {
    const ldif = [
      'dn: CN=FIN-WKS-01,OU=Finance\\, West,OU=Workstations,OU=HQ,DC=corp,DC=local',
      'name: FIN-WKS-01',
      'dNSHostName: fin-wks-01.corp.local',
      'operatingSystem: Windows 11 Enterprise',
      'operatingSystemVersion: 10.0 (22631)',
      'location: Building A - Floor 3',
      'department: Corporate Finance',
      'description: Primary accounting desktop',
      'managedBy: CN=Jane Doe,OU=Admins,DC=corp,DC=local',
      'memberOf: CN=WSUS-Ring-Pilot,OU=Groups,DC=corp,DC=local',
      'memberOf: CN=Finance-Workstations,OU=Groups,DC=corp,DC=local',
      'userAccountControl: 4096',
    ].join('\n');

    const entries = parseLdifComputerEntries(ldif);
    assert.equal(entries.length, 1);
    assert.deepEqual(entries[0].memberOf, [
      'CN=WSUS-Ring-Pilot,OU=Groups,DC=corp,DC=local',
      'CN=Finance-Workstations,OU=Groups,DC=corp,DC=local',
    ]);

    const adDetails = extractAdGroupingDetails(entries[0]);
    assert.equal(adDetails.ouGroup, 'HQ');
    assert.equal(adDetails.subGroup, 'Workstations / Finance, West');
    assert.equal(adDetails.ouPath, 'HQ / Workstations / Finance, West');
    assert.equal(adDetails.adSite, 'Building A - Floor 3');
    assert.equal(adDetails.adDepartment, 'Corporate Finance');
    assert.equal(adDetails.adDescription, 'Primary accounting desktop');
    assert.equal(adDetails.adManagedBy, 'Jane Doe');
    assert.deepEqual(adDetails.adGroups, ['WSUS-Ring-Pilot', 'Finance-Workstations']);

    const assetA = makeAsset({
      id: 'ad-a',
      hostname: 'FIN-WKS-01',
      groupTag: adDetails.ouGroup,
      subGroupTag: adDetails.subGroup,
      adMetadata: {
        ouPath: adDetails.ouPath,
        securityGroups: adDetails.adGroups,
      },
    });
    const assetB = makeAsset({
      id: 'ad-b',
      hostname: 'ENG-WKS-01',
      groupTag: 'HQ',
      subGroupTag: 'Engineering',
      adMetadata: {
        ouPath: 'HQ / Engineering',
        securityGroups: ['WSUS-Ring-Pilot'],
      },
    });

    const hierarchyBuckets = groupAssets([assetA, assetB], 'groupHierarchy', []);
    assert.deepEqual(
      hierarchyBuckets.map((b) => b.label),
      ['HQ › Engineering', 'HQ › Workstations / Finance, West']
    );

    const secBuckets = groupAssets([assetA, assetB], 'adSecurityGroup', []);
    assert.equal(secBuckets.find((b) => b.key === 'WSUS-Ring-Pilot')?.assets.length, 2);
    assert.equal(secBuckets.find((b) => b.key === 'Finance-Workstations')?.assets.length, 1);

    const subFiltered = filterAssets([assetA, assetB], [], {
      search: '',
      assetType: 'ALL',
      groupTag: 'ALL',
      subGroupTag: 'Engineering',
      subnet: 'ALL',
      site: 'ALL',
      department: 'ALL',
      environment: 'ALL',
      criticality: 'ALL',
      health: 'ALL',
      support: 'ALL',
    });
    assert.deepEqual(subFiltered.map((a) => a.id), ['ad-b']);
  });

  it('normalizes remote Windows hardware, BIOS, KBs, and PnP drivers and assesses matching updates accurately', () => {
    const nowIso = new Date().toISOString();
    const normalized = normalizeRemoteWindowsCollectorPayload(
      {
        ok: true,
        transport: 'WinRM',
        hostname: 'WIN-WS-01',
        hardware: {
          systemManufacturer: 'Dell Inc.',
          systemModel: 'OptiPlex 7010',
          chassisCode: 3,
          domainOrWorkgroup: 'CORP.LOCAL',
          osName: 'Microsoft Windows 11 Enterprise',
          osVersion: '10.0.22631',
          osBuild: '22631',
          osDisplayVersion: '23H2',
          osArchitecture: '64-bit',
          biosVendor: 'Dell Inc.',
          biosVersion: '1.14.0',
          biosReleaseDate: '2024-04-01',
          biosSerial: 'SERVICE-777',
          boardManufacturer: 'Dell Inc.',
          boardProduct: '0ABCD1',
          systemUuid: 'UUID-777',
          cpuModel: 'Intel Core i7-13700',
          cpuManufacturer: 'Intel',
          cpuCores: 16,
          cpuThreads: 24,
          cpuSpeedMhz: 2100,
          ramTotalMb: 32768,
          ramTotalGb: 32,
          ramAvailableGb: 16,
          ramModules: [{ slot: 'DIMM1', capacityGb: 32, speedMhz: 4800, smbiosMemoryType: 34, manufacturer: 'Samsung', partNumber: 'M323', serialNumber: 'R1' }],
          physicalDisks: [{ model: 'NVMe Micron 2450', mediaType: 'SSD', busType: 'NVMe', sizeGb: 512, serialNumber: 'D1', healthStatus: 'Healthy', firmwareVersion: '1.0' }],
          disks: [{ device: 'C:', mount: 'C:', label: 'OS', filesystem: 'NTFS', totalGb: 500, usedGb: 250, freeGb: 250, usedPercent: 50 }],
          gpus: [{ name: 'Intel UHD Graphics 770', vramMb: 1024, driverVersion: '31.0.101.5186', driverDate: '2024-02-01' }],
          drivers: [
            {
              deviceName: 'Intel(R) Ethernet Connection I219-LM',
              deviceClass: 'Net',
              provider: 'Intel',
              driverVersion: '12.19.2.45',
              driverDate: '2023-08-10',
              signer: 'Microsoft Windows Hardware Compatibility Publisher',
              infName: 'oem12.inf',
              hardwareId: 'PCI\\VEN_8086&DEV_15F9',
            },
            {
              deviceName: 'Realtek High Definition Audio',
              deviceClass: 'MEDIA',
              provider: 'Realtek',
              driverVersion: '6.0.9600.1',
              driverDate: '2024-05-01',
              signer: 'Microsoft Windows',
              infName: 'oem22.inf',
              hardwareId: 'HDAUDIO\\FUNC_01',
            },
          ],
          networkInfo: [{ name: 'Ethernet', description: 'Intel I219-LM', ip: '10.10.20.55', mac: 'AA:BB:CC:DD:EE:01', speedMbps: 1000, status: 'Up', gateway: '10.10.20.1', dnsServers: ['10.10.20.10'] }],
        },
        software: [
          { name: 'Windows Hotfix KB5041585', version: 'KB5041585', vendor: 'Microsoft Corporation', source: 'Win32_QuickFixEngineering', sourceCategory: 'Registry' },
          { name: '7-Zip 24.08 (x64)', version: '24.08', vendor: 'Igor Pavlov', source: 'Remote Registry (HKLM)', sourceCategory: 'Registry' },
        ],
      },
      nowIso,
      'WinRM Remote Collector'
    );

    assert.equal(normalized.manufacturer, 'Dell Inc.');
    assert.equal(normalized.model, 'OptiPlex 7010');
    assert.equal(normalized.serialNumber, 'SERVICE-777');
    assert.equal(normalized.primaryMac, 'AA:BB:CC:DD:EE:01');
    assert.equal(normalized.hardware?.biosVersion, '1.14.0');
    assert.equal(normalized.hardware?.drivers?.length, 2);
    assert.equal(normalized.hardware?.drivers?.[0].infName, 'oem12.inf');
    assert.equal(normalized.software.length, 2);

    const db = createLiveDatabase();
    const asset = makeAsset({
      id: 'win-ws-1',
      hostname: 'WIN-WS-01',
      manufacturer: normalized.manufacturer!,
      model: normalized.model!,
      osOrFirmwareVersion: normalized.osOrFirmwareVersion!,
      hardware: normalized.hardware,
      lastCheckInAt: nowIso,
      lastScanAt: nowIso,
    });
    db.assets = [asset];
    db.installedSoftware = normalized.software.map((s, i) => ({
      id: `sw-${i}`,
      assetId: asset.id,
      name: s.name,
      vendor: s.vendor,
      version: s.version,
      installDate: nowIso,
      source: s.source,
      sourceCategory: s.sourceCategory,
    }));

    const baseUpd = {
      vendor: 'Dell / Microsoft',
      category: 'Security',
      bulletinId: 'BLT-1',
      cves: [],
      severity: 'Important' as const,
      cvssScore: 7.5,
      knownExploited: false,
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate: nowIso,
      downloadSizeMb: 25,
      source: 'Vendor Catalog' as const,
      supersededBy: null,
      prerequisites: [],
      rebootRequired: true,
      serviceDisruption: false,
      upgradePathNotes: '',
      supportStatus: 'Supported' as const,
      eolDate: null,
    };

    db.updates = [
      {
        ...baseUpd,
        id: 'u-kb',
        externalId: 'KB5041585',
        title: 'Windows 11 Cumulative Update KB5041585',
        updateType: 'OS Patch',
        bulletinId: 'KB5041585',
        affectedProducts: ['Windows 11'],
        targetVersion: '23H2',
      },
      {
        ...baseUpd,
        id: 'u-drv-net',
        externalId: 'DRV-INTEL-I219',
        title: 'Intel I219-LM Ethernet Driver Update',
        updateType: 'Driver',
        affectedProducts: ['Ethernet Connection I219-LM'],
        targetVersion: '12.19.2.57',
      },
      {
        ...baseUpd,
        id: 'u-drv-audio',
        externalId: 'DRV-REALTEK-AUD',
        title: 'Realtek Audio Driver',
        updateType: 'Driver',
        affectedProducts: ['Realtek High Definition Audio'],
        targetVersion: '6.0.9500.1',
      },
      {
        ...baseUpd,
        id: 'u-bios',
        externalId: 'BIOS-7010-1.18',
        title: 'Dell OptiPlex 7010 BIOS Firmware 1.18.0',
        updateType: 'Firmware',
        affectedProducts: ['OptiPlex 7010 BIOS'],
        targetVersion: '1.18.0',
      },
    ];

    const matched = assessAllAssetsAgainstUpdates(db);
    assert.equal(matched, 4);

    assert.equal(db.assetUpdates.find((a) => a.updateId === 'u-kb')?.status, 'Compliant');
    assert.equal(db.assetUpdates.find((a) => a.updateId === 'u-drv-net')?.status, 'Pending');
    assert.equal(db.assetUpdates.find((a) => a.updateId === 'u-drv-audio')?.status, 'Compliant');
    const biosAu = db.assetUpdates.find((a) => a.updateId === 'u-bios')!;
    assert.equal(biosAu.status, 'Pending');
    assert.equal(biosAu.detectedVersion, '1.14.0');
  });

  it('builds safe silent uninstall commands for Office Oarpmany MSP patches, MSI products, and preserves PowerShell regex escapes', () => {
    const officePatch = buildWindowsSilentUninstallCommand({
      uninstallString:
        '"C:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OFFICE16\\Oarpmany.exe" /removereleaseinpatch "{90160000-0011-0000-0000-0000000FF1CE}" "{A75D5966-CD33-49A9-93AD-68C39E887F49}" "1033" "0"',
    });
    assert.ok(officePatch);
    assert.equal(officePatch.kind, 'msp-patch');
    assert.equal(
      officePatch.commandLine,
      'msiexec.exe /package {90160000-0011-0000-0000-0000000FF1CE} /uninstall {A75D5966-CD33-49A9-93AD-68C39E887F49} /qn /norestart'
    );

    const msp = buildWindowsSilentUninstallCommand({
      uninstallString:
        'msiexec.exe /package {11111111-1111-1111-1111-111111111111} /uninstall {22222222-2222-2222-2222-222222222222}',
    });
    assert.ok(msp);
    assert.equal(msp.kind, 'msp-patch');
    assert.equal(
      msp.commandLine,
      'msiexec.exe /package {11111111-1111-1111-1111-111111111111} /uninstall {22222222-2222-2222-2222-222222222222} /qn /norestart'
    );

    const msi = buildWindowsSilentUninstallCommand({
      uninstallString: 'MsiExec.exe /I{33333333-3333-3333-3333-333333333333}',
      windowsInstaller: 1,
    });
    assert.ok(msi);
    assert.equal(msi.kind, 'msi-product');
    assert.equal(
      msi.commandLine,
      'msiexec.exe /x {33333333-3333-3333-3333-333333333333} /qn /norestart'
    );

    const inno = buildWindowsSilentUninstallCommand({
      uninstallString: '"C:\\Program Files\\App\\unins000.exe"',
    });
    assert.ok(inno);
    assert.equal(inno.commandLine, '"C:\\Program Files\\App\\unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART');

    const wusa = buildWindowsSilentUninstallCommand({
      uninstallString: 'wusa.exe /uninstall /kb:5002919',
    });
    assert.ok(wusa);
    assert.ok(!wusa.commandLine.endsWith('/S'));

    const ps = buildRemoteUninstallPowerShellScript();
    assert.ok(ps.includes('^KB(\\d{5,8})$'), 'Expected verbatim KB regex escape in PowerShell script');
    assert.ok(ps.includes('\\{[0-9a-fA-F-]{36}\\}'), 'Expected verbatim GUID regex escape in PowerShell script');
    assert.ok(ps.includes('oarpmany\\.exe'), 'Expected Office Oarpmany MSP handler in PowerShell script');
  });

  it('parses winget upgrade output, classifies Windows Update items, and builds compact pending-updates PS script', () => {
    const sampleWinget = [
      '   -\r   \\\r   |\r',
      'Name                        Id                         Version        Available      Source',
      '-------------------------------------------------------------------------------------------',
      'Google Chrome               Google.Chrome              129.0.6668.90  131.0.6778.86  winget',
      'Mozilla Firefox (x64 en-US) Mozilla.Firefox            130.0          133.0.3        winget',
      'Some Unknown App            Vendor.UnknownApp          1.0.0          Unknown        winget',
      '2 upgrades available.',
      '1 package(s) have version numbers that cannot be determined.',
    ].join('\r\n');

    const wgItems = parseWinGetUpgradeOutput(sampleWinget);
    assert.equal(wgItems.length, 2);
    assert.equal(wgItems[0].category, 'Software');
    assert.equal(wgItems[0].source, 'WinGet');
    assert.equal(wgItems[0].title, 'Google Chrome');
    assert.equal(wgItems[0].currentVersion, '129.0.6668.90');
    assert.equal(wgItems[0].availableVersion, '131.0.6778.86');
    assert.equal(wgItems[1].title, 'Mozilla Firefox (x64 en-US)');
    assert.equal(wgItems[1].availableVersion, '133.0.3');

    assert.deepEqual(
      parseWinGetUpgradeOutput('No installed package found matching input criteria.'),
      []
    );
    assert.deepEqual(parseWinGetUpgradeOutput(''), []);

    const wuaItems = normalizeRawWindowsPendingUpdates([
      {
        title: '2025-11 Cumulative Update for Windows 11 (KB5046617)',
        updateId: '11111111-aaaa-bbbb-cccc-222222222222',
        type: 1,
        kbIds: ['5046617'],
        severity: 'Critical',
        categories: ['Security Updates', 'Windows 11'],
        rebootRequired: true,
      },
      {
        title: 'Intel - Display - 32.0.101.6078',
        updateId: '33333333-aaaa-bbbb-cccc-444444444444',
        type: 2,
        categories: ['Drivers'],
        driverVerDate: '2025-10-12',
        driverClass: 'Display',
      },
      {
        title: 'Dell Inc. - Firmware - 1.24.0',
        updateId: '55555555-aaaa-bbbb-cccc-666666666666',
        type: 2,
        categories: ['Firmware'],
        driverVerDate: '2025-09-01',
        rebootRequired: true,
      },
    ]);

    assert.equal(wuaItems.length, 3);
    assert.equal(wuaItems[0].category, 'OS Patch');
    assert.equal(wuaItems[0].kbId, 'KB5046617');
    assert.equal(wuaItems[0].severity, 'Critical');
    assert.equal(wuaItems[0].rebootRequired, true);
    assert.equal(wuaItems[1].category, 'Driver');
    assert.equal(wuaItems[1].availableVersion, '2025-10-12');
    assert.equal(wuaItems[2].category, 'Firmware');
    assert.equal(wuaItems[2].rebootRequired, true);

    const ps = buildPendingUpdatesPowerShellScript();
    assert.ok(ps.length < 12000, `Expected compact pending-updates script (<12KB), got ${ps.length}`);
    assert.ok(ps.includes('Microsoft.Update.Session'));
    assert.ok(ps.includes('winget.exe'));
    assert.ok(ps.includes('upgrade --accept-source-agreements --disable-interactivity'));
    assert.ok(ps.includes("'[\\r\\n\\s]+'"), 'Expected verbatim whitespace/newline regex escape');
    assert.ok(!ps.includes('`'), 'Expected no backticks inside String.raw PowerShell script');
  });

  it('formats raw WinRM/CIM/DCOM access errors into clear plain-language login messages', () => {
    const rawAccessDenied =
      'WinRM/Kerberos(mis-041.alseef-hospital.local): Connecting to remote server failed : Access is denied. | CIM/Dcom(mis-041.alseef-hospital.local): Access is denied.';
    const missingCredMsg = formatFriendlyWindowsScanError(rawAccessDenied, {
      host: 'mis-041.alseef-hospital.local',
      hasCredentials: false,
      purpose: 'inventory',
    });
    assert.ok(missingCredMsg.includes('Login credentials are required'));
    assert.ok(!missingCredMsg.includes('WinRM/Kerberos'));
    assert.ok(!missingCredMsg.includes('CIM/Dcom'));

    const wrongCredMsg = formatFriendlyWindowsScanError(rawAccessDenied, {
      host: 'mis-041.alseef-hospital.local',
      hasCredentials: true,
      purpose: 'inventory',
    });
    assert.ok(wrongCredMsg.includes('Access was denied'));
    assert.ok(wrongCredMsg.includes('local administrator'));

    const trustedHostsMsg = formatFriendlyWindowsScanError(
      'The WinRM client cannot process the request. Kerberos authentication cannot be used when the destination is an IP address.',
      { host: '10.10.102.65', hasCredentials: true, purpose: 'inventory' }
    );
    assert.ok(trustedHostsMsg.includes('FQDN') || trustedHostsMsg.includes('TrustedHosts'));

    const domainErrMsg = formatFriendlyWindowsScanError(
      "WinRM/Default(mis-041.alseef-hospital.local): WinRM cannot process the request. The following error with errorcode 0x80090311 occurred while using Kerberos authentication: We can't sign you in with this credential because your domain isn't available. | WinRM/Negotiate: 0x8009030e",
      { host: 'mis-041.alseef-hospital.local', hasCredentials: true, purpose: 'inventory' }
    );
    assert.ok(domainErrMsg.includes('domain controller'));
    assert.ok(domainErrMsg.includes('DOMAIN\\user'));
    assert.ok(!domainErrMsg.includes('0x80090311'));

    const idempotent = formatFriendlyWindowsScanError(missingCredMsg, {
      host: 'mis-041.alseef-hospital.local',
      hasCredentials: false,
      reachable: true,
    });
    assert.equal(idempotent, missingCredMsg);
  });

  it('tracks live activity steps, isolates tenants, and redacts secrets from commands', () => {
    clearActivityForTests();
    const redacted = sanitizeActivityCommand(
      'powershell.exe -AsPlainText MySecretPass! password=TopSecret123 Bearer abcdef1234567890'
    );
    assert.ok(redacted);
    assert.ok(!redacted.includes('MySecretPass!'));
    assert.ok(!redacted.includes('TopSecret123'));
    assert.ok(!redacted.includes('abcdef1234567890'));
    assert.ok(redacted.includes('[REDACTED]'));

    const id = startActivity('tenant-a', {
      kind: 'manual-scan',
      title: 'Manual Read-Only Scan',
      targetLabel: 'mis-041',
      currentStep: 'Connecting',
      currentCommand: 'Invoke-Command -> mis-041:5985',
      totalCount: 1,
    });
    const stepId = addActivityStep('tenant-a', id, {
      label: 'Scanning mis-041',
      command: 'Invoke-Command -> mis-041:5985',
    });
    assert.equal(getActivitySnapshot('tenant-a').active.length, 1);
    assert.equal(getActivitySnapshot('tenant-b').active.length, 0);

    updateActivityStep('tenant-a', id, stepId, { status: 'completed', detail: '42 apps/KBs' });
    setActivityProgress('tenant-a', id, { completedCount: 1 });
    finishActivity('tenant-a', id, 'completed', '1 reachable, 0 unreachable');

    const snap = getActivitySnapshot('tenant-a');
    assert.equal(snap.active.length, 0);
    assert.equal(snap.recent.length, 1);
    assert.equal(snap.recent[0].completedCount, 1);
    assert.equal(snap.recent[0].steps[0].detail, '42 apps/KBs');
    clearActivityForTests();
  });

  it('cancels active tasks via requestStopActivity and enforces tenant isolation', () => {
    clearActivityForTests();
    const idA = startActivity('tenant-a', {
      kind: 'manual-scan',
      title: 'Manual Read-Only Scan',
      targetLabel: 'mis-041',
      currentStep: 'Scanning',
    });
    const idB = startActivity('tenant-b', {
      kind: 'domain-scan',
      title: 'Domain Scan',
      targetLabel: '10.10.0.0/24',
      currentStep: 'Sweeping',
    });
    const sigA = getActivityAbortSignal('tenant-a', idA);
    assert.ok(sigA);
    assert.equal(sigA.aborted, false);
    assert.equal(isActivityCancelled('tenant-a', idA), false);

    // Tenant B cannot stop Tenant A's task
    const crossStop = requestStopActivity('tenant-b', idA);
    assert.equal(crossStop.found, false);
    assert.equal(sigA.aborted, false);

    // Tenant A stops its own task
    const okStop = requestStopActivity('tenant-a', idA);
    assert.equal(okStop.found, true);
    assert.equal(sigA.aborted, true);
    assert.equal(isActivityCancelled('tenant-a', idA), true);

    // Finish cleans up signal state
    finishActivity('tenant-a', idA, 'warning', 'Stopped by user');
    assert.equal(getActivityAbortSignal('tenant-a', idA), null);
    assert.equal(isActivityCancelled('tenant-a', idA), false);

    // Stop all only affects the caller's tenant
    assert.equal(requestStopAllActive('tenant-a'), 0);
    assert.equal(requestStopAllActive('tenant-b'), 1);
    assert.equal(isActivityCancelled('tenant-b', idB), true);
    clearActivityForTests();
  });
});

