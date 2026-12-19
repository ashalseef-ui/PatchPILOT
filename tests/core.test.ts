import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  computeCompliancePercent,
  isAssetReachableAndFresh,
  isPairVerifiedCompliant,
} from '../shared/compliance.ts';
import type { Asset, AutoGroupRule } from '../shared/types.ts';
import { compareLooseVersions } from '../server/adapters.ts';
import {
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
  extractHostnameSeries,
  extractOsFamily,
  extractSubnetCidr,
} from '../src/utils/assetManagement.ts';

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

describe('Loose version matching (server/adapters.ts)', () => {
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
