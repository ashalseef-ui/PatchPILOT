import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type { AutoGroupRule, CredentialRef, PatchPilotDatabase } from '../shared/types.ts';
import { buildStandaloneAgentScript } from '../server/services/agentScript.ts';
import { resolveDiscoveryCredentialId } from '../server/domainScan/scheduler.ts';
import {
  buildAssetLookupIndex,
  countSpanTargets,
  expandIpv4Cidr,
  parseIpv4TargetSpans,
  scanDomainAndNetwork,
} from '../server/domainScan.ts';
import {
  applyAutoGroupAssignments,
  applySavedAutoGroupRules,
  doesRuleMatchAsset,
} from '../server/domainScan/groupRules.ts';
import { buildWinRmConnectionConfig } from '../server/remoteScan/context.ts';
import { safeExecFile } from '../server/inventory/helpers.ts';
import {
  extractHostnameSeries,
  extractOsFamily,
  extractSubnetCidr,
} from '../src/utils/assetManagement.ts';
import { makeAsset } from './testFixtures.ts';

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

describe('Grouping rules & batch reporting (server/domainScan/groupRules.ts & src/utils/assetManagement.ts)', () => {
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

describe('Discovery robustness (server/domainScan.ts & server/services/agentScript.ts)', () => {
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
    const script = buildStandaloneAgentScript();
    assert.match(script, /script\.length >= 12000/);
    assert.match(script, /'-ExecutionPolicy', 'Bypass', '-File'/);
    assert.match(script, /HardwareInformation\.qwMemorySize/);
    assert.match(script, /Sort-Object -Property InstalledOn -Descending/);
    assert.match(script, /execFileAsync\('rpm'/);
    assert.match(script, /usedPercent:/);
    assert.match(script, /postHeartbeatWithRetry/);
  });

  it('resolves default, override, explicit null, and invalid credentials for CIDR discovery', () => {
    const credA: CredentialRef = {
      id: 'cred-a',
      name: 'Primary Domain',
      protocol: 'Domain User / Password',
      category: 'Windows / AD',
      authType: 'Password',
      username: 'CORP\\scanner',
      port: 445,
      scope: 'All Windows',
      rotatedAt: new Date().toISOString(),
      vaultKeyId: 'vk-a',
    };
    const credB: CredentialRef = {
      ...credA,
      id: 'cred-b',
      name: 'Secondary Override',
    };
    const fakeDb = { credentialRefs: [credA, credB] } as unknown as PatchPilotDatabase;

    assert.deepEqual(resolveDiscoveryCredentialId(fakeDb, undefined), { credentialRefId: 'cred-a' });
    assert.deepEqual(resolveDiscoveryCredentialId(fakeDb, null), { credentialRefId: null });
    assert.deepEqual(resolveDiscoveryCredentialId(fakeDb, ''), { credentialRefId: null });
    assert.deepEqual(resolveDiscoveryCredentialId(fakeDb, 'cred-b'), { credentialRefId: 'cred-b' });
    const missing = resolveDiscoveryCredentialId(fakeDb, 'cred-missing');
    assert.equal(missing.credentialRefId, null);
    assert.ok(missing.error);
  });

  it('translates explicit port 445 to WinRM 5985 (or 5986 with TLS) for Windows credentials', () => {
    const baseCred: CredentialRef = {
      id: 'cred-win',
      name: 'Win Domain',
      protocol: 'Domain User / Password',
      category: 'Windows / AD',
      authType: 'Password',
      username: 'admin',
      domain: 'corp.local',
      port: 445,
      scope: 'Fleet',
      rotatedAt: new Date().toISOString(),
      vaultKeyId: 'vk-win',
    };
    const httpCfg = buildWinRmConnectionConfig({
      host: 'PC-01.corp.local',
      explicitPort: 445,
      ctx: { cred: baseCred, secrets: { password: 'pw' }, hasSecret: true },
    });
    assert.equal(httpCfg.port, 5985);
    assert.equal(httpCfg.useSsl, false);
    assert.equal(httpCfg.username, 'admin@corp.local');

    const tlsCfg = buildWinRmConnectionConfig({
      host: 'PC-01.corp.local',
      explicitPort: 445,
      ctx: { cred: { ...baseCred, useTls: true }, secrets: { password: 'pw' }, hasSecret: true },
    });
    assert.equal(tlsCfg.port, 5986);
    assert.equal(tlsCfg.useSsl, true);
  });

  it('aborts subnet scan immediately when AbortSignal is already aborted', async () => {
    const ac = new AbortController();
    ac.abort();
    const res = await scanDomainAndNetwork(
      { mode: 'subnet', cidr: '10.0.0.0/24', maxHosts: 0, probePorts: true, timeoutMs: 200 },
      [],
      ac.signal
    );
    assert.equal(res.aborted, true);
    assert.equal(res.totalFound, 0);
  });

  it('returns structured ok, exitCode, and errorMessage metadata from safeExecFile', async () => {
    const okRes = await safeExecFile(process.execPath, ['-e', 'process.stdout.write("ready")']);
    assert.equal(okRes.ok, true);
    assert.equal(okRes.exitCode, 0);
    assert.equal(okRes.stdout, 'ready');

    const failRes = await safeExecFile(process.execPath, ['-e', 'process.stderr.write("bad"); process.exit(42);']);
    assert.equal(failRes.ok, false);
    assert.equal(failRes.exitCode, 42);
    assert.equal(failRes.stderr, 'bad');
    assert.ok(failRes.errorMessage);

    const missingRes = await safeExecFile('nonexistent-patchpilot-binary-xyz', []);
    assert.equal(missingRes.ok, false);
    assert.equal(missingRes.exitCode, 'ENOENT');
    assert.ok(missingRes.errorMessage);
  });
});

