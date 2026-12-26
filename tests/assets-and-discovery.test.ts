import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import { assessAssetHardwareLifecycle, summarizeFleetHardwareLifecycle } from '../shared/hardwareLifecycle.ts';
import { NetworkProbeAdapter, isLocalHostAsset } from '../server/adapters/index.ts';
import {
  DEFAULT_READ_ONLY_PORTS,
  buildAssetLookupIndex,
  countSpanTargets,
  evaluateHostEligibility,
  expandIpv4Cidr,
  extractAdGroupingDetails,
  findMatchingAdEntries,
  indexAdDiscoveredEntry,
  inferAssetType,
  isNonPatchablePeripheralHint,
  isWindowsManagedHost,
  parseIpv4TargetSpans,
  parseLdifComputerEntries,
  scanDomainAndNetwork,
} from '../server/domain-scan/index.ts';
import { applyAutoGroupAssignments, applySavedAutoGroupRules, doesRuleMatchAsset } from '../server/domain-scan/groupRules.ts';
import { probeWinRmBanner } from '../server/domain-scan/scanner.ts';
import { resolveDiscoveryCredentialId } from '../server/domain-scan/scheduler.ts';
import { applyConnectorJobResult, computeAlerts } from '../server/engine/index.ts';
import { assessAllAssetsAgainstUpdates, syncLiveVulnerabilityFeeds } from '../server/feeds/index.ts';
import { normalizeDateString, safeExecFile } from '../server/inventory/helpers.ts';
import { parseFlatpakListOutput, parseHomebrewListOutput, parsePosixDfOutput, parseSnapListOutput } from '../server/inventory/posix.ts';
import {
  buildPendingUpdatesPowerShellScript,
  normalizeRawWindowsPendingUpdates,
  normalizeRemoteWindowsCollectorPayload,
  parseSshInventoryOutput,
  parseWinGetUpgradeOutput,
} from '../server/remote-scan/index.ts';
import { buildWinRmConnectionConfig } from '../server/remote-scan/context.ts';
import { issueConnectorToken, verifyConnectorToken } from '../server/security/vault.ts';
import {
  addActivityStep,
  clearActivityForTests,
  finishActivity,
  getActiveScanTask,
  getActivityAbortSignal,
  getActivitySnapshot,
  isActivityCancelled,
  requestStopActivity,
  requestStopAllActive,
  reserveScanSlot,
  sanitizeActivityCommand,
  setActivityProgress,
  startActivity,
  updateActivityStep,
} from '../server/services/activityTracker.ts';
import { buildStandaloneAgentScript } from '../server/services/agentScript.ts';
import {
  registerConnectorInPlatform,
  removeConnectorFromPlatform,
  revokeConnectorInPlatform,
  verifyConnectorRegistration,
} from '../server/storage/index.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import { closeSqlite } from '../server/storage/sqlite/db.ts';
import type { AutoGroupRule, CredentialRef, DomainDiscoveredHost, PatchPilotDatabase } from '../shared/types/index.ts';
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
  makeAsset,
  makeConnector,
  makeDeployment,
  makeDeploymentTarget,
  makeDomainHost,
  makeHardware,
  makeJob,
  makeSoftware,
  makeUpdate,
} from './helpers/testFixtures.ts';

describe('Assets, Discovery, Grouping & Host Inventory', () => {
  it('parses CIDR blocks, ranges, multi-token spans and rejects malformed inputs', () => {
    assert.equal(countSpanTargets(parseIpv4TargetSpans('192.168.10.0/24')), 254);
    assert.equal(countSpanTargets(parseIpv4TargetSpans('10.0.0.0/30')), 2);
    assert.deepEqual(expandIpv4Cidr('10.0.0.0/30'), ['10.0.0.1', '10.0.0.2']);
    assert.deepEqual(expandIpv4Cidr('10.0.0.0/31'), ['10.0.0.0', '10.0.0.1']);
    assert.deepEqual(expandIpv4Cidr('192.168.5.7/32'), ['192.168.5.7']);
    assert.deepEqual(expandIpv4Cidr('192.168.1.10-12'), ['192.168.1.10', '192.168.1.11', '192.168.1.12']);
    assert.deepEqual(expandIpv4Cidr('10.0.0.5-10.0.0.3'), ['10.0.0.3', '10.0.0.4', '10.0.0.5']);
    assert.deepEqual(expandIpv4Cidr('10.0.0.1, 10.0.0.2; 10.0.0.9', 2), ['10.0.0.1', '10.0.0.2']);

    for (const bad of ['   ', '999.0.0.1/24', '10.0.0.0/33', 'not-an-ip']) {
      assert.throws(() => parseIpv4TargetSpans(bad));
    }
  });

  it('filters discovery targets accurately, detects peripherals & WinRM banners, and indexes/deduplicates AD hosts', async () => {
    assert.deepEqual(DEFAULT_READ_ONLY_PORTS, [445, 135, 5985, 5986, 3389]);

    for (const [host, ports] of [
      ['HP-LaserJet-Pro-01', [445, 9100]],
      ['PRN-FL2', [445]],
      ['Xerox-WorkCentre-MFP', [443]],
      ['CAM-LOBBY-01', [554]],
      ['Yealink-T54W', [5060]],
    ] as Array<[string, number[]]>) {
      assert.equal(isNonPatchablePeripheralHint(host, ports), true);
    }
    assert.equal(isNonPatchablePeripheralHint('WIN-PRINTSRV-01', [445, 135, 5985, 3389]), false);

    assert.notEqual(inferAssetType('Network Printer / Copier', [445, 9100], 'PRN-FL2'), 'Windows Desktop');
    assert.notEqual(inferAssetType('Network / Web Managed Host', [443], '10.0.0.50'), 'Windows Desktop');
    assert.notEqual(inferAssetType('Camera / VoIP / IoT Appliance', [554, 443], 'CAM-GATE-1'), 'Windows Desktop');
    assert.equal(inferAssetType('Cisco ISR 4331 Router', [22, 161]), 'Router');
    assert.equal(inferAssetType('Cisco ASA 5516 Firewall', [443]), 'Firewall');
    assert.equal(inferAssetType('Cisco Catalyst 9300', [22, 161]), 'Network Switch');
    assert.equal(inferAssetType('UniFi U6 Pro Access Point', [22]), 'Wireless AP');
    assert.equal(inferAssetType('Synology DiskStation NAS', [445]), 'Storage Array');
    assert.equal(inferAssetType('APC Smart-UPS 3000', [161]), 'UPS');
    assert.notEqual(inferAssetType('Network / SNMP / Printer Device', [9100]), 'Network Switch');
    assert.equal(inferAssetType('Windows 11 Pro', [445, 5985], 'FIN-LT-042'), 'Windows Laptop');
    assert.equal(inferAssetType('macOS 15.2 Sequoia', [22, 548], 'eng-macbook-pro.local'), 'macOS Laptop');
    assert.equal(inferAssetType('Darwin 24.2', [548], 'studio-imac-02.corp.local'), 'macOS Desktop');
    assert.equal(inferAssetType('Ubuntu 24.04 LTS', [22], 'k8s-worker-vm01'), 'Virtual Machine');
    assert.equal(inferAssetType('Apple iOS', [62078], 'exec-iphone-16'), 'Mobile Device');
    assert.equal(inferAssetType('Android 15', [5555], 'warehouse-tablet-03'), 'Mobile Device');

    assert.equal(isWindowsManagedHost({ osHint: 'Windows 11 Enterprise', suggestedAssetType: 'Windows Desktop', openPorts: [445, 135, 5985], hostname: 'WS-FIN-01.corp.local', source: 'AD Directory' }), true);
    assert.equal(isWindowsManagedHost({ osHint: 'Windows Server 2022', suggestedAssetType: 'Windows Server', openPorts: [445, 135, 5985, 3389], hostname: 'WIN-PRINTSRV-01.corp.local', ouPath: 'Servers / Print Servers', source: 'AD Directory' }), true);
    assert.equal(isWindowsManagedHost({ osHint: 'Windows / SMB Host', suggestedAssetType: 'Windows Desktop', openPorts: [445, 3389], hostname: 'PC-HR-04.corp.local', source: 'LAN Subnet Probe' }), true);
    assert.equal(isWindowsManagedHost({ osHint: 'Windows / SMB Host', suggestedAssetType: 'Windows Desktop', openPorts: [445], hostname: 'PRN-FL2.corp.local', source: 'LAN Subnet Probe' }), false);
    assert.equal(isWindowsManagedHost({ osHint: 'Windows / AD Computer', suggestedAssetType: 'Windows Desktop', openPorts: [], hostname: 'MFP-RECEPTION', ouPath: 'HQ / Printers', source: 'AD Directory' }), false);
    assert.equal(isWindowsManagedHost({ osHint: 'Network / Web Managed Host', suggestedAssetType: 'Network Switch', openPorts: [443], hostname: '192.168.1.250', source: 'LAN Subnet Probe' }), false);
    assert.equal(isWindowsManagedHost({ osHint: 'Ubuntu 24.04 LTS', suggestedAssetType: 'Linux Server', openPorts: [22], hostname: 'app-lnx-01.corp.local', source: 'AD Directory' }), false);

    assert.equal(evaluateHostEligibility({ osHint: 'Windows 11 Enterprise', suggestedAssetType: 'Windows Laptop', openPorts: [445, 135], hostname: 'CAM-LAPTOP-01.corp.local', ouPath: 'HQ / Laptops', source: 'AD Directory' }).confidence, 'verified');
    const hiddenPrinter = evaluateHostEligibility({ osHint: 'Network Printer / Copier', suggestedAssetType: 'Mobile Device', openPorts: [445], secondaryAppliancePorts: [9100], hostname: '192.168.1.44', source: 'LAN Subnet Probe' });
    assert.equal(hiddenPrinter.include, false);
    assert.match(hiddenPrinter.skipReason || '', /9100\/JetDirect/);
    assert.equal(evaluateHostEligibility({ osHint: 'Windows Host (verified port signature)', suggestedAssetType: 'Windows Server', openPorts: [445, 135, 3389], secondaryAppliancePorts: [515], hostname: 'WIN-PRT-01.corp.local', source: 'LAN Subnet Probe' }).confidence, 'verified');
    assert.equal(evaluateHostEligibility({ osHint: 'Windows / SMB Host', suggestedAssetType: 'Windows Desktop', openPorts: [445], hostname: '192.168.1.99', source: 'LAN Subnet Probe' }).confidence, 'low');

    // O(1) lookup index & AD+LAN FQDN/rDNS deduplication
    const a1 = makeAsset({ id: 'a-1', hostname: 'APP-01.corp.local', ipAddresses: ['10.20.30.10', '10.20.30.11'] });
    const idx = buildAssetLookupIndex([a1]);
    assert.equal(idx.byHost.get('app-01.corp.local')?.id, 'a-1');
    assert.equal(idx.byShortHost.get('app-01')?.id, 'a-1');
    assert.equal(idx.byIp.get('10.20.30.11')?.id, 'a-1');
    assert.equal(idx.byIp.get('10.20.30.99'), undefined);

    const adEntriesByIp = new Map<string, DomainDiscoveredHost[]>();
    const adEntriesByName = new Map<string, DomainDiscoveredHost[]>();
    indexAdDiscoveredEntry(adEntriesByIp, adEntriesByName, makeDomainHost({ id: 'disc-ad-1', ip: null }));
    assert.equal(findMatchingAdEntries(adEntriesByIp, adEntriesByName, '10.20.0.15', 'app-01.corp.local')[0]?.id, 'disc-ad-1');
    assert.equal(findMatchingAdEntries(adEntriesByIp, adEntriesByName, '10.20.0.15', 'APP-01').length, 1);

    // WinRM HTTPAPI banner probe vs non-WinRM server
    const makeHttpStub = async (reply: string) => {
      const srv = net.createServer((sock) => sock.once('data', () => sock.end(reply)));
      await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
      return srv;
    };
    const winrmSrv = await makeHttpStub('HTTP/1.1 405 Method Not Allowed\r\nServer: Microsoft-HTTPAPI/2.0\r\n\r\n');
    const nginxSrv = await makeHttpStub('HTTP/1.1 200 OK\r\nServer: nginx/1.24\r\n\r\n');
    try {
      const p1 = (winrmSrv.address() as net.AddressInfo).port;
      const p2 = (nginxSrv.address() as net.AddressInfo).port;
      assert.equal(await probeWinRmBanner('127.0.0.1', p1, 500), true);
      assert.equal(await probeWinRmBanner('127.0.0.1', p2, 500), false);
    } finally {
      await Promise.all([
        new Promise<void>((resolve) => winrmSrv.close(() => resolve())),
        new Promise<void>((resolve) => nginxSrv.close(() => resolve())),
      ]);
    }
  });

  it('resolves discovery credentials, translates WinRM 445->5985/5986, generates standalone connector, and aborts/wraps safeExecFile', async () => {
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
    const fakeDb = { credentialRefs: [credA, { ...credA, id: 'cred-b', name: 'Override' }] } as unknown as PatchPilotDatabase;

    assert.deepEqual(resolveDiscoveryCredentialId(fakeDb, undefined), { credentialRefId: 'cred-a' });
    assert.deepEqual(resolveDiscoveryCredentialId(fakeDb, null), { credentialRefId: null });
    assert.deepEqual(resolveDiscoveryCredentialId(fakeDb, ''), { credentialRefId: null });
    assert.deepEqual(resolveDiscoveryCredentialId(fakeDb, 'cred-b'), { credentialRefId: 'cred-b' });
    const missing = resolveDiscoveryCredentialId(fakeDb, 'cred-missing');
    assert.equal(missing.credentialRefId, null);
    assert.ok(missing.error);

    const winCred: CredentialRef = { ...credA, id: 'cred-win', username: 'admin', domain: 'corp.local' };
    const httpCfg = buildWinRmConnectionConfig({ host: 'PC-01.corp.local', explicitPort: 445, ctx: { cred: winCred, secrets: { password: 'pw' }, hasSecret: true } });
    assert.deepEqual({ port: httpCfg.port, useSsl: httpCfg.useSsl, username: httpCfg.username }, { port: 5985, useSsl: false, username: 'admin@corp.local' });
    const tlsCfg = buildWinRmConnectionConfig({ host: 'PC-01.corp.local', explicitPort: 445, ctx: { cred: { ...winCred, useTls: true }, secrets: { password: 'pw' }, hasSecret: true } });
    assert.deepEqual({ port: tlsCfg.port, useSsl: tlsCfg.useSsl }, { port: 5986, useSsl: true });

    const script = buildStandaloneAgentScript();
    for (const pat of [/script\.length >= 12000/, /'-ExecutionPolicy', 'Bypass', '-File'/, /HardwareInformation\.qwMemorySize/, /Sort-Object -Property InstalledOn -Descending/, /execFileAsync\('rpm'/, /usedPercent:/, /postHeartbeatWithRetry/]) {
      assert.match(script, pat);
    }

    const ac = new AbortController();
    ac.abort();
    const scanAborted = await scanDomainAndNetwork({ mode: 'subnet', cidr: '10.0.0.0/24', maxHosts: 0, probePorts: true, timeoutMs: 200 }, [], ac.signal);
    assert.deepEqual({ aborted: scanAborted.aborted, totalFound: scanAborted.totalFound }, { aborted: true, totalFound: 0 });

    const okExec = await safeExecFile(process.execPath, ['-e', 'process.stdout.write("ready")']);
    assert.deepEqual({ ok: okExec.ok, exitCode: okExec.exitCode, stdout: okExec.stdout }, { ok: true, exitCode: 0, stdout: 'ready' });
    const failExec = await safeExecFile(process.execPath, ['-e', 'process.stderr.write("bad"); process.exit(42);']);
    assert.equal(failExec.ok, false);
    assert.equal(failExec.exitCode, 42);
    assert.equal(failExec.stderr, 'bad');
    const missingExec = await safeExecFile('nonexistent-patchpilot-binary-xyz', []);
    assert.equal(missingExec.exitCode, 'ENOENT');
  });

  it('probes SNMPv3 UDP & SSH TCP :port endpoints cleanly without hijacking LocalHostAdapter', async () => {
    assert.equal(isLocalHostAsset(makeAsset({ id: 'rem-conn', hostname: 'BRANCH-DC-01', ipAddresses: ['127.0.0.1'], connectorId: 'conn-branch' })), false);
    assert.equal(isLocalHostAsset(makeAsset({ id: 'direct-ssh', hostname: 'LOOPBACK-SSH', ipAddresses: ['127.0.0.1'], connectionMethod: 'SSH', connectorId: 'direct-probe' })), false);
    assert.equal(isLocalHostAsset(makeAsset({ id: 'real-local', hostname: os.hostname(), ipAddresses: ['127.0.0.1'], connectionMethod: 'Local Host Agent', connectorId: 'local-host' })), true);

    const adapter = new NetworkProbeAdapter();
    const udpServer = dgram.createSocket('udp4');
    const tcpServer = net.createServer((sock) => sock.end());
    const udpPort = await new Promise<number>((resolve, reject) => {
      udpServer.once('error', reject);
      udpServer.on('message', (_msg, rinfo) => udpServer.send(Buffer.from([0x30, 0x06, 0x02, 0x01, 0x03, 0x04, 0x01, 0x00]), rinfo.port, rinfo.address));
      udpServer.bind(0, '127.0.0.1', () => resolve((udpServer.address() as net.AddressInfo).port));
    });
    const tcpPort = await new Promise<number>((resolve, reject) => {
      tcpServer.once('error', reject);
      tcpServer.listen(0, '127.0.0.1', () => resolve((tcpServer.address() as net.AddressInfo).port));
    });

    try {
      const snmpAsset = makeAsset({ id: 'sw-snmp', hostname: 'CORE-SW-SNMP', assetType: 'Network Switch', connectionMethod: 'SNMPv3', ipAddresses: [`127.0.0.1:${udpPort}`] });
      const dummyUpd = makeUpdate({ id: 'u-ios', externalId: 'IOS-17.12', title: 'IOS XE Upgrade', updateType: 'Firmware', vendor: 'Cisco', targetVersion: '17.12.2' });

      assert.equal((await adapter.discover(snmpAsset)).reachable, true);
      const backup = await adapter.captureBackup(snmpAsset, 'Admin');
      assert.equal(backup.success, false);
      assert.match(backup.error || '', new RegExp(`UDP/${udpPort} reachable`));
      assert.match((await adapter.verify(snmpAsset, dummyUpd)).evidence, new RegExp(`UDP/${udpPort} responded`));

      const sshAsset = makeAsset({ id: 'srv-ssh', hostname: 'APP-SSH', assetType: 'Linux Server', connectionMethod: 'SSH', ipAddresses: [`127.0.0.1:${tcpPort}`] });
      assert.match((await adapter.verify(sshAsset, dummyUpd)).evidence, new RegExp(`TCP/${tcpPort} responded`));

      const multiIpAsset = makeAsset({ id: 'multi-ip', hostname: 'MULTI-IP-HOST', ipAddresses: ['127.0.0.1:1', `127.0.0.1:${tcpPort}`], connectionMethod: 'SSH', connectorId: 'direct-probe' });
      assert.equal((await adapter.discover(multiIpAsset)).reachable, true);
    } finally {
      await Promise.all([
        new Promise<void>((resolve) => udpServer.close(() => resolve())),
        new Promise<void>((resolve) => tcpServer.close(() => resolve())),
      ]);
    }
  });

  it('evaluates grouping rules, auto-group previews, AD OU hierarchy/security groups, conflicts, and filters', () => {
    assert.equal(extractOsFamily('Ubuntu 24.04.1 LTS'), 'Ubuntu Linux');
    assert.equal(extractOsFamily('Windows 11 Enterprise 23H2'), 'Windows 11');
    assert.equal(extractOsFamily('Unknown / Unscanned'), 'Unscanned');

    const host = makeAsset({ id: 'h1', hostname: 'FIN-PC-014.corp.local', ipAddresses: ['127.0.0.1', '192.168.42.19'] });
    assert.equal(extractSubnetCidr(host, 24), '192.168.42.0/24');
    assert.equal(extractSubnetCidr(host, 16), '192.168.0.0/16');
    assert.equal(extractHostnameSeries('FIN-PC-014.corp.local', 'alphaPrefix'), 'FIN-PC-*');
    assert.equal(extractHostnameSeries('FIN-PC-014.corp.local', 'firstSegment'), 'FIN-*');
    assert.equal(extractHostnameSeries('192.168.1.5', 'alphaPrefix'), 'IP-Only Hosts');

    const rule: AutoGroupRule = { id: 'agr-1', name: 'Finance Subnet', field: 'ip', op: 'cidrPrefix', pattern: '10.20.', targetGroup: 'Finance LAN', addTag: 'auto-fin', enabled: true, createdAt: new Date().toISOString() };
    const f1 = makeAsset({ id: 'a1', hostname: 'FIN-PC-01', ipAddresses: ['10.20.1.15'] });
    const f2 = makeAsset({ id: 'a2', hostname: 'FIN-PC-02', ipAddresses: ['10.20.1.16'], groupTag: 'Manual' });
    const f3 = makeAsset({ id: 'a3', hostname: 'HR-PC-01', ipAddresses: ['10.30.1.5'] });
    assert.equal(doesRuleMatchAsset(rule, f1), true);
    assert.equal(doesRuleMatchAsset(rule, f3), false);
    assert.equal(applySavedAutoGroupRules([rule], [f1, f2, f3], true).length, 1);
    assert.equal(f1.groupTag, 'Finance LAN');
    assert.deepEqual(f1.tags, ['auto-fin']);
    assert.equal(f2.groupTag, 'Manual');
    assert.equal(f3.groupTag, undefined);

    const b1 = makeAsset({ id: 'b1', hostname: 'WEB-01', groupTag: 'Old' });
    const b2 = makeAsset({ id: 'b2', hostname: 'DB-01' });
    const batch = applyAutoGroupAssignments([b1, b2], [
      { assetId: 'b1', groupTag: 'Web Servers', addTag: 'tier:web' },
      { assetId: 'b1', groupTag: 'Conflicting Group' },
      { assetId: 'missing-id', groupTag: 'Orphans' },
      { assetId: 'b2', groupTag: '   ' },
      { assetId: '', groupTag: 'Empty ID' },
      { assetId: 'b2', groupTag: 'Databases' },
    ]);
    assert.deepEqual({ updated: batch.updatedCount, groups: batch.groupCount, skipped: batch.skippedCount, conflicts: batch.conflictCount }, { updated: 2, groups: 2, skipped: 4, conflicts: 1 });
    assert.deepEqual(batch.skipped.map((s) => s.reason), ['duplicate_asset', 'missing_asset', 'blank_group', 'invalid_asset_id']);
    assert.deepEqual(batch.conflicts[0], { assetId: 'b1', hostname: 'WEB-01', firstGroup: 'Web Servers', conflictingGroup: 'Conflicting Group' });

    const prodCrit = makeAsset({ id: 'prod-crit', hostname: 'DB-PROD-01', assetType: 'Linux Server', osOrFirmwareVersion: 'Ubuntu 24.04 LTS', department: 'Core Banking', environment: 'Production', criticality: 'Critical' });
    const macLaptop = makeAsset({ id: 'mac-lt', hostname: 'ENG-MBP-11', assetType: 'macOS Laptop', osOrFirmwareVersion: 'macOS 15.2', department: 'Engineering', environment: 'Corporate', criticality: 'Medium' });
    const testLab = makeAsset({ id: 'test-vm', hostname: 'QA-VM-04', assetType: 'Virtual Machine', osOrFirmwareVersion: 'Windows 11 Pro', department: 'QA', environment: 'Lab', criticality: 'Low' });
    assert.equal(extractOsPlatform(macLaptop), 'macOS');
    assert.equal(classifyEnvironmentCriticalityGroup(prodCrit), 'Mission-Critical Production');
    assert.equal(classifyEnvironmentCriticalityGroup(testLab), 'Test & Validation (Lab)');
    assert.equal(buildAutoGroupPreview({ assets: [prodCrit, macLaptop, testLab], strategy: 'department', onlyUngrouped: true }).length, 3);
    assert.deepEqual(buildAutoGroupPreview({ assets: [prodCrit, testLab], strategy: 'environmentCriticality', onlyUngrouped: true }).map((b) => b.groupName).sort(), ['Mission-Critical Production', 'Test & Validation (Lab)']);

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
      'memberOf: CN=Patch-Group-A,OU=Groups,DC=corp,DC=local',
      'memberOf: CN=Finance-Workstations,OU=Groups,DC=corp,DC=local',
      'userAccountControl: 4096',
    ].join('\n');
    const entries = parseLdifComputerEntries(ldif);
    assert.equal(entries.length, 1);
    const ad = extractAdGroupingDetails(entries[0]);
    assert.equal(ad.ouGroup, 'HQ');
    assert.equal(ad.subGroup, 'Workstations / Finance, West');
    assert.equal(ad.ouPath, 'HQ / Workstations / Finance, West');
    assert.equal(ad.adSite, 'Building A - Floor 3');
    assert.equal(ad.adDepartment, 'Corporate Finance');
    assert.equal(ad.adManagedBy, 'Jane Doe');
    assert.deepEqual(ad.adGroups, ['Patch-Group-A', 'Finance-Workstations']);

    const assetA = makeAsset({ id: 'ad-a', hostname: 'FIN-WKS-01', groupTag: ad.ouGroup, subGroupTag: ad.subGroup, adMetadata: { ouPath: ad.ouPath, securityGroups: ad.adGroups } });
    const assetB = makeAsset({ id: 'ad-b', hostname: 'ENG-WKS-01', groupTag: 'HQ', subGroupTag: 'Engineering', adMetadata: { ouPath: 'HQ / Engineering', securityGroups: ['Patch-Group-A'] } });
    assert.deepEqual(groupAssets([assetA, assetB], 'groupHierarchy').map((b) => b.label), ['HQ › Engineering', 'HQ › Workstations / Finance, West']);
    const secBuckets = groupAssets([assetA, assetB], 'adSecurityGroup');
    assert.equal(secBuckets.find((b) => b.key === 'Patch-Group-A')?.assets.length, 2);
    assert.equal(secBuckets.find((b) => b.key === 'Finance-Workstations')?.assets.length, 1);
    assert.deepEqual(
      filterAssets([assetA, assetB], [], { search: '', assetType: 'ALL', groupTag: 'ALL', subGroupTag: 'Engineering', subnet: 'ALL', site: 'ALL', department: 'ALL', environment: 'ALL', criticality: 'ALL', health: 'ALL', support: 'ALL' }).map((a) => a.id),
      ['ad-b']
    );
  });

  it('parses POSIX SSH MOTD/RPM/Homebrew/Snap/Flatpak/macOS inventories and preserves df -P mount spaces', () => {
    assert.equal(parseHomebrewListOutput('git 2.47.1\npython@3.12 3.12.7\n', 'brew formula')[0]?.version, '2.47.1');
    assert.equal(parseSnapListOutput('Name   Version  Rev   Tracking  Publisher  Notes\nfirefox  134.0.2  5437  latest/stable  mozilla  -\n')[0]?.vendor, 'mozilla');
    assert.equal(parseFlatpakListOutput('org.mozilla.firefox\t134.0\tflathub\n')[0]?.source, 'flatpak list');

    const macParsed = parseSshInventoryOutput([
      'MAC_PRODUCT=macOS', 'MAC_VERSION=15.2', 'MAC_BUILD=24C101', '===PKG:MACAPP===',
      'Slack\t4.41.98\tcom.tinyspeck.slackmacgap\t/Applications/Slack.app',
      '===PKG:BREW===', 'jq 1.7.1', 'visual-studio-code 1.96.2',
    ].join('\n'));
    assert.equal(macParsed.osOrFirmwareVersion, 'macOS 15.2 (24C101)');
    assert.equal(macParsed.software.some((s) => s.name === 'Slack' && s.sourceCategory === 'On-Device'), true);
    assert.equal(macParsed.software.some((s) => s.name === 'visual-studio-code' && s.source === 'SSH brew list'), true);

    const motdRpm = parseSshInventoryOutput([
      '***************************************************************',
      'WARNING: Unauthorized access is prohibited.',
      'PP_UNAME=Linux 5.14.0-427.16.1.el9_4.x86_64 x86_64',
      'NAME="Rocky Linux"',
      'VERSION_ID="9.4"',
      '===PKG:RPM===',
      'openssl\t3.0.7-27.el9\tx86_64\tRocky Enterprise Software Foundation',
      'custom-local-pkg\t1.2.3-1\tnoarch\t(none)',
    ].join('\n'));
    assert.equal(motdRpm.osOrFirmwareVersion, 'Rocky Linux 9.4');
    assert.equal(motdRpm.software[1]?.vendor, 'RPM Vendor');

    const snapLinux = parseSshInventoryOutput([
      'PRETTY_NAME="Ubuntu 24.04.1 LTS"', '===PKG:APT===', 'openssl\t3.0.13-0ubuntu3.4\tamd64\tUbuntu Developers',
      '===PKG:SNAP===', 'Name   Version  Rev  Tracking  Publisher  Notes', 'code   1.96.0   178  latest/stable  vscode  classic',
    ].join('\n'));
    assert.equal(snapLinux.software[1]?.name, 'code');

    const vols = parsePosixDfOutput([
      'Filesystem     1024-blocks      Used Available Capacity  Mounted on',
      '/dev/disk3s5     971350180 123456789 847893391    13%    /Volumes/Macintosh HD',
      '/dev/disk4s1     209715200  52428800 157286400    25%    /Volumes/Corp Backup Drive',
    ].join('\n'), false);
    assert.deepEqual(vols.map((v) => v.mount), ['/Volumes/Macintosh HD', '/Volumes/Corp Backup Drive']);
  });

  it('normalizes remote Windows hardware/BIOS/PnP drivers/Store software and noisy WinGet/WUA pending updates', () => {
    const nowIso = new Date().toISOString();
    const normalized = normalizeRemoteWindowsCollectorPayload({
      ok: true, transport: 'WinRM', hostname: 'WIN-WS-01',
      hardware: {
        systemManufacturer: 'Dell Inc.', systemModel: 'OptiPlex 7010', osName: 'Microsoft Windows 11 Enterprise',
        osVersion: '10.0.22631', osBuild: '22631', osDisplayVersion: '23H2', biosVendor: 'Dell Inc.', biosVersion: '1.14.0', biosSerial: 'SERVICE-777',
        drivers: [
          { deviceName: 'Intel(R) Ethernet Connection I219-LM', deviceClass: 'Net', provider: 'Intel', driverVersion: '12.19.2.45', infName: 'oem12.inf' },
          { deviceName: 'Realtek High Definition Audio', deviceClass: 'MEDIA', provider: 'Realtek', driverVersion: '6.0.9600.1', infName: 'oem22.inf' },
        ],
        networkInfo: [{ name: 'Ethernet', ip: '10.10.20.55', mac: 'AA:BB:CC:DD:EE:01', speedMbps: 1000, status: 'Up' }],
      },
      software: [
        { name: 'Windows Hotfix KB5041585', version: 'KB5041585', vendor: 'Microsoft Corporation', source: 'Win32_QuickFixEngineering', sourceCategory: 'On-Device' },
        { name: 'Microsoft.VCLibs.140.00.UWPDesktop', version: '14.0.33728.0', vendor: 'Microsoft Corporation', source: 'Microsoft Store / Appx', sourceCategory: 'On-Device' },
        { name: 'Mozilla Firefox', version: '134.0.1', vendor: 'Mozilla', source: 'WinGet Package List', sourceCategory: 'Package Manager' },
      ],
    }, nowIso, 'WinRM Remote Collector');

    assert.equal(normalized.serialNumber, 'SERVICE-777');
    assert.equal(normalized.primaryMac, 'AA:BB:CC:DD:EE:01');
    assert.equal(normalized.hardware?.drivers?.[0].infName, 'oem12.inf');
    assert.equal(normalized.software.find((s) => s.name === 'Mozilla Firefox')?.sourceCategory, 'Package Manager');
    assert.equal(normalized.software.find((s) => s.name.includes('VCLibs'))?.sourceCategory, 'On-Device');

    const db = createLiveDatabase();
    const asset = makeAsset({ id: 'win-ws-1', hostname: 'WIN-WS-01', manufacturer: normalized.manufacturer!, model: normalized.model!, osOrFirmwareVersion: normalized.osOrFirmwareVersion!, hardware: normalized.hardware, lastCheckInAt: nowIso, lastScanAt: nowIso });
    db.assets = [asset];
    db.installedSoftware = normalized.software.map((s, i) => makeSoftware({ id: `sw-${i}`, assetId: asset.id, name: s.name, vendor: s.vendor, version: s.version, installDate: nowIso, source: s.source, sourceCategory: s.sourceCategory }));
    db.updates = [
      makeUpdate({ id: 'u-kb', externalId: 'KB5041585', bulletinId: 'KB5041585', title: 'Windows 11 KB5041585', targetVersion: '23H2' }),
      makeUpdate({ id: 'u-drv-net', externalId: 'DRV-I219', title: 'Intel Driver', updateType: 'Driver', affectedProducts: ['Ethernet Connection I219-LM'], targetVersion: '12.19.2.57' }),
      makeUpdate({ id: 'u-drv-aud', externalId: 'DRV-AUD', title: 'Realtek Audio', updateType: 'Driver', affectedProducts: ['Realtek High Definition Audio'], targetVersion: '6.0.9500.1' }),
      makeUpdate({ id: 'u-bios', externalId: 'BIOS-7010', title: 'OptiPlex 7010 BIOS', updateType: 'Firmware', affectedProducts: ['OptiPlex 7010 BIOS'], targetVersion: '1.18.0' }),
    ];
    assert.equal(assessAllAssetsAgainstUpdates(db), 4);
    assert.equal(db.assetUpdates.find((a) => a.updateId === 'u-kb')?.status, 'Compliant');
    assert.equal(db.assetUpdates.find((a) => a.updateId === 'u-drv-net')?.status, 'Pending');
    assert.equal(db.assetUpdates.find((a) => a.updateId === 'u-drv-aud')?.status, 'Compliant');
    assert.equal(db.assetUpdates.find((a) => a.updateId === 'u-bios')?.detectedVersion, '1.14.0');

    // Noisy WinGet tables (ANSI spinners, overflow, < prefixes) & WUA /Date() timestamps
    const noisyWinget = [
      '\x1b[36m   -\x1b[0m\r\x1b[36m   \\\x1b[0m\rName                                         Id                                   Version     Available    Source',
      '------------------------------------------------------------------------------------------------------------------------------',
      'Microsoft Visual C++ 2015-2022 Redistributa…  Microsoft.VCRedist.2015+.x64       14.38.33135  14.42.34433  winget',
      '7-Zip 23.01 (x64)                             7zip.7zip                          < 23.01.0    24.09        winget',
      '\x1b[32mPowerToys (Preview) x64\x1b[0m                       Microsoft.PowerToys                0.84.0       0.88.0       winget',
      'Some Unknown App                             Vendor.UnknownApp                  1.0.0        Unknown      winget',
      '3 upgrades available.',
    ].join('\r\n');
    const wg = parseWinGetUpgradeOutput(noisyWinget);
    assert.equal(wg.length, 3);
    assert.equal(wg[0].id, 'winget-microsoft.vcredist.2015-.x64');
    assert.equal(wg[1].currentVersion, '23.01.0');
    assert.equal(wg[2].title, 'PowerToys (Preview) x64');
    assert.deepEqual(parseWinGetUpgradeOutput(''), []);

    const wua = normalizeRawWindowsPendingUpdates([
      { title: 'Intel - Net - 12.19.2.60', updateId: 'aaaa1111-2222-3333-4444-555566667777', type: 2, categories: ['Drivers'], driverVerDate: '/Date(1760227200000)/', driverClass: 'Net' },
      { title: 'Dell Inc. - Firmware - 1.24.0', updateId: '55555555-aaaa-bbbb-cccc-666666666666', type: 2, categories: ['Firmware'], driverVerDate: '2025-09-01', rebootRequired: true },
    ]);
    assert.equal(wua[0].availableVersion, '2025-10-12');
    assert.equal(wua[1].category, 'Firmware');
    assert.equal(normalizeDateString('00000000000000.000000+000'), null);
    assert.equal(normalizeDateString('20251012000000.000000+000'), '2025-10-12');

    const psPending = buildPendingUpdatesPowerShellScript();
    assert.ok(psPending.length < 12000);
    assert.ok(psPending.includes('7971f918-a847-4430-9279-4a52d1efe18d') && psPending.includes('$srch.Online=$false') && !psPending.includes('`'));
  });

  it('tracks activities, redacts secrets, isolates tenants, enforces single active scan slot, and handles connector monotonicity/alerts', async () => {
    clearActivityForTests();
    const redacted = sanitizeActivityCommand('powershell.exe -AsPlainText MySecretPass! password=TopSecret123 Bearer abcdef1234567890');
    assert.ok(redacted && !redacted.includes('MySecretPass!') && !redacted.includes('TopSecret123') && !redacted.includes('abcdef1234567890') && redacted.includes('[REDACTED]'));

    const deployId = startActivity('tenant-single', { kind: 'deployment', title: 'Deploy KB5034441', targetLabel: '2 servers', currentStep: 'Staging' });
    assert.equal(getActiveScanTask('tenant-single'), null);
    const slot1 = reserveScanSlot('tenant-single');
    assert.equal(slot1.ok, true);
    assert.equal(reserveScanSlot('tenant-single').ok, false);

    const feedId = startActivity('tenant-single', { kind: 'feed-sync', title: 'Threat Sync', targetLabel: 'KEV', currentStep: 'Fetching' });
    const stepId = addActivityStep('tenant-single', feedId, { label: 'Scanning', command: 'Invoke-Command -> mis-041' });
    if (slot1.ok) slot1.release();
    assert.equal(getActiveScanTask('tenant-single')?.id, feedId);
    assert.equal(getActivitySnapshot('tenant-other').active.length, 0);

    updateActivityStep('tenant-single', feedId, stepId, { status: 'completed', detail: '42 apps' });
    setActivityProgress('tenant-single', feedId, { completedCount: 1 });
    assert.equal(requestStopActivity('tenant-other', feedId).found, false);

    const sig = getActivityAbortSignal('tenant-single', feedId);
    assert.ok(sig);
    assert.equal(requestStopActivity('tenant-single', feedId).found, true);
    assert.equal(isActivityCancelled('tenant-single', feedId), true);
    assert.equal(sig.aborted, true);
    assert.equal((await syncLiveVulnerabilityFeeds(createLiveDatabase(), sig)).stopped, true);

    finishActivity('tenant-single', feedId, 'warning', 'Stopped by user');
    finishActivity('tenant-single', deployId, 'completed', 'Deployed');
    assert.equal(getActivitySnapshot('tenant-single').recent.length, 2);
    assert.equal(reserveScanSlot('tenant-single').ok, true);

    const idB = startActivity('tenant-b', { kind: 'domain-scan', title: 'Domain Scan', targetLabel: '10.10.0.0/24', currentStep: 'Sweeping' });
    assert.equal(requestStopAllActive('tenant-b'), 1);
    assert.equal(isActivityCancelled('tenant-b', idB), true);
    clearActivityForTests();

    // Connector job partial/paused + Discovery clear + monotonic token versioning + stale heartbeat alert
    const now = new Date().toISOString();
    const db = createLiveDatabase();
    db.connectors = [makeConnector({ id: 'conn-branch', name: 'Branch Office Connector', site: 'Branch', status: 'Online', lastHeartbeatAt: new Date(Date.now() - 30 * 60_000).toISOString(), capabilities: ['SSH'], managedAssetCount: 2 })];
    const h1 = makeAsset({ id: 'a-1', hostname: 'HOST-1', connectorId: 'conn-branch', connectorHealth: 'Stale', discoveryError: 'Pending', lastScanAt: null });
    const h2 = makeAsset({ id: 'a-2', hostname: 'HOST-2' });
    db.assets = [h1, h2];
    db.deployments = [makeDeployment({ id: 'dep-conn', name: 'Branch Wave', status: 'Running', adapterMode: 'On-Premises Connector', createdAt: now, startedAt: now })];
    db.deploymentTargets = [makeDeploymentTarget({ id: 'dt-1', deploymentId: 'dep-conn', assetId: 'a-1', attempts: 1 }), makeDeploymentTarget({ id: 'dt-2', deploymentId: 'dep-conn', assetId: 'a-2', status: 'Skipped', lastError: 'Excluded' })];
    const deployJob = makeJob({ id: 'job-d', deploymentId: 'dep-conn', connectorId: 'conn-branch', jobType: 'Deployment', targetAssetIds: ['a-1'] });
    const discJob = makeJob({ id: 'job-disc', connectorId: 'conn-branch', state: 'Queued', targetAssetIds: ['a-1'], idempotencyKey: 'idem-disc' });
    db.jobs = [deployJob, discJob];

    applyConnectorJobResult(db, deployJob, 'Completed', 'Patched HOST-1');
    assert.equal(db.deployments[0].status, 'Partially Completed');
    assert.equal(db.auditLog[0].actorName, 'Branch Office Connector');
    db.deploymentTargets[1].status = 'Paused';
    applyConnectorJobResult(db, deployJob, 'Completed', 'Held HOST-2');
    assert.equal(db.deployments[0].status, 'Paused');
    assert.equal(db.deployments[0].completedAt, null);

    applyConnectorJobResult(db, discJob, 'Completed', 'SNMPv3 reachable');
    assert.equal(h1.connectorHealth, 'Healthy');
    assert.equal(h1.discoveryError, null);
    assert.ok(h1.lastScanAt);
    assert.equal(db.auditLog[0].action, 'CONNECTOR_DISCOVERY_COMPLETED');

    const connId = 'conn-edge-mono-1';
    try {
      assert.equal(registerConnectorInPlatform(connId, 't-mono', 'HQ'), 1);
      revokeConnectorInPlatform(connId, 't-mono');
      assert.equal(verifyConnectorRegistration(connId, 't-mono', 1), false);
      assert.equal(registerConnectorInPlatform(connId, 't-mono', 'HQ'), 2);
      assert.equal(verifyConnectorRegistration(connId, 't-mono', 2), true);
    } finally {
      removeConnectorFromPlatform(connId, 't-mono');
    }

    const parsedZeroTtl = verifyConnectorToken(issueConnectorToken('conn-x', 'HQ', 0, 'tenant-x', 1).token);
    assert.ok(parsedZeroTtl && parsedZeroTtl.exp - Date.now() >= 4 * 60_000);
    assert.equal(verifyConnectorToken(issueConnectorToken('conn-x', 'HQ', 60, 'tenant-x', 0).token), null);
    assert.ok(computeAlerts(db).some((a) => a.id === 'alr-conn-conn-branch' && /Stale Heartbeat/i.test(a.title)));
  });

  it('assesses fleet hardware, warranty, BIOS age & SMART health and validates warranty/EoL PATCH routes', async () => {
    const fixedNowMs = Date.parse('2026-12-25T12:00:00Z');
    const expiredAsset = makeAsset({
      id: 'hw-exp',
      hostname: 'OLD-SRV-01',
      warrantyEndDate: '2026-11-01',
      purchaseDate: '2020-01-15',
      supportStatus: 'End of Life',
      eolDate: '2026-10-14',
      hardware: makeHardware({
        osName: 'Windows Server 2016',
        osVersion: '10.0.14393',
        osBuild: '14393',
        kernelVersion: '10.0.14393',
        uptimeHours: 500,
        biosVersion: '1.2.0',
        biosReleaseDate: '2020-05-10',
        physicalDisks: [{ model: 'Samsung NVMe', mediaType: 'SSD', busType: 'NVMe', sizeGb: 512, serialNumber: 'SN-NVME-1', healthStatus: 'Degraded' }],
        disks: [{ mount: 'C:', device: 'Disk0', filesystem: 'NTFS', totalGb: 500, usedGb: 460, freeGb: 40, usedPercent: 92 }],
        collectedAt: '2026-12-25T00:00:00Z',
        collectionSources: ['WinRM'],
      }),
    });
    const expiringSoonAsset = makeAsset({
      id: 'hw-soon',
      hostname: 'LAPTOP-SOON-02',
      warrantyEndDate: '2027-02-15',
      purchaseDate: '2024-02-15',
      supportStatus: 'Supported',
      hardware: makeHardware({
        osName: 'Windows 11 Pro',
        osVersion: '10.0.22631',
        osBuild: '22631',
        kernelVersion: '10.0.22631',
        uptimeHours: 12,
        biosVersion: '2.1.0',
        biosReleaseDate: '2025-06-01',
        disks: [{ mount: 'C:', device: 'Disk0', filesystem: 'NTFS', totalGb: 500, usedGb: 150, freeGb: 350, usedPercent: 30 }],
        collectedAt: '2026-12-25T00:00:00Z',
        collectionSources: ['WinRM'],
      }),
    });

    const a1 = assessAssetHardwareLifecycle(expiredAsset, fixedNowMs);
    assert.equal(a1.warrantyStatus, 'Expired');
    assert.equal(a1.biosHealth, 'Outdated');
    assert.equal(a1.diskHealth, 'SMART Warning');
    assert.equal(a1.overallHealth, 'Action Required');

    const a2 = assessAssetHardwareLifecycle(expiringSoonAsset, fixedNowMs);
    assert.equal(a2.warrantyStatus, 'Expiring Soon');
    assert.equal(a2.biosHealth, 'Current');
    assert.equal(a2.diskHealth, 'Healthy');
    assert.equal(a2.overallHealth, 'Attention Needed');

    const fleet = summarizeFleetHardwareLifecycle([expiredAsset, expiringSoonAsset], fixedNowMs);
    assert.equal(fleet.warrantyExpiredCount, 1);
    assert.equal(fleet.warrantyExpiringSoonCount, 1);
    assert.equal(fleet.biosOutdatedCount, 1);
    assert.equal(fleet.lowDiskOrSmartCount, 1);
    assert.equal(fleet.actionRequiredCount, 1);

    // HTTP PATCH /api/assets/:id validates YYYY-MM-DD dates and persists valid warrantyEndDate / purchaseDate
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-hw-api-'));
    const prevDataDir = process.env.PATCHPILOT_DATA_DIR;
    const prevReqAuth = process.env.PATCHPILOT_REQUIRE_AUTH;
    const prevSecret = process.env.PATCHPILOT_SESSION_SECRET;
    process.env.PATCHPILOT_DATA_DIR = tmpDir;
    process.env.PATCHPILOT_REQUIRE_AUTH = '0';
    process.env.PATCHPILOT_SESSION_SECRET = crypto.randomBytes(24).toString('hex');

    const { DEFAULT_TENANT_ID, getTenantDatabase } = await import('../server/storage/index.ts');
    const { createAssetsRouter } = await import('../server/routes/assets/index.ts');
    const liveDb = getTenantDatabase(DEFAULT_TENANT_ID);
    const assetRow = makeAsset({ id: 'hw-api-1', hostname: 'API-HW-01' });
    liveDb.assets.push(assetRow);

    const app = express();
    app.use(express.json());
    app.use('/api', createAssetsRouter());
    const server = app.listen(0);
    try {
      await new Promise<void>((resolve) => server.once('listening', () => resolve()));
      const addr = server.address();
      assert.ok(addr && typeof addr === 'object');

      const badRes = await fetch(`http://127.0.0.1:${addr.port}/api/assets/hw-api-1`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ warrantyEndDate: 'not-a-date' }),
      });
      assert.equal(badRes.status, 400);

      const okRes = await fetch(`http://127.0.0.1:${addr.port}/api/assets/hw-api-1`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ warrantyEndDate: '2028-06-30', purchaseDate: '2025-06-30', eolDate: '2030-10-14' }),
      });
      assert.equal(okRes.status, 200);
      const body = (await okRes.json()) as { asset: { warrantyEndDate?: string; purchaseDate?: string; eolDate?: string } };
      assert.equal(body.asset.warrantyEndDate, '2028-06-30');
      assert.equal(body.asset.purchaseDate, '2025-06-30');
      assert.equal(body.asset.eolDate, '2030-10-14');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      closeSqlite();
      if (prevDataDir === undefined) delete process.env.PATCHPILOT_DATA_DIR;
      else process.env.PATCHPILOT_DATA_DIR = prevDataDir;
      if (prevReqAuth === undefined) delete process.env.PATCHPILOT_REQUIRE_AUTH;
      else process.env.PATCHPILOT_REQUIRE_AUTH = prevReqAuth;
      if (prevSecret === undefined) delete process.env.PATCHPILOT_SESSION_SECRET;
      else process.env.PATCHPILOT_SESSION_SECRET = prevSecret;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('passes static PowerShell lexer and WinRM helper safety checks across all remote and local scripts', async () => {
    const { WINRM_PS_CONFIG_PRELUDE, buildWinRmShortErrPs, buildWinRmTlsOptionsPs } = await import(
      '../server/remote-scan/context.ts'
    );
    const { buildPendingUpdatesPowerShellScript } = await import('../server/remote-scan/windowsPending.ts');
    const { buildRemoteWindowsDeployPsScript, buildRemoteWindowsVerifyPsScript } = await import(
      '../server/remote-scan/windowsDeploy.ts'
    );
    const { buildRemoteUninstallPowerShellScript } = await import('../server/remote-scan/windowsUninstall.ts');
    const { WINDOWS_HW_SCRIPT, WINDOWS_SOFTWARE_SCRIPT } = await import('../server/inventory/windowsScripts.ts');

    const lintPs = (label: string, code: string) => {
      const stack: string[] = [];
      let i = 0;
      let prevEnd: string | null = null;
      let line = 1;
      let prevLine = 0;
      while (i < code.length) {
        const c = code[i];
        const next = code[i + 1];
        if (c === '\n') { line++; i++; prevEnd = null; continue; }
        if (c === '\r') { i++; continue; }
        if (c === '#') { while (i < code.length && code[i] !== '\n') i++; prevEnd = null; continue; }
        if (c === '@' && (next === "'" || next === '"') && (code[i + 2] === '\n' || (code[i + 2] === '\r' && code[i + 3] === '\n'))) {
          const q = next;
          i += 2;
          let closed = false;
          while (i < code.length) {
            if (code[i] === '\n') {
              line++; i++;
              if (code[i] === q && code[i + 1] === '@') { i += 2; closed = true; break; }
              continue;
            }
            i++;
          }
          assert.ok(closed, `${label}:L${line} unclosed @${q} here-string`);
          prevEnd = 'quote'; prevLine = line; continue;
        }
        if (c === "'") {
          i++;
          while (i < code.length) {
            if (code[i] === "'") { if (code[i + 1] === "'") { i += 2; continue; } i++; break; }
            if (code[i] === '\n') line++;
            i++;
          }
          prevEnd = 'quote'; prevLine = line; continue;
        }
        if (c === '"') {
          i++;
          while (i < code.length) {
            if (code[i] === '`') { if (code[i + 1] === '\n') line++; i += 2; continue; }
            if (code[i] === '$' && code[i + 1] === '(') {
              i += 2; let d = 1;
              while (i < code.length && d > 0) {
                const sc = code[i];
                if (sc === '\n') { line++; i++; continue; }
                if (sc === "'") { i++; while (i < code.length) { if (code[i] === "'") { if (code[i + 1] === "'") { i += 2; continue; } i++; break; } if (code[i] === '\n') line++; i++; } continue; }
                if (sc === '"') { i++; while (i < code.length) { if (code[i] === '`') { i += 2; continue; } if (code[i] === '"') { i++; break; } if (code[i] === '\n') line++; i++; } continue; }
                if (sc === '(') d++; else if (sc === ')') d--;
                i++;
              }
              continue;
            }
            if (code[i] === '"') { i++; break; }
            if (code[i] === '\n') line++;
            i++;
          }
          prevEnd = 'quote'; prevLine = line; continue;
        }
        if (prevEnd === 'quote' && prevLine === line) {
          assert.ok(c !== '$' && !/[A-Za-z_]/.test(c), `${label}:L${line} glued token after quote: ${code.slice(Math.max(0, i - 25), i + 25)}`);
        }
        if (c === ' ' || c === '\t') { prevEnd = null; i++; continue; }
        assert.ok(!(c === '&' && next === '&') && !(c === '|' && next === '|'), `${label}:L${line} invalid PS 5.1 operator ${c}${next}`);
        if (c === '(' && code[i - 1] !== '$' && code[i - 1] !== '@') {
          assert.doesNotMatch(code.slice(i + 1, i + 18), /^\s*(if|foreach|try|switch|while|for)\s*[\(\{]/i, `${label}:L${line} control flow inside (...) without $ or @ subexpression`);
        }
        if (c === '{' || c === '(' || c === '[') { stack.push(c); prevEnd = null; i++; continue; }
        if (c === '}' || c === ')' || c === ']') {
          const top = stack.pop();
          const exp = top === '{' ? '}' : top === '(' ? ')' : top === '[' ? ']' : null;
          assert.equal(c, exp, `${label}:L${line} unmatched '${c}'`);
          prevEnd = 'close'; prevLine = line; i++; continue;
        }
        prevEnd = null; i++;
      }
      assert.equal(stack.length, 0, `${label}: unclosed delimiter(s): ${stack.join('')}`);
    };

    assert.ok(WINRM_PS_CONFIG_PRELUDE.endsWith('\n'));
    assert.ok(buildWinRmShortErrPs().endsWith('\n'));
    assert.ok(buildWinRmTlsOptionsPs().endsWith('\n'));

    for (const [label, script] of [
      ['hw', WINDOWS_HW_SCRIPT],
      ['sw', WINDOWS_SOFTWARE_SCRIPT],
      ['pending', buildPendingUpdatesPowerShellScript()],
      ['deploy', buildRemoteWindowsDeployPsScript()],
      ['verify', buildRemoteWindowsVerifyPsScript()],
      ['uninstall', buildRemoteUninstallPowerShellScript()],
    ] as const) {
      lintPs(label, script);
      if (label !== 'hw' && label !== 'sw') {
        assert.match(script, /0x800b010f'(?:\r?\n)+\$/, `${label}: missing newline after $winrmCertErrRx`);
      }
    }

    for (const rel of ['server/engine/preInstallChecks.ts', 'server/engine/rebootOrchestration.ts']) {
      const src = fs.readFileSync(rel, 'utf8');
      assert.match(src, /buildWinRmTlsOptionsPs/, `${rel} must reuse buildWinRmTlsOptionsPs`);
      assert.match(src, /winrmSessOptTlsFallback/, `${rel} must retry HTTPS WinRM with TLS cert-skip fallback`);
    }
  });

  it('distinguishes real Windows auth failures from network/service/TLS errors and aligns WinRM auth negotiation order', async () => {
    const { isWindowsAuthFailureError } = await import('../server/remote-scan/context.ts');

    for (const authMsg of [
      'WinRM/Kerberos(PC-01): Access is denied',
      'CIM/Dcom(PC-01): 0x80070005',
      'Logon failure: unknown user name or bad password (0x8007052e)',
      '0x80090311 No authority could be contacted',
      'Access was denied on PC-01 using the provided login.',
      'Windows could not verify this login against the domain for PC-01.',
    ]) {
      assert.equal(isWindowsAuthFailureError(authMsg), true, `Expected auth failure for: ${authMsg}`);
    }

    for (const nonAuthMsg of [
      'WinRM/Default(PC-01): cannot connect to the destination',
      'Timed out waiting for a response from PC-01.',
      'CIM/Dcom(PC-01): The RPC server is unavailable (0x800706ba)',
      'TLS certificate validation failed for PC-01:5986',
      'Windows rejected direct IP/NTLM authentication for 10.0.0.10.',
      '',
    ]) {
      assert.equal(isWindowsAuthFailureError(nonAuthMsg), false, `Expected non-auth error for: ${nonAuthMsg}`);
    }

    const winInvSrc = fs.readFileSync('server/remote-scan/windowsInventory.ts', 'utf8');
    assert.match(
      winInvSrc,
      /else\{@\('Kerberos','Negotiate','Default'\)\}/,
      'windowsInventory.ts must try Kerberos, Negotiate, and Default when authMode is Default'
    );

    const adSrc = fs.readFileSync('server/domain-scan/adLdap.ts', 'utf8');
    assert.match(adSrc, /whenChanged = \$\(if .*try \{ \(\[DateTime\]\$p\["whenchanged"\]\[0\]\)/, 'adLdap.ts must guard whenChanged DateTime cast');
    assert.match(adSrc, /isLdapAuthFailure\(cleanErr\)/, 'adLdap.ts must gate ldapsearch auth failure callback');
    assert.match(adSrc, /isLdapAuthFailure\(parsed\.error\)/, 'adLdap.ts must gate PowerShell AD auth failure callback');

    for (const rel of ['server/engine/localUninstallExecutor.ts', 'server/services/agentScript.ts']) {
      const src = fs.readFileSync(rel, 'utf8');
      assert.match(src, /\$st\.known\s*-and\s*\$st\.applied\s*-and\s*\$st\.uninstallable\s*-ne\s*0\s*-and\s*\$prod\s*-and\s*\$pat/, `${rel} must guard MSIPATCHREMOVE on known state and non-empty GUIDs`);
    }

    const netProbeSrc = fs.readFileSync('server/remote-scan/networkProbes.ts', 'utf8');
    assert.match(netProbeSrc, /credentialVerified:\s*isAuthError\s*\?\s*false\s*:\s*response\.statusCode\s*<\s*400\s*\?\s*true\s*:\s*undefined/, 'networkProbes.ts must not mark API tokens Verified on 404/429 or Failed on 5xx');

    const appActionsSrc = fs.readFileSync('src/utils/appActions.ts', 'utf8');
    assert.ok(!appActionsSrc.includes('patchpilot_setup_dismissed_'), 'appActions.ts must clear patchpilot_setup_startup_ rather than stale key');

    for (const rel of [
      'server/remote-scan/windowsInventory.ts',
      'server/remote-scan/windowsUninstall.ts',
      'server/remote-scan/windowsDeploy.ts',
      'server/remote-scan/windowsPending.ts',
    ]) {
      const src = fs.readFileSync(rel, 'utf8');
      assert.doesNotMatch(
        src,
        /New-CimSessionOption[^\n]*-Protocol\s+\w+[^\n]*-(?:UseSsl|SkipCACheck|SkipCNCheck|SkipRevocationCheck)/i,
        `${rel} must not mix -Protocol with WSManParameterSet flags on New-CimSessionOption (PS 5.1 parameter-set error)`
      );
      assert.doesNotMatch(
        src,
        /New-CimSessionOption[^\n]*-(?:UseSsl|SkipCACheck|SkipCNCheck|SkipRevocationCheck)[^\n]*-Protocol\s+/i,
        `${rel} must not mix WSManParameterSet flags with -Protocol on New-CimSessionOption (PS 5.1 parameter-set error)`
      );
      assert.doesNotMatch(src, /ProgramData['"]?\s*['"]?PatchPilot|\\PatchPilot\\tmp/i, `${rel} must not create persistent ProgramData\\PatchPilot folders on remote PCs`);
      assert.doesNotMatch(src, /patchpilot-dep-/i, `${rel} must use neutral short temp directory names on remote PCs`);
      assert.doesNotMatch(src, /\bPatchPilot(?:WUA|WGDep|Uninst|CimUn)_/i, `${rel} must use neutral short scheduled task names on remote PCs`);
      assert.doesNotMatch(src, /\s\/l\*v\b|\s\/logpath:/i, `${rel} must not write installer log files onto remote PCs`);
    }

    for (const rel of [
      'server/remote-scan/windowsPending.ts',
      'server/remote-scan/windowsDeploy.ts',
      'server/remote-scan/windowsUninstall.ts',
    ]) {
      const src = fs.readFileSync(rel, 'utf8');
      assert.match(src, /schtasks\.exe\s+\/End\s+\/TN\s+\$(?:tn|taskName)[^;]*;\s*&\s*schtasks\.exe\s+\/Delete\s+\/TN\s+\$(?:tn|taskName)\s+\/F/i, `${rel} must call schtasks /End before /Delete in cleanup`);
    }
  });
});
