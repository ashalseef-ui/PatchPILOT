import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import net from 'node:net';
import os from 'node:os';
import { describe, it } from 'node:test';
import {
  CREDENTIAL_PROTOCOL_CATALOG, buildVaultedSecretPayload, computeCredentialRotationHealth,
  doesAssetMatchCredential, getProtocolDefinition, hasRequiredSecretsForProtocol,
  sanitizePrivilegeEscalation, sanitizeSnmpV3Config,
} from '../shared/credentials.ts';
import type { AutoGroupRule, DomainDiscoveredHost } from '../shared/types.ts';
import {
  NetworkProbeAdapter, compareComparableVersions, compareLooseVersions,
  doesAssetMatchAffectedProduct, extractFixedVersionFromText, findExactInstalledPackage,
  isComparableVersion, isLocalHostAsset, isValidDebianPackageName, UNSPECIFIED_TARGET_VERSION,
} from '../server/adapters.ts';
import { assessAllAssetsAgainstUpdates } from '../server/feeds.ts';
import {
  extractAdGroupingDetails, findMatchingAdEntries, indexAdDiscoveredEntry, inferAssetType, parseLdifComputerEntries,
} from '../server/domainScan.ts';
import { parseFlatpakListOutput, parseHomebrewListOutput, parseSnapListOutput } from '../server/inventory/posix.ts';
import {
  buildPendingUpdatesPowerShellScript, buildRemoteUninstallPowerShellScript, buildSnmpV2cSysDescrPacket,
  discoverRemoteAssetWithCredential, formatFriendlyWindowsScanError, isSafeRemoteHost, isSafeRemoteUsername,
  normalizeRawWindowsPendingUpdates, normalizeRemoteWindowsCollectorPayload, parseSnmpV2cSysDescrResponse,
  parseSshInventoryOutput, parseWinGetUpgradeOutput,
} from '../server/remoteScan.ts';
import {
  addActivityStep, clearActivityForTests, finishActivity, getActivityAbortSignal, getActivitySnapshot,
  isActivityCancelled, requestStopActivity, requestStopAllActive, sanitizeActivityCommand,
  setActivityProgress, startActivity, updateActivityStep,
} from '../server/activityTracker.ts';
import { applySavedAutoGroupRules, doesRuleMatchAsset } from '../server/groupRules.ts';
import { validateSafeHttpsUrl } from '../server/sso.ts';
import {
  buildAutoGroupPreview, classifyEnvironmentCriticalityGroup, extractOsPlatform, filterAssets, groupAssets,
} from '../src/utils/assetManagement.ts';
import { applyConnectorJobResult } from '../server/engine.ts';
import { buildWindowsSilentUninstallCommand } from '../shared/uninstall.ts';
import { createLiveDatabase } from '../server/seed.ts';
import {
  makeAsset, makeConnector, makeDeployment, makeDeploymentTarget, makeDomainHost, makeJob, makeSoftware, makeUpdate,
} from './testFixtures.ts';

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
    assert.equal(findExactInstalledPackage(packages, { affectedProducts: ['Authentication Gateway'] }), undefined);
    // Exact package match strips Debian architecture suffix
    assert.equal(findExactInstalledPackage(packages, { affectedProducts: ['OpenSSL'] })?.name, 'openssl:amd64');
    assert.equal(extractFixedVersionFromText('Upgrade to version 2.4.58 or later to mitigate.'), '2.4.58');
    assert.equal(extractFixedVersionFromText('Apply mitigations per vendor instructions.'), null);
  });

  it('avoids noisy manufacturer, generic platform, and substring matches in assessAllAssetsAgainstUpdates', () => {
    const nowIso = new Date().toISOString();
    const winHost = makeAsset({ id: 'win-1', hostname: 'LAPTOP-01', lastCheckInAt: nowIso, lastScanAt: nowIso });
    const linuxHost = makeAsset({ id: 'lin-1', hostname: 'WEB-01', assetType: 'Linux Server', manufacturer: 'HP', model: 'ProLiant DL380', osOrFirmwareVersion: 'Ubuntu 24.04.1 LTS', lastCheckInAt: nowIso, lastScanAt: nowIso });
    const fwHost = makeAsset({ id: 'fw-1', hostname: 'FG-EDGE-01', assetType: 'Firewall', manufacturer: 'Fortinet', model: 'FortiGate 60F', osOrFirmwareVersion: 'FortiOS 7.2.4', lastCheckInAt: nowIso, lastScanAt: nowIso });

    assert.equal(doesAssetMatchAffectedProduct(winHost, 'Windows'), false);
    assert.equal(doesAssetMatchAffectedProduct(winHost, 'Dell'), false);
    assert.equal(doesAssetMatchAffectedProduct(winHost, 'Windows 10'), false);
    assert.equal(doesAssetMatchAffectedProduct(winHost, 'Windows 11'), true);
    assert.equal(doesAssetMatchAffectedProduct(linuxHost, 'Linux'), false);

    const db = createLiveDatabase();
    db.assets = [winHost, linuxHost, fwHost];
    db.installedSoftware = [
      makeSoftware({ id: 'sw-at', assetId: linuxHost.id, name: 'at', vendor: 'Debian', version: '3.2.5', installDate: nowIso }),
      makeSoftware({ id: 'sw-curl', assetId: linuxHost.id, name: 'curl', vendor: 'Debian', version: '8.5.0', installDate: nowIso }),
      makeSoftware({ id: 'sw-nginx', assetId: linuxHost.id, name: 'nginx', vendor: 'Debian', version: '1.26.1', installDate: nowIso }),
    ];

    const mkAppUpd = (id: string, externalId: string, title: string, affectedProducts: string[], targetVersion: string, extra = {}) =>
      makeUpdate({ id, externalId, title, updateType: 'Application Update', vendor: 'Vendor', cves: ['CVE-2026-1000'], affectedProducts, targetVersion, releaseDate: nowIso, downloadSizeMb: 10, ...extra });

    db.updates = [
      mkAppUpd('u-noise-1', 'CVE-NOISE-1', 'Authentication Bypass in Generic Linux Appliance', ['Linux', 'Acme Appliance'], '2.0.0'),
      mkAppUpd('u-noise-2', 'CVE-NOISE-2', 'Dell Printer Spooler Issue for Windows', ['Dell', 'Dell LaserJet 9000', 'Windows'], '4.1.0', { vendor: 'Dell' }),
      mkAppUpd('u-curl', 'CVE-CURL-1', 'curl Buffer Overflow', ['curl'], '8.6.0'),
      mkAppUpd('u-nginx', 'CVE-NGINX-1', 'nginx HTTP/2 Fix', ['nginx'], '1.24.0'),
      mkAppUpd('u-curl-kev', 'CVE-CURL-KEV', 'curl KEV Advisory', ['curl'], UNSPECIFIED_TARGET_VERSION),
      mkAppUpd('u-forti', 'CVE-FORTI-1', 'FortiOS Auth Advisory', ['FortiOS'], '7.2.8'),
    ];

    assert.equal(assessAllAssetsAgainstUpdates(db), 4);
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

describe('Network Designer & SaaS Control Plane Hardening', () => {
  it('probes SNMPv3 over UDP and respects explicit :port across NetworkProbeAdapter methods', async () => {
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
      const dummyUpd = makeUpdate({
        id: 'u-ios', externalId: 'IOS-17.12', title: 'IOS XE Upgrade', updateType: 'Firmware', vendor: 'Cisco',
        category: 'Firmware', bulletinId: 'CSC-99', cves: [], affectedProducts: ['IOS XE'], targetVersion: '17.12.2',
        releaseDate: '2026-12-01T00:00:00.000Z', downloadSizeMb: 50, rebootRequired: true, serviceDisruption: true,
      });

      assert.equal((await adapter.discover(snmpAsset)).reachable, true);
      const backup = await adapter.captureBackup(snmpAsset, 'Admin');
      assert.equal(backup.success, false);
      assert.match(backup.error || '', new RegExp(`UDP/${udpPort} reachable`));

      assert.match((await adapter.verify(snmpAsset, dummyUpd)).evidence, new RegExp(`UDP/${udpPort} responded`));

      const sshAsset = makeAsset({ id: 'srv-ssh', hostname: 'APP-SSH', assetType: 'Linux Server', connectionMethod: 'SSH', ipAddresses: [`127.0.0.1:${tcpPort}`] });
      assert.match((await adapter.verify(sshAsset, dummyUpd)).evidence, new RegExp(`TCP/${tcpPort} responded`));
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
    indexAdDiscoveredEntry(adEntriesByIp, adEntriesByName, makeDomainHost({ id: 'disc-ad-1', ip: null }));

    const matchedByRdns = findMatchingAdEntries(adEntriesByIp, adEntriesByName, '10.20.0.15', 'app-01.corp.local');
    assert.equal(matchedByRdns.length, 1);
    assert.equal(matchedByRdns[0].id, 'disc-ad-1');

    assert.equal(findMatchingAdEntries(adEntriesByIp, adEntriesByName, '10.20.0.15', 'APP-01').length, 1);
  });

  it('aggregates partially completed, paused, and connector-named audits in applyConnectorJobResult', () => {
    const db = createLiveDatabase();
    const now = new Date().toISOString();
    db.connectors = [makeConnector({ id: 'conn-branch', name: 'Branch Office Connector', site: 'Branch', hostname: 'conn-br-01', version: '1.2.0', tokenExpiresAt: now, lastHeartbeatAt: now, capabilities: ['SSH'], managedAssetCount: 2 })];
    db.assets = [makeAsset({ id: 'a-1', hostname: 'HOST-1' }), makeAsset({ id: 'a-2', hostname: 'HOST-2' })];
    db.deployments = [makeDeployment({ id: 'dep-conn', name: 'Branch Wave', updateId: 'u-1', ringId: 'ring-pilot', status: 'Running', adapterMode: 'On-Premises Connector', createdAt: now, startedAt: now, rollbackPlan: 'Revert', validationSummary: '2 targets' })];
    db.deploymentTargets = [
      makeDeploymentTarget({ id: 'dt-c1', deploymentId: 'dep-conn', assetId: 'a-1', attempts: 1 }),
      makeDeploymentTarget({ id: 'dt-c2', deploymentId: 'dep-conn', assetId: 'a-2', status: 'Skipped', lastError: 'Excluded' }),
    ];
    const job = makeJob({ id: 'job-1', deploymentId: 'dep-conn', connectorId: 'conn-branch', jobType: 'Deployment', targetAssetIds: ['a-1'], createdAt: now, updatedAt: now });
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
      'http://login.example.com', 'https://localhost/auth', 'https://127.0.0.1/auth',
      'https://169.254.169.254/latest', 'https://10.0.0.5/oidc', 'https://idp.internal/realms/main',
    ]) {
      await assert.rejects(validateSafeHttpsUrl(unsafe, 'OIDC Issuer URL'));
    }
  });

  it('prevents remote/direct-probe assets from being hijacked by LocalHostAdapter and supports multi-IP fallback', async () => {
    assert.equal(isLocalHostAsset(makeAsset({ id: 'rem-conn', hostname: 'BRANCH-DC-01', ipAddresses: ['127.0.0.1'], connectorId: 'conn-branch' })), false);
    assert.equal(isLocalHostAsset(makeAsset({ id: 'direct-ssh', hostname: 'LOOPBACK-SSH', ipAddresses: ['127.0.0.1'], connectionMethod: 'SSH', connectorId: 'direct-probe' })), false);
    assert.equal(isLocalHostAsset(makeAsset({ id: 'real-local', hostname: os.hostname(), ipAddresses: ['127.0.0.1'], connectionMethod: 'Local Host Agent', connectorId: 'local-host' })), true);

    const tcpServer = net.createServer((s) => s.end());
    await new Promise<void>((resolve) => tcpServer.listen(0, '127.0.0.1', () => resolve()));
    const tcpPort = (tcpServer.address() as net.AddressInfo).port;
    try {
      const adapter = new NetworkProbeAdapter();
      const multiIpAsset = makeAsset({ id: 'multi-ip', hostname: 'MULTI-IP-HOST', ipAddresses: ['127.0.0.1:1', `127.0.0.1:${tcpPort}`], connectionMethod: 'SSH', connectorId: 'direct-probe' });
      assert.equal((await adapter.discover(multiIpAsset)).reachable, true);
    } finally {
      await new Promise<void>((resolve) => tcpServer.close(() => resolve()));
    }
  });

  it('updates asset health and clears discoveryError when a connector Discovery job completes', () => {
    const now = new Date().toISOString();
    const asset = makeAsset({ id: 'a-disc-1', hostname: 'BRANCH-SW-01', connectorId: 'conn-branch', connectorHealth: 'Stale', discoveryError: 'Pending connector Discovery job', lastScanAt: null });
    const db = createLiveDatabase();
    db.assets = [asset];
    db.connectors = [makeConnector({ id: 'conn-branch', name: 'Branch Office Connector', site: 'Branch', hostname: 'conn-br-01', tokenExpiresAt: now, lastHeartbeatAt: now })];
    const discJob = makeJob({ id: 'job-disc-1', connectorId: 'conn-branch', state: 'Queued', targetAssetIds: ['a-disc-1'], idempotencyKey: 'idem-disc-1', maxRetries: 2, createdAt: now, updatedAt: now });
    db.jobs = [discJob];

    applyConnectorJobResult(db, discJob, 'Completed', 'SNMPv3 UDP/161 reachable inside Branch LAN');
    assert.equal(asset.connectorHealth, 'Healthy');
    assert.equal(asset.discoveryError, null);
    assert.ok(asset.lastScanAt);
    assert.equal(db.auditLog[0].action, 'CONNECTOR_DISCOVERY_COMPLETED');
    assert.equal(db.auditLog[0].actorName, 'Branch Office Connector');
  });
});

describe('Enterprise Credential Manager protocols & helpers (shared/credentials.ts)', () => {
  it('exposes streamlined 8-protocol catalog across 4 infrastructure categories', () => {
    assert.equal(CREDENTIAL_PROTOCOL_CATALOG.length, 8);
    const categories = new Set(CREDENTIAL_PROTOCOL_CATALOG.map((p) => p.category));
    assert.deepEqual(Array.from(categories).sort(), ['API & Cloud', 'Linux / Unix', 'Network / SNMP', 'Windows / AD'].sort());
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
    assert.equal(hasRequiredSecretsForProtocol('Domain User / Password', { password: 'DomainPass#123' }).ok, true);

    const sshMissing = hasRequiredSecretsForProtocol('SSH Ed25519', { passphrase: 'p' });
    assert.equal(sshMissing.ok, false);
    assert.match(sshMissing.missingLabels[0], /Ed25519 Private Key/);

    assert.equal(hasRequiredSecretsForProtocol('SSH Ed25519', { privateKeyPem: '-----BEGIN OPENSSH PRIVATE KEY-----\nTEST\n-----END OPENSSH PRIVATE KEY-----', escalationPassword: 'sudo-secret' }).ok, true);

    const authPrivMissing = hasRequiredSecretsForProtocol('SNMPv3', { authPassphrase: 'auth-passphrase-1' }, sanitizeSnmpV3Config({ securityLevel: 'authPriv', authProtocol: 'SHA-256', privProtocol: 'AES-128' }));
    assert.equal(authPrivMissing.ok, false);
    assert.match(authPrivMissing.missingLabels.join(' '), /Privacy Encryption Key/);

    assert.equal(hasRequiredSecretsForProtocol('SNMPv3', { authPassphrase: 'auth-passphrase-1' }, sanitizeSnmpV3Config({ securityLevel: 'authNoPriv', authProtocol: 'SHA-256' })).ok, true);
    assert.equal(hasRequiredSecretsForProtocol('Vendor API Token', {}).ok, false);

    // Backward-compatible legacy secret mapping
    const legacyMapped = buildVaultedSecretPayload({ protocol: 'Vendor API Token', secretMaterial: 'tok_live_12345' });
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

    assert.equal(computeCredentialRotationHealth({ rotatedAt: rotatedCurrent, rotationIntervalDays: 90, secretPresent: true }, baseNow).status, 'Current');
    assert.equal(computeCredentialRotationHealth({ rotatedAt: rotatedDueSoon, rotationIntervalDays: 90, secretPresent: true }, baseNow).status, 'Due Soon');
    assert.equal(computeCredentialRotationHealth({ rotatedAt: rotatedOverdue, rotationIntervalDays: 90, secretPresent: true }, baseNow).status, 'Overdue');
    assert.equal(computeCredentialRotationHealth({ rotatedAt: rotatedOverdue, rotationIntervalDays: 0, secretPresent: true }, baseNow).status, 'Manual');
    assert.equal(computeCredentialRotationHealth({ rotatedAt: rotatedCurrent, rotationIntervalDays: 90, secretPresent: false }, baseNow).status, 'Missing Secret');

    const linuxProd = makeAsset({ id: 'lin-prod', hostname: 'APP-01', assetType: 'Linux Server', connectionMethod: 'SSH', site: 'DC-East', environment: 'Production' });
    const linuxCorp = makeAsset({ id: 'lin-corp', hostname: 'LAB-01', assetType: 'Linux Server', connectionMethod: 'SSH', site: 'HQ', environment: 'Corporate' });
    const winProd = makeAsset({ id: 'win-prod', hostname: 'DC-01', assetType: 'Windows Server', connectionMethod: 'AD / WinRM', site: 'DC-East', environment: 'Production' });

    const sshCred = { protocol: 'SSH Ed25519' as const, targetAssetTypes: ['Linux Server' as const], targetSites: ['DC-East'], scope: 'Production Linux Servers' };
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
      'dn: CN=APP-01,OU=Servers,DC=corp,DC=local', 'name: APP-01', 'dNSHostName: app-01.corp.local',
      'operatingSystem: Windows Server 2022 Standard', 'operatingSystemVersion: 10.0 (20348)', 'userAccountControl: 4096', '',
      'dn: CN=OLD-PC,OU=Archive,DC=corp,DC=local', 'name: OLD-PC', 'userAccountControl: 4098',
    ].join('\n');
    const comps = parseLdifComputerEntries(ldif);
    assert.equal(comps.length, 2);
    assert.equal(comps[0].dnsHostName, 'app-01.corp.local');
    assert.equal(comps[0].disabled, false);
    assert.equal(comps[1].disabled, true);

    const pkt = buildSnmpV2cSysDescrPacket('public-ro', 0x2001);
    assert.equal(pkt[0], 0x30);
    const oid = Buffer.from([0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00]);
    const val = Buffer.from([0x04, 0x09, ...Buffer.from('Linux 6.8', 'utf8')]);
    const inner = Buffer.concat([
      Buffer.from([0x02, 0x01, 0x01]), Buffer.from([0x02, 0x01, 0x00]), Buffer.from([0x02, 0x01, 0x00]),
      Buffer.from([0x30, oid.length + val.length + 2, 0x30, oid.length + val.length, ...oid, ...val]),
    ]);
    const resp = Buffer.from([0x30, inner.length + 2 + 5, 0x02, 0x01, 0x01, 0x04, 0x02, 0x72, 0x6f, 0xa2, inner.length, ...inner]);
    const decoded = parseSnmpV2cSysDescrResponse(resp);
    assert.equal(decoded.ok, true);
    assert.equal(decoded.sysDescr, 'Linux 6.8');

    const metaAsset = makeAsset({ id: 'meta-blocked', hostname: '169.254.169.254', ipAddresses: ['169.254.169.254'] });
    const blocked = await discoverRemoteAssetWithCredential(metaAsset, null, async () => { throw new Error('should not call fallback'); });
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

    const snapApps = parseSnapListOutput('Name   Version  Rev   Tracking  Publisher  Notes\nfirefox  134.0.2  5437  latest/stable  mozilla  -\n');
    assert.equal(snapApps.length, 1);
    assert.equal(snapApps[0].name, 'firefox');
    assert.equal(snapApps[0].vendor, 'mozilla');

    const flatApps = parseFlatpakListOutput('org.mozilla.firefox\t134.0\tflathub\n');
    assert.equal(flatApps.length, 1);
    assert.equal(flatApps[0].source, 'flatpak list');

    const macParsed = parseSshInventoryOutput([
      'MAC_PRODUCT=macOS', 'MAC_VERSION=15.2', 'MAC_BUILD=24C101', '===PKG:MACAPP===',
      'Slack\t4.41.98\tcom.tinyspeck.slackmacgap\t/Applications/Slack.app',
      'Google Chrome\t132.0.6834.110\tcom.google.Chrome\t/Applications/Google Chrome.app',
      '===PKG:BREW===', 'jq 1.7.1', 'visual-studio-code 1.96.2',
    ].join('\n'));
    assert.equal(macParsed.osOrFirmwareVersion, 'macOS 15.2 (24C101)');
    assert.equal(macParsed.software.length, 4);
    assert.equal(macParsed.software.some((s) => s.name === 'Slack' && s.sourceCategory === 'On-Device'), true);
    assert.equal(macParsed.software.some((s) => s.name === 'visual-studio-code' && s.source === 'SSH brew list'), true);

    const linuxParsed = parseSshInventoryOutput([
      'PRETTY_NAME="Ubuntu 24.04.1 LTS"', '===PKG:APT===', 'openssl\t3.0.13-0ubuntu3.4\tamd64\tUbuntu Developers',
      '===PKG:SNAP===', 'Name   Version  Rev  Tracking  Publisher  Notes', 'code   1.96.0   178  latest/stable  vscode  classic',
    ].join('\n'));
    assert.equal(linuxParsed.osOrFirmwareVersion, 'Ubuntu 24.04.1 LTS');
    assert.equal(linuxParsed.software.length, 2);
    assert.equal(linuxParsed.software[1].name, 'code');
  });

  it('groups endpoints cleanly by department, OS platform, criticality, and prod-vs-test rules', () => {
    const prodCrit = makeAsset({ id: 'prod-crit', hostname: 'DB-PROD-01', assetType: 'Linux Server', osOrFirmwareVersion: 'Ubuntu 24.04 LTS', department: 'Core Banking', environment: 'Production', criticality: 'Critical' });
    const macLaptop = makeAsset({ id: 'mac-lt', hostname: 'ENG-MBP-11', assetType: 'macOS Laptop', osOrFirmwareVersion: 'macOS 15.2', department: 'Engineering', environment: 'Corporate', criticality: 'Medium' });
    const testLab = makeAsset({ id: 'test-vm', hostname: 'QA-VM-04', assetType: 'Virtual Machine', osOrFirmwareVersion: 'Windows 11 Pro', department: 'QA', environment: 'Lab', criticality: 'Low' });

    assert.equal(extractOsPlatform(macLaptop), 'macOS');
    assert.equal(classifyEnvironmentCriticalityGroup(prodCrit), 'Mission-Critical Production');
    assert.equal(classifyEnvironmentCriticalityGroup(testLab), 'Test & Validation (Lab)');

    assert.equal(buildAutoGroupPreview({ assets: [prodCrit, macLaptop, testLab], strategy: 'department', onlyUngrouped: true }).length, 3);
    assert.deepEqual(
      buildAutoGroupPreview({ assets: [prodCrit, testLab], strategy: 'environmentCriticality', onlyUngrouped: true }).map((b) => b.groupName).sort(),
      ['Mission-Critical Production', 'Test & Validation (Lab)']
    );

    const rule: AutoGroupRule = { id: 'rule-dept-1', name: 'Core Banking Production', field: 'department', op: 'equals', pattern: 'Core Banking', targetGroup: 'Banking / Prod', addTag: 'tier:critical', enabled: true, createdAt: new Date().toISOString() };
    assert.equal(doesRuleMatchAsset(rule, prodCrit), true);
    assert.equal(doesRuleMatchAsset(rule, testLab), false);
    assert.equal(applySavedAutoGroupRules([rule], [prodCrit, macLaptop, testLab], true).length, 1);
    assert.equal(prodCrit.groupTag, 'Banking / Prod');
  });

  it('extracts multi-level AD OU hierarchy, attributes, security groups, and supports hierarchical/AD group bucketing', () => {
    const ldif = [
      'dn: CN=FIN-WKS-01,OU=Finance\\, West,OU=Workstations,OU=HQ,DC=corp,DC=local', 'name: FIN-WKS-01',
      'dNSHostName: fin-wks-01.corp.local', 'operatingSystem: Windows 11 Enterprise', 'operatingSystemVersion: 10.0 (22631)',
      'location: Building A - Floor 3', 'department: Corporate Finance', 'description: Primary accounting desktop',
      'managedBy: CN=Jane Doe,OU=Admins,DC=corp,DC=local',
      'memberOf: CN=WSUS-Ring-Pilot,OU=Groups,DC=corp,DC=local', 'memberOf: CN=Finance-Workstations,OU=Groups,DC=corp,DC=local',
      'userAccountControl: 4096',
    ].join('\n');

    const entries = parseLdifComputerEntries(ldif);
    assert.equal(entries.length, 1);
    assert.deepEqual(entries[0].memberOf, ['CN=WSUS-Ring-Pilot,OU=Groups,DC=corp,DC=local', 'CN=Finance-Workstations,OU=Groups,DC=corp,DC=local']);

    const adDetails = extractAdGroupingDetails(entries[0]);
    assert.equal(adDetails.ouGroup, 'HQ');
    assert.equal(adDetails.subGroup, 'Workstations / Finance, West');
    assert.equal(adDetails.ouPath, 'HQ / Workstations / Finance, West');
    assert.equal(adDetails.adSite, 'Building A - Floor 3');
    assert.equal(adDetails.adDepartment, 'Corporate Finance');
    assert.equal(adDetails.adDescription, 'Primary accounting desktop');
    assert.equal(adDetails.adManagedBy, 'Jane Doe');
    assert.deepEqual(adDetails.adGroups, ['WSUS-Ring-Pilot', 'Finance-Workstations']);

    const assetA = makeAsset({ id: 'ad-a', hostname: 'FIN-WKS-01', groupTag: adDetails.ouGroup, subGroupTag: adDetails.subGroup, adMetadata: { ouPath: adDetails.ouPath, securityGroups: adDetails.adGroups } });
    const assetB = makeAsset({ id: 'ad-b', hostname: 'ENG-WKS-01', groupTag: 'HQ', subGroupTag: 'Engineering', adMetadata: { ouPath: 'HQ / Engineering', securityGroups: ['WSUS-Ring-Pilot'] } });

    assert.deepEqual(groupAssets([assetA, assetB], 'groupHierarchy', []).map((b) => b.label), ['HQ › Engineering', 'HQ › Workstations / Finance, West']);
    const secBuckets = groupAssets([assetA, assetB], 'adSecurityGroup', []);
    assert.equal(secBuckets.find((b) => b.key === 'WSUS-Ring-Pilot')?.assets.length, 2);
    assert.equal(secBuckets.find((b) => b.key === 'Finance-Workstations')?.assets.length, 1);

    const subFiltered = filterAssets([assetA, assetB], [], {
      search: '', assetType: 'ALL', groupTag: 'ALL', subGroupTag: 'Engineering',
      subnet: 'ALL', site: 'ALL', department: 'ALL', environment: 'ALL', criticality: 'ALL', health: 'ALL', support: 'ALL',
    });
    assert.deepEqual(subFiltered.map((a) => a.id), ['ad-b']);
  });

  it('normalizes remote Windows hardware, BIOS, KBs, and PnP drivers and assesses matching updates accurately', () => {
    const nowIso = new Date().toISOString();
    const normalized = normalizeRemoteWindowsCollectorPayload(
      {
        ok: true, transport: 'WinRM', hostname: 'WIN-WS-01',
        hardware: {
          systemManufacturer: 'Dell Inc.', systemModel: 'OptiPlex 7010', chassisCode: 3, domainOrWorkgroup: 'CORP.LOCAL',
          osName: 'Microsoft Windows 11 Enterprise', osVersion: '10.0.22631', osBuild: '22631', osDisplayVersion: '23H2', osArchitecture: '64-bit',
          biosVendor: 'Dell Inc.', biosVersion: '1.14.0', biosReleaseDate: '2024-04-01', biosSerial: 'SERVICE-777',
          boardManufacturer: 'Dell Inc.', boardProduct: '0ABCD1', systemUuid: 'UUID-777',
          cpuModel: 'Intel Core i7-13700', cpuManufacturer: 'Intel', cpuCores: 16, cpuThreads: 24, cpuSpeedMhz: 2100,
          ramTotalMb: 32768, ramTotalGb: 32, ramAvailableGb: 16,
          ramModules: [{ slot: 'DIMM1', capacityGb: 32, speedMhz: 4800, smbiosMemoryType: 34, manufacturer: 'Samsung', partNumber: 'M323', serialNumber: 'R1' }],
          physicalDisks: [{ model: 'NVMe Micron 2450', mediaType: 'SSD', busType: 'NVMe', sizeGb: 512, serialNumber: 'D1', healthStatus: 'Healthy', firmwareVersion: '1.0' }],
          disks: [{ device: 'C:', mount: 'C:', label: 'OS', filesystem: 'NTFS', totalGb: 500, usedGb: 250, freeGb: 250, usedPercent: 50 }],
          gpus: [{ name: 'Intel UHD Graphics 770', vramMb: 1024, driverVersion: '31.0.101.5186', driverDate: '2024-02-01' }],
          drivers: [
            { deviceName: 'Intel(R) Ethernet Connection I219-LM', deviceClass: 'Net', provider: 'Intel', driverVersion: '12.19.2.45', driverDate: '2023-08-10', signer: 'Microsoft Windows Hardware Compatibility Publisher', infName: 'oem12.inf', hardwareId: 'PCI\\VEN_8086&DEV_15F9' },
            { deviceName: 'Realtek High Definition Audio', deviceClass: 'MEDIA', provider: 'Realtek', driverVersion: '6.0.9600.1', driverDate: '2024-05-01', signer: 'Microsoft Windows', infName: 'oem22.inf', hardwareId: 'HDAUDIO\\FUNC_01' },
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
      id: 'win-ws-1', hostname: 'WIN-WS-01', manufacturer: normalized.manufacturer!, model: normalized.model!,
      osOrFirmwareVersion: normalized.osOrFirmwareVersion!, hardware: normalized.hardware, lastCheckInAt: nowIso, lastScanAt: nowIso,
    });
    db.assets = [asset];
    db.installedSoftware = normalized.software.map((s, i) =>
      makeSoftware({ id: `sw-${i}`, assetId: asset.id, name: s.name, vendor: s.vendor, version: s.version, installDate: nowIso, source: s.source, sourceCategory: s.sourceCategory })
    );

    const mkWinUpd = (id: string, externalId: string, title: string, updateType: 'OS Patch' | 'Driver' | 'Firmware', affectedProducts: string[], targetVersion: string, extra = {}) =>
      makeUpdate({ id, externalId, title, updateType, vendor: 'Dell / Microsoft', cves: [], severity: 'Important', cvssScore: 7.5, affectedProducts, targetVersion, releaseDate: nowIso, source: 'Vendor Catalog', rebootRequired: true, ...extra });

    db.updates = [
      mkWinUpd('u-kb', 'KB5041585', 'Windows 11 Cumulative Update KB5041585', 'OS Patch', ['Windows 11'], '23H2', { bulletinId: 'KB5041585' }),
      mkWinUpd('u-drv-net', 'DRV-INTEL-I219', 'Intel I219-LM Ethernet Driver Update', 'Driver', ['Ethernet Connection I219-LM'], '12.19.2.57'),
      mkWinUpd('u-drv-audio', 'DRV-REALTEK-AUD', 'Realtek Audio Driver', 'Driver', ['Realtek High Definition Audio'], '6.0.9500.1'),
      mkWinUpd('u-bios', 'BIOS-7010-1.18', 'Dell OptiPlex 7010 BIOS Firmware 1.18.0', 'Firmware', ['OptiPlex 7010 BIOS'], '1.18.0'),
    ];

    assert.equal(assessAllAssetsAgainstUpdates(db), 4);
    assert.equal(db.assetUpdates.find((a) => a.updateId === 'u-kb')?.status, 'Compliant');
    assert.equal(db.assetUpdates.find((a) => a.updateId === 'u-drv-net')?.status, 'Pending');
    assert.equal(db.assetUpdates.find((a) => a.updateId === 'u-drv-audio')?.status, 'Compliant');
    const biosAu = db.assetUpdates.find((a) => a.updateId === 'u-bios')!;
    assert.equal(biosAu.status, 'Pending');
    assert.equal(biosAu.detectedVersion, '1.14.0');
  });

  it('builds safe silent uninstall commands for Office Oarpmany MSP patches, MSI products, and preserves PowerShell regex escapes', () => {
    const officePatch = buildWindowsSilentUninstallCommand({
      uninstallString: '"C:\\Program Files (x86)\\Common Files\\Microsoft Shared\\OFFICE16\\Oarpmany.exe" /removereleaseinpatch "{90160000-0011-0000-0000-0000000FF1CE}" "{A75D5966-CD33-49A9-93AD-68C39E887F49}" "1033" "0"',
    });
    assert.ok(officePatch);
    assert.equal(officePatch.kind, 'msp-patch');
    assert.equal(officePatch.commandLine, 'msiexec.exe /package {90160000-0011-0000-0000-0000000FF1CE} /uninstall {A75D5966-CD33-49A9-93AD-68C39E887F49} /qn /norestart');

    const msp = buildWindowsSilentUninstallCommand({
      uninstallString: 'msiexec.exe /package {11111111-1111-1111-1111-111111111111} /uninstall {22222222-2222-2222-2222-222222222222}',
    });
    assert.ok(msp);
    assert.equal(msp.kind, 'msp-patch');
    assert.equal(msp.commandLine, 'msiexec.exe /package {11111111-1111-1111-1111-111111111111} /uninstall {22222222-2222-2222-2222-222222222222} /qn /norestart');

    const msi = buildWindowsSilentUninstallCommand({ uninstallString: 'MsiExec.exe /I{33333333-3333-3333-3333-333333333333}', windowsInstaller: 1 });
    assert.ok(msi);
    assert.equal(msi.kind, 'msi-product');
    assert.equal(msi.commandLine, 'msiexec.exe /x {33333333-3333-3333-3333-333333333333} /qn /norestart');

    const inno = buildWindowsSilentUninstallCommand({ uninstallString: '"C:\\Program Files\\App\\unins000.exe"' });
    assert.ok(inno);
    assert.equal(inno.commandLine, '"C:\\Program Files\\App\\unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART');

    const wusa = buildWindowsSilentUninstallCommand({ uninstallString: 'wusa.exe /uninstall /kb:5002919' });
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
      '2 upgrades available.', '1 package(s) have version numbers that cannot be determined.',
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

    assert.deepEqual(parseWinGetUpgradeOutput('No installed package found matching input criteria.'), []);
    assert.deepEqual(parseWinGetUpgradeOutput(''), []);

    const wuaItems = normalizeRawWindowsPendingUpdates([
      { title: '2025-11 Cumulative Update for Windows 11 (KB5046617)', updateId: '11111111-aaaa-bbbb-cccc-222222222222', type: 1, kbIds: ['5046617'], severity: 'Critical', categories: ['Security Updates', 'Windows 11'], rebootRequired: true },
      { title: 'Intel - Display - 32.0.101.6078', updateId: '33333333-aaaa-bbbb-cccc-444444444444', type: 2, categories: ['Drivers'], driverVerDate: '2025-10-12', driverClass: 'Display' },
      { title: 'Dell Inc. - Firmware - 1.24.0', updateId: '55555555-aaaa-bbbb-cccc-666666666666', type: 2, categories: ['Firmware'], driverVerDate: '2025-09-01', rebootRequired: true },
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
    assert.ok(ps.includes('7971f918-a847-4430-9279-4a52d1efe18d'), 'Expected Microsoft Update service lookup');
    assert.ok(ps.includes('RebootPending'), 'Expected pending reboot registry check');
    assert.ok(ps.includes('$srch.Online=$false'), 'Expected cached offline WUA fallback');
    assert.ok(ps.includes('winget.exe'));
    assert.ok(ps.includes('upgrade --accept-source-agreements --disable-interactivity'));
    assert.ok(ps.includes("'[\\r\\n\\s]+'"), 'Expected verbatim whitespace/newline regex escape');
    assert.ok(!ps.includes('`'), 'Expected no backticks inside String.raw PowerShell script');
  });

  it('formats raw WinRM/CIM/DCOM access errors into clear plain-language login messages', () => {
    const rawAccessDenied = 'WinRM/Kerberos(mis-041.alseef-hospital.local): Connecting to remote server failed : Access is denied. | CIM/Dcom(mis-041.alseef-hospital.local): Access is denied.';
    const missingCredMsg = formatFriendlyWindowsScanError(rawAccessDenied, { host: 'mis-041.alseef-hospital.local', hasCredentials: false, purpose: 'inventory' });
    assert.ok(missingCredMsg.includes('Login credentials are required'));
    assert.ok(!missingCredMsg.includes('WinRM/Kerberos'));
    assert.ok(!missingCredMsg.includes('CIM/Dcom'));

    const wrongCredMsg = formatFriendlyWindowsScanError(rawAccessDenied, { host: 'mis-041.alseef-hospital.local', hasCredentials: true, purpose: 'inventory' });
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
    assert.equal(formatFriendlyWindowsScanError(missingCredMsg, { host: 'mis-041.alseef-hospital.local', hasCredentials: false, reachable: true }), missingCredMsg);
  });

  it('tracks live activity steps, isolates tenants, and redacts secrets from commands', () => {
    clearActivityForTests();
    const redacted = sanitizeActivityCommand('powershell.exe -AsPlainText MySecretPass! password=TopSecret123 Bearer abcdef1234567890');
    assert.ok(redacted);
    assert.ok(!redacted.includes('MySecretPass!'));
    assert.ok(!redacted.includes('TopSecret123'));
    assert.ok(!redacted.includes('abcdef1234567890'));
    assert.ok(redacted.includes('[REDACTED]'));

    const id = startActivity('tenant-a', { kind: 'manual-scan', title: 'Manual Read-Only Scan', targetLabel: 'mis-041', currentStep: 'Connecting', currentCommand: 'Invoke-Command -> mis-041:5985', totalCount: 1 });
    const stepId = addActivityStep('tenant-a', id, { label: 'Scanning mis-041', command: 'Invoke-Command -> mis-041:5985' });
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
    const idA = startActivity('tenant-a', { kind: 'manual-scan', title: 'Manual Read-Only Scan', targetLabel: 'mis-041', currentStep: 'Scanning' });
    const idB = startActivity('tenant-b', { kind: 'domain-scan', title: 'Domain Scan', targetLabel: '10.10.0.0/24', currentStep: 'Sweeping' });
    const sigA = getActivityAbortSignal('tenant-a', idA);
    assert.ok(sigA);
    assert.equal(sigA.aborted, false);
    assert.equal(isActivityCancelled('tenant-a', idA), false);

    assert.equal(requestStopActivity('tenant-b', idA).found, false);
    assert.equal(sigA.aborted, false);

    assert.equal(requestStopActivity('tenant-a', idA).found, true);
    assert.equal(sigA.aborted, true);
    assert.equal(isActivityCancelled('tenant-a', idA), true);

    finishActivity('tenant-a', idA, 'warning', 'Stopped by user');
    assert.equal(getActivityAbortSignal('tenant-a', idA), null);
    assert.equal(isActivityCancelled('tenant-a', idA), false);

    assert.equal(requestStopAllActive('tenant-a'), 0);
    assert.equal(requestStopAllActive('tenant-b'), 1);
    assert.equal(isActivityCancelled('tenant-b', idB), true);
    clearActivityForTests();
  });
});
