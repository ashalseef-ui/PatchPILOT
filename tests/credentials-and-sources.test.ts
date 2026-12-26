import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { parseLdifComputerEntries } from '../server/domain-scan/index.ts';
import { isRemoteLoginAuthError } from '../server/engine/preInstallChecks.ts';
import {
  buildSnmpV2cSysDescrPacket,
  discoverRemoteAssetWithCredential,
  formatFriendlyWindowsScanError,
  isSafeRemoteHost,
  isSafeRemoteUsername,
  parseSnmpV2cSysDescrResponse,
} from '../server/remote-scan/index.ts';
import { diffGovernanceSettings } from '../server/routes/admin/settingsHelpers.ts';
import { validateAndResolveSafeHttpsUrl, validateSafeHttpsUrl } from '../server/security/sso.ts';
import { redactWebhookUrl } from '../server/services/alerts.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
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
import { formatFriendlyError } from '../shared/errorHints.ts';
import {
  type CustomUpdateSource,
  PATCH_FEED_URLS,
  UPDATE_SOURCE_CATEGORIES,
  UPDATE_SOURCE_ENTRIES,
  findMatchingSourceEntries,
  formatAllowlistExport,
  isAllowedMicrosoftDownloadHost,
  isAllowedUpdateSourceHost,
  matchesHostPattern,
  normalizeHostInput,
} from '../shared/update-sources/index.ts';
import { makeAsset } from './helpers/testFixtures.ts';

describe('Credentials Vault, Remote Safety & Update Sources', () => {
  it('exposes the 8-protocol catalog and validates structured secrets, SNMPv3 modes, legacy strings, and privilege escalation', () => {
    assert.equal(CREDENTIAL_PROTOCOL_CATALOG.length, 8);
    assert.deepEqual(
      Array.from(new Set(CREDENTIAL_PROTOCOL_CATALOG.map((p) => p.category))).sort(),
      ['API & Cloud', 'Linux / Unix', 'Network / SNMP', 'Windows / AD'].sort()
    );

    const domainDef = getProtocolDefinition('Domain User / Password');
    assert.deepEqual(
      { cat: domainDef.category, auth: domainDef.authType, port: domainDef.defaultPort, domain: domainDef.supportsDomain },
      { cat: 'Windows / AD', auth: 'Password', port: 445, domain: true }
    );
    assert.equal(getProtocolDefinition('SSH Ed25519').defaultPort, 22);
    assert.equal(getProtocolDefinition('WinRM / Kerberos').tlsPort, 5986);
    assert.equal(getProtocolDefinition('SNMPv3').transport, 'UDP');
    assert.equal(getProtocolDefinition('Vendor API Token').defaultPort, 443);

    assert.equal(hasRequiredSecretsForProtocol('Domain User / Password', {}).ok, false);
    assert.equal(hasRequiredSecretsForProtocol('Domain User / Password', { password: 'DomainPass#123' }).ok, true);

    const sshMissing = hasRequiredSecretsForProtocol('SSH Ed25519', { passphrase: 'p' });
    assert.equal(sshMissing.ok, false);
    assert.match(sshMissing.missingLabels[0], /Ed25519 Private Key/);
    assert.equal(hasRequiredSecretsForProtocol('SSH Ed25519', { privateKeyPem: '-----BEGIN OPENSSH PRIVATE KEY-----\nTEST\n-----END OPENSSH PRIVATE KEY-----', escalationPassword: 'sudo-secret' }).ok, true);

    const authPrivMissing = hasRequiredSecretsForProtocol('SNMPv3', { authPassphrase: 'auth' }, sanitizeSnmpV3Config({ securityLevel: 'authPriv', authProtocol: 'SHA-256', privProtocol: 'AES-128' }));
    assert.equal(authPrivMissing.ok, false);
    assert.match(authPrivMissing.missingLabels.join(' '), /Privacy Encryption Key/);
    assert.equal(hasRequiredSecretsForProtocol('SNMPv3', { authPassphrase: 'auth' }, sanitizeSnmpV3Config({ securityLevel: 'authNoPriv', authProtocol: 'SHA-256' })).ok, true);

    assert.equal(hasRequiredSecretsForProtocol('Vendor API Token', {}).ok, false);
    assert.equal(buildVaultedSecretPayload({ protocol: 'Vendor API Token', secretMaterial: 'tok_live_12345' }).apiToken, 'tok_live_12345');
    assert.equal(hasRequiredSecretsForProtocol('Vendor API Token', 'legacy-raw-secret').ok, true);
    assert.equal(sanitizePrivilegeEscalation('sudo'), 'sudo');
    assert.equal(sanitizePrivilegeEscalation('rm -rf'), 'None');
  });

  it('computes credential rotation health and matches compatible fleet endpoints', () => {
    const baseNow = Date.parse('2026-06-15T12:00:00.000Z');
    const ageIso = (days: number) => new Date(baseNow - days * 86_400_000).toISOString();

    assert.equal(computeCredentialRotationHealth({ rotatedAt: ageIso(20), rotationIntervalDays: 90, secretPresent: true }, baseNow).status, 'Current');
    assert.equal(computeCredentialRotationHealth({ rotatedAt: ageIso(80), rotationIntervalDays: 90, secretPresent: true }, baseNow).status, 'Due Soon');
    assert.equal(computeCredentialRotationHealth({ rotatedAt: ageIso(100), rotationIntervalDays: 90, secretPresent: true }, baseNow).status, 'Overdue');
    assert.equal(computeCredentialRotationHealth({ rotatedAt: ageIso(100), rotationIntervalDays: 0, secretPresent: true }, baseNow).status, 'Manual');
    assert.equal(computeCredentialRotationHealth({ rotatedAt: ageIso(20), rotationIntervalDays: 90, secretPresent: false }, baseNow).status, 'Missing Secret');

    const sshCred = { protocol: 'SSH Ed25519' as const, targetAssetTypes: ['Linux Server' as const], targetSites: ['DC-East'], scope: 'Production Linux Servers' };
    assert.equal(doesAssetMatchCredential(makeAsset({ id: 'lin-prod', hostname: 'APP-01', assetType: 'Linux Server', connectionMethod: 'SSH', site: 'DC-East', environment: 'Production' }), sshCred), true);
    assert.equal(doesAssetMatchCredential(makeAsset({ id: 'lin-corp', hostname: 'LAB-01', assetType: 'Linux Server', connectionMethod: 'SSH', site: 'HQ', environment: 'Corporate' }), sshCred), false);
    assert.equal(doesAssetMatchCredential(makeAsset({ id: 'win-prod', hostname: 'DC-01', assetType: 'Windows Server', connectionMethod: 'AD / WinRM', site: 'DC-East', environment: 'Production' }), sshCred), false);
  });

  it('validates safe hosts/usernames, LDIF account flags, SNMPv2c sysDescr (>160 chars), SSRF protections, and webhook redaction', async () => {
    assert.equal(isSafeRemoteHost('10.0.10.25'), true);
    assert.equal(isSafeRemoteHost('srv-app-01.corp.local'), true);
    for (const unsafeHost of ['169.254.169.254', 'metadata.google.internal', '-oProxyCommand=id', 'host;rm -rf /']) {
      assert.equal(isSafeRemoteHost(unsafeHost), false);
    }

    assert.equal(isSafeRemoteUsername('patchpilot', false), true);
    assert.equal(isSafeRemoteUsername('-oBatchMode=no', false), false);
    assert.equal(isSafeRemoteUsername('CORP\\svc-winrm', false), false);
    assert.equal(isSafeRemoteUsername('CORP\\gmsa-patch$', true), true);

    const comps = parseLdifComputerEntries([
      'dn: CN=APP-01,OU=Servers,DC=corp,DC=local', 'name: APP-01', 'dNSHostName: app-01.corp.local', 'userAccountControl: 4096', '',
      'dn: CN=OLD-PC,OU=Archive,DC=corp,DC=local', 'name: OLD-PC', 'userAccountControl: 4098',
    ].join('\n'));
    assert.equal(comps[0].dnsHostName, 'app-01.corp.local');
    assert.equal(comps[0].disabled, false);
    assert.equal(comps[1].disabled, true);

    // Standard + long Cisco banner (>160 chars) BER length decoding
    const pkt = buildSnmpV2cSysDescrPacket('public-ro', 0x2001);
    assert.equal(pkt[0], 0x30);
    const oid = Buffer.from([0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00]);
    const val = Buffer.from([0x04, 0x09, ...Buffer.from('Linux 6.8', 'utf8')]);
    const inner = Buffer.concat([
      Buffer.from([0x02, 0x01, 0x01]), Buffer.from([0x02, 0x01, 0x00]), Buffer.from([0x02, 0x01, 0x00]),
      Buffer.from([0x30, oid.length + val.length + 2, 0x30, oid.length + val.length, ...oid, ...val]),
    ]);
    assert.equal(parseSnmpV2cSysDescrResponse(Buffer.from([0x30, inner.length + 7, 0x02, 0x01, 0x01, 0x04, 0x02, 0x72, 0x6f, 0xa2, inner.length, ...inner])).sysDescr, 'Linux 6.8');

    const metaBlocked = await discoverRemoteAssetWithCredential(makeAsset({ id: 'meta', hostname: '169.254.169.254', ipAddresses: ['169.254.169.254'] }), null, async () => { throw new Error('must not run'); });
    assert.equal(metaBlocked.result.reachable, false);
    assert.match(metaBlocked.result.error || '', /restricted target address/i);

    for (const badOidc of ['http://login.example.com', 'https://localhost/auth', 'https://127.0.0.1/auth', 'https://169.254.169.254/latest', 'https://10.0.0.5/oidc', 'https://idp.internal/realms/main']) {
      await assert.rejects(validateSafeHttpsUrl(badOidc, 'OIDC Issuer URL'));
    }
    for (const badSsrUrl of ['https://[ff02::1]/webhook', 'https://[fe80::1%25eth0]/webhook']) {
      await assert.rejects(() => validateAndResolveSafeHttpsUrl(badSsrUrl, 'Webhook URL'));
    }

    assert.equal(redactWebhookUrl('https://hooks.slack.com/services/T000/B000/SECRET_TOKEN?token=abc'), 'https://hooks.slack.com/•••');
    const baseSettings = createLiveDatabase().settings;
    const diff = diffGovernanceSettings(baseSettings, { ...baseSettings, alertWebhookUrl: 'https://hooks.example.com/webhooks/SECRET_BEARER_PATH' });
    assert.equal(diff.newSummary.includes('SECRET_BEARER_PATH'), false);
    assert.match(diff.newSummary, /https:\/\/hooks\.example\.com\/•••/);
  });

  it('classifies auth vs transient errors and translates Windows WinRM/CIM/fetch failures to plain language', () => {
    assert.equal(isRemoteLoginAuthError('WinRM access denied (0x80070005)'), true);
    assert.equal(isRemoteLoginAuthError('SSH Permission denied (publickey,password)'), true);
    assert.equal(isRemoteLoginAuthError('Logon failure: unknown user name or bad password'), true);
    assert.equal(isRemoteLoginAuthError('Error 1618: Another installation is already in progress'), false);
    assert.equal(isRemoteLoginAuthError(null), false);

    const rawAccessDenied = 'WinRM/Kerberos(mis-041.alseef-hospital.local): Connecting to remote server failed : Access is denied. | CIM/Dcom(mis-041.alseef-hospital.local): Access is denied.';
    const missingCredMsg = formatFriendlyWindowsScanError(rawAccessDenied, { host: 'mis-041.alseef-hospital.local', hasCredentials: false, purpose: 'inventory' });
    assert.ok(missingCredMsg.includes('Login credentials are required') && !missingCredMsg.includes('WinRM/Kerberos') && !missingCredMsg.includes('CIM/Dcom'));
    assert.equal(formatFriendlyWindowsScanError(missingCredMsg, { host: 'mis-041.alseef-hospital.local', hasCredentials: false, reachable: true }), missingCredMsg);

    const wrongCredMsg = formatFriendlyWindowsScanError(rawAccessDenied, { host: 'mis-041.alseef-hospital.local', hasCredentials: true, purpose: 'inventory' });
    assert.ok(wrongCredMsg.includes('Access was denied') && wrongCredMsg.includes('local administrator'));

    const trustedMsg = formatFriendlyWindowsScanError('The WinRM client cannot process the request. Kerberos authentication cannot be used when the destination is an IP address.', { host: '10.10.102.65', hasCredentials: true, purpose: 'inventory' });
    assert.ok(trustedMsg.includes('FQDN') || trustedMsg.includes('TrustedHosts'));

    const domainMsg = formatFriendlyWindowsScanError("WinRM/Default(mis-041.alseef-hospital.local): 0x80090311 We can't sign you in with this credential because your domain isn't available.", { host: 'mis-041.alseef-hospital.local', hasCredentials: true, purpose: 'inventory' });
    assert.ok(domainMsg.includes('domain controller') && domainMsg.includes('DOMAIN\\user') && !domainMsg.includes('0x80090311'));

    const uninstSslMsg = formatFriendlyWindowsScanError('WinRM/Kerberos(WKS-01): The server certificate on the destination computer has invalid CN | CIM/Dcom(WKS-01): The RPC server is unavailable.', { host: 'WKS-01', hasCredentials: true, port: 5986, purpose: 'uninstall' });
    assert.match(uninstSslMsg, /TLS certificate validation failed.*WKS-01:5986/i);
    assert.equal(formatFriendlyError(uninstSslMsg), uninstSslMsg);

    const uninst5986Refused = formatFriendlyWindowsScanError('WinRM/Kerberos(WKS-01): Connecting to remote server WKS-01 failed: The client cannot connect to the destination specified in the request.', { host: 'WKS-01', hasCredentials: true, port: 5986, purpose: 'uninstall' });
    assert.match(uninst5986Refused, /WinRM HTTPS port 5986.*WKS-01/i);
    assert.equal(formatFriendlyError(uninst5986Refused), uninst5986Refused);

    // Raw WinRM/ prefix errors that are SSL or RPC unavailable must not be masked by generic TrustedHosts hint
    assert.match(formatFriendlyError('WinRM/Kerberos(WKS-01): The server certificate is not valid | CIM/Dcom(WKS-01): RPC server is unavailable'), /certificate/i);
    assert.match(formatFriendlyError('WinRM/Default(WKS-01): The client cannot connect to the destination | CIM/Dcom(WKS-01): The RPC server is unavailable'), /WinRM service appears stopped|port 5985\/5986/i);

    assert.match(formatFriendlyError('Failed to fetch'), /Lost connection to the SeefPatchPulse server/i);
    assert.match(formatFriendlyError('spawn ENAMETOOLONG'), /length limit/i);
  });

  it('publishes all Microsoft update endpoint sections, feed URLs, strict host matching, custom sources, and allowlist exports', () => {
    const hosts = new Set(UPDATE_SOURCE_ENTRIES.map((e) => e.hostPattern));
    for (const pattern of [
      '*.windowsupdate.com', '*.update.microsoft.com', '*.windowsupdate.microsoft.com', '*.download.windowsupdate.com',
      '*.download.microsoft.com', '*.delivery.mp.microsoft.com', '*.prod.do.dsp.mp.microsoft.com', 'tsfe.trafficshaping.dsp.mp.microsoft.com',
      'wustat.windows.com', 'ntservicepack.microsoft.com', 'go.microsoft.com', 'adl.windows.com',
      '*.officecdn.microsoft.com', '*.cdn.office.net', '*.res.cdn.office.net', '*.static.microsoft', 'officeclient.microsoft.com', 'officeredir.microsoft.com', 'activation.sls.microsoft.com',
      'msedge.api.cdp.microsoft.com', 'config.edge.skype.com', 'edge.microsoft.com', '*.dl.delivery.mp.microsoft.com',
      'definitionupdates.microsoft.com', '*.wd.microsoft.com', 'wdcp.microsoft.com', '*.smartscreen.microsoft.com', '*.checkappexec.microsoft.com', 'packages.microsoft.com', 'msdefender.download.prss.microsoft.com',
      'storeedgefd.dsx.mp.microsoft.com', 'livetileedge.dsx.mp.microsoft.com', '*.wns.windows.com', '*.manage.microsoft.com', 'crl.microsoft.com', 'windowsupdate.com',
      'api.msrc.microsoft.com', 'www.cisa.gov', 'api.first.org', 'services.nvd.nist.gov', 'api.osv.dev', 'endoflife.date', 'www.catalog.update.microsoft.com', '*.azureedge.net',
    ]) {
      assert.equal(hosts.has(pattern), true, `Missing expected host pattern: ${pattern}`);
    }
    assert.equal(UPDATE_SOURCE_ENTRIES.find((e) => e.hostPattern === 'windowsupdate.com')?.url, 'https://windowsupdate.com');
    assert.equal(UPDATE_SOURCE_CATEGORIES.length, 7);

    assert.equal(PATCH_FEED_URLS.msrcUpdatesUrl, 'https://api.msrc.microsoft.com/cvrf/v3.0/updates');
    assert.equal(PATCH_FEED_URLS.msrcCvrfDocUrl('2026-Dec'), 'https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec');
    assert.equal(PATCH_FEED_URLS.firstEpssUrl(['CVE-2025-0001', 'CVE-2025-0002']), 'https://api.first.org/data/v1/epss?cve=CVE-2025-0001%2CCVE-2025-0002');
    assert.equal(PATCH_FEED_URLS.msCatalogSearchUrl('KB5048667 Windows 11'), 'https://www.catalog.update.microsoft.com/Search.aspx?q=KB5048667%20Windows%2011');

    assert.equal(matchesHostPattern('CATALOG.SF.DL.DELIVERY.MP.MICROSOFT.COM.', '*.dl.delivery.mp.microsoft.com'), true);
    assert.equal(matchesHostPattern('teams.static.microsoft', '*.static.microsoft'), true);
    assert.equal(matchesHostPattern('windowsupdate.com', '*.windowsupdate.com'), false);
    assert.equal(matchesHostPattern('catalog.update.microsoft.com.attacker.test', '*.update.microsoft.com'), false);
    for (const badHost of ['https://bad.example.com/path', 'user@example.com', '*.*.example.com', 'example.com:8443']) {
      assert.equal(normalizeHostInput(badHost), null);
    }

    assert.equal(isAllowedMicrosoftDownloadHost('catalog.sf.dl.delivery.mp.microsoft.com'), true);
    assert.equal(isAllowedMicrosoftDownloadHost('packages.microsoft.com'), true);
    assert.equal(isAllowedMicrosoftDownloadHost('officecdn.microsoft.com.edgesuite.net'), false);
    assert.equal(isAllowedMicrosoftDownloadHost('crl.microsoft.com'), false);

    const custom: CustomUpdateSource[] = [
      { id: 'c1', category: 'ms-catalog', label: 'Vendor Mirror', hostPattern: '*.vendorcdn.example', description: 'Approved', protocol: 'HTTPS', allowBinaryDownload: true, enabled: true, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() },
      { id: 'c2', category: 'ms-catalog', label: 'Disabled', hostPattern: 'disabled.example', description: 'Off', protocol: 'HTTPS', allowBinaryDownload: true, enabled: false, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() },
    ];
    assert.equal(isAllowedUpdateSourceHost('files.vendorcdn.example', custom, { binaryDownloadOnly: true }), true);
    assert.equal(isAllowedUpdateSourceHost('disabled.example', custom), false);
    assert.equal(findMatchingSourceEntries('https://files.vendorcdn.example/app.msi', custom)[0]?.id, 'c1');

    const sample = [
      { id: 's1', category: 'windows-os-wsus' as const, groupLabel: 'Primary', label: '=FORMULA_TEST', hostPattern: '*.windowsupdate.com', protocol: 'HTTPS' as const, usage: 'endpoint-allowlist' as const, allowBinaryDownload: true, requiredFor: 'Scans', description: 'Core, comma test' },
      { id: 's2', category: 'windows-os-wsus' as const, groupLabel: 'Primary', label: 'Dup', hostPattern: '*.windowsupdate.com', protocol: 'HTTPS' as const, usage: 'endpoint-allowlist' as const, allowBinaryDownload: true, requiredFor: 'Scans', description: 'Dup' },
    ];
    assert.equal(formatAllowlistExport(sample, 'txt').match(/\*\.windowsupdate\.com/g)?.length, 1);
    const csv = formatAllowlistExport(sample, 'csv');
    assert.ok(csv.includes("'=FORMULA_TEST") && csv.includes('"Core, comma test"'));
    assert.deepEqual(JSON.parse(formatAllowlistExport(sample, 'json')).uniqueHostPatterns, ['*.windowsupdate.com']);
  });
});
